package dac

import (
	"context"
	"log"
	"strings"
	"sync"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/queryscope"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Request is the DAC context of one request: who is looking, how wide each
// resource's scope is for them, and the resource the route itself names.
type Request struct {
	Ctx      context.Context
	Resolver *Resolver
	Subject  string
	// Scope returns the subject's scope for a resource.
	Scope func(resource string) string
	// RouteResource is rbac.Lookup's resource for the route (log-family
	// tables follow it when it is a log or analytics resource).
	RouteResource string
	// Self routes see only the subject's own rows (unless all-data).
	Self bool

	mu  sync.Mutex
	vis map[string]*Vis
}

// VisFor returns the visible sets for a resource; nil means all-data.
func (q *Request) VisFor(resource string) *Vis {
	scope := q.Scope(resource)
	if q.Self && scope != store.DACAll {
		scope = store.DACOwn
	}
	if scope == store.DACAll {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.vis == nil {
		q.vis = map[string]*Vis{}
	}
	if v, ok := q.vis[scope]; ok {
		return v
	}
	v := q.Resolver.Vis(q.Ctx, q.Subject, scope)
	q.vis[scope] = v
	return v
}

// QueryScope is the value upstream's stores apply. It adds one predicate
// that is chosen per table when the SQL is built (the table isn't known
// when upstream calls the scope).
func (q *Request) QueryScope() queryscope.QueryScope {
	return func(db *gorm.DB) *gorm.DB { return db.Where(Expr{Req: q}) }
}

// logResources are the route resources log-family tables follow.
var logResources = map[string]bool{
	"Logs": true, "MCPLogs": true, "AgentLogs": true, "RelayLogs": true, "Dashboard": true,
	"Observability": true, "Warp": true, "WarpSession": true, "Metrics": true, "FinOps": true,
}

// TableResource maps a table (as gorm names it while building) to the
// resource whose scope governs it. ok is false for tables DAC doesn't know.
func TableResource(table, route string) (resource string, ok bool) {
	switch {
	case isLogTable(table):
		if logResources[route] {
			return route, true
		}
		switch table {
		case "mcp_tool_logs":
			return "MCPLogs", true
		case "agent_logs":
			return "AgentLogs", true
		case "relay_logs":
			return "RelayLogs", true
		}
		return "Logs", true
	}
	switch table {
	case "governance_virtual_keys":
		return "VirtualKeys", true
	case "governance_teams":
		return "Teams", true
	case "governance_customers":
		return "Customers", true
	case "governance_model_configs":
		return "Governance", true
	case "model_routers":
		return "Routers", true
	case "enterprise_mcp_tool_groups":
		return "VirtualMCPs", true
	case "skills":
		return "SkillsRepository", true
	case "rt", "oauth2_refresh_tokens", "mcp_oauth_flows", "mcp_oauth_tokens",
		"mcp_per_user_header_credentials", "mcp_per_user_header_flows":
		return "MCPGateway", true
	case "gw_users":
		return "Users", true
	case "gw_business_units":
		return "BusinessUnits", true
	case "gw_audit_events":
		return "AuditLogs", true
	}
	return "", false
}

func isLogTable(t string) bool {
	switch t {
	case "logs", "mcp_tool_logs", "agent_logs", "relay_logs", "warp_topic_assignments":
		return true
	}
	return strings.HasPrefix(t, "mv_")
}

// unfiltered tables carry no ownership (06 §3: no owner = everyone).
var unfiltered = map[string]bool{
	"prompts": true, "folders": true, "skill_versions": true, "skill_files": true,
	"skill_file_blobs": true, "config_agent_registrations": true,
}

var warned sync.Map

// Expr is the per-table DAC predicate (a gorm clause.Expression).
type Expr struct{ Req *Request }

// Build writes the predicate for the statement's table.
func (e Expr) Build(builder clause.Builder) {
	stmt, ok := builder.(*gorm.Statement)
	if !ok {
		builder.WriteString("1 = 0")
		return
	}
	table := stmt.Table
	if unfiltered[table] {
		builder.WriteString("1 = 1")
		return
	}
	res, ok := TableResource(table, e.Req.RouteResource)
	if !ok {
		if _, seen := warned.LoadOrStore(table, true); !seen {
			log.Printf("gateway dac: no predicate for table %q; its rows are hidden from scoped callers", table)
		}
		builder.WriteString("1 = 0")
		return
	}
	v := e.Req.VisFor(res)
	if v == nil {
		builder.WriteString("1 = 1")
		return
	}
	w := &orWriter{b: builder, stmt: stmt}
	writePredicate(w, table, v)
	w.close()
}

// writePredicate writes the OR-terms for a table (06 §3, 09 §7.3).
func writePredicate(w *orWriter, table string, v *Vis) {
	q := func(col string) string { return table + "." + col }
	switch {
	case isLogTable(table):
		// Five scalar columns only, unqualified (matviews and fan-outs).
		w.in("user_id", v.Users)
		w.in("team_id", v.Teams)
		w.in("business_unit_id", v.BUs)
		w.in("customer_id", v.Custs)
		w.in("virtual_key_id", v.Keys)
	case table == "governance_virtual_keys":
		w.in(q("created_by_user_id"), v.Users)
		w.in(q("id"), v.Keys)
		w.in(q("team_id"), v.Teams)
		w.in(q("business_unit_id"), v.BUs)
		w.in(q("customer_id"), v.Custs)
	case table == "governance_teams":
		w.in(q("id"), union(v.Teams, v.Org.Teams)) // D1
	case table == "governance_customers":
		w.in(q("id"), v.Custs) // D2: only customer-data has any
	case table == "governance_model_configs" || table == "model_routers":
		w.term(q("scope") + " = 'global'")
		w.scoped(q("scope"), q("scope_id"), "virtual_key", v.Keys)
		w.scoped(q("scope"), q("scope_id"), "team", union(v.Teams, v.Org.Teams))
		w.scoped(q("scope"), q("scope_id"), "customer", v.Custs)
		w.scoped(q("scope"), q("scope_id"), "business_unit", union(v.BUs, v.Org.BusinessUnits))
		w.scoped(q("scope"), q("scope_id"), "user", v.Users)
	case table == "enterprise_mcp_tool_groups":
		w.in(q("created_by_user_id"), v.Users)
		w.term(q("created_by_user_id") + " IS NULL")
	case table == "skills":
		w.in(q("created_by"), v.Users)
		w.term(q("created_by") + " IS NULL")
	case table == "rt" || table == "oauth2_refresh_tokens":
		w.scoped(q("bf_mode"), q("bf_sub"), "user", v.Users)
		w.scoped(q("bf_mode"), q("bf_sub"), "vk", v.Keys)
	case strings.HasPrefix(table, "mcp_oauth_") || strings.HasPrefix(table, "mcp_per_user_header_"):
		w.in(q("user_id"), v.Users)
		w.in(q("virtual_key_id"), v.Keys)
	case table == "gw_users":
		w.in(q("id"), v.Users)
	case table == "gw_business_units":
		w.in(q("id"), union(v.BUs, v.Org.BusinessUnits))
	case table == "gw_audit_events":
		w.in(q("actor_user_id"), v.Users)
	}
}

// orWriter writes "(a OR b OR ...)", or "1 = 0" when no term applies.
type orWriter struct {
	b     clause.Builder
	stmt  *gorm.Statement
	terms int
}

func (w *orWriter) sep() {
	if w.terms == 0 {
		w.b.WriteString("(")
	} else {
		w.b.WriteString(" OR ")
	}
	w.terms++
}

func (w *orWriter) term(sql string) {
	w.sep()
	w.b.WriteString(sql)
}

// in writes "col IN ids" with the whole list bound as one parameter; an
// empty list adds nothing.
func (w *orWriter) in(col string, ids []string) {
	ids = clean(ids)
	if len(ids) == 0 {
		return
	}
	w.sep()
	rhs, arg := queryscope.InSet(w.stmt.DB, ids)
	before, after, _ := strings.Cut(rhs, "?")
	w.b.WriteString(col + " " + before)
	w.b.AddVar(w.b, arg)
	w.b.WriteString(after)
}

// scoped writes "(kindCol = 'kind' AND idCol IN ids)".
func (w *orWriter) scoped(kindCol, idCol, kind string, ids []string) {
	ids = clean(ids)
	if len(ids) == 0 {
		return
	}
	w.sep()
	rhs, arg := queryscope.InSet(w.stmt.DB, ids)
	before, after, _ := strings.Cut(rhs, "?")
	w.b.WriteString("(" + kindCol + " = '" + kind + "' AND " + idCol + " " + before)
	w.b.AddVar(w.b, arg)
	w.b.WriteString(after + ")")
}

func (w *orWriter) close() {
	if w.terms == 0 {
		w.b.WriteString("1 = 0")
		return
	}
	w.b.WriteString(")")
}

// Dimension is the DimensionScope for the route's resource: the ids the
// subject may be shown per grouping column. nil means unbounded.
func (q *Request) Dimension() queryscope.DimensionScope {
	v := q.VisFor(q.RouteResource)
	if v == nil {
		return nil
	}
	return func(idCol string) ([]string, bool) {
		switch idCol {
		case "user_id":
			return v.Users, true
		case "team_id":
			return union(v.Teams, v.Org.Teams), true
		case "business_unit_id":
			return union(v.BUs, v.Org.BusinessUnits), true
		case "customer_id":
			return union(v.Custs, v.Org.Customers), true
		case "virtual_key_id":
			return v.Keys, true
		}
		return nil, false
	}
}
