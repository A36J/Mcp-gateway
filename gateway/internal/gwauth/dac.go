package gwauth

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/queryscope"
	"github.com/valyala/fasthttp"
)

// dacKey is where the request's DAC context lives (our own handlers read it
// with dacFrom).
const dacKey = "gw-dac"

func dacFrom(ctx *fasthttp.RequestCtx) *dac.Request {
	r, _ := ctx.UserValue(dacKey).(*dac.Request)
	return r
}

// applyDAC scopes a management request to the caller's data (decision 17,
// notes/research/09-dac-integration.md §7.2) and runs the guards for paths
// upstream doesn't scope. It reports whether the request may continue.
func (h *Handler) applyDAC(ctx *fasthttp.RequestCtx, p *Principal, method, path string) bool {
	// Under view-as, the data is the viewed user's, at their role's scopes.
	subject, role := p.User.ID, p.RoleID
	if p.ViewAs != nil {
		subject, role = p.ViewAs.ID, viewedRole(p)
	} else if p.IsLocalAdmin() {
		return true
	}
	if h.DAC == nil || h.RBAC.Unscoped(role) {
		return true
	}
	perm, _ := rbac.Lookup(method, path)
	req := &dac.Request{
		Ctx: context.Background(), Resolver: h.DAC, Subject: subject,
		Scope:         func(res string) string { return h.RBAC.Scope(role, res) },
		RouteResource: perm.Resource,
		Self:          perm.Resource == rbac.Self,
	}
	ctx.SetUserValue(dacKey, req)

	if !h.dacGuards(ctx, req, method, path) {
		return false
	}
	// Creating a team or customer re-reads the new row; a scoped creator
	// usually can't see a group it isn't in yet, so those two routes run
	// unscoped (their bodies were checked above).
	if !(method == "POST" && (path == "/api/governance/teams" || path == "/api/governance/customers")) {
		ctx.SetUserValue(schemas.BifrostContextKeyQueryScope, req.QueryScope())
	}
	if d := req.Dimension(); d != nil {
		ctx.SetUserValue(schemas.BifrostContextKeyDimensionScope, d)
	}
	return true
}

// dacGuards covers what upstream's scoped stores don't (09 §4).
func (h *Handler) dacGuards(ctx *fasthttp.RequestCtx, req *dac.Request, method, path string) bool {
	refuse := func(msg string) bool {
		sendError(ctx, fasthttp.StatusForbidden, msg)
		return false
	}
	// In-memory reads are unscoped: make them read the (scoped) database.
	ctx.QueryArgs().Del("from_memory")

	switch {
	case path == "/api/governance/budgets" || path == "/api/governance/rate-limits":
		return refuse("budgets and rate limits are listed only with all-data access; open them from the key, team or customer they belong to")
	case method == "DELETE" && (path == "/api/logs" || path == "/api/mcp-logs"):
		if req.VisFor(req.RouteResource) != nil {
			return refuse("deleting logs needs all-data access")
		}
	case path == "/api/logs/recalculate-cost":
		if req.VisFor("Logs") != nil {
			return refuse("recalculating costs needs all-data access to logs")
		}
	case (method == "POST" && path == "/api/governance/virtual-keys") || (method == "PUT" && isOneBelow(path, "/api/governance/virtual-keys/")):
		var body struct {
			TeamID         *string `json:"team_id"`
			CustomerID     *string `json:"customer_id"`
			BusinessUnitID *string `json:"business_unit_id"`
		}
		_ = json.Unmarshal(ctx.PostBody(), &body)
		if !ownerAllowed(req.VisFor("VirtualKeys"), body.TeamID, body.BusinessUnitID, body.CustomerID) {
			return refuse("you can only give keys to teams, business units and customers within your data access")
		}
	case (method == "POST" && path == "/api/governance/teams") || (method == "PUT" && isOneBelow(path, "/api/governance/teams/")):
		var body struct {
			CustomerID *string `json:"customer_id"`
		}
		_ = json.Unmarshal(ctx.PostBody(), &body)
		if !ownerAllowed(req.VisFor("Teams"), nil, nil, body.CustomerID) {
			return refuse("you can only link teams to customers within your data access")
		}
	}
	return true
}

// ownerAllowed checks a target owner against the writable sets (09 §7.4).
// nil v means all-data; an empty or absent id is always allowed.
func ownerAllowed(v *dac.Vis, team, bu, customer *string) bool {
	if v == nil {
		return true
	}
	ok := func(id *string, sets ...[]string) bool {
		if id == nil || *id == "" {
			return true
		}
		for _, s := range sets {
			if slices.Contains(s, *id) {
				return true
			}
		}
		return false
	}
	return ok(team, v.Teams, v.Org.Teams) && ok(bu, v.BUs, v.Org.BusinessUnits) && ok(customer, v.Custs)
}

// isOneBelow reports whether path is prefix + one more segment.
func isOneBelow(path, prefix string) bool {
	if len(path) <= len(prefix) || path[:len(prefix)] != prefix {
		return false
	}
	for _, c := range path[len(prefix):] {
		if c == '/' {
			return false
		}
	}
	return true
}

// visibleIDs returns the ids of one kind the request may see; nil means
// unrestricted.
func visibleIDs(req *dac.Request, resource string, pick func(v *dac.Vis) []string) []string {
	if req == nil {
		return nil
	}
	v := req.VisFor(resource)
	if v == nil {
		return nil
	}
	if ids := pick(v); ids != nil {
		return ids
	}
	return []string{}
}

var _ = store.DACAll
var _ queryscope.QueryScope
