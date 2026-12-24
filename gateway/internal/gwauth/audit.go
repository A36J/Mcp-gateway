package gwauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/valyala/fasthttp"
)

// The audit collector (01 §8.1): every management write is recorded, as
// one event per entity change a handler reported (upstream's
// RecordAuditChange, and ours), or one event derived from the route. Reads
// are recorded when they disclose secrets or export data, or always with
// include_reads.

const escalationKey = "gw-audit-escalation"

// resourceEvent names derived events by RBAC resource.
var resourceEvent = map[string]string{
	"VirtualKeys": "virtual_key", "Teams": "team", "Customers": "customer", "BusinessUnits": "business_unit",
	"ModelProvider": "provider", "Users": "user", "RBAC": "role", "UserProvisioning": "identity_provider",
	"Settings": "config", "MCPGateway": "mcp_client", "Plugins": "plugin", "GuardrailRules": "guardrail",
	"GuardrailsConfig": "guardrail", "AuditLogs": "audit_log", "APIKeys": "api_key", "Logs": "logs",
	"MCPLogs": "mcp_logs", "Governance": "governance", rbac.Self: "session",
}

// highSeverity marks admin actions with a large blast radius.
func highSeverity(name string) bool {
	for _, p := range []string{"role.", "user.role", "identity_provider.", "api_key.", "rbac.", "view_as.", "audit.", "auth_config."} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

func authMethod(p *Principal) string {
	switch p.Kind {
	case CredAPIKey:
		return "api_key"
	case CredIDPToken:
		return "idp_token"
	case CredLocalAdmin:
		return "password"
	}
	return "sso_session"
}

// sessionMethod is the auth method of a dashboard session: the break-glass
// admin's has no identity provider.
func sessionMethod(sess *store.Session) string {
	if sess == nil || sess.ProviderID == nil || *sess.ProviderID == "" {
		return "password"
	}
	return "sso_session"
}

// recordEvent stores an event; a failure is logged, never silent.
func (h *Handler) recordEvent(e *store.AuditEvent) {
	if err := h.Audit.Record(context.Background(), e); err != nil && h.Logger != nil {
		h.Logger.Error("gateway: audit event %s was not recorded: %v", e.EventName, err)
	}
}

// recordAccountChange records what a sign-in changed about an account
// (user created, role set or removed by the identity provider's claims).
func (h *Handler) recordAccountChange(_ context.Context, c accounts.AccountChange) {
	if !h.Audit.Enabled() {
		return
	}
	base := func(name, action string) store.AuditEvent {
		e := *audit.System("identity_provider", name, action)
		e.InitiatorID, e.InitiatorName = "system:idp:"+c.ProviderID, "identity provider mapping"
		e.TargetType, e.TargetID, e.TargetName = "user", c.UserID, c.Email
		return e
	}
	if c.Created {
		e := base("user.created", "create")
		h.recordEvent(&e)
	}
	if c.RoleBefore != c.RoleAfter {
		name := "user.role_assigned"
		if c.RoleAfter == 0 {
			name = "user.role_removed"
		}
		e := base(name, "update")
		e.Severity = "high"
		role := func(id uint) any {
			if id == 0 {
				return nil
			}
			return id
		}
		before, _ := json.Marshal(map[string]any{"role_id": role(c.RoleBefore)})
		after, _ := json.Marshal(map[string]any{"role_id": role(c.RoleAfter)})
		cs, _ := json.Marshal(audit.Diff(before, after))
		e.Changes = string(cs)
		h.recordEvent(&e)
	}
}

func hashSession(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("gateway-audit-session:" + id))
	return hex.EncodeToString(sum[:16])
}

// sensitiveRead reports reads that disclose secrets or export data.
func sensitiveRead(path string) bool {
	return strings.HasSuffix(path, "/export") || strings.Contains(path, "/download") ||
		strings.Contains(path, "/reveal") || strings.Contains(path, "/copy")
}

const requestIDKey = "gw-request-id"

// requestID is the request's X-Request-ID: the caller's (up to 128
// characters) or a generated one, the same for every event of a request.
func requestID(ctx *fasthttp.RequestCtx) string {
	if id, ok := ctx.UserValue(requestIDKey).(string); ok {
		return id
	}
	id := string(ctx.Request.Header.Peek("X-Request-ID"))
	if id == "" || len(id) > 128 {
		id = uuid.NewString()
	}
	ctx.SetUserValue(requestIDKey, id)
	return id
}

// baseEvent fills the request and initiator fields.
func (h *Handler) baseEvent(ctx *fasthttp.RequestCtx, p *Principal, method, path string, start time.Time) store.AuditEvent {
	e := store.AuditEvent{
		RequestMethod: method, RequestPath: path, RequestIP: ctx.RemoteIP().String(),
		UserAgent: string(ctx.UserAgent()), RequestID: requestID(ctx),
		Duration: time.Since(start).Milliseconds(),
	}
	if p != nil {
		e.InitiatorID, e.InitiatorType = p.User.ID, "user"
		e.InitiatorName = firstNonEmpty(p.User.Name, p.User.Email)
		e.InitiatorHost = e.RequestIP
		e.AuthMethod, e.SessionID = authMethod(p), hashSession(p.SessionID)
		e.OnBehalfOfID = p.User.ID
		if p.ViewAs != nil {
			tags, _ := json.Marshal([]string{"view_as:" + p.ViewAs.ID})
			e.Tags = string(tags)
		}
		if h.DAC != nil {
			o := h.DAC.Org(context.Background(), p.User.ID)
			if len(o.Teams) > 0 {
				b, _ := json.Marshal(o.Teams)
				e.InitiatorTeamIDs = string(b)
			}
			if len(o.BusinessUnits) > 0 {
				b, _ := json.Marshal(o.BusinessUnits)
				e.InitiatorBusinessUnitIDs = string(b)
			}
		}
	} else if scope := ctx.UserValue(schemas.BifrostContextKeyTempTokenScope); scope != nil {
		// A scoped temp token: no user, only what it was issued for.
		resource := fmt.Sprint(ctx.UserValue(schemas.BifrostContextKeyTempTokenResourceID))
		e.InitiatorID, e.InitiatorType = "temp_token:"+fmt.Sprint(scope)+":"+resource, "temp_token"
		e.InitiatorName = "temp token (" + fmt.Sprint(scope) + ")"
		e.InitiatorHost = e.RequestIP
	}
	return e
}

func outcomeOf(status int) string {
	if status < 400 {
		return "success"
	}
	return "failure"
}

func actionOf(eventName, method, path string) string {
	verb := eventName[strings.LastIndex(eventName, ".")+1:]
	switch {
	case strings.HasSuffix(verb, "created") || strings.HasSuffix(verb, "added") || strings.HasSuffix(verb, "attached"):
		return "create"
	case strings.HasSuffix(verb, "deleted") || strings.HasSuffix(verb, "removed") || strings.HasSuffix(verb, "revoked") || strings.HasSuffix(verb, "detached"):
		return "delete"
	case strings.HasSuffix(verb, "exported"):
		return "export"
	case strings.HasSuffix(verb, "viewed"):
		return "read"
	case method == "GET" || method == "HEAD":
		return "read"
	}
	return "update"
}

// auditRequest records an authenticated management request after it ran.
func (h *Handler) auditRequest(ctx *fasthttp.RequestCtx, p *Principal, method, path string, start time.Time) {
	if !h.Audit.Enabled() || ctx.UserValue(reportedKey) != nil {
		return
	}
	status := ctx.Response.StatusCode()
	changes, _ := ctx.UserValue(configstore.AuditChangesUserValueKey).([]configstore.AuditChange)
	var live []configstore.AuditChange
	for _, c := range changes {
		if !c.Discarded {
			live = append(live, c)
		}
	}
	perm, _ := rbac.Lookup(method, path)
	// Query-style POSTs the route table classes as View (searches,
	// previews, the WebSocket ticket) change nothing: they count as reads.
	read := method == "GET" || method == "HEAD" || method == "OPTIONS" || perm.Operation == "View"
	esc, _ := ctx.UserValue(escalationKey).(string)
	if len(live) == 0 && read && !h.Audit.Cfg.IncludeReads && !sensitiveRead(path) && esc == "" {
		return
	}
	base := h.baseEvent(ctx, p, method, path, start)
	base.Outcome = outcomeOf(status)
	if status >= 400 {
		base.ReasonCode = "http_" + itoa(status)
		base.ReasonMessage = errorMessage(ctx.Response.Body())
	}
	record := func(e store.AuditEvent) {
		if highSeverity(e.EventName) {
			e.Severity = "high"
		}
		h.recordEvent(&e)
	}
	if len(live) > 0 {
		for _, c := range live {
			e := base
			e.EventName, e.TargetType, e.TargetID, e.TargetName = c.EventName, c.TargetType, c.TargetID, c.TargetName
			e.Action = actionOf(c.EventName, method, path)
			if c.Before != nil || c.After != nil {
				cs, _ := json.Marshal(audit.Diff(c.Before, c.After))
				e.Changes = string(cs)
			}
			record(e)
		}
		return
	}
	// Derived from the route.
	res := resourceEvent[perm.Resource]
	if res == "" {
		res = snake(perm.Resource)
	}
	if res == "" {
		res = "request"
	}
	verb := map[string]string{"POST": "created", "PUT": "updated", "PATCH": "updated", "DELETE": "deleted"}[method]
	switch {
	case strings.HasSuffix(path, "/export"):
		verb = "exported"
	case read && verb != "":
		verb = "queried" // a query-style POST, with include_reads
	case read:
		verb = "viewed"
	}
	e := base
	e.EventName = res + "." + verb
	if esc != "" {
		e.EventName, e.Severity = esc+".refused", "high"
		e.ReasonType = "privilege_escalation"
	}
	e.TargetType = res
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if last := segs[len(segs)-1]; len(segs) > 3 && !strings.Contains(last, "-") || looksLikeID(last) {
		e.TargetID = last
	}
	e.Action = actionOf(e.EventName, method, path)
	if perm.Operation == "View" && !read {
		e.Action = "read"
	}
	record(e)
}

func looksLikeID(s string) bool {
	if len(s) < 8 {
		return false
	}
	digits := 0
	for _, r := range s {
		if unicode.IsDigit(r) {
			digits++
		}
	}
	return digits > 0
}

func errorMessage(body []byte) string {
	var b struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(body, &b) != nil {
		return ""
	}
	switch v := b.Error.(type) {
	case string:
		return v
	case map[string]any:
		if m, ok := v["message"].(string); ok {
			return m
		}
	}
	return ""
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// recordAuth records a sign-in or sign-out (01 §3.6).
func (h *Handler) recordAuth(ctx *fasthttp.RequestCtx, name string, user *store.User, outcome, reason string, method string) {
	if !h.Audit.Enabled() {
		return
	}
	e := h.baseEvent(ctx, nil, string(ctx.Method()), string(ctx.Request.URI().PathOriginal()), time.Now())
	e.EventName, e.Action, e.Outcome, e.AuthMethod = name, "authenticate", outcome, method
	e.ReasonMessage = reason
	e.TargetType = "session"
	if user != nil {
		e.InitiatorID, e.InitiatorType, e.InitiatorName = user.ID, "user", firstNonEmpty(user.Name, user.Email)
		e.InitiatorHost = e.RequestIP
		e.TargetID = user.ID
	} else {
		e.InitiatorType = "anonymous"
	}
	h.recordEvent(&e)
}

// userBySubject finds the account behind a refused sign-in, if any.
func (h *Handler) userBySubject(providerID, subject string) *store.User {
	u, ok := h.Accounts.UserByIdentity(context.Background(), providerID, subject)
	if !ok {
		return nil
	}
	return u
}
