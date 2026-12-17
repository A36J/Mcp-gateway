package gwauth

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/valyala/fasthttp"
)

// revealAfterUpstream adds a log's reversible redaction mapping to
// upstream's log-detail response (note 05 §4.3): only for callers with
// Logs:Reveal, only when upstream served the log (so DAC already allowed
// it), never cached, and every reveal is audited at high severity.
func (h *Handler) revealAfterUpstream(ctx *fasthttp.RequestCtx, p *Principal, method, path string) {
	if method != "GET" || ctx.Response.StatusCode() != fasthttp.StatusOK || p == nil {
		return
	}
	id, ok := strings.CutPrefix(path, "/api/logs/")
	if !ok || id == "" || strings.Contains(id, "/") {
		return
	}
	db := logsDB.Load()
	if db == nil {
		return
	}
	if p.ViewAs != nil || !(p.IsLocalAdmin() || h.RBAC.Allowed(p.RoleID, rbac.Permission{Resource: "Logs", Operation: store.OpReveal})) {
		return
	}
	var stored string
	if db.Table("logs").Select("redaction_mapping").Where("id = ?", id).Scan(&stored).Error != nil || stored == "" {
		return
	}
	m, err := guardrails.DecodeMapping(stored)
	if err != nil {
		if h.Logger != nil {
			h.Logger.Error("gateway: redaction mapping of log %s can't be read: %v", id, err)
		}
		return
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(ctx.Response.Body(), &body) != nil {
		return
	}
	raw, _ := json.Marshal(m)
	body["redaction_mapping"] = raw
	out, err := json.Marshal(body)
	if err != nil {
		return
	}
	ctx.Response.SetBody(out)
	ctx.Response.Header.Set("Cache-Control", "no-store")
	if h.Audit != nil && h.Audit.Enabled() {
		e := h.baseEvent(ctx, p, method, path, time.Now())
		e.EventName, e.Action, e.Severity, e.Outcome = "log.redaction_revealed", "reveal", "high", "success"
		e.TargetType, e.TargetID = "log", id
		h.recordEvent(&e)
	}
}
