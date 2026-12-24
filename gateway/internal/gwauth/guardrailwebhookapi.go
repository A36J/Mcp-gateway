package gwauth

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
)

// Custom (code) guardrail profiles (note 07): provider "webhook", the
// same RBAC and visibility as regex profiles. Secrets never leave the
// server: responses and audit records carry the redacted config.

const providerWebhook = "webhook"

type webhookInput struct {
	ID      uint            `json:"id"`
	Name    string          `json:"name"`
	Enabled *bool           `json:"enabled"`
	Config  *webhook.Config `json:"config"`
}

func webhookFlat(p store.GuardrailProfile) map[string]any {
	var c webhook.Config
	_ = json.Unmarshal([]byte(p.Config), &c)
	out := map[string]any{}
	raw, _ := json.Marshal(c.Redacted())
	_ = json.Unmarshal(raw, &out)
	out["id"], out["name"], out["enabled"], out["provider"] = p.ID, p.PolicyName, p.Enabled, p.ProviderName
	out["created_at"], out["updated_at"] = p.CreatedAt, p.UpdatedAt
	return out
}

func (h *Handler) webhookProfiles(ctx *fasthttp.RequestCtx) []map[string]any {
	var rows []store.GuardrailProfile
	guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("provider_name = ?", providerWebhook).Order("id").Find(&rows)
	out := []map[string]any{}
	for _, r := range rows {
		out = append(out, webhookFlat(r))
	}
	return out
}

func (h *Handler) listWebhook(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	writeJSON(ctx, fasthttp.StatusOK, h.webhookProfiles(ctx))
}

func (h *Handler) loadWebhook(ctx *fasthttp.RequestCtx, id uint) (store.GuardrailProfile, bool) {
	var row store.GuardrailProfile
	if id == 0 || guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("id = ? AND provider_name = ?", id, providerWebhook).Take(&row).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "custom guardrail profile not found")
		return row, false
	}
	return row, true
}

// apply validates the input into row; prev is the stored config (nil on
// create), whose secrets a redacted value keeps.
func (in *webhookInput) apply(ctx *fasthttp.RequestCtx, row *store.GuardrailProfile, prev *webhook.Config) bool {
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case in.Name == "":
		validationError(ctx, "name", "is required")
		return false
	case in.Enabled == nil:
		validationError(ctx, "enabled", "is required")
		return false
	case in.Config == nil:
		validationError(ctx, "config", "is required")
		return false
	}
	// Validate the input as sent (a literal URL is checked before it is
	// sealed), then keep redacted secrets and seal literals.
	if err := in.Config.Normalize(); err != nil {
		validationError(ctx, "config", err.Error())
		return false
	}
	if err := in.Config.Seal(prev); err != nil {
		validationError(ctx, "config", err.Error())
		return false
	}
	b, _ := json.Marshal(in.Config)
	row.ProviderName, row.PolicyName, row.Enabled, row.Config, row.UpdatedAt = providerWebhook, in.Name, *in.Enabled, string(b), time.Now().UTC()
	return true
}

func (h *Handler) saveWebhook(ctx *fasthttp.RequestCtx, row *store.GuardrailProfile) bool {
	if err := h.db().Save(row).Error; err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			validationError(ctx, "name", "a custom guardrail profile with this name exists")
			return false
		}
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the profile")
		return false
	}
	h.reloadGuardrails()
	return true
}

func (h *Handler) createWebhook(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in webhookInput
	if !readJSON(ctx, &in) {
		return
	}
	row := store.GuardrailProfile{CreatedAt: time.Now().UTC()}
	if p != nil && !p.IsLocalAdmin() {
		row.CreatedBy = &p.User.ID
	}
	if !in.apply(ctx, &row, nil) || !h.saveWebhook(ctx, &row) {
		return
	}
	v := webhookFlat(row)
	lib.RecordAuditChange(ctx, "guardrail_config.created", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, nil, v)
	writeJSON(ctx, fasthttp.StatusCreated, v)
}

func (h *Handler) updateWebhook(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in webhookInput
	if !readJSON(ctx, &in) {
		return
	}
	row, ok := h.loadWebhook(ctx, in.ID)
	if !ok {
		return
	}
	var prev webhook.Config
	_ = json.Unmarshal([]byte(row.Config), &prev)
	before := webhookFlat(row)
	if !in.apply(ctx, &row, &prev) || !h.saveWebhook(ctx, &row) {
		return
	}
	v := webhookFlat(row)
	lib.RecordAuditChange(ctx, "guardrail_config.updated", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, before, v)
	writeJSON(ctx, fasthttp.StatusOK, v)
}

func (h *Handler) deleteWebhook(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in struct {
		ID uint `json:"id"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	row, ok := h.loadWebhook(ctx, in.ID)
	if !ok {
		return
	}
	if !h.deleteProfileRow(ctx, row.ID) {
		return
	}
	lib.RecordAuditChange(ctx, "guardrail_config.deleted", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, webhookFlat(row), nil)
	ctx.SetStatusCode(fasthttp.StatusNoContent)
}

// testWebhook sends a sample conversation to a profile (stored, by id, or
// the config in the body) and returns the parsed verdict, or why the call
// failed.
func (h *Handler) testWebhook(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in struct {
		ID     uint            `json:"id"`
		Config *webhook.Config `json:"config"`
		Phase  string          `json:"phase"`
		Text   string          `json:"text"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	var cfg webhook.Config
	var prev *webhook.Config
	if in.ID != 0 {
		row, ok := h.loadWebhook(ctx, in.ID)
		if !ok {
			return
		}
		var stored webhook.Config
		_ = json.Unmarshal([]byte(row.Config), &stored)
		cfg, prev = stored, &stored
	}
	if in.Config != nil {
		cfg = *in.Config
		if err := cfg.Normalize(); err != nil {
			validationError(ctx, "config", err.Error())
			return
		}
		if err := cfg.Seal(prev); err != nil {
			validationError(ctx, "config", err.Error())
			return
		}
	} else if err := cfg.Normalize(); err != nil {
		validationError(ctx, "config", err.Error())
		return
	}
	params, err := cfg.ResolvedParams()
	if err != nil {
		validationError(ctx, "config", err.Error())
		return
	}
	phase := in.Phase
	if phase == "" {
		phase = "input"
	}
	text := in.Text
	slots := map[string]gv1.Slot{"m0.p0": {Get: func() string { return text }, Set: func(s string) { text = s }}}
	p := &gv1.Payload{Version: gv1.Version, Phase: phase, RequestID: "test-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		Profile: gv1.ProfileRef{ID: in.ID, Params: params}, Mode: "enforce", Headers: map[string]string{},
		Identity: gv1.Identity{TeamIDs: []string{}, BusinessUnitIDs: []string{}},
		LLM: &gv1.LLM{Provider: "test", Model: "test", RequestType: "chat_completion", Params: map[string]any{}, System: []gv1.Part{}, Tools: []gv1.Tool{},
			Messages: []gv1.Message{{Index: 0, Role: "user", Parts: []gv1.Part{{Path: "m0.p0", Type: "text", Text: &in.Text}}}}}}
	v, took, err := webhook.NewClient().Call(context.Background(), &cfg, p, slots)
	if err != nil {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"ok": false, "error": err.Error(), "latency_ms": took.Milliseconds()})
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"ok": true, "verdict": v, "latency_ms": took.Milliseconds()})
}

func (h *Handler) webhookSchema(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	ctx.SetContentType("application/schema+json")
	ctx.SetBody(gv1.Schema)
}
