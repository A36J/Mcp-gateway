package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// The guardrail API (research note 05 §2.4, §3.5). Rules and
// profiles are a shared library: unowned rows are visible to everyone with
// View, owned rows follow the caller's GuardrailsConfig scope (§6).
// Enforcement always runs every enabled rule.

func (h *Handler) guardrailRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	if h.Guardrails == nil {
		return nil
	}
	return []gwRoute{
		r("GET", "/api/guardrails/rules", h.listRules2),
		r("POST", "/api/guardrails/rules", h.createRule),
		r("POST", "/api/guardrails/rules/test", h.testRule),
		r("GET", "/api/guardrails/rules/{}", h.getRule),
		r("PUT", "/api/guardrails/rules/{}", h.updateRule),
		r("DELETE", "/api/guardrails/rules/{}", h.deleteRule),
		r("GET", "/api/guardrails", h.listProvidersGR),
		r("GET", "/api/guardrails/regex", h.listRegex),
		r("POST", "/api/guardrails/regex", h.createRegex),
		r("PUT", "/api/guardrails/regex", h.updateRegex),
		r("DELETE", "/api/guardrails/regex", h.deleteRegex),
		r("POST", "/api/guardrails/regex/test", h.testRegex),
		r("GET", "/api/guardrails/regex/catalogue", h.regexCatalogue),
		r("GET", "/api/guardrails/webhook", h.listWebhook),
		r("POST", "/api/guardrails/webhook", h.createWebhook),
		r("PUT", "/api/guardrails/webhook", h.updateWebhook),
		r("DELETE", "/api/guardrails/webhook", h.deleteWebhook),
		r("POST", "/api/guardrails/webhook/test", h.testWebhook),
		r("GET", "/api/guardrails/webhook/schema", h.webhookSchema),
	}
}

func validationError(ctx *fasthttp.RequestCtx, field, msg string) {
	writeJSON(ctx, fasthttp.StatusBadRequest, map[string]any{
		"is_bifrost_error": false, "status_code": 400,
		"error": map[string]string{"type": "validation_error", "field": field, "message": msg},
	})
}

func guardErr(ctx *fasthttp.RequestCtx, err error) {
	var fe *guardrails.FieldError
	if errors.As(err, &fe) {
		validationError(ctx, fe.Field, fe.Message)
		return
	}
	validationError(ctx, "", err.Error())
}

// guardVisible scopes a guardrail query: unowned rows, and rows created by
// users the caller can see.
func guardVisible(ctx *fasthttp.RequestCtx, q *gorm.DB) *gorm.DB {
	ids := visibleIDs(dacFrom(ctx), "GuardrailsConfig", func(v *dac.Vis) []string { return v.Users })
	if ids == nil {
		return q
	}
	if len(ids) == 0 {
		return q.Where("created_by IS NULL")
	}
	return q.Where("created_by IS NULL OR created_by IN ?", ids)
}

func (h *Handler) reloadGuardrails() {
	if err := h.Guardrails.Reload(context.Background()); err != nil && h.Logger != nil {
		h.Logger.Error("gateway: reloading guardrails: %v", err)
	}
}

// ruleProfiles lists a rule's profiles in order, as "<provider>:<id>".
func (h *Handler) ruleProfiles(id uint) []string {
	var links []struct {
		ProfileID    uint
		ProviderName string
	}
	h.db().Table("gw_guardrail_rule_profiles AS l").Joins("JOIN gw_guardrail_profiles AS p ON p.id = l.profile_id").
		Where("l.rule_id = ?", id).Order("l.position").Select("l.profile_id, p.provider_name").Scan(&links)
	out := []string{}
	for _, l := range links {
		out = append(out, l.ProviderName+":"+strconv.Itoa(int(l.ProfileID)))
	}
	return out
}

// profileExistsFor reports whether a profile the caller can see exists:
// a rule may only name visible profiles.
func (h *Handler) profileExistsFor(ctx *fasthttp.RequestCtx) func(provider string, id uint) bool {
	return func(provider string, id uint) bool {
		var n int64
		guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("id = ? AND provider_name = ?", id, provider).Count(&n)
		return n > 0
	}
}

func (h *Handler) listRules2(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	args := ctx.QueryArgs()
	q := guardVisible(ctx, h.db().Model(&store.GuardrailRule{}))
	if s := strings.TrimSpace(string(args.Peek("search"))); s != "" {
		q = q.Where("LOWER(name) LIKE ?", "%"+strings.ToLower(s)+"%")
	}
	if t := string(args.Peek("target")); t != "" {
		q = q.Where("target = ?", t)
	}
	if e := string(args.Peek("enabled")); e == "true" || e == "false" {
		q = q.Where("enabled = ?", e == "true")
	}
	var count int64
	q.Count(&count)
	limit, _ := strconv.Atoi(string(args.Peek("limit")))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset, _ := strconv.Atoi(string(args.Peek("offset")))
	var rows []store.GuardrailRule
	q.Order("id").Offset(max(offset, 0)).Limit(limit).Find(&rows)
	out := []guardrails.Rule{}
	for _, r := range rows {
		out = append(out, guardrails.FromRow(r, h.ruleProfiles(r.ID)))
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"count": count, "limit": limit, "offset": max(offset, 0), "rules": out})
}

func (h *Handler) loadRule(ctx *fasthttp.RequestCtx, raw string) (store.GuardrailRule, bool) {
	var row store.GuardrailRule
	id, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || guardVisible(ctx, h.db().Model(&store.GuardrailRule{})).Where("id = ?", id).Take(&row).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "guardrail rule not found")
		return row, false
	}
	return row, true
}

func (h *Handler) getRule(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if row, ok := h.loadRule(ctx, params[0]); ok {
		writeJSON(ctx, fasthttp.StatusOK, guardrails.FromRow(row, h.ruleProfiles(row.ID)))
	}
}

// saveRule validates and stores a rule and its ordered profiles.
func (h *Handler) saveRule(ctx *fasthttp.RequestCtx, row *store.GuardrailRule, in guardrails.Rule) bool {
	ids, err := in.Validate(h.profileExistsFor(ctx))
	if err != nil {
		guardErr(ctx, err)
		return false
	}
	in.ToRow(row)
	row.UpdatedAt = time.Now().UTC()
	err = h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(row).Error; err != nil {
			return err
		}
		if err := tx.Where("rule_id = ?", row.ID).Delete(&store.GuardrailRuleProfile{}).Error; err != nil {
			return err
		}
		for i, id := range ids {
			if err := tx.Create(&store.GuardrailRuleProfile{RuleID: row.ID, ProfileID: id, Position: i}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			validationError(ctx, "name", "a rule with this name exists")
			return false
		}
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the rule")
		return false
	}
	h.reloadGuardrails()
	return true
}

func (h *Handler) createRule(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in guardrails.Rule
	if !readJSON(ctx, &in) {
		return
	}
	row := store.GuardrailRule{CreatedAt: time.Now().UTC()}
	if p != nil && !p.IsLocalAdmin() {
		row.CreatedBy = &p.User.ID
	}
	if !h.saveRule(ctx, &row, in) {
		return
	}
	v := guardrails.FromRow(row, h.ruleProfiles(row.ID))
	lib.RecordAuditChange(ctx, "guardrail_rule.created", "guardrail", strconv.Itoa(int(row.ID)), row.Name, nil, v)
	writeJSON(ctx, fasthttp.StatusCreated, v)
}

func (h *Handler) updateRule(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadRule(ctx, params[0])
	if !ok {
		return
	}
	before := guardrails.FromRow(row, h.ruleProfiles(row.ID))
	var in guardrails.Rule
	if !readJSON(ctx, &in) {
		return
	}
	if !h.saveRule(ctx, &row, in) {
		return
	}
	after := guardrails.FromRow(row, h.ruleProfiles(row.ID))
	name := "guardrail_rule.updated"
	if onlyEnabledChanged(before, after) {
		name = map[bool]string{true: "guardrail_rule.enabled", false: "guardrail_rule.disabled"}[*after.Enabled]
	}
	lib.RecordAuditChange(ctx, name, "guardrail", params[0], row.Name, before, after)
	writeJSON(ctx, fasthttp.StatusOK, after)
}

func onlyEnabledChanged(a, b guardrails.Rule) bool {
	if *a.Enabled == *b.Enabled {
		return false
	}
	a.Enabled, a.UpdatedAt, b.UpdatedAt = b.Enabled, "", ""
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (h *Handler) deleteRule(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadRule(ctx, params[0])
	if !ok {
		return
	}
	before := guardrails.FromRow(row, h.ruleProfiles(row.ID))
	if err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("rule_id = ?", row.ID).Delete(&store.GuardrailRuleProfile{}).Error; err != nil {
			return err
		}
		return tx.Delete(&store.GuardrailRule{}, "id = ?", row.ID).Error
	}); err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not delete the rule")
		return
	}
	h.reloadGuardrails()
	lib.RecordAuditChange(ctx, "guardrail_rule.deleted", "guardrail", params[0], row.Name, before, nil)
	ctx.SetStatusCode(fasthttp.StatusNoContent)
}

// profileFlat is a regex profile as list and get responses show it: the
// config flattened next to id, name and enabled.
func profileFlat(p store.GuardrailProfile) map[string]any {
	out := map[string]any{}
	_ = json.Unmarshal([]byte(p.Config), &out)
	out["id"], out["name"], out["enabled"], out["provider"] = p.ID, p.PolicyName, p.Enabled, p.ProviderName
	out["created_at"], out["updated_at"] = p.CreatedAt, p.UpdatedAt
	return out
}

func (h *Handler) regexProfiles(ctx *fasthttp.RequestCtx) []map[string]any {
	var rows []store.GuardrailProfile
	guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("provider_name = ?", "regex").Order("id").Find(&rows)
	out := []map[string]any{}
	for _, r := range rows {
		out = append(out, profileFlat(r))
	}
	return out
}

func (h *Handler) listProvidersGR(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	writeJSON(ctx, fasthttp.StatusOK, []map[string]any{
		{"name": guardrails.ProviderRegex, "configs": h.regexProfiles(ctx)},
		{"name": guardrails.ProviderWebhook, "configs": h.webhookProfiles(ctx)},
	})
}

func (h *Handler) listRegex(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	writeJSON(ctx, fasthttp.StatusOK, h.regexProfiles(ctx))
}

type regexInput struct {
	ID      uint          `json:"id"`
	Name    string        `json:"name"`
	Enabled *bool         `json:"enabled"`
	Config  *regex.Config `json:"config"`
}

func (in *regexInput) apply(ctx *fasthttp.RequestCtx, row *store.GuardrailProfile) bool {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		validationError(ctx, "name", "is required")
		return false
	}
	if in.Enabled == nil {
		validationError(ctx, "enabled", "is required")
		return false
	}
	if in.Config == nil {
		validationError(ctx, "config", "is required")
		return false
	}
	if err := in.Config.Normalize(); err != nil {
		validationError(ctx, "config", err.Error())
		return false
	}
	b, _ := json.Marshal(in.Config)
	row.ProviderName, row.PolicyName, row.Enabled, row.Config, row.UpdatedAt = "regex", in.Name, *in.Enabled, string(b), time.Now().UTC()
	return true
}

func (h *Handler) saveRegex(ctx *fasthttp.RequestCtx, row *store.GuardrailProfile) bool {
	if err := h.db().Save(row).Error; err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			validationError(ctx, "name", "a regex profile with this name exists")
			return false
		}
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the profile")
		return false
	}
	h.reloadGuardrails()
	return true
}

func (h *Handler) createRegex(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in regexInput
	if !readJSON(ctx, &in) {
		return
	}
	row := store.GuardrailProfile{CreatedAt: time.Now().UTC()}
	if p != nil && !p.IsLocalAdmin() {
		row.CreatedBy = &p.User.ID
	}
	if !in.apply(ctx, &row) || !h.saveRegex(ctx, &row) {
		return
	}
	v := profileFlat(row)
	lib.RecordAuditChange(ctx, "guardrail_config.created", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, nil, v)
	writeJSON(ctx, fasthttp.StatusCreated, v)
}

func (h *Handler) loadRegex(ctx *fasthttp.RequestCtx, id uint) (store.GuardrailProfile, bool) {
	var row store.GuardrailProfile
	if id == 0 || guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("id = ? AND provider_name = ?", id, "regex").Take(&row).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "regex profile not found")
		return row, false
	}
	return row, true
}

func (h *Handler) updateRegex(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in regexInput
	if !readJSON(ctx, &in) {
		return
	}
	row, ok := h.loadRegex(ctx, in.ID)
	if !ok {
		return
	}
	before := profileFlat(row)
	if !in.apply(ctx, &row) || !h.saveRegex(ctx, &row) {
		return
	}
	v := profileFlat(row)
	lib.RecordAuditChange(ctx, "guardrail_config.updated", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, before, v)
	writeJSON(ctx, fasthttp.StatusOK, v)
}

func (h *Handler) deleteRegex(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in struct {
		ID uint `json:"id"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	row, ok := h.loadRegex(ctx, in.ID)
	if !ok {
		return
	}
	if !h.deleteProfileRow(ctx, row.ID) {
		return
	}
	lib.RecordAuditChange(ctx, "guardrail_config.deleted", "guardrail", strconv.Itoa(int(row.ID)), row.PolicyName, profileFlat(row), nil)
	ctx.SetStatusCode(fasthttp.StatusNoContent)
}

type detectionView struct {
	EntityType string `json:"entity_type"`
	Start      int    `json:"start"`
	End        int    `json:"end"`
	Action     string `json:"action"`
}

func scanText(cfgs []regex.Config, text string, chained bool) ([]detectionView, string, string) {
	out := []detectionView{}
	working := text
	verdict := ""
	counter := map[string]int{}
	var all []regex.Span
	for _, c := range cfgs {
		eng, err := regex.Compile(c)
		if err != nil {
			continue
		}
		subject := text
		if chained {
			subject = working
		}
		spans := eng.Scan(subject)
		for _, s := range spans {
			out = append(out, detectionView{EntityType: s.EntityType, Start: s.Start, End: s.End, Action: s.Action})
		}
		if v := regex.Verdict(spans); v == regex.ActionBlock || (v == regex.ActionRedact && verdict != regex.ActionBlock) || (verdict == "" && v != "") {
			verdict = v
		}
		if chained {
			working = regex.Redact(subject, spans, []string{regex.ModeRuntime, regex.ModeReversible, regex.ModeLogsOnly}, counter).Text
		} else {
			all = append(all, spans...)
		}
	}
	if !chained {
		// Independent profiles all see the original; their redactions
		// apply together, as at runtime.
		working = regex.Redact(text, regex.Merge(all), []string{regex.ModeRuntime, regex.ModeReversible, regex.ModeLogsOnly}, counter).Text
	}
	return out, working, verdict
}

// testRegex runs a profile configuration over a sample text. The response
// carries positions and entity types, not the matched text.
func (h *Handler) testRegex(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var in struct {
		Config regex.Config `json:"config"`
		Text   string       `json:"text"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	if err := in.Config.Normalize(); err != nil {
		validationError(ctx, "config", err.Error())
		return
	}
	dets, redacted, _ := scanText([]regex.Config{in.Config}, in.Text, false)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"detections": dets, "redacted_text": redacted})
}

// testRule evaluates a rule against sample metadata and text.
func (h *Handler) testRule(ctx *fasthttp.RequestCtx, pr *Principal, _ []string) {
	var in struct {
		Rule   guardrails.Rule `json:"rule"`
		Sample struct {
			Target   string         `json:"target"`
			Phase    string         `json:"phase"`
			Metadata map[string]any `json:"metadata"`
			Text     string         `json:"text"`
		} `json:"sample"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	ids, err := in.Rule.Validate(h.profileExistsFor(ctx))
	if err != nil {
		guardErr(ctx, err)
		return
	}
	prg, _ := guardrails.CompileCEL(in.Rule.Target, in.Rule.CELExpression)
	matched, evalErr := guardrails.Matches(prg, guardrails.Vars(in.Rule.Target, in.Sample.Metadata))
	res := map[string]any{"matched": matched, "celResult": matched, "verdict": "pass", "detections": []detectionView{}}
	if evalErr != nil {
		res["celError"] = evalErr.Error()
	}
	if matched {
		// A custom profile's service is called with its real secrets: that
		// takes the right to write rules, not only to view them.
		mayCall := h.can(pr, "GuardrailRules", "Create") || h.can(pr, "GuardrailRules", "Update")
		h.runRuleTest(ctx, in.Rule, ids, in.Sample.Phase, in.Sample.Text, mayCall, res)
	}
	writeJSON(ctx, fasthttp.StatusOK, res)
}

// runRuleTest runs a rule's profiles over a sample text: the regex ones
// for their findings, then the whole rule (custom profiles included) as a
// request would.
func (h *Handler) runRuleTest(ctx *fasthttp.RequestCtx, rule guardrails.Rule, ids []uint, phase, text string, mayCall bool, res map[string]any) {
	var cfgs []regex.Config
	cr := &guardrails.CompiledRule{}
	rule.SamplingRate = nil // a test always runs
	custom := false
	for _, id := range ids {
		var p store.GuardrailProfile
		if guardVisible(ctx, h.db().Model(&store.GuardrailProfile{})).Where("id = ?", id).Take(&p).Error != nil || !p.Enabled {
			continue
		}
		cp, err := guardrails.CompileProfile(p)
		if err != nil {
			continue
		}
		cp.Sampling = 100
		cr.Profiles = append(cr.Profiles, cp)
		custom = custom || cp.Webhook != nil
		var c regex.Config
		if cp.Webhook == nil && json.Unmarshal([]byte(p.Config), &c) == nil {
			cfgs = append(cfgs, c)
		}
	}
	dets, redacted, verdict := scanText(cfgs, text, rule.ProfileExecutionMode == "chained")
	res["detections"] = dets
	if verdict != "" {
		res["verdict"] = map[string]string{regex.ActionBlock: "block", regex.ActionRedact: "redact", regex.ActionDetect: "detect"}[verdict]
	}
	if verdict == regex.ActionRedact {
		res["redacted"] = redacted
	}
	if !custom || verdict == regex.ActionBlock {
		return
	}
	if !mayCall {
		res["error"] = "custom guardrails were not run: that needs permission to create or edit rules"
		return
	}
	rate := 100
	rule.SamplingRate = &rate
	rule.ToRow(&cr.Row)
	cr.Row.ID, cr.Row.OutputMode = rule.ID, "enforce"
	out := guardrails.TestRule(context.Background(), webhook.NewClient(), cr, phase, &text)
	views := dets
	action := ""
	for _, d := range out.Detections {
		if d.GuardrailProvider != guardrails.ProviderWebhook {
			continue
		}
		if len(d.Assessments) == 1 && d.Assessments[0] == "GUARDRAIL_UNAVAILABLE" {
			res["error"] = fmt.Sprintf("%s: %s", d.GuardrailName, d.Reason)
			continue
		}
		action = d.Action
		for _, t := range d.Assessments {
			views = append(views, detectionView{EntityType: t, Action: d.Action})
		}
	}
	res["detections"] = views
	switch {
	case out.Blocked:
		res["verdict"], res["reason"] = "block", out.Message
		delete(res, "redacted")
	case out.Rewritten:
		res["verdict"], res["redacted"] = "redact", text
	case verdict == "" && action != "":
		res["verdict"] = "detect"
	}
}

func (h *Handler) regexCatalogue(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	out := []map[string]any{}
	for _, c := range regex.AllCatalogue() {
		hb := c.StreamingHoldbackChars
		if hb == 0 {
			hb = 64
		}
		out = append(out, map[string]any{"name": c.Name, "display_name": c.DisplayName, "category": c.Category,
			"description": c.Description, "pattern": c.Pattern, "streaming_holdback_chars": hb})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"patterns": out, "pii_template": regex.PIITemplate})
}

var errProfileInUse = errors.New("profile in use")

// deleteProfileRow deletes a profile no rule uses, checking and deleting
// in one transaction (a rule added meanwhile can't be left dangling).
func (h *Handler) deleteProfileRow(ctx *fasthttp.RequestCtx, id uint) bool {
	err := h.db().Transaction(func(tx *gorm.DB) error {
		var used int64
		if err := tx.Model(&store.GuardrailRuleProfile{}).Where("profile_id = ?", id).Count(&used).Error; err != nil {
			return err
		}
		if used > 0 {
			return errProfileInUse
		}
		return tx.Delete(&store.GuardrailProfile{}, "id = ?", id).Error
	})
	switch {
	case errors.Is(err, errProfileInUse):
		sendError(ctx, fasthttp.StatusConflict, "rules still use this profile; remove it from them first")
		return false
	case err != nil:
		sendError(ctx, fasthttp.StatusInternalServerError, "could not delete the profile")
		return false
	}
	h.reloadGuardrails()
	return true
}
