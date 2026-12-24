package guardrails

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/maximhq/bifrost/core/schemas"
)

// Phases (the log contract's names).
const (
	PhaseInput     = "input"
	PhaseOutput    = "output"
	PhaseMCPInput  = "mcp-input"
	PhaseMCPOutput = "mcp-output"
)

const codeUnavailable = "guardrail_unavailable"

// Text is one piece of text in a payload the evaluation may rewrite.
// System marks system-prompt text (skipped by rules that exclude it).
type Text struct {
	Get    func() string
	Set    func(string)
	System bool
	// Path anchors the text in the guardrail.v1 payload; the string leaves
	// of one JSON part share its path.
	Path string
	// Leaf marks a string inside a JSON part.
	Leaf bool
	// Prefix is text of the same part that has already left (a stream's
	// released content): custom guardrails see it, but it can't change.
	Prefix string
}

// Outcome is what one phase's evaluation decided.
type Outcome struct {
	Blocked bool
	Message string // client-facing block message; never the matched text
	// Code is "guardrail_unavailable" when a fail-closed rule couldn't be
	// evaluated.
	Code          string
	Detections    []schemas.BifrostGuardrailDetection
	Interventions []schemas.BifrostGuardrailIntervention
	JudgeCalls    []schemas.BifrostGuardrailJudgeCall
	// Literal maps redacted originals to their tokens (for logs); Reversible
	// maps placeholders to originals.
	Literal    map[string]string
	Reversible map[string]string
	// Runtime maps each original the payload rewrite replaced to what
	// replaced it (for raw-body passthrough rewriting).
	Runtime map[string]string
	// Parts maps the previous JSON of transformed tool-call arguments to
	// the new JSON (their leaves aren't in Runtime).
	Parts map[string]string
	// Withheld are the texts of a blocked output (or tool result): they
	// must not be exported in traces either.
	Withheld []string
	// Rewritten reports that the payload's text was changed.
	Rewritten bool
	// Spans are the redact spans per text, when Request.FindOnly is set.
	Spans [][]regex.Span
}

// Request describes the phase being evaluated.
type Request struct {
	Target string // llm | mcp
	Phase  string
	Vars   map[string]any
	Texts  []Text
	// Rand draws sampling decisions; nil uses math/rand.
	Rand func() int
	// Draws keeps the request's sampling decisions (rule and profile), so
	// every evaluation of one request (stream releases, both phases)
	// samples the same way (05 §5: one per-request draw). nil keeps them
	// for this evaluation only.
	Draws map[string]bool
	// Counter numbers reversible placeholders per entity type; pass the
	// same map for every part of one phase (stream chunks) so numbers
	// don't repeat. nil starts a fresh count.
	Counter map[string]int

	// Ctx bounds custom guardrail calls.
	Ctx context.Context
	// Slots are the payload's parts by path (transforms replace whole
	// parts through them).
	Slots map[string]gv1.Slot
	// Calls builds the custom guardrail calls of one profile; nil runs no
	// custom guardrails (their profiles are skipped).
	Calls func(r *CompiledRule, p *CompiledProfile) []Call
	// Caller makes the calls.
	Caller Caller
	// Extra are redact spans per text found earlier (stream releases).
	Extra [][]regex.Span
	// FindOnly only runs the custom profiles that redact streams and
	// returns their spans; nothing is applied.
	FindOnly bool
}

func covers(applyTo, phase string) bool {
	in := phase == PhaseInput || phase == PhaseMCPInput
	return applyTo == ApplyBoth || (in && applyTo == ApplyInput) || (!in && applyTo == ApplyOutput)
}

// Applicable lists the rules for a target and phase.
func (s *Set) Applicable(target, phase string) []*CompiledRule {
	var out []*CompiledRule
	for _, r := range s.Rules {
		if r.Row.Target == target && covers(r.Row.ApplyTo, phase) {
			out = append(out, r)
		}
	}
	return out
}

func monitorOnly(r *CompiledRule, phase string) bool {
	return r.Row.OutputMode == "monitor" && phase == PhaseOutput
}

// CanAct reports whether any selected rule could block or rewrite at
// runtime (streams are held or scanned only then).
func (s *Set) CanAct(target, phase string) (block, redact bool) {
	for _, r := range s.Applicable(target, phase) {
		b, rd := r.can(phase)
		block, redact = block || b, redact || rd
	}
	return
}

// can is CanAct for one rule.
func (r *CompiledRule) can(phase string) (block, redact bool) {
	if monitorOnly(r, phase) {
		return false, false
	}
	block = r.Row.FailClosed
	for _, p := range r.Profiles {
		if p.Enabled {
			b, rd := p.can()
			block, redact = block || b, redact || rd
		}
	}
	return
}

func (r *CompiledRule) acts(phase string) bool {
	block, redact := r.can(phase)
	return block || redact
}

// Custom reports whether any rule for the target and phase runs a custom
// profile, and whether one of them wants media bytes.
func (s *Set) Custom(target, phase string) (any, media bool) {
	for _, r := range s.Applicable(target, phase) {
		for _, p := range r.Profiles {
			if p.Enabled && p.Webhook != nil {
				any = true
				media = media || p.Webhook.IncludeMedia
			}
		}
	}
	return
}

// streamRedactor reports a custom profile that redacts a stream as it
// goes (partial calls).
func streamRedactor(r *CompiledRule, p *CompiledProfile, phase string) bool {
	if p.Webhook == nil || !p.Enabled || monitorOnly(r, phase) {
		return false
	}
	_, redact := p.can()
	return redact
}

// StreamEvery is how many new characters a redact-only stream gathers
// between partial calls to its custom profiles (0: it has none).
func (s *Set) StreamEvery(target, phase string) int {
	n := 0
	for _, r := range s.Applicable(target, phase) {
		for _, p := range r.Profiles {
			if streamRedactor(r, p, phase) {
				n = max(n, p.Webhook.StreamEvalChars)
			}
		}
	}
	return n
}

// Holdback is the longest holdback any profile that may act at this phase
// asks for (characters).
func (s *Set) Holdback(target, phase string) int {
	n := 0
	for _, r := range s.Applicable(target, phase) {
		for _, p := range r.Profiles {
			if p.Enabled && p.Engine != nil {
				n = max(n, p.Engine.Holdback())
			}
		}
	}
	return n
}

func randIntN(n int) int { return rand.IntN(n) }

func sampled(draws map[string]bool, key string, rate int, draw func() int) bool {
	if rate >= 100 {
		return true
	}
	if v, ok := draws[key]; ok {
		return v
	}
	v := draw() < rate
	draws[key] = v
	return v
}

// evaluation is one Evaluate run.
type evaluation struct {
	req     Request
	out     Outcome
	orig    []string
	counter map[string]int
	// redact holds the redact spans per text, over orig.
	redact [][]regex.Span
}

// match is a rule selected for the request, with the profiles sampled in.
type match struct {
	rule     *CompiledRule
	monitor  bool
	profiles []*CompiledProfile
	// spans are each regex profile's findings per text (nil for others).
	spans [][][]regex.Span
}

// Evaluate runs one phase (note 05 §5). First every matched rule's regex
// profiles scan the texts as they arrived, so a redaction by one rule
// never hides text from another; a block ends the evaluation before any
// custom guardrail is called. Then the custom guardrails run, the rules in
// parallel. Any block wins and nothing is rewritten. Otherwise the redact
// spans of every profile are merged per text (block > redact > detect;
// runtime modes over logs_only) and applied once, and transformed parts
// are replaced, redacted and scanned again.
//
// A rule's regex profiles always see the original texts: a later profile
// still sees what an earlier one would redact, which can only block or
// redact more. Custom profiles of a "chained" rule see the text as the
// rule's earlier profiles rewrote it.
func (s *Set) Evaluate(req Request) Outcome {
	e := &evaluation{req: req, counter: req.Counter,
		out: Outcome{Literal: map[string]string{}, Reversible: map[string]string{}, Runtime: map[string]string{}, Parts: map[string]string{}}}
	if e.counter == nil {
		e.counter = map[string]int{}
	}
	e.orig = make([]string, len(req.Texts))
	for i, t := range req.Texts {
		e.orig[i] = t.Get()
	}
	e.redact = make([][]regex.Span, len(req.Texts))
	for i := range req.Extra {
		e.redact[i] = append(e.redact[i], req.Extra[i]...)
	}
	matches := e.match(s)
	if !req.FindOnly {
		for i := range matches {
			e.regexProfiles(&matches[i])
		}
	}
	var transforms map[string]string
	if !e.out.Blocked && req.Calls != nil && req.Caller != nil {
		transforms = e.customProfiles(matches)
	}
	if req.FindOnly {
		e.out.Spans = e.redact
		return e.out
	}
	if !e.out.Blocked {
		e.apply(matches, transforms)
	}
	if e.out.Blocked {
		// Nothing is rewritten, but the logs keep the text: what a rule
		// redacts stays out of them.
		for i, spans := range e.redact {
			if len(spans) > 0 {
				e.redactText(e.orig[i], spans)
			}
		}
		clear(e.out.Runtime)
	}
	if e.out.Blocked && (req.Phase == PhaseOutput || req.Phase == PhaseMCPOutput) {
		for i, t := range e.orig {
			e.out.Withheld = append(e.out.Withheld, req.Texts[i].Prefix+t)
		}
	}
	return e.out
}

func (e *evaluation) block(r *CompiledRule, p *CompiledProfile, reason string, types []string, code string) {
	ruleID := r.Row.ID
	iv := schemas.BifrostGuardrailIntervention{Phase: e.req.Phase, RuleID: &ruleID, RuleName: r.Row.Name,
		GuardrailName: r.Row.Name, GuardrailProvider: ProviderRegex, Reason: reason, Assessments: types}
	if p != nil {
		profID := p.ID
		iv.ProfileID, iv.GuardrailName, iv.GuardrailProvider = &profID, p.Name, p.Provider()
	}
	e.out.Interventions = append(e.out.Interventions, iv)
	if !e.out.Blocked {
		e.out.Blocked, e.out.Message, e.out.Code = true, reason, code
	}
}

func (e *evaluation) detect(r *CompiledRule, p *CompiledProfile, reason string, types []string, action string, enforced bool) {
	ruleID, profID := r.Row.ID, p.ID
	e.out.Detections = append(e.out.Detections, schemas.BifrostGuardrailDetection{Phase: e.req.Phase, RuleID: &ruleID,
		RuleName: r.Row.Name, ProfileID: &profID, GuardrailName: p.Name, GuardrailProvider: p.Provider(), Reason: reason,
		Assessments: types, Action: action, Enforced: schemas.Ptr(enforced)})
}

// unavailable handles a profile that couldn't run: the rule blocks when it
// fails closed; otherwise the failure is recorded and the request goes on.
func (e *evaluation) unavailable(m *match, p *CompiledProfile, why string) (blocked bool) {
	if m.rule.Row.FailClosed && !m.monitor {
		e.block(m.rule, p, fmt.Sprintf("Blocked by guardrail %q: it could not be evaluated", p.Name), []string{"GUARDRAIL_UNAVAILABLE"}, codeUnavailable)
		return true
	}
	e.detect(m.rule, p, "not evaluated: "+why, []string{"GUARDRAIL_UNAVAILABLE"}, schemas.GuardrailDetectionActionDetect, false)
	return false
}

// match selects the rules and profiles for the request.
func (e *evaluation) match(s *Set) []match {
	draw := e.req.Rand
	if draw == nil {
		draw = func() int { return rand.IntN(100) }
	}
	draws := e.req.Draws
	if draws == nil {
		draws = map[string]bool{}
	}
	var out []match
	for _, r := range s.Applicable(e.req.Target, e.req.Phase) {
		if !sampled(draws, fmt.Sprintf("r%d", r.Row.ID), r.Row.SamplingRate, draw) {
			continue
		}
		m := match{rule: r, monitor: monitorOnly(r, e.req.Phase)}
		ok, err := r.matches(e.req.Target, e.req.Vars)
		if err != nil {
			// A condition that can't be evaluated (a missing header, a
			// type error) doesn't select the rule, unless the rule fails
			// closed: a client must not turn a rule off by leaving a
			// variable out.
			if r.Row.FailClosed && !m.monitor {
				e.block(r, nil, fmt.Sprintf("Blocked by guardrail rule %q: its condition could not be evaluated", r.Row.Name), nil, codeUnavailable)
			}
			continue
		}
		if !ok {
			continue
		}
		for _, p := range r.Profiles {
			if p.Enabled && sampled(draws, fmt.Sprintf("p%d.%d", r.Row.ID, p.ID), p.Sampling, draw) {
				m.profiles = append(m.profiles, p)
			}
		}
		m.spans = make([][][]regex.Span, len(m.profiles))
		out = append(out, m)
	}
	return out
}

// skips reports whether a rule leaves text i alone.
func (e *evaluation) skips(r *CompiledRule, i int) bool {
	return e.req.Texts[i].System && r.Row.ExcludeSystemPrompt
}

func (e *evaluation) regexProfiles(m *match) {
	for pi, p := range m.profiles {
		if p.Webhook != nil {
			continue
		}
		if p.Err != nil {
			if e.unavailable(m, p, "the profile doesn't compile") {
				return
			}
			continue
		}
		per := make([][]regex.Span, len(e.orig))
		var all []regex.Span
		for i, text := range e.orig {
			if e.skips(m.rule, i) {
				continue
			}
			per[i] = p.scan(text)
			all = append(all, per[i]...)
		}
		m.spans[pi] = per
		if len(all) == 0 {
			continue
		}
		types := entityTypes(all)
		verdict := regex.Verdict(all)
		if verdict == regex.ActionBlock {
			reason := fmt.Sprintf("Blocked by guardrail %q: %s", p.Name, blockDescription(all))
			if m.monitor {
				e.detect(m.rule, p, reason, types, schemas.GuardrailDetectionActionBlock, false)
				continue
			}
			e.block(m.rule, p, reason, types, "")
			e.redactLogs(m, m.profiles[pi:])
			return // a block stops the rule
		}
		action := schemas.GuardrailDetectionActionDetect
		if verdict == regex.ActionRedact {
			action = schemas.GuardrailDetectionActionRedact
		}
		e.detect(m.rule, p, "matched "+strings.Join(types, ", "), types, action, !m.monitor)
		if verdict == regex.ActionRedact && !m.monitor {
			for i := range per {
				e.redact[i] = append(e.redact[i], redactOnly(per[i])...)
			}
		}
	}
}

// redactLogs finds what the profiles of a rule that blocked redact, for
// the logs only.
func (e *evaluation) redactLogs(m *match, profiles []*CompiledProfile) {
	for _, p := range profiles {
		if p.Webhook != nil || p.Err != nil {
			continue
		}
		for i, text := range e.orig {
			if !e.skips(m.rule, i) {
				e.redact[i] = append(e.redact[i], redactOnly(p.scan(text))...)
			}
		}
	}
}

func redactOnly(spans []regex.Span) []regex.Span {
	var out []regex.Span
	for _, s := range spans {
		if s.Action == regex.ActionRedact {
			out = append(out, s)
		}
	}
	return out
}

var allModes = []string{regex.ModeRuntime, regex.ModeReversible, regex.ModeLogsOnly}

// apply rewrites the payload: every text's merged redactions once
// (runtime modes rewrite; every mode records the replacement for the
// logs), and transformed parts.
func (e *evaluation) apply(matches []match, transforms map[string]string) {
	type change struct {
		set func(string)
		to  string
	}
	var changes []change
	parts := map[string]string{} // transformed paths' final values
	for path, to := range transforms {
		v, blocked := e.transformed(matches, path, to)
		if blocked {
			return
		}
		parts[path] = v
	}
	for i, t := range e.req.Texts {
		if len(e.redact[i]) == 0 {
			continue
		}
		if _, ok := parts[t.Path]; ok && t.Path != "" {
			continue // replaced as a whole below
		}
		if v := e.redactText(e.orig[i], e.redact[i]); v != e.orig[i] {
			changes = append(changes, change{t.Set, v})
		}
	}
	for path, v := range parts {
		sl := e.req.Slots[path]
		was := sl.Get()
		if v == was {
			continue
		}
		if sl.JSON {
			e.out.Parts[was] = v
		} else if was != "" {
			e.out.Runtime[was] = v
		}
		changes = append(changes, change{sl.Set, v})
	}
	for _, c := range changes {
		c.set(c.to)
		e.out.Rewritten = true
	}
}

// redactText applies redact spans to one text and records them.
func (e *evaluation) redactText(text string, found []regex.Span) string {
	spans := regex.Merge(slices.Clone(found))
	red := regex.Redact(text, spans, allModes, e.counter)
	for _, sp := range spans {
		if sp.Mode != regex.ModeReversible {
			e.out.Literal[text[sp.Start:sp.End]] = tokenOf(sp, text[sp.Start:sp.End])
		}
	}
	for k, v := range red.Reversible {
		e.out.Reversible[k] = v
	}
	// Reversible placeholders must match the ones recorded.
	return redactRuntime(text, spans, red, e.out.Runtime)
}

// transformed is what replaces a part a custom guardrail rewrote: the new
// text, with whatever other profiles redacted in the original replaced
// too, and scanned again by the matched regex profiles (the service may
// have put back, or introduced, what they look for).
func (e *evaluation) transformed(matches []match, path, to string) (string, bool) {
	lits := map[string]string{}
	system := false
	for i, t := range e.req.Texts {
		if t.Path != path {
			continue
		}
		system = system || t.System
		for _, sp := range e.redact[i] {
			if sp.Mode != regex.ModeLogsOnly {
				lits[e.orig[i][sp.Start:sp.End]] = tokenOf(sp, e.orig[i][sp.Start:sp.End])
			}
		}
	}
	val := to
	leaves := []Text{{Get: func() string { return val }, Set: func(s string) { val = s }}}
	if e.req.Slots[path].JSON {
		leaves = jsonTexts(func() string { return val }, func(s string) { val = s })
	}
	for _, l := range leaves {
		v := l.Get()
		if len(lits) > 0 {
			v = schemas.ApplyLiteralReplacements(v, lits)
		}
		var found []regex.Span
		for _, m := range matches {
			if m.monitor || (system && m.rule.Row.ExcludeSystemPrompt) {
				continue
			}
			for _, p := range m.profiles {
				spans := p.scan(v)
				if regex.Verdict(spans) == regex.ActionBlock {
					e.block(m.rule, p, fmt.Sprintf("Blocked by guardrail %q: %s", p.Name, blockDescription(spans)), entityTypes(spans), "")
					return "", true
				}
				found = append(found, redactOnly(spans)...)
			}
		}
		if len(found) > 0 {
			v = e.redactText(v, found)
		}
		if v != l.Get() {
			l.Set(v)
		}
	}
	return val, false
}

// redactRuntime rewrites the runtime-mode spans of text, reusing the
// placeholders red recorded for reversible ones.
func redactRuntime(text string, spans []regex.Span, red regex.Redaction, applied map[string]string) string {
	rev := map[string]string{}
	for k, v := range red.Reversible {
		rev[v] = k
	}
	var b strings.Builder
	at := 0
	for _, s := range spans {
		if s.Action != regex.ActionRedact || s.Mode == regex.ModeLogsOnly {
			continue
		}
		b.WriteString(text[at:s.Start])
		orig := text[s.Start:s.End]
		repl := tokenOf(s, orig)
		if s.Mode == regex.ModeReversible && rev[orig] != "" {
			repl = rev[orig]
		}
		b.WriteString(repl)
		if applied != nil {
			applied[orig] = repl
		}
		at = s.End
	}
	b.WriteString(text[at:])
	return b.String()
}

// observed turns a verdict that couldn't be enforced (the text has already
// left) into detections, so the logs don't claim a block.
func (o *Outcome) observed() {
	for _, iv := range o.Interventions {
		o.Detections = append(o.Detections, schemas.BifrostGuardrailDetection{Phase: iv.Phase, RuleID: iv.RuleID, RuleName: iv.RuleName,
			ProfileID: iv.ProfileID, GuardrailName: iv.GuardrailName, GuardrailProvider: iv.GuardrailProvider, Reason: iv.Reason,
			Assessments: iv.Assessments, Action: schemas.GuardrailDetectionActionBlock, Enforced: schemas.Ptr(false)})
	}
	o.Interventions, o.Withheld, o.Blocked = nil, nil, false
}

// tokenOf is the non-reversible replacement of orig under s's strategy.
func tokenOf(s regex.Span, orig string) string {
	r := regex.Redact(orig, []regex.Span{{Start: 0, End: len(orig), EntityType: s.EntityType, Action: regex.ActionRedact, Strategy: s.Strategy, Mode: regex.ModeRuntime}}, []string{regex.ModeRuntime}, map[string]int{})
	return r.Text
}

func entityTypes(spans []regex.Span) []string {
	var out []string
	for _, s := range spans {
		if !slices.Contains(out, s.EntityType) {
			out = append(out, s.EntityType)
		}
	}
	return out
}

func blockDescription(spans []regex.Span) string {
	for _, s := range spans {
		if s.Action == regex.ActionBlock {
			if s.Description != "" {
				return s.Description
			}
			return s.EntityType
		}
	}
	return "content not allowed"
}

// SafeCut moves cut back until no match of a profile of a rule that may
// act at this phase, and no span in extra, straddles it, so text before
// the cut can be released (streaming holdback). CEL and sampling are
// ignored: the cut is conservative.
func (s *Set) SafeCut(target, phase, text string, cut int, extra []regex.Span) int {
	if cut <= 0 {
		return 0
	}
	if cut > len(text) {
		cut = len(text)
	}
	spans := slices.Clone(extra)
	for _, r := range s.Applicable(target, phase) {
		for _, p := range r.Profiles {
			if p.Enabled {
				spans = append(spans, p.scan(text)...)
			}
		}
	}
	for moved := true; moved; {
		moved = false
		for _, sp := range spans {
			if sp.Start < cut && sp.End > cut {
				cut, moved = sp.Start, true
			}
		}
	}
	return cut
}
