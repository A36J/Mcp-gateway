package guardrails

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"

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

// Text is one piece of text in a payload the evaluation may rewrite.
// System marks system-prompt text (skipped by rules that exclude it).
type Text struct {
	Get    func() string
	Set    func(string)
	System bool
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
	// Literal maps redacted originals to their tokens (for logs); Reversible
	// maps placeholders to originals.
	Literal    map[string]string
	Reversible map[string]string
	// Runtime maps each original the payload rewrite replaced to what
	// replaced it (for raw-body passthrough rewriting).
	Runtime map[string]string
	// Rewritten reports that the payload's text was changed.
	Rewritten bool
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
}

func covers(applyTo, phase string) bool {
	in := phase == PhaseInput || phase == PhaseMCPInput
	return applyTo == ApplyBoth || (in && applyTo == ApplyInput) || (!in && applyTo == ApplyOutput)
}

// Applicable lists the rules a phase selects (target, applyTo).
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
		if monitorOnly(r, phase) {
			continue
		}
		if r.Row.FailClosed {
			block = true
		}
		for _, p := range r.Profiles {
			b, rd := p.Engine.Can()
			block, redact = block || b, redact || rd
		}
	}
	return
}

// Holdback is the longest holdback any profile that may act at this phase
// asks for (characters).
func (s *Set) Holdback(target, phase string) int {
	n := 0
	for _, r := range s.Applicable(target, phase) {
		for _, p := range r.Profiles {
			if p.Enabled {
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

// Evaluate runs one phase (note 05 §5) in two passes. First every matched
// rule's profiles scan the texts as they arrived (rules run in parallel,
// so a redaction by one never hides text from another): any block wins
// and nothing is rewritten. Otherwise the redact spans of every profile
// are merged per text (block > redact > detect; runtime modes over
// logs_only) and applied once.
//
// Profiles of a rule always see the original texts, so "chained" execution
// is evaluated like "independent": a later profile still sees what an
// earlier one would redact, which can only block or redact more.
func (s *Set) Evaluate(req Request) Outcome {
	out := Outcome{Literal: map[string]string{}, Reversible: map[string]string{}, Runtime: map[string]string{}}
	draw := req.Rand
	if draw == nil {
		draw = func() int { return rand.IntN(100) }
	}
	draws := req.Draws
	if draws == nil {
		draws = map[string]bool{}
	}
	counter := req.Counter
	if counter == nil {
		counter = map[string]int{}
	}
	orig := make([]string, len(req.Texts))
	for i, t := range req.Texts {
		orig[i] = t.Get()
	}
	redact := make([][]regex.Span, len(req.Texts))
	block := func(phase string, r *CompiledRule, profID *uint, name, reason string, types []string) {
		ruleID := r.Row.ID
		out.Interventions = append(out.Interventions, schemas.BifrostGuardrailIntervention{Phase: phase, RuleID: &ruleID,
			RuleName: r.Row.Name, ProfileID: profID, GuardrailName: name, GuardrailProvider: "regex", Reason: reason, Assessments: types})
		if !out.Blocked {
			out.Blocked, out.Message = true, reason
		}
	}
	for _, r := range s.Applicable(req.Target, req.Phase) {
		if !sampled(draws, fmt.Sprintf("r%d", r.Row.ID), r.Row.SamplingRate, draw) {
			continue
		}
		monitor := monitorOnly(r, req.Phase)
		ok, err := Matches(r.Program, Vars(req.Target, req.Vars))
		if err != nil {
			// A condition that can't be evaluated (a missing header, a
			// type error) doesn't select the rule, unless the rule fails
			// closed: a client must not turn a rule off by leaving a
			// variable out.
			if r.Row.FailClosed && !monitor {
				block(req.Phase, r, nil, r.Row.Name, fmt.Sprintf("Blocked by guardrail rule %q: its condition could not be evaluated", r.Row.Name), nil)
				out.Code = "guardrail_unavailable"
			}
			continue
		}
		if !ok {
			continue
		}
		ruleID := r.Row.ID
		for _, p := range r.Profiles {
			if !p.Enabled || !sampled(draws, fmt.Sprintf("p%d.%d", r.Row.ID, p.ID), p.Sampling, draw) {
				continue
			}
			profID := p.ID
			per := make([][]regex.Span, len(orig))
			var all []regex.Span
			for i, text := range orig {
				if req.Texts[i].System && r.Row.ExcludeSystemPrompt {
					continue
				}
				per[i] = p.Engine.Scan(text)
				all = append(all, per[i]...)
			}
			if len(all) == 0 {
				continue
			}
			types := entityTypes(all)
			verdict := regex.Verdict(all)
			if verdict == regex.ActionBlock {
				reason := fmt.Sprintf("Blocked by guardrail %q: %s", p.Name, blockDescription(all))
				if monitor {
					out.Detections = append(out.Detections, schemas.BifrostGuardrailDetection{Phase: req.Phase, RuleID: &ruleID,
						RuleName: r.Row.Name, ProfileID: &profID, GuardrailName: p.Name, GuardrailProvider: "regex", Reason: reason,
						Assessments: types, Action: schemas.GuardrailDetectionActionBlock, Enforced: schemas.Ptr(false)})
					continue
				}
				block(req.Phase, r, &profID, p.Name, reason, types)
				break // a block stops the rule
			}
			action := schemas.GuardrailDetectionActionDetect
			if verdict == regex.ActionRedact {
				action = schemas.GuardrailDetectionActionRedact
			}
			out.Detections = append(out.Detections, schemas.BifrostGuardrailDetection{Phase: req.Phase, RuleID: &ruleID,
				RuleName: r.Row.Name, ProfileID: &profID, GuardrailName: p.Name, GuardrailProvider: "regex",
				Reason: "matched " + strings.Join(types, ", "), Assessments: types, Action: action, Enforced: schemas.Ptr(!monitor)})
			if verdict != regex.ActionRedact || monitor {
				continue
			}
			for i := range per {
				for _, sp := range per[i] {
					if sp.Action == regex.ActionRedact {
						redact[i] = append(redact[i], sp)
					}
				}
			}
		}
	}
	if out.Blocked {
		return out // a block wins; nothing is rewritten
	}
	// Apply every profile's redactions once per text: runtime modes rewrite
	// the payload; every mode records the replacement for the logs.
	for i, t := range req.Texts {
		if len(redact[i]) == 0 {
			continue
		}
		text := orig[i]
		spans := regex.Merge(redact[i])
		red := regex.Redact(text, spans, []string{regex.ModeRuntime, regex.ModeReversible, regex.ModeLogsOnly}, counter)
		for _, sp := range spans {
			if sp.Mode != regex.ModeReversible {
				out.Literal[text[sp.Start:sp.End]] = tokenOf(sp, text[sp.Start:sp.End])
			}
		}
		for k, v := range red.Reversible {
			out.Reversible[k] = v
		}
		// Reversible placeholders must match the ones recorded.
		if rewritten := redactRuntime(text, spans, red, out.Runtime); rewritten != text {
			t.Set(rewritten)
			out.Rewritten = true
		}
	}
	return out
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
// act at this phase straddles it, so text before the cut can be released
// (streaming holdback). CEL and sampling are ignored: the cut is
// conservative.
func (s *Set) SafeCut(target, phase, text string, cut int) int {
	if cut <= 0 {
		return 0
	}
	if cut > len(text) {
		cut = len(text)
	}
	for moved := true; moved; {
		moved = false
		for _, r := range s.Applicable(target, phase) {
			for _, p := range r.Profiles {
				if !p.Enabled {
					continue
				}
				for _, sp := range p.Engine.Scan(text) {
					if sp.Start < cut && sp.End > cut {
						cut, moved = sp.Start, true
					}
				}
			}
		}
	}
	return cut
}
