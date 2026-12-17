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
type Text struct {
	Get func() string
	Set func(string)
}

// Outcome is what one phase's evaluation decided.
type Outcome struct {
	Blocked       bool
	Message       string // client-facing block message; never the matched text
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

// CanAct reports whether any selected rule could block or rewrite at
// runtime (streams are held or scanned only then).
func (s *Set) CanAct(target, phase string) (block, redact bool) {
	for _, r := range s.Applicable(target, phase) {
		if r.Row.OutputMode == "monitor" && !strings.HasPrefix(phase, "mcp") && phase == PhaseOutput {
			continue
		}
		for _, p := range r.Profiles {
			b, rd := p.Engine.Can()
			block, redact = block || b, redact || rd
		}
	}
	return
}

// Evaluate runs one phase (note 05 §5).
func (s *Set) Evaluate(req Request) Outcome {
	out := Outcome{Literal: map[string]string{}, Reversible: map[string]string{}, Runtime: map[string]string{}}
	draw := req.Rand
	if draw == nil {
		draw = func() int { return rand.IntN(100) }
	}
	counter := req.Counter
	if counter == nil {
		counter = map[string]int{}
	}
	for _, r := range s.Applicable(req.Target, req.Phase) {
		if r.Row.SamplingRate < 100 && draw() >= r.Row.SamplingRate {
			continue
		}
		ok, err := Matches(r.Program, Vars(req.Target, req.Vars))
		if err != nil || !ok {
			continue
		}
		monitor := r.Row.OutputMode == "monitor" && req.Phase == PhaseOutput
		ruleID := r.Row.ID
		for _, p := range r.Profiles {
			if !p.Enabled || (p.Sampling < 100 && draw() >= p.Sampling) {
				continue
			}
			profID := p.ID
			var spans []regex.Span
			for _, t := range req.Texts {
				spans = append(spans, p.Engine.Scan(t.Get())...)
			}
			if len(spans) == 0 {
				continue
			}
			types := entityTypes(spans)
			verdict := regex.Verdict(spans)
			if verdict == regex.ActionBlock {
				reason := fmt.Sprintf("Blocked by guardrail %q: %s", p.Name, blockDescription(spans))
				if monitor {
					out.Detections = append(out.Detections, schemas.BifrostGuardrailDetection{Phase: req.Phase, RuleID: &ruleID,
						RuleName: r.Row.Name, ProfileID: &profID, GuardrailName: p.Name, GuardrailProvider: "regex", Reason: reason,
						Assessments: types, Action: schemas.GuardrailDetectionActionBlock, Enforced: schemas.Ptr(false)})
					continue
				}
				out.Interventions = append(out.Interventions, schemas.BifrostGuardrailIntervention{Phase: req.Phase, RuleID: &ruleID,
					RuleName: r.Row.Name, ProfileID: &profID, GuardrailName: p.Name, GuardrailProvider: "regex", Reason: reason, Assessments: types})
				if !out.Blocked {
					out.Blocked, out.Message = true, reason
				}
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
			// Redact: runtime modes rewrite the payload; every mode records
			// the replacement for the logs.
			for _, t := range req.Texts {
				text := t.Get()
				ts := p.Engine.Scan(text)
				red := regex.Redact(text, ts, []string{regex.ModeRuntime, regex.ModeReversible, regex.ModeLogsOnly}, counter)
				runtime := regex.Redact(text, ts, []string{regex.ModeRuntime, regex.ModeReversible}, map[string]int{})
				for _, sp := range ts {
					if sp.Action == regex.ActionRedact && sp.Mode != regex.ModeReversible {
						out.Literal[text[sp.Start:sp.End]] = tokenOf(sp, text[sp.Start:sp.End])
					}
				}
				for k, v := range red.Reversible {
					out.Reversible[k] = v
				}
				if runtime.Text != text {
					// Reversible placeholders must match the ones recorded.
					t.Set(redactRuntime(text, ts, red, out.Runtime))
					out.Rewritten = true
				}
			}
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
