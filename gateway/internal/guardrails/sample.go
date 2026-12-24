package guardrails

import (
	"context"
	"strconv"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
)

// SamplePayload is a one-message guardrail.v1 payload for trying a custom
// guardrail out: text is the user's message (input), the model's answer
// (output), a tool's "text" argument (mcp-input) or its result
// (mcp-output). An unknown phase means input.
func SamplePayload(phase string, text *string) (*gv1.Payload, map[string]gv1.Slot) {
	slot := gv1.Slot{Get: func() string { return *text }, Set: func(s string) { *text = s }}
	p := &gv1.Payload{Version: gv1.Version, Phase: phase, RequestID: "test-" + strconv.FormatInt(time.Now().UnixNano(), 36), Mode: "enforce",
		Headers: map[string]string{}, Identity: gv1.Identity{TeamIDs: []string{}, BusinessUnitIDs: []string{}}}
	v := *text
	llm := func(user string) *gv1.LLM {
		return &gv1.LLM{Provider: "test", Model: "test", RequestType: "chat_completion", Params: map[string]any{}, System: []gv1.Part{}, Tools: []gv1.Tool{},
			Messages: []gv1.Message{{Role: "user", Parts: []gv1.Part{{Path: "m0.p0", Type: "text", Text: &user}}}}}
	}
	switch phase {
	case PhaseOutput:
		p.LLM = llm("Sample question")
		p.Response = &gv1.Response{Message: gv1.Message{Role: "assistant", Parts: []gv1.Part{{Path: "r.p0", Type: "text", Text: &v}}}, FinishReason: "stop"}
		return p, map[string]gv1.Slot{"r.p0": slot}
	case PhaseMCPInput, PhaseMCPOutput:
		p.MCP = &gv1.MCP{Client: "test", Tool: "test", Arguments: []byte("{}")}
		p.MCP.Result = &gv1.MCPResult{Parts: []gv1.Part{{Path: "x.p0", Type: "text", Text: &v}}}
		if phase == PhaseMCPInput {
			// Shown as a result, so any text can be tried.
			p.Phase = PhaseMCPOutput
		}
		return p, map[string]gv1.Slot{"x.p0": slot}
	}
	p.Phase, p.LLM = PhaseInput, llm(v)
	return p, map[string]gv1.Slot{"m0.p0": slot}
}

// TestRule runs one rule over a sample text, custom profiles included;
// text is rewritten as a request's would be. The rule's condition, target
// and phases are taken as met.
func TestRule(ctx context.Context, caller Caller, r *CompiledRule, phase string, text *string) Outcome {
	p, slots := SamplePayload(phase, text)
	rule := *r
	rule.Row.ApplyTo, rule.Row.Target = ApplyBoth, TargetLLM
	if p.MCP != nil {
		rule.Row.Target = TargetMCP
	}
	rule.Program, _ = CompileCEL(rule.Row.Target, "true")
	return (&Set{Rules: []*CompiledRule{&rule}}).Evaluate(Request{Target: rule.Row.Target, Phase: p.Phase, Texts: slotTexts(slots), Slots: slots,
		Ctx: ctx, Caller: caller, Calls: func(r *CompiledRule, prof *CompiledProfile) []Call {
			pl := *p
			pl.Rule, pl.Profile = gv1.Ref{ID: r.Row.ID, Name: r.Row.Name}, gv1.ProfileRef{ID: prof.ID, Name: prof.Name}
			return []Call{{Payload: &pl, Slots: slots}}
		}})
}
