package guardrails

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

// PluginName is the guardrail plugin's registered name.
const PluginName = "gateway-guardrails"

// DefaultHoldback is how many trailing characters a redact-only output
// stream keeps back, so a match split across chunks is still caught.
const DefaultHoldback = 64

// Plugin enforces the guardrail rules on LLM and MCP traffic (note 05 §5).
//
// Input is evaluated once per request in PreRequestHook (its rewrites are
// committed for every fallback attempt); a block is answered from
// PreLLMHook with a 400 guardrail_intervention short-circuit. Output is
// evaluated in PostLLMHook: whole responses directly; streams by the
// strategy the matched rules need:
//   - rules that may block: the stream is held (chunks go out with their
//     text blanked) and the text is released in the final chunk, or the
//     stream ends with the block error;
//   - rules that may only redact: text is released as it is scanned,
//     minus a holdback tail;
//   - otherwise chunks pass and the text is evaluated at the end, for the
//     logs.
//
// Results go on the context in the log contract's types
// (GuardrailMetadata, RedactionData).
type Plugin struct {
	Reg *Registry
	// RoleOf returns a user's role ID for the CEL `role` variable.
	RoleOf   func(ctx context.Context, userID string) string
	Holdback int
	// Mappings keeps reversible mappings until the log row is written
	// (Reveal); nil keeps none.
	Mappings *Mappings
}

var (
	_ schemas.LLMPlugin = (*Plugin)(nil)
	_ schemas.MCPPlugin = (*Plugin)(nil)
)

func (p *Plugin) GetName() string { return PluginName }
func (p *Plugin) Cleanup() error  { return nil }

type stateKey struct{}

// reqState is one request's guardrail state.
type reqState struct {
	mu      sync.Mutex
	vars    map[string]any
	block   *schemas.BifrostError
	stream  bool
	reqType schemas.RequestType
	out     *streamState
}

type streamState struct {
	mode    int // streamPass, streamHold, streamHoldback
	counter map[string]int
	// Per choice index: all text so far (pass, hold) or the text not yet
	// released (holdback).
	text   map[int]*strings.Builder
	role   map[int]bool
	finish map[int]*string
	// Responses streams: replacements made at output_text.done, applied
	// to the later events that repeat the text.
	applied map[string]string
	done    bool
}

const (
	streamPass = iota
	streamHold
	streamHoldback
)

func stateOf(ctx *schemas.BifrostContext) *reqState {
	st, _ := ctx.Value(stateKey{}).(*reqState)
	return st
}

// ---- LLM -------------------------------------------------------------

// PreRequestHook evaluates the input phase once per request.
func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if req == nil || p.Reg == nil {
		return nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Rules) == 0 || !textRequest(req.RequestType) {
		return nil
	}
	st := &reqState{vars: p.llmVars(ctx, req), reqType: req.RequestType, stream: isStream(req.RequestType)}
	ctx.SetValue(stateKey{}, st)
	if len(set.Applicable(TargetLLM, PhaseInput)) == 0 {
		return nil
	}
	texts := requestTexts(req)
	if len(texts) == 0 {
		return nil
	}
	out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseInput, Vars: st.vars, Texts: texts})
	p.record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		st.block = interventionError(req.RequestType, out.Message, "")
		return nil
	}
	if out.Rewritten && rawBody(ctx, req) != nil {
		// Raw passthrough sends the client's bytes, not the rewritten
		// request: carry the replacements into them, or refuse.
		if err := rewriteRaw(ctx, req, out.Runtime); err != nil {
			st.block = interventionError(req.RequestType, "Blocked by guardrail: the request's content could not be redacted", "guardrail_unavailable")
		}
	}
	return nil
}

// PreLLMHook answers a blocked request.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if st := stateOf(ctx); st != nil && st.block != nil {
		return req, &schemas.LLMPluginShortCircuit{Error: st.block}, nil
	}
	return req, nil, nil
}

// PostLLMHook evaluates the output phase.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	st := stateOf(ctx)
	if st == nil || st.block != nil || p.Reg == nil {
		return resp, bErr, nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Applicable(TargetLLM, PhaseOutput)) == 0 {
		return resp, bErr, nil
	}
	if st.stream {
		return p.postStream(ctx, set, st, resp, bErr)
	}
	if resp == nil {
		return resp, bErr, nil
	}
	texts := responseTexts(resp)
	if len(texts) == 0 {
		return resp, bErr, nil
	}
	out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Texts: texts})
	p.record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, interventionError(st.reqType, out.Message, ""), nil
	}
	return resp, bErr, nil
}

func isFinal(ctx *schemas.BifrostContext) bool {
	b, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	return b
}

func (p *Plugin) postStream(ctx *schemas.BifrostContext, set *Set, st *reqState, resp *schemas.BifrostResponse, bErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.out == nil {
		block, redact := set.CanAct(TargetLLM, PhaseOutput)
		mode := streamPass
		switch {
		case block:
			mode = streamHold
		case redact:
			mode = streamHoldback
		}
		st.out = &streamState{mode: mode, counter: map[string]int{}, text: map[int]*strings.Builder{},
			role: map[int]bool{}, finish: map[int]*string{}, applied: map[string]string{}}
	}
	ss := st.out
	if ss.done {
		return resp, bErr, nil
	}
	final := isFinal(ctx)
	if resp != nil && resp.ResponsesStreamResponse != nil {
		return p.postResponsesStream(ctx, set, st, resp, bErr, final)
	}
	if resp == nil || (resp.ChatResponse == nil && resp.TextCompletionResponse == nil) {
		if final {
			return p.finishStream(ctx, set, st, resp, bErr)
		}
		return resp, bErr, nil
	}
	choices := streamChoices(resp)
	for _, c := range choices {
		b := ss.text[c.Index]
		if b == nil {
			b = &strings.Builder{}
			ss.text[c.Index] = b
		}
		if d := deltaOf(c); d != nil {
			b.WriteString(*d)
		}
		if c.ChatStreamResponseChoice != nil && c.Delta != nil && c.Delta.Role != nil {
			ss.role[c.Index] = true
		}
		if c.FinishReason != nil {
			ss.finish[c.Index] = c.FinishReason
		}
	}
	switch ss.mode {
	case streamPass:
		if final {
			_, e, _ := p.finishStream(ctx, set, st, resp, bErr)
			return resp, e, nil
		}
		return resp, bErr, nil
	case streamHold:
		if !final {
			// Held: the chunk goes out with its text blanked. (Not a
			// stream-control skip: the logging plugin reads any post-hook
			// error as the end of the stream.)
			for _, c := range choices {
				setDelta(c, "")
			}
			return resp, bErr, nil
		}
		return p.finishStream(ctx, set, st, resp, bErr)
	default: // holdback
		if final {
			return p.finishStream(ctx, set, st, resp, bErr)
		}
		hold := p.Holdback
		if hold <= 0 {
			hold = DefaultHoldback
		}
		for _, c := range choices {
			pending := ss.text[c.Index].String()
			cut := set.SafeCut(TargetLLM, PhaseOutput, pending, len(pending)-hold)
			for cut > 0 && !utf8.RuneStart(pending[cut]) {
				cut--
			}
			release := pending[:max(cut, 0)]
			if release != "" {
				vals := []string{release}
				out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Counter: ss.counter,
					Texts: []Text{{Get: func() string { return vals[0] }, Set: func(v string) { vals[0] = v }}}})
				p.record(ctx, out, schemas.RedactionPhaseOutput)
				release = vals[0]
				rest := pending[max(cut, 0):]
				ss.text[c.Index].Reset()
				ss.text[c.Index].WriteString(rest)
			}
			setDelta(c, release)
		}
		return resp, bErr, nil
	}
}

// finishStream evaluates what a stream still holds at its end: everything
// (pass, hold) or the unreleased tail (holdback). Hold and holdback
// release it as this final chunk's text.
func (p *Plugin) finishStream(ctx *schemas.BifrostContext, set *Set, st *reqState, resp *schemas.BifrostResponse, bErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	ss := st.out
	ss.done = true
	idx := make([]int, 0, len(ss.text))
	vals := map[int]*string{}
	var texts []Text
	for i, b := range ss.text {
		v := b.String()
		vals[i] = &v
		idx = append(idx, i)
		ptr := vals[i]
		texts = append(texts, Text{Get: func() string { return *ptr }, Set: func(s string) { *ptr = s }})
	}
	if len(texts) > 0 {
		out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Counter: ss.counter, Texts: texts})
		p.record(ctx, out, schemas.RedactionPhaseOutput)
		if out.Blocked && ss.mode != streamPass {
			return nil, interventionError(st.reqType, out.Message, ""), nil
		}
	}
	if ss.mode == streamPass {
		return resp, bErr, nil
	}
	if resp == nil {
		resp = &schemas.BifrostResponse{}
	}
	// One final chunk carries the released text of every choice.
	if resp.TextCompletionResponse != nil {
		var cs []schemas.BifrostResponseChoice
		for _, i := range idx {
			cs = append(cs, schemas.BifrostResponseChoice{Index: i, FinishReason: ss.finish[i],
				TextCompletionResponseChoice: &schemas.TextCompletionResponseChoice{Text: vals[i]}})
		}
		resp.TextCompletionResponse.Choices = cs
		return resp, bErr, nil
	}
	if resp.ChatResponse == nil {
		resp.ChatResponse = &schemas.BifrostChatResponse{}
	}
	var cs []schemas.BifrostResponseChoice
	for _, i := range idx {
		d := &schemas.ChatStreamResponseChoiceDelta{Content: vals[i]}
		if ss.mode == streamHold {
			d.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
		}
		cs = append(cs, schemas.BifrostResponseChoice{Index: i, FinishReason: ss.finish[i],
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: d}})
	}
	resp.ChatResponse.Choices = cs
	return resp, bErr, nil
}

// postResponsesStream: Responses-API streams. With rules that may act,
// text deltas are dropped and the text is evaluated at its
// output_text.done event, whose rewritten text the client receives; the
// later events repeating the text get the same replacements.
func (p *Plugin) postResponsesStream(ctx *schemas.BifrostContext, set *Set, st *reqState, resp *schemas.BifrostResponse, bErr *schemas.BifrostError, final bool) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	ss := st.out
	ev := resp.ResponsesStreamResponse
	if ss.mode == streamPass {
		if ev.Type == schemas.ResponsesStreamResponseTypeOutputTextDone && ev.Text != nil {
			out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Counter: ss.counter,
				Texts: []Text{{Get: func() string { return *ev.Text }, Set: func(string) {}}}})
			p.record(ctx, out, schemas.RedactionPhaseOutput)
		}
		return resp, bErr, nil
	}
	switch {
	case ev.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta:
		empty := ""
		ev.Delta = &empty // held until output_text.done (see postStream)
		return resp, bErr, nil
	case ev.Type == schemas.ResponsesStreamResponseTypeOutputTextDone && ev.Text != nil:
		out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Counter: ss.counter,
			Texts: []Text{{Get: func() string { return *ev.Text }, Set: func(v string) { ev.Text = &v }}}})
		p.record(ctx, out, schemas.RedactionPhaseOutput)
		if out.Blocked {
			ss.done = true
			return nil, interventionError(st.reqType, out.Message, ""), nil
		}
		for k, v := range out.Runtime {
			ss.applied[k] = v
		}
	}
	if len(ss.applied) > 0 {
		var msgs []*schemas.ResponsesMessage
		if ev.Item != nil {
			msgs = append(msgs, ev.Item)
		}
		if ev.Response != nil {
			for i := range ev.Response.Output {
				msgs = append(msgs, &ev.Response.Output[i])
			}
		}
		for _, m := range msgs {
			for _, t := range responsesMessageTexts(m) {
				t.Set(schemas.ApplyLiteralReplacements(t.Get(), ss.applied))
			}
		}
	}
	return resp, bErr, nil
}

// ---- MCP -------------------------------------------------------------

// PreMCPHook evaluates tool-call arguments.
func (p *Plugin) PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	if req == nil || p.Reg == nil {
		return req, nil, nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Rules) == 0 {
		return req, nil, nil
	}
	args := mcpArgs(req)
	if args == nil {
		return req, nil, nil
	}
	vars := p.mcpVars(ctx, req, args)
	st := &reqState{vars: vars}
	ctx.SetValue(stateKey{}, st)
	if len(set.Applicable(TargetMCP, PhaseMCPInput)) == 0 {
		return req, nil, nil
	}
	out := set.Evaluate(Request{Target: TargetMCP, Phase: PhaseMCPInput, Vars: vars, Texts: []Text{*args}})
	p.record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		return req, &schemas.MCPPluginShortCircuit{Error: interventionError("mcp_tool_execution", out.Message, "")}, nil
	}
	return req, nil, nil
}

// PostMCPHook evaluates tool results.
func (p *Plugin) PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	st := stateOf(ctx)
	if st == nil || resp == nil || p.Reg == nil {
		return resp, bErr, nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Applicable(TargetMCP, PhaseMCPOutput)) == 0 {
		return resp, bErr, nil
	}
	var texts []Text
	if resp.ChatMessage != nil {
		texts = append(texts, chatContentTexts(resp.ChatMessage.Content)...)
	}
	if resp.ResponsesMessage != nil {
		texts = append(texts, responsesMessageTexts(resp.ResponsesMessage)...)
	}
	if len(texts) == 0 {
		return resp, bErr, nil
	}
	out := set.Evaluate(Request{Target: TargetMCP, Phase: PhaseMCPOutput, Vars: st.vars, Texts: texts})
	p.record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, interventionError("mcp_tool_execution", out.Message, ""), nil
	}
	return resp, bErr, nil
}

// ---- helpers ---------------------------------------------------------

func textRequest(t schemas.RequestType) bool {
	switch t {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest, schemas.TextCompletionRequest,
		schemas.TextCompletionStreamRequest, schemas.ResponsesRequest, schemas.ResponsesStreamRequest:
		return true
	}
	return false
}

func isStream(t schemas.RequestType) bool {
	return t == schemas.ChatCompletionStreamRequest || t == schemas.TextCompletionStreamRequest || t == schemas.ResponsesStreamRequest
}

// interventionError is the 400 guardrail_intervention answer (note 05
// §4.1). The message never contains the matched text.
func interventionError(reqType schemas.RequestType, msg, code string) *schemas.BifrostError {
	typ := "guardrail_intervention"
	e := &schemas.BifrostError{Type: &typ, StatusCode: schemas.Ptr(400), AllowFallbacks: schemas.Ptr(false),
		Error: &schemas.ErrorField{Type: &typ, Message: msg}}
	if code != "" {
		e.Error.Code = &code
	}
	e.ExtraFields.RequestType = reqType
	return e
}

// record puts an outcome on the context in the log contract's types, and
// keeps LLM reversible mappings for the log row (not when content logging
// is off for the request: then nothing of the content is stored).
func (p *Plugin) record(ctx *schemas.BifrostContext, out Outcome, phase schemas.RedactionPhase) {
	if p.Mappings != nil && len(out.Reversible) > 0 {
		if off, _ := schemas.ResolveAdminContentLogging(ctx); !off {
			p.Mappings.Add(strVal(ctx, schemas.BifrostContextKeyRequestID), phase, out.Reversible)
		}
	}
	for _, d := range out.Detections {
		schemas.AppendGuardrailDetectionOnContext(ctx, d)
	}
	for _, i := range out.Interventions {
		schemas.AppendGuardrailInterventionOnContext(ctx, i)
	}
	if len(out.Literal) == 0 && len(out.Reversible) == 0 {
		return
	}
	data, _ := schemas.RedactionDataFromContext(ctx)
	data = data.Clone()
	data.LiteralReplacements.MergePhase(phase, out.Literal)
	data.ReversibleMappings.MergePhase(phase, out.Reversible)
	schemas.SetRedactionDataOnContext(ctx, data)
}

func strVal(ctx *schemas.BifrostContext, k schemas.BifrostContextKey) string {
	s, _ := ctx.Value(k).(string)
	return s
}

func listVal(ctx *schemas.BifrostContext, k schemas.BifrostContextKey) []string {
	if l, ok := ctx.Value(k).([]string); ok {
		return l
	}
	return []string{}
}

func (p *Plugin) baseVars(ctx *schemas.BifrostContext) map[string]any {
	headers, _ := ctx.Value(schemas.BifrostContextKeyGuardrailHeaders).(map[string]string)
	if headers == nil {
		headers, _ = ctx.Value(schemas.BifrostContextKeyRequestHeaders).(map[string]string)
	}
	user := strVal(ctx, schemas.BifrostContextKeyUserID)
	role := ""
	if user != "" && p.RoleOf != nil {
		role = p.RoleOf(ctx, user)
	}
	vk := strVal(ctx, schemas.BifrostContextKeyGovernanceVirtualKeyID)
	team := strVal(ctx, schemas.BifrostContextKeyGovernanceTeamID)
	teams := listVal(ctx, schemas.BifrostContextKeyGovernanceTeamIDs)
	bus := listVal(ctx, schemas.BifrostContextKeyGovernanceBusinessUnitIDs)
	customer := strVal(ctx, schemas.BifrostContextKeyGovernanceCustomerID)
	return map[string]any{
		"headers": headers, "virtual_key": vk, "user": user, "team": team, "teams": teams,
		"business_units": bus, "customer": customer, "role": role,
	}
}

func (p *Plugin) llmVars(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) map[string]any {
	v := p.baseVars(ctx)
	provider, model, _ := req.GetRequestFields()
	v["provider"], v["model"] = string(provider), model
	var params any
	switch {
	case req.ChatRequest != nil:
		params = req.ChatRequest.Params
	case req.ResponsesRequest != nil:
		params = req.ResponsesRequest.Params
	case req.TextCompletionRequest != nil:
		params = req.TextCompletionRequest.Params
	}
	m := map[string]any{}
	if params != nil {
		if b, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(b, &m)
		}
	}
	v["params"] = m
	tier, _ := m["service_tier"].(string)
	v["service_tier"] = tier
	return v
}

func (p *Plugin) mcpVars(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest, args *Text) map[string]any {
	v := p.baseVars(ctx)
	v["mcp_client"], v["mcp_tool"] = req.ClientName, req.GetToolName()
	m := map[string]any{}
	_ = json.Unmarshal([]byte(args.Get()), &m)
	v["mcp_arguments"] = m
	return v
}

// mcpArgs is the tool call's arguments (JSON text); nil when the request
// isn't a tool call.
func mcpArgs(req *schemas.BifrostMCPRequest) *Text {
	if tc := req.ChatAssistantMessageToolCall; tc != nil {
		return &Text{Get: func() string { return tc.Function.Arguments }, Set: func(s string) { tc.Function.Arguments = s }}
	}
	if tm := req.ResponsesToolMessage; tm != nil && tm.Arguments != nil {
		return &Text{Get: func() string { return *tm.Arguments }, Set: func(s string) { tm.Arguments = &s }}
	}
	return nil
}

func strText(p **string) Text {
	return Text{Get: func() string { return **p }, Set: func(s string) { *p = &s }}
}

func chatContentTexts(c *schemas.ChatMessageContent) []Text {
	if c == nil {
		return nil
	}
	var out []Text
	if c.ContentStr != nil {
		out = append(out, strText(&c.ContentStr))
	}
	for i := range c.ContentBlocks {
		if c.ContentBlocks[i].Text != nil {
			out = append(out, strText(&c.ContentBlocks[i].Text))
		}
	}
	return out
}

func responsesMessageTexts(m *schemas.ResponsesMessage) []Text {
	if m == nil {
		return nil
	}
	var out []Text
	if c := m.Content; c != nil {
		if c.ContentStr != nil {
			out = append(out, strText(&c.ContentStr))
		}
		for i := range c.ContentBlocks {
			if c.ContentBlocks[i].Text != nil {
				out = append(out, strText(&c.ContentBlocks[i].Text))
			}
		}
	}
	if tm := m.ResponsesToolMessage; tm != nil && tm.Output != nil && tm.Output.ResponsesToolCallOutputStr != nil {
		out = append(out, strText(&tm.Output.ResponsesToolCallOutputStr))
	}
	return out
}

// requestTexts are the text parts of a request's conversation (every
// message, whatever its role: earlier turns can carry the same data).
func requestTexts(req *schemas.BifrostRequest) []Text {
	var out []Text
	switch {
	case req.ChatRequest != nil:
		for i := range req.ChatRequest.Input {
			out = append(out, chatContentTexts(req.ChatRequest.Input[i].Content)...)
		}
	case req.ResponsesRequest != nil:
		for i := range req.ResponsesRequest.Input {
			out = append(out, responsesMessageTexts(&req.ResponsesRequest.Input[i])...)
		}
	case req.TextCompletionRequest != nil && req.TextCompletionRequest.Input != nil:
		in := req.TextCompletionRequest.Input
		if in.PromptStr != nil {
			out = append(out, strText(&in.PromptStr))
		}
		for i := range in.PromptArray {
			i := i
			out = append(out, Text{Get: func() string { return in.PromptArray[i] }, Set: func(s string) { in.PromptArray[i] = s }})
		}
	}
	return out
}

func responseTexts(resp *schemas.BifrostResponse) []Text {
	var out []Text
	switch {
	case resp.ChatResponse != nil:
		for i := range resp.ChatResponse.Choices {
			c := &resp.ChatResponse.Choices[i]
			if c.ChatNonStreamResponseChoice != nil && c.Message != nil {
				out = append(out, chatContentTexts(c.Message.Content)...)
			}
		}
	case resp.TextCompletionResponse != nil:
		for i := range resp.TextCompletionResponse.Choices {
			c := &resp.TextCompletionResponse.Choices[i]
			if c.TextCompletionResponseChoice != nil && c.Text != nil {
				out = append(out, strText(&c.TextCompletionResponseChoice.Text))
			}
		}
	case resp.ResponsesResponse != nil:
		for i := range resp.ResponsesResponse.Output {
			out = append(out, responsesMessageTexts(&resp.ResponsesResponse.Output[i])...)
		}
	}
	return out
}

func streamChoices(resp *schemas.BifrostResponse) []*schemas.BifrostResponseChoice {
	var out []*schemas.BifrostResponseChoice
	if resp.ChatResponse != nil {
		for i := range resp.ChatResponse.Choices {
			out = append(out, &resp.ChatResponse.Choices[i])
		}
	}
	if resp.TextCompletionResponse != nil {
		for i := range resp.TextCompletionResponse.Choices {
			out = append(out, &resp.TextCompletionResponse.Choices[i])
		}
	}
	return out
}

func deltaOf(c *schemas.BifrostResponseChoice) *string {
	if c.ChatStreamResponseChoice != nil && c.Delta != nil {
		return c.Delta.Content
	}
	if c.TextCompletionResponseChoice != nil {
		return c.Text
	}
	return nil
}

func setDelta(c *schemas.BifrostResponseChoice, s string) {
	if c.ChatStreamResponseChoice != nil && c.Delta != nil {
		c.Delta.Content = &s
	}
	if c.TextCompletionResponseChoice != nil {
		c.Text = &s
	}
}

func rawBody(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) []byte {
	if use, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !use {
		return nil
	}
	switch {
	case req.ChatRequest != nil:
		return req.ChatRequest.RawRequestBody
	case req.ResponsesRequest != nil:
		return req.ResponsesRequest.RawRequestBody
	case req.TextCompletionRequest != nil:
		return req.TextCompletionRequest.RawRequestBody
	}
	return nil
}

// rewriteRaw carries runtime replacements into a raw passthrough body with
// the integration's rewriter; without one the request can't be redacted.
func rewriteRaw(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, repl map[string]string) error {
	rw, _ := ctx.Value(schemas.BifrostContextKeyRawRequestBodyTextRewriter).(schemas.RawRequestBodyTextRewriter)
	if rw == nil {
		return errNoRewriter
	}
	body := append([]byte(nil), rawBody(ctx, req)...)
	out, err := rw(body, repl)
	if err != nil {
		return err
	}
	switch {
	case req.ChatRequest != nil:
		req.ChatRequest.RawRequestBody = out
	case req.ResponsesRequest != nil:
		req.ResponsesRequest.RawRequestBody = out
	case req.TextCompletionRequest != nil:
		req.TextCompletionRequest.RawRequestBody = out
	}
	return nil
}

type rawErr string

func (e rawErr) Error() string { return string(e) }

const errNoRewriter = rawErr("raw passthrough body has no text rewriter")
