package guardrails

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

// PluginName is the guardrail plugin's registered name.
const PluginName = "gateway-guardrails"

// DefaultHoldback is the least a redact-only output stream keeps back
// (characters); profiles may ask for more (a pattern's
// streaming_holdback_chars).
const DefaultHoldback = 64

// Plugin enforces the guardrail rules on LLM and MCP traffic (note 05 §5).
//
// Input is evaluated once per request in PreRequestHook (its rewrites are
// committed for every fallback attempt); a block is answered from
// PreLLMHook with a 400 guardrail_intervention short-circuit. Requests of
// a type the plugin can't read are refused when an input rule selects
// them (fail closed). Output is evaluated in PostLLMHook: whole responses
// directly; streams by the strategy the matched rules need:
//   - rules that may block: the stream is held (chunks go out with their
//     text, tool calls and logprobs removed) and everything is released in
//     the final chunk, or the stream ends with the block error;
//   - rules that may only redact: content is released as it is scanned,
//     minus a holdback tail; tool calls, refusals and reasoning are held
//     to the end;
//   - otherwise chunks pass and the text is evaluated at the end, for the
//     logs.
//
// Results go on the context in the log contract's types
// (GuardrailMetadata, RedactionData); the logging plugin copies them to
// the request's log row when its content is logged.
type Plugin struct {
	Reg *Registry
	// RoleOf returns a user's role ID for the CEL `role` variable.
	RoleOf   func(ctx context.Context, userID string) string
	Holdback int
	// Callbacks checks the tokens custom guardrails send when they call
	// the gateway themselves; nil accepts none.
	Callbacks *Callbacks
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
	// draws keeps the request's sampling decisions for every evaluation.
	draws map[string]bool
	out   *streamState
}

func newState(vars map[string]any, t schemas.RequestType) *reqState {
	return &reqState{vars: vars, reqType: t, stream: isStream(t), draws: map[string]bool{}}
}

// choiceAcc is what a stream choice has produced so far.
type choiceAcc struct {
	content   strings.Builder // all of it (pass, hold) or the unreleased tail (holdback)
	refusal   strings.Builder
	reasoning strings.Builder
	tools     map[int]*toolAcc
	order     []int
	finish    *string
}

type toolAcc struct {
	id, typ, name *string
	args          strings.Builder
}

type streamState struct {
	set     *Set // the rules as the stream started
	attempt int  // fallback index the state belongs to
	mode    int  // streamPass, streamHold, streamHoldback
	hold    int  // holdback characters
	counter map[string]int
	choices map[int]*choiceAcc
	order   []int
	// Responses streams: replacements made when a text was evaluated,
	// applied to the later events that repeat it.
	applied   map[string]string
	evaluated bool
	done      bool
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

func attemptOf(ctx *schemas.BifrostContext) int {
	n, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
	return n
}

// ---- LLM -------------------------------------------------------------

// PreRequestHook evaluates the input phase once per request.
func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if req == nil || p.Reg == nil {
		return nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Rules) == 0 {
		return nil
	}
	if p.callbackCall(ctx) {
		return nil // a custom guardrail's own call: governed, logged, not guarded again
	}
	st := newState(p.llmVars(ctx, req), req.RequestType)
	ctx.SetValue(stateKey{}, st)
	if !textRequest(req.RequestType) {
		if contentRequest(req.RequestType) {
			st.block = p.refuseUnreadable(set, st, req.RequestType)
		}
		return nil
	}
	if len(set.Applicable(TargetLLM, PhaseInput)) == 0 {
		return nil
	}
	texts := requestTexts(req)
	out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseInput, Vars: st.vars, Texts: texts, Draws: st.draws})
	record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		st.block = interventionError(req.RequestType, out.Message, out.Code)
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

// refuseUnreadable fails closed for a content-bearing request the plugin
// can't read (passthrough, embeddings, realtime, …) when an input rule
// selects it.
func (p *Plugin) refuseUnreadable(set *Set, st *reqState, t schemas.RequestType) *schemas.BifrostError {
	for _, r := range set.Applicable(TargetLLM, PhaseInput) {
		if !sampled(st.draws, fmt.Sprintf("r%d", r.Row.ID), r.Row.SamplingRate, defaultDraw) {
			continue
		}
		ok, err := Matches(r.Program, Vars(TargetLLM, st.vars))
		if ok || (err != nil && r.Row.FailClosed) {
			return interventionError(t, fmt.Sprintf("Blocked by guardrail rule %q: %s requests can't be inspected", r.Row.Name, t), "guardrail_unavailable")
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
	if st.stream {
		return p.postStream(ctx, st, resp, bErr)
	}
	set := p.Reg.Get()
	if resp == nil || set == nil || len(set.Applicable(TargetLLM, PhaseOutput)) == 0 {
		return resp, bErr, nil
	}
	texts := responseTexts(resp)
	if len(texts) == 0 {
		return resp, bErr, nil
	}
	out := set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Texts: texts, Draws: st.draws})
	record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, interventionError(st.reqType, out.Message, out.Code), nil
	}
	return resp, bErr, nil
}

func isFinal(ctx *schemas.BifrostContext) bool {
	b, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	return b
}

func (p *Plugin) newStream(ctx *schemas.BifrostContext) *streamState {
	set := p.Reg.Get()
	ss := &streamState{set: set, attempt: attemptOf(ctx), counter: map[string]int{}, choices: map[int]*choiceAcc{}, applied: map[string]string{}}
	if set == nil || len(set.Applicable(TargetLLM, PhaseOutput)) == 0 {
		ss.set = nil
		return ss
	}
	block, redact := set.CanAct(TargetLLM, PhaseOutput)
	switch {
	case block:
		ss.mode = streamHold
	case redact:
		ss.mode = streamHoldback
	}
	ss.hold = max(p.Holdback, DefaultHoldback, set.Holdback(TargetLLM, PhaseOutput))
	return ss
}

func (ss *streamState) choice(i int) *choiceAcc {
	c := ss.choices[i]
	if c == nil {
		c = &choiceAcc{tools: map[int]*toolAcc{}}
		ss.choices[i] = c
		ss.order = append(ss.order, i)
	}
	return c
}

func (p *Plugin) postStream(ctx *schemas.BifrostContext, st *reqState, resp *schemas.BifrostResponse, bErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	// A failed attempt (the provider's error, or a fallback starting)
	// leaves nothing to carry over: the next attempt starts afresh.
	if bErr != nil {
		st.out = nil
		return resp, bErr, nil
	}
	if st.out == nil || st.out.attempt != attemptOf(ctx) {
		st.out = p.newStream(ctx)
	}
	ss := st.out
	if ss.done || ss.set == nil {
		return resp, bErr, nil
	}
	final := isFinal(ctx)
	if resp != nil && resp.ResponsesStreamResponse != nil {
		return p.postResponsesStream(ctx, st, resp, final)
	}
	var choices []*schemas.BifrostResponseChoice
	if resp != nil {
		choices = streamChoices(resp)
	}
	for _, c := range choices {
		acc := ss.choice(c.Index)
		if c.FinishReason != nil {
			acc.finish = c.FinishReason
		}
		if d := c.TextCompletionResponseChoice; d != nil && d.Text != nil {
			acc.content.WriteString(*d.Text)
		}
		if c.ChatStreamResponseChoice == nil || c.Delta == nil {
			continue
		}
		d := c.Delta
		if d.Content != nil {
			acc.content.WriteString(*d.Content)
		}
		if d.Refusal != nil {
			acc.refusal.WriteString(*d.Refusal)
		}
		if d.Reasoning != nil {
			acc.reasoning.WriteString(*d.Reasoning)
		}
		for _, tc := range d.ToolCalls {
			t := acc.tools[int(tc.Index)]
			if t == nil {
				t = &toolAcc{}
				acc.tools[int(tc.Index)] = t
				acc.order = append(acc.order, int(tc.Index))
			}
			if tc.ID != nil {
				t.id = tc.ID
			}
			if tc.Type != nil {
				t.typ = tc.Type
			}
			if tc.Function.Name != nil {
				t.name = tc.Function.Name
			}
			t.args.WriteString(tc.Function.Arguments)
		}
	}
	if ss.mode == streamPass {
		if final {
			if _, e := p.finishStream(ctx, st, nil); e != nil {
				return resp, e, nil
			}
		}
		return resp, bErr, nil
	}
	if final {
		r, e := p.finishStream(ctx, st, resp)
		return r, e, nil
	}
	// Held or held back: only scanned content leaves now.
	for _, c := range choices {
		c.LogProbs = nil
		release := ""
		if ss.mode == streamHoldback {
			release = p.releaseContent(ctx, st, ss.choice(c.Index))
		}
		if c.TextCompletionResponseChoice != nil {
			c.Text = &release
		}
		if c.ChatStreamResponseChoice != nil && c.Delta != nil {
			c.Delta.Content = &release
			c.Delta.Refusal, c.Delta.Reasoning, c.Delta.ReasoningDetails, c.Delta.ToolCalls = nil, nil, nil, nil
		}
	}
	return resp, nil, nil
}

// releaseContent returns the part of a choice's unreleased content that
// can leave now: all but the holdback tail, cut before any match that
// straddles it, redacted.
func (p *Plugin) releaseContent(ctx *schemas.BifrostContext, st *reqState, acc *choiceAcc) string {
	ss := st.out
	pending := acc.content.String()
	n := utf8.RuneCountInString(pending)
	if n <= ss.hold {
		return ""
	}
	cut := runeOffset(pending, n-ss.hold)
	cut = ss.set.SafeCut(TargetLLM, PhaseOutput, pending, cut)
	if cut <= 0 {
		return ""
	}
	release := pending[:cut]
	out := ss.set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter,
		Texts: []Text{{Get: func() string { return release }, Set: func(v string) { release = v }}}})
	record(ctx, out, schemas.RedactionPhaseOutput)
	rest := pending[cut:]
	acc.content.Reset()
	acc.content.WriteString(rest)
	return release
}

func runeOffset(s string, n int) int {
	i := 0
	for off := range s {
		if i == n {
			return off
		}
		i++
	}
	return len(s)
}

// finishStream evaluates what a stream holds at its end: everything
// (pass, hold) or the unreleased content tail plus held tool calls,
// refusals and reasoning (holdback). Hold and holdback release it in the
// final chunk (resp; nil in pass mode, which only records).
func (p *Plugin) finishStream(ctx *schemas.BifrostContext, st *reqState, resp *schemas.BifrostResponse) (*schemas.BifrostResponse, *schemas.BifrostError) {
	ss := st.out
	ss.done = true
	type released struct {
		content, refusal, reasoning string
		args                        map[int]string
	}
	rel := map[int]*released{}
	var texts []Text
	for _, i := range ss.order {
		acc := ss.choices[i]
		r := &released{content: acc.content.String(), refusal: acc.refusal.String(), reasoning: acc.reasoning.String(), args: map[int]string{}}
		rel[i] = r
		texts = append(texts, Text{Get: func() string { return r.content }, Set: func(v string) { r.content = v }},
			Text{Get: func() string { return r.refusal }, Set: func(v string) { r.refusal = v }},
			Text{Get: func() string { return r.reasoning }, Set: func(v string) { r.reasoning = v }})
		for _, ti := range acc.order {
			ti := ti
			r.args[ti] = acc.tools[ti].args.String()
			texts = append(texts, jsonTexts(func() string { return r.args[ti] }, func(v string) { r.args[ti] = v })...)
		}
	}
	out := ss.set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter, Texts: texts})
	record(ctx, out, schemas.RedactionPhaseOutput)
	if ss.mode == streamPass {
		return nil, nil
	}
	if out.Blocked {
		return nil, interventionError(st.reqType, out.Message, out.Code)
	}
	if resp == nil {
		resp = &schemas.BifrostResponse{}
	}
	// One final chunk carries what was held of every choice, keeping
	// whatever else the provider's final chunk carried (usage, ids).
	if st.reqType == schemas.TextCompletionStreamRequest {
		if resp.TextCompletionResponse == nil {
			resp.TextCompletionResponse = &schemas.BifrostTextCompletionResponse{}
		}
		var cs []schemas.BifrostResponseChoice
		for _, i := range ss.order {
			text := rel[i].content
			cs = append(cs, schemas.BifrostResponseChoice{Index: i, FinishReason: ss.choices[i].finish,
				TextCompletionResponseChoice: &schemas.TextCompletionResponseChoice{Text: &text}})
		}
		resp.TextCompletionResponse.Choices = cs
		return resp, nil
	}
	if resp.ChatResponse == nil {
		resp.ChatResponse = &schemas.BifrostChatResponse{}
	}
	var cs []schemas.BifrostResponseChoice
	for _, i := range ss.order {
		acc, r := ss.choices[i], rel[i]
		content := r.content
		d := &schemas.ChatStreamResponseChoiceDelta{Content: &content}
		if ss.mode == streamHold {
			d.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
		}
		if r.refusal != "" {
			v := r.refusal
			d.Refusal = &v
		}
		if r.reasoning != "" {
			v := r.reasoning
			d.Reasoning = &v
		}
		for _, ti := range acc.order {
			t := acc.tools[ti]
			d.ToolCalls = append(d.ToolCalls, schemas.ChatAssistantMessageToolCall{Index: uint16(ti), ID: t.id, Type: t.typ,
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: t.name, Arguments: r.args[ti]}})
		}
		cs = append(cs, schemas.BifrostResponseChoice{Index: i, FinishReason: acc.finish,
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: d}})
	}
	resp.ChatResponse.Choices = cs
	return resp, nil
}

// postResponsesStream: Responses-API streams. With rules that may act,
// every delta (text, refusal, reasoning, function-call arguments) goes out
// blank and without logprobs; the text is evaluated at its .done event,
// which the client receives rewritten, and the later events repeating it
// (content_part.done, output_item.done, response.completed) get the same
// replacements. A stream that never sent a .done event is evaluated on
// its completed response.
func (p *Plugin) postResponsesStream(ctx *schemas.BifrostContext, st *reqState, resp *schemas.BifrostResponse, final bool) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	ss := st.out
	ev := resp.ResponsesStreamResponse
	enforce := ss.mode != streamPass
	var blockMsg, blockCode string
	evaluate := func(texts []Text) bool {
		if len(texts) == 0 {
			return false
		}
		if !enforce {
			for i := range texts {
				texts[i].Set = func(string) {}
			}
		}
		ss.evaluated = true
		out := ss.set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter, Texts: texts})
		record(ctx, out, schemas.RedactionPhaseOutput)
		for k, v := range out.Runtime {
			ss.applied[k] = v
		}
		blockMsg, blockCode = out.Message, out.Code
		return out.Blocked && enforce
	}
	blocked := func() (*schemas.BifrostResponse, *schemas.BifrostError, error) {
		ss.done = true
		return nil, interventionError(st.reqType, blockMsg, blockCode), nil
	}
	if enforce && ev.Delta != nil {
		empty := ""
		ev.Delta, ev.LogProbs = &empty, nil // held until the .done event
		return resp, nil, nil
	}
	if enforce {
		ev.LogProbs = nil
	}
	// Evaluate the complete values .done events carry.
	var doneTexts []Text
	if ev.Text != nil && strings.HasSuffix(string(ev.Type), ".done") {
		doneTexts = append(doneTexts, strText(&ev.Text))
	}
	if ev.Refusal != nil && strings.HasSuffix(string(ev.Type), ".done") {
		doneTexts = append(doneTexts, strText(&ev.Refusal))
	}
	if ev.Arguments != nil && strings.HasSuffix(string(ev.Type), ".done") {
		doneTexts = append(doneTexts, jsonTexts(func() string { return *ev.Arguments }, func(s string) { ev.Arguments = &s })...)
	}
	if evaluate(doneTexts) {
		return blocked()
	}
	// A completed response with nothing evaluated yet: evaluate its output.
	if ev.Response != nil && !ss.evaluated && (final || strings.HasPrefix(string(ev.Type), "response.completed")) {
		var texts []Text
		for i := range ev.Response.Output {
			texts = append(texts, responsesMessageTexts(&ev.Response.Output[i])...)
		}
		if evaluate(texts) {
			return blocked()
		}
	}
	if enforce && len(ss.applied) > 0 {
		var texts []Text
		if ev.Part != nil {
			texts = append(texts, blockTexts(ev.Part)...)
		}
		if ev.Item != nil {
			texts = append(texts, responsesMessageTexts(ev.Item)...)
		}
		if ev.Response != nil {
			for i := range ev.Response.Output {
				texts = append(texts, responsesMessageTexts(&ev.Response.Output[i])...)
			}
		}
		for _, t := range texts {
			if v := schemas.ApplyLiteralReplacements(t.Get(), ss.applied); v != t.Get() {
				t.Set(v)
			}
		}
	}
	if final {
		ss.done = true
	}
	return resp, nil, nil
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
	texts, raw := mcpArgTexts(req)
	st := newState(p.mcpVars(ctx, req, raw), schemas.MCPToolExecutionRequest)
	ctx.SetValue(stateKey{}, st)
	if len(texts) == 0 || len(set.Applicable(TargetMCP, PhaseMCPInput)) == 0 {
		return req, nil, nil
	}
	out := set.Evaluate(Request{Target: TargetMCP, Phase: PhaseMCPInput, Vars: st.vars, Texts: texts, Draws: st.draws})
	record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		return req, &schemas.MCPPluginShortCircuit{Error: interventionError(schemas.MCPToolExecutionRequest, out.Message, out.Code)}, nil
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
		texts = append(texts, chatMessageTexts(resp.ChatMessage)...)
	}
	if resp.ResponsesMessage != nil {
		texts = append(texts, responsesMessageTexts(resp.ResponsesMessage)...)
	}
	if len(texts) == 0 {
		return resp, bErr, nil
	}
	out := set.Evaluate(Request{Target: TargetMCP, Phase: PhaseMCPOutput, Vars: st.vars, Texts: texts, Draws: st.draws})
	record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, interventionError(schemas.MCPToolExecutionRequest, out.Message, out.Code), nil
	}
	return resp, bErr, nil
}

// ---- helpers ---------------------------------------------------------

func defaultDraw() int { return randIntN(100) }

// callbackCall reports a request a custom guardrail made with a live
// callback token.
func (p *Plugin) callbackCall(ctx *schemas.BifrostContext) bool {
	if p.Callbacks == nil {
		return false
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyRequestHeaders).(map[string]string)
	_, ok := p.Callbacks.Check(headers[CallbackHeader])
	return ok
}

func textRequest(t schemas.RequestType) bool {
	switch t {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest, schemas.TextCompletionRequest,
		schemas.TextCompletionStreamRequest, schemas.ResponsesRequest, schemas.ResponsesStreamRequest, schemas.CountTokensRequest:
		return true
	}
	return false
}

// contentRequest lists the request types that carry content the plugin
// can't read; an input rule that selects one refuses it.
func contentRequest(t schemas.RequestType) bool {
	switch t {
	case schemas.EmbeddingRequest, schemas.RerankRequest, schemas.SpeechRequest, schemas.SpeechStreamRequest,
		schemas.ImageGenerationRequest, schemas.ImageGenerationStreamRequest, schemas.ImageEditRequest, schemas.ImageEditStreamRequest,
		schemas.VideoGenerationRequest, schemas.VideoEditRequest, schemas.VideoRemixRequest, schemas.BatchCreateRequest,
		schemas.FileUploadRequest, schemas.CachedContentCreateRequest, schemas.CachedContentUpdateRequest,
		schemas.ContainerFileCreateRequest, schemas.DecisionRequest, schemas.OCRRequest, schemas.CompactionRequest,
		schemas.RelayRequest, schemas.PassthroughRequest, schemas.PassthroughStreamRequest, schemas.UnknownRequest,
		schemas.WebSocketResponsesRequest, schemas.RealtimeRequest, schemas.LiveRequest, schemas.LiveContentRequest, schemas.LiveSidebandRequest:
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

// record puts an outcome on the context in the log contract's types. The
// logging plugin copies the redaction data to the log row only when the
// row's content is logged; the log hook stores reversible mappings from
// there (Reveal) and applies literal replacements to the row.
func record(ctx *schemas.BifrostContext, out Outcome, phase schemas.RedactionPhase) {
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

func (p *Plugin) mcpVars(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest, rawArgs string) map[string]any {
	v := p.baseVars(ctx)
	v["mcp_client"], v["mcp_tool"] = req.ClientName, req.GetToolName()
	m := map[string]any{}
	_ = json.Unmarshal([]byte(rawArgs), &m)
	v["mcp_arguments"] = m
	return v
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
