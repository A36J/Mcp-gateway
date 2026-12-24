package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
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
//   - rules that may block or transform: the stream is held (chunks go out with their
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
	// Caller runs custom guardrails; nil skips them (a rule that fails
	// closed then blocks).
	Caller Caller
	// CallbackURL is the base URL custom guardrails reach the gateway at.
	CallbackURL string
	// Headers are the request headers custom guardrails receive
	// (lower-case).
	Headers []string
	// Resolve settles who is calling, for a request that reaches this
	// plugin before governance did; nil when nothing does.
	Resolve func(ctx *schemas.BifrostContext, provider schemas.ModelProvider)
	// OnError reports a custom guardrail that couldn't be evaluated.
	OnError func(error)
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
	// convo is the conversation as the model received it, for custom
	// output guardrails; nil when there are none.
	convo *gv1.Built
	// mcp is the tool call being guarded.
	mcp *gv1.MCP
	// frames cuts a passthrough answer into events; nil for other requests.
	frames *frameReader
}

func newState(vars map[string]any, t schemas.RequestType) *reqState {
	return &reqState{vars: vars, reqType: t, stream: isStream(t), draws: map[string]bool{}}
}

// choiceAcc is what a stream choice has produced so far.
type choiceAcc struct {
	released strings.Builder // holdback: the original of what has left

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
	applied map[string]string
	checked map[string]bool // content already evaluated, or its rewrite (gv1.PieceKey)
	done    bool
	// parts are transformed tool-call arguments, by their original JSON.
	parts map[string]string
	// Passthrough answers: values already evaluated, or their rewrite, and
	// the values a rule replaced as a whole.
	values map[string]bool
	whole  map[string]string
	// every is how many new characters custom redactors wait for.
	every int
	// seq counts the calls made for the stream.
	seq int
	// blocked is a Responses stream's block, answered in its last event.
	blocked *schemas.BifrostError
	// calls are the tool calls a Responses stream announced, by item.
	calls map[string]streamCall
	// textDone are output_text.done events that wait for their part's end
	// (see heldText), by item and content index.
	textDone map[string]*schemas.BifrostResponsesStreamResponse
}

type streamCall struct{ id, name string }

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
	if listsModels(req) {
		return nil
	}
	if req.PassthroughRequest != nil && p.Resolve != nil {
		// Governance settles who is calling before this hook, except for
		// passthrough requests, and the rules select on it.
		p.Resolve(ctx, req.PassthroughRequest.Provider)
	}
	// view is what the rules read: the request, or the one a passthrough
	// body holds.
	view, answer := req, req.RequestType
	inner, socket := passthroughBody(req)
	if inner != nil {
		view = inner
		if socket {
			answer = schemas.WebSocketResponsesRequest
		}
	}
	st := newState(p.llmVars(ctx, view), req.RequestType)
	if inner != nil && !socket && req.RequestType == schemas.PassthroughStreamRequest {
		st.frames = &frameReader{}
	}
	ctx.SetValue(stateKey{}, st)
	if unreadableOutput(answer) && st.frames == nil {
		if st.block = p.refuseUnreadable(set, st, answer, PhaseOutput); st.block != nil {
			return nil
		}
	}
	if !textRequest(view.RequestType) {
		if contentRequest(req.RequestType) {
			st.block = p.refuseUnreadable(set, st, req.RequestType, PhaseInput)
		}
		return nil
	}
	_, mediaIn := set.Custom(TargetLLM, PhaseInput)
	outCustom, mediaOut := set.Custom(TargetLLM, PhaseOutput)
	full := gv1.Options{IncludeReasoning: true, IncludeMedia: mediaIn || mediaOut}
	convo := gv1.FromRequest(view, full)
	if inner != nil {
		addUnmapped(convo, req.PassthroughRequest.Body)
	}
	if outCustom {
		st.convo = convo
	}
	if len(set.Applicable(TargetLLM, PhaseInput)) == 0 {
		return nil
	}
	out := p.evaluate(ctx, set, Request{Target: TargetLLM, Phase: PhaseInput, Vars: st.vars, Texts: slotTexts(convo.Slots), Slots: convo.Slots, Draws: st.draws,
		Calls: p.calls(ctx, st, PhaseInput, nil, []unit{{input: convo}})})
	record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		st.block = interventionError(req.RequestType, out.Message, out.Code)
		return nil
	}
	if !out.Rewritten {
		return nil
	}
	if outCustom {
		st.convo = gv1.FromRequest(view, full) // what the model gets
	}
	if inner != nil {
		if len(out.Parts) > 0 || rewritePassthrough(ctx, req.PassthroughRequest, out.Runtime) != nil {
			st.block = interventionError(req.RequestType, "Blocked by guardrail: the request's content could not be redacted", codeUnavailable)
		}
		return nil
	}
	if req.RequestType == schemas.WebSocketResponsesRequest {
		// This route sends the client's own bytes to the provider.
		st.block = interventionError(req.RequestType, "Blocked by guardrail: content can't be redacted on a WebSocket connection; send the request over HTTP", codeUnavailable)
		return nil
	}
	if rawBody(ctx, req) != nil {
		// Raw passthrough sends the client's bytes, not the rewritten
		// request: carry the replacements into them, or refuse. Rewritten
		// tool-call arguments can't be carried over.
		if len(out.Parts) > 0 || rewriteRaw(ctx, req, out.Runtime) != nil {
			st.block = interventionError(req.RequestType, "Blocked by guardrail: the request's content could not be redacted", codeUnavailable)
		}
	}
	return nil
}

// refuseUnreadable fails closed for a content-bearing request the plugin
// can't read (passthrough, embeddings, realtime, …) when an input rule
// selects it, or when an output rule that could act on the answer does.
func (p *Plugin) refuseUnreadable(set *Set, st *reqState, t schemas.RequestType, phase string) *schemas.BifrostError {
	for _, r := range set.Applicable(TargetLLM, phase) {
		if phase == PhaseOutput && !r.acts(phase) {
			continue
		}
		if !sampled(st.draws, fmt.Sprintf("r%d", r.Row.ID), r.Row.SamplingRate, defaultDraw) {
			continue
		}
		ok, err := r.matches(TargetLLM, st.vars)
		if ok || (err != nil && r.Row.FailClosed) {
			msg := fmt.Sprintf("Blocked by guardrail rule %q: %s requests can't be inspected", r.Row.Name, t)
			if t == schemas.WebSocketResponsesRequest {
				msg = fmt.Sprintf("Blocked by guardrail rule %q: answers on a WebSocket connection can't be checked; send the request over HTTP", r.Row.Name)
			}
			return interventionError(t, msg, codeUnavailable)
		}
	}
	return nil
}

// PreLLMHook answers a blocked request.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	st := stateOf(ctx)
	if st == nil {
		// Routes that skip the pre-request hooks (Responses over WebSocket).
		// It does nothing when there are no rules or for a guardrail's own call.
		_ = p.PreRequestHook(ctx, req)
		st = stateOf(ctx)
	}
	if st != nil && st.block != nil {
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
	if st.frames != nil {
		return p.postPassthrough(ctx, st, resp, bErr)
	}
	if st.stream {
		return p.postStream(ctx, st, resp, bErr)
	}
	set := p.Reg.Get()
	if resp == nil || set == nil || len(set.Applicable(TargetLLM, PhaseOutput)) == 0 {
		return resp, bErr, nil
	}
	texts, slots, units := choiceUnits(gv1.FromResponse(resp))
	if len(units) == 0 {
		return resp, bErr, nil
	}
	out := p.evaluate(ctx, set, Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Texts: texts, Slots: slots, Draws: st.draws,
		Calls: p.calls(ctx, st, PhaseOutput, nil, units)})
	record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, blockedOutput(st.reqType, out, resp), nil
	}
	if out.Rewritten {
		dropCopies(resp, out)
	}
	return resp, bErr, nil
}

// dropCopies removes what else in a rewritten answer still holds the
// original text: the provider's raw answer, token logprobs and citations'
// quotes.
func dropCopies(resp *schemas.BifrostResponse, out Outcome) {
	if x := resp.GetExtraFields(); x != nil {
		x.RawResponse = nil
	}
	if r := resp.ChatResponse; r != nil {
		for i := range r.Choices {
			r.Choices[i].LogProbs = nil
		}
	}
	if r := resp.TextCompletionResponse; r != nil {
		for i := range r.Choices {
			r.Choices[i].LogProbs = nil
		}
	}
	if r := resp.ResponsesResponse; r != nil {
		for i := range r.Output {
			cleanItem(&r.Output[i], out.Runtime)
		}
	}
}

// cleanItem drops an item's logprobs and redacts its citations.
func cleanItem(m *schemas.ResponsesMessage, repl map[string]string) {
	if m.Content == nil {
		return
	}
	for i := range m.Content.ContentBlocks {
		cleanPart(&m.Content.ContentBlocks[i], repl)
	}
}

func cleanPart(b *schemas.ResponsesMessageContentBlock, repl map[string]string) {
	t := b.ResponsesOutputMessageContentText
	if t == nil {
		return
	}
	if t.LogProbs != nil {
		t.LogProbs = []schemas.ResponsesOutputMessageContentTextLogProb{}
	}
	for i := range t.Annotations {
		cleanAnnotation(&t.Annotations[i], repl)
	}
}

func cleanAnnotation(a *schemas.ResponsesOutputMessageContentTextAnnotation, repl map[string]string) {
	for _, f := range []**string{&a.Text, &a.Title, &a.Filename, &a.URL, &a.Source} {
		if *f != nil {
			v := schemas.ApplyLiteralReplacements(**f, repl)
			*f = &v
		}
	}
	for j := range a.SourceContent {
		a.SourceContent[j] = schemas.ApplyLiteralReplacements(a.SourceContent[j], repl)
	}
}

// dropRaw keeps a guarded stream's provider frames from reaching the
// client: some routes forward them instead of the event.
func dropRaw(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) {
	if resp != nil {
		if x := resp.GetExtraFields(); x != nil {
			x.RawResponse = nil
		}
	}
	if use, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); use {
		// The request has been sent; from here the key only tells the route
		// to forward frames.
		ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, false)
	}
}

// choiceUnits turns mapped answers into the texts, slots and call units
// of one evaluation.
func choiceUnits(choices []gv1.Choice) (texts []Text, slots map[string]gv1.Slot, units []unit) {
	slots = map[string]gv1.Slot{}
	for i := range choices {
		for k, v := range choices[i].Slots {
			slots[k] = v
		}
		units = append(units, unit{output: &choices[i]})
	}
	return slotTexts(slots), slots, units
}

// blockedOutput is the block error for an answer the provider already
// produced: it carries the answer's usage, so the tokens are still charged.
func blockedOutput(t schemas.RequestType, out Outcome, resp *schemas.BifrostResponse) *schemas.BifrostError {
	e := interventionError(t, out.Message, out.Code)
	e.ExtraFields.BilledUsage = usageOf(resp)
	return e
}

func usageOf(resp *schemas.BifrostResponse) *schemas.BifrostLLMUsage {
	if resp == nil {
		return nil
	}
	switch {
	case resp.ChatResponse != nil:
		return resp.ChatResponse.Usage
	case resp.TextCompletionResponse != nil:
		return resp.TextCompletionResponse.Usage
	case resp.ResponsesResponse != nil:
		return resp.ResponsesResponse.Usage.ToBifrostLLMUsage()
	case resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil:
		return resp.ResponsesStreamResponse.Response.Usage.ToBifrostLLMUsage()
	}
	return nil
}

// unit is one thing a custom guardrail is asked about: a request's
// conversation, one answer, or a tool call.
type unit struct {
	input  *gv1.Built
	output *gv1.Choice
	mcp    *gv1.MCP
	slots  map[string]gv1.Slot // mcp
}

// calls builds the payloads custom guardrails receive (note 07 §3).
func (p *Plugin) calls(ctx *schemas.BifrostContext, st *reqState, phase string, stream *gv1.Stream, units []unit) func(*CompiledRule, *CompiledProfile) []Call {
	return func(r *CompiledRule, prof *CompiledProfile) []Call {
		cfg := prof.Webhook
		opts := gv1.Options{IncludeMedia: cfg.IncludeMedia, IncludeReasoning: cfg.IncludeReasoning, ExcludeSystem: r.Row.ExcludeSystemPrompt}
		if all := r.Row.SendAllConversationTurns; all != nil && !*all {
			opts.MaxTurns = 1 // the current input
			if n := r.Row.MaxTurnsToSend; n != nil {
				opts.MaxTurns += *n
			}
		}
		mode := "enforce"
		if monitorOnly(r, phase) {
			mode = "monitor"
		}
		reqID := strVal(ctx, schemas.BifrostContextKeyRequestID)
		var out []Call
		for _, u := range units {
			pl := &gv1.Payload{Version: gv1.Version, Phase: phase, RequestID: reqID, Rule: gv1.Ref{ID: r.Row.ID, Name: r.Row.Name},
				Profile: gv1.ProfileRef{ID: prof.ID, Name: prof.Name}, Mode: mode, Identity: identityOf(ctx, st.vars), Headers: p.headers(ctx), Stream: stream}
			c := Call{Payload: pl, Slots: u.slots}
			switch {
			case u.input != nil:
				b := u.input.Shape(opts)
				pl.LLM, c.Slots = b.LLM, b.Slots
			case u.output != nil:
				ch := u.output.ShapeResponse(opts.IncludeReasoning)
				pl.Response, c.Slots = ch.Response, ch.Slots
				if st.convo != nil {
					pl.LLM = st.convo.Shape(opts).LLM
				}
			case u.mcp != nil:
				pl.MCP = u.mcp
			}
			if p.Callbacks != nil && p.CallbackURL != "" {
				tok, exp := p.Callbacks.Issue(reqID, prof.ID, time.Duration(cfg.Timeout)*time.Second)
				pl.Callback = &gv1.Callback{BaseURL: p.CallbackURL, Token: tok, ExpiresAt: exp}
				c.Done = func() { p.Callbacks.Revoke(tok) }
			}
			out = append(out, c)
		}
		return out
	}
}

func identityOf(ctx *schemas.BifrostContext, vars map[string]any) gv1.Identity {
	str := func(k string) string { s, _ := vars[k].(string); return s }
	list := func(k string) []string { l, _ := vars[k].([]string); return append([]string{}, l...) }
	userName := strVal(ctx, schemas.BifrostContextKeyUserName)
	keyName := strVal(ctx, schemas.BifrostContextKeyGovernanceVirtualKeyName)
	customerName := strVal(ctx, schemas.BifrostContextKeyGovernanceCustomerName)
	teamNames := listVal(ctx, schemas.BifrostContextKeyGovernanceTeamNames)
	unitNames := listVal(ctx, schemas.BifrostContextKeyGovernanceBusinessUnitNames)
	return gv1.Identity{
		UserID: str("user"), UserName: userName, VirtualKeyID: str("virtual_key"), VirtualKeyName: keyName,
		TeamIDs: list("teams"), TeamNames: teamNames, BusinessUnitIDs: list("business_units"), BusinessUnitNames: unitNames,
		CustomerID: str("customer"), CustomerName: customerName, RoleID: str("role"),
	}
}

// headers are the allowlisted request headers. Credentials never pass,
// even when listed.
func (p *Plugin) headers(ctx *schemas.BifrostContext) map[string]string {
	out := map[string]string{}
	in, _ := ctx.Value(schemas.BifrostContextKeyRequestHeaders).(map[string]string)
	for k, v := range in {
		k = strings.ToLower(k)
		if slices.Contains(p.Headers, k) && !secretHeader(k) {
			out[k] = v
		}
	}
	return out
}

func secretHeader(k string) bool {
	for _, s := range []string{"authorization", "cookie", "key", "token", "secret", "password", "signature", "x-bf-vk"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// evaluate runs an evaluation with custom guardrails, and reports the
// ones that failed.
func (p *Plugin) evaluate(ctx *schemas.BifrostContext, set *Set, req Request) Outcome {
	req.Ctx, req.Caller = ctx, p.Caller
	if req.Caller == nil {
		req.Caller = noCaller{}
	}
	out := set.Evaluate(req)
	if p.OnError != nil {
		for _, d := range out.Detections {
			if d.GuardrailProvider == ProviderWebhook && slices.Contains(d.Assessments, "GUARDRAIL_UNAVAILABLE") {
				p.OnError(fmt.Errorf("custom guardrail %q (rule %q) %s", d.GuardrailName, d.RuleName, d.Reason))
			}
		}
		if out.Code == codeUnavailable {
			p.OnError(errors.New(out.Message))
		}
	}
	return out
}

type noCaller struct{}

func (noCaller) Call(context.Context, *webhook.Config, *gv1.Payload, map[string]gv1.Slot) (*gv1.Verdict, time.Duration, error) {
	return nil, 0, errors.New("custom guardrails are not available")
}

func isFinal(ctx *schemas.BifrostContext) bool {
	b, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	return b
}

func (p *Plugin) newStream(ctx *schemas.BifrostContext) *streamState {
	set := p.Reg.Get()
	ss := &streamState{set: set, attempt: attemptOf(ctx), counter: map[string]int{}, choices: map[int]*choiceAcc{}, applied: map[string]string{}, parts: map[string]string{}, checked: map[string]bool{}, values: map[string]bool{}, whole: map[string]string{},
		calls: map[string]streamCall{}, textDone: map[string]*schemas.BifrostResponsesStreamResponse{}}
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
	ss.every = set.StreamEvery(TargetLLM, PhaseOutput)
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
	if ss.mode != streamPass {
		dropRaw(ctx, resp)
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
			var e *schemas.BifrostError
			if release, e = p.releaseContent(ctx, st, c.Index, ss.choice(c.Index)); e != nil {
				return nil, e, nil
			}
		}
		if c.TextCompletionResponseChoice != nil {
			c.Text = &release
		}
		if c.ChatStreamResponseChoice != nil && c.Delta != nil {
			c.Delta.Content = &release
			c.Delta.Refusal, c.Delta.Reasoning, c.Delta.ReasoningDetails, c.Delta.ToolCalls = nil, nil, nil, nil
			c.Delta.Audio, c.Delta.Annotations, c.Delta.Context = nil, nil, nil
		}
	}
	return resp, nil, nil
}

// releaseContent returns the part of a choice's unreleased content that
// can leave now: all but the holdback tail, cut before any match that
// straddles it, redacted. Custom redactors are asked every ss.every
// characters, with the whole answer so far.
func (p *Plugin) releaseContent(ctx *schemas.BifrostContext, st *reqState, index int, acc *choiceAcc) (string, *schemas.BifrostError) {
	ss := st.out
	pending := acc.content.String()
	n := utf8.RuneCountInString(pending)
	if n <= ss.hold+ss.every {
		return "", nil
	}
	var found []regex.Span
	if ss.every > 0 {
		prefix := acc.released.String()
		text := Text{Path: gv1.ChoicePrefix(index) + ".p0", Prefix: prefix, Get: func() string { return pending }, Set: func(string) {}}
		c := gv1.FromPieces(index, nil, []gv1.Piece{{Type: "text", Slot: gv1.Slot{Get: func() string { return prefix + pending }, Set: func(string) {}}}})
		out := p.evaluate(ctx, ss.set, Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, FindOnly: true,
			Texts: []Text{text}, Slots: c.Slots,
			Calls: p.calls(ctx, st, PhaseOutput, ss.next("partial", utf8.RuneCountInString(prefix)), []unit{{output: &c}})})
		if out.Blocked {
			record(ctx, out, schemas.RedactionPhaseOutput)
			ss.done = true
			return "", interventionError(st.reqType, out.Message, out.Code)
		}
		found = regex.Merge(out.Spans[0])
	}
	cut := runeOffset(pending, n-ss.hold)
	cut = ss.set.SafeCut(TargetLLM, PhaseOutput, pending, cut, found)
	if cut <= 0 {
		return "", nil
	}
	release := pending[:cut]
	found = slices.DeleteFunc(slices.Clone(found), func(s regex.Span) bool { return s.Start >= cut })
	out := ss.set.Evaluate(Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter,
		Texts: []Text{{Get: func() string { return release }, Set: func(v string) { release = v }}}, Extra: [][]regex.Span{found}})
	record(ctx, out, schemas.RedactionPhaseOutput)
	acc.released.WriteString(pending[:cut])
	acc.content.Reset()
	acc.content.WriteString(pending[cut:])
	return release, nil
}

func (ss *streamState) next(state string, released int) *gv1.Stream {
	ss.seq++
	return &gv1.Stream{State: state, Seq: ss.seq, ReleasedChars: released}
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
	var choices []gv1.Choice
	chars := 0
	for _, i := range ss.order {
		acc := ss.choices[i]
		r := &released{content: acc.content.String(), refusal: acc.refusal.String(), reasoning: acc.reasoning.String(), args: map[int]string{}}
		rel[i] = r
		prefix := acc.released.String()
		chars += utf8.RuneCountInString(prefix)
		pieces := []gv1.Piece{
			{Type: "text", Slot: gv1.Slot{Get: func() string { return prefix + r.content }, Set: func(v string) { r.content = v }}},
			{Type: "refusal", Slot: gv1.Slot{Get: func() string { return r.refusal }, Set: func(v string) { r.refusal = v }}},
			{Type: "reasoning", Slot: gv1.Slot{Get: func() string { return r.reasoning }, Set: func(v string) { r.reasoning = v }}},
		}
		for _, ti := range acc.order {
			t := acc.tools[ti]
			r.args[ti] = t.args.String()
			pieces = append(pieces, gv1.Piece{Type: "tool_call", ID: deref(t.id), Name: deref(t.name),
				Slot: gv1.Slot{JSON: true, Get: func() string { return r.args[ti] }, Set: func(v string) { r.args[ti] = v }}})
		}
		c := gv1.FromPieces(i, acc.finish, pieces)
		choices = append(choices, c)
		for _, t := range slotTexts(c.Slots) {
			if t.Path == gv1.ChoicePrefix(i)+".p0" {
				t.Prefix, t.Get = prefix, func() string { return r.content }
			}
			texts = append(texts, t)
		}
	}
	_, slots, units := choiceUnits(choices)
	out := p.evaluate(ctx, ss.set, Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter, Texts: texts, Slots: slots,
		Calls: p.calls(ctx, st, PhaseOutput, ss.next("final", chars), units)})
	if ss.mode == streamPass {
		out.observed()
		record(ctx, out, schemas.RedactionPhaseOutput)
		return nil, nil
	}
	record(ctx, out, schemas.RedactionPhaseOutput)
	if out.Blocked {
		return nil, blockedOutput(st.reqType, out, resp)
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
// every delta (text, refusal, reasoning, tool input) goes out blank and
// without logprobs; content is evaluated at its .done event, which the
// client receives rewritten (see heldDone), and the later events repeating
// it (content_part.done, output_item.done, response.completed) get the same
// replacements. An item whose content came with no .done event of its own
// is evaluated when it completes. After a block every event goes out blank
// and the stream's last event is the error, which carries the usage.
func (p *Plugin) postResponsesStream(ctx *schemas.BifrostContext, st *reqState, resp *schemas.BifrostResponse, final bool) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	ss := st.out
	ev := resp.ResponsesStreamResponse
	enforce := ss.mode != streamPass
	blocked := func() (*schemas.BifrostResponse, *schemas.BifrostError, error) {
		if final || strings.HasPrefix(string(ev.Type), "response.completed") {
			ss.done = final
			ss.blocked.ExtraFields.BilledUsage = usageOf(resp)
			return nil, ss.blocked, nil
		}
		resp.ResponsesStreamResponse = blankEvent(ev)
		return resp, nil, nil
	}
	if ss.blocked != nil {
		return blocked()
	}
	evaluate := func(c gv1.Choice) bool { return p.checkFinished(ctx, st, c) }
	if enforce {
		ev.LogProbs = nil
		if ev.Delta != nil || ev.ShellOutputDelta != nil {
			empty := ""
			ev.Delta, ev.ShellOutputDelta, ev.Obfuscation = &empty, nil, nil // held until the .done event
			return resp, nil, nil
		}
		if ev.Annotation != nil {
			// It may quote text that hasn't been checked; the finished part
			// repeats it.
			ev.Annotation = &schemas.ResponsesOutputMessageContentTextAnnotation{Type: ev.Annotation.Type}
		}
	}
	key := itemKey(ev)
	if ev.Item != nil && ev.Item.ResponsesToolMessage != nil {
		tm := ev.Item.ResponsesToolMessage
		ss.calls[key] = streamCall{id: deref(tm.CallID), name: deref(tm.Name)}
	}
	// Evaluate the complete values .done events carry.
	done := strings.HasSuffix(string(ev.Type), ".done")
	if done {
		var pieces []gv1.Piece
		call := ss.calls[key]
		add := func(typ string, f **string, json bool) {
			if *f != nil {
				pc := gv1.Piece{Type: typ, Slot: gv1.Slot{JSON: json, Get: func() string { return **f }, Set: func(s string) { *f = &s }}}
				if typ == "tool_call" {
					pc.ID, pc.Name = call.id, call.name
				}
				pieces = append(pieces, pc)
			}
		}
		textType := "text"
		if strings.Contains(string(ev.Type), "reasoning") {
			textType = "reasoning"
		}
		add(textType, &ev.Text, false)
		add("refusal", &ev.Refusal, false)
		add("tool_call", &ev.Arguments, true)
		add("tool_call", &ev.Input, false)
		add("tool_call", &ev.Command, false)
		add("tool_call", &ev.Diff, false)
		for i := range ev.Output { // shell_call_output_content.done
			o := &ev.Output[i]
			for _, f := range []*string{&o.Stdout, &o.Stderr} {
				pieces = append(pieces, gv1.Piece{Type: "text", Slot: gv1.Slot{Get: func() string { return *f }, Set: func(s string) { *f = s }}})
			}
		}
		if ev.Type == schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone {
			call.name = "code_interpreter"
			add("tool_call", &ev.Code, false)
		}
		if len(pieces) > 0 && evaluate(gv1.FromPieces(0, nil, pieces)) {
			return blocked()
		}
	}
	// Later events repeat what was evaluated; replace it the same way, and
	// evaluate whatever never had a .done event.
	var items []*schemas.ResponsesMessage
	if ev.Item != nil {
		items = append(items, ev.Item)
	}
	if ev.Response != nil {
		for i := range ev.Response.Output {
			items = append(items, &ev.Response.Output[i])
		}
	}
	if enforce && ev.Part != nil {
		cleanPart(ev.Part, ss.applied)
		for _, t := range blockTexts(ev.Part) {
			if v := schemas.ApplyLiteralReplacements(t.Get(), ss.applied); v != t.Get() {
				t.Set(v)
			}
			if t.Get() != "" && !ss.checked[gv1.PieceKey("text", "", t.Get())] &&
				evaluate(gv1.FromPieces(0, nil, []gv1.Piece{{Type: "text", Slot: gv1.Slot{Get: t.Get, Set: t.Set}}})) {
				return blocked()
			}
		}
	}
	for _, it := range items {
		if ev.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded && it.ResponsesToolMessage != nil && deref(it.ResponsesToolMessage.Arguments) == "" {
			continue // announced; its arguments follow
		}
		c := gv1.FromItem(it)
		if enforce {
			ss.reapply(c.Slots)
			cleanItem(it, ss.applied)
			c = gv1.FromItem(it)
		}
		fresh := false
		for _, k := range c.Contents() {
			fresh = fresh || !ss.checked[k]
		}
		if fresh && evaluate(c) {
			return blocked()
		}
	}
	if final {
		ss.done = true
	}
	if enforce {
		resp.ResponsesStreamResponse = ss.heldDone(ctx, ev, key)
	}
	return resp, nil, nil
}

// checkFinished evaluates a finished piece of a Responses stream and
// remembers its replacements. It reports a block, kept in ss.blocked.
func (p *Plugin) checkFinished(ctx *schemas.BifrostContext, st *reqState, c gv1.Choice) bool {
	ss := st.out
	enforce := ss.mode != streamPass
	texts, slots, units := choiceUnits([]gv1.Choice{c})
	if len(c.Response.Message.Parts) == 0 {
		return false
	}
	if !enforce {
		for i := range texts {
			texts[i].Set = func(string) {}
		}
		for k, sl := range slots {
			sl.Set = func(string) {}
			slots[k] = sl
		}
	}
	remember := func() {
		for _, k := range c.Contents() {
			ss.checked[k] = true
		}
		for _, sl := range slots {
			ss.values[sl.Get()] = true
		}
	}
	remember()
	out := p.evaluate(ctx, ss.set, Request{Target: TargetLLM, Phase: PhaseOutput, Vars: st.vars, Draws: st.draws, Counter: ss.counter, Texts: texts, Slots: slots,
		Calls: p.calls(ctx, st, PhaseOutput, ss.next("final", 0), units)})
	if !enforce {
		out.observed()
	}
	record(ctx, out, schemas.RedactionPhaseOutput)
	for k, v := range out.Runtime {
		ss.applied[k] = v
	}
	for k, v := range out.Parts {
		ss.parts[k] = v
	}
	if out.Blocked {
		ss.blocked = interventionError(st.reqType, out.Message, out.Code)
		return true
	}
	remember() // what the client gets now has been checked too
	return false
}

// itemKey names the output item an event belongs to.
func itemKey(ev *schemas.BifrostResponsesStreamResponse) string {
	if ev.OutputIndex != nil {
		return fmt.Sprintf("#%d", *ev.OutputIndex)
	}
	if ev.Item != nil {
		return deref(ev.Item.ID)
	}
	return deref(ev.ItemID)
}

// heldDone delivers held content where clients and the other API formats'
// converters read it. Most of them only read deltas, and those went out
// blank, so a finished text leaves as one delta; its .done event takes the
// place of the content_part.done that follows. Tool-call arguments leave
// as a delta on the routes whose converters ignore the .done event.
func (ss *streamState) heldDone(ctx *schemas.BifrostContext, ev *schemas.BifrostResponsesStreamResponse, key string) *schemas.BifrostResponsesStreamResponse {
	if ev.ContentIndex != nil {
		key += fmt.Sprintf(".%d", *ev.ContentIndex)
	}
	delta := func(t schemas.ResponsesStreamResponseType, v *string) *schemas.BifrostResponsesStreamResponse {
		out := *ev
		out.Type, out.Delta = t, v
		out.Text, out.Refusal, out.Arguments = nil, nil, nil
		return &out
	}
	switch ev.Type {
	case schemas.ResponsesStreamResponseTypeOutputTextDone:
		if ev.Text != nil {
			ss.textDone[key] = ev
			return delta(schemas.ResponsesStreamResponseTypeOutputTextDelta, ev.Text)
		}
	case schemas.ResponsesStreamResponseTypeContentPartDone:
		if held := ss.textDone[key]; held != nil {
			delete(ss.textDone, key)
			out := *held
			out.SequenceNumber, out.ExtraFields = ev.SequenceNumber, ev.ExtraFields
			return &out
		}
	case schemas.ResponsesStreamResponseTypeRefusalDone:
		if ev.Refusal != nil {
			return delta(schemas.ResponsesStreamResponseTypeRefusalDelta, ev.Refusal)
		}
	case schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone:
		if ev.Text != nil {
			return delta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, ev.Text)
		}
	case schemas.ResponsesStreamResponseTypeReasoningTextDone:
		if ev.Text != nil {
			return delta(schemas.ResponsesStreamResponseTypeReasoningTextDelta, ev.Text)
		}
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone, schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone:
		if ev.Arguments == nil || !argsAsDelta(strVal(ctx, schemas.BifrostContextKeyIntegrationType)) {
			break
		}
		if ev.Type == schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone {
			return delta(schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta, ev.Arguments)
		}
		return delta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, ev.Arguments)
	}
	return ev
}

// argsAsDelta reports the integrations that build a tool call from its
// argument deltas only.
func argsAsDelta(integration string) bool {
	switch integration {
	case "anthropic", "bedrock", "cohere", "cursor":
		return true
	}
	return false
}

// reapply gives a repeated item the replacements its texts already got.
func (ss *streamState) reapply(slots map[string]gv1.Slot) {
	for _, sl := range slots {
		if to, ok := ss.parts[sl.Get()]; ok {
			sl.Set(to)
			continue
		}
		texts := []Text{{Get: sl.Get, Set: sl.Set}}
		if sl.JSON {
			texts = jsonTexts(sl.Get, sl.Set)
		}
		for _, t := range texts {
			if v := schemas.ApplyLiteralReplacements(t.Get(), ss.applied); v != t.Get() {
				t.Set(v)
			}
		}
	}
}

// blankEvent stands in for an event of a blocked stream: an empty text
// delta at the same position, with nothing of the original.
func blankEvent(ev *schemas.BifrostResponsesStreamResponse) *schemas.BifrostResponsesStreamResponse {
	empty := ""
	return &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, SequenceNumber: ev.SequenceNumber,
		OutputIndex: ev.OutputIndex, ContentIndex: ev.ContentIndex, ItemID: ev.ItemID, Delta: &empty, ExtraFields: ev.ExtraFields}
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
	if p.callbackCall(ctx) {
		return req, nil, nil
	}
	args, ok := mcpArgs(req)
	tool := req.GetToolName()
	if !ok {
		var name string
		if name, args, ok = gv1.MCPReadArgs(req); ok {
			tool = name
		}
	}
	raw := ""
	if ok {
		raw = args.Get()
	}
	st := newState(p.mcpVars(ctx, req, tool, raw), schemas.MCPToolExecutionRequest)
	ctx.SetValue(stateKey{}, st)
	if !ok {
		args = gv1.Slot{Get: func() string { return "" }, Set: func(string) {}}
	}
	call, slots := gv1.FromMCPArgs(req.ClientName, tool, args)
	st.mcp = call
	if len(set.Applicable(TargetMCP, PhaseMCPInput)) == 0 {
		return req, nil, nil
	}
	out := p.evaluate(ctx, set, Request{Target: TargetMCP, Phase: PhaseMCPInput, Vars: st.vars, Texts: slotTexts(slots), Slots: slots, Draws: st.draws,
		Calls: p.calls(ctx, st, PhaseMCPInput, nil, []unit{{mcp: call, slots: slots}})})
	record(ctx, out, schemas.RedactionPhaseInput)
	if out.Blocked {
		return req, &schemas.MCPPluginShortCircuit{Error: interventionError(schemas.MCPToolExecutionRequest, out.Message, out.Code)}, nil
	}
	if out.Rewritten {
		st.mcp, _ = gv1.FromMCPArgs(req.ClientName, tool, args) // what the tool gets
	}
	return req, nil, nil
}

// PostMCPHook evaluates tool results.
func (p *Plugin) PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	st := stateOf(ctx)
	if st == nil || st.mcp == nil || resp == nil || p.Reg == nil {
		return resp, bErr, nil
	}
	set := p.Reg.Get()
	if set == nil || len(set.Applicable(TargetMCP, PhaseMCPOutput)) == 0 {
		return resp, bErr, nil
	}
	call := *st.mcp
	slots := gv1.FromMCPRead(&call, resp)
	if slots == nil {
		if resp.ChatMessage == nil && resp.ResponsesMessage == nil {
			return resp, bErr, nil // a listing or a ping
		}
		slots = gv1.FromMCPResult(&call, resp.ChatMessage, resp.ResponsesMessage)
	}
	out := p.evaluate(ctx, set, Request{Target: TargetMCP, Phase: PhaseMCPOutput, Vars: st.vars, Texts: slotTexts(slots), Slots: slots, Draws: st.draws,
		Calls: p.calls(ctx, st, PhaseMCPOutput, nil, []unit{{mcp: &call, slots: slots}})})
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
	parent, ok := p.Callbacks.Check(headers[CallbackHeader])
	linked := strVal(ctx, schemas.BifrostContextKeyParentRequestID)
	if ok && parent != "" && linked == "" {
		// Logged under the request it was made for.
		ctx.SetValue(schemas.BifrostContextKeyParentRequestID, parent)
	}
	return ok
}

func textRequest(t schemas.RequestType) bool {
	switch t {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest, schemas.TextCompletionRequest,
		schemas.TextCompletionStreamRequest, schemas.ResponsesRequest, schemas.ResponsesStreamRequest, schemas.CountTokensRequest,
		schemas.WebSocketResponsesRequest:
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
		schemas.TranscriptionRequest, schemas.TranscriptionStreamRequest, schemas.ImageVariationRequest,
		schemas.RealtimeRequest, schemas.LiveRequest, schemas.LiveContentRequest, schemas.LiveSidebandRequest:
		return true
	}
	return false
}

// unreadableOutput lists the request types whose answer is text the plugin
// can't check (or, over WebSocket, can't change); an output rule that could
// act on it refuses the request.
func unreadableOutput(t schemas.RequestType) bool {
	switch t {
	case schemas.PassthroughRequest, schemas.PassthroughStreamRequest, schemas.UnknownRequest, schemas.WebSocketResponsesRequest,
		schemas.RealtimeRequest, schemas.LiveRequest, schemas.LiveContentRequest, schemas.LiveSidebandRequest,
		schemas.TranscriptionRequest, schemas.TranscriptionStreamRequest, schemas.OCRRequest, schemas.CompactionRequest,
		schemas.BatchCreateRequest, schemas.BatchResultsRequest, schemas.RelayRequest, schemas.DecisionRequest:
		return true
	}
	return false
}

func isStream(t schemas.RequestType) bool {
	switch t {
	case schemas.ChatCompletionStreamRequest, schemas.TextCompletionStreamRequest, schemas.ResponsesStreamRequest,
		schemas.ResponsesRetrieveStreamRequest, schemas.WebSocketResponsesRequest:
		return true
	}
	return false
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
	for _, c := range out.JudgeCalls {
		schemas.AppendGuardrailJudgeCallOnContext(ctx, c)
	}
	for _, i := range out.Interventions {
		schemas.AppendGuardrailInterventionOnContext(ctx, i)
	}
	redactTrace(ctx, out, phase)
	if len(out.Literal) == 0 && len(out.Reversible) == 0 {
		return
	}
	data, _ := schemas.RedactionDataFromContext(ctx)
	data = data.Clone()
	data.LiteralReplacements.MergePhase(phase, out.Literal)
	data.ReversibleMappings.MergePhase(phase, out.Reversible)
	schemas.SetRedactionDataOnContext(ctx, data)
}

// redactTrace gives the trace exporters the same replacements as the logs,
// and withholds a blocked answer: its span was filled in before the
// guardrails ran.
func redactTrace(ctx *schemas.BifrostContext, out Outcome, phase schemas.RedactionPhase) {
	tracer, _ := ctx.Value(schemas.BifrostContextKeyTracer).(schemas.Tracer)
	id := strVal(ctx, schemas.BifrostContextKeyTraceID)
	if tracer == nil || id == "" {
		return
	}
	repl := map[string]string{}
	add := func(from, to string) {
		if from == "" {
			return
		}
		repl[from] = to
		// Span attributes hold messages as JSON.
		if b, err := json.Marshal(from); err == nil {
			if esc := string(b[1 : len(b)-1]); esc != from {
				repl[esc] = to
			}
		}
	}
	for k, v := range out.Literal {
		add(k, v)
	}
	for placeholder, orig := range out.Reversible {
		add(orig, placeholder)
	}
	for _, t := range out.Withheld {
		add(t, "[BLOCKED]")
	}
	if len(repl) > 0 {
		tracer.SetTraceRedactionReplacements(id, phase, repl)
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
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

func (p *Plugin) mcpVars(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest, tool, rawArgs string) map[string]any {
	v := p.baseVars(ctx)
	v["mcp_client"], v["mcp_tool"] = req.ClientName, tool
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
