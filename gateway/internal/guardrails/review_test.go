package guardrails

import (
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

// Regression tests for the P4 review findings.

func collect(r *schemas.BifrostResponse) string {
	var b strings.Builder
	if r != nil && r.ChatResponse != nil {
		for _, c := range r.ChatResponse.Choices {
			if c.Delta != nil && c.Delta.Content != nil {
				b.WriteString(*c.Delta.Content)
			}
		}
	}
	return b.String()
}

func ptext(s *string) Text {
	return Text{Get: func() string { return *s }, Set: func(x string) { *s = x }}
}

func llmRule(t *testing.T, id uint, applyTo string, cfg regex.Config) *CompiledRule {
	return compiled(t, store.GuardrailRule{ID: id, Name: "r", Target: "llm", ApplyTo: applyTo, SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}, cfg)
}

// 1: a fallback stream after a failed attempt is still guarded.
func TestFallbackStreamGuarded(t *testing.T) {
	p := pluginWith(t, rule(t, 2, "output", "enforce", blockSecret))
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	typ := "x"
	p.PostLLMHook(ctx, nil, &schemas.BifrostError{Type: &typ, Error: &schemas.ErrorField{Message: "503"}})
	ctx.ClearValue(schemas.BifrostContextKeyStreamEndIndicator)
	ctx.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	r, _, _ := p.PostLLMHook(ctx, chunk("the key is secret-42", nil), nil)
	if collect(r) != "" {
		t.Fatalf("fallback chunk leaked: %q", collect(r))
	}
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	stop := "stop"
	if _, e, _ := p.PostLLMHook(ctx, chunk(" done", &stop), nil); e == nil || *e.Type != "guardrail_intervention" {
		t.Fatalf("fallback stream not blocked: %+v", e)
	}
}

// 2: a redaction by one rule never hides text from another rule's block.
func TestRedactDoesNotHideBlock(t *testing.T) {
	redactSecret := regex.Config{Patterns: []regex.Pattern{{Pattern: `secret-[0-9]+`, Action: regex.ActionRedact}}}
	set := &Set{Rules: []*CompiledRule{llmRule(t, 1, "input", redactSecret), llmRule(t, 2, "input", blockSecret)}}
	v := "secret-42"
	out := set.Evaluate(Request{Target: "llm", Phase: "input", Texts: []Text{ptext(&v)}})
	if !out.Blocked || v != "secret-42" {
		t.Fatalf("blocked=%v text=%q", out.Blocked, v)
	}
}

// 3: a logs_only span doesn't swallow an overlapping runtime one.
func TestMergeKeepsRuntimeMode(t *testing.T) {
	cfg := regex.Config{Patterns: []regex.Pattern{
		{Pattern: `https?://\S+`, Description: "url", Action: regex.ActionRedact, RedactionMode: regex.ModeLogsOnly},
		{Prebuilt: "email", Action: regex.ActionRedact},
	}}
	set := &Set{Rules: []*CompiledRule{llmRule(t, 1, "input", cfg)}}
	v := "see http://x.io/?u=bob@corp.com"
	set.Evaluate(Request{Target: "llm", Phase: "input", Texts: []Text{ptext(&v)}})
	if strings.Contains(v, "bob@corp.com") {
		t.Fatalf("provider gets %q", v)
	}
}

// 4: a match longer than the default holdback is still redacted.
func TestLongMatchHoldback(t *testing.T) {
	hb := 120
	cfg := regex.Config{Patterns: []regex.Pattern{{Pattern: `KEY-[A-Z]{80}-END`, Action: regex.ActionRedact, StreamingHoldbackChars: &hb}}}
	p := pluginWith(t, llmRule(t, 1, "output", cfg))
	p.Holdback = 0
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	var got strings.Builder
	parts := []string{"here: KEY-" + strings.Repeat("A", 40), strings.Repeat("A", 40), "-END " + strings.Repeat("ok ", 60)}
	stop := "stop"
	for i, s := range parts {
		var fin *string
		if i == 2 {
			fin = &stop
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		}
		r, _, _ := p.PostLLMHook(ctx, chunk(s, fin), nil)
		got.WriteString(collect(r))
	}
	if strings.Contains(got.String(), "AAAA") || !strings.Contains(got.String(), "here: [") {
		t.Fatalf("client got %q", got.String())
	}
}

// 5: Responses streams: content_part.done gets the replacements; deltas go out blank.
func TestResponsesStreamPart(t *testing.T) {
	p := pluginWith(t, rule(t, 1, "output", "enforce", redactEmail))
	ctx := newCtx()
	s := "hi"
	req := &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest, ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: "openai", Model: "m",
		Input: []schemas.ResponsesMessage{{Content: &schemas.ResponsesMessageContent{ContentStr: &s}}}}}
	p.PreRequestHook(ctx, req)
	ev := func(e *schemas.BifrostResponsesStreamResponse) *schemas.BifrostResponse {
		return &schemas.BifrostResponse{ResponsesStreamResponse: e}
	}
	d := "mail bob@corp.com"
	r, _, _ := p.PostLLMHook(ctx, ev(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: &d}), nil)
	if *r.ResponsesStreamResponse.Delta != "" {
		t.Errorf("delta leaked")
	}
	txt := "mail bob@corp.com"
	r, _, _ = p.PostLLMHook(ctx, ev(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, Text: &txt}), nil)
	// The text leaves as one delta; its .done event follows in the place of content_part.done.
	if e := r.ResponsesStreamResponse; e.Type != schemas.ResponsesStreamResponseTypeOutputTextDelta || *e.Delta != "mail [EMAIL]" || e.Text != nil {
		t.Errorf("held text: %+v", e)
	}
	t2 := "mail bob@corp.com"
	r, _, _ = p.PostLLMHook(ctx, ev(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeContentPartDone, Part: &schemas.ResponsesMessageContentBlock{Text: &t2}}), nil)
	if e := r.ResponsesStreamResponse; e.Type != schemas.ResponsesStreamResponseTypeOutputTextDone || *e.Text != "mail [EMAIL]" || e.Part != nil {
		t.Errorf("done: %+v", e)
	}
}

// 10, 11: MCP arguments are scanned decoded; a call without arguments still
// gets its result checked.
func TestMCPArguments(t *testing.T) {
	r := compiled(t, store.GuardrailRule{ID: 3, Name: "m", Target: "mcp", ApplyTo: "both", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}, blockSecret)
	p := pluginWith(t, r)
	name := "send"
	req := &schemas.BifrostMCPRequest{ClientName: "mail", ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: &name, Arguments: `{"to":"secret\u002d42"}`}}}
	if _, sc, _ := p.PreMCPHook(newCtx(), req); sc == nil {
		t.Error("escaped JSON evaded the block")
	}
	ctx := newCtx()
	req = &schemas.BifrostMCPRequest{ClientName: "mail", ResponsesToolMessage: &schemas.ResponsesToolMessage{Name: &name}}
	p.PreMCPHook(ctx, req)
	res := "found secret-7"
	if _, e, _ := p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{ChatMessage: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: &res}}}, nil); e == nil {
		t.Error("result of a call without arguments not checked")
	}
	// Redacting a JSON value keeps the JSON valid.
	r2 := compiled(t, store.GuardrailRule{ID: 4, Name: "m", Target: "mcp", ApplyTo: "both", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}, redactEmail)
	req = &schemas.BifrostMCPRequest{ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: &name, Arguments: `{"to":["a@b.io"],"n":1}`}}}
	pluginWith(t, r2).PreMCPHook(newCtx(), req)
	if req.ChatAssistantMessageToolCall.Function.Arguments != `{"n":1,"to":["[EMAIL]"]}` {
		t.Errorf("args %s", req.ChatAssistantMessageToolCall.Function.Arguments)
	}
}

// 8: input coverage: tool-call arguments in history and Responses instructions.
func TestInputCoverage(t *testing.T) {
	p := pluginWith(t, llmRule(t, 1, "input", blockSecret))
	req := chatReq(false, "hi")
	req.ChatRequest.Input = append(req.ChatRequest.Input, schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant,
		ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: `{"k":"secret-1"}`}}}}})
	ctx := newCtx()
	p.PreRequestHook(ctx, req)
	if _, sc, _ := p.PreLLMHook(ctx, req); sc == nil {
		t.Error("tool-call arguments not scanned")
	}
	ins := "never say secret-9"
	s := "hi"
	rreq := &schemas.BifrostRequest{RequestType: schemas.ResponsesRequest, ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: "openai", Model: "m",
		Params: &schemas.ResponsesParameters{Instructions: &ins}, Input: []schemas.ResponsesMessage{{Content: &schemas.ResponsesMessageContent{ContentStr: &s}}}}}
	ctx = newCtx()
	p.PreRequestHook(ctx, rreq)
	if _, sc, _ := p.PreLLMHook(ctx, rreq); sc == nil {
		t.Error("instructions not scanned")
	}
}

// 9: an unreadable request type is refused when an input rule selects it.
func TestUnreadableRequestRefused(t *testing.T) {
	p := pluginWith(t, llmRule(t, 1, "input", blockSecret))
	ctx := newCtx()
	req := &schemas.BifrostRequest{RequestType: schemas.EmbeddingRequest, EmbeddingRequest: &schemas.BifrostEmbeddingRequest{Provider: "openai", Model: "e"}}
	p.PreRequestHook(ctx, req)
	if _, sc, _ := p.PreLLMHook(ctx, req); sc == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "guardrail_unavailable" {
		t.Fatalf("embedding not refused: %+v", sc)
	}
	ctx = newCtx()
	req = &schemas.BifrostRequest{RequestType: schemas.ListModelsRequest}
	p.PreRequestHook(ctx, req)
	if _, sc, _ := p.PreLLMHook(ctx, req); sc != nil {
		t.Fatal("list models refused")
	}
}

// 12, 13: one sampling draw per request; a failing condition fails closed
// when the rule says so.
func TestSamplingAndFailClosed(t *testing.T) {
	r := llmRule(t, 1, "input", blockSecret)
	r.Row.SamplingRate = 50
	set := &Set{Rules: []*CompiledRule{r}}
	draws := map[string]bool{}
	calls := 0
	rnd := func() int { calls++; return 99 } // never sampled
	for i := 0; i < 3; i++ {
		v := "secret-1"
		set.Evaluate(Request{Target: "llm", Phase: "input", Texts: []Text{ptext(&v)}, Draws: draws, Rand: rnd})
	}
	if calls != 1 {
		t.Errorf("drew %d times", calls)
	}
	fc := compiled(t, store.GuardrailRule{ID: 2, Name: "fc", Target: "llm", ApplyTo: "input", SamplingRate: 100,
		CELExpression: `headers["x-env"] != "dev"`, FailClosed: true}, redactEmail)
	v := "hello"
	out := (&Set{Rules: []*CompiledRule{fc}}).Evaluate(Request{Target: "llm", Phase: "input", Texts: []Text{ptext(&v)}, Vars: map[string]any{"headers": map[string]string{}}})
	if !out.Blocked || out.Code != "guardrail_unavailable" {
		t.Errorf("fail closed: %+v", out)
	}
}

// 14: hash tokens are keyed.
func TestHashKeyed(t *testing.T) {
	sp := []regex.Span{{Start: 0, End: 11, EntityType: "SSN", Action: regex.ActionRedact, Strategy: regex.StrategyHash, Mode: regex.ModeRuntime}}
	regex.SetHashKey([]byte("k1"))
	a := regex.Redact("123-45-6789", sp, []string{regex.ModeRuntime}, map[string]int{}).Text
	regex.SetHashKey([]byte("k2"))
	b := regex.Redact("123-45-6789", sp, []string{regex.ModeRuntime}, map[string]int{}).Text
	if a == b {
		t.Error("hash token doesn't depend on the key")
	}
}
