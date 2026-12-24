package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

// fakeCaller is a custom guardrail service; it checks verdicts as the
// real client does and keeps the payloads it was sent.
type fakeCaller struct {
	mu   sync.Mutex
	got  []gv1.Payload
	fn   func(p *gv1.Payload) (*gv1.Verdict, error)
	hook func(cfg *webhook.Config)
}

func (f *fakeCaller) Call(_ context.Context, cfg *webhook.Config, p *gv1.Payload, slots map[string]gv1.Slot) (*gv1.Verdict, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := json.Marshal(p)
	var cp gv1.Payload
	_ = json.Unmarshal(raw, &cp)
	f.got = append(f.got, cp)
	if f.hook != nil {
		f.hook(cfg)
	}
	v, err := f.fn(p)
	if err != nil {
		return nil, 0, err
	}
	v.Version = "v1"
	return v, 0, v.Check(p, slots)
}

func parts(p *gv1.Payload) []gv1.Part {
	var out []gv1.Part
	var walk func([]gv1.Part)
	walk = func(in []gv1.Part) {
		for _, x := range in {
			out = append(out, x)
			walk(x.Parts)
		}
	}
	switch {
	case p.Response != nil:
		walk(p.Response.Message.Parts)
	case p.MCP != nil && p.MCP.Result != nil:
		walk(p.MCP.Result.Parts)
	case p.LLM != nil:
		walk(p.LLM.System)
		for _, m := range p.LLM.Messages {
			walk(m.Parts)
		}
	}
	return out
}

// redactWord redacts every occurrence of a word.
func redactWord(word string) func(*gv1.Payload) (*gv1.Verdict, error) {
	return func(p *gv1.Payload) (*gv1.Verdict, error) {
		v := &gv1.Verdict{Action: "allow"}
		for _, x := range parts(p) {
			if x.Text == nil {
				continue
			}
			for at := 0; ; {
				i := strings.Index((*x.Text)[at:], word)
				if i < 0 {
					break
				}
				start := len([]rune((*x.Text)[:at+i]))
				v.Action = "redact"
				v.Spans = append(v.Spans, gv1.Span{Path: x.Path, Start: start, End: start + len([]rune(word)), EntityType: "code name", Action: "redact"})
				at += i + len(word)
			}
		}
		return v, nil
	}
}

func custom(t *testing.T, row store.GuardrailRule, caps ...string) *CompiledRule {
	t.Helper()
	row.Target, row.SamplingRate, row.CELExpression = map[bool]string{true: "mcp", false: "llm"}[row.Target == "mcp"], 100, "true"
	r := compiled(t, row)
	cfg := &webhook.Config{URL: "http://x", Capabilities: caps, StreamEvalChars: 20}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	r.Profiles = append(r.Profiles, &CompiledProfile{ID: 90 + row.ID, Name: "judge", Enabled: true, Sampling: 100, Webhook: cfg})
	return r
}

func customPlugin(t *testing.T, f *fakeCaller, rules ...*CompiledRule) *Plugin {
	p := pluginWith(t, rules...)
	p.Caller, p.Callbacks, p.CallbackURL, p.Headers = f, NewCallbacks(), "http://gw", []string{"user-agent", "x-api-key"}
	return p
}

func blockedBy(p *Plugin, ctx *schemas.BifrostContext, req *schemas.BifrostRequest) *schemas.BifrostError {
	p.PreRequestHook(ctx, req)
	if _, sc, _ := p.PreLLMHook(ctx, req); sc != nil {
		return sc.Error
	}
	return nil
}

func TestCustomInput(t *testing.T) {
	f := &fakeCaller{fn: redactWord("Zeppelin")}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "names", ApplyTo: "input"}, "redact"))
	ctx := newCtx()
	ctx.SetValue(schemas.BifrostContextKeyRequestID, "req-1")
	ctx.SetValue(schemas.BifrostContextKeyRequestHeaders, map[string]string{"User-Agent": "sdk", "x-api-key": "sk-1", "x-other": "1"})
	req := chatReq(false, "first", "über Zeppelin and Zeppelin")
	if e := blockedBy(p, ctx, req); e != nil {
		t.Fatalf("blocked: %+v", e.Error)
	}
	if got := *req.ChatRequest.Input[1].Content.ContentStr; got != "über [CODE_NAME] and [CODE_NAME]" {
		t.Errorf("rewritten to %q", got)
	}
	pl := f.got[0]
	if pl.RequestID != "req-1" || pl.Phase != "input" || len(pl.LLM.Messages) != 2 || pl.Rule.Name != "names" || pl.Callback == nil || pl.Callback.BaseURL != "http://gw" {
		t.Errorf("payload %+v", pl)
	}
	if len(pl.Headers) != 1 || pl.Headers["user-agent"] != "sdk" {
		t.Errorf("headers %v", pl.Headers)
	}
	if _, ok := p.Callbacks.Check(pl.Callback.Token); ok {
		t.Error("the callback token outlived its call")
	}
	md, _ := schemas.GuardrailMetadataFromContext(ctx)
	if md == nil || len(md.Detections) != 1 || md.Detections[0].GuardrailProvider != "webhook" || md.Detections[0].Action != "redact" {
		t.Errorf("metadata %+v", md)
	}
}

func TestCustomBlockAndFailure(t *testing.T) {
	f := &fakeCaller{fn: func(*gv1.Payload) (*gv1.Verdict, error) {
		return &gv1.Verdict{Action: "block", Reason: "off topic"}, nil
	}}
	open := custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "input"})
	e := blockedBy(customPlugin(t, f, open), newCtx(), chatReq(false, "hi"))
	if e == nil || !strings.Contains(e.Error.Message, "off topic") {
		t.Fatalf("not blocked: %+v", e)
	}
	f.fn = func(*gv1.Payload) (*gv1.Verdict, error) { return nil, errors.New("timed out") }
	var reported []error
	p := customPlugin(t, f, open)
	p.OnError = func(err error) { reported = append(reported, err) }
	if e := blockedBy(p, newCtx(), chatReq(false, "hi")); e != nil || len(reported) != 1 {
		t.Errorf("fail open: %+v, reported %v", e, reported)
	}
	closed := custom(t, store.GuardrailRule{ID: 2, Name: "r", ApplyTo: "input", FailClosed: true})
	if e := blockedBy(customPlugin(t, f, closed), newCtx(), chatReq(false, "hi")); e == nil || *e.Error.Code != "guardrail_unavailable" {
		t.Errorf("fail closed: %+v", e)
	}
	// A profile that no longer compiles fails the same way.
	closed.Profiles = []*CompiledProfile{{ID: 5, Name: "bad", Enabled: true, Sampling: 100, Err: errors.New("x")}}
	if e := blockedBy(customPlugin(t, f, closed), newCtx(), chatReq(false, "hi")); e == nil {
		t.Error("a broken profile of a fail-closed rule let the request pass")
	}
	// A redact verdict without spans is an error, not a pass.
	f.fn = func(*gv1.Payload) (*gv1.Verdict, error) { return &gv1.Verdict{Action: "redact"}, nil }
	closed = custom(t, store.GuardrailRule{ID: 2, Name: "r", ApplyTo: "input", FailClosed: true})
	if e := blockedBy(customPlugin(t, f, closed), newCtx(), chatReq(false, "hi")); e == nil {
		t.Error("empty redact accepted")
	}
}

// A regex block ends the evaluation before the text leaves the gateway.
func TestRegexBlockSkipsCustom(t *testing.T) {
	f := &fakeCaller{fn: redactWord("x")}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "input"}), rule(t, 2, "input", "enforce", blockSecret))
	if e := blockedBy(p, newCtx(), chatReq(false, "secret-1")); e == nil || len(f.got) != 0 {
		t.Errorf("blocked=%v calls=%d", e != nil, len(f.got))
	}
}

func TestCustomTransform(t *testing.T) {
	to := map[string]string{}
	f := &fakeCaller{fn: func(p *gv1.Payload) (*gv1.Verdict, error) {
		v := &gv1.Verdict{Action: "transform"}
		for k, s := range to {
			v.Replacements = append(v.Replacements, gv1.Replacement{Path: k, Text: s})
		}
		return v, nil
	}}
	tr := custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "input"}, "transform")
	p := customPlugin(t, f, tr, rule(t, 2, "input", "enforce", redactEmail), rule(t, 3, "input", "enforce", blockSecret))
	call := schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{
		{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: `{"to":"bob@corp.com","n":1}`}}}}}
	// The service sees the original and writes the address back in: it is
	// redacted all the same, in text and in arguments.
	to["m0.p0"], to["m1.p0"] = "Dear bob@corp.com and eve@corp.com", `{"to":"bob@corp.com","n":2}`
	req := chatReq(false, "mail bob@corp.com")
	req.ChatRequest.Input = append(req.ChatRequest.Input, call)
	if e := blockedBy(p, newCtx(), req); e != nil {
		t.Fatalf("blocked %+v", e.Error)
	}
	if got := *req.ChatRequest.Input[0].Content.ContentStr; got != "Dear [EMAIL] and [EMAIL]" {
		t.Errorf("text %q", got)
	}
	if got := req.ChatRequest.Input[1].ToolCalls[0].Function.Arguments; got != `{"n":2,"to":"[EMAIL]"}` {
		t.Errorf("arguments %q", got)
	}
	// A rewrite that introduces blocked content is blocked.
	to = map[string]string{"m0.p0": "use secret-9"}
	if e := blockedBy(p, newCtx(), chatReq(false, "hi")); e == nil {
		t.Error("a transform smuggled blocked content in")
	}
	// Two rules rewriting the same part differently: neither is applied.
	n := 0
	f.fn = func(*gv1.Payload) (*gv1.Verdict, error) {
		n++
		return &gv1.Verdict{Action: "transform", Replacements: []gv1.Replacement{{Path: "m0.p0", Text: strings.Repeat("x", n)}}}, nil
	}
	p = customPlugin(t, f, tr, custom(t, store.GuardrailRule{ID: 4, Name: "r2", ApplyTo: "input"}, "transform"))
	if e := blockedBy(p, newCtx(), chatReq(false, "hi")); e == nil {
		t.Error("conflicting transforms accepted")
	}
}

// A chained rule's custom profile never sees what an earlier profile
// redacted, and its spans land on the original text.
func TestCustomChained(t *testing.T) {
	r := compiled(t, store.GuardrailRule{ID: 1, Name: "r", Target: "llm", ApplyTo: "input", SamplingRate: 100, CELExpression: "true", ProfileExecutionMode: "chained"}, redactEmail)
	r.Profiles = append(r.Profiles, custom(t, store.GuardrailRule{ID: 1, ApplyTo: "input"}, "redact").Profiles...)
	f := &fakeCaller{fn: redactWord("Zeppelin")}
	req := chatReq(false, "bob@corp.com runs Zeppelin, ask eve@corp.com")
	call := schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{
		{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: `{"to":"bob@corp.com"}`}}}}}
	req.ChatRequest.Input = append(req.ChatRequest.Input, call)
	if e := blockedBy(customPlugin(t, f, r), newCtx(), req); e != nil {
		t.Fatalf("blocked %+v", e.Error)
	}
	raw, _ := json.Marshal(f.got)
	if strings.Contains(string(raw), "corp.com") || !strings.Contains(string(raw), "[EMAIL] runs Zeppelin, ask [EMAIL]") {
		t.Errorf("the service saw %s", raw)
	}
	if got := *req.ChatRequest.Input[0].Content.ContentStr; got != "[EMAIL] runs [CODE_NAME], ask [EMAIL]" {
		t.Errorf("text %q", got)
	}
}

func TestCustomOutput(t *testing.T) {
	f := &fakeCaller{fn: func(p *gv1.Payload) (*gv1.Verdict, error) {
		for _, x := range parts(p) {
			if x.Text != nil && strings.Contains(*x.Text, "bad") {
				return &gv1.Verdict{Action: "block"}, nil
			}
		}
		return &gv1.Verdict{Action: "allow"}, nil
	}}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "output"}, "block"))
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(false, "question"))
	a, b := "fine", "bad"
	msg := func(s *string) schemas.BifrostResponseChoice {
		return schemas.BifrostResponseChoice{ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: s}}}}
	}
	resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{msg(&a), msg(&b)}, Usage: &schemas.BifrostLLMUsage{TotalTokens: 7}}}
	_, e, _ := p.PostLLMHook(ctx, resp, nil)
	if e == nil {
		t.Fatal("the second choice wasn't checked")
	}
	if e.ExtraFields.BilledUsage == nil || e.ExtraFields.BilledUsage.TotalTokens != 7 {
		t.Error("a blocked answer isn't charged")
	}
	if len(f.got) != 2 || f.got[0].LLM == nil || *f.got[0].LLM.Messages[0].Parts[0].Text != "question" {
		t.Errorf("payloads %+v", f.got)
	}
}

// Redact-only custom profiles let a stream through in pieces, and a match
// that spans two pieces never leaves in part.
func TestCustomStreamRedact(t *testing.T) {
	f := &fakeCaller{fn: redactWord("Zeppelin")}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "output"}, "redact"))
	p.Holdback = 1
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	full := strings.Repeat("lorem ipsum ", 12) + "Zeppelin " + strings.Repeat("dolor sit ", 12) + "Zeppelin end"
	var got strings.Builder
	n, early := 0, 0
	for i := 0; i < len(full); i += 5 {
		r, e, _ := p.PostLLMHook(ctx, chunk(full[i:min(i+5, len(full))], nil), nil)
		if e != nil {
			t.Fatal(e.Error)
		}
		if s := collect(r); s != "" {
			n++
			early += len(s)
			got.WriteString(s)
		}
	}
	stop := "stop"
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	r, e, _ := p.PostLLMHook(ctx, chunk("", &stop), nil)
	if e != nil {
		t.Fatal(e.Error)
	}
	got.WriteString(collect(r))
	if want := strings.ReplaceAll(full, "Zeppelin", "[CODE_NAME]"); got.String() != want {
		t.Errorf("got  %q\nwant %q", got.String(), want)
	}
	if n < 2 || early == 0 {
		t.Errorf("released %d pieces before the end", n)
	}
	last := f.got[len(f.got)-1]
	if last.Stream == nil || last.Stream.State != "final" || *last.Response.Message.Parts[0].Text != full || f.got[0].Stream.State != "partial" {
		t.Errorf("last call %+v", last)
	}
}

// After a block, no later event of a Responses stream carries the text.
func TestResponsesStreamBlockStaysBlocked(t *testing.T) {
	p := pluginWith(t, rule(t, 1, "output", "enforce", blockSecret))
	ctx := newCtx()
	s := "hi"
	p.PreRequestHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest, ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: "openai", Model: "m",
		Input: []schemas.ResponsesMessage{{Content: &schemas.ResponsesMessageContent{ContentStr: &s}}}}})
	item := func() *schemas.ResponsesMessage {
		v := "the secret-42"
		return &schemas.ResponsesMessage{Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{Type: schemas.ResponsesOutputMessageContentTypeText, Text: &v}}}}
	}
	txt := "the secret-42"
	events := []*schemas.BifrostResponsesStreamResponse{
		{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, Text: &txt},
		{Type: schemas.ResponsesStreamResponseTypeContentPartDone, Part: &item().Content.ContentBlocks[0]},
		{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, Item: item()},
		{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: &schemas.BifrostResponsesResponse{Output: []schemas.ResponsesMessage{*item()}, Usage: &schemas.ResponsesResponseUsage{TotalTokens: 9}}},
	}
	for i, ev := range events {
		if i == len(events)-1 {
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		}
		r, e, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: ev}, nil)
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), "secret-42") {
			t.Errorf("event %d leaked: %s", i, raw)
		}
		if i == len(events)-1 && (e == nil || e.ExtraFields.BilledUsage == nil || e.ExtraFields.BilledUsage.TotalTokens != 9) {
			t.Errorf("the stream didn't end with the charged error: %+v", e)
		}
	}
}

func TestCustomMCP(t *testing.T) {
	f := &fakeCaller{fn: func(p *gv1.Payload) (*gv1.Verdict, error) {
		if p.Phase == "mcp-input" {
			return &gv1.Verdict{Action: "transform", Replacements: []gv1.Replacement{{Path: "a", Text: `{"q":"safe"}`}}}, nil
		}
		return redactWord("Zeppelin")(p)
	}}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "r", Target: "mcp", ApplyTo: "both"}, "redact", "transform"))
	name := "find"
	req := &schemas.BifrostMCPRequest{ClientName: "docs", ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: &name, Arguments: `{"q":"raw"}`}}}
	ctx := newCtx()
	if _, sc, _ := p.PreMCPHook(ctx, req); sc != nil {
		t.Fatalf("blocked %+v", sc.Error.Error)
	}
	if got := req.ChatAssistantMessageToolCall.Function.Arguments; got != `{"q":"safe"}` {
		t.Errorf("arguments %s", got)
	}
	res := "about Zeppelin"
	p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{ChatMessage: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: &res}}}, nil)
	last := f.got[len(f.got)-1]
	if string(last.MCP.Arguments) != `{"q":"safe"}` || last.MCP.Tool == "" {
		t.Errorf("mcp payload %+v", last.MCP)
	}
}

func TestCallbackSkipsGuardrails(t *testing.T) {
	f := &fakeCaller{fn: func(*gv1.Payload) (*gv1.Verdict, error) { return &gv1.Verdict{Action: "block"}, nil }}
	p := customPlugin(t, f, custom(t, store.GuardrailRule{ID: 1, Name: "r", ApplyTo: "both"}, "block"))
	tok, _ := p.Callbacks.Issue("parent-1", 91, time.Minute)
	ctx := newCtx()
	ctx.SetValue(schemas.BifrostContextKeyRequestHeaders, map[string]string{CallbackHeader: tok})
	if e := blockedBy(p, ctx, chatReq(false, "judge this")); e != nil || len(f.got) != 0 {
		t.Error("the guardrail's own call was guarded")
	}
	if ctx.Value(schemas.BifrostContextKeyParentRequestID) != "parent-1" {
		t.Error("not linked to its parent")
	}
	ctx = newCtx()
	ctx.SetValue(schemas.BifrostContextKeyRequestHeaders, map[string]string{CallbackHeader: "gwcb_forged"})
	if e := blockedBy(p, ctx, chatReq(false, "x")); e == nil {
		t.Error("a forged token skipped the guardrails")
	}
}

func TestRenderBack(t *testing.T) {
	orig := "aa bob bb eve cc"
	pc := render(orig, []regex.Span{{Start: 3, End: 6, EntityType: "N", Action: regex.ActionRedact}, {Start: 10, End: 13, EntityType: "N", Action: regex.ActionRedact}})
	if pc.text != "aa [N] bb [N] cc" {
		t.Fatal(pc.text)
	}
	for _, c := range [][4]int{{0, 2, 0, 2}, {7, 9, 7, 9}, {14, 16, 14, 16}, {4, 5, 3, 6}, {5, 8, 3, 8}} {
		if a, b := pc.back(c[0], c[1]); a != c[2] || b != c[3] {
			t.Errorf("back(%d,%d) = %d,%d", c[0], c[1], a, b)
		}
	}
	// A shorter token shifts what follows.
	pc = render("x longsecret y", []regex.Span{{Start: 2, End: 12, EntityType: "N", Action: regex.ActionRedact}})
	if a, b := pc.back(6, 7); pc.text != "x [N] y" || a != 13 || b != 14 {
		t.Errorf("%q back = %d,%d", pc.text, a, b)
	}
}
