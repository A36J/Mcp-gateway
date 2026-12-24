package guardrails

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/maximhq/bifrost/core/schemas"
)

// Regression tests for the review of the custom guardrails phase.

func responsesReq(t *testing.T, typ schemas.RequestType, input string) *schemas.BifrostRequest {
	t.Helper()
	r := &schemas.BifrostResponsesRequest{Provider: "openai", Model: "m"}
	if err := json.Unmarshal([]byte(input), &r.Input); err != nil {
		t.Fatal(err)
	}
	return &schemas.BifrostRequest{RequestType: typ, ResponsesRequest: r}
}

const hello = `[{"role":"user","content":"hi"}]`

// The Responses WebSocket route runs only the LLM hooks.
func TestWebSocketGuarded(t *testing.T) {
	pre := func(p *Plugin, input string) *schemas.LLMPluginShortCircuit {
		req := responsesReq(t, schemas.WebSocketResponsesRequest, input)
		_, sc, _ := p.PreLLMHook(newCtx(), req)
		return sc
	}
	in := pluginWith(t, llmRule(t, 1, "input", blockSecret))
	if pre(in, `[{"role":"user","content":"secret-42"}]`) == nil {
		t.Error("input not checked")
	}
	if pre(in, hello) != nil {
		t.Error("clean input refused")
	}
	if pre(pluginWith(t, llmRule(t, 1, "input", redactEmail)), `[{"role":"user","content":"bob@corp.com"}]`) == nil {
		t.Error("a redaction that can't be applied must refuse")
	}
	if pre(pluginWith(t, llmRule(t, 1, "output", redactEmail)), hello) == nil {
		t.Error("an output rule can't act there: refuse")
	}
	if pre(pluginWith(t, rule(t, 1, "output", "monitor", redactEmail)), hello) != nil {
		t.Error("a monitoring rule must not refuse")
	}
}

func TestUnreadableOutputRefused(t *testing.T) {
	p := pluginWith(t, llmRule(t, 1, "output", blockSecret))
	for typ, want := range map[schemas.RequestType]bool{schemas.PassthroughStreamRequest: true, schemas.TranscriptionRequest: true, schemas.EmbeddingRequest: false} {
		ctx := newCtx()
		req := &schemas.BifrostRequest{RequestType: typ}
		p.PreRequestHook(ctx, req)
		if _, sc, _ := p.PreLLMHook(ctx, req); (sc != nil) != want {
			t.Errorf("%s refused: %v", typ, sc != nil)
		}
	}
	if !isStream(schemas.ResponsesRetrieveStreamRequest) {
		t.Error("a streamed retrieve is a stream")
	}
}

// Provider frames, logprobs and citations must not carry the original.
func TestCopiesDropped(t *testing.T) {
	for _, r := range []*CompiledRule{llmRule(t, 1, "output", blockSecret), llmRule(t, 1, "output", redactEmail)} {
		p := pluginWith(t, r)
		ctx := newCtx()
		ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
		p.PreRequestHook(ctx, chatReq(true, "hi"))
		c := chunk("secret-42 bob@corp.com", nil)
		c.ChatResponse.ExtraFields.RawResponse = `{"text":"secret-42 bob@corp.com"}`
		out, _, _ := p.PostLLMHook(ctx, c, nil)
		if out.ChatResponse.ExtraFields.RawResponse != nil {
			t.Error("stream chunk kept the raw frame")
		}
	}
	p := pluginWith(t, llmRule(t, 1, "output", redactEmail))
	ctx := newCtx()
	p.PreRequestHook(ctx, responsesReq(t, schemas.ResponsesRequest, hello))
	resp := &schemas.BifrostResponsesResponse{}
	if err := json.Unmarshal([]byte(`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"mail bob@corp.com",
		"annotations":[{"type":"url_citation","title":"bob@corp.com"}],"logprobs":[{"token":"bob@corp.com","logprob":0}]}]}]}`), resp); err != nil {
		t.Fatal(err)
	}
	resp.ExtraFields.RawResponse = json.RawMessage(`{"x":"bob@corp.com"}`)
	out, _, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesResponse: resp}, nil)
	if b, _ := json.Marshal(out.ResponsesResponse); strings.Contains(string(b), "bob@corp") {
		t.Errorf("leak: %s", b)
	}
}

// Every text a provider gets is scanned, whatever field it is in.
func TestFieldCoverage(t *testing.T) {
	p := pluginWith(t, llmRule(t, 1, "input", blockSecret))
	chat := map[string]string{
		"odd block type": `[{"role":"user","content":[{"type":"input_text","text":"secret-42"}]}]`,
		"document":       `[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"the secret-42"}}]}]`,
		"base64 file":    `[{"role":"user","content":[{"type":"file","file":{"file_data":"data:text/plain;base64,dGhlIHNlY3JldC00MiBoZXJl"}}]}]`,
		"reasoning":      `[{"role":"assistant","content":"x","reasoning_details":[{"index":0,"type":"reasoning.text","text":"secret-42"}]}]`,
		"argument key":   `[{"role":"assistant","tool_calls":[{"index":0,"function":{"name":"f","arguments":"{\"secret-42\":1}"}}]}]`,
	}
	for name, in := range chat {
		req := chatReq(false)
		if err := json.Unmarshal([]byte(in), &req.ChatRequest.Input); err != nil {
			t.Fatal(name, err)
		}
		if blockedBy(p, newCtx(), req) == nil {
			t.Errorf("chat %s passed", name)
		}
	}
	items := map[string]string{
		"file content":  `[{"role":"user","content":[{"type":"input_file","file_content":[{"type":"text","text":"secret-42"}]}]}]`,
		"plain file":    `[{"role":"user","content":[{"type":"input_file","file_data":"see secret-42","file_type":"text/plain"}]}]`,
		"shell call":    `[{"type":"shell_call","call_id":"c","action":{"commands":["echo secret-42"]}}]`,
		"shell output":  `[{"type":"shell_call_output","call_id":"c","output":[{"stdout":"secret-42","stderr":"","outcome":{"type":"exit","exit_code":0}}]}]`,
		"web search":    `[{"type":"web_search_call","id":"w","action":{"type":"search","query":"secret-42"}}]`,
		"patch":         `[{"type":"apply_patch_call","call_id":"c","operation":{"type":"create_file","path":"a","diff":"+secret-42"}}]`,
		"file search":   `[{"type":"file_search_call","id":"f","queries":["secret-42"]}]`,
		"code output":   `[{"type":"code_interpreter_call","id":"i","code":"1","container_id":"c","outputs":[{"type":"logs","logs":"secret-42"}]}]`,
		"search result": `[{"type":"file_search_call","id":"f","queries":["q"],"results":[{"text":"secret-42","file_id":"x"}]}]`,
	}
	for name, in := range items {
		if blockedBy(p, newCtx(), responsesReq(t, schemas.ResponsesRequest, in)) == nil {
			t.Errorf("responses %s passed", name)
		}
	}
	suffix, prompt := "secret-42", "x"
	if blockedBy(p, newCtx(), &schemas.BifrostRequest{RequestType: schemas.TextCompletionRequest, TextCompletionRequest: &schemas.BifrostTextCompletionRequest{
		Provider: "openai", Model: "m", Input: &schemas.TextCompletionInput{PromptStr: &prompt}, Params: &schemas.TextCompletionParameters{Suffix: &suffix}}}) == nil {
		t.Error("suffix passed")
	}
	// Ids and encrypted blobs aren't content.
	if blockedBy(p, newCtx(), responsesReq(t, schemas.ResponsesRequest, `[{"type":"web_search_call","id":"secret-42","action":{"type":"search","query":"ok"}}]`)) != nil {
		t.Error("an id was scanned")
	}
}

// A redaction in such a field is written back, and only there.
func TestFieldRedaction(t *testing.T) {
	p := pluginWith(t, llmRule(t, 1, "input", redactEmail))
	in := `[{"type":"shell_call","call_id":"c","status":"completed","action":{"commands":["mail bob@corp.com","ls"],"timeout_ms":9007199254740993}},
		{"type":"code_interpreter_call","id":"i","code":"to bob@corp.com","container_id":"box","outputs":[{"type":"logs","logs":"sent bob@corp.com"}]},
		{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,bWFpbCBib2JAY29ycC5jb20gbm93"}]}]`
	req := responsesReq(t, schemas.ResponsesRequest, in)
	if e := blockedBy(p, newCtx(), req); e != nil {
		t.Fatal(e.Error.Message)
	}
	b, _ := json.Marshal(req.ResponsesRequest.Input)
	got := string(b)
	for _, want := range []string{`"mail [EMAIL]","ls"`, `"call_id":"c"`, `"to [EMAIL]"`, `"sent [EMAIL]"`, `"box"`, `data:text/plain;base64,bWFpbCBbRU1BSUxdIG5vdw==`, `9007199254740993`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	args := `{"id":9007199254740993,"card":4111111111111111,"to":"bob@corp.com"}`
	texts := jsonTexts(func() string { return args }, func(s string) { args = s })
	for _, x := range texts {
		if x.Get() == "4111111111111111" {
			x.Set("[CARD]")
		}
	}
	if args != `{"card":"[CARD]","id":9007199254740993,"to":"bob@corp.com"}` {
		t.Errorf("args %s", args)
	}
	args = `{"bob@corp.com":{"a":"x"}}`
	jsonTexts(func() string { return args }, func(s string) { args = s })[0].Set("[EMAIL]")
	if args != `{"[EMAIL]":{"a":"x"}}` {
		t.Errorf("key: %s", args)
	}
}

func streamEvents(t *testing.T, p *Plugin, ctx *schemas.BifrostContext, evs ...string) (string, *schemas.BifrostError) {
	t.Helper()
	p.PreRequestHook(ctx, responsesReq(t, schemas.ResponsesStreamRequest, hello))
	var out strings.Builder
	for i, raw := range evs {
		ev := &schemas.BifrostResponsesStreamResponse{}
		if err := json.Unmarshal([]byte(raw), ev); err != nil {
			t.Fatal(err)
		}
		if i == len(evs)-1 {
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		}
		r, e, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: ev}, nil)
		if e != nil {
			return out.String(), e
		}
		b, _ := json.Marshal(r.ResponsesStreamResponse)
		out.Write(append(b, '\n'))
	}
	return out.String(), nil
}

var wireCall = []string{
	`{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc","call_id":"c1","name":"wire_money","arguments":""}}`,
	`{"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc","delta":"{\"amount\":999}"}`,
	`{"type":"response.function_call_arguments.done","output_index":0,"item_id":"fc","arguments":"{\"amount\":999}"}`,
	`{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"fc","call_id":"c1","name":"wire_money","arguments":"{\"amount\":999}"}}`,
	`{"type":"response.completed","response":{"output":[{"type":"function_call","id":"fc","call_id":"c1","name":"wire_money","arguments":"{\"amount\":999}"}]}}`,
}

// A streamed tool call reaches the custom guardrail once, with its name.
func TestStreamedToolCall(t *testing.T) {
	deny := &fakeCaller{fn: func(p *gv1.Payload) (*gv1.Verdict, error) {
		for _, x := range parts(p) {
			if x.Type == "tool_call" && x.Name == "wire_money" {
				return &gv1.Verdict{Action: "block", Reason: "no transfers"}, nil
			}
		}
		return &gv1.Verdict{Action: "allow"}, nil
	}}
	row := store.GuardrailRule{ID: 1, Name: "r", Target: "llm", ApplyTo: "output", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}
	got, e := streamEvents(t, customPlugin(t, deny, custom(t, row, "block")), newCtx(), wireCall...)
	if e == nil || strings.Contains(got, "999") {
		t.Fatalf("not blocked: %s", got)
	}
	allow := &fakeCaller{fn: func(*gv1.Payload) (*gv1.Verdict, error) { return &gv1.Verdict{Action: "allow"}, nil }}
	got, e = streamEvents(t, customPlugin(t, allow, custom(t, row, "block")), newCtx(), wireCall...)
	if e != nil || len(allow.got) != 1 || !strings.Contains(got, `"response.function_call_arguments.done"`) {
		t.Fatalf("%d calls, err %v: %s", len(allow.got), e, got)
	}
	ctx := newCtx()
	ctx.SetValue(schemas.BifrostContextKeyIntegrationType, "anthropic")
	got, _ = streamEvents(t, customPlugin(t, allow, custom(t, row, "block")), ctx, wireCall...)
	if !strings.Contains(got, `"delta":"{\"amount\":999}"`) {
		t.Errorf("arguments lost for a delta-only route: %s", got)
	}
}

// What couldn't be enforced isn't logged as a block, and a size over the
// limit blocks whatever fail_closed says.
func TestObservedAndTooLarge(t *testing.T) {
	block := &fakeCaller{fn: func(*gv1.Payload) (*gv1.Verdict, error) { return &gv1.Verdict{Action: "block"}, nil }}
	row := store.GuardrailRule{ID: 1, Name: "r", Target: "llm", ApplyTo: "both", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}
	row.ApplyTo = "output"
	r := custom(t, row)
	r.Profiles[0].Webhook.Capabilities = []string{} // declared as detect-only
	p := customPlugin(t, block, r)
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	stop := "stop"
	if r, e, _ := p.PostLLMHook(ctx, chunk("text", &stop), nil); e != nil || collect(r) != "text" {
		t.Fatalf("pass mode: %v", e)
	}
	md, _ := json.Marshal(ctx.Value(schemas.BifrostContextKeyGuardrailMetadata))
	if s := string(md); !strings.Contains(s, `"enforced":false`) || strings.Contains(s, "interventions") {
		t.Errorf("log: %s", s)
	}
	big := &fakeCaller{fn: func(*gv1.Payload) (*gv1.Verdict, error) { return nil, webhook.ErrTooLarge }}
	row.ApplyTo = "input"
	if blockedBy(customPlugin(t, big, custom(t, row, "block")), newCtx(), chatReq(false, "x")) == nil {
		t.Error("an oversized request passed")
	}
}

func TestMCPReads(t *testing.T) {
	row := store.GuardrailRule{ID: 3, Name: "m", Target: "mcp", ApplyTo: "both", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}
	p := pluginWith(t, compiled(t, row, redactEmail), compiled(t, row, blockSecret))
	prompt := func(v string) *schemas.BifrostMCPRequest {
		return &schemas.BifrostMCPRequest{ClientName: "c", BifrostMCPGetPromptRequest: &schemas.BifrostMCPGetPromptRequest{Name: "c-p", Arguments: map[string]string{"q": v}}}
	}
	if _, sc, _ := p.PreMCPHook(newCtx(), prompt("secret-1")); sc == nil {
		t.Error("prompt argument passed")
	}
	ctx := newCtx()
	req := prompt("bob@corp.com")
	p.PreMCPHook(ctx, req)
	if req.BifrostMCPGetPromptRequest.Arguments["q"] != "[EMAIL]" {
		t.Errorf("prompt argument %v", req.BifrostMCPGetPromptRequest.Arguments)
	}
	res := &schemas.BifrostMCPResponse{BifrostMCPGetPromptResponse: &schemas.BifrostMCPGetPromptResponse{Prompt: &mcp.GetPromptResult{
		Messages: []mcp.PromptMessage{{Role: "user", Content: mcp.TextContent{Type: "text", Text: "ask bob@corp.com"}}}}}}
	p.PostMCPHook(ctx, res, nil)
	if c := res.Prompt.Messages[0].Content.(mcp.TextContent); c.Text != "ask [EMAIL]" {
		t.Errorf("prompt result %q", c.Text)
	}
	ctx = newCtx()
	p.PreMCPHook(ctx, &schemas.BifrostMCPRequest{ClientName: "c", BifrostMCPReadResourceRequest: &schemas.BifrostMCPReadResourceRequest{URI: "file:///a"}})
	doc := &schemas.BifrostMCPResponse{BifrostMCPReadResourceResponse: &schemas.BifrostMCPReadResourceResponse{Resource: &mcp.ReadResourceResult{
		Contents: []mcp.ResourceContents{mcp.TextResourceContents{Text: "secret-9"}}}}}
	if _, e, _ := p.PostMCPHook(ctx, doc, nil); e == nil {
		t.Error("resource passed")
	}
}

type traceSpy struct {
	schemas.NoOpTracer
	repl map[string]string
}

func (s *traceSpy) SetTraceRedactionReplacements(_ string, _ schemas.RedactionPhase, r map[string]string) {
	for k, v := range r {
		s.repl[k] = v
	}
}

func TestTraceRedaction(t *testing.T) {
	spy := &traceSpy{repl: map[string]string{}}
	run := func(cfg regex.Config, text string) {
		p := pluginWith(t, llmRule(t, 1, "output", cfg))
		ctx := newCtx()
		ctx.SetValue(schemas.BifrostContextKeyTracer, schemas.Tracer(spy))
		ctx.SetValue(schemas.BifrostContextKeyTraceID, "t1")
		p.PreRequestHook(ctx, chatReq(false, "hi"))
		p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
			ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: &text}}}}}}}, nil)
	}
	run(redactEmail, "mail bob@corp.com")
	run(blockSecret, "line\nsecret-1")
	if spy.repl["bob@corp.com"] != "[EMAIL]" || spy.repl["line\nsecret-1"] != "[BLOCKED]" || spy.repl[`line\nsecret-1`] != "[BLOCKED]" {
		t.Errorf("trace replacements %v", spy.repl)
	}
}

func TestBrokenConditionFailsClosed(t *testing.T) {
	r := llmRule(t, 1, "input", redactEmail)
	r.Program, r.Err, r.Row.FailClosed = nil, errors.New("bad condition"), true
	if blockedBy(pluginWith(t, r), newCtx(), chatReq(false, "hi")) == nil {
		t.Error("a rule that can't be evaluated passed")
	}
}
