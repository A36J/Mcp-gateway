package guardrails

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

func pluginWith(t *testing.T, rules ...*CompiledRule) *Plugin {
	r := &Registry{}
	r.cur.Store(&Set{Rules: rules})
	return &Plugin{Reg: r, Holdback: 8}
}

func newCtx() *schemas.BifrostContext {
	return schemas.NewBifrostContext(context.Background(), time.Now().Add(time.Minute))
}

func chatReq(stream bool, msgs ...string) *schemas.BifrostRequest {
	var in []schemas.ChatMessage
	for _, m := range msgs {
		m := m
		in = append(in, schemas.ChatMessage{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &m}})
	}
	rt := schemas.ChatCompletionRequest
	if stream {
		rt = schemas.ChatCompletionStreamRequest
	}
	return &schemas.BifrostRequest{RequestType: rt, ChatRequest: &schemas.BifrostChatRequest{Provider: "openai", Model: "gpt-4o", Input: in}}
}

func chunk(text string, finish *string) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		Index: 0, FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &text}}}}}}
}

func rule(t *testing.T, id uint, applyTo, mode string, cfg regex.Config) *CompiledRule {
	return compiled(t, store.GuardrailRule{ID: id, Name: "r", Target: "llm", ApplyTo: applyTo, SamplingRate: 100, CELExpression: "true", OutputMode: mode}, cfg)
}

var (
	redactEmail = regex.Config{Patterns: []regex.Pattern{{Prebuilt: "email", Action: regex.ActionRedact}}}
	blockSecret = regex.Config{Patterns: []regex.Pattern{{Pattern: `secret-[0-9]+`, Description: "Secret token", Action: regex.ActionBlock}}}
)

func TestPluginInput(t *testing.T) {
	p := pluginWith(t, rule(t, 1, "input", "enforce", redactEmail), rule(t, 2, "input", "enforce", blockSecret))
	ctx := newCtx()
	req := chatReq(false, "mail bob@corp.com please")
	p.PreRequestHook(ctx, req)
	if got := *req.ChatRequest.Input[0].Content.ContentStr; got != "mail [EMAIL] please" {
		t.Errorf("rewrite: %q", got)
	}
	if _, sc, _ := p.PreLLMHook(ctx, req); sc != nil {
		t.Error("short-circuited a redacted request")
	}
	md, _ := schemas.GuardrailMetadataFromContext(ctx)
	if md == nil || len(md.Detections) != 1 {
		t.Errorf("metadata: %+v", md)
	}
	if rd, ok := schemas.RedactionDataFromContext(ctx); !ok || rd.LiteralReplacements.Input["bob@corp.com"] != "[EMAIL]" {
		t.Errorf("redaction data: %+v", rd)
	}

	ctx = newCtx()
	req = chatReq(false, "ok", "here is secret-42")
	p.PreRequestHook(ctx, req)
	_, sc, _ := p.PreLLMHook(ctx, req)
	if sc == nil || sc.Error == nil || *sc.Error.StatusCode != 400 || *sc.Error.Type != "guardrail_intervention" ||
		strings.Contains(sc.Error.Error.Message, "secret-42") {
		t.Fatalf("block: %+v", sc)
	}
}

func TestPluginStreams(t *testing.T) {
	stop := "stop"
	// Holdback: an email split across chunks is still redacted.
	p := pluginWith(t, rule(t, 1, "output", "enforce", redactEmail))
	ctx := newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	var got strings.Builder
	for i, part := range []string{"write to bob@co", "rp.com today, ", "thanks"} {
		var fin *string
		if i == 2 {
			fin = &stop
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		}
		r, e, _ := p.PostLLMHook(ctx, chunk(part, fin), nil)
		if e != nil {
			t.Fatalf("chunk %d: %+v", i, e)
		}
		for _, c := range r.ChatResponse.Choices {
			if c.Delta != nil && c.Delta.Content != nil {
				got.WriteString(*c.Delta.Content)
			}
		}
	}
	if got.String() != "write to [EMAIL] today, thanks" {
		t.Errorf("holdback stream: %q", got.String())
	}

	// Hold: a block anywhere ends the stream with the error, nothing leaks.
	p = pluginWith(t, rule(t, 2, "output", "enforce", blockSecret))
	ctx = newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	r, e, _ := p.PostLLMHook(ctx, chunk("the key is secr", nil), nil)
	if e != nil || r == nil || *r.ChatResponse.Choices[0].Delta.Content != "" {
		t.Fatalf("held chunk leaked: %+v %+v", r, e)
	}
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	r, e, _ = p.PostLLMHook(ctx, chunk("et-7", &stop), nil)
	if r != nil || e == nil || e.Type == nil || *e.Type != "guardrail_intervention" {
		t.Fatalf("held stream not blocked: %+v %+v", r, e)
	}

	// Hold with nothing to block: one final chunk carries all the text.
	ctx = newCtx()
	p.PreRequestHook(ctx, chatReq(true, "hi"))
	p.PostLLMHook(ctx, chunk("all ", nil), nil)
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	r, e, _ = p.PostLLMHook(ctx, chunk("fine", &stop), nil)
	if e != nil || r == nil || *r.ChatResponse.Choices[0].Delta.Content != "all fine" || *r.ChatResponse.Choices[0].FinishReason != "stop" {
		t.Fatalf("released hold: %+v %+v", r, e)
	}
}

func TestPluginMCP(t *testing.T) {
	r := compiled(t, store.GuardrailRule{ID: 3, Name: "m", Target: "mcp", ApplyTo: "both", SamplingRate: 100,
		CELExpression: "mcp_tool == 'send'", OutputMode: "enforce"}, redactEmail)
	p := pluginWith(t, r)
	ctx := newCtx()
	name := "send"
	req := &schemas.BifrostMCPRequest{ClientName: "mail", ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: &name, Arguments: `{"to":"bob@corp.com"}`}}}
	p.PreMCPHook(ctx, req)
	if req.ChatAssistantMessageToolCall.Function.Arguments != `{"to":"[EMAIL]"}` {
		t.Errorf("mcp args: %s", req.ChatAssistantMessageToolCall.Function.Arguments)
	}
	res := "found jo@x.io"
	resp := &schemas.BifrostMCPResponse{ChatMessage: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: &res}}}
	p.PostMCPHook(ctx, resp, nil)
	if *resp.ChatMessage.Content.ContentStr != "found [EMAIL]" {
		t.Errorf("mcp result: %s", *resp.ChatMessage.Content.ContentStr)
	}
}
