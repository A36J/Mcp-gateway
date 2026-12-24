package gv1

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func s(v string) *string { return &v }

func TestFromChat(t *testing.T) {
	tool := schemas.ChatMessageRoleTool
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{
		Provider: "anthropic", Model: "claude-x",
		Input: []schemas.ChatMessage{
			{Role: schemas.ChatMessageRoleSystem, Content: &schemas.ChatMessageContent{ContentStr: s("be nice")}},
			{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{
				{Type: schemas.ChatContentBlockTypeText, Text: s("look")},
				{Type: schemas.ChatContentBlockTypeImage, ImageURLStruct: &schemas.ChatInputImage{URL: "data:image/png;base64,aGVsbG8="}},
			}}},
			{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: s("calling")},
				ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{
					{ID: s("c1"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: s("send"), Arguments: `{"to":"a@b.io"}`}}}}},
			{Role: tool, Content: &schemas.ChatMessageContent{ContentStr: s("sent")}, ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: s("c1")}},
		},
		Params: &schemas.ChatParameters{Temperature: schemas.Ptr(0.2)},
	}}
	b := FromRequest(req, Options{})
	raw, _ := json.Marshal(b.LLM)
	got := string(raw)
	for _, want := range []string{`"system":[{"path":"s0.p0","type":"text","text":"be nice"}]`,
		`{"path":"m1.p1","type":"image","media_type":"image/png","sha256":`, `"size":5`,
		`{"path":"m2.p1","type":"tool_call","id":"c1","name":"send","arguments":{"to":"a@b.io"}}`,
		`{"index":3,"role":"tool","parts":[{"path":"m3.p0","type":"tool_result","tool_call_id":"c1","parts":[{"path":"m3.p0.p0","type":"text","text":"sent"}]}]}`,
		`"temperature":0.2`, `"provider":"anthropic"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	if strings.Contains(got, "aGVsbG8") {
		t.Error("media bytes sent without include_media")
	}
	// Slots write back into the request.
	b.Slots["m1.p0"].Set("LOOK")
	b.Slots["m2.p1"].Set(`{"to":"[EMAIL]"}`)
	if *req.ChatRequest.Input[1].Content.ContentBlocks[0].Text != "LOOK" || req.ChatRequest.Input[2].ToolCalls[0].Function.Arguments != `{"to":"[EMAIL]"}` {
		t.Error("slots don't write back")
	}
	if !b.Slots["m2.p1"].JSON || b.Slots["m1.p0"].JSON {
		t.Error("JSON flags")
	}
	// Trimming keeps the last turns and drops their slots.
	b = FromRequest(req, Options{MaxTurns: 1, ExcludeSystem: true})
	if len(b.LLM.Messages) != 1 || b.LLM.Messages[0].Index != 3 || len(b.LLM.System) != 0 {
		t.Errorf("trim: %+v", b.LLM)
	}
	if _, ok := b.Slots["m1.p0"]; ok {
		t.Error("slot kept for a trimmed turn")
	}
}

func TestFromResponses(t *testing.T) {
	msg, fc, fco := schemas.ResponsesMessageTypeMessage, schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeFunctionCallOutput
	user, dev := schemas.ResponsesInputMessageRoleUser, schemas.ResponsesInputMessageRoleDeveloper
	req := &schemas.BifrostRequest{RequestType: schemas.ResponsesRequest, ResponsesRequest: &schemas.BifrostResponsesRequest{
		Provider: "openai", Model: "gpt-x",
		Input: []schemas.ResponsesMessage{
			{Type: &msg, Role: &dev, Content: &schemas.ResponsesMessageContent{ContentStr: s("rules")}},
			{Type: &msg, Role: &user, Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: s("hi there")}}}},
			{Type: &fc, ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: s("k"), Name: s("lookup"), Arguments: s(`{"q":1}`)}},
			{Type: &fco, ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: s("k"), Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: s("42")}}},
		}}}
	b := FromRequest(req, Options{})
	raw, _ := json.Marshal(b.LLM)
	got := string(raw)
	for _, want := range []string{`"system":[{"path":"s0.p0","type":"text","text":"rules"}]`,
		`{"index":1,"role":"user","parts":[{"path":"m1.p0","type":"text","text":"hi there"}]}`,
		`{"index":2,"role":"assistant","parts":[{"path":"m2.p0","type":"tool_call","id":"k","name":"lookup","arguments":{"q":1}}]}`,
		`"tool_call_id":"k","parts":[{"path":"m3.p0.p0","type":"text","text":"42"}]`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	b.Slots["m1.p0"].Set("x")
	if *req.ResponsesRequest.Input[1].Content.ContentBlocks[0].Text != "x" {
		t.Error("responses slot doesn't write back")
	}
}

func TestVerdictValidate(t *testing.T) {
	text := "héllo bob"
	slots := map[string]Slot{"m0.p0": {Get: func() string { return text }}, "m1.p0": {Get: func() string { return "{}" }, JSON: true}}
	ok := Verdict{Version: "v1", Action: "redact", Reason: strings.Repeat("x", 300), Spans: []Span{{Path: "m0.p0", Start: 6, End: 9}}}
	if err := ok.Validate(slots); err != nil || len(ok.Reason) != MaxReason || ok.Spans[0].Action != "redact" || ok.Spans[0].EntityType != "CUSTOM" {
		t.Fatalf("valid verdict: %v %+v", err, ok)
	}
	// Findings on the conversation behind an answer are dropped.
	pl := &Payload{Response: &Response{}, LLM: &LLM{Messages: []Message{{Parts: []Part{{Path: "m7.p0"}}}}}}
	ctx := Verdict{Version: "v1", Action: "redact", Spans: []Span{{Path: "m7.p0", Start: 0, End: 1}}}
	if err := ctx.Check(pl, slots); err != nil || ctx.Action != "allow" {
		t.Errorf("context span: %v %+v", err, ctx)
	}
	if ByteOffset(text, 6) != 7 {
		t.Errorf("byte offset: %d", ByteOffset(text, 6))
	}
	for name, v := range map[string]Verdict{
		"version":   {Version: "v2", Action: "allow"},
		"action":    {Version: "v1", Action: "nuke"},
		"path":      {Version: "v1", Action: "redact", Spans: []Span{{Path: "m9.p0", Start: 0, End: 1}}},
		"range":     {Version: "v1", Action: "redact", Spans: []Span{{Path: "m0.p0", Start: 0, End: 99}}},
		"json-span": {Version: "v1", Action: "redact", Spans: []Span{{Path: "m1.p0", Start: 0, End: 1}}},
		"json-repl": {Version: "v1", Action: "transform", Replacements: []Replacement{{Path: "m1.p0", Text: "nope"}}},
		"repl-act":  {Version: "v1", Action: "redact", Replacements: []Replacement{{Path: "m0.p0", Text: "x"}}},
		"metadata":  {Version: "v1", Action: "allow", Metadata: json.RawMessage(`"` + strings.Repeat("x", MaxMetadata) + `"`)},
	} {
		if err := v.Validate(slots); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
