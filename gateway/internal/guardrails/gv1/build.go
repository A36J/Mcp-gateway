package gv1

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Slot reads and writes the text behind one part, so a verdict's spans
// and replacements can be applied to the request or response it came
// from. JSON slots (tool-call arguments) only accept JSON objects.
type Slot struct {
	Get  func() string
	Set  func(string)
	JSON bool
}

// Options shape what a payload carries (the rule's and profile's
// settings).
type Options struct {
	IncludeMedia     bool
	IncludeReasoning bool
	ExcludeSystem    bool
	// MaxTurns keeps only the last N non-system messages; 0 keeps all.
	MaxTurns int
}

// Built is a mapped conversation and the slots its text parts write to.
type Built struct {
	LLM   *LLM
	Slots map[string]Slot
}

type builder struct {
	o     Options
	slots map[string]Slot
}

func strSlot(p **string) Slot {
	return Slot{Get: func() string {
		if *p == nil {
			return ""
		}
		return **p
	}, Set: func(s string) { *p = &s }}
}

func (b *builder) text(path, typ string, p **string) Part {
	b.slots[path] = strSlot(p)
	v := **p
	return Part{Path: path, Type: typ, Text: &v}
}

// media describes inline or linked media without its bytes, unless
// IncludeMedia.
func (b *builder) media(path, typ, url, data, mediaType, filename string) Part {
	part := Part{Path: path, Type: typ, MediaType: mediaType, Filename: filename}
	if strings.HasPrefix(url, "data:") {
		// data:<type>;base64,<data>
		head, body, _ := strings.Cut(strings.TrimPrefix(url, "data:"), ",")
		if part.MediaType == "" {
			part.MediaType = strings.TrimSuffix(head, ";base64")
		}
		data, url = body, ""
	}
	part.URL = url
	if data != "" {
		raw, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			raw = []byte(data)
		}
		sum := sha256.Sum256(raw)
		part.SHA256, part.Size = hex.EncodeToString(sum[:]), len(raw)
		if b.o.IncludeMedia {
			part.Data = base64.StdEncoding.EncodeToString(raw)
		}
	}
	return part
}

func argsJSON(s string) json.RawMessage {
	var obj map[string]any
	if json.Unmarshal([]byte(s), &obj) == nil {
		return json.RawMessage(s)
	}
	// Not a JSON object (models sometimes stream invalid arguments): sent
	// as a string so the payload stays valid.
	b, _ := json.Marshal(s)
	return b
}

func ptrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// FromRequest maps an LLM request's conversation (chat, Responses API or
// text completion).
func FromRequest(req *schemas.BifrostRequest, o Options) *Built {
	b := &builder{o: o, slots: map[string]Slot{}}
	llm := &LLM{RequestType: string(req.RequestType), Params: map[string]any{}, System: []Part{}, Tools: []Tool{}, Messages: []Message{}}
	provider, model, _ := req.GetRequestFields()
	llm.Provider, llm.Model = string(provider), model
	var params any
	switch {
	case req.ChatRequest != nil:
		params = req.ChatRequest.Params
		b.chat(llm, req.ChatRequest)
	case req.ResponsesRequest != nil:
		params = req.ResponsesRequest.Params
		b.responses(llm, req.ResponsesRequest)
	case req.CountTokensRequest != nil:
		params = req.CountTokensRequest.Params
		b.responses(llm, req.CountTokensRequest)
	case req.TextCompletionRequest != nil:
		params = req.TextCompletionRequest.Params
		b.textCompletion(llm, req.TextCompletionRequest)
	}
	if params != nil {
		if raw, err := json.Marshal(params); err == nil {
			_ = json.Unmarshal(raw, &llm.Params)
		}
		delete(llm.Params, "tools")        // carried in llm.tools
		delete(llm.Params, "instructions") // carried in llm.system
	}
	if o.MaxTurns > 0 && len(llm.Messages) > o.MaxTurns {
		drop := llm.Messages[:len(llm.Messages)-o.MaxTurns]
		for _, m := range drop {
			for _, p := range m.Parts {
				b.forget(p)
			}
		}
		llm.Messages = llm.Messages[len(llm.Messages)-o.MaxTurns:]
	}
	return &Built{LLM: llm, Slots: b.slots}
}

func (b *builder) forget(p Part) {
	delete(b.slots, p.Path)
	for _, c := range p.Parts {
		b.forget(c)
	}
}

func isSystem(role string) bool { return role == "system" || role == "developer" }

func (b *builder) chat(llm *LLM, r *schemas.BifrostChatRequest) {
	if r.Params != nil {
		for _, t := range r.Params.Tools {
			if t.Function == nil {
				continue
			}
			tool := Tool{Name: t.Function.Name, Description: ptrStr(t.Function.Description)}
			if t.Function.Parameters != nil {
				tool.ParametersSchema, _ = json.Marshal(t.Function.Parameters)
			}
			llm.Tools = append(llm.Tools, tool)
		}
	}
	for i := range r.Input {
		m := &r.Input[i]
		role := string(m.Role)
		if isSystem(role) {
			if !b.o.ExcludeSystem {
				llm.System = append(llm.System, b.chatContent(fmt.Sprintf("s%d", i), m.Content)...)
			}
			continue
		}
		prefix := fmt.Sprintf("m%d", i)
		msg := Message{Index: i, Role: role, Name: ptrStr(m.Name)}
		parts := b.chatContent(prefix, m.Content)
		if m.ChatAssistantMessage != nil {
			a := m.ChatAssistantMessage
			if a.Refusal != nil && *a.Refusal != "" {
				parts = append(parts, b.text(fmt.Sprintf("%s.p%d", prefix, len(parts)), "refusal", &a.Refusal))
			}
			if a.Reasoning != nil && b.o.IncludeReasoning {
				parts = append(parts, b.text(fmt.Sprintf("%s.p%d", prefix, len(parts)), "reasoning", &a.Reasoning))
			}
			for j := range a.ToolCalls {
				tc := &a.ToolCalls[j]
				path := fmt.Sprintf("%s.p%d", prefix, len(parts))
				b.slots[path] = Slot{Get: func() string { return tc.Function.Arguments }, Set: func(s string) { tc.Function.Arguments = s }, JSON: true}
				parts = append(parts, Part{Path: path, Type: "tool_call", ID: ptrStr(tc.ID), Name: ptrStr(tc.Function.Name), Arguments: argsJSON(tc.Function.Arguments)})
			}
		}
		if role == "tool" {
			// A tool message's content is the result of one tool call.
			path := prefix + ".p0"
			inner := b.chatContent(path, m.Content)
			res := Part{Path: path, Type: "tool_result", Parts: inner}
			if m.ChatToolMessage != nil {
				res.ToolCallID = ptrStr(m.ToolCallID)
				res.IsError = m.IsError != nil && *m.IsError
			}
			parts = []Part{res}
		}
		msg.Parts = parts
		if msg.Parts == nil {
			msg.Parts = []Part{}
		}
		llm.Messages = append(llm.Messages, msg)
	}
}

func (b *builder) chatContent(prefix string, c *schemas.ChatMessageContent) []Part {
	if c == nil {
		return []Part{}
	}
	var out []Part
	if c.ContentStr != nil {
		out = append(out, b.text(prefix+".p0", "text", &c.ContentStr))
	}
	for k := range c.ContentBlocks {
		blk := &c.ContentBlocks[k]
		path := fmt.Sprintf("%s.p%d", prefix, len(out))
		switch blk.Type {
		case schemas.ChatContentBlockTypeText:
			if blk.Text != nil {
				out = append(out, b.text(path, "text", &blk.Text))
			}
		case schemas.ChatContentBlockTypeRefusal:
			if blk.Refusal != nil {
				out = append(out, b.text(path, "refusal", &blk.Refusal))
			}
		case schemas.ChatContentBlockTypeImage:
			if blk.ImageURLStruct != nil {
				out = append(out, b.media(path, "image", blk.ImageURLStruct.URL, "", "", ""))
			}
		case schemas.ChatContentBlockTypeFile:
			if f := blk.File; f != nil {
				out = append(out, b.media(path, "file", ptrStr(f.FileURL), ptrStr(f.FileData), "", ptrStr(f.Filename)))
			}
		case schemas.ChatContentBlockTypeInputAudio:
			if a := blk.InputAudio; a != nil {
				mt := ""
				if a.Format != nil {
					mt = "audio/" + *a.Format
				}
				out = append(out, b.media(path, "audio", "", a.Data, mt, ""))
			}
		}
	}
	if out == nil {
		out = []Part{}
	}
	return out
}

func (b *builder) responses(llm *LLM, r *schemas.BifrostResponsesRequest) {
	if r.Params != nil && r.Params.Instructions != nil && !b.o.ExcludeSystem {
		// The instructions are the request's system prompt.
		llm.System = append(llm.System, b.text("si.p0", "text", &r.Params.Instructions))
	}
	for i := range r.Input {
		item := &r.Input[i]
		prefix := fmt.Sprintf("m%d", i)
		typ := schemas.ResponsesMessageTypeMessage
		if item.Type != nil {
			typ = *item.Type
		}
		switch typ {
		case schemas.ResponsesMessageTypeFunctionCall:
			tm := item.ResponsesToolMessage
			if tm == nil {
				continue
			}
			path := prefix + ".p0"
			args := ptrStr(tm.Arguments)
			b.slots[path] = Slot{Get: func() string { return ptrStr(tm.Arguments) }, Set: func(s string) { tm.Arguments = &s }, JSON: true}
			llm.Messages = append(llm.Messages, Message{Index: i, Role: "assistant",
				Parts: []Part{{Path: path, Type: "tool_call", ID: ptrStr(tm.CallID), Name: ptrStr(tm.Name), Arguments: argsJSON(args)}}})
		case schemas.ResponsesMessageTypeFunctionCallOutput:
			tm := item.ResponsesToolMessage
			if tm == nil {
				continue
			}
			path := prefix + ".p0"
			res := Part{Path: path, Type: "tool_result", ToolCallID: ptrStr(tm.CallID), Parts: []Part{}}
			if tm.Output != nil {
				if tm.Output.ResponsesToolCallOutputStr != nil {
					res.Parts = append(res.Parts, b.text(path+".p0", "text", &tm.Output.ResponsesToolCallOutputStr))
				}
				for k := range tm.Output.ResponsesFunctionToolCallOutputBlocks {
					blk := &tm.Output.ResponsesFunctionToolCallOutputBlocks[k]
					if blk.Text != nil {
						res.Parts = append(res.Parts, b.text(fmt.Sprintf("%s.p%d", path, len(res.Parts)), "text", &blk.Text))
					}
				}
			}
			llm.Messages = append(llm.Messages, Message{Index: i, Role: "tool", Parts: []Part{res}})
		case schemas.ResponsesMessageTypeReasoning:
			if !b.o.IncludeReasoning || item.Content == nil {
				continue
			}
			parts := b.responsesContent(prefix, item.Content, "reasoning")
			llm.Messages = append(llm.Messages, Message{Index: i, Role: "assistant", Parts: parts})
		case schemas.ResponsesMessageTypeMessage:
			role := "user"
			if item.Role != nil {
				role = string(*item.Role)
			}
			if isSystem(role) {
				if !b.o.ExcludeSystem {
					llm.System = append(llm.System, b.responsesContent(fmt.Sprintf("s%d", i), item.Content, "text")...)
				}
				continue
			}
			llm.Messages = append(llm.Messages, Message{Index: i, Role: role, Parts: b.responsesContent(prefix, item.Content, "text")})
		}
		// Other item types (built-in tool calls, computer use, …) carry no
		// conversation text the schema models; they are not sent.
	}
}

func (b *builder) responsesContent(prefix string, c *schemas.ResponsesMessageContent, textType string) []Part {
	out := []Part{}
	if c == nil {
		return out
	}
	if c.ContentStr != nil {
		out = append(out, b.text(prefix+".p0", textType, &c.ContentStr))
	}
	for k := range c.ContentBlocks {
		blk := &c.ContentBlocks[k]
		path := fmt.Sprintf("%s.p%d", prefix, len(out))
		switch blk.Type {
		case schemas.ResponsesInputMessageContentBlockTypeText, schemas.ResponsesOutputMessageContentTypeText,
			schemas.ResponsesOutputMessageContentTypeReasoning, schemas.ResponsesOutputMessageContentTypeSummaryText:
			if blk.Text != nil {
				t := textType
				if blk.Type == schemas.ResponsesOutputMessageContentTypeReasoning || blk.Type == schemas.ResponsesOutputMessageContentTypeSummaryText {
					if !b.o.IncludeReasoning {
						continue
					}
					t = "reasoning"
				}
				out = append(out, b.text(path, t, &blk.Text))
			}
		case schemas.ResponsesOutputMessageContentTypeRefusal:
			if blk.ResponsesOutputMessageContentRefusal != nil {
				r := &blk.ResponsesOutputMessageContentRefusal.Refusal
				b.slots[path] = Slot{Get: func() string { return *r }, Set: func(s string) { *r = s }}
				v := *r
				out = append(out, Part{Path: path, Type: "refusal", Text: &v})
			}
		case schemas.ResponsesInputMessageContentBlockTypeImage:
			if blk.ResponsesInputMessageContentBlockImage != nil {
				out = append(out, b.media(path, "image", ptrStr(blk.ImageURL), "", "", ""))
			}
		case schemas.ResponsesInputMessageContentBlockTypeFile:
			if f := blk.ResponsesInputMessageContentBlockFile; f != nil {
				out = append(out, b.media(path, "file", ptrStr(f.FileURL), ptrStr(f.FileData), ptrStr(f.FileType), ptrStr(f.Filename)))
			}
		}
	}
	return out
}

func (b *builder) textCompletion(llm *LLM, r *schemas.BifrostTextCompletionRequest) {
	if r.Input == nil {
		return
	}
	msg := Message{Index: 0, Role: "user", Parts: []Part{}}
	if r.Input.PromptStr != nil {
		msg.Parts = append(msg.Parts, b.text("m0.p0", "text", &r.Input.PromptStr))
	}
	for k := range r.Input.PromptArray {
		k := k
		path := fmt.Sprintf("m0.p%d", len(msg.Parts))
		b.slots[path] = Slot{Get: func() string { return r.Input.PromptArray[k] }, Set: func(s string) { r.Input.PromptArray[k] = s }}
		v := r.Input.PromptArray[k]
		msg.Parts = append(msg.Parts, Part{Path: path, Type: "text", Text: &v})
	}
	llm.Messages = append(llm.Messages, msg)
}

// FromResponse maps a non-streamed response's first choice (or Responses
// output) into the response message; parts are anchored at "r.p<n>".
func FromResponse(resp *schemas.BifrostResponse) (*Response, map[string]Slot) {
	b := &builder{slots: map[string]Slot{}}
	out := &Response{Message: Message{Role: "assistant", Parts: []Part{}}}
	switch {
	case resp.ChatResponse != nil && len(resp.ChatResponse.Choices) > 0:
		c := &resp.ChatResponse.Choices[0]
		out.FinishReason = ptrStr(c.FinishReason)
		if c.ChatNonStreamResponseChoice != nil && c.Message != nil {
			m := c.Message
			out.Message.Parts = b.chatContent("r", m.Content)
			if m.ChatAssistantMessage != nil {
				for j := range m.ToolCalls {
					tc := &m.ToolCalls[j]
					path := fmt.Sprintf("r.p%d", len(out.Message.Parts))
					b.slots[path] = Slot{Get: func() string { return tc.Function.Arguments }, Set: func(s string) { tc.Function.Arguments = s }, JSON: true}
					out.Message.Parts = append(out.Message.Parts, Part{Path: path, Type: "tool_call", ID: ptrStr(tc.ID), Name: ptrStr(tc.Function.Name), Arguments: argsJSON(tc.Function.Arguments)})
				}
			}
		}
		if u := resp.ChatResponse.Usage; u != nil {
			out.Usage = &Usage{PromptTokens: u.PromptTokens, CompletionTokens: u.CompletionTokens, TotalTokens: u.TotalTokens}
		}
	case resp.TextCompletionResponse != nil && len(resp.TextCompletionResponse.Choices) > 0:
		c := &resp.TextCompletionResponse.Choices[0]
		out.FinishReason = ptrStr(c.FinishReason)
		if c.TextCompletionResponseChoice != nil && c.TextCompletionResponseChoice.Text != nil {
			out.Message.Parts = append(out.Message.Parts, b.text("r.p0", "text", &c.TextCompletionResponseChoice.Text))
		}
	case resp.ResponsesResponse != nil:
		for i := range resp.ResponsesResponse.Output {
			item := &resp.ResponsesResponse.Output[i]
			if item.Content != nil {
				out.Message.Parts = append(out.Message.Parts, b.responsesContent(fmt.Sprintf("r.i%d", i), item.Content, "text")...)
			}
		}
	}
	return out, b.slots
}

// FromText wraps a single text (a stream's accumulated output) as the
// response message.
func FromText(text *string) (*Response, map[string]Slot) {
	b := &builder{slots: map[string]Slot{}}
	return &Response{Message: Message{Role: "assistant", Parts: []Part{b.text("r.p0", "text", &text)}}}, b.slots
}

// FromMCPArgs maps a tool call's arguments; the slot "a" holds the JSON.
func FromMCPArgs(client, tool string, args *string) (*MCP, map[string]Slot) {
	slots := map[string]Slot{"a": {Get: func() string { return *args }, Set: func(s string) { *args = s }, JSON: true}}
	return &MCP{Client: client, Tool: tool, Arguments: argsJSON(*args)}, slots
}

// FromMCPResult maps a tool result's text; parts are anchored at
// "x.p<n>".
func FromMCPResult(m *MCP, msg *schemas.ChatMessage) map[string]Slot {
	b := &builder{slots: map[string]Slot{}}
	res := &MCPResult{Parts: []Part{}}
	if msg != nil {
		res.Parts = b.chatContent("x", msg.Content)
		if msg.ChatToolMessage != nil && msg.IsError != nil {
			res.IsError = *msg.IsError
		}
	}
	m.Result = res
	return b.slots
}
