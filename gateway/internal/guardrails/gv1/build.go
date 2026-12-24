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
	b := &builder{o: Options{IncludeMedia: o.IncludeMedia}, slots: map[string]Slot{}}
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
		if llm.Params == nil {
			llm.Params = map[string]any{} // the params were a nil pointer
		}
		delete(llm.Params, "tools")        // carried in llm.tools
		delete(llm.Params, "instructions") // carried in llm.system
	}
	return (&Built{LLM: llm, Slots: b.slots}).Shape(o)
}

// Shape returns the conversation as a rule and profile want it sent. Paths
// don't change, so a verdict on a shaped payload applies to the original.
// The receiver isn't modified.
func (b *Built) Shape(o Options) *Built {
	if b == nil {
		return nil
	}
	out := *b.LLM
	slots := map[string]Slot{}
	var parts func(in []Part) []Part
	parts = func(in []Part) []Part {
		res := []Part{}
		for _, p := range in {
			if p.Type == "reasoning" && !o.IncludeReasoning {
				continue
			}
			if !o.IncludeMedia {
				p.Data = ""
			}
			if p.Parts != nil {
				p.Parts = parts(p.Parts)
			}
			if s, ok := b.Slots[p.Path]; ok {
				slots[p.Path] = s
			}
			res = append(res, p)
		}
		return res
	}
	out.System = []Part{}
	if !o.ExcludeSystem {
		out.System = parts(b.LLM.System)
	}
	msgs := b.LLM.Messages
	if o.MaxTurns > 0 && len(msgs) > o.MaxTurns {
		msgs = msgs[len(msgs)-o.MaxTurns:]
	}
	out.Messages = []Message{}
	for _, m := range msgs {
		had := len(m.Parts) > 0
		m.Parts = parts(m.Parts)
		if had && len(m.Parts) == 0 {
			continue // only reasoning, which isn't sent
		}
		out.Messages = append(out.Messages, m)
	}
	return &Built{LLM: &out, Slots: slots}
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
			llm.System = append(llm.System, b.chatContent(fmt.Sprintf("s%d", i), m.Content)...)
			continue
		}
		prefix := fmt.Sprintf("m%d", i)
		msg := Message{Index: i, Role: role, Name: ptrStr(m.Name)}
		var parts []Part
		if role == "tool" {
			// A tool message's content is the result of one tool call.
			path := prefix + ".p0"
			res := Part{Path: path, Type: "tool_result", Parts: b.chatContent(path, m.Content)}
			if m.ChatToolMessage != nil {
				res.ToolCallID = ptrStr(m.ToolCallID)
				res.IsError = m.IsError != nil && *m.IsError
			}
			parts = []Part{res}
		} else {
			parts = b.chatMessage(prefix, m)
		}
		msg.Parts = parts
		if msg.Parts == nil {
			msg.Parts = []Part{}
		}
		llm.Messages = append(llm.Messages, msg)
	}
}

// chatMessage maps a chat message's content, refusal, reasoning and tool
// calls.
func (b *builder) chatMessage(prefix string, m *schemas.ChatMessage) []Part {
	parts := b.chatContent(prefix, m.Content)
	a := m.ChatAssistantMessage
	if a == nil {
		return parts
	}
	next := func() string { return fmt.Sprintf("%s.p%d", prefix, len(parts)) }
	if a.Refusal != nil && *a.Refusal != "" {
		parts = append(parts, b.text(next(), "refusal", &a.Refusal))
	}
	if a.Reasoning != nil {
		parts = append(parts, b.text(next(), "reasoning", &a.Reasoning))
	}
	for j := range a.ReasoningDetails {
		d := &a.ReasoningDetails[j]
		for _, f := range []**string{&d.Text, &d.Summary} {
			if *f != nil && **f != "" {
				parts = append(parts, b.text(next(), "reasoning", f))
			}
		}
	}
	if a.Audio != nil && a.Audio.Transcript != "" {
		parts = append(parts, b.str(next(), "text", &a.Audio.Transcript))
	}
	for j := range a.ToolCalls {
		tc := &a.ToolCalls[j]
		path := next()
		b.slots[path] = Slot{Get: func() string { return tc.Function.Arguments }, Set: func(s string) { tc.Function.Arguments = s }, JSON: true}
		parts = append(parts, Part{Path: path, Type: "tool_call", ID: ptrStr(tc.ID), Name: ptrStr(tc.Function.Name), Arguments: argsJSON(tc.Function.Arguments)})
	}
	return parts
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
		// Whatever the block's type says: providers forward these fields.
		if blk.Text != nil {
			out = append(out, b.text(fmt.Sprintf("%s.p%d", prefix, len(out)), "text", &blk.Text))
		}
		if blk.Refusal != nil {
			out = append(out, b.text(fmt.Sprintf("%s.p%d", prefix, len(out)), "refusal", &blk.Refusal))
		}
		path := fmt.Sprintf("%s.p%d", prefix, len(out))
		switch blk.Type {
		case schemas.ChatContentBlockTypeImage:
			if blk.ImageURLStruct != nil {
				out = append(out, b.media(path, "image", blk.ImageURLStruct.URL, "", "", ""))
			}
		case schemas.ChatContentBlockTypeFile:
			if f := blk.File; f != nil {
				out = append(out, b.document(path, &f.FileContent, &f.FileData, ptrStr(f.FileURL), ptrStr(f.FileType), ptrStr(f.Filename))...)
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
	if r.Params != nil && r.Params.Instructions != nil {
		// The instructions are the request's system prompt.
		llm.System = append(llm.System, b.text("si.p0", "text", &r.Params.Instructions))
	}
	for i := range r.Input {
		item := &r.Input[i]
		role := "assistant"
		switch {
		case item.Role != nil:
			role = string(*item.Role)
		case item.Type == nil || *item.Type == schemas.ResponsesMessageTypeMessage:
			role = "user"
		case item.ResponsesToolMessage != nil && item.ResponsesToolMessage.Output != nil:
			role = "tool"
		}
		if isSystem(role) {
			llm.System = append(llm.System, b.item(fmt.Sprintf("s%d", i), item)...)
			continue
		}
		parts := b.item(fmt.Sprintf("m%d", i), item)
		if len(parts) == 0 {
			continue // an item without content the schema models
		}
		llm.Messages = append(llm.Messages, Message{Index: i, Role: role, Parts: parts})
	}
}

// item maps one Responses item by the fields it carries, whatever its
// type: message content, reasoning (content and summary), a tool call's
// arguments, custom-tool input or code, and a tool's output.
func (b *builder) item(prefix string, m *schemas.ResponsesMessage) []Part {
	base := "text"
	if m.Type != nil && *m.Type == schemas.ResponsesMessageTypeReasoning {
		base = "reasoning"
	}
	parts := b.responsesContent(prefix, m.Content, base)
	next := func() string { return fmt.Sprintf("%s.p%d", prefix, len(parts)) }
	if m.ResponsesReasoning != nil {
		for k := range m.ResponsesReasoning.Summary {
			parts = append(parts, b.str(next(), "reasoning", &m.ResponsesReasoning.Summary[k].Text))
		}
	}
	tm := m.ResponsesToolMessage
	if tm == nil {
		return parts
	}
	if tm.Arguments != nil || (m.Type != nil && *m.Type == schemas.ResponsesMessageTypeFunctionCall) {
		path := next()
		b.slots[path] = Slot{Get: func() string { return ptrStr(tm.Arguments) }, Set: func(s string) { tm.Arguments = &s }, JSON: true}
		parts = append(parts, Part{Path: path, Type: "tool_call", ID: ptrStr(tm.CallID), Name: ptrStr(tm.Name), Arguments: argsJSON(ptrStr(tm.Arguments))})
	}
	// Free-form tool input is text, not JSON.
	if tm.ResponsesCustomToolCall != nil {
		p := b.str(next(), "tool_call", &tm.ResponsesCustomToolCall.Input)
		p.ID, p.Name = ptrStr(tm.CallID), ptrStr(tm.Name)
		parts = append(parts, p)
	}
	if c := tm.ResponsesCodeInterpreterToolCall; c != nil && c.Code != nil {
		p := b.text(next(), "tool_call", &c.Code)
		p.ID, p.Name = ptrStr(tm.CallID), "code_interpreter"
		parts = append(parts, p)
	}
	if o := tm.Output; o != nil {
		path := next()
		res := Part{Path: path, Type: "tool_result", ToolCallID: ptrStr(tm.CallID), Parts: []Part{}}
		if o.ResponsesToolCallOutputStr != nil {
			res.Parts = append(res.Parts, b.text(path+".p0", "text", &o.ResponsesToolCallOutputStr))
		}
		for k := range o.ResponsesFunctionToolCallOutputBlocks {
			blk := &o.ResponsesFunctionToolCallOutputBlocks[k]
			if blk.Text != nil {
				res.Parts = append(res.Parts, b.text(fmt.Sprintf("%s.p%d", path, len(res.Parts)), "text", &blk.Text))
			}
		}
		if len(res.Parts) > 0 || tm.CallID != nil {
			parts = append(parts, res)
		}
	}
	if p, ok := b.rest(next(), m); ok {
		parts = append(parts, p)
	}
	return parts
}

// str is text for a plain string field.
func (b *builder) str(path, typ string, p *string) Part {
	b.slots[path] = Slot{Get: func() string { return *p }, Set: func(s string) { *p = s }}
	v := *p
	return Part{Path: path, Type: typ, Text: &v}
}

func (b *builder) responsesContent(prefix string, c *schemas.ResponsesMessageContent, base string) []Part {
	out := []Part{}
	if c == nil {
		return out
	}
	if c.ContentStr != nil {
		out = append(out, b.text(prefix+".p0", base, &c.ContentStr))
	}
	for k := range c.ContentBlocks {
		blk := &c.ContentBlocks[k]
		path := fmt.Sprintf("%s.p%d", prefix, len(out))
		// Whatever the block's type says: providers forward these fields.
		if blk.Text != nil {
			t := base
			if blk.Type == schemas.ResponsesOutputMessageContentTypeReasoning || blk.Type == schemas.ResponsesOutputMessageContentTypeSummaryText {
				t = "reasoning"
			}
			out = append(out, b.text(path, t, &blk.Text))
		}
		next := func() string { return fmt.Sprintf("%s.p%d", prefix, len(out)) }
		if r := blk.ResponsesOutputMessageContentRefusal; r != nil && r.Refusal != "" {
			out = append(out, b.str(next(), "refusal", &r.Refusal))
		}
		if r := blk.ResponsesOutputMessageContentRenderedContent; r != nil && r.RenderedContent != "" {
			out = append(out, b.str(next(), "text", &r.RenderedContent))
		}
		if r := blk.ResponsesOutputMessageContentCompaction; r != nil && r.Summary != "" {
			out = append(out, b.str(next(), "text", &r.Summary))
		}
		switch blk.Type {
		case schemas.ResponsesInputMessageContentBlockTypeImage:
			if blk.ResponsesInputMessageContentBlockImage != nil {
				out = append(out, b.media(next(), "image", ptrStr(blk.ImageURL), "", "", ""))
			}
		case schemas.ResponsesInputMessageContentBlockTypeFile:
			if f := blk.ResponsesInputMessageContentBlockFile; f != nil {
				out = append(out, b.document(next(), &f.FileContent, &f.FileData, ptrStr(f.FileURL), ptrStr(f.FileType), ptrStr(f.Filename))...)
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
	if r.Params != nil && r.Params.Suffix != nil && *r.Params.Suffix != "" {
		msg.Parts = append(msg.Parts, b.text(fmt.Sprintf("m0.p%d", len(msg.Parts)), "text", &r.Params.Suffix))
	}
	llm.Messages = append(llm.Messages, msg)
}

// Choice is one answer of a response and the slots its parts write to.
type Choice struct {
	Response *Response
	Slots    map[string]Slot
}

// ChoicePrefix is the path prefix of choice i: "r" for the first, "r1",
// "r2", … for the others.
func ChoicePrefix(i int) string {
	if i == 0 {
		return "r"
	}
	return fmt.Sprintf("r%d", i)
}

// FromResponse maps a whole (non-streamed) response: one Choice per
// choice of a chat or text completion, one for a Responses output. Every
// choice is mapped, so a guardrail can't be bypassed by asking for more
// than one. Reasoning is included; Shape a payload with ShapeResponse.
func FromResponse(resp *schemas.BifrostResponse) []Choice {
	var out []Choice
	add := func(i int, finish *string, fill func(b *builder, prefix string) []Part) *Response {
		b := &builder{slots: map[string]Slot{}}
		parts := fill(b, ChoicePrefix(i))
		if parts == nil {
			parts = []Part{}
		}
		r := &Response{Message: Message{Index: i, Role: "assistant", Parts: parts}, FinishReason: ptrStr(finish)}
		out = append(out, Choice{Response: r, Slots: b.slots})
		return r
	}
	switch {
	case resp.ChatResponse != nil:
		for i := range resp.ChatResponse.Choices {
			c := &resp.ChatResponse.Choices[i]
			if c.ChatNonStreamResponseChoice == nil || c.Message == nil {
				continue
			}
			r := add(i, c.FinishReason, func(b *builder, prefix string) []Part { return b.chatMessage(prefix, c.Message) })
			if u := resp.ChatResponse.Usage; u != nil {
				r.Usage = &Usage{PromptTokens: u.PromptTokens, CompletionTokens: u.CompletionTokens, TotalTokens: u.TotalTokens}
			}
		}
	case resp.TextCompletionResponse != nil:
		for i := range resp.TextCompletionResponse.Choices {
			c := &resp.TextCompletionResponse.Choices[i]
			if c.TextCompletionResponseChoice == nil || c.TextCompletionResponseChoice.Text == nil {
				continue
			}
			add(i, c.FinishReason, func(b *builder, prefix string) []Part {
				return []Part{b.text(prefix+".p0", "text", &c.TextCompletionResponseChoice.Text)}
			})
		}
	case resp.ResponsesResponse != nil:
		r := add(0, nil, func(b *builder, prefix string) []Part { return b.output(prefix, resp.ResponsesResponse.Output) })
		if u := resp.ResponsesResponse.Usage; u != nil {
			r.Usage = &Usage{PromptTokens: u.InputTokens, CompletionTokens: u.OutputTokens, TotalTokens: u.TotalTokens}
		}
	}
	return out
}

func (b *builder) output(prefix string, items []schemas.ResponsesMessage) []Part {
	var parts []Part
	for i := range items {
		parts = append(parts, b.item(fmt.Sprintf("%s.i%d", prefix, i), &items[i])...)
	}
	return parts
}

// FromItem maps one Responses output item.
func FromItem(m *schemas.ResponsesMessage) Choice {
	b := &builder{slots: map[string]Slot{}}
	parts := b.item("r.i0", m)
	return Choice{Response: &Response{Message: Message{Role: "assistant", Parts: parts}}, Slots: b.slots}
}

// ShapeResponse drops the reasoning parts unless they are wanted.
func (c Choice) ShapeResponse(includeReasoning bool) Choice {
	if includeReasoning {
		return c
	}
	r := *c.Response
	r.Message.Parts = []Part{}
	slots := map[string]Slot{}
	for k, v := range c.Slots {
		slots[k] = v
	}
	for _, p := range c.Response.Message.Parts {
		if p.Type == "reasoning" {
			delete(slots, p.Path)
			continue
		}
		r.Message.Parts = append(r.Message.Parts, p)
	}
	return Choice{Response: &r, Slots: slots}
}

// Piece is one piece of an answer assembled from a stream.
type Piece struct {
	Type string // text | refusal | reasoning | tool_call
	Slot Slot
	ID   string
	Name string
}

// FromPieces maps an assembled answer; empty pieces are left out. Parts
// are anchored at "<prefix>.p<n>", n being the piece's position.
func FromPieces(index int, finish *string, pieces []Piece) Choice {
	c := Choice{Response: &Response{Message: Message{Index: index, Role: "assistant", Parts: []Part{}}, FinishReason: ptrStr(finish)}, Slots: map[string]Slot{}}
	for n, p := range pieces {
		v := p.Slot.Get()
		if v == "" && p.Type != "tool_call" {
			continue
		}
		path := fmt.Sprintf("%s.p%d", ChoicePrefix(index), n)
		c.Slots[path] = p.Slot
		part := Part{Path: path, Type: p.Type, ID: p.ID, Name: p.Name}
		if p.Slot.JSON {
			part.Arguments = argsJSON(v)
		} else {
			part.Text = &v
		}
		c.Response.Message.Parts = append(c.Response.Message.Parts, part)
	}
	return c
}

// FromMCPArgs maps a tool call's arguments; the slot "a" holds the JSON.
func FromMCPArgs(client, tool string, args Slot) (*MCP, map[string]Slot) {
	args.JSON = true
	return &MCP{Client: client, Tool: tool, Arguments: argsJSON(args.Get())}, map[string]Slot{"a": args}
}

// FromMCPResult maps a tool result; parts are anchored at "x.p<n>" (chat
// form) or "y.p<n>" (Responses form).
func FromMCPResult(m *MCP, chat *schemas.ChatMessage, item *schemas.ResponsesMessage) map[string]Slot {
	b := &builder{slots: map[string]Slot{}}
	res := &MCPResult{Parts: []Part{}}
	if chat != nil {
		res.Parts = append(res.Parts, b.chatMessage("x", chat)...)
		if chat.ChatToolMessage != nil && chat.IsError != nil {
			res.IsError = *chat.IsError
		}
	}
	if item != nil {
		res.Parts = append(res.Parts, b.item("y", item)...)
	}
	m.Result = res
	return b.slots
}

// Replace sets the text (or, for a JSON slot, the arguments) of the part
// at path in this payload only: what the service sees, not the request.
func (p *Payload) Replace(path, text string) {
	var walk func(in []Part) []Part
	walk = func(in []Part) []Part {
		out := append([]Part{}, in...)
		for i := range out {
			if out[i].Path == path {
				if out[i].Text != nil {
					v := text
					out[i].Text = &v
				} else {
					out[i].Arguments = argsJSON(text)
				}
			}
			if out[i].Parts != nil {
				out[i].Parts = walk(out[i].Parts)
			}
		}
		return out
	}
	if p.LLM != nil {
		l := *p.LLM
		l.System = walk(l.System)
		l.Messages = append([]Message{}, l.Messages...)
		for i := range l.Messages {
			l.Messages[i].Parts = walk(l.Messages[i].Parts)
		}
		p.LLM = &l
	}
	if p.Response != nil {
		r := *p.Response
		r.Message.Parts = walk(r.Message.Parts)
		p.Response = &r
	}
	if p.MCP != nil {
		m := *p.MCP
		if path == "a" {
			m.Arguments = argsJSON(text)
		}
		if m.Result != nil {
			res := *m.Result
			res.Parts = walk(res.Parts)
			m.Result = &res
		}
		p.MCP = &m
	}
}
