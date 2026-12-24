package guardrails

import (
	"encoding/json"
	"strings"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/maximhq/bifrost/core/schemas"
)

// Accessors for the text a guardrail inspects and may rewrite.

func strText(p **string) Text {
	return Text{Get: func() string {
		if *p == nil {
			return ""
		}
		return **p
	}, Set: func(s string) { *p = &s }}
}

// jsonTexts exposes the string values of a JSON document (tool-call
// arguments) as texts, so patterns see them decoded (an escaped "\u002d"
// is a "-") and a redaction can't break the JSON: a changed leaf
// re-encodes the document. Text that isn't JSON is exposed as it is.
func jsonTexts(get func() string, set func(string)) []Text {
	raw := get()
	var root any
	if strings.TrimSpace(raw) == "" || json.Unmarshal([]byte(raw), &root) != nil {
		return []Text{{Get: get, Set: set}}
	}
	if s, ok := root.(string); ok {
		// A bare JSON string: one leaf.
		v := s
		return []Text{{Get: func() string { return v }, Set: func(n string) {
			v = n
			b, _ := json.Marshal(v)
			set(string(b))
		}}}
	}
	commit := func() {
		b, err := json.Marshal(root)
		if err == nil {
			set(string(b))
		}
	}
	var out []Text
	var walk func(node any)
	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			for k, v := range n {
				if s, ok := v.(string); ok {
					k, val := k, s
					out = append(out, Text{Get: func() string { return val }, Set: func(x string) { val = x; n[k] = x; commit() }})
					continue
				}
				walk(v)
			}
		case []any:
			for i, v := range n {
				if s, ok := v.(string); ok {
					i, val := i, s
					out = append(out, Text{Get: func() string { return val }, Set: func(x string) { val = x; n[i] = x; commit() }})
					continue
				}
				walk(v)
			}
		}
	}
	walk(root)
	return out
}

// slotTexts turns mapped conversation slots into texts: JSON slots by
// their string leaves, system parts ("s…") marked.
func slotTexts(slots map[string]gv1.Slot) []Text {
	var out []Text
	for path, sl := range slots {
		system := strings.HasPrefix(path, "s")
		if sl.JSON {
			for _, t := range jsonTexts(sl.Get, sl.Set) {
				t.System = system
				out = append(out, t)
			}
			continue
		}
		out = append(out, Text{Get: sl.Get, Set: sl.Set, System: system})
	}
	return out
}

// requestTexts is every text of a request's conversation: system prompt
// (and Responses instructions), every turn, refusals, reasoning, tool
// calls' arguments and tool results.
func requestTexts(req *schemas.BifrostRequest) []Text {
	return slotTexts(gv1.FromRequest(req, gv1.Options{IncludeReasoning: true}).Slots)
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
		b := &c.ContentBlocks[i]
		if b.Text != nil {
			out = append(out, strText(&b.Text))
		}
		if b.Refusal != nil {
			out = append(out, strText(&b.Refusal))
		}
	}
	return out
}

func chatMessageTexts(m *schemas.ChatMessage) []Text {
	if m == nil {
		return nil
	}
	out := chatContentTexts(m.Content)
	if a := m.ChatAssistantMessage; a != nil {
		if a.Refusal != nil {
			out = append(out, strText(&a.Refusal))
		}
		if a.Reasoning != nil {
			out = append(out, strText(&a.Reasoning))
		}
		for j := range a.ToolCalls {
			tc := &a.ToolCalls[j]
			out = append(out, jsonTexts(func() string { return tc.Function.Arguments }, func(s string) { tc.Function.Arguments = s })...)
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
			out = append(out, blockTexts(&c.ContentBlocks[i])...)
		}
	}
	if tm := m.ResponsesToolMessage; tm != nil {
		if tm.Arguments != nil {
			out = append(out, jsonTexts(func() string { return *tm.Arguments }, func(s string) { tm.Arguments = &s })...)
		}
		if o := tm.Output; o != nil {
			if o.ResponsesToolCallOutputStr != nil {
				out = append(out, strText(&o.ResponsesToolCallOutputStr))
			}
			for i := range o.ResponsesFunctionToolCallOutputBlocks {
				out = append(out, blockTexts(&o.ResponsesFunctionToolCallOutputBlocks[i])...)
			}
		}
	}
	return out
}

func blockTexts(b *schemas.ResponsesMessageContentBlock) []Text {
	var out []Text
	if b.Text != nil {
		out = append(out, strText(&b.Text))
	}
	if r := b.ResponsesOutputMessageContentRefusal; r != nil {
		out = append(out, Text{Get: func() string { return r.Refusal }, Set: func(s string) { r.Refusal = s }})
	}
	return out
}

// responseTexts is every text of a whole (non-streamed) response, every
// choice included.
func responseTexts(resp *schemas.BifrostResponse) []Text {
	var out []Text
	switch {
	case resp.ChatResponse != nil:
		for i := range resp.ChatResponse.Choices {
			c := &resp.ChatResponse.Choices[i]
			if c.ChatNonStreamResponseChoice != nil {
				out = append(out, chatMessageTexts(c.Message)...)
			}
		}
	case resp.TextCompletionResponse != nil:
		for i := range resp.TextCompletionResponse.Choices {
			c := &resp.TextCompletionResponse.Choices[i]
			if c.TextCompletionResponseChoice != nil && c.TextCompletionResponseChoice.Text != nil {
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

// mcpArgTexts are a tool call's arguments as texts (nil when the request
// carries none), and the raw arguments for CEL.
func mcpArgTexts(req *schemas.BifrostMCPRequest) ([]Text, string) {
	if tc := req.ChatAssistantMessageToolCall; tc != nil {
		return jsonTexts(func() string { return tc.Function.Arguments }, func(s string) { tc.Function.Arguments = s }), tc.Function.Arguments
	}
	if tm := req.ResponsesToolMessage; tm != nil && tm.Arguments != nil {
		return jsonTexts(func() string { return *tm.Arguments }, func(s string) { tm.Arguments = &s }), *tm.Arguments
	}
	return nil, ""
}
