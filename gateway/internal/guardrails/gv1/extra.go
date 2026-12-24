package gv1

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/maximhq/bifrost/core/schemas"
)

// Text that isn't in a message's plain text fields: text documents, the
// type-specific fields of Responses items, and MCP prompts and resources.

// document maps an attached file: its text when it is a text document,
// else a description (see media).
func (b *builder) document(path string, content *json.RawMessage, data **string, url, mediaType, filename string) []Part {
	if len(*content) > 0 {
		var parts []Part
		for i, sl := range rawTexts(content) {
			p := fmt.Sprintf("%s.t%d", path, i)
			b.slots[p] = sl
			v := sl.Get()
			parts = append(parts, Part{Path: p, Type: "text", Text: &v, Filename: filename})
		}
		if parts != nil {
			return parts
		}
	}
	if *data != nil {
		if text, encode, ok := textData(**data, mediaType); ok {
			b.slots[path] = Slot{Get: func() string { return text }, Set: func(s string) {
				text = s
				enc := encode(s)
				*data = &enc
			}}
			v := text
			return []Part{{Path: path, Type: "text", Text: &v, MediaType: mediaType, Filename: filename}}
		}
	}
	return []Part{b.media(path, "file", url, ptrStr(*data), mediaType, filename)}
}

// rawTexts are the texts of a file_content value: a string, or a list of
// blocks with a "text" field.
func rawTexts(raw *json.RawMessage) []Slot {
	var root any
	dec := json.NewDecoder(bytes.NewReader(*raw))
	dec.UseNumber()
	if dec.Decode(&root) != nil {
		return nil
	}
	commit := func() {
		if out, err := json.Marshal(root); err == nil {
			*raw = out
		}
	}
	if s, ok := root.(string); ok {
		return []Slot{{Get: func() string { return s }, Set: func(v string) { s, root = v, v; commit() }}}
	}
	list, _ := root.([]any)
	var out []Slot
	for _, x := range list {
		m, _ := x.(map[string]any)
		if _, ok := m["text"].(string); ok {
			out = append(out, Slot{Get: func() string { return m["text"].(string) }, Set: func(v string) { m["text"] = v; commit() }})
		}
	}
	return out
}

func textType(mt string) bool {
	mt = strings.ToLower(strings.TrimSpace(strings.SplitN(mt, ";", 2)[0]))
	return strings.HasPrefix(mt, "text/") || strings.HasSuffix(mt, "json") || strings.HasSuffix(mt, "xml") || strings.HasSuffix(mt, "yaml")
}

// textData reads file data as text: plain text, base64 of text, or a data:
// URL of a text type. encode puts a changed text back in the same form.
func textData(data, mediaType string) (text string, encode func(string) string, ok bool) {
	plain := func(s string) string { return s }
	head := ""
	if rest, isURL := strings.CutPrefix(data, "data:"); isURL {
		h, body, found := strings.Cut(rest, ",")
		if !found {
			return data, plain, true
		}
		mediaType = strings.TrimSuffix(h, ";base64")
		if !strings.HasSuffix(h, ";base64") {
			return data, plain, textType(mediaType)
		}
		head, data = "data:"+h+",", body
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
	switch {
	case err != nil && head == "":
		return data, plain, mediaType == "" || textType(mediaType) // not base64: the provider gets it as text
	case err != nil:
		return "", nil, false
	case !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0:
		// Binary, or a plain word that happens to decode.
		return data, plain, head == "" && textType(mediaType)
	case !textType(mediaType) && mediaType != "":
		return "", nil, false
	case head == "" && len(data) < 16:
		return data, plain, true
	}
	return string(raw), func(s string) string { return head + base64.StdEncoding.EncodeToString([]byte(s)) }, true
}

// mappedKeys are a Responses item's fields that are mapped on their own,
// or carry no content (ids, states, encrypted data).
var mappedKeys = map[string]bool{
	"id": true, "type": true, "status": true, "role": true, "phase": true, "content": true, "summary": true,
	"call_id": true, "name": true, "namespace": true, "arguments": true, "input": true, "code": true,
	"encrypted_content": true, "advisor_encrypted_content": true, "encrypted_function_args": true, "signature": true,
	"container_id": true, "file_id": true, "vector_store_id": true, "item_id": true, "approval_request_id": true,
	"execution": true, "created_by": true, "output_config": true, "caller": true, "tool_caller": true,
}

// strip keeps what of v is content: nothing under mappedKeys, no data URLs
// or other long blobs. Dropped list elements stay as nil, so positions
// hold.
func strip(v any) any {
	switch n := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range n {
			if mappedKeys[k] {
				continue
			}
			if s := strip(x); s != nil {
				out[k] = s
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out, any := make([]any, len(n)), false
		for i, x := range n {
			out[i] = strip(x)
			any = any || out[i] != nil
		}
		if !any {
			return nil
		}
		return out
	case string:
		if n == "" || strings.HasPrefix(n, "data:") || (len(n) > 1024 && !strings.ContainsAny(n, " \n\t")) {
			return nil
		}
		return n
	case json.Number:
		return n
	}
	return nil
}

// overlay writes a stripped value's new form back over the full one.
func overlay(full, was, now any) any {
	switch n := now.(type) {
	case nil:
		return full
	case map[string]any:
		f, ok := full.(map[string]any)
		if !ok {
			return now
		}
		w, _ := was.(map[string]any)
		for k := range w {
			if _, kept := n[k]; !kept {
				delete(f, k) // a renamed key
			}
		}
		for k, x := range n {
			if y, had := w[k]; had && reflect.DeepEqual(x, y) {
				continue // unchanged, or added by the rendering
			}
			f[k] = overlay(f[k], w[k], x)
		}
		return f
	case []any:
		f, ok := full.([]any)
		if !ok || len(f) != len(n) {
			return now
		}
		w, _ := was.([]any)
		for i, x := range n {
			var wi any
			if i < len(w) {
				wi = w[i]
			}
			if !reflect.DeepEqual(x, wi) {
				f[i] = overlay(f[i], wi, x)
			}
		}
		return f
	}
	return now
}

// Overlay writes what changed between two typed renderings of a document
// (was, now) into the document itself, keeping fields the types don't know.
func Overlay(full, was, now []byte) ([]byte, error) {
	return json.Marshal(overlay(decode(full), decode(was), decode(now)))
}

func decode(raw []byte) any {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

// rest maps the content of a tool item that has no field of its own in the
// schema (a shell command, a search query and its results, a patch, …) as
// one tool_call part named after the item's type, its fields as arguments.
func (b *builder) rest(path string, m *schemas.ResponsesMessage) (Part, bool) {
	tm := m.ResponsesToolMessage
	if tm == nil || m.Type == nil {
		return Part{}, false
	}
	item := schemas.ResponsesMessage{Type: m.Type, ID: m.ID, ResponsesToolMessage: tm}
	raw, err := json.Marshal(item)
	if err != nil {
		return Part{}, false
	}
	full, _ := decode(raw).(map[string]any)
	if o := tm.Output; o != nil && (o.ResponsesToolCallOutputStr != nil || o.ResponsesFunctionToolCallOutputBlocks != nil) {
		delete(full, "output") // mapped as a tool result
	}
	if *m.Type == schemas.ResponsesMessageTypeImageGenerationCall {
		delete(full, "result") // image bytes
	}
	was := strip(full)
	if was == nil {
		return Part{}, false
	}
	cur, err := json.Marshal(was)
	if err != nil {
		return Part{}, false
	}
	text := string(cur)
	b.slots[path] = Slot{JSON: true, Get: func() string { return text }, Set: func(s string) {
		full := decode(raw)
		merged, err := json.Marshal(overlay(full, was, decode([]byte(s))))
		var next schemas.ResponsesMessage
		if err != nil || json.Unmarshal(merged, &next) != nil || next.ResponsesToolMessage == nil {
			// It can't be put back: drop the content rather than pass it.
			next.ResponsesToolMessage = &schemas.ResponsesToolMessage{CallID: tm.CallID, Name: tm.Name}
		}
		// Fields other slots write to keep their place.
		n := next.ResponsesToolMessage
		n.Arguments, n.ResponsesCustomToolCall = tm.Arguments, tm.ResponsesCustomToolCall
		if o := tm.Output; o != nil && (o.ResponsesToolCallOutputStr != nil || o.ResponsesFunctionToolCallOutputBlocks != nil) {
			n.Output = o
		}
		if ci := tm.ResponsesCodeInterpreterToolCall; ci != nil {
			if n.ResponsesCodeInterpreterToolCall != nil {
				ci.Outputs = n.ResponsesCodeInterpreterToolCall.Outputs
			} else {
				ci.Outputs = nil
			}
			n.ResponsesCodeInterpreterToolCall = ci
		}
		*tm = *n
		text = s
	}}
	return Part{Path: path, Type: "tool_call", ID: ptrStr(tm.CallID), Name: string(*m.Type), Arguments: json.RawMessage(text)}, true
}

// MCPReadArgs is the slot of what an MCP prompt, resource or completion
// request sends to its server, as a JSON object; false for other requests.
func MCPReadArgs(req *schemas.BifrostMCPRequest) (name string, slot Slot, ok bool) {
	object := func(get func() map[string]string, set func(map[string]string)) Slot {
		return Slot{JSON: true, Get: func() string {
			b, _ := json.Marshal(get())
			return string(b)
		}, Set: func(s string) {
			m := map[string]any{}
			if json.Unmarshal([]byte(s), &m) != nil {
				return
			}
			out := map[string]string{}
			for k, v := range m {
				out[k] = fmt.Sprint(v)
			}
			set(out)
		}}
	}
	switch {
	case req.BifrostMCPGetPromptRequest != nil:
		r := req.BifrostMCPGetPromptRequest
		return r.Name, object(func() map[string]string {
			if r.Arguments == nil {
				return map[string]string{}
			}
			return r.Arguments
		}, func(m map[string]string) { r.Arguments = m }), true
	case req.BifrostMCPReadResourceRequest != nil:
		r := req.BifrostMCPReadResourceRequest
		return "resources/read", object(func() map[string]string { return map[string]string{"uri": r.URI} }, func(m map[string]string) { r.URI = m["uri"] }), true
	case req.BifrostMCPCompleteRequest != nil:
		p := &req.BifrostMCPCompleteRequest.Params
		return "completion/complete", object(func() map[string]string {
			// The arguments filled in earlier, and the one being completed.
			m := maps.Clone(p.Context.Arguments)
			if m == nil {
				m = map[string]string{}
			}
			m[p.Argument.Name] = p.Argument.Value
			return m
		}, func(m map[string]string) {
			p.Argument.Value = m[p.Argument.Name]
			for k := range p.Context.Arguments {
				if k != p.Argument.Name {
					p.Context.Arguments[k] = m[k]
				}
			}
		}), true
	}
	return "", Slot{}, false
}

// FromMCPRead maps what an MCP prompt, resource or completion returned;
// parts are anchored at "x.p<n>". It returns nil for other results.
func FromMCPRead(m *MCP, resp *schemas.BifrostMCPResponse) map[string]Slot {
	slots := map[string]Slot{}
	res := &MCPResult{Parts: []Part{}}
	add := func(get func() string, set func(string)) {
		v := get()
		if v == "" {
			return
		}
		path := fmt.Sprintf("x.p%d", len(res.Parts))
		slots[path] = Slot{Get: get, Set: set}
		res.Parts = append(res.Parts, Part{Path: path, Type: "text", Text: &v})
	}
	contents := func(get func() mcp.ResourceContents, set func(mcp.ResourceContents)) {
		switch c := get().(type) {
		case mcp.TextResourceContents:
			add(func() string { return c.Text }, func(s string) { c.Text = s; set(c) })
		case *mcp.TextResourceContents:
			add(func() string { return c.Text }, func(s string) { c.Text = s })
		case mcp.BlobResourceContents:
			if text, encode, ok := textData(c.Blob, c.MIMEType); ok {
				add(func() string { return text }, func(s string) { text, c.Blob = s, encode(s); set(c) })
			}
		}
	}
	switch {
	case resp.BifrostMCPGetPromptResponse != nil && resp.Prompt != nil:
		pr := resp.Prompt
		add(func() string { return pr.Description }, func(s string) { pr.Description = s })
		for i := range pr.Messages {
			msg := &pr.Messages[i]
			switch c := msg.Content.(type) {
			case mcp.TextContent:
				add(func() string { return c.Text }, func(s string) { c.Text = s; msg.Content = c })
			case *mcp.TextContent:
				add(func() string { return c.Text }, func(s string) { c.Text = s })
			case mcp.EmbeddedResource:
				contents(func() mcp.ResourceContents { return c.Resource }, func(r mcp.ResourceContents) { c.Resource = r; msg.Content = c })
			case *mcp.EmbeddedResource:
				contents(func() mcp.ResourceContents { return c.Resource }, func(r mcp.ResourceContents) { c.Resource = r })
			}
		}
	case resp.BifrostMCPReadResourceResponse != nil && resp.Resource != nil:
		list := resp.Resource.Contents
		for i := range list {
			contents(func() mcp.ResourceContents { return list[i] }, func(r mcp.ResourceContents) { list[i] = r })
		}
	case resp.BifrostMCPCompleteResponse != nil && resp.Completion != nil:
		vals := resp.Completion.Completion.Values
		for i := range vals {
			add(func() string { return vals[i] }, func(s string) { vals[i] = s })
		}
	default:
		return nil
	}
	m.Result = res
	return slots
}

// Contents lists the text-bearing parts of a choice with a key that is the
// same wherever a stream repeats them: the text, or a tool call's name and
// arguments.
func (c Choice) Contents() []string {
	var out []string
	var walk func([]Part)
	walk = func(in []Part) {
		for _, p := range in {
			if sl, ok := c.Slots[p.Path]; ok {
				if v := sl.Get(); v != "" || p.Type == "tool_call" {
					out = append(out, PieceKey(p.Type, p.Name, v))
				}
			}
			walk(p.Parts)
		}
	}
	walk(c.Response.Message.Parts)
	slices.Sort(out)
	return slices.Compact(out)
}

// PieceKey is the key Contents gives a part.
func PieceKey(typ, name, text string) string {
	if typ == "tool_call" {
		return "call\x00" + name + "\x00" + text
	}
	return "text\x00" + text
}
