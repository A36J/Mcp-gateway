package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/passthroughparse"
)

// Passthrough routes forward the client's bytes, so a rule that selects one
// refuses it, except where the plugin can read those bytes: Responses calls
// to OpenAI, which is how Codex runs on a ChatGPT login. The request is
// checked and rewritten in place; a streamed answer is checked event by
// event as on the native route. Over a WebSocket the answer reaches the
// client before any plugin sees it, so rules that could act on it refuse
// the request there.

// listsModels reports Codex's model list, which carries no content.
func listsModels(req *schemas.BifrostRequest) bool {
	r := req.PassthroughRequest
	return r != nil && r.Method == http.MethodGet && r.UpstreamURL == schemas.ChatGPTUpstreamURL && r.Path == schemas.ChatGPTCodexModelsPath
}

// passthroughBody is the request a readable passthrough body holds, nil for
// any other. socket reports a WebSocket turn, whose body is the client's
// response.create event.
func passthroughBody(req *schemas.BifrostRequest) (inner *schemas.BifrostRequest, socket bool) {
	r := req.PassthroughRequest
	if r == nil || len(r.Body) == 0 || r.BodySource != nil {
		return nil, false
	}
	base := r.BaseProvider
	if base == "" {
		base = r.Provider
	}
	route := passthroughparse.Classify(base, r.Model, r.Method, r.Path)
	if route.Wire != schemas.OpenAI || route.RequestType != schemas.ResponsesRequest {
		return nil, false
	}
	top, err := topLevel(r.Body)
	if err != nil {
		return nil, false
	}
	res, err := passthroughparse.Parse(passthroughparse.Input{Provider: base, Model: r.Model, Method: r.Method, Path: r.Path, RequestBody: parseable(r.Body, top)})
	if err != nil || res == nil || res.Request == nil || res.Request.ResponsesRequest == nil {
		return nil, false
	}
	_, socket = top["type"]
	return res.Request, socket
}

// readBy are the fields this code and the typed parse read by name.
var readBy = []string{"input", "instructions", "model", "stream", "type"}

var errAmbiguous = errors.New("the body can be read in more than one way")

// topLevel reads the body's fields by their exact names. It refuses a body
// that readers could disagree on: Go's typed parse ignores case and takes
// the last of repeated fields, the provider may not.
func topLevel(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := uniqueKeys(dec); err != nil {
		return nil, err
	}
	top, _ := decodeExact(body).(map[string]any)
	if top == nil {
		return nil, errAmbiguous
	}
	for k := range top {
		for _, name := range readBy {
			if k != name && strings.EqualFold(k, name) {
				return nil, errAmbiguous
			}
		}
	}
	return top, nil
}

// parseable is the body as the typed parse can read it: a shell call's
// environment is an object, which the parse has no type for. addUnmapped
// still checks it, from the body itself.
func parseable(body []byte, top map[string]any) []byte {
	items, _ := top["input"].([]any)
	found := false
	for _, it := range items {
		item, _ := it.(map[string]any)
		action, _ := item["action"].(map[string]any)
		if _, ok := action["env"].(map[string]any); ok {
			delete(action, "env")
			found = true
		}
	}
	if !found {
		return body
	}
	out, err := json.Marshal(top)
	if err != nil {
		return body
	}
	return out
}

// uniqueKeys reads one value and fails on an object that repeats a field.
func uniqueKeys(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	open, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if open == '{' {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := k.(string)
			if seen[name] {
				return errAmbiguous
			}
			seen[name] = true
		}
		if err := uniqueKeys(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// decodeExact decodes a document with its numbers as written.
func decodeExact(b []byte) any {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

// conversationOf is the part of a Responses body that holds its content.
func conversationOf(body []byte) any {
	top, _ := decodeExact(body).(map[string]any)
	return []any{top["instructions"], top["input"]}
}

// addUnmapped adds the texts of the body that no slot of the conversation
// holds: they are sent too, so the rules must see them.
func addUnmapped(convo *gv1.Built, body []byte) {
	seen := map[string]bool{}
	for _, sl := range convo.Slots {
		seen[sl.Get()] = true
	}
	n := 0
	eachText(conversationOf(body), nil, "", func(text string) {
		if seen[text] {
			return
		}
		seen[text] = true
		// A replacement reaches the body through rewritePassthrough.
		convo.Slots[fmt.Sprintf("x%d", n)] = gv1.Slot{Get: func() string { return text }, Set: func(s string) { text = s }}
		n++
	})
}

// eachText calls fn with every text of doc that its typed rendering doesn't
// hold at the same place: strings, long numbers, and field names that
// aren't plain ones. Identifiers, encrypted content and binary data are
// left out.
func eachText(doc, typed any, key string, fn func(string)) {
	switch n := doc.(type) {
	case string:
		if n != "" && !reflect.DeepEqual(doc, typed) && !opaque(key, n) {
			fn(n)
		}
	case json.Number:
		if len(n) >= minNumber && !reflect.DeepEqual(doc, typed) && !strings.HasSuffix(key, "_at") {
			fn(n.String())
		}
	case []any:
		t, _ := typed.([]any)
		for i, x := range n {
			var tx any
			if len(t) == len(n) {
				tx = t[i]
			}
			eachText(x, tx, key, fn)
		}
	case map[string]any:
		t, _ := typed.(map[string]any)
		for k, x := range n {
			tx, known := t[k]
			if !known && !plainName(k) {
				fn(k)
			}
			eachText(x, tx, k, fn)
		}
	}
}

// opaque reports a value that isn't text: an identifier, encrypted content
// or a file's bytes.
func opaque(key, s string) bool {
	switch key {
	case "id", "call_id", "item_id", "response_id", "encrypted_content":
		return true
	}
	if head, _, ok := strings.Cut(s[:min(len(s), 200)], ","); ok && strings.HasPrefix(head, "data:") && strings.HasSuffix(head, ";base64") {
		s = s[len(head)+1:]
	} else if len(s) < 256 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func plainName(k string) bool {
	for _, c := range []byte(k) {
		if !(c >= 'a' && c <= 'z' || c == '_') {
			return false
		}
	}
	return len(k) <= 40
}

var errStillThere = errors.New("the body still holds text that was to be redacted")

// rewritePassthrough carries replacements into the body and makes sure
// nothing of the original is left, wherever it stood.
func rewritePassthrough(ctx *schemas.BifrostContext, r *schemas.BifrostPassthroughRequest, repl map[string]string) error {
	rw, _ := ctx.Value(schemas.BifrostContextKeyRawRequestBodyTextRewriter).(schemas.RawRequestBodyTextRewriter)
	if rw == nil {
		return errNoRewriter
	}
	body, err := rw(slices.Clone(r.Body), repl)
	if err != nil {
		return err
	}
	left := false
	eachText(conversationOf(body), nil, "", func(s string) {
		for from, to := range repl {
			left = left || (from != "" && !strings.Contains(to, from) && strings.Contains(s, from))
		}
	})
	if left {
		return errStillThere
	}
	r.Body = body
	return nil
}

// frameReader cuts a byte stream into server-sent events.
type frameReader struct{ pending []byte }

// maxFrame bounds one unfinished event, as the provider's own reader does.
const maxFrame = 10 << 20

// next returns the complete events now available, without their blank line.
func (f *frameReader) next(b []byte) ([][]byte, error) {
	f.pending = append(f.pending, b...)
	var out [][]byte
	for {
		i, n := bytes.Index(f.pending, []byte("\n\n")), 2
		if j := bytes.Index(f.pending, []byte("\r\n\r\n")); j >= 0 && (i < 0 || j < i) {
			i, n = j, 4
		}
		if i < 0 {
			break
		}
		out = append(out, slices.Clone(f.pending[:i]))
		f.pending = f.pending[i+n:]
	}
	if len(f.pending) > maxFrame {
		return out, errors.New("an event of the answer is too large")
	}
	return out, nil
}

// frameData is an event's payload.
func frameData(frame []byte) []byte {
	var data [][]byte
	for line := range bytes.Lines(frame) {
		if v, ok := bytes.CutPrefix(bytes.TrimRight(line, "\r\n"), []byte("data:")); ok {
			data = append(data, bytes.TrimPrefix(v, []byte(" ")))
		}
	}
	return bytes.Join(data, []byte("\n"))
}

// isEventStream tells an event without data from an answer that isn't an
// event stream at all.
func isEventStream(frame []byte) bool {
	for line := range bytes.Lines(frame) {
		line = bytes.TrimSpace(line)
		name, _, _ := bytes.Cut(line, []byte(":"))
		switch string(name) {
		case "", "data", "event", "id", "retry":
		default:
			return false
		}
	}
	return true
}

// postPassthrough checks a streamed Responses answer. The last chunk has no
// body, so a block is answered there, after the events have been withheld.
func (p *Plugin) postPassthrough(ctx *schemas.BifrostContext, st *reqState, resp *schemas.BifrostResponse, bErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if bErr != nil || resp == nil || resp.PassthroughResponse == nil {
		st.out, st.frames = nil, &frameReader{}
		return resp, bErr, nil
	}
	pr := resp.PassthroughResponse
	if pr.StatusCode >= 400 {
		return resp, nil, nil // the provider's refusal, not an answer
	}
	if st.out == nil || st.out.attempt != attemptOf(ctx) {
		st.out, st.frames = p.newStream(ctx), &frameReader{}
	}
	ss := st.out
	if ss.set == nil || ss.done {
		return resp, nil, nil
	}
	unreadable := func() {
		if ss.mode != streamPass && ss.blocked == nil {
			ss.blocked = interventionError(st.reqType, "Blocked by guardrail: the answer could not be inspected", codeUnavailable)
		}
	}
	frames, err := st.frames.next(pr.Body)
	if err != nil {
		st.frames.pending = nil
		unreadable()
	}
	final := isFinal(ctx)
	if tail := bytes.TrimSpace(st.frames.pending); final && len(tail) > 0 {
		frames = append(frames, tail) // the last event came without its blank line
		st.frames.pending = nil
	}
	var sent []byte
	for _, f := range frames {
		out, ok := p.checkFrame(ctx, st, f)
		if !ok {
			unreadable()
		}
		if ss.blocked == nil && len(out) > 0 {
			sent = append(append(sent, out...), "\n\n"...)
		}
	}
	if final {
		ss.done = true
		if ss.blocked != nil {
			if u := pr.PassthroughUsage; u != nil && u.LLMUsage != nil {
				ss.blocked.ExtraFields.BilledUsage = u.LLMUsage
			}
			return nil, ss.blocked, nil
		}
	}
	if ss.mode != streamPass {
		pr.Body = sent
	}
	return resp, nil, nil
}

// echoes are the fields of a response that repeat the request.
var echoes = []string{"instructions", "tools", "tool_choice", "metadata", "text", "prompt", "reasoning", "model", "user", "safety_identifier", "prompt_cache_key"}

// checkFrame runs one event through the Responses checks and returns the
// event to send, rebuilt from its data alone. ok is false for one that
// can't be read.
func (p *Plugin) checkFrame(ctx *schemas.BifrostContext, st *reqState, frame []byte) (out []byte, ok bool) {
	ss := st.out
	data := bytes.TrimSpace(frameData(frame))
	if len(data) == 0 {
		return nil, isEventStream(frame) // a comment, or an event without content
	}
	if bytes.Equal(data, []byte("[DONE]")) {
		return []byte("data: [DONE]"), true
	}
	var ev schemas.BifrostResponsesStreamResponse
	if json.Unmarshal(data, &ev) != nil || ev.Type == "" {
		return nil, false
	}
	was, err := json.Marshal(&ev)
	if err != nil {
		return nil, false
	}
	resp, bErr, _ := p.postResponsesStream(ctx, st, &schemas.BifrostResponse{ResponsesStreamResponse: &ev}, false)
	if bErr != nil || ss.blocked != nil || resp == nil || resp.ResponsesStreamResponse == nil {
		return nil, true
	}
	sent := resp.ResponsesStreamResponse
	now, err := json.Marshal(sent)
	if err != nil {
		return nil, false
	}
	if !bytes.Equal(was, now) {
		if data, err = gv1.Overlay(data, was, now); err != nil {
			return nil, false
		}
	}
	doc, _ := decodeExact(data).(map[string]any)
	if doc == nil {
		return nil, false
	}
	// What the typed event has no field for is checked on its own, and so
	// are the event's own texts when no .done check covers them.
	typed, _ := decodeExact(now).(map[string]any)
	for k := range typed {
		switch k {
		case "type", "delta", "obfuscation", "item", "part", "response", "annotation", "partial_image_b64":
		default:
			if _, text := typed[k].(string); text {
				delete(typed, k)
			}
		}
	}
	var texts []gv1.Piece
	view := maps.Clone(doc)
	delete(view, "obfuscation")
	if ss.mode == streamPass {
		delete(view, "delta") // a fragment
	}
	if r, _ := view["response"].(map[string]any); r != nil {
		r = maps.Clone(r)
		for _, k := range echoes {
			delete(r, k)
		}
		view["response"] = r
	}
	eachText(view, typed, "", func(s string) {
		if !ss.values[s] {
			ss.values[s] = true
			texts = append(texts, gv1.Piece{Type: "text", Slot: gv1.Slot{Get: func() string { return s }, Set: func(v string) { ss.whole[s] = v }}})
		}
	})
	if len(texts) > 0 && p.checkFinished(ctx, st, gv1.FromPieces(0, nil, texts)) {
		return nil, true
	}
	if ss.mode != streamPass {
		if v, changed := replaceTexts(doc, "", ss.whole, ss.applied); changed {
			if data, err = json.Marshal(v); err != nil {
				return nil, false
			}
		}
	}
	var line bytes.Buffer // data that spans lines would need more than one
	if json.Compact(&line, data) != nil {
		return nil, false
	}
	return fmt.Appendf(nil, "event: %s\ndata: %s", sent.Type, line.Bytes()), true
}

// replaceTexts puts the replacements into every text of a document: whole
// values first, then the parts of any other.
func replaceTexts(v any, key string, whole, parts map[string]string) (any, bool) {
	text := func(s string) string {
		if to, ok := whole[s]; ok {
			return to
		}
		return schemas.ApplyLiteralReplacements(s, parts)
	}
	switch n := v.(type) {
	case string:
		if key == "type" || opaque(key, n) {
			return v, false
		}
		to := text(n)
		return to, to != n
	case json.Number:
		if to := text(n.String()); len(n) >= minNumber && to != n.String() {
			return to, true
		}
	case []any:
		changed := false
		for i := range n {
			x, c := replaceTexts(n[i], key, whole, parts)
			n[i], changed = x, changed || c
		}
		return n, changed
	case map[string]any:
		out, changed := make(map[string]any, len(n)), false
		for k, x := range n {
			x, c := replaceTexts(x, k, whole, parts)
			to := k
			if !plainName(k) {
				to = text(k)
			}
			out[to], changed = x, changed || c || to != k
		}
		return out, changed
	}
	return v, false
}
