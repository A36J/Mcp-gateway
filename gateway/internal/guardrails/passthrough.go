package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	res, err := passthroughparse.Parse(passthroughparse.Input{Provider: base, Model: r.Model, Method: r.Method, Path: r.Path, RequestBody: r.Body})
	if err != nil || res == nil || res.Request == nil || res.Request.ResponsesRequest == nil {
		return nil, false
	}
	var event struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(r.Body, &event)
	return res.Request, event.Type != ""
}

// conversationOf is the part of a Responses body that holds its content.
func conversationOf(body []byte) any {
	var c struct {
		Instructions any `json:"instructions"`
		Input        any `json:"input"`
	}
	_ = json.Unmarshal(body, &c)
	return []any{c.Instructions, c.Input}
}

// addUnmapped adds the texts of the body that the typed request has no
// field for: they are sent too, so the rules must see them.
func addUnmapped(convo *gv1.Built, typed *schemas.BifrostRequest, body []byte) {
	known, err := json.Marshal([]any{typed.ResponsesRequest.Input, typed.ResponsesRequest.Params})
	if err != nil {
		known = nil
	}
	for i, text := range unmapped(conversationOf(body), known) {
		// A replacement reaches the body through rewritePassthrough.
		convo.Slots[fmt.Sprintf("x%d", i)] = gv1.Slot{Get: func() string { return text }, Set: func(s string) { text = s }}
	}
}

// unmapped lists the strings of doc that its typed rendering lacks, except
// identifiers and encrypted content.
func unmapped(doc any, typed []byte) []string {
	var t any
	_ = json.Unmarshal(typed, &t)
	seen := map[string]bool{}
	eachString(t, "", func(_, s string) { seen[s] = true })
	var out []string
	eachString(doc, "", func(key, s string) {
		if s == "" || seen[s] || key == "type" || key == "id" || key == "encrypted_content" || strings.HasSuffix(key, "_id") || strings.HasPrefix(s, "data:") {
			return
		}
		seen[s] = true
		out = append(out, s)
	})
	return out
}

func eachString(v any, key string, fn func(key, s string)) {
	switch n := v.(type) {
	case string:
		fn(key, n)
	case []any:
		for _, x := range n {
			eachString(x, key, fn)
		}
	case map[string]any:
		for k, x := range n {
			eachString(x, k, fn)
		}
	}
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
	eachString(conversationOf(body), "", func(_, s string) {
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

// checkFrame runs one event through the Responses checks and returns the
// event to send. ok is false for one that can't be read.
func (p *Plugin) checkFrame(ctx *schemas.BifrostContext, st *reqState, frame []byte) (out []byte, ok bool) {
	data := frameData(frame)
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, isEventStream(frame) // a comment, or an event without content
	}
	if bytes.Equal(data, []byte("[DONE]")) {
		return frame, true
	}
	var ev schemas.BifrostResponsesStreamResponse
	if json.Unmarshal(data, &ev) != nil || ev.Type == "" {
		return nil, false
	}
	was, err := json.Marshal(&ev)
	if err != nil {
		return nil, false
	}
	var doc any
	_ = json.Unmarshal(data, &doc)
	repl := map[string]string{}
	for _, text := range unmapped(doc, was) {
		if v := schemas.ApplyLiteralReplacements(text, st.out.applied); v != text {
			repl[text], text = v, v
		}
		if st.out.checked[gv1.PieceKey("text", "", text)] {
			continue
		}
		from := text
		slot := gv1.Slot{Get: func() string { return text }, Set: func(s string) { repl[from], text = s, s }}
		if p.checkFinished(ctx, st, gv1.FromPieces(0, nil, []gv1.Piece{{Type: "text", Slot: slot}})) {
			return nil, true
		}
	}
	resp := &schemas.BifrostResponse{ResponsesStreamResponse: &ev}
	resp, bErr, _ := p.postResponsesStream(ctx, st, resp, false)
	if bErr != nil || st.out.blocked != nil || resp == nil || resp.ResponsesStreamResponse == nil {
		return nil, true
	}
	now, err := json.Marshal(resp.ResponsesStreamResponse)
	if err != nil {
		return nil, false
	}
	if bytes.Equal(was, now) && len(repl) == 0 {
		return frame, true
	}
	if data, err = gv1.Overlay(data, was, now); err != nil {
		return nil, false
	}
	if len(repl) > 0 {
		if data, err = replaceStrings(data, repl); err != nil {
			return nil, false
		}
	}
	return fmt.Appendf(nil, "event: %s\ndata: %s", resp.ResponsesStreamResponse.Type, data), true
}

// replaceStrings swaps whole string values of a JSON document.
func replaceStrings(data []byte, repl map[string]string) ([]byte, error) {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch n := v.(type) {
		case string:
			if to, ok := repl[n]; ok {
				return to
			}
		case []any:
			for i := range n {
				n[i] = walk(n[i])
			}
		case map[string]any:
			for k := range n {
				n[k] = walk(n[k])
			}
		}
		return v
	}
	return json.Marshal(walk(doc))
}
