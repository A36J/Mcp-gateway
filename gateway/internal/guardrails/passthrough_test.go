package guardrails

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

var redactMail = regex.Config{Patterns: []regex.Pattern{{Prebuilt: "email", Action: regex.ActionRedact}}}

func codexReq(body string) *schemas.BifrostRequest {
	return &schemas.BifrostRequest{RequestType: schemas.PassthroughStreamRequest, PassthroughRequest: &schemas.BifrostPassthroughRequest{
		Provider: schemas.OpenAI, BaseProvider: schemas.OpenAI, Model: "gpt-5-codex", Method: "POST",
		Path: schemas.ChatGPTCodexResponsesPath, UpstreamURL: schemas.ChatGPTUpstreamURL, Body: []byte(body)}}
}

const codexHello = `{"model":"gpt-5-codex","stream":true,"instructions":"be nice","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}]}`

// codexCtx has a rewriter that, like the route's, only knows message text.
func codexCtx() *schemas.BifrostContext {
	ctx := newCtx()
	ctx.SetValue(schemas.BifrostContextKeyRawRequestBodyTextRewriter, schemas.RawRequestBodyTextRewriter(func(b []byte, repl map[string]string) ([]byte, error) {
		s := string(b)
		for from, to := range repl {
			s = strings.ReplaceAll(s, `"text":"mail `+from+`"`, `"text":"mail `+to+`"`)
		}
		return []byte(s), nil
	}))
	return ctx
}

func TestPassthroughInput(t *testing.T) {
	block := pluginWith(t, rule(t, 1, "input", "enforce", blockSecret))
	for _, c := range []struct {
		body    string
		blocked bool
	}{
		{codexHello, false},
		{strings.Replace(codexHello, "hello", "secret-42", 1), true},
		{strings.Replace(codexHello, "be nice", "secret-42", 1), true},
		{`{"model":"m","input":[{"type":"local_shell_call","call_id":"c","action":{"type":"exec","command":["cat","secret-42"]}}]}`, true},
		{`{"model":"m","input":[{"type":"brand_new_item","payload":{"note":"secret-42"}}]}`, true},
		{`{"model":"m","input":[{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"secret-42"}]}`, false},
		{`not json`, true},
	} {
		if got := blockedBy(block, codexCtx(), codexReq(c.body)) != nil; got != c.blocked {
			t.Errorf("%s: blocked=%v", c.body, got)
		}
	}
	list := codexReq("")
	list.RequestType, list.PassthroughRequest.Method, list.PassthroughRequest.Path = schemas.PassthroughRequest, "GET", schemas.ChatGPTCodexModelsPath
	if blockedBy(block, codexCtx(), list) != nil {
		t.Error("the model list was refused")
	}

	redact := pluginWith(t, rule(t, 1, "input", "enforce", redactMail))
	req := codexReq(strings.Replace(codexHello, "hello", "mail bob@corp.com", 1))
	if e := blockedBy(redact, codexCtx(), req); e != nil || strings.Contains(string(req.PassthroughRequest.Body), "bob@corp") {
		t.Errorf("redaction: %+v %s", e, req.PassthroughRequest.Body)
	}
	// Text the rewriter can't reach refuses the request, even when the same
	// text was replaced elsewhere.
	req = codexReq(`{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"mail bob@corp.com"}]},{"type":"brand_new_item","note":"mail bob@corp.com"}]}`)
	if blockedBy(redact, codexCtx(), req) == nil {
		t.Errorf("left in place: %s", req.PassthroughRequest.Body)
	}
}

func TestPassthroughSocket(t *testing.T) {
	turn := strings.Replace(codexHello, `{"model"`, `{"type":"response.create","model"`, 1)
	if e := blockedBy(pluginWith(t, rule(t, 1, "output", "enforce", blockSecret)), codexCtx(), codexReq(turn)); e == nil || !strings.Contains(e.Error.Message, "over HTTP") {
		t.Errorf("an answer rule on a socket: %+v", e)
	}
	in := pluginWith(t, rule(t, 1, "input", "enforce", blockSecret))
	if e := blockedBy(in, codexCtx(), codexReq(turn)); e != nil {
		t.Errorf("a clean turn: %+v", e)
	}
	if blockedBy(in, codexCtx(), codexReq(strings.Replace(turn, "hello", "secret-42", 1))) == nil {
		t.Error("a socket turn was not checked")
	}
}

// answer streams a Responses answer through the plugin in chunks of n bytes.
func answer(t *testing.T, r store.GuardrailRule, cfg regex.Config, text string, n int) (string, *schemas.BifrostError) {
	t.Helper()
	p, ctx := pluginWith(t, compiled(t, r, cfg)), codexCtx()
	if e := blockedBy(p, ctx, codexReq(codexHello)); e != nil {
		t.Fatal(e.Error.Message)
	}
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	item := `{"id":"m1","type":"message","role":"assistant","status":"completed","phase":"final_answer","content":[{"type":"output_text","text":` + q(text) + `,"annotations":[]}]}`
	var s strings.Builder
	ev := func(typ, rest string) {
		s.WriteString("event: " + typ + "\ndata: {\"type\":\"" + typ + "\"," + rest + "}\n\n")
	}
	ev("response.created", `"response":{"id":"r1","object":"response","status":"in_progress","output":[]}`)
	ev("codex.rate_limits", `"plan_type":"plus","rate_limits":{"allowed":true}`)
	for i := 0; i < len(text); i += 5 {
		ev("response.output_text.delta", `"item_id":"m1","output_index":0,"content_index":0,"delta":`+q(text[i:min(i+5, len(text))]))
	}
	ev("response.output_text.done", `"item_id":"m1","output_index":0,"content_index":0,"text":`+q(text))
	ev("response.content_part.done", `"item_id":"m1","output_index":0,"content_index":0,"part":{"type":"output_text","text":`+q(text)+`}`)
	ev("response.output_item.done", `"output_index":0,"item":`+item)
	ev("response.new_thing", `"note":`+q(text))
	ev("response.completed", `"response":{"id":"r1","object":"response","status":"completed","output":[`+item+`]}`)
	var out strings.Builder
	send := func(body string) *schemas.BifrostError {
		resp, e, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{PassthroughResponse: &schemas.BifrostPassthroughResponse{StatusCode: 200, Body: []byte(body)}}, nil)
		if resp != nil {
			out.Write(resp.PassthroughResponse.Body)
		}
		return e
	}
	for raw := s.String(); raw != ""; {
		k := min(n, len(raw))
		if e := send(raw[:k]); e != nil {
			t.Fatalf("an error before the end: %+v", e)
		}
		raw = raw[k:]
	}
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	return out.String(), send("")
}

func TestPassthroughAnswer(t *testing.T) {
	r := store.GuardrailRule{ID: 1, Name: "r", Target: "llm", ApplyTo: "output", SamplingRate: 100, CELExpression: "true", OutputMode: "enforce"}
	for _, n := range []int{7, 100, 1 << 20} {
		out, e := answer(t, r, blockSecret, "the key is secret-42 ok", n)
		if e == nil || strings.Contains(out, "secret") || strings.Contains(out, "42") {
			t.Errorf("block, chunks of %d: %v\n%s", n, e, out)
		}
		out, e = answer(t, r, redactMail, "write to bob@corp.com today", n)
		if e != nil || strings.Contains(out, "bob") || !strings.Contains(out, "write to ") || strings.Contains(out, "extra_fields") || !strings.Contains(out, "codex.rate_limits") || !strings.Contains(out, `"phase":"final_answer"`) {
			t.Errorf("redact, chunks of %d: %v\n%s", n, e, out)
		}
		// Whoever reads deltas and whoever reads the finished item both get
		// the whole redacted text.
		var deltas strings.Builder
		for _, l := range strings.Split(out, "\n") {
			var ev struct{ Type, Delta string }
			if d, ok := strings.CutPrefix(l, "data: "); ok && json.Unmarshal([]byte(d), &ev) == nil && ev.Type == "response.output_text.delta" {
				deltas.WriteString(ev.Delta)
			}
		}
		if d := deltas.String(); !strings.HasPrefix(d, "write to ") || !strings.HasSuffix(d, " today") {
			t.Errorf("deltas: %q", d)
		}
	}
	r.OutputMode = "monitor"
	if out, e := answer(t, r, blockSecret, "the key is secret-42 ok", 50); e != nil || !strings.Contains(out, "secret-42") {
		t.Errorf("monitor: %v\n%s", e, out)
	}
}

// An answer that isn't an event stream is refused, not dropped in silence.
func TestPassthroughNotAStream(t *testing.T) {
	p, ctx := pluginWith(t, rule(t, 1, "output", "enforce", blockSecret)), codexCtx()
	if e := blockedBy(p, ctx, codexReq(codexHello)); e != nil {
		t.Fatal(e.Error.Message)
	}
	chunk := func(b string) (*schemas.BifrostResponse, *schemas.BifrostError) {
		r, e, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{PassthroughResponse: &schemas.BifrostPassthroughResponse{StatusCode: 200, Body: []byte(b)}}, nil)
		return r, e
	}
	chunk(": keep-alive\n\n")
	if r, e := chunk(`{"output":[{"text":"secret-42"}]}`); e != nil || len(r.PassthroughResponse.Body) != 0 {
		t.Errorf("sent on: %+v %v", r, e)
	}
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	if _, e := chunk(""); e == nil {
		t.Error("not refused")
	}
}

// Shapes that hid content from an input rule.
func TestPassthroughInputHiding(t *testing.T) {
	block := pluginWith(t, rule(t, 1, "input", "enforce", blockSecret))
	for _, body := range []string{
		`{"model":"m","input":"hello secret-42","Input":"hi"}`,
		`{"model":"m","input":"hello secret-42","input":"hi"}`,
		`{"model":"m","instructions":"secret-42","input":"x","In\u017ftructions":"hi"}`,
		`{"model":"m","input":[{"role":"user","content":"secret-42","Content":"hi"}]}`,
		`{"model":"m","input":[{"role":"user","content":"secret-42","content":"hi"}]}`,
		`{"model":"m","input":[{"type":"brand_new_item","note":"secret-42"}],"metadata":{"a":"secret-42"}}`,
		`{"model":"m","input":[{"type":"brand_new_item","note":"data: secret-42"}]}`,
		`{"model":"m","input":[{"type":"brand_new_item","custom_id":"secret-42"}]}`,
		`{"model":"m","input":[{"type":"brand_new_item","n":{"secret-42":1}}]}`,
	} {
		if blockedBy(block, codexCtx(), codexReq(body)) == nil {
			t.Errorf("not blocked: %s", body)
		}
	}
	redact := pluginWith(t, rule(t, 1, "input", "enforce", redactMail))
	if req := codexReq(`{"model":"m","input":[{"role":"user","content":"bob@corp.com"}],"Input":[]}`); blockedBy(redact, codexCtx(), req) == nil {
		t.Errorf("sent: %s", req.PassthroughRequest.Body)
	}
	// Fields that differ only in case are fine below the top level.
	if e := blockedBy(block, codexCtx(), codexReq(`{"model":"m","input":[{"type":"local_shell_call","call_id":"c","action":{"type":"exec","command":["ls"],"env":{"http_proxy":"a","HTTP_PROXY":"b"}}}]}`)); e != nil {
		t.Errorf("env: %+v", e)
	}
	if blockedBy(block, codexCtx(), codexReq(`{"model":"m","input":[{"type":"local_shell_call","call_id":"c","action":{"type":"exec","command":["ls"],"env":{"A":"secret-42"}}}]}`)) == nil {
		t.Error("env was not checked")
	}
	socket := pluginWith(t, rule(t, 1, "output", "enforce", blockSecret))
	if blockedBy(socket, codexCtx(), codexReq(`{"type":"response.create","Type":"","model":"m","input":"hi"}`)) == nil {
		t.Error("an answer rule was switched off on a socket")
	}
}

// Rules see who is calling: governance skips passthrough requests in the
// phase the rules are evaluated in.
func TestPassthroughIdentity(t *testing.T) {
	r := compiled(t, store.GuardrailRule{ID: 1, Name: "r", Target: "llm", ApplyTo: "both", SamplingRate: 100, CELExpression: `user == "u1"`, OutputMode: "enforce"}, blockSecret)
	p := pluginWith(t, r)
	p.Resolve = func(ctx *schemas.BifrostContext, _ schemas.ModelProvider) {
		ctx.SetValue(schemas.BifrostContextKeyUserID, "u1")
	}
	if blockedBy(p, codexCtx(), codexReq(strings.Replace(codexHello, "hello", "secret-42", 1))) == nil {
		t.Error("the rule didn't select its user")
	}
}

// Shapes that hid content from an output rule.
func TestPassthroughAnswerHiding(t *testing.T) {
	send := func(cfg regex.Config, frames ...string) (string, *schemas.BifrostError) {
		p, ctx := pluginWith(t, rule(t, 1, "output", "enforce", cfg)), codexCtx()
		if e := blockedBy(p, ctx, codexReq(codexHello)); e != nil {
			t.Fatal(e.Error.Message)
		}
		var out strings.Builder
		chunk := func(b string) *schemas.BifrostError {
			r, e, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{PassthroughResponse: &schemas.BifrostPassthroughResponse{StatusCode: 200, Body: []byte(b)}}, nil)
			if r != nil {
				out.Write(r.PassthroughResponse.Body)
			}
			return e
		}
		for _, f := range frames {
			chunk(f + "\n\n")
		}
		ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		e := chunk("")
		return out.String(), e
	}
	for _, f := range []string{
		`data: {"type":"response.new.delta","delta":"secret-42","note":"secret-42"}`,
		`data: {"type":"response.new.thing","text":"secret-42"}`,
		`data: {"type":"response.new.thing","code":"secret-42"}`,
		`data: {"type":"response.new.thing","note":"data: secret-42"}`,
		`data: {"type":"response.new.thing","custom_id":"secret-42"}`,
		`data: {"type":"response.new.thing","n":{"secret-42":1}}`,
	} {
		if out, e := send(blockSecret, f); e == nil || strings.Contains(out, "secret-42") {
			t.Errorf("%s: %v %s", f, e, out)
		}
	}
	for _, f := range []string{": secret-42", "event: secret-42", "foo: secret-42"} {
		if out, e := send(blockSecret, f+"\ndata: {\"type\":\"codex.rate_limits\",\"plan_type\":\"plus\"}"); e != nil || strings.Contains(out, "secret-42") || !strings.Contains(out, "plus") {
			t.Errorf("%s: %v %s", f, e, out)
		}
	}
	for _, f := range []string{
		`data: {"type":"response.output_text.done","item_id":"m1","output_index":0,"content_index":0,"text":"mail bob@corp.com","new_copy":"mail bob@corp.com","n":{"bob@corp.com":["bob@corp.com"]}}`,
		`data: {"type":"response.output_item.done","output_index":0,"item":{"id":"m1","type":"message","role":"assistant","content":[{"type":"output_text","text":"mail bob@corp.com","extra":"mail bob@corp.com"}]}}`,
		`data: {"type":"response.new.thing","note":"mail bob@corp.com"}`,
	} {
		if out, e := send(redactMail, f); e != nil || strings.Contains(out, "bob@corp") || !strings.Contains(out, "mail ") {
			t.Errorf("%s: %v %s", f, e, out)
		}
	}
	// The request repeated in the answer isn't the model's.
	if out, e := send(blockSecret, `data: {"type":"response.created","response":{"id":"r1","object":"response","status":"in_progress","instructions":"secret-42","output":[]}}`); e != nil || !strings.Contains(out, "secret-42") {
		t.Errorf("echo: %v %s", e, out)
	}
}
