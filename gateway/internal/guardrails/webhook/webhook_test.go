package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
)

func TestCall(t *testing.T) {
	var gotSig, gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			gotSig, gotAuth = r.Header.Get("X-Gateway-Signature"), r.Header.Get("X-Api-Key")
			gotBody, _ = io.ReadAll(r.Body)
		case "/slow":
			time.Sleep(1500 * time.Millisecond)
		case "/bad":
			w.Write([]byte(`{"version":"v1","action":"redact","spans":[{"path":"nope","start":0,"end":1}]}`))
			return
		case "/redirect":
			http.Redirect(w, r, "http://example.com/", http.StatusFound)
			return
		case "/500":
			w.WriteHeader(500)
			return
		}
		w.Write([]byte(`{"version":"v1","action":"block","reason":"no secrets please"}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	t.Setenv("GUARDRAIL_TEST_SIGNING", "s3cret")
	c := NewClient()
	c.Allowed = func() []string { return []string{u.Host} }
	c.Now = func() time.Time { return time.Unix(1700000000, 0) }
	text := "hello"
	slots := map[string]gv1.Slot{"m0.p0": {Get: func() string { return text }}}
	p := &gv1.Payload{Version: "v1", Phase: "input"}
	cfg := &Config{URL: srv.URL + "/ok", SigningSecret: "env.GUARDRAIL_TEST_SIGNING", Auth: &Auth{Header: "X-Api-Key", Value: "k1"}, Timeout: 1,
		Params: map[string]any{"topic": "x"}, SecretParams: map[string]string{"llm_key": "env.GUARDRAIL_TEST_SIGNING"}}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	v, _, err := c.Call(context.Background(), cfg, p, slots)
	if err != nil || v.Action != "block" || v.Reason != "no secrets please" {
		t.Fatalf("call: %+v %v", v, err)
	}
	if gotSig != Sign("s3cret", time.Unix(1700000000, 0), gotBody) || !strings.HasPrefix(gotSig, "t=1700000000,v1=") || gotAuth != "k1" {
		t.Errorf("signature %q auth %q", gotSig, gotAuth)
	}
	var echoed gv1.Payload
	if json.Unmarshal(gotBody, &echoed) != nil || echoed.Phase != "input" ||
		echoed.Profile.Params["topic"] != "x" || echoed.Profile.Params["llm_key"] != "s3cret" {
		t.Errorf("body: %s", gotBody)
	}
	for path, want := range map[string]string{"/slow": "timed out", "/bad": "invalid verdict", "/redirect": "call failed", "/500": "answered 500"} {
		cfg.URL = srv.URL + path
		if _, _, err := c.Call(context.Background(), cfg, p, slots); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	c.Allowed = func() []string { return nil }
	cfg.URL = srv.URL + "/ok"
	if _, _, err := c.Call(context.Background(), cfg, p, slots); err == nil || !strings.Contains(err.Error(), "not in") {
		t.Errorf("allowlist: %v", err)
	}
}

func TestConfigSecrets(t *testing.T) {
	c := Config{URL: "https://guard.local/check", SigningSecret: "literal", Auth: &Auth{Header: "X-Key", Value: "env.GUARDRAIL_KEY"},
		SecretParams: map[string]string{"api": "lit2"}, Capabilities: []string{"block"}}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	r := c.Redacted()
	if r.URL != Redacted || r.SigningSecret != Redacted || r.Auth.Value != "env.GUARDRAIL_KEY" || r.SecretParams["api"] != Redacted {
		t.Errorf("redacted: %+v", r)
	}
	if c.SigningSecret != "literal" {
		t.Error("Redacted changed the original")
	}
	// Sending the redacted form back keeps the stored secrets.
	in := r
	if err := in.Seal(&c); err != nil || in.URL != c.URL || in.SigningSecret != "literal" || in.SecretParams["api"] != "lit2" {
		t.Errorf("seal kept: %+v %v", in, err)
	}
	// A changed URL must not take the stored secrets with it.
	in = r
	in.URL = "https://guard.local/other"
	if err := in.Seal(&c); err == nil {
		t.Error("kept secrets were sent along to a new URL")
	}
	if _, err := resolve("env.GUARDRAIL_NOT_SET"); err == nil {
		t.Error("an unset variable resolved to an empty secret")
	}
	for _, bad := range []Config{{URL: "ftp://x"}, {URL: "https://u:p@x"}, {URL: "https://x", Capabilities: []string{"fly"}}, {URL: "vault.x"}, {URL: "https://x", Auth: &Auth{Header: "Host"}}} {
		if err := bad.Normalize(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	u1, _ := url.Parse("http://guard:8080/x")
	u2, _ := url.Parse("https://guard/x")
	if !hostAllowed(u1, []string{"guard:8080"}) || hostAllowed(u1, []string{"guard:9090"}) || !hostAllowed(u2, []string{"guard"}) {
		t.Error("hostAllowed")
	}
}

// A profile can't name the gateway's own variables, and an env URL's value
// doesn't show in errors.
func TestEnvAllowlist(t *testing.T) {
	t.Setenv("OPENAI_KEY_X", "sk-real")
	t.Setenv("OTHER_URL", "http://internal-db.corp:99")
	c := Config{URL: "https://x", SecretParams: map[string]string{"k": "env.OPENAI_KEY_X"}}
	if err := c.Normalize(); err == nil {
		t.Fatal("env.OPENAI_KEY_X accepted")
	}
	if _, err := resolve("env.OPENAI_KEY_X"); err == nil {
		t.Fatal("env.OPENAI_KEY_X resolved")
	}
	t.Setenv(EnvAllowedVars, "OPENAI_KEY_X, OTHER_*")
	if v, err := resolve("env.OPENAI_KEY_X"); err != nil || v != "sk-real" {
		t.Fatalf("listed variable: %q %v", v, err)
	}
	cl := NewClient()
	cl.Allowed = func() []string { return []string{"guard"} }
	_, _, err := cl.Call(context.Background(), &Config{URL: "env.OTHER_URL"}, &gv1.Payload{}, nil)
	if err == nil || strings.Contains(err.Error(), "internal-db") {
		t.Fatalf("error %v", err)
	}
	big := strings.Repeat("a", MaxRequestBytes)
	cl.Allowed = func() []string { return []string{"x"} }
	if _, _, err = cl.Call(context.Background(), &Config{URL: "https://x"}, &gv1.Payload{RequestID: big}, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("large payload: %v", err)
	}
	c = Config{URL: "https://x"}
	if c.Normalize() != nil || !c.Can(CapBlock) || !c.Can(CapTransform) {
		t.Error("undeclared capabilities should mean all of them")
	}
}
