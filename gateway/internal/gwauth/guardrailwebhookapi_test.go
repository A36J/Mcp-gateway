package gwauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestWebhookGuardrailAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "Zeppelin") {
			io.WriteString(w, `{"version":"v1","action":"block","reason":"code name"}`)
			return
		}
		io.WriteString(w, `{"version":"v1","action":"allow"}`)
	}))
	defer srv.Close()
	t.Setenv(webhook.EnvAllowedHosts, strings.TrimPrefix(srv.URL, "http://"))
	e := newEnv(t)
	e.h.Guardrails = &guardrails.Registry{DB: e.acc.DB}
	_, admin := e.userWithKey(t, e.adminID)
	_, viewer := e.userWithKey(t, e.customRole(t, "gr_view", store.DACAll, [2]string{"GuardrailsProviders", "View"}, [2]string{"GuardrailRules", "View"}))

	cfg := `{"url":"` + srv.URL + `","signing_secret":"s3cret","capabilities":["block"],"secret_params":{"k":"lit"}}`
	c, body := status(t, e, "POST", "/api/guardrails/webhook", admin, `{"name":"judge","enabled":true,"config":`+cfg+`}`)
	if c != 201 || strings.Contains(body, "s3cret") || strings.Contains(body, srv.URL) || strings.Contains(body, `"lit"`) {
		t.Fatalf("create: %d %s", c, body)
	}
	var prof map[string]any
	json.Unmarshal([]byte(body), &prof)
	pid := itoa(int(prof["id"].(float64)))
	if c, b := status(t, e, "GET", "/api/guardrails/webhook", viewer, ""); c != 200 || !strings.Contains(b, "judge") || strings.Contains(b, "s3cret") {
		t.Errorf("viewer list: %d %s", c, b)
	}
	for _, x := range [][2]string{{"POST", "/api/guardrails/webhook"}, {"POST", "/api/guardrails/webhook/test"}, {"PUT", "/api/guardrails/webhook"}, {"DELETE", "/api/guardrails/webhook"}} {
		if c, _ := status(t, e, x[0], x[1], viewer, `{"id":`+pid+`}`); c != 403 {
			t.Errorf("viewer %s %s: %d", x[0], x[1], c)
		}
	}
	// Saving the redacted form keeps the secrets; a new URL needs them again.
	c, body = status(t, e, "PUT", "/api/guardrails/webhook", admin, `{"id":`+pid+`,"name":"judge2","enabled":true,"config":{"url":"<redacted>","signing_secret":"<redacted>","capabilities":["block"],"secret_params":{"k":"<redacted>"}}}`)
	if c != 200 {
		t.Fatalf("update: %d %s", c, body)
	}
	if c, b := status(t, e, "PUT", "/api/guardrails/webhook", admin, `{"id":`+pid+`,"name":"judge2","enabled":true,"config":{"url":"http://elsewhere/","signing_secret":"<redacted>"}}`); c != 400 {
		t.Errorf("secrets moved to a new url: %d %s", c, b)
	}
	if _, b := status(t, e, "POST", "/api/guardrails/webhook/test", admin, `{"id":`+pid+`,"text":"the Zeppelin plan"}`); !strings.Contains(b, `"action":"block"`) {
		t.Errorf("test: %s", b)
	}
	if _, b := status(t, e, "POST", "/api/guardrails/webhook/test", admin, `{"config":{"url":"http://169.254.169.254/x"},"text":"x"}`); !strings.Contains(b, "is not in "+webhook.EnvAllowedHosts) {
		t.Errorf("host outside the allowlist: %s", b)
	}

	rule := `{"name":"topics","enabled":true,"celExpression":"true","applyTo":"input","selectedGuardrailProfiles":["webhook:` + pid + `"]}`
	if c, b := status(t, e, "POST", "/api/guardrails/rules", admin, strings.Replace(rule, "webhook:", "regex:", 1)); c != 400 {
		t.Errorf("wrong provider accepted: %d %s", c, b)
	}
	if c, b := status(t, e, "POST", "/api/guardrails/rules", admin, rule); c != 201 || !strings.Contains(b, `"webhook:`+pid+`"`) {
		t.Fatalf("rule: %d %s", c, b)
	}
	if set := e.h.Guardrails.Get(); len(set.Rules) != 1 || len(set.Rules[0].Profiles) != 1 || set.Rules[0].Profiles[0].Webhook == nil {
		t.Errorf("registry: %+v", set)
	}
	if _, b := status(t, e, "POST", "/api/guardrails/rules/test", admin, `{"rule":`+rule+`,"sample":{"phase":"input","text":"the Zeppelin plan"}}`); !strings.Contains(b, `"verdict":"block"`) || !strings.Contains(b, "code name") {
		t.Errorf("rule test: %s", b)
	}
	if _, b := status(t, e, "POST", "/api/guardrails/rules/test", viewer, `{"rule":`+rule+`,"sample":{"phase":"input","text":"the Zeppelin plan"}}`); strings.Contains(b, `"verdict":"block"`) || !strings.Contains(b, "were not run") {
		t.Errorf("viewer's rule test called the service: %s", b)
	}
	if c, _ := status(t, e, "DELETE", "/api/guardrails/webhook", admin, `{"id":`+pid+`}`); c != 409 {
		t.Errorf("deleted a profile in use: %d", c)
	}
	if c, b := status(t, e, "GET", "/api/guardrails/webhook/schema", viewer, ""); c != 200 || !strings.Contains(b, "guardrail.v1") {
		t.Errorf("schema: %d", c)
	}
}
