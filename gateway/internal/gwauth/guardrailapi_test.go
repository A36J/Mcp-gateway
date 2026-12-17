package gwauth

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestGuardrailAPI(t *testing.T) {
	e := newEnv(t)
	e.h.Guardrails = &guardrails.Registry{DB: e.acc.DB}
	_, admin := e.userWithKey(t, e.adminID)
	cfgOnly := e.customRole(t, "gr_cfg", store.DACAll, [2]string{"GuardrailsConfig", "View"})
	_, cfgKey := e.userWithKey(t, cfgOnly)

	c, body := status(t, e, "POST", "/api/guardrails/regex", admin,
		`{"name":"pii","enabled":true,"config":{"patterns":[{"prebuilt":"email","action":"redact"},{"pattern":"secret-[0-9]+","description":"Secret token","action":"block"}]}}`)
	if c != 201 {
		t.Fatalf("create profile: %d %s", c, body)
	}
	var prof map[string]any
	json.Unmarshal([]byte(body), &prof)
	pid := itoa(int(prof["id"].(float64)))
	if c, b := status(t, e, "POST", "/api/guardrails/regex", admin, `{"name":"bad","enabled":true,"config":{"patterns":[{"pattern":"a(?=b)"}]}}`); c != 400 || !strings.Contains(b, "look-around") {
		t.Errorf("lookahead accepted: %d %s", c, b)
	}

	rule := `{"name":"block secrets","enabled":true,"target":"llm","celExpression":"model.startsWith('gpt')","applyTo":"input","selectedGuardrailProfiles":["regex:` + pid + `"]}`
	c, body = status(t, e, "POST", "/api/guardrails/rules", admin, rule)
	if c != 201 || !strings.Contains(body, `"samplingRate":100`) {
		t.Fatalf("create rule: %d %s", c, body)
	}
	var created guardrails.Rule
	json.Unmarshal([]byte(body), &created)
	if len(e.h.Guardrails.Get().Rules) != 1 || len(e.h.Guardrails.Get().Rules[0].Profiles) != 1 {
		t.Errorf("registry not reloaded: %+v", e.h.Guardrails.Get())
	}
	for name, bad := range map[string]string{
		"cel":       `{"name":"x","enabled":true,"applyTo":"input","celExpression":"mcp_tool == 'x'"}`,
		"monitor":   `{"name":"x","enabled":true,"applyTo":"input","celExpression":"true","outputMode":"monitor"}`,
		"duplicate": `{"name":"x","enabled":true,"applyTo":"input","celExpression":"true","selectedGuardrailProfiles":["regex:` + pid + `","regex:` + pid + `"]}`,
		"unknown":   `{"name":"x","enabled":true,"applyTo":"input","celExpression":"true","selectedGuardrailProfiles":["regex:999"]}`,
	} {
		if c, b := status(t, e, "POST", "/api/guardrails/rules", admin, bad); c != 400 || !strings.Contains(b, "validation_error") {
			t.Errorf("%s: %d %s", name, c, b)
		}
	}
	// GuardrailsConfig grants rule access (alias).
	if c, _ := status(t, e, "GET", "/api/guardrails/rules", cfgKey, ""); c != 200 {
		t.Errorf("GuardrailsConfig:View can't list rules: %d", c)
	}
	// The test endpoint.
	c, body = status(t, e, "POST", "/api/guardrails/rules/test", admin, `{"rule":`+rule+`,"sample":{"target":"llm","phase":"input","metadata":{"model":"gpt-4o"},"text":"mail a@b.com token secret-42"}}`)
	if c != 200 || !strings.Contains(body, `"verdict":"block"`) || strings.Contains(body, "secret-42") {
		t.Errorf("rule test: %d %s", c, body)
	}
	_, body = status(t, e, "POST", "/api/guardrails/regex/test", admin, `{"config":{"patterns":[{"prebuilt":"email","action":"redact"}]},"text":"mail a@b.com"}`)
	if !strings.Contains(body, `"redacted_text":"mail [EMAIL]"`) {
		t.Errorf("regex test: %s", body)
	}
	// A profile in use can't be deleted; disabling a rule is recorded as such.
	if c, _ := status(t, e, "DELETE", "/api/guardrails/regex", admin, `{"id":`+pid+`}`); c != 409 {
		t.Errorf("deleted a profile in use: %d", c)
	}
	created.Enabled = new(bool)
	b, _ := json.Marshal(created)
	if c, b := status(t, e, "PUT", "/api/guardrails/rules/"+itoa(int(created.ID)), admin, string(b)); c != 200 {
		t.Fatalf("disable: %d %s", c, b)
	}
	if len(e.h.Guardrails.Get().Rules) != 0 {
		t.Error("a disabled rule is still enforced")
	}
	if c, _ := status(t, e, "DELETE", "/api/guardrails/rules/"+itoa(int(created.ID)), admin, ""); c != 204 {
		t.Errorf("delete rule: %d", c)
	}
	if _, b := status(t, e, "GET", "/api/guardrails/regex/catalogue", admin, ""); !strings.Contains(b, `"us_ssn"`) {
		t.Error("catalogue missing")
	}
}
