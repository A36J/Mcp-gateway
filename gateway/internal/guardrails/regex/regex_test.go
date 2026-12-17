package regex

import (
	"regexp"
	"strings"
	"testing"
)

func TestCatalogueCompilesUnderRE2(t *testing.T) {
	all := AllCatalogue()
	if len(all) != 85 {
		t.Fatalf("catalogue has %d entries", len(all))
	}
	for _, c := range all {
		if _, err := regexp.Compile(c.Pattern); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
		if _, err := Compile(Config{Patterns: []Pattern{{Prebuilt: c.Name, EntityType: "X", Action: ActionBlock}}}); err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, n := range PIITemplate {
		if _, ok := CatalogueEntry(n); !ok {
			t.Errorf("PII template names %s, which isn't in the catalogue", n)
		}
	}
}

func engine(t *testing.T, c Config) *Engine {
	t.Helper()
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	e, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRewrittenPatterns(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       int
	}{
		{"us_ssn_no_dash", "id 123456789 ok", 1},
		{"us_ssn_no_dash", "id 666456789 ok", 0},
		{"us_ssn_no_dash", "id 123006789 ok", 0},
		{"anthropic_api_key", "key sk-ant-abcdefghijklmnopqrstuvwxyz", 1},
		{"anthropic_api_key", "xsk-ant-abcdefghijklmnopqrstuvwxyz", 0},
		{"anthropic_api_key", `"a\nsk-ant-abcdefghijklmnopqrstuvwxyz"`, 1},
		{"fr_phone", "call 0612345678 now", 1},
		{"fr_phone", "call 90612345678 now", 0},
		{"ipv6", "addr 2001:db8::1 end", 1},
		{"openai_api_key", "sk-" + strings.Repeat("a", 20) + "T3BlbkFJ" + strings.Repeat("b", 20) + " x", 1},
		{"openai_api_key", "sk-" + strings.Repeat("a", 20) + "T3BlbkFJ" + strings.Repeat("b", 20) + "_x", 0},
	} {
		e := engine(t, Config{Patterns: []Pattern{{Prebuilt: tc.name}}})
		if got := len(e.Scan(tc.text)); got != tc.want {
			t.Errorf("%s in %q: %d matches, want %d", tc.name, tc.text, got, tc.want)
		}
	}
}

func TestScanMergeAllowedAndRedact(t *testing.T) {
	e := engine(t, Config{
		Patterns: []Pattern{
			{Pattern: `[a-z]+@[a-z]+\.com`, Description: "Email address", Action: ActionRedact, AllowedValues: []string{" Ops@Acme.com "}},
			{Pattern: `secret-[0-9]+`, Description: "Secret", Action: ActionBlock},
			{Pattern: `[0-9]{4}`, Description: "digits", Action: ActionDetect},
		},
		Keywords: []Keyword{{Keyword: "Project X", Action: ActionRedact, RedactionStrategy: StrategyMask}},
	})
	text := "mail bob@corp.com and ops@acme.com about project x, token secret-1234"
	spans := e.Scan(text)
	var kinds []string
	for _, s := range spans {
		kinds = append(kinds, s.EntityType+":"+s.Action)
	}
	got := strings.Join(kinds, " ")
	if got != "EMAIL_ADDRESS:redact KEYWORD:redact SECRET:block" {
		t.Fatalf("spans: %s", got)
	}
	if Verdict(spans) != ActionBlock {
		t.Errorf("verdict %s", Verdict(spans))
	}
	r := Redact(text, spans, []string{ModeRuntime}, map[string]int{})
	if r.Text != "mail [EMAIL_ADDRESS] and ops@acme.com about [KEYWORD:****], token secret-1234" {
		t.Errorf("redacted: %s", r.Text)
	}
	// Reversible numbering is shared across texts of a phase.
	rev := engine(t, Config{Patterns: []Pattern{{Pattern: `[a-z]+@[a-z]+\.com`, EntityType: "EMAIL", Action: ActionRedact, RedactionMode: ModeReversible}}})
	counter := map[string]int{}
	a := Redact("x a@b.com", rev.Scan("x a@b.com"), []string{ModeReversible}, counter)
	b := Redact("c@d.com", rev.Scan("c@d.com"), []string{ModeReversible}, counter)
	if a.Text != "x [EMAIL-1]" || b.Text != "[EMAIL-2]" || b.Reversible["[EMAIL-2]"] != "c@d.com" {
		t.Errorf("reversible: %q %q %v", a.Text, b.Text, b.Reversible)
	}
	h := engine(t, Config{Patterns: []Pattern{{Pattern: `abc`, EntityType: "X", Action: ActionRedact, RedactionStrategy: StrategyHash}}})
	if r := Redact("abc", h.Scan("abc"), []string{ModeRuntime}, map[string]int{}); !regexp.MustCompile(`^\[X:[0-9a-f]{16}\]$`).MatchString(r.Text) {
		t.Errorf("hash: %s", r.Text)
	}
}

func TestNormalizeRefuses(t *testing.T) {
	for name, c := range map[string]Config{
		"empty":       {},
		"lookahead":   {Patterns: []Pattern{{Pattern: `a(?=b)`}}},
		"both":        {Patterns: []Pattern{{Pattern: `a`, Prebuilt: "email"}}},
		"unknown":     {Patterns: []Pattern{{Prebuilt: "nope"}}},
		"bad action":  {Patterns: []Pattern{{Pattern: `a`, Action: "mask"}}},
		"bad flags":   {Patterns: []Pattern{{Pattern: `a`, Flags: "x"}}},
		"bad entity":  {Patterns: []Pattern{{Pattern: `a`, EntityType: "lower"}}},
		"bad keyword": {Keywords: []Keyword{{Keyword: " "}}},
	} {
		if err := c.Normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "lookahead" && !strings.Contains(err.Error(), "look-around") {
			t.Errorf("no hint: %v", err)
		}
	}
}
