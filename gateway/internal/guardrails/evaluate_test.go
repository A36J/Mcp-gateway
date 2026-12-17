package guardrails

import (
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func compiled(t *testing.T, row store.GuardrailRule, cfgs ...regex.Config) *CompiledRule {
	t.Helper()
	prg, err := CompileCEL(row.Target, row.CELExpression)
	if err != nil {
		t.Fatal(err)
	}
	cr := &CompiledRule{Row: row, Program: prg}
	for i, c := range cfgs {
		if err := c.Normalize(); err != nil {
			t.Fatal(err)
		}
		e, err := regex.Compile(c)
		if err != nil {
			t.Fatal(err)
		}
		cr.Profiles = append(cr.Profiles, &CompiledProfile{ID: uint(i + 1), Name: "p" + string(rune('a'+i)), Enabled: true, Sampling: 100, Engine: e})
	}
	return cr
}

func texts(s ...string) ([]Text, []string) {
	vals := append([]string(nil), s...)
	var out []Text
	for i := range vals {
		i := i
		out = append(out, Text{Get: func() string { return vals[i] }, Set: func(v string) { vals[i] = v }})
	}
	return out, vals
}

func TestEvaluate(t *testing.T) {
	pii := regex.Config{Patterns: []regex.Pattern{
		{Prebuilt: "email", Action: regex.ActionRedact},
		{Prebuilt: "us_ssn", Action: regex.ActionRedact, RedactionMode: regex.ModeReversible},
		{Pattern: `secret-[0-9]+`, Description: "Secret token", Action: regex.ActionBlock},
	}}
	set := &Set{Rules: []*CompiledRule{
		compiled(t, store.GuardrailRule{ID: 1, Name: "pii", Target: "llm", ApplyTo: "both", SamplingRate: 100, CELExpression: "model.startsWith('gpt')", OutputMode: "enforce"}, pii),
		compiled(t, store.GuardrailRule{ID: 2, Name: "watch", Target: "llm", ApplyTo: "output", SamplingRate: 100, CELExpression: "true", OutputMode: "monitor"},
			regex.Config{Keywords: []regex.Keyword{{Keyword: "forbidden", Action: regex.ActionBlock}}}),
	}}

	// Input: redaction rewrites the payload, reversible numbering, logs mapping.
	ts, vals := texts("mail bob@corp.com ssn 123-45-6789", "and jo@x.io")
	o := set.Evaluate(Request{Target: "llm", Phase: PhaseInput, Vars: map[string]any{"model": "gpt-4o"}, Texts: ts})
	if o.Blocked || !o.Rewritten || vals[0] != "mail [EMAIL] ssn [US_SSN-1]" || vals[1] != "and [EMAIL]" {
		t.Fatalf("input: %+v %q", o, vals)
	}
	if o.Reversible["[US_SSN-1]"] != "123-45-6789" || o.Literal["bob@corp.com"] != "[EMAIL]" {
		t.Errorf("mappings: %v %v", o.Reversible, o.Literal)
	}
	// A rule whose CEL doesn't match does nothing.
	ts, vals = texts("bob@corp.com")
	if o := set.Evaluate(Request{Target: "llm", Phase: PhaseInput, Vars: map[string]any{"model": "claude"}, Texts: ts}); o.Rewritten || len(o.Detections) != 0 || vals[0] != "bob@corp.com" {
		t.Errorf("unmatched rule acted: %+v", o)
	}
	// Block: message names the profile and the pattern, never the text.
	ts, _ = texts("token secret-42 ok")
	o = set.Evaluate(Request{Target: "llm", Phase: PhaseInput, Vars: map[string]any{"model": "gpt-4o"}, Texts: ts})
	if !o.Blocked || !strings.Contains(o.Message, `"pa": Secret token`) || strings.Contains(o.Message, "secret-42") || len(o.Interventions) != 1 {
		t.Errorf("block: %+v", o)
	}
	// Monitor: detection recorded, not enforced, output untouched.
	ts, vals = texts("this is forbidden")
	o = set.Evaluate(Request{Target: "llm", Phase: PhaseOutput, Vars: map[string]any{"model": "claude"}, Texts: ts})
	if o.Blocked || len(o.Detections) != 1 || *o.Detections[0].Enforced || vals[0] != "this is forbidden" {
		t.Errorf("monitor: %+v", o)
	}
	// Sampling 0 never runs.
	set.Rules[0].Row.SamplingRate = 0
	ts, _ = texts("secret-1")
	if o := set.Evaluate(Request{Target: "llm", Phase: PhaseInput, Vars: map[string]any{"model": "gpt-4o"}, Texts: ts, Rand: func() int { return 0 }}); o.Blocked {
		t.Error("a 0% rule ran")
	}
	if b, r := set.CanAct("llm", PhaseOutput); !b || !r {
		t.Errorf("CanAct output: %v %v", b, r)
	}
}
