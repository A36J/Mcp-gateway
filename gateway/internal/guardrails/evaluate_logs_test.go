package guardrails

import (
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
)

// A blocked text is still logged, without what a rule redacts.
func TestBlockedTextRedactedInLogs(t *testing.T) {
	redact := regex.Config{Patterns: []regex.Pattern{{Pattern: `secret-[0-9]+`, Action: regex.ActionRedact, RedactionMode: regex.ModeLogsOnly}}}
	set := &Set{Rules: []*CompiledRule{llmRule(t, 1, "input", blockSecret), llmRule(t, 2, "input", redact)}}
	oneRule := llmRule(t, 3, "input", blockSecret)
	oneRule.Profiles = append(oneRule.Profiles, llmRule(t, 4, "input", redact).Profiles...)
	for name, set := range map[string]*Set{"two rules": set, "one rule": {Rules: []*CompiledRule{oneRule}}} {
		v := "my secret-42"
		out := set.Evaluate(Request{Target: "llm", Phase: "input", Texts: []Text{ptext(&v)}})
		if !out.Blocked || out.Rewritten || v != "my secret-42" || out.Literal["secret-42"] == "" || len(out.Runtime) != 0 {
			t.Errorf("%s: %+v, text %q", name, out, v)
		}
	}
}
