package guardrails

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/maximhq/bifrost/core/schemas"
)

// Accessors for the text a guardrail inspects and may rewrite.

func strText(p **string) Text {
	return Text{Get: func() string {
		if *p == nil {
			return ""
		}
		return **p
	}, Set: func(s string) { *p = &s }}
}

// jsonTexts exposes the strings of a JSON document (tool-call arguments) as
// texts: values, object keys, and numbers long enough to be a card or
// account number. Patterns see them decoded (an escaped "\u002d" is a "-")
// and a redaction can't break the JSON: a changed leaf re-encodes the
// document. Text that isn't JSON is exposed as it is.
func jsonTexts(get func() string, set func(string)) []Text {
	raw := get()
	var root any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber() // large ids must survive re-encoding
	if strings.TrimSpace(raw) == "" || dec.Decode(&root) != nil || dec.More() {
		return []Text{{Get: get, Set: set}}
	}
	commit := func() {
		if b, err := json.Marshal(root); err == nil {
			set(string(b))
		}
	}
	var out []Text
	leaf := func(val string, put func(string)) {
		out = append(out, Text{Get: func() string { return val }, Set: func(x string) { val = x; put(x); commit() }})
	}
	var walk func(node any, put func(any))
	walk = func(node any, put func(any)) {
		switch n := node.(type) {
		case string:
			leaf(n, func(x string) { put(x) })
		case json.Number:
			if len(n) >= minNumber {
				leaf(string(n), func(x string) { put(x) })
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(n)) {
				key := k
				if strings.ContainsFunc(k, func(r rune) bool { return !unicode.IsLetter(r) && r != '_' }) {
					leaf(k, func(x string) {
						if _, taken := n[x]; taken {
							x += "_2"
						}
						v := n[key]
						delete(n, key)
						n[x], key = v, x
					})
				}
				walk(n[k], func(v any) { n[key] = v })
			}
		case []any:
			for i, v := range n {
				walk(v, func(v any) { n[i] = v })
			}
		}
	}
	walk(root, func(v any) { root = v })
	return out
}

// minNumber is the shortest JSON number scanned as text.
const minNumber = 9

// slotTexts turns mapped conversation slots into texts, in path order:
// JSON slots by their string leaves, system parts ("s…") marked.
func slotTexts(slots map[string]gv1.Slot) []Text {
	paths := slices.Collect(maps.Keys(slots))
	slices.SortFunc(paths, func(a, b string) int {
		// Shorter first, so p2 comes before p10.
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	})
	var out []Text
	for _, path := range paths {
		sl := slots[path]
		system := strings.HasPrefix(path, "s")
		if sl.JSON {
			for _, t := range jsonTexts(sl.Get, sl.Set) {
				t.System, t.Path, t.Leaf = system, path, true
				out = append(out, t)
			}
			continue
		}
		out = append(out, Text{Get: sl.Get, Set: sl.Set, System: system, Path: path})
	}
	return out
}

func blockTexts(b *schemas.ResponsesMessageContentBlock) []Text {
	var out []Text
	if b.Text != nil {
		out = append(out, strText(&b.Text))
	}
	if r := b.ResponsesOutputMessageContentRefusal; r != nil {
		out = append(out, Text{Get: func() string { return r.Refusal }, Set: func(s string) { r.Refusal = s }})
	}
	return out
}

// mcpArgs is the slot of a tool call's arguments; false when the request
// carries none.
func mcpArgs(req *schemas.BifrostMCPRequest) (gv1.Slot, bool) {
	if tc := req.ChatAssistantMessageToolCall; tc != nil {
		return gv1.Slot{JSON: true, Get: func() string { return tc.Function.Arguments }, Set: func(s string) { tc.Function.Arguments = s }}, true
	}
	if tm := req.ResponsesToolMessage; tm != nil && tm.Arguments != nil {
		return gv1.Slot{JSON: true, Get: func() string { return *tm.Arguments }, Set: func(s string) { tm.Arguments = &s }}, true
	}
	return gv1.Slot{}, false
}
