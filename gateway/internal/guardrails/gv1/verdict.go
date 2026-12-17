package gv1

import (
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"
)

const (
	// MaxReason is the longest reason kept (it reaches the client).
	MaxReason = 200
	// MaxMetadata caps the verdict's metadata.
	MaxMetadata = 4 << 10
)

// Validate checks a verdict against the slots of the payload it answers,
// and trims the reason. A verdict that fails validation is treated as a
// guardrail error (the rule's fail_closed decides).
func (v *Verdict) Validate(slots map[string]Slot) error {
	if v.Version != Version {
		return fmt.Errorf("verdict version %q, want %q", v.Version, Version)
	}
	if !slices.Contains([]string{ActionAllow, ActionDetect, ActionRedact, ActionTransform, ActionBlock}, v.Action) {
		return fmt.Errorf("unknown action %q", v.Action)
	}
	if utf8.RuneCountInString(v.Reason) > MaxReason {
		v.Reason = string([]rune(v.Reason)[:MaxReason])
	}
	if len(v.Metadata) > MaxMetadata {
		return fmt.Errorf("metadata is larger than %d bytes", MaxMetadata)
	}
	for i := range v.Spans {
		s := &v.Spans[i]
		slot, ok := slots[s.Path]
		if !ok {
			return fmt.Errorf("span %d: unknown path %q", i, s.Path)
		}
		if slot.JSON {
			return fmt.Errorf("span %d: %q is a tool call; use a replacement", i, s.Path)
		}
		if s.Action == "" {
			s.Action = v.Action
		}
		if !slices.Contains([]string{ActionDetect, ActionRedact, ActionBlock}, s.Action) {
			return fmt.Errorf("span %d: action %q", i, s.Action)
		}
		if n := utf8.RuneCountInString(slot.Get()); s.Start < 0 || s.End > n || s.Start >= s.End {
			return fmt.Errorf("span %d: [%d,%d) outside 0..%d", i, s.Start, s.End, n)
		}
		if s.EntityType == "" {
			s.EntityType = "CUSTOM"
		}
	}
	seen := map[string]bool{}
	for i, r := range v.Replacements {
		slot, ok := slots[r.Path]
		if !ok {
			return fmt.Errorf("replacement %d: unknown path %q", i, r.Path)
		}
		if seen[r.Path] {
			return fmt.Errorf("replacement %d: %q replaced twice", i, r.Path)
		}
		seen[r.Path] = true
		if slot.JSON {
			var obj map[string]any
			if json.Unmarshal([]byte(r.Text), &obj) != nil {
				return fmt.Errorf("replacement %d: tool-call arguments must be a JSON object", i)
			}
		}
	}
	if len(v.Replacements) > 0 && v.Action != ActionTransform {
		return fmt.Errorf("replacements need action %q", ActionTransform)
	}
	return nil
}

// ByteOffset converts a code-point offset in s to a byte offset.
func ByteOffset(s string, cp int) int {
	if cp <= 0 {
		return 0
	}
	n := 0
	for i := range s {
		if n == cp {
			return i
		}
		n++
	}
	return len(s)
}
