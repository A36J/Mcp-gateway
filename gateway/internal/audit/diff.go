package audit

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"
)

// FieldChange is one differing field; secrets carry no values.
type FieldChange struct {
	Path     string `json:"path"`
	Old      any    `json:"old,omitempty"`
	New      any    `json:"new,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// ChangeSet is the before/after diff of a target.
type ChangeSet struct {
	Fields    []FieldChange `json:"fields"`
	Truncated bool          `json:"truncated,omitempty"`
}

const (
	maxFields = 200
	maxBytes  = 16 * 1024
)

var secretNames = map[string]bool{
	"value": true, "key": true, "secret": true, "token": true, "password": true, "api_key": true,
	"client_secret": true, "private_key": true, "authorization": true, "cookie": true,
	"credential": true, "credentials": true,
}

// isSecret matches field names that look like secrets (01 §8.2).
func isSecret(name string) bool {
	n := snakeName(name)
	if secretNames[n] {
		return true
	}
	for _, suf := range []string{"_key", "_secret", "_token", "_password"} {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	return false
}

// snakeName folds camelCase and hyphens to snake_case: apiKey, X-Api-Key
// and api_key read alike.
func snakeName(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case r == '-' || r == ' ':
			b.WriteByte('_')
		case r >= 'A' && r <= 'Z':
			if i > 0 && name[i-1] >= 'a' && name[i-1] <= 'z' {
				b.WriteByte('_')
			}
			b.WriteRune(r + 'a' - 'A')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isBookkeeping drops fields that change on every write and say nothing.
// Named fields only: a setting that happens to end in _count is kept.
func isBookkeeping(name string) bool {
	switch snakeName(name) {
	case "created_at", "updated_at", "config_hash", "last_used_at", "last_seen_at", "version",
		"usage_count", "request_count", "token_count", "row_hash", "prev_hash":
		return true
	}
	return false
}

// Diff compares two JSON snapshots (either may be nil).
func Diff(before, after json.RawMessage) ChangeSet {
	b, a := map[string]any{}, map[string]any{}
	flatten("", decode(before), b)
	flatten("", decode(after), a)
	paths := map[string]bool{}
	for p := range b {
		paths[p] = true
	}
	for p := range a {
		paths[p] = true
	}
	keys := make([]string, 0, len(paths))
	for p := range paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	cs := ChangeSet{Fields: []FieldChange{}}
	size := 0
	for _, p := range keys {
		ov, oOK := b[p]
		nv, nOK := a[p]
		if oOK && nOK && reflect.DeepEqual(ov, nv) {
			continue
		}
		leaf := p
		if i := strings.LastIndexAny(p, ".]"); i >= 0 {
			leaf = strings.TrimLeft(p[i+1:], ".")
		}
		if isBookkeeping(leaf) || (leaf == "id" && strings.Contains(p, ".")) {
			continue
		}
		fc := FieldChange{Path: p}
		if isSecret(leaf) || secretInPath(p) {
			fc.Redacted = true
		} else {
			fc.Old, fc.New = maskURL(ov), maskURL(nv)
		}
		enc, _ := json.Marshal(fc)
		if len(cs.Fields) >= maxFields || size+len(enc) > maxBytes {
			cs.Truncated = true
			break
		}
		size += len(enc)
		cs.Fields = append(cs.Fields, fc)
	}
	return cs
}

func secretInPath(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '.' || r == '[' || r == ']' }) {
		if isSecret(seg) {
			return true
		}
	}
	return false
}

func decode(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

func flatten(prefix string, v any, out map[string]any) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flatten(p, x, out)
		}
	case []any:
		if len(t) == 0 && prefix != "" {
			out[prefix] = []any{}
		}
		for i, x := range t {
			flatten(fmt.Sprintf("%s[%d]", prefix, i), x, out)
		}
	case nil:
		if prefix != "" {
			out[prefix] = nil
		}
	default:
		if prefix != "" {
			out[prefix] = t
		}
	}
}

// maskURL hides credentials and query values in URL-looking strings.
func maskURL(v any) any {
	s, ok := v.(string)
	if !ok || !strings.Contains(s, "://") {
		return v
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return v
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q.Set(k, "***")
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
