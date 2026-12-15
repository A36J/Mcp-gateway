// Package identity turns what an identity provider says about a person into
// gateway decisions: which role they get, whether they may sign in, and which
// teams, business units and access profiles their attributes map to.
//
// Everything in this file and in decide.go is pure: no database, no HTTP. The
// OIDC client and the stores call into it.
package identity

import (
	"fmt"
	"strconv"
	"strings"
)

// Attributes is a set of claims, keyed by dotted claim path (for example
// "groups" or "realm_access.roles"). Values are what JSON decoding produces:
// string, float64, bool, nil, []any or map[string]any.
type Attributes map[string]any

// Lookup reads a dotted path from a decoded token's claims. It first tries the
// whole path as one key, since some providers use dots inside claim names
// (e.g. URLs), then walks nested objects one segment at a time.
func Lookup(claims map[string]any, path string) (any, bool) {
	if claims == nil || path == "" {
		return nil, false
	}
	if v, ok := claims[path]; ok {
		return v, true
	}
	var cur any = claims
	for _, seg := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, ok := obj[seg]
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// Extract reads every path in paths from a decoded token. A path missing from
// the token is absent from the result, which is how attribute memory tells
// "left out" apart from "sent empty".
func Extract(claims map[string]any, paths []string) Attributes {
	out := Attributes{}
	for _, p := range paths {
		if v, ok := Lookup(claims, p); ok {
			out[p] = v
		}
	}
	return out
}

// MergeMemory applies the attribute-memory rule: a token that leaves an
// attribute out keeps the remembered value; a token that includes it, even
// as an empty value, replaces it. Only the paths the mapping rules read are
// remembered. Neither input is modified.
func MergeMemory(remembered, fromToken Attributes, paths []string) Attributes {
	out := Attributes{}
	for _, p := range paths {
		if v, ok := fromToken[p]; ok {
			out[p] = v
			continue
		}
		if v, ok := remembered[p]; ok {
			out[p] = v
		}
	}
	return out
}

// scalarString renders a scalar claim value for comparison. Objects and lists
// are not scalars.
func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case nil:
		return "", false
	default:
		return "", false
	}
}

// isEmpty reports whether a present attribute carries no value at all.
func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case []string:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// listValues returns the scalar members of a list claim.
func listValues(v any) ([]string, bool) {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := scalarString(item); ok {
				out = append(out, s)
			}
		}
		return out, true
	case []string:
		return t, true
	}
	return nil, false
}

// Operator says how a mapping rule compares an attribute with its value.
type Operator string

const (
	// OpEquals matches a scalar attribute equal to the value, or a list
	// attribute that has the value as a member.
	OpEquals Operator = "equals"
	// OpContains matches a list attribute that has the value as a member.
	OpContains Operator = "contains"
	// OpAny matches any value, but only when the attribute is present and not
	// empty. It is an ordinary rule, not a fallback.
	OpAny Operator = "any"
)

// Valid reports whether op is a known operator.
func (op Operator) Valid() bool {
	return op == OpEquals || op == OpContains || op == OpAny
}

// Matches compares one attribute value (as found, present=true) with a rule.
// Values are compared exactly, as claim values arrive from a signed token.
func Matches(op Operator, attr any, present bool, want string) (bool, error) {
	if !present {
		return false, nil
	}
	switch op {
	case OpAny:
		return !isEmpty(attr), nil
	case OpEquals:
		if s, ok := scalarString(attr); ok {
			return s == want, nil
		}
		if list, ok := listValues(attr); ok {
			for _, s := range list {
				if s == want {
					return true, nil
				}
			}
		}
		return false, nil
	case OpContains:
		list, ok := listValues(attr)
		if !ok {
			return false, nil
		}
		for _, s := range list {
			if s == want {
				return true, nil
			}
		}
		return false, nil
	}
	return false, fmt.Errorf("unknown operator %q", op)
}
