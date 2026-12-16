package rbac

import (
	"fmt"
	"sort"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// The privilege-escalation guard (G-6, decision 12): a caller can't create
// or edit a role that grants a permission the caller doesn't hold, or a
// data scope wider than the caller's own for that resource; and can't assign
// such a role to anyone, or change their own role. Upstream has no such
// guard; the gateway keeps it on purpose.

// Grant describes what a role would grant.
type Grant struct {
	Permissions Set
	// DAC is the default scope; EntityDAC the per-resource overrides.
	DAC       string
	EntityDAC map[string]string
}

// Caller is who is making the change.
type Caller struct {
	Unrestricted bool // the break-glass admin
	Permissions  Set
	// Scope returns the caller's scope for a resource.
	Scope func(resource string) string
}

// EscalationError says what a change would grant beyond the caller.
type EscalationError struct {
	Missing    []string // permissions the caller lacks, "Resource:Operation"
	WiderScope []string // resources whose scope would be wider than the caller's
}

func (e *EscalationError) Error() string {
	return fmt.Sprintf("privilege escalation: permissions %v, wider data scope on %v", e.Missing, e.WiderScope)
}

// ScopeWithin reports whether target is no wider than caller. all-data is
// the widest and own-data the narrowest; the three group scopes (team,
// business unit, customer) are not comparable, so a different one counts as
// wider.
func ScopeWithin(caller, target string) bool {
	return target == caller || target == store.DACOwn || caller == store.DACAll
}

// CheckGrant returns an *EscalationError if g grants anything beyond the
// caller, or nil.
func CheckGrant(c Caller, g Grant) error {
	if c.Unrestricted {
		return nil
	}
	e := &EscalationError{}
	for res, ops := range g.Permissions {
		for op, granted := range ops {
			if granted && !c.Permissions.Has(res, op) {
				e.Missing = append(e.Missing, res+":"+op)
			}
		}
	}
	// The default scope applies to every resource without an override.
	for _, res := range store.Resources {
		target := g.DAC
		if s, ok := g.EntityDAC[res]; ok {
			target = s
		}
		if target != "" && !ScopeWithin(c.Scope(res), target) {
			e.WiderScope = append(e.WiderScope, res)
		}
	}
	if len(e.Missing) == 0 && len(e.WiderScope) == 0 {
		return nil
	}
	sort.Strings(e.Missing)
	sort.Strings(e.WiderScope)
	return e
}

// CheckAssign returns an error if the caller may not give targetUser the
// role g describes.
func CheckAssign(c Caller, callerUserID, targetUserID string, g Grant) error {
	if !c.Unrestricted && callerUserID == targetUserID {
		return &EscalationError{Missing: []string{"cannot change your own role"}}
	}
	return CheckGrant(c, g)
}
