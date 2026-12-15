package identity

import (
	"sort"
	"strings"
)

// RuleKind is what a mapping rule grants.
type RuleKind string

const (
	KindRole          RuleKind = "role"
	KindTeam          RuleKind = "team"
	KindBusinessUnit  RuleKind = "business_unit"
	KindAccessProfile RuleKind = "access_profile"
)

// MappingRule is one row of gw_idp_mapping_rules: when Attribute compares to
// Value under Operator, grant Target. Position orders the rules; it breaks
// role ties and drives the "order" strategy.
type MappingRule struct {
	ID        string
	Kind      RuleKind
	Position  int
	Attribute string
	Operator  Operator
	Value     string
	// Target is a role name, team name, business unit name or access
	// profile name, depending on Kind.
	Target string
}

// RoleResolution picks one role when several role rules match.
type RoleResolution string

const (
	// ResolveHighestPermissionCount picks the matching role with the most
	// permissions; ties go to the rule earlier in the list. The default.
	ResolveHighestPermissionCount RoleResolution = "highest_permission_count"
	// ResolveOrder picks the first matching rule in list order.
	ResolveOrder RoleResolution = "order"
)

// Role is what the decision needs to know about a role that exists.
type Role struct {
	ID              uint
	Name            string
	PermissionCount int
}

// Roles looks a role up by name, ignoring case.
type Roles map[string]Role

// NewRoles indexes roles by lower-cased name.
func NewRoles(list ...Role) Roles {
	r := Roles{}
	for _, role := range list {
		r[strings.ToLower(role.Name)] = role
	}
	return r
}

func (r Roles) get(name string) (Role, bool) {
	role, ok := r[strings.ToLower(name)]
	return role, ok
}

// Input is everything a sign-in decision depends on.
type Input struct {
	Rules      []MappingRule
	Resolution RoleResolution
	Roles      Roles
	// RoleClaim is the claim read when there are no role rules: its value
	// (or values) are matched to role names, ignoring case. Empty disables
	// the fallback.
	RoleClaim string
	// Remembered is the attribute memory from earlier sign-ins.
	Remembered Attributes
	// Token holds the attributes this token carries, from Extract. A path
	// missing here was left out of the token.
	Token Attributes
	// CurrentRoleID is the user's role before this sign-in (0 if none).
	CurrentRoleID uint
}

// Outcome of a sign-in decision.
type Outcome string

const (
	Allowed Outcome = "allowed"
	Refused Outcome = "refused"
)

// RoleChange says what happens to the user's stored role.
type RoleChange string

const (
	RoleKept    RoleChange = "kept"
	RoleSet     RoleChange = "set"
	RoleRemoved RoleChange = "removed"
)

// Refusal reasons, stable strings for notifications and audit.
const (
	ReasonNoRoleAttribute = "no_role_attribute"  // nothing the role rules read is in the token or memory
	ReasonNoMatchingRole  = "no_matching_role"   // a role attribute is present but matches no rule
	ReasonUnknownRole     = "unknown_role"       // a rule matched but names a role that doesn't exist
	ReasonNoRole          = "no_role"            // no rules, no usable role claim, and no current role
)

// Decision is the result of applying the mapping rules to one sign-in.
type Decision struct {
	Outcome    Outcome
	Reason     string // set when Outcome is Refused
	RoleChange RoleChange
	RoleID     uint   // the role the user holds after this sign-in (0 when removed or none)
	// ApplyToken is false when nothing about the user may change: the token
	// is not applied, memory is not updated and memberships stay as they are.
	ApplyToken bool
	// Memory is the merged attribute memory to store (when ApplyToken).
	Memory Attributes
	// Teams, BusinessUnits and AccessProfiles are the targets of every
	// matching rule of that kind, de-duplicated and sorted. They are applied
	// whenever ApplyToken is true, even on a refusal that removes the role.
	Teams          []string
	BusinessUnits  []string
	AccessProfiles []string
}

// RulePaths returns every attribute path the rules read, plus the role claim.
// These are the paths extracted from tokens and kept in attribute memory.
func RulePaths(rules []MappingRule, roleClaim string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, r := range rules {
		add(r.Attribute)
	}
	add(roleClaim)
	sort.Strings(out)
	return out
}

// Decide applies the mapping rules to a sign-in. It implements the refusal
// table in notes/research/01-upstream-enterprise-spec.md §3.2: there is no
// default role, a refused sign-in never deletes anyone, and a token that
// carries none of the attributes the role rules read changes nothing.
func Decide(in Input) Decision {
	paths := RulePaths(in.Rules, in.RoleClaim)
	memory := MergeMemory(in.Remembered, in.Token, paths)

	var roleRules []MappingRule
	for _, r := range in.Rules {
		if r.Kind == KindRole {
			roleRules = append(roleRules, r)
		}
	}
	sort.SliceStable(roleRules, func(i, j int) bool { return roleRules[i].Position < roleRules[j].Position })

	d := Decision{ApplyToken: true, Memory: memory}
	d.Teams, d.BusinessUnits, d.AccessProfiles = grants(in.Rules, memory)

	if len(roleRules) == 0 {
		return decideFromRoleClaim(in, memory, d)
	}

	// Does the token or memory carry anything the role rules read?
	anyPresent := false
	for _, r := range roleRules {
		if _, ok := memory[r.Attribute]; ok {
			anyPresent = true
			break
		}
	}
	if !anyPresent {
		return Decision{
			Outcome:    Refused,
			Reason:     ReasonNoRoleAttribute,
			RoleChange: RoleKept,
			RoleID:     in.CurrentRoleID,
			ApplyToken: false,
		}
	}

	var matched []MappingRule
	for _, r := range roleRules {
		v, present := memory[r.Attribute]
		if ok, _ := Matches(r.Operator, v, present, r.Value); ok {
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		d.Outcome, d.Reason, d.RoleChange, d.RoleID = Refused, ReasonNoMatchingRole, RoleRemoved, 0
		return d
	}

	pick := matched[0]
	if in.Resolution != ResolveOrder {
		best := -1
		for _, r := range matched {
			role, ok := in.Roles.get(r.Target)
			count := -1
			if ok {
				count = role.PermissionCount
			}
			if count > best { // strictly greater: ties keep the earlier rule
				best, pick = count, r
			}
		}
	}
	role, ok := in.Roles.get(pick.Target)
	if !ok {
		d.Outcome, d.Reason, d.RoleChange, d.RoleID = Refused, ReasonUnknownRole, RoleRemoved, 0
		return d
	}
	d.Outcome, d.RoleChange, d.RoleID = Allowed, RoleSet, role.ID
	return d
}

// decideFromRoleClaim handles a provider with no role rules: the role claim's
// value is matched to a role of the same name, ignoring case.
func decideFromRoleClaim(in Input, memory Attributes, d Decision) Decision {
	var raw any
	present := false
	if in.RoleClaim != "" {
		raw, present = memory[in.RoleClaim]
	}
	if !present || isEmpty(raw) {
		if in.CurrentRoleID != 0 {
			d.Outcome, d.RoleChange, d.RoleID = Allowed, RoleKept, in.CurrentRoleID
			return d
		}
		return Decision{Outcome: Refused, Reason: ReasonNoRole, RoleChange: RoleKept, ApplyToken: false}
	}
	var candidates []string
	if s, ok := scalarString(raw); ok {
		candidates = []string{s}
	} else if list, ok := listValues(raw); ok {
		candidates = list
	}
	var best *Role
	for _, name := range candidates {
		role, ok := in.Roles.get(name)
		if !ok {
			continue
		}
		if best == nil || (in.Resolution != ResolveOrder && role.PermissionCount > best.PermissionCount) {
			r := role
			best = &r
		}
	}
	if best == nil {
		d.Outcome, d.Reason, d.RoleChange, d.RoleID = Refused, ReasonNoMatchingRole, RoleRemoved, 0
		return d
	}
	d.Outcome, d.RoleChange, d.RoleID = Allowed, RoleSet, best.ID
	return d
}

// grants collects the targets of every matching team, business unit and
// access profile rule. All matching rules apply.
func grants(rules []MappingRule, memory Attributes) (teams, bus, profiles []string) {
	sets := map[RuleKind]map[string]bool{KindTeam: {}, KindBusinessUnit: {}, KindAccessProfile: {}}
	for _, r := range rules {
		set, ok := sets[r.Kind]
		if !ok {
			continue
		}
		v, present := memory[r.Attribute]
		if m, _ := Matches(r.Operator, v, present, r.Value); m {
			set[r.Target] = true
		}
	}
	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	return keys(sets[KindTeam]), keys(sets[KindBusinessUnit]), keys(sets[KindAccessProfile])
}
