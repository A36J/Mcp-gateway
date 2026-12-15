package identity

import (
	"reflect"
	"testing"
)

var testRoles = NewRoles(
	Role{ID: 1, Name: "Admin", PermissionCount: 42},
	Role{ID: 2, Name: "Developer", PermissionCount: 27},
	Role{ID: 3, Name: "Viewer", PermissionCount: 14},
)

func roleRule(pos int, attr string, op Operator, value, role string) MappingRule {
	return MappingRule{Kind: KindRole, Position: pos, Attribute: attr, Operator: op, Value: value, Target: role}
}

func TestLookup(t *testing.T) {
	claims := map[string]any{
		"groups":            []any{"eng", "sre"},
		"realm_access":      map[string]any{"roles": []any{"gw-admin"}},
		"https://x.io/dept": "Platform",
	}
	if v, ok := Lookup(claims, "realm_access.roles"); !ok || !reflect.DeepEqual(v, []any{"gw-admin"}) {
		t.Fatalf("nested lookup = %v, %v", v, ok)
	}
	if v, ok := Lookup(claims, "https://x.io/dept"); !ok || v != "Platform" {
		t.Fatalf("dotted key lookup = %v, %v", v, ok)
	}
	if _, ok := Lookup(claims, "realm_access.missing"); ok {
		t.Fatal("missing path found")
	}
}

func TestMergeMemory(t *testing.T) {
	paths := []string{"department", "groups"}
	remembered := Attributes{"department": "Platform", "groups": []any{"eng"}}
	// Slim refresh token: groups left out (kept), department sent empty (replaces).
	got := MergeMemory(remembered, Attributes{"department": ""}, paths)
	want := Attributes{"department": "", "groups": []any{"eng"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merge = %v, want %v", got, want)
	}
}

func TestMatches(t *testing.T) {
	cases := []struct {
		op      Operator
		attr    any
		present bool
		want    string
		match   bool
	}{
		{OpEquals, "Engineering", true, "Engineering", true},
		{OpEquals, "engineering", true, "Engineering", false}, // exact
		{OpEquals, []any{"a", "b"}, true, "b", true},           // list membership
		{OpContains, "b", true, "b", false},                    // contains needs a list
		{OpContains, []any{"a", "b"}, true, "b", true},
		{OpAny, "x", true, "", true},
		{OpAny, "", true, "", false}, // present but empty
		{OpAny, []any{}, true, "", false},
		{OpAny, nil, false, "", false}, // absent
		{OpEquals, float64(3), true, "3", true},
		{OpEquals, true, true, "true", true},
	}
	for i, c := range cases {
		got, err := Matches(c.op, c.attr, c.present, c.want)
		if err != nil || got != c.match {
			t.Errorf("case %d: Matches(%s, %v, %q) = %v, %v; want %v", i, c.op, c.attr, c.want, got, err, c.match)
		}
	}
}

// The refusal table, notes/research/01-upstream-enterprise-spec.md §3.2.
func TestDecideRefusalTable(t *testing.T) {
	rules := []MappingRule{
		roleRule(0, "groups", OpEquals, "gw-viewers", "Viewer"),
		roleRule(1, "groups", OpEquals, "gw-admins", "Admin"),
		roleRule(2, "groups", OpEquals, "ghost", "NoSuchRole"),
	}

	t.Run("matching role attribute sets the role", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles, CurrentRoleID: 3,
			Token: Attributes{"groups": []any{"gw-admins"}}})
		if d.Outcome != Allowed || d.RoleChange != RoleSet || d.RoleID != 1 || !d.ApplyToken {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("no role attribute anywhere refuses and keeps everything", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles, CurrentRoleID: 2,
			Token: Attributes{"email": "a@b.c"}})
		if d.Outcome != Refused || d.Reason != ReasonNoRoleAttribute || d.RoleChange != RoleKept || d.RoleID != 2 || d.ApplyToken {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("remembered attribute is used when the token leaves it out", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles,
			Remembered: Attributes{"groups": []any{"gw-viewers"}}, Token: Attributes{}})
		if d.Outcome != Allowed || d.RoleID != 3 {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("present attribute matching no rule refuses and removes the role", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles, CurrentRoleID: 1,
			Token: Attributes{"groups": []any{"sales"}}})
		if d.Outcome != Refused || d.Reason != ReasonNoMatchingRole || d.RoleChange != RoleRemoved || d.RoleID != 0 || !d.ApplyToken {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("empty attribute sent deliberately removes the role", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles, CurrentRoleID: 1,
			Remembered: Attributes{"groups": []any{"gw-admins"}}, Token: Attributes{"groups": []any{}}})
		if d.Outcome != Refused || d.RoleChange != RoleRemoved {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("rule naming a role that does not exist refuses and removes", func(t *testing.T) {
		d := Decide(Input{Rules: rules, Roles: testRoles, CurrentRoleID: 2,
			Token: Attributes{"groups": []any{"ghost"}}})
		if d.Outcome != Refused || d.Reason != ReasonUnknownRole || d.RoleChange != RoleRemoved {
			t.Fatalf("got %+v", d)
		}
	})
}

func TestDecideResolution(t *testing.T) {
	rules := []MappingRule{
		roleRule(0, "groups", OpEquals, "eng", "Viewer"),
		roleRule(1, "groups", OpEquals, "admins", "Admin"),
	}
	tok := Attributes{"groups": []any{"eng", "admins"}}
	if d := Decide(Input{Rules: rules, Roles: testRoles, Token: tok}); d.RoleID != 1 {
		t.Fatalf("highest permission count: got %d", d.RoleID)
	}
	if d := Decide(Input{Rules: rules, Roles: testRoles, Token: tok, Resolution: ResolveOrder}); d.RoleID != 3 {
		t.Fatalf("order: got %d", d.RoleID)
	}
	// Tie on permission count goes to the earlier rule.
	tied := NewRoles(Role{ID: 10, Name: "A", PermissionCount: 5}, Role{ID: 11, Name: "B", PermissionCount: 5})
	r2 := []MappingRule{roleRule(0, "g", OpAny, "", "B"), roleRule(1, "g", OpAny, "", "A")}
	if d := Decide(Input{Rules: r2, Roles: tied, Token: Attributes{"g": "x"}}); d.RoleID != 11 {
		t.Fatalf("tie: got %d", d.RoleID)
	}
}

func TestDecideWithoutRoleRules(t *testing.T) {
	in := Input{Roles: testRoles, RoleClaim: "realm_access.roles"}

	in.Token = Attributes{"realm_access.roles": []any{"offline_access", "developer"}}
	if d := Decide(in); d.Outcome != Allowed || d.RoleID != 2 {
		t.Fatalf("claim matched by name (case-insensitive): %+v", d)
	}

	in.Token, in.CurrentRoleID = Attributes{}, 3
	if d := Decide(in); d.Outcome != Allowed || d.RoleChange != RoleKept || d.RoleID != 3 {
		t.Fatalf("no claim, existing role kept: %+v", d)
	}

	in.CurrentRoleID = 0
	if d := Decide(in); d.Outcome != Refused || d.Reason != ReasonNoRole {
		t.Fatalf("no claim, no role: %+v", d)
	}

	in.Token = Attributes{"realm_access.roles": []any{"offline_access"}}
	if d := Decide(in); d.Outcome != Refused || d.Reason != ReasonNoMatchingRole || d.RoleChange != RoleRemoved {
		t.Fatalf("claim matches no role: %+v", d)
	}
}

func TestDecideGrants(t *testing.T) {
	rules := []MappingRule{
		roleRule(0, "groups", OpAny, "", "Viewer"),
		{Kind: KindTeam, Attribute: "groups", Operator: OpEquals, Value: "platform", Target: "Platform"},
		{Kind: KindTeam, Attribute: "groups", Operator: OpEquals, Value: "data", Target: "Data"},
		{Kind: KindTeam, Attribute: "groups", Operator: OpEquals, Value: "sre", Target: "Platform"},
		{Kind: KindBusinessUnit, Attribute: "region", Operator: OpEquals, Value: "emea", Target: "EMEA"},
		{Kind: KindAccessProfile, Attribute: "department", Operator: OpEquals, Value: "Eng", Target: "Engineering"},
	}
	d := Decide(Input{Rules: rules, Roles: testRoles, Token: Attributes{
		"groups": []any{"platform", "sre", "data"}, "region": "emea", "department": "Eng"}})
	if !reflect.DeepEqual(d.Teams, []string{"Data", "Platform"}) ||
		!reflect.DeepEqual(d.BusinessUnits, []string{"EMEA"}) ||
		!reflect.DeepEqual(d.AccessProfiles, []string{"Engineering"}) {
		t.Fatalf("grants: %+v", d)
	}

	// A refusal that removes the role still applies memberships from the token.
	strict := append([]MappingRule{}, rules[1:]...)
	strict = append(strict, roleRule(0, "groups", OpEquals, "gw-admins", "Admin"))
	d = Decide(Input{Rules: strict, Roles: testRoles, Token: Attributes{"groups": []any{"platform"}}})
	if d.Outcome != Refused || d.RoleChange != RoleRemoved || !reflect.DeepEqual(d.Teams, []string{"Platform"}) {
		t.Fatalf("refused but memberships applied: %+v", d)
	}
}
