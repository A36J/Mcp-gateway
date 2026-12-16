package rbac

import (
	"errors"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestScopeWithin(t *testing.T) {
	cases := []struct {
		caller, target string
		want           bool
	}{
		{store.DACAll, store.DACAll, true},
		{store.DACAll, store.DACTeam, true},
		{store.DACTeam, store.DACTeam, true},
		{store.DACTeam, store.DACOwn, true},
		{store.DACTeam, store.DACAll, false},
		{store.DACTeam, store.DACBusinessUnit, false},
		{store.DACBusinessUnit, store.DACCustomer, false},
		{store.DACOwn, store.DACTeam, false},
		{store.DACOwn, store.DACOwn, true},
	}
	for _, c := range cases {
		if got := ScopeWithin(c.caller, c.target); got != c.want {
			t.Errorf("ScopeWithin(%s, %s) = %v, want %v", c.caller, c.target, got, c.want)
		}
	}
}

func caller(set Set, scope string) Caller {
	return Caller{Permissions: set, Scope: func(string) string { return scope }}
}

func TestCheckGrant(t *testing.T) {
	c := caller(Set{"Teams": {"View": true, "Update": true}}, store.DACTeam)

	if err := CheckGrant(c, Grant{Permissions: Set{"Teams": {"View": true}}, DAC: store.DACOwn}); err != nil {
		t.Fatalf("subset grant refused: %v", err)
	}

	err := CheckGrant(c, Grant{Permissions: Set{"Teams": {"Delete": true}, "RBAC": {"View": true}}, DAC: store.DACTeam})
	var esc *EscalationError
	if !errors.As(err, &esc) || len(esc.Missing) != 2 || esc.Missing[0] != "RBAC:View" {
		t.Fatalf("missing permissions not reported: %v", err)
	}

	err = CheckGrant(c, Grant{Permissions: Set{}, DAC: store.DACOwn, EntityDAC: map[string]string{"Logs": store.DACAll}})
	if !errors.As(err, &esc) || len(esc.WiderScope) != 1 || esc.WiderScope[0] != "Logs" {
		t.Fatalf("wider override not reported: %v", err)
	}

	err = CheckGrant(c, Grant{DAC: store.DACAll})
	if !errors.As(err, &esc) || len(esc.WiderScope) != len(store.Resources) {
		t.Fatalf("wider default scope not reported on every resource: %v", err)
	}

	if err := CheckGrant(Caller{Unrestricted: true}, Grant{Permissions: Set{"RBAC": {"Delete": true}}, DAC: store.DACAll}); err != nil {
		t.Fatalf("break-glass admin refused: %v", err)
	}
}

func TestCheckAssign(t *testing.T) {
	c := caller(Set{"Users": {"Update": true}}, store.DACAll)
	if err := CheckAssign(c, "u1", "u1", Grant{}); err == nil {
		t.Fatal("changing your own role was allowed")
	}
	if err := CheckAssign(c, "u1", "u2", Grant{Permissions: Set{"Users": {"Update": true}}}); err != nil {
		t.Fatalf("assigning a subset role refused: %v", err)
	}
	if err := CheckAssign(c, "u1", "u2", Grant{Permissions: Set{"RBAC": {"Update": true}}}); err == nil {
		t.Fatal("assigning a wider role was allowed")
	}
	if err := CheckAssign(Caller{Unrestricted: true}, "u1", "u1", Grant{}); err != nil {
		t.Fatalf("break-glass admin refused: %v", err)
	}
}

func TestCheckerOnSeededRoles(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	roles := map[string]store.Role{}
	var all []store.Role
	db.Find(&all)
	for _, r := range all {
		roles[r.Name] = r
	}
	ch := NewChecker(db)
	admin, viewer := roles["Admin"].ID, roles["Viewer"].ID
	if admin == 0 || viewer == 0 {
		t.Fatalf("seeded roles missing: %v", roles)
	}

	if !ch.Allowed(admin, Permission{"RBAC", "Update"}) {
		t.Error("Admin lacks RBAC:Update")
	}
	if ch.Allowed(viewer, Permission{"RBAC", "Update"}) || !ch.Allowed(viewer, Permission{"Logs", "View"}) {
		t.Error("Viewer permissions wrong")
	}
	if !ch.Allowed(viewer, Permission{Self, "View"}) || ch.Allowed(0, Permission{Self, "View"}) {
		t.Error("Self needs exactly a role")
	}
	if ch.Allowed(0, Permission{"Logs", "View"}) || ch.Allowed(9999, Permission{"Logs", "View"}) {
		t.Error("missing role granted access")
	}

	if got := ch.Scope(viewer, "Logs"); got != store.DACOwn {
		t.Errorf("Viewer scope %q", got)
	}
	if err := db.Create(&store.RoleDACOverride{RoleID: viewer, Resource: "Logs", DAC: store.DACTeam}).Error; err != nil {
		t.Fatal(err)
	}
	if got := ch.Scope(viewer, "Logs"); got != store.DACOwn {
		t.Errorf("cache not used: %q", got)
	}
	ch.Invalidate(viewer)
	if got := ch.Scope(viewer, "Logs"); got != store.DACTeam {
		t.Errorf("override not applied: %q", got)
	}
	if got := ch.Scope(viewer, "Users"); got != store.DACOwn {
		t.Errorf("override leaked to other resources: %q", got)
	}
	if got := ch.Scope(0, "Logs"); got != store.DACOwn {
		t.Errorf("no role scope %q", got)
	}
}
