package gwauth

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
)

// userWithKey creates a user holding roleID (0 for none) and returns its id
// and an API key for it.
func (e *env) userWithKey(t *testing.T, roleID uint) (string, map[string]string) {
	t.Helper()
	u := store.User{ID: uuid.NewString(), Email: uuid.NewString() + "@x.io", Status: "active"}
	if roleID != 0 {
		u.RoleID = &roleID
	}
	if err := e.acc.DB.Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	raw, _, err := e.acc.CreateAPIKey(context.Background(), u.ID, "k", nil)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID, bearer(raw)
}

func (e *env) permID(t *testing.T, res, op string) int {
	t.Helper()
	var p store.Permission
	if err := e.acc.DB.First(&p, "resource = ? AND operation = ?", res, op).Error; err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// customRole makes a role with the given permissions and scope directly.
func (e *env) customRole(t *testing.T, name, dac string, perms ...[2]string) uint {
	t.Helper()
	r := store.Role{Name: name, DAC: dac}
	if err := e.acc.DB.Create(&r).Error; err != nil {
		t.Fatal(err)
	}
	for _, p := range perms {
		e.acc.DB.Create(&store.RolePermission{RoleID: r.ID, PermissionID: e.permID(t, p[0], p[1])})
	}
	return r.ID
}

func status(t *testing.T, e *env, method, uri string, h map[string]string, body string) (int, string) {
	t.Helper()
	ctx := e.do(method, uri, h, nil, body)
	return ctx.Response.StatusCode(), string(ctx.Response.Body())
}

func TestRoleAPIAndEscalationGuard(t *testing.T) {
	e := newEnv(t)
	_, admin := e.userWithKey(t, e.adminID)

	// A role manager: all RBAC operations and user updates, team scope,
	// and only Logs:View besides.
	mgrRole := e.customRole(t, "rbac.manager", store.DACTeam,
		[2]string{"RBAC", "View"}, [2]string{"RBAC", "Create"}, [2]string{"RBAC", "Update"}, [2]string{"RBAC", "Delete"},
		[2]string{"Users", "View"}, [2]string{"Users", "Update"}, [2]string{"Logs", "View"})
	mgrID, mgr := e.userWithKey(t, mgrRole)

	// Names follow upstream's rule.
	if c, _ := status(t, e, "POST", "/api/governance/rbac/roles", mgr, `{"name":"Bad Name"}`); c != 400 {
		t.Errorf("bad name: %d", c)
	}
	// All-data is wider than the manager's team-data: refused.
	c, body := status(t, e, "POST", "/api/governance/rbac/roles", mgr, `{"name":"helper","dac":"all-data"}`)
	if c != 403 || !strings.Contains(body, "privilege_escalation") || !strings.Contains(body, "wider_scope") {
		t.Fatalf("all-data role by a team-scoped manager: %d %s", c, body)
	}
	c, body = status(t, e, "POST", "/api/governance/rbac/roles", mgr, `{"name":"helper","dac":"team-data","description":"d"}`)
	if c != 200 {
		t.Fatalf("create: %d %s", c, body)
	}
	var created struct{ Role roleView }
	_ = json.Unmarshal([]byte(body), &created)
	helper := created.Role.ID
	if helper == 0 || created.Role.DAC != store.DACTeam || created.Role.CreatedByUserID == nil || *created.Role.CreatedByUserID != mgrID {
		t.Fatalf("created role: %+v", created.Role)
	}
	if c, _ := status(t, e, "POST", "/api/governance/rbac/roles", mgr, `{"name":"helper","dac":"team-data"}`); c != 409 {
		t.Errorf("duplicate name: %d", c)
	}
	// A per-resource override wider than the manager: refused.
	if c, _ := status(t, e, "PUT", fmt.Sprintf("/api/governance/rbac/roles/%d", helper), mgr, `{"entity_dac":{"Logs":"all-data"}}`); c != 403 {
		t.Errorf("wider override: %d", c)
	}

	perms := fmt.Sprintf("/api/governance/rbac/roles/%d/permissions", helper)
	if c, body := status(t, e, "PUT", perms, mgr, fmt.Sprintf(`{"permission_ids":[%d]}`, e.permID(t, "Logs", "View"))); c != 200 {
		t.Fatalf("grant held permission: %d %s", c, body)
	}
	c, body = status(t, e, "PUT", perms, mgr, fmt.Sprintf(`{"permission_ids":[%d]}`, e.permID(t, "ModelProvider", "Delete")))
	if c != 403 || !strings.Contains(body, "ModelProvider:Delete") {
		t.Fatalf("grant unheld permission: %d %s", c, body)
	}
	if c, body := status(t, e, "GET", perms, mgr, ""); c != 200 || !strings.Contains(body, `"resource":"Logs"`) {
		t.Errorf("read permissions: %d %s", c, body)
	}

	// Roles above the manager can't be touched, not even their description.
	if c, _ := status(t, e, "PUT", fmt.Sprintf("/api/governance/rbac/roles/%d", e.adminID), mgr, `{"description":"x"}`); c != 403 {
		t.Errorf("edit Admin role: %d", c)
	}
	if c, _ := status(t, e, "PUT", fmt.Sprintf("/api/governance/rbac/roles/%d/permissions", e.adminID), mgr, `{"permission_ids":[]}`); c != 403 {
		t.Errorf("strip Admin role: %d", c)
	}

	// Assigning works on users within the manager's data (team-data: their
	// team). A role-less teammate can get the helper role...
	newcomer, _ := e.userWithKey(t, 0)
	outsider, _ := e.userWithKey(t, 0)
	viewerUser, _ := e.userWithKey(t, e.viewerID)
	for _, u := range []string{mgrID, newcomer, viewerUser} {
		e.acc.DB.Create(&store.TeamMember{TeamID: "tm", UserID: u, Source: "manual"})
	}
	e.h.DAC.Bump() // direct writes skip the store callbacks that do this in production
	if c, _ := status(t, e, "PUT", "/api/governance/users/"+outsider+"/role", mgr, fmt.Sprintf(`{"role_id":%d}`, helper)); c != 404 {
		t.Errorf("assign to a user outside the manager's data: %d", c)
	}
	if c, body := status(t, e, "PUT", "/api/governance/users/"+newcomer+"/role", mgr, fmt.Sprintf(`{"role_id":%d}`, helper)); c != 200 {
		t.Fatalf("assign: %d %s", c, body)
	}
	// ...but not the Admin role, nobody's role can be changed from one above
	// the manager, and the manager can't change their own role.
	if c, _ := status(t, e, "PUT", "/api/governance/users/"+newcomer+"/role", mgr, fmt.Sprintf(`{"role_id":%d}`, e.adminID)); c != 403 {
		t.Errorf("assign Admin: %d", c)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/users/"+viewerUser+"/role", mgr, fmt.Sprintf(`{"role_id":%d}`, helper)); c != 403 {
		t.Errorf("re-role a user whose role is above the manager: %d", c)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/users/"+mgrID+"/role", mgr, fmt.Sprintf(`{"role_id":%d}`, helper)); c != 403 {
		t.Errorf("change own role: %d", c)
	}
	// Admin (all permissions, all data) can.
	if c, _ := status(t, e, "PUT", "/api/governance/users/"+viewerUser+"/role", admin, fmt.Sprintf(`{"role_id":%d}`, helper)); c != 200 {
		t.Errorf("Admin re-roles: %d", c)
	}

	// Deleting: system roles never; assigned roles not until reassigned.
	if c, _ := status(t, e, "DELETE", fmt.Sprintf("/api/governance/rbac/roles/%d", e.viewerID), admin, ""); c != 403 {
		t.Errorf("delete system role: %d", c)
	}
	if c, _ := status(t, e, "DELETE", fmt.Sprintf("/api/governance/rbac/roles/%d", helper), admin, ""); c != 409 {
		t.Errorf("delete assigned role: %d", c)
	}
	spare := e.customRole(t, "spare", store.DACOwn)
	if c, _ := status(t, e, "DELETE", fmt.Sprintf("/api/governance/rbac/roles/%d", spare), mgr, ""); c != 200 {
		t.Errorf("delete unassigned role: %d", c)
	}
}

func TestPermissionChangesApplyImmediately(t *testing.T) {
	e := newEnv(t)
	_, admin := e.userWithKey(t, e.adminID)
	role := e.customRole(t, "reader", store.DACOwn, [2]string{"Logs", "View"})
	_, key := e.userWithKey(t, role)

	if e.do("GET", "/api/logs", key, nil, ""); e.reached == nil {
		t.Fatal("granted read refused")
	}
	status(t, e, "PUT", fmt.Sprintf("/api/governance/rbac/roles/%d/permissions", role), admin, `{"permission_ids":[]}`)
	if e.do("GET", "/api/logs", key, nil, ""); e.reached != nil {
		t.Fatal("revoked permission still works")
	}
}

func TestMyPermissions(t *testing.T) {
	e := newEnv(t)
	_, viewer := e.userWithKey(t, e.viewerID)
	for _, uri := range []string{"/api/governance/users/me/permissions", "/api/users/me/permissions"} {
		c, body := status(t, e, "GET", uri, viewer, "")
		var out struct{ Permissions map[string]map[string]bool }
		_ = json.Unmarshal([]byte(body), &out)
		if c != 200 || !out.Permissions["Logs"]["View"] || out.Permissions["RBAC"]["View"] || out.Permissions["Logs"]["Delete"] {
			t.Fatalf("%s: %d %s", uri, c, body)
		}
		if len(out.Permissions) != len(store.Resources) {
			t.Fatalf("%s lists %d resources", uri, len(out.Permissions))
		}
	}
	// A Viewer can't read the role API.
	if c, _ := status(t, e, "GET", "/api/governance/rbac/roles", viewer, ""); c != 403 {
		t.Errorf("Viewer lists roles: %d", c)
	}
	_, admin := e.userWithKey(t, e.adminID)
	for _, uri := range []string{"/api/governance/rbac/roles", "/api/roles", "/api/governance/rbac/resources", "/api/governance/rbac/operations", "/api/governance/rbac/permissions"} {
		if c, _ := status(t, e, "GET", uri, admin, ""); c != 200 {
			t.Errorf("%s: %d", uri, c)
		}
	}
}
