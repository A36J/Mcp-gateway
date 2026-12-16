package gwauth

import (
	"context"

	"encoding/json"
	"gorm.io/gorm"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
)

func (e *env) withProfiles(t *testing.T) {
	t.Helper()
	db := e.acc.DB
	tables.RegisterModelConfigScope(tables.ModelConfigScopeAccessProfile)
	tables.RegisterModelConfigScope(tables.ModelConfigScopeEntityAccessProfile)
	db.Exec("CREATE TABLE IF NOT EXISTS governance_teams (id TEXT PRIMARY KEY, name TEXT, customer_id TEXT, rate_limit_id TEXT)")
	db.Exec("CREATE TABLE IF NOT EXISTS governance_customers (id TEXT PRIMARY KEY, name TEXT, rate_limit_id TEXT)")
	if err := db.Session(&gormSession).AutoMigrate(&tables.TableRateLimit{}, &tables.TableModelConfig{}, &tables.TableBudget{}); err != nil {
		t.Fatal(err)
	}
	idx := &profiles.Index{DB: db}
	e.h.Profiles = &profiles.Service{DB: db, Index: idx, Mat: &profiles.Materializer{DB: db}, LegacyLimits: legacyLimits(db)}
}

func TestProfileAPI(t *testing.T) {
	e := newEnv(t)
	e.withProfiles(t)
	_, admin := e.userWithKey(t, e.adminID)
	readerRole := e.customRole(t, "ap_reader", store.DACOwn, [2]string{"AccessProfiles", "View"})
	readerID, reader := e.userWithKey(t, readerRole)
	otherID, _ := e.userWithKey(t, 0)

	code, body := status(t, e, "POST", "/api/governance/access-profiles", admin,
		`{"name":"Dev","budgets":[{"max_limit":10,"reset_duration":"1d"}],"provider_configs":[{"provider_name":"openai","allowed_models":["*"]}]}`)
	if code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	var created struct {
		AccessProfile profiles.Profile `json:"access_profile"`
	}
	json.Unmarshal([]byte(body), &created)
	id := itoa(int(created.AccessProfile.ID))
	if c, b := status(t, e, "POST", "/api/governance/access-profiles", admin, `{"name":"Dev"}`); c != 409 {
		t.Errorf("duplicate: %d %s", c, b)
	}
	if c, _ := status(t, e, "POST", "/api/governance/access-profiles", reader, `{"name":"X"}`); c != 403 {
		t.Errorf("reader created a profile: %d", c)
	}
	// Scoped reader sees nothing until they hold the profile.
	if _, b := status(t, e, "GET", "/api/governance/access-profiles", reader, ""); !strings.Contains(b, `"total_count":0`) {
		t.Errorf("reader saw profiles: %s", b)
	}
	if c, b := status(t, e, "POST", "/api/governance/users/"+readerID+"/access-profiles", admin, `{"profile_id":`+id+`}`); c != 200 {
		t.Fatalf("assign: %d %s", c, b)
	}
	if _, b := status(t, e, "GET", "/api/access-profiles", reader, ""); !strings.Contains(b, `"name":"Dev"`) {
		t.Errorf("holder can't see their profile: %s", b)
	}
	if c, _ := status(t, e, "GET", "/api/governance/users/"+otherID+"/access-profiles", reader, ""); c != 404 {
		t.Errorf("reader read another user's profiles: %d", c)
	}
	_, lim := status(t, e, "GET", "/api/governance/users/me/limits", reader, "")
	if !strings.Contains(lim, `"profile_name":"Dev"`) || !strings.Contains(lim, `"max_limit":10`) {
		t.Errorf("my limits: %s", lim)
	}
	if _, b := status(t, e, "GET", "/api/governance/users/me/vk-creation-policy", reader, ""); !strings.Contains(b, `"has_access_profile":true`) {
		t.Errorf("vk policy: %s", b)
	}

	// Update bumps the version; propagation reaches the copy.
	if c, b := status(t, e, "PUT", "/api/governance/access-profiles/"+id, admin, `{"budgets":[{"max_limit":20,"reset_duration":"1d"}]}`); c != 200 || !strings.Contains(b, `"version":2`) {
		t.Fatalf("update: %d %s", c, b)
	}
	if c, b := status(t, e, "POST", "/api/governance/access-profiles/"+id+"/propagate", admin, `{"fields":["budgets"]}`); c != 200 || !strings.Contains(b, `"affected_users":1`) {
		t.Fatalf("propagate: %d %s", c, b)
	}
	if _, lim := status(t, e, "GET", "/api/governance/users/"+readerID+"/limits", admin, ""); !strings.Contains(lim, `"max_limit":20`) {
		t.Errorf("limits after propagate: %s", lim)
	}
	if _, b := status(t, e, "GET", "/api/governance/access-profiles/"+id+"/versions", admin, ""); strings.Count(b, `"version":`) != 2 {
		t.Errorf("versions: %s", b)
	}

	// Groups.
	e.acc.DB.Exec("INSERT INTO governance_teams (id, name) VALUES ('T1','t1'), ('T2','t2')")
	e.acc.DB.Exec("UPDATE governance_teams SET rate_limit_id = 'rl' WHERE id = 'T2'")
	if c, b := status(t, e, "PUT", "/api/governance/teams/T1/access-profile", admin, `{"profile_id":`+id+`}`); c != 200 {
		t.Fatalf("attach: %d %s", c, b)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/teams/T2/access-profile", admin, `{"profile_id":`+id+`}`); c != 409 {
		t.Errorf("attach beside legacy limits: %d", c)
	}
	if _, b := status(t, e, "GET", "/api/governance/teams/T1/access-profile", admin, ""); !strings.Contains(b, `"name":"Dev"`) {
		t.Errorf("entity profile: %s", b)
	}
	if name, _ := legacyLimitGuardFor(e, "team", "T1"); name != "Dev" {
		t.Errorf("legacy guard: %q", name)
	}

	// Deleting a held profile is refused; detaching then deleting works.
	if c, _ := status(t, e, "DELETE", "/api/governance/access-profiles/"+id, admin, ""); c != 409 {
		t.Errorf("deleted a held profile: %d", c)
	}
	status(t, e, "DELETE", "/api/governance/teams/T1/access-profile", admin, "")
	if c, b := status(t, e, "DELETE", "/api/governance/users/"+readerID+"/access-profiles/"+id, admin, ""); c != 200 {
		t.Fatalf("detach: %d %s", c, b)
	}
	if c, b := status(t, e, "DELETE", "/api/governance/access-profiles/"+id, admin, ""); c != 200 {
		t.Errorf("delete: %d %s", c, b)
	}
}

func legacyLimitGuardFor(e *env, kind, id string) (string, error) {
	guardDB.Store(e.acc.DB)
	return legacyLimitGuard(t0ctx(), kind, id)
}

var gormSession = gorm.Session{}

func t0ctx() context.Context { return context.Background() }

func TestProfileGuardsAndQuota(t *testing.T) {
	e := newEnv(t)
	e.withProfiles(t)
	db := e.acc.DB
	db.Exec("CREATE TABLE IF NOT EXISTS governance_virtual_keys (id TEXT PRIMARY KEY, name TEXT, team_id TEXT, customer_id TEXT, business_unit_id TEXT)")
	e.h.Hooks = append(e.h.Hooks, e.h.profileGuard)
	lateProfiles.Store(e.h.Profiles)
	lateDB.Store(db)
	t.Cleanup(func() { lateProfiles.Store(nil) })
	_, admin := e.userWithKey(t, e.adminID)
	ownerID, _ := e.userWithKey(t, 0)

	_, body := status(t, e, "POST", "/api/governance/access-profiles", admin,
		`{"name":"Dev","budgets":[{"max_limit":10,"reset_duration":"1d"}],"provider_configs":[{"provider_name":"openai","allowed_models":["*"]}]}`)
	var created struct {
		AccessProfile profiles.Profile `json:"access_profile"`
	}
	json.Unmarshal([]byte(body), &created)
	db.Exec("INSERT INTO governance_virtual_keys (id, name) VALUES ('vk1','k')")
	db.Create(&store.VirtualKeyUser{VirtualKeyID: "vk1", UserID: ownerID})
	status(t, e, "POST", "/api/governance/users/"+ownerID+"/access-profiles", admin, `{"profile_id":`+itoa(int(created.AccessProfile.ID))+`}`)

	// The copy's model config can't be edited directly.
	var mc tables.TableModelConfig
	if db.Where("scope = ?", "access_profile").Take(&mc).Error != nil {
		t.Fatal("no materialised model config")
	}
	if c, _ := status(t, e, "PUT", "/api/governance/model-configs/"+mc.ID, admin, `{"model_name":"*"}`); c != 409 {
		t.Errorf("edited a profile's model config: %d", c)
	}
	// The managed key's governance fields are locked; its name isn't.
	if c, _ := status(t, e, "PUT", "/api/governance/virtual-keys/vk1", admin, `{"provider_configs":[]}`); c != 409 {
		t.Errorf("changed a managed key's providers: %d", c)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/virtual-keys/vk1", admin, `{"name":"renamed"}`); c == 409 {
		t.Error("renaming a managed key was refused")
	}
	// The quota resolver reports the key as managed, with the profile's budget.
	vk := &tables.TableVirtualKey{ID: "vk1"}
	res, err := quotaResolver(context.Background(), vk)
	if err != nil || res == nil || !res.Managed || len(res.Budgets) != 1 || res.Budgets[0].SourceName != "Dev" || res.Budgets[0].MaxLimit != 10 {
		t.Fatalf("quota: %+v %v", res, err)
	}
	if r, _ := quotaResolver(context.Background(), &tables.TableVirtualKey{ID: "other"}); r != nil {
		t.Errorf("an unowned key is governed: %+v", r)
	}
}

func TestProfileRolesAndIdPGrants(t *testing.T) {
	e := newEnv(t)
	e.withProfiles(t)
	e.h.Accounts.Grants = chainGrants{e.h.Accounts.Grants, profiles.NewGrants(e.h.Profiles)}
	e.h.Accounts.OnChange = func(ctx context.Context, c accounts.AccountChange) {
		_ = e.h.Profiles.RoleChanged(ctx, c.UserID, c.RoleBefore, c.RoleAfter)
	}
	_, admin := e.userWithKey(t, e.adminID)
	mk := func(name string) string {
		_, b := status(t, e, "POST", "/api/governance/access-profiles", admin, `{"name":"`+name+`"}`)
		var c struct {
			AccessProfile profiles.Profile `json:"access_profile"`
		}
		json.Unmarshal([]byte(b), &c)
		return itoa(int(c.AccessProfile.ID))
	}
	viewerDefault, research := mk("ViewerDefault"), mk("Research")
	if c, b := status(t, e, "POST", "/api/governance/access-profiles/"+viewerDefault+"/roles", admin,
		`{"role_ids":[`+itoa(int(e.viewerID))+`],"is_default":true}`); c != 200 {
		t.Fatalf("attach roles: %d %s", c, b)
	}
	e.acc.DB.Create(&store.MappingRule{ID: "p1", ProviderID: "kc", Kind: "access_profile", Position: 5, Attribute: "realm_access.roles", Operator: "contains", Value: "researcher", Target: "Research"})

	// Sign-in as a viewer who is a researcher: the role's default and the
	// IdP-granted profile.
	e.signIn(t, "gateway-viewer", "researcher")
	var u store.User
	e.acc.DB.Where("email = ?", "alice@acme.io").Take(&u)
	names := func() string {
		_, b := status(t, e, "GET", "/api/governance/users/"+u.ID+"/access-profiles", admin, "")
		return b
	}
	if b := names(); !strings.Contains(b, `"name":"ViewerDefault"`) || !strings.Contains(b, `"name":"Research"`) || !strings.Contains(b, `"idp"`) {
		t.Fatalf("after sign-in: %s", b)
	}
	// An IdP grant can't be detached by hand.
	if c, _ := status(t, e, "DELETE", "/api/governance/users/"+u.ID+"/access-profiles/"+research, admin, ""); c != 409 {
		t.Errorf("detached an IdP grant: %d", c)
	}
	// The claim goes away: so does the grant. The role changes: the
	// default goes with it.
	e.signIn(t, "gateway-admin")
	if b := names(); strings.Contains(b, "Research") || strings.Contains(b, "ViewerDefault") {
		t.Errorf("after claims and role changed: %s", b)
	}
}
