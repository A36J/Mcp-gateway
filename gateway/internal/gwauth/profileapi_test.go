package gwauth

import (
	"context"

	"encoding/json"
	"gorm.io/gorm"
	"strings"
	"testing"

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
