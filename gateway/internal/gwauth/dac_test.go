package gwauth

import (
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

func TestDACGuardsAndScopeStamp(t *testing.T) {
	e := newEnv(t)
	dev := e.customRole(t, "dev", store.DACTeam,
		[2]string{"VirtualKeys", "View"}, [2]string{"VirtualKeys", "Create"}, [2]string{"VirtualKeys", "Update"},
		[2]string{"Teams", "Create"}, [2]string{"Logs", "View"}, [2]string{"Logs", "Delete"}, [2]string{"Logs", "Update"},
		[2]string{"Governance", "View"}, [2]string{"Governance", "Create"})
	devID, devKey := e.userWithKey(t, dev)
	e.acc.DB.Create(&store.TeamMember{TeamID: "mine", UserID: devID, Source: "manual"})
	e.h.DAC.Bump()
	_, admin := e.userWithKey(t, e.adminID)

	// A scoped request carries the typed scope values upstream reads.
	e.do("GET", "/api/governance/virtual-keys?from_memory=true", devKey, nil, "")
	if e.reached == nil {
		t.Fatal("scoped read refused")
	}
	if e.reached.UserValue(schemas.BifrostContextKeyQueryScope) == nil || e.reached.UserValue(schemas.BifrostContextKeyDimensionScope) == nil {
		t.Fatal("scope not stamped")
	}
	if e.reached.QueryArgs().Has("from_memory") {
		t.Fatal("from_memory kept: in-memory reads are unscoped")
	}
	// All-data callers aren't scoped at all.
	e.do("GET", "/api/governance/virtual-keys", admin, nil, "")
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyQueryScope) != nil {
		t.Fatal("Admin request scoped")
	}

	cases := []struct {
		method, path, body string
		want               int // 0 = reaches upstream
	}{
		{"POST", "/api/governance/virtual-keys", `{"name":"a","team_id":"mine"}`, 0},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","team_id":"theirs"}`, 403},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","customer_id":"c1"}`, 403},
		{"POST", "/api/governance/virtual-keys", `{"name":"a"}`, 0},
		{"PUT", "/api/governance/virtual-keys/k1", `{"team_id":"theirs"}`, 403},
		{"POST", "/api/governance/teams", `{"name":"t","customer_id":"c1"}`, 403},
		{"GET", "/api/governance/budgets", "", 403},
		{"DELETE", "/api/logs", `{"ids":["x"]}`, 403},
		{"POST", "/api/logs/recalculate-cost", `{}`, 403},
		{"POST", "/api/governance/model-configs", `{"scope":"team","scope_id":"mine","model_name":"m"}`, 0},
		{"POST", "/api/governance/model-configs", `{"scope":"team","scope_id":"theirs","model_name":"m"}`, 403},
		{"POST", "/api/governance/model-configs", `{"scope":"global","model_name":"m"}`, 403},
	}
	for _, c := range cases {
		ctx := e.do(c.method, c.path, devKey, nil, c.body)
		got := 0
		if e.reached == nil {
			got = ctx.Response.StatusCode()
		}
		if got != c.want {
			t.Errorf("%s %s %s: got %d want %d", c.method, c.path, c.body, got, c.want)
		}
	}
	// Creating a team runs unscoped (its re-read would miss), the body checked.
	e.do("POST", "/api/governance/teams", devKey, nil, `{"name":"t"}`)
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyQueryScope) != nil {
		t.Fatal("team create should reach upstream without a row scope")
	}
}

func TestUserCredentialInferenceCarriesOrg(t *testing.T) {
	e := newEnv(t)
	e.acc.DB.Exec("CREATE TABLE governance_teams (id TEXT PRIMARY KEY, name TEXT, customer_id TEXT)")
	e.acc.DB.Exec("INSERT INTO governance_teams VALUES ('t1','Platform',NULL)")
	uid, key := e.userWithKey(t, e.viewerID)
	e.acc.DB.Create(&store.TeamMember{TeamID: "t1", UserID: uid, Source: "manual"})
	e.h.DAC.Bump()
	e.do("POST", "/v1/chat/completions", key, nil, "{}")
	if e.reached == nil {
		t.Fatal("inference refused")
	}
	if e.reached.UserValue(schemas.BifrostContextKeyGovernanceTeamID) != "t1" ||
		e.reached.UserValue(schemas.BifrostContextKeyGovernanceTeamName) != "Platform" {
		t.Fatalf("team not stamped: %v %v", e.reached.UserValue(schemas.BifrostContextKeyGovernanceTeamID), e.reached.UserValue(schemas.BifrostContextKeyGovernanceTeamName))
	}
	if e.reached.UserValue(schemas.BifrostContextKeyGovernanceBusinessUnitID) != nil {
		t.Fatal("business unit stamped for a user in none")
	}
}

// Self routes show only the caller's own rows to an all-data role that
// lacks the MCPGateway permission (P2a review B2).
func TestSelfRoutesStayOwnForAllDataRoles(t *testing.T) {
	e := newEnv(t)
	logsOnly := e.customRole(t, "logs.all", store.DACAll, [2]string{"Logs", "View"})
	_, key := e.userWithKey(t, logsOnly)
	e.do("GET", "/api/oauth2/sessions", key, nil, "")
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyQueryScope) == nil {
		t.Fatal("an all-data role without MCPGateway saw every user's grants")
	}
	_, admin := e.userWithKey(t, e.adminID)
	e.do("GET", "/api/oauth2/sessions", admin, nil, "")
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyQueryScope) != nil {
		t.Fatal("Admin (MCPGateway:View, all-data) should see every grant")
	}
}
