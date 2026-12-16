package gwauth

import (
	"context"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestAuditCollector(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(e.acc.DB, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Audit = rec
	_, admin := e.userWithKey(t, e.adminID)
	mgr := e.customRole(t, "mgr", store.DACAll, [2]string{"RBAC", "Create"}, [2]string{"RBAC", "Update"})
	_, mgrKey := e.userWithKey(t, mgr)

	status(t, e, "POST", "/api/governance/rbac/roles", admin, `{"name":"auditors","dac":"own-data"}`)
	status(t, e, "GET", "/api/governance/rbac/roles", admin, "")                                     // reads aren't recorded
	status(t, e, "PUT", "/api/governance/rbac/roles/1/permissions", mgrKey, `{"permission_ids":[]}`) // escalation refused
	e.do("POST", "/api/session/login", map[string]string{"Origin": "http://" + host}, nil, `{"username":"x@y","password":"nope-nope-nope"}`)
	e.do("DELETE", "/api/providers/openai", admin, nil, "") // upstream route, derived event
	e.do("POST", "/api/session/ws-ticket", admin, nil, "")  // query-style POST: a read

	var events []store.AuditEvent
	e.acc.DB.Order("seq").Find(&events)
	names := []string{}
	for _, ev := range events {
		names = append(names, ev.EventName+"/"+ev.Outcome+"/"+ev.Severity)
	}
	got := strings.Join(names, " ")
	for _, want := range []string{
		"role.created/success/high",
		"role.permissions.refused/failure/high",
		"auth.login/failure/info",
		"provider.deleted/success/info",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "role.viewed") || strings.Contains(got, "session.") {
		t.Errorf("a plain read was recorded: %s", got)
	}
	if events[0].Changes == "" || !strings.Contains(events[0].Changes, `"path":"name"`) {
		t.Errorf("role.created has no diff: %s", events[0].Changes)
	}
	if rep := rec.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("chain: %+v", rep)
	}
}
