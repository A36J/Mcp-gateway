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

func TestAuditReviewFixes(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(e.acc.DB, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Audit = rec
	names := func() string {
		var evs []store.AuditEvent
		e.acc.DB.Order("seq").Find(&evs)
		var out []string
		for _, ev := range evs {
			out = append(out, ev.EventName+"/"+ev.InitiatorType)
		}
		return strings.Join(out, " ")
	}

	// IdP-driven account changes are recorded with the system as initiator.
	e.signIn(t, "gateway-viewer")
	e.signIn(t, "gateway-admin")
	got := names()
	for _, want := range []string{"user.created/system", "user.role_assigned/system"} {
		if strings.Count(got, want) < 1 {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Count(got, "user.role_assigned/system") != 2 {
		t.Errorf("role change on second sign-in not recorded: %s", got)
	}

	// Writes through a temp token are recorded.
	e.h.TempTokens = fakeTempTokens{"tt": "POST /api/oauth/per-user/flow/1"}
	e.settings.TempTokenAuth = true
	e.do("POST", "/api/oauth/per-user/flow/1", map[string]string{"X-Bifrost-Temp-Token": "tt"}, nil, `{}`)
	if !strings.Contains(names(), "/temp_token") {
		t.Errorf("temp-token write not recorded: %s", names())
	}

	// The response carries the request ID the event recorded.
	_, admin := e.userWithKey(t, e.adminID)
	ctx := e.do("POST", "/api/governance/rbac/roles", map[string]string{"Authorization": admin["Authorization"], "X-Request-ID": "req-123"}, nil, `{"name":"rid_role","dac":"own-data"}`)
	if string(ctx.Response.Header.Peek("X-Request-ID")) != "req-123" {
		t.Errorf("X-Request-ID: %q", ctx.Response.Header.Peek("X-Request-ID"))
	}
	var ev store.AuditEvent
	if e.acc.DB.Where("event_name = ?", "role.created").Take(&ev).Error != nil || ev.RequestID != "req-123" {
		t.Errorf("event request id: %q", ev.RequestID)
	}
}
