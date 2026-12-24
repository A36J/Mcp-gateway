package gwauth

import (
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestClientRules(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(e.acc.DB, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Audit = rec
	_, admin := e.userWithKey(t, e.adminID)
	server := e.customRole(t, "client_server", store.DACAll, [2]string{"EdgeConfig", "View"}, [2]string{"Inventory", "Create"})
	_, srv := e.userWithKey(t, server)
	personID, person := e.userWithKey(t, e.customRole(t, "person", store.DACOwn))
	const path = "/api/client-rules"

	if c, b := status(t, e, "GET", path, srv, ""); c != 200 || !strings.Contains(b, `"version":0`) || !strings.Contains(b, `"outside_project":"block"`) {
		t.Fatalf("first rules: %d %s", c, b)
	}
	if c, _ := status(t, e, "GET", path, person, ""); c != 403 {
		t.Errorf("read without permission: %d", c)
	}
	rules := func(version, shell, match string) string {
		return `{"version":` + version + `,"defaults":{"shell":"` + shell + `","file_write":"allow","outside_project":"ask"},"exceptions":[{"kind":"shell","match":"` + match + `","action":"block"}]}`
	}
	if c, _ := status(t, e, "PUT", path, srv, rules("0", "allow", "rm *")); c != 403 {
		t.Errorf("the client server changed the rules: %d", c)
	}
	for _, bad := range []string{rules("0", "maybe", "x"), rules("0", "ask", ""), `{"version":0,"defaults":{"shell":"ask"}}`, strings.Replace(rules("0", "ask", "x"), `"version":0,`, "", 1)} {
		if c, _ := status(t, e, "PUT", path, admin, bad); c != 400 {
			t.Errorf("accepted %s: %d", bad, c)
		}
	}
	for i, want := range []int{200, 409} {
		if c, b := status(t, e, "PUT", path, admin, rules("0", "ask", "rm *")); c != want {
			t.Errorf("save %d: %d %s", i, c, b)
		}
	}
	if c, b := status(t, e, "PUT", path, admin, rules("1", "ask", "sudo *")); c != 200 || !strings.Contains(b, `"version":2`) {
		t.Errorf("second save: %d %s", c, b)
	}
	h := map[string]string{"If-None-Match": `"2"`}
	for k, v := range srv {
		h[k] = v
	}
	if c, b := status(t, e, "GET", path, h, ""); c != 304 || b != "" {
		t.Errorf("unchanged rules: %d %q", c, b)
	}

	ev := func(id, user, decision string) string {
		return `{"id":"` + id + `","time":"2026-12-24T10:00:00Z","user":"` + user + `","session_id":"s1","kind":"shell","decision":"` + decision + `","subject":"rm -rf /","rule_version":2}`
	}
	post := func(h map[string]string, evs ...string) (int, string) {
		return status(t, e, "POST", path+"/events", h, `{"events":[`+strings.Join(evs, ",")+`]}`)
	}
	if c, b := post(srv, ev("1", personID, "blocked"), ev("2", "nobody@x.io", "approved")); c != 200 || !strings.Contains(b, `"recorded":2`) {
		t.Fatalf("events: %d %s", c, b)
	}
	if c, b := post(srv, ev("1", personID, "blocked"), ev("3", personID, "denied")); c != 200 || !strings.Contains(b, `"recorded":1`) || !strings.Contains(b, `"repeated":1`) {
		t.Errorf("a repeat: %d %s", c, b)
	}
	if c, _ := post(srv, ev("4", personID, "liked")); c != 400 {
		t.Errorf("bad decision: %d", c)
	}
	if c, _ := post(person, ev("5", personID, "approved")); c != 403 {
		t.Errorf("a person reported for themselves: %d", c)
	}
	var rows []store.AuditEvent
	e.acc.DB.Where("event_name LIKE 'client_action.%'").Order("seq").Find(&rows)
	if len(rows) != 3 || rows[0].InitiatorID != personID || rows[0].TargetName != "rm -rf /" || rows[0].SessionID != "s1" ||
		rows[0].AuthMethod != "reported" || rows[1].InitiatorID != "unknown:nobody@x.io" {
		t.Errorf("audit rows: %+v", rows)
	}
	var generic int64
	e.acc.DB.Model(&store.AuditEvent{}).Where("event_name LIKE 'inventory.%' AND outcome = 'success'").Count(&generic)
	if generic != 0 {
		t.Errorf("%d extra events for the report itself", generic)
	}
}
