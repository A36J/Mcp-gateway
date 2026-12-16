package gwauth

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestAuditAPI(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(e.acc.DB, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Audit = rec
	adminUID, admin := e.userWithKey(t, e.adminID)
	// Readers: one sees only their own events, one may also download.
	reader := e.customRole(t, "reader", store.DACOwn, [2]string{"AuditLogs", "View"}, [2]string{"RBAC", "Create"})
	readerID, readerKey := e.userWithKey(t, reader)
	dl := e.customRole(t, "downloader", store.DACAll, [2]string{"AuditLogs", "View"}, [2]string{"AuditLogs", "Download"})
	_, dlKey := e.userWithKey(t, dl)

	status(t, e, "POST", "/api/governance/rbac/roles", admin, `{"name":"by_admin","dac":"own-data"}`)
	status(t, e, "POST", "/api/governance/rbac/roles", readerKey, `{"name":"by_reader","dac":"own-data"}`)

	list := func(h map[string]string, query string) (int, map[string]any) {
		t.Helper()
		code, body := status(t, e, "GET", "/api/governance/audit-logs"+query, h, "")
		var out map[string]any
		_ = json.Unmarshal([]byte(body), &out)
		return code, out
	}
	events := func(m map[string]any) []map[string]any {
		var out []map[string]any
		for _, x := range m["audit_logs"].([]any) {
			out = append(out, x.(map[string]any))
		}
		return out
	}

	// Admin sees both; the list omits changes.
	code, all := list(admin, "?event_names="+url.QueryEscape(`["role.created"]`))
	if code != 200 || all["total"].(float64) != 2 {
		t.Fatalf("admin list: %d %v", code, all)
	}
	for _, ev := range events(all) {
		if _, ok := ev["changes"]; ok {
			t.Errorf("list includes changes: %v", ev)
		}
		if !strings.HasPrefix(ev["initiator"].(map[string]any)["typeURI"].(string), "gateway/") {
			t.Errorf("typeURI: %v", ev["initiator"])
		}
	}

	// The own-data reader sees only their own event, by every route.
	_, mine := list(readerKey, "?event_name=role.created")
	if mine["total"].(float64) != 1 || events(mine)[0]["initiator"].(map[string]any)["id"] != readerID {
		t.Fatalf("reader list: %v", mine)
	}
	var adminEvent string
	for _, ev := range events(all) {
		if ev["initiator"].(map[string]any)["id"] != readerID {
			adminEvent = ev["id"].(string)
		}
	}
	if c, _ := status(t, e, "GET", "/api/governance/audit-logs/"+adminEvent, readerKey, ""); c != 404 {
		t.Errorf("reader read another's event: %d", c)
	}
	if c, _ := status(t, e, "GET", "/api/governance/audit-logs/"+adminEvent+"/verify", readerKey, ""); c != 404 {
		t.Errorf("reader verified another's event: %d", c)
	}
	if c, _ := status(t, e, "GET", "/api/governance/audit-logs/chain/verify", readerKey, ""); c != 403 {
		t.Errorf("own-data reader verified the chain: %d", c)
	}
	if c, _ := status(t, e, "GET", "/api/governance/audit-logs/export", readerKey, ""); c != 403 {
		t.Errorf("export without Download: %d", c)
	}
	c, fd := status(t, e, "GET", "/api/governance/audit-logs/filterdata?dimensions=initiators,event_names", readerKey, "")
	if c != 200 || strings.Contains(fd, adminUID) || !strings.Contains(fd, readerID) {
		t.Errorf("reader filterdata: %d %s", c, fd)
	}

	// Detail has the diff; verify says valid; a tampered row does not.
	c, body := status(t, e, "GET", "/api/audit-logs/"+adminEvent, admin, "") // legacy alias
	if c != 200 || !strings.Contains(body, `"changes"`) || !strings.Contains(body, `"path":"name"`) {
		t.Fatalf("detail: %d %s", c, body)
	}
	if _, v := status(t, e, "GET", "/api/governance/audit-logs/"+adminEvent+"/verify", admin, ""); !strings.Contains(v, `"valid":true`) || strings.Contains(v, "expected") {
		t.Errorf("verify: %s", v)
	}
	e.acc.DB.Model(&store.AuditEvent{}).Where("id = ?", adminEvent).Update("target_name", "forged")
	if _, v := status(t, e, "GET", "/api/governance/audit-logs/"+adminEvent+"/verify", admin, ""); !strings.Contains(v, `"valid":false`) {
		t.Errorf("tampered row verified: %s", v)
	}
	if _, v := status(t, e, "GET", "/api/governance/audit-logs/chain/verify", admin, ""); !strings.Contains(v, `"valid":false`) {
		t.Errorf("tampered chain verified: %s", v)
	}

	// Filters, paging and errors.
	_, page := list(admin, "?limit=1&sort_order=asc")
	if len(events(page)) != 1 || page["has_more"] != true || page["next_cursor"] == nil {
		t.Fatalf("paging: %v", page)
	}
	_, next := list(admin, "?limit=1&sort_order=asc&cursor="+page["next_cursor"].(string))
	if events(next)[0]["id"] == events(page)[0]["id"] {
		t.Errorf("cursor did not advance")
	}
	_, srch := list(admin, "?search=BY_READER")
	if srch["total"].(float64) != 1 {
		t.Errorf("search: %v", srch["total"])
	}
	_, none := list(admin, "?start_date=2099-01-01")
	if none["total"].(float64) != 0 {
		t.Errorf("start_date: %v", none["total"])
	}
	for _, bad := range []string{"?sort_by=signature", "?period=7x", "?end_date=yesterday", "?limit=0", "?cursor=zz"} {
		if c, _ := list(admin, bad); c != 400 {
			t.Errorf("%s: %d", bad, c)
		}
	}

	// Exports: Download permission, every format, with changes.
	for format, want := range map[string]string{"json": `[{"id"`, "jsonl": `{"id"`, "syslog": "<10"} {
		ctx := e.do("GET", "/api/governance/audit-logs/export?format="+format, dlKey, nil, "")
		b := string(ctx.Response.Body())
		if ctx.Response.StatusCode() != 200 || !strings.HasPrefix(b, want) || !strings.Contains(b, "changes") {
			t.Errorf("export %s: %d %.200s", format, ctx.Response.StatusCode(), b)
		}
		if !strings.Contains(string(ctx.Response.Header.Peek("Content-Disposition")), "attachment") {
			t.Errorf("export %s: no attachment header", format)
		}
	}
	var exported []store.AuditEvent
	e.acc.DB.Where("event_name LIKE ?", "audit_log.%").Find(&exported)
	outcomes := map[string]int{}
	for _, x := range exported {
		outcomes[x.Outcome]++
	}
	// Three exports, and the refused one.
	if len(exported) != 4 || outcomes["success"] != 3 || outcomes["failure"] != 1 {
		t.Errorf("exports recorded: %v", outcomes)
	}
}

func TestAuditAPIOmitIP(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(e.acc.DB, audit.Config{OmitIP: true})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Audit = rec
	_, admin := e.userWithKey(t, e.adminID)
	// A row written before the setting was turned on still has an IP.
	rec.Cfg.OmitIP = false
	_ = rec.Record(t.Context(), &store.AuditEvent{EventName: "x.y", Action: "update", InitiatorID: "u", RequestIP: "10.1.2.3"})
	rec.Cfg.OmitIP = true
	if c, b := status(t, e, "GET", "/api/governance/audit-logs", admin, ""); c != 200 || strings.Contains(b, "10.1.2.3") {
		t.Errorf("IP shown: %s", b)
	}
	if c, _ := status(t, e, "GET", "/api/governance/audit-logs?request_ip=10.1.2.3", admin, ""); c != 400 {
		t.Errorf("IP filter allowed: %d", c)
	}
	if _, b := status(t, e, "GET", "/api/governance/audit-logs?search=10.1.2", admin, ""); !strings.Contains(b, `"total":0`) {
		t.Errorf("IP searchable: %s", b)
	}
}

func TestSyslogLine(t *testing.T) {
	v := auditEventView{ID: `a"b]`, Action: "update", Outcome: "success", Severity: "high", EventName: "role.updated"}
	line := syslogLine("gw host", v)
	if !strings.HasPrefix(line, "<108>1 ") || !strings.Contains(line, `id="a\"b\]"`) || !strings.Contains(line, " gwhost gateway - role.updated ") {
		t.Errorf("syslog: %s", line)
	}
}
