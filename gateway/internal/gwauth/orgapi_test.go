package gwauth

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOrgAPI(t *testing.T) {
	e := newEnv(t)
	for _, q := range []string{
		"CREATE TABLE governance_customers (id TEXT PRIMARY KEY, name TEXT)",
		"CREATE TABLE governance_teams (id TEXT PRIMARY KEY, name TEXT, customer_id TEXT)",
		"INSERT INTO governance_customers VALUES ('c1','Acme')",
		"INSERT INTO governance_teams VALUES ('t1','Platform',NULL)",
	} {
		if err := e.acc.DB.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	adminID, admin := e.userWithKey(t, e.adminID)
	viewerID, viewer := e.userWithKey(t, e.viewerID)
	_, outsider := e.userWithKey(t, e.viewerID)

	c, body := status(t, e, "POST", "/api/governance/business-units", admin, `{"name":"Finance"}`)
	var bu struct{ ID, Name string }
	_ = json.Unmarshal([]byte(body), &bu)
	if c != 200 || bu.ID == "" {
		t.Fatalf("create: %d %s", c, body)
	}
	if c, _ := status(t, e, "POST", "/api/governance/business-units", viewer, `{"name":"Ops"}`); c != 403 {
		t.Errorf("Viewer creates a business unit: %d", c)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/business-units/"+bu.ID, admin, `{"name":"Renamed"}`); c != 400 {
		t.Errorf("rename: %d", c)
	}
	if c, _ := status(t, e, "PUT", "/api/governance/business-units/"+bu.ID, admin, `{"name":"Finance","disable_content_logging":true}`); c != 200 {
		t.Errorf("content logging: %d", c)
	}
	// Nobody adds themselves (review R3); the admin adds the viewer.
	if c, _ := status(t, e, "POST", "/api/governance/business-units/"+bu.ID+"/users", admin, `{"user_id":"`+adminID+`"}`); c != 403 {
		t.Errorf("self-membership: %d", c)
	}
	if c, _ := status(t, e, "POST", "/api/governance/business-units/"+bu.ID+"/users", admin, `{"user_id":"`+viewerID+`"}`); c != 200 {
		t.Errorf("add member: %d", c)
	}
	if c, _ := status(t, e, "POST", "/api/governance/business-units/"+bu.ID+"/customers", admin, `{"customer_id":"c1"}`); c != 200 {
		t.Errorf("link customer: %d", c)
	}
	// An own-data Viewer sees only the business units they belong to: none.
	if c, body := status(t, e, "GET", "/api/governance/business-units", outsider, ""); c != 200 || !strings.Contains(body, `"total_count":0`) {
		t.Errorf("Viewer sees others' business units: %d %s", c, body)
	}
	if c, _ := status(t, e, "GET", "/api/governance/business-units/"+bu.ID, outsider, ""); c != 404 {
		t.Errorf("Viewer reads a business unit outside their data: %d", c)
	}
	c, body = status(t, e, "GET", "/api/governance/business-units?search=fin", admin, "")
	var list struct {
		BusinessUnits []struct {
			UserCount             int   `json:"user_count"`
			CustomerCount         int   `json:"customer_count"`
			DisableContentLogging *bool `json:"disable_content_logging"`
		} `json:"business_units"`
		TotalCount int `json:"total_count"`
	}
	_ = json.Unmarshal([]byte(body), &list)
	if c != 200 || list.TotalCount != 1 || list.BusinessUnits[0].UserCount != 1 || list.BusinessUnits[0].CustomerCount != 1 ||
		list.BusinessUnits[0].DisableContentLogging == nil || !*list.BusinessUnits[0].DisableContentLogging {
		t.Fatalf("list: %d %s", c, body)
	}

	// Team members and customer links, and the legacy alias.
	if c, _ := status(t, e, "POST", "/api/governance/teams/t1/members", admin, `{"user_id":"`+viewerID+`"}`); c != 200 {
		t.Errorf("add team member: %d", c)
	}
	if c, body := status(t, e, "GET", "/api/teams/t1/members", admin, ""); c != 200 || !json.Valid([]byte(body)) {
		t.Errorf("legacy members: %d", c)
	}
	if c, _ := status(t, e, "POST", "/api/governance/teams/t1/customers", admin, `{"customer_id":"c1"}`); c != 200 {
		t.Errorf("link team: %d", c)
	}
	if c, body := status(t, e, "GET", "/api/governance/customers/c1/teams", admin, ""); c != 200 || !strings.Contains(body, "Platform") {
		t.Errorf("customer teams: %d %s", c, body)
	}
	if c, body := status(t, e, "GET", "/api/governance/users/"+viewerID+"/teams", admin, ""); c != 200 || !strings.Contains(body, "t1") {
		t.Errorf("user teams: %d %s", c, body)
	}
	if c, _ := status(t, e, "DELETE", "/api/governance/teams/t1/members/nobody", admin, ""); c != 404 {
		t.Errorf("remove non-member: %d", c)
	}
	if c, _ := status(t, e, "DELETE", "/api/governance/business-units/"+bu.ID, admin, ""); c != 200 {
		t.Errorf("delete: %d", c)
	}
	if c, _ := status(t, e, "GET", "/api/governance/business-units/"+bu.ID, admin, ""); c != 404 {
		t.Errorf("deleted unit: %d", c)
	}
}
