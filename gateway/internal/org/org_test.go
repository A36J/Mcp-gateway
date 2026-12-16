package org

import (
	"context"
	"errors"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type reloads struct{ teams []string }

func (r *reloads) ReloadTeam(_ context.Context, id string) error {
	r.teams = append(r.teams, id)
	return nil
}
func (r *reloads) ReloadCustomer(context.Context, string) error { return nil }

func setup(t *testing.T) (*Service, *reloads, *[]string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	// Minimal stand-ins for upstream's tables.
	for _, q := range []string{
		"CREATE TABLE governance_customers (id TEXT PRIMARY KEY, name TEXT)",
		"CREATE TABLE governance_teams (id TEXT PRIMARY KEY, name TEXT UNIQUE, customer_id TEXT, calendar_aligned BOOLEAN, created_at DATETIME, updated_at DATETIME)",
		"CREATE TABLE governance_virtual_keys (id TEXT PRIMARY KEY, business_unit_id TEXT)",
		"CREATE TABLE governance_budgets (id TEXT PRIMARY KEY, business_unit_id TEXT)",
		"INSERT INTO governance_customers VALUES ('c1','Acme'),('c2','Globex')",
		"INSERT INTO governance_teams (id, name, customer_id) VALUES ('t1','Platform',NULL),('t2','Data','c2')",
	} {
		if err := db.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"alice", "bob"} {
		db.Create(&store.User{ID: u, Email: u + "@x.io", Name: u, Status: "active"})
	}
	r := &reloads{}
	changed := &[]string{}
	s := New(db)
	s.Reload = r
	s.OnChange = func(ids ...string) { *changed = append(*changed, ids...) }
	return s, r, changed
}

func TestBusinessUnitLifecycle(t *testing.T) {
	s, _, changed := setup(t)
	ctx := context.Background()
	bu, err := s.CreateBusinessUnit(ctx, "Finance", nil, "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateBusinessUnit(ctx, "finance", nil, "", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name (case-insensitive): %v", err)
	}
	if err := s.AddBusinessUnitMember(ctx, bu.ID, "alice", "", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddBusinessUnitMember(ctx, bu.ID, "ghost", "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	if err := s.LinkBusinessUnitCustomer(ctx, bu.ID, "c1", ""); err != nil {
		t.Fatal(err)
	}
	items, total, _ := s.ListBusinessUnits(ctx, "fin", nil, 10, 0)
	if total != 1 || items[0].UserCount != 1 || items[0].CustomerCount != 1 {
		t.Fatalf("list: %d %+v", total, items)
	}
	if bus, _ := s.CustomerBusinessUnits(ctx, "c1"); len(bus) != 1 {
		t.Fatalf("customer's business units: %v", bus)
	}
	off := true
	if got, err := s.SetBusinessUnitContentLogging(ctx, bu.ID, &off); err != nil || got.DisableContentLogging == nil || !*got.DisableContentLogging {
		t.Fatalf("content logging: %+v %v", got, err)
	}

	s.DB.Exec("INSERT INTO governance_virtual_keys VALUES ('vk1', ?)", bu.ID)
	s.DB.Exec("INSERT INTO governance_budgets VALUES ('b1', ?)", bu.ID)
	*changed = nil
	if err := s.DeleteBusinessUnit(ctx, bu.ID); err != nil {
		t.Fatal(err)
	}
	var n int64
	s.DB.Model(&store.BusinessUnitMember{}).Count(&n)
	if n != 0 {
		t.Fatal("memberships survived")
	}
	s.DB.Table("governance_virtual_keys").Where("business_unit_id IS NOT NULL").Count(&n)
	if n != 0 {
		t.Fatal("key still owned by the deleted unit")
	}
	s.DB.Table("governance_budgets").Count(&n)
	if n != 0 {
		t.Fatal("budget survived")
	}
	if len(*changed) != 1 || (*changed)[0] != "alice" {
		t.Fatalf("members not reported changed: %v", *changed)
	}
}

func TestTeamCustomerLinksMirrorFirstLink(t *testing.T) {
	s, r, _ := setup(t)
	ctx := context.Background()
	primary := func(team string) string {
		var c *string
		s.DB.Table("governance_teams").Select("customer_id").Where("id = ?", team).Scan(&c)
		if c == nil {
			return ""
		}
		return *c
	}
	if err := s.LinkTeamCustomer(ctx, "t1", "c1", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkTeamCustomer(ctx, "t1", "c2", ""); err != nil {
		t.Fatal(err)
	}
	if primary("t1") != "c1" {
		t.Fatalf("first link not mirrored: %q", primary("t1"))
	}
	if refs, _ := s.TeamCustomers(ctx, "t1"); len(refs) != 2 {
		t.Fatalf("links: %v", refs)
	}
	if err := s.UnlinkTeamCustomer(ctx, "t1", "c1"); err != nil {
		t.Fatal(err)
	}
	if primary("t1") != "c2" {
		t.Fatalf("primary not moved to the remaining link: %q", primary("t1"))
	}
	if err := s.UnlinkTeamCustomer(ctx, "t1", "c2"); err != nil || primary("t1") != "" {
		t.Fatalf("last unlink: %v %q", err, primary("t1"))
	}
	if len(r.teams) == 0 {
		t.Fatal("upstream team cache not reloaded")
	}

	// A team whose customer was set through upstream gets its link, and
	// shows up under the customer.
	s.TeamSaved(ctx, "t2")
	if teams, _ := s.CustomerTeams(ctx, "c2"); len(teams) != 1 || teams[0].ID != "t2" {
		t.Fatalf("customer teams: %v", teams)
	}
	s.CustomerDeleted(ctx, "c2")
	if primary("t2") != "" {
		t.Fatal("deleted customer still on the team")
	}
}

func TestTeamMembershipsAndUserTeams(t *testing.T) {
	s, _, _ := setup(t)
	ctx := context.Background()
	if err := s.AddTeamMember(ctx, "t1", "alice", "", ""); err != nil {
		t.Fatal(err)
	}
	// An IdP-owned membership survives a manual replace.
	s.DB.Create(&store.TeamMember{TeamID: "t2", UserID: "alice", Source: store.SourceClaims})
	if err := s.SetUserTeams(ctx, "alice", []string{}, "", nil); err != nil {
		t.Fatal(err)
	}
	teams, _ := s.UserTeams(ctx, "alice")
	if len(teams) != 1 || teams[0].ID != "t2" || teams[0].Source != store.SourceClaims {
		t.Fatalf("teams after replace: %+v", teams)
	}
	if err := s.SetUserTeams(ctx, "alice", []string{"t1", "nope"}, "", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown team: %v", err)
	}
	members, _ := s.TeamMembers(ctx, "t2")
	if len(members) != 1 || members[0].Email != "alice@x.io" {
		t.Fatalf("members: %+v", members)
	}
	s.TeamDeleted(ctx, "t2")
	if teams, _ := s.UserTeams(ctx, "alice"); len(teams) != 0 {
		t.Fatalf("memberships of a deleted team: %+v", teams)
	}
	if err := s.RemoveTeamMember(ctx, "t1", "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove non-member: %v", err)
	}
}
