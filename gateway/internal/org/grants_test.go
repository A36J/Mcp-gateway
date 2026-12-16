package org

import (
	"context"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

func TestIdPGrantsTeamsAndBusinessUnits(t *testing.T) {
	s, r, changed := setup(t)
	ctx := context.Background()
	db := s.DB
	db.Create(&store.IdentityProvider{ID: "kc", Name: "KC", Type: "keycloak", Enabled: true, ClientID: "gw",
		EmailClaim: "email", NameClaim: "name", RoleResolution: "highest_permission_count"})
	for i, rule := range []store.MappingRule{
		{Kind: "role", Attribute: "groups", Operator: "any", Target: store.RoleViewer},
		{Kind: "team", Attribute: "groups", Operator: "equals", Value: "eng", Target: "Platform"},
		{Kind: "team", Attribute: "groups", Operator: "equals", Value: "ml", Target: "Research"}, // doesn't exist yet
		{Kind: "business_unit", Attribute: "dept", Operator: "equals", Value: "fin", Target: "Finance"},
	} {
		rule.ID, rule.ProviderID, rule.Position = string(rune('a'+i)), "kc", i
		db.Create(&rule)
	}
	acc := accounts.New(db)
	acc.Grants = NewGrants(s)
	signIn := func(groups []any, dept string) *store.User {
		t.Helper()
		u, err := acc.SignIn(ctx, accounts.Identity{ProviderID: "kc", Subject: "s1", Claims: map[string]any{
			"sub": "s1", "email": "carol@x.io", "email_verified": true, "groups": groups, "dept": dept}})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	teamNames := func(userID string) map[string]string {
		gs, _ := s.UserTeams(ctx, userID)
		out := map[string]string{}
		for _, g := range gs {
			out[g.Name] = g.Source
		}
		return out
	}

	u := signIn([]any{"eng", "ml"}, "fin")
	got := teamNames(u.ID)
	if got["Platform"] != store.SourceClaims || got["Research"] != store.SourceClaims || len(got) != 2 {
		t.Fatalf("teams after first sign-in: %v", got)
	}
	if len(r.teams) != 1 {
		t.Fatalf("created team not reloaded upstream: %v", r.teams)
	}
	bus, _ := s.UserBusinessUnits(ctx, u.ID)
	if len(bus) != 1 || bus[0].Name != "Finance" || bus[0].Source != store.SourceClaims {
		t.Fatalf("business units: %+v", bus)
	}
	if len(*changed) == 0 {
		t.Fatal("principal cache not told")
	}

	// A manual membership of a team the IdP doesn't grant is left alone; one
	// the IdP grants is taken over.
	if err := s.AddTeamMember(ctx, "t2", u.ID, "", ""); err != nil {
		t.Fatal(err)
	}
	db.Model(&store.TeamMember{}).Where("user_id = ? AND team_id = ?", u.ID, "t1").Update("source", store.SourceManual)
	u = signIn([]any{"eng"}, "")
	got = teamNames(u.ID)
	if got["Platform"] != store.SourceClaims || got["Data"] != store.SourceManual || got["Research"] != "" {
		t.Fatalf("teams after the IdP dropped ml: %v", got)
	}
	if bus, _ := s.UserBusinessUnits(ctx, u.ID); len(bus) != 0 {
		t.Fatalf("business unit kept after the IdP dropped it: %+v", bus)
	}
	// The created team itself is kept.
	var n int64
	db.Table("governance_teams").Where("name = ?", "Research").Count(&n)
	if n != 1 {
		t.Fatal("auto-created team disappeared")
	}
}
