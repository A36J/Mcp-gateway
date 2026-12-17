package profiles

import (
	"context"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// Regression tests for the P2b review findings.
func TestReviewFixes(t *testing.T) {
	db := testDB(t)
	idx := &Index{DB: db}
	svc := &Service{DB: db, Index: idx, Mat: &Materializer{DB: db, Reload: &fakeReload{}}}
	ctx := context.Background()
	p, err := svc.Create(ctx, input(t, `{"name":"Dev","provider_configs":[{"provider_name":"openai","allowed_models":["*"]}]}`), "admin")
	if err != nil {
		t.Fatal(err)
	}
	copyOf := func(uid string) store.ProfileInstance {
		var in store.ProfileInstance
		db.Where("profile_id = ? AND holder_id = ?", p.ID, uid).Take(&in)
		return in
	}

	// Finding 5: the copy's expiry follows the assignments.
	soon := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	later := soon.Add(time.Hour)
	svc.Assign(ctx, "u1", p.ID, store.SourceManual, "", &later)
	svc.Assign(ctx, "u1", p.ID, store.SourceManual, "", &soon) // shortened
	if e := copyOf("u1").ExpiresAt; e == nil || !e.Equal(soon) {
		t.Errorf("shortened expiry: %v", e)
	}
	svc.Assign(ctx, "u1", p.ID, store.AssignIdP, "mapping", nil) // never
	if e := copyOf("u1").ExpiresAt; e != nil {
		t.Errorf("a never-expiring source left expiry %v", e)
	}
	svc.Unassign(ctx, "u1", p.ID, store.AssignIdP)
	if e := copyOf("u1").ExpiresAt; e == nil || !e.Equal(soon) {
		t.Errorf("after unassign: %v", e)
	}

	// Finding 2a: allow_all_providers reaches copies only by propagate.
	svc.Assign(ctx, "u2", p.ID, store.SourceManual, "", nil)
	tru := true
	if _, err := svc.Update(ctx, p.ID, Input{AllowAllProviders: &tru}, "admin"); err != nil {
		t.Fatal(err)
	}
	spec, _ := ParseSpec(copyOf("u2").Spec)
	if spec.AllowAllProviders == nil || *spec.AllowAllProviders {
		t.Errorf("copy flag before propagate: %v", spec.AllowAllProviders)
	}

	// Finding 6: group_ids picks the group's members, not every user.
	db.Create(&store.TeamMember{TeamID: "teamA", UserID: "u2", CreatedAt: time.Now()})
	res, err := svc.Propagate(ctx, p.ID, PropagateRequest{Fields: []string{"provider_configs"}, GroupIDs: []string{"teamA"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.UserIDs) != 1 || res.UserIDs[0] != "u2" {
		t.Errorf("group_ids propagate reached %v", res.UserIDs)
	}
	spec, _ = ParseSpec(copyOf("u2").Spec)
	if spec.AllowAllProviders == nil || !*spec.AllowAllProviders {
		t.Errorf("copy flag after propagate: %v", spec.AllowAllProviders)
	}
	spec, _ = ParseSpec(copyOf("u1").Spec)
	if spec.AllowAllProviders == nil || *spec.AllowAllProviders {
		t.Errorf("u1 was propagated: %v", spec.AllowAllProviders)
	}

	// Finding 12: duplicate budget IDs in a line are regenerated.
	bs := []Budget{{ID: "b1", MaxLimit: 1, ResetDuration: "1d"}, {ID: "b1", MaxLimit: 2, ResetDuration: "1M"}}
	if err := normBudgets(bs, "profile", nil); err != nil || bs[0].ID == bs[1].ID {
		t.Errorf("duplicate budget ids: %v %v", bs, err)
	}
}
