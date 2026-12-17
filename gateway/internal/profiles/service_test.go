package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
)

func input(t *testing.T, raw string) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func TestServiceLifecycle(t *testing.T) {
	db := testDB(t)
	rl := &fakeReload{}
	idx := &Index{DB: db}
	svc := &Service{DB: db, Index: idx, Mat: &Materializer{DB: db, Reload: rl}}
	ctx := context.Background()

	p, err := svc.Create(ctx, input(t, `{"name":"Dev","budgets":[{"max_limit":10,"reset_duration":"1d"}],
		"provider_configs":[{"provider_name":"openai","allowed_models":["*"]}],"mcp_servers":[{"mcp_server_id":"fs"}],
		"auto_rotation_interval":"30d"}`), "admin")
	if err != nil {
		t.Fatal(err)
	}
	v := ViewOf(p)
	if v.Version != 1 || len(v.MCPConfigs) != 1 || v.MCPConfigs[0].ToolsToExecute[0] != "*" || v.NextRotationAt == nil {
		t.Fatalf("created: %+v", v)
	}
	if _, err := svc.Create(ctx, input(t, `{"name":"Dev"}`), "admin"); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: %v", err)
	}

	inst, created, err := svc.Assign(ctx, "u1", p.ID, store.SourceManual, "", nil)
	if err != nil || !created {
		t.Fatalf("assign: %v %v", created, err)
	}
	if _, created, _ := svc.Assign(ctx, "u1", p.ID, store.AssignRole, "3", nil); created {
		t.Error("a second source created a second copy")
	}
	snap := idx.Get(ctx)
	if got := snap.UserInstances("u1"); len(got) != 1 || got[0].ID != inst.ID {
		t.Fatalf("snapshot: %+v", got)
	}
	var budgetRows []tables.TableBudget
	db.Find(&budgetRows)
	if len(budgetRows) != 1 {
		t.Fatalf("budget rows: %d", len(budgetRows))
	}
	db.Model(&tables.TableBudget{}).Where("id = ?", budgetRows[0].ID).UpdateColumn("current_usage", 4)

	// An edit doesn't reach the copy until propagated; propagation keeps usage.
	p, err = svc.Update(ctx, p.ID, input(t, `{"budgets":[{"max_limit":25,"reset_duration":"1d"}]}`), "admin")
	if err != nil || p.Version != 2 {
		t.Fatalf("update: %v %d", err, p.Version)
	}
	var b tables.TableBudget
	db.First(&b, "id = ?", budgetRows[0].ID)
	if b.MaxLimit != 10 {
		t.Errorf("edit reached the copy before propagation: %v", b.MaxLimit)
	}
	res, err := svc.Propagate(ctx, p.ID, PropagateRequest{Fields: []string{"budgets"}, DryRun: true})
	if err != nil || res.Applied || res.AffectedUsers != 1 {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	res, err = svc.Propagate(ctx, p.ID, PropagateRequest{Fields: []string{"budgets"}})
	if err != nil || !res.Applied {
		t.Fatalf("propagate: %+v %v", res, err)
	}
	db.First(&b, "id = ?", budgetRows[0].ID)
	if b.MaxLimit != 25 || b.CurrentUsage != 4 {
		t.Errorf("after propagate: max %v usage %v", b.MaxLimit, b.CurrentUsage)
	}
	if _, err := svc.Propagate(ctx, p.ID, PropagateRequest{Fields: []string{"mcp_tool_groups"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown field accepted: %v", err)
	}

	// Groups: one profile each.
	if _, err := svc.AttachGroup(ctx, store.HolderTeam, "T1", p.ID); err != nil {
		t.Fatal(err)
	}
	if g := idx.Get(ctx).GroupInstance(store.HolderTeam, "T1"); g == nil {
		t.Fatal("group copy missing from the snapshot")
	}
	svc.LegacyLimits = func(_ context.Context, kind, id string) bool { return id == "T2" }
	if _, err := svc.AttachGroup(ctx, store.HolderTeam, "T2", p.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("legacy limits not refused: %v", err)
	}

	if err := svc.Delete(ctx, p.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("deleted a held profile: %v", err)
	}
	// Removing the last source removes the copy and its rows.
	if removed, _ := svc.Unassign(ctx, "u1", p.ID, store.SourceManual); removed {
		t.Error("copy removed while a role assignment remains")
	}
	if removed, _ := svc.Unassign(ctx, "u1", p.ID, store.AssignRole); !removed {
		t.Error("copy kept with no assignment left")
	}
	if err := svc.DetachGroup(ctx, store.HolderTeam, "T1"); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&tables.TableModelConfig{}).Count(&n)
	if n != 0 {
		t.Errorf("model configs left: %d", n)
	}
	if err := svc.Delete(ctx, p.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
	c, err := svc.Clone(ctx, p.ID, "x", nil, "admin")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("clone of a deleted profile: %+v %v", c, err)
	}
}

func TestOverrideSurvivesPropagation(t *testing.T) {
	db := testDB(t)
	idx := &Index{DB: db}
	svc := &Service{DB: db, Index: idx, Mat: &Materializer{DB: db, Reload: &fakeReload{}}}
	ctx := context.Background()
	p, err := svc.Create(ctx, input(t, `{"name":"Dev","budgets":[{"max_limit":10,"reset_duration":"1d"}]}`), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Assign(ctx, "u1", p.ID, store.SourceManual, "", nil); err != nil {
		t.Fatal(err)
	}
	tmpl := ViewOf(p).Budgets[0].ID
	b, err := svc.Override(ctx, "u1", p.ID, tmpl, 5, "forever", 0)
	if err != nil || b.EffectiveMaxLimit() != 15 {
		t.Fatalf("override: %v %v", b, err)
	}
	if _, err := svc.Override(ctx, "u1", p.ID, tmpl, 5, "cycles", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("cycles without a count: %v", err)
	}
	if _, err := svc.Override(ctx, "u2", p.ID, tmpl, 5, "forever", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("another user's budget: %v", err)
	}
	svc.Update(ctx, p.ID, input(t, `{"budgets":[{"max_limit":20,"reset_duration":"1d"}]}`), "a")
	svc.Propagate(ctx, p.ID, PropagateRequest{Fields: []string{"budgets"}})
	var row tables.TableBudget
	db.First(&row, "id = ?", b.ID)
	if row.MaxLimit != 20 || row.EffectiveMaxLimit() != 25 {
		t.Errorf("after propagate: max %v effective %v", row.MaxLimit, row.EffectiveMaxLimit())
	}
	if b, _ := svc.Override(ctx, "u1", p.ID, b.ID, 0, "", 0); b.EffectiveMaxLimit() != 20 {
		t.Errorf("cleared override: %v", b.EffectiveMaxLimit())
	}
}

type fakeRotator struct{ n map[string]int }

func (f *fakeRotator) RotateVirtualKey(_ context.Context, id string) (*tables.TableVirtualKey, error) {
	f.n[id]++
	return &tables.TableVirtualKey{ID: id}, nil
}

func TestScheduledRotation(t *testing.T) {
	db := testDB(t)
	svc := &Service{DB: db, Index: &Index{DB: db}, Mat: &Materializer{DB: db}}
	ctx := context.Background()
	p, err := svc.Create(ctx, input(t, `{"name":"Rot","auto_rotation_interval":"1h"}`), "a")
	if err != nil {
		t.Fatal(err)
	}
	svc.Assign(ctx, "u1", p.ID, store.SourceManual, "", nil)
	db.Create(&store.VirtualKeyUser{VirtualKeyID: "vk1", UserID: "u1"})
	db.Create(&store.VirtualKeyUser{VirtualKeyID: "vk-other", UserID: "u2"})
	r := &fakeRotator{n: map[string]int{}}
	if n, _ := svc.RotateDue(ctx, r); n != 0 {
		t.Fatalf("rotated before due: %d", n)
	}
	later := time.Now().UTC().Add(3*time.Hour + time.Minute)
	svc.Now = func() time.Time { return later }
	if n, _ := svc.RotateDue(ctx, r); n != 1 || r.n["vk1"] != 1 || r.n["vk-other"] != 0 {
		t.Fatalf("due rotation: %d %v", n, r.n)
	}
	if n, _ := svc.RotateDue(ctx, r); n != 0 {
		t.Errorf("rotated twice for one schedule: %d", n)
	}
	got, _ := svc.Get(ctx, p.ID)
	if got.NextRotationAt == nil || !got.NextRotationAt.After(later) || got.LastRotationAt == nil {
		t.Errorf("schedule not advanced: %v", got.NextRotationAt)
	}
}
