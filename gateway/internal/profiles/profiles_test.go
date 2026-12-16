package profiles

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func init() {
	tables.RegisterModelConfigScope(tables.ModelConfigScopeAccessProfile)
	tables.RegisterModelConfigScope(tables.ModelConfigScopeEntityAccessProfile)
}

// testDB is a migrated database with upstream's governance limit tables:
// SQLite, or Postgres when GW_TEST_POSTGRES_DSN is set.
func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), DisableForeignKeyConstraintWhenMigrating: true}
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if dsn := os.Getenv("GW_TEST_POSTGRES_DSN"); dsn != "" {
		if db, err = gorm.Open(postgres.Open(dsn), cfg); err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public").Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&tables.TableRateLimit{}, &tables.TableModelConfig{}, &tables.TableBudget{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func i64(v int64) *int64   { return &v }
func str(v string) *string { return &v }

func TestSpecNormalize(t *testing.T) {
	s := Spec{
		Budgets:   []Budget{{MaxLimit: 10, ResetDuration: "1d"}},
		RateLimit: &RateLimit{RequestMaxLimit: i64(100), RequestResetDuration: str("1h")},
		ProviderConfigs: []ProviderConfig{
			{ProviderName: "openai", AllowedModels: []string{"*"}, Budgets: []Budget{{MaxLimit: 5, ResetDuration: "1M"}}},
			{ProviderName: "anthropic"},
		},
		VirtualMCPs: []VirtualMCPLink{{VirtualMCPID: 3}, {VirtualMCPID: 3}},
	}
	if err := s.Normalize(nil, nil); err != nil {
		t.Fatal(err)
	}
	if !s.ProviderConfigs[0].AllModelsAllowed || s.ProviderConfigs[0].ID != 1 || s.ProviderConfigs[1].ID != 2 {
		t.Errorf("provider configs: %+v", s.ProviderConfigs)
	}
	if s.Budgets[0].ID == "" || s.Budgets[0].Scope != "total" || s.ProviderConfigs[0].Budgets[0].Scope != "provider:openai" {
		t.Errorf("budget ids/scopes: %+v", s)
	}
	if len(s.VirtualMCPs) != 1 {
		t.Errorf("virtual MCPs are a set: %+v", s.VirtualMCPs)
	}
	if lines := s.Lines(); len(lines) != 2 || lines[0].Key != "total" || lines[1].Key != "provider:openai" {
		t.Errorf("lines: %+v", lines)
	}

	// An edit that omits IDs keeps them, matched by window.
	next := Spec{
		Budgets:         []Budget{{MaxLimit: 20, ResetDuration: "1d"}},
		ProviderConfigs: []ProviderConfig{{ProviderName: "anthropic"}, {ProviderName: "bedrock"}},
	}
	if err := next.Normalize(nil, &s); err != nil {
		t.Fatal(err)
	}
	if next.Budgets[0].ID != s.Budgets[0].ID || next.ProviderConfigs[0].ID != 2 || next.ProviderConfigs[1].ID != 3 {
		t.Errorf("ids not kept: %+v", next)
	}

	for name, bad := range map[string]Spec{
		"zero budget":      {Budgets: []Budget{{MaxLimit: 0, ResetDuration: "1d"}}},
		"bad window":       {Budgets: []Budget{{MaxLimit: 1, ResetDuration: "2d"}}},
		"two daily":        {Budgets: []Budget{{MaxLimit: 1, ResetDuration: "1d"}, {MaxLimit: 2, ResetDuration: "1d"}}},
		"quarter cfg":      {Budgets: []Budget{{MaxLimit: 1, ResetDuration: "1M", ResetConfig: &tables.BudgetResetConfig{QuarterStartMonth: 4}}}},
		"rate quarter":     {RateLimit: &RateLimit{TokenMaxLimit: i64(1), TokenResetDuration: str("1Q")}},
		"empty rate":       {RateLimit: &RateLimit{}},
		"provider twice":   {ProviderConfigs: []ProviderConfig{{ProviderName: "a"}, {ProviderName: "a"}}},
		"bad relay route":  {RelayConfigs: []RelayConfig{{RelayName: "r", Routes: []string{"x"}}}},
		"unnamed vmcp":     {VirtualMCPs: []VirtualMCPLink{{}}},
		"no mcp client":    {MCPConfigs: []MCPConfig{{}}},
		"no provider name": {ProviderConfigs: []ProviderConfig{{}}},
	} {
		if err := bad.Normalize(nil, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRotation(t *testing.T) {
	for in, want := range map[string]string{`"30d"`: "720h0m0s", `"12h"`: "12h0m0s", `3600000000000`: "1h0m0s", `""`: "0s", `0`: "0s"} {
		d, err := ParseRotation(json.RawMessage(in))
		if err != nil || d.String() != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	for _, bad := range []string{`"30m"`, `"400d"`, `"x"`, `5`} {
		if _, err := ParseRotation(json.RawMessage(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

type fakeReload struct{ reloaded, removed []string }

func (f *fakeReload) ReloadModelConfig(_ context.Context, id string, _ ...livestore.RefreshOption) error {
	f.reloaded = append(f.reloaded, id)
	return nil
}
func (f *fakeReload) RemoveModelConfig(_ context.Context, id string) error {
	f.removed = append(f.removed, id)
	return nil
}

func TestMaterializeKeepsUsage(t *testing.T) {
	db := testDB(t)
	rl := &fakeReload{}
	m := &Materializer{DB: db, Reload: rl}
	spec := Spec{
		Budgets:         []Budget{{MaxLimit: 10, ResetDuration: "1d"}},
		RateLimit:       &RateLimit{RequestMaxLimit: i64(100), RequestResetDuration: str("1h")},
		ProviderConfigs: []ProviderConfig{{ProviderName: "openai", AllModelsAllowed: true, Budgets: []Budget{{MaxLimit: 5, ResetDuration: "1M"}}}},
	}
	if err := spec.Normalize(nil, nil); err != nil {
		t.Fatal(err)
	}
	inst := store.ProfileInstance{ProfileID: 1, HolderKind: store.HolderUser, HolderID: "u1", Spec: spec.JSON(), IsActive: true}
	db.Create(&inst)
	apply := func(s Spec, reset bool) *Changed {
		t.Helper()
		var ch *Changed
		err := db.Transaction(func(tx *gorm.DB) (err error) {
			ch, err = m.Apply(tx, &inst, s, false, reset)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Commit(context.Background(), ch, reset); err != nil {
			t.Fatal(err)
		}
		return ch
	}
	ch := apply(spec, false)
	if len(ch.Reload) != 2 || len(ch.Budgets) != 2 || len(ch.Rates) != 1 {
		t.Fatalf("first apply: %+v", ch)
	}
	var mcs []tables.TableModelConfig
	db.Preload("Budgets").Where("scope = ? AND scope_id = ?", "access_profile", "1").Find(&mcs)
	if len(mcs) != 2 {
		t.Fatalf("model configs: %d", len(mcs))
	}
	// Spend, then raise the cap and drop the provider line.
	totalBudget := ch.Budgets[0]
	db.Model(&tables.TableBudget{}).Where("id = ?", totalBudget).UpdateColumn("current_usage", 3)
	next := Spec{Budgets: []Budget{{MaxLimit: 20, ResetDuration: "1d"}}}
	if err := next.Normalize(nil, &spec); err != nil {
		t.Fatal(err)
	}
	ch = apply(next, false)
	var b tables.TableBudget
	db.First(&b, "id = ?", totalBudget)
	if b.MaxLimit != 20 || b.CurrentUsage != 3 {
		t.Errorf("budget after edit: max %v usage %v", b.MaxLimit, b.CurrentUsage)
	}
	if len(ch.Removed) != 1 || len(rl.removed) != 1 {
		t.Errorf("provider line not removed: %+v", ch)
	}
	var count int64
	db.Model(&tables.TableRateLimit{}).Count(&count)
	if count != 0 {
		t.Errorf("rate limit left behind: %d", count)
	}
	db.Model(&tables.TableBudget{}).Count(&count)
	if count != 1 {
		t.Errorf("budgets left: %d", count)
	}
	// reset_usage clears the stored usage.
	apply(next, true)
	db.First(&b, "id = ?", totalBudget)
	if b.CurrentUsage != 0 {
		t.Errorf("reset_usage kept usage %v", b.CurrentUsage)
	}
	// Remove drops everything.
	var rm *Changed
	db.Transaction(func(tx *gorm.DB) (err error) { rm, err = m.Remove(tx, inst.ID); return })
	_ = m.Commit(context.Background(), rm, false)
	db.Model(&tables.TableModelConfig{}).Count(&count)
	if count != 0 || len(rm.Removed) != 1 {
		t.Errorf("remove left %d model configs", count)
	}
	var il int64
	db.Model(&store.InstanceLimit{}).Count(&il)
	if il != 0 || !strings.Contains(strings.Join(rl.removed, ","), rm.Removed[0]) {
		t.Errorf("instance limits left: %d", il)
	}
}
