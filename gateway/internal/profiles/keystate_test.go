package profiles

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/plugins/governance"
)

// A key governed by a profile, its person's or its team's, still ends when
// the key itself expires or is switched off.
func TestGovernedKeyStateCounts(t *testing.T) {
	ctx, log := context.Background(), bifrost.NewDefaultLogger(schemas.LogLevelError)
	cs, err := configstore.NewConfigStore(ctx, &configstore.Config{Enabled: true, Type: configstore.ConfigStoreTypeSQLite,
		Config: &configstore.SQLiteConfig{Path: filepath.Join(t.TempDir(), "config.db")}}, log)
	if err != nil {
		t.Fatal(err)
	}
	db := cs.DB()
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Create(&store.User{ID: "u1", Name: "Dora", Email: "dora@example.com", Status: "active"}).Error)
	must(db.Create(&store.AccessProfile{ID: 1, Name: "p", IsActive: true, Version: 1, Tags: "[]"}).Error)
	must(db.Create(&store.ProfileInstance{ID: 1, ProfileID: 1, HolderKind: store.HolderUser, HolderID: "u1", IsActive: true, Spec: "{}"}).Error)
	must(db.Create(&store.ProfileInstance{ID: 2, ProfileID: 1, HolderKind: store.HolderTeam, HolderID: "t1", IsActive: true, Spec: "{}"}).Error)
	must(cs.CreateTeam(ctx, &tables.TableTeam{ID: "t1", Name: "Team"}))

	past, future := time.Now().Add(-3*time.Second), time.Now().Add(time.Hour)
	states := map[string]struct {
		expires         *time.Time
		off             bool
		active, expired bool
	}{
		"live":    {expires: &future, active: true},
		"forever": {active: true},
		"expired": {expires: &past, active: true, expired: true},
		"off":     {expires: &future, off: true},
	}
	owners := []string{"person", "subscription", "team"}
	for name, st := range states {
		for _, owner := range owners {
			id := owner + "-" + name
			vk := &tables.TableVirtualKey{ID: id, Name: id, Value: *schemas.NewSecretVar("sk-bf-" + id), IsActive: schemas.Ptr(!st.off), ExpiresAt: st.expires}
			if owner == "team" {
				vk.TeamID = schemas.Ptr("t1")
			}
			must(cs.CreateVirtualKey(ctx, vk))
			if owner != "team" {
				must(db.Create(&store.VirtualKeyUser{VirtualKeyID: id, UserID: "u1", OwnLogin: owner == "subscription"}).Error)
			}
		}
	}
	live, err := livestore.New()
	must(err)
	t.Cleanup(live.Close)
	must(live.LoadAll(ctx, db))
	local, err := governance.NewLocalGovernanceStore(ctx, log, cs, live, nil)
	must(err)
	owned := ""
	s := &Store{LocalGovernanceStore: local, Live: live, Index: &Index{DB: db},
		StampOwner: func(_ *schemas.BifrostContext, o Owner) { owned = o.ID }}
	for name, st := range states {
		for _, owner := range owners {
			owned = ""
			bc := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
			bc.SetGrant(grant.New())
			bc.Grant().SetIdentity(grant.NewIdentity(grant.NewCredential(grant.CredentialVirtualKey, "sk-bf-"+owner+"-"+name), nil, nil, nil, nil, nil, nil))
			permits, _, _, _ := s.ResolvePermits(bc)
			if len(permits) == 0 {
				t.Errorf("%s %s: no permit, which reads as unrestricted", owner, name)
				continue
			}
			p := permits[0]
			if p.IsActive() != st.active || p.IsExpired() != st.expired {
				t.Errorf("%s %s: active %v, expired %v", owner, name, p.IsActive(), p.IsExpired())
			}
			// Refusals read "virtual key has expired", which clients renew on.
			if (!st.active || st.expired) && p.Type() != string(grant.PermitVirtualKey) {
				t.Errorf("%s %s: refused as a %s", owner, name, p.Type())
			}
			if (!st.active || st.expired) && len(permits) < 2 {
				t.Errorf("%s %s: routing has no profile to find a provider in", owner, name)
			}
			refusal, known := s.EndedKey(ctx, "sk-bf-"+owner+"-"+name)
			if want := map[string]string{"expired": "virtual key has expired", "off": "virtual key is inactive"}[name]; !known || refusal != want {
				t.Errorf("%s %s: refusal %q, known %v", owner, name, refusal, known)
			}
			if owner != "team" && owned != "u1" {
				t.Errorf("%s %s: the person isn't named", owner, name)
			}
		}
	}
}
