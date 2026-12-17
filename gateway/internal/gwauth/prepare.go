package gwauth

import (
	"context"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"sync/atomic"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/maximhq/bifrost/framework/storehooks"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"gorm.io/gorm"
)

// Upstream copies some of its server's hook fields into handlers during
// Bootstrap, before Install can run (notes/research/09-dac-integration.md §5).
// Prepare sets those fields to closures that answer "nothing" until Install
// gives them the gateway's database.
var lateDB atomic.Pointer[gorm.DB]

// logsDB is the logs store's pool; redactionMappings holds reversible
// mappings until their log rows are written.
var (
	logsDB            atomic.Pointer[gorm.DB]
	redactionMappings = guardrails.NewMappings()
)

// lateProfiles is the profile service, once Install has built it.
var lateProfiles atomic.Pointer[profiles.Service]

// Prepare must be called before Bootstrap.
func Prepare(s *upstream.BifrostHTTPServer) {
	storehooks.RegisterPoolOpened(dac.RegisterCallbacks)
	// Reversible redaction mappings reach their log rows as the rows are
	// written (Reveal, note 05 §4.3).
	storehooks.RegisterPoolOpened(func(role storehooks.Role, db *gorm.DB) {
		if role == storehooks.RoleLogs && db != nil {
			logsDB.Store(db)
			guardrails.RegisterLogHook(db, redactionMappings, nil)
		}
	})
	// Access-profile copies keep their limits in upstream's model-config
	// table under these scopes.
	tables.RegisterModelConfigScope(tables.ModelConfigScopeAccessProfile)
	tables.RegisterModelConfigScope(tables.ModelConfigScopeEntityAccessProfile)
	// A group that holds a profile has no budgets or rate limit of its own:
	// upstream asks this before writing them (and at boot, from config.json).
	storehooks.RegisterPoolOpened(func(role storehooks.Role, db *gorm.DB) {
		if role == storehooks.RoleConfig && db != nil {
			guardDB.Store(db)
		}
	})
	governance.RegisterLegacyLimitGuard(legacyLimitGuard)
	s.ExternalQuotaBudgetResolver = quotaResolver
	registerProfileResolvers()
	governance.RegisterExtraScopedIDsResolver(func(ctx context.Context, vkID, userID string) []governance.ScopedID {
		svc := lateProfiles.Load()
		if svc == nil {
			return nil
		}
		var out []governance.ScopedID
		for _, r := range svc.ScopedIDs(ctx, vkID, userID) {
			out = append(out, governance.ScopedID{Scope: r.Scope, ScopeID: r.ID, Kind: grant.LimitHolderUserAccessProfileModelConfig})
		}
		return out
	})
	s.VirtualKeyAssigneeResolver = func(ctx context.Context, vkIDs []string) (map[string]*tables.AssignedUser, error) {
		db := lateDB.Load()
		out := map[string]*tables.AssignedUser{}
		if db == nil || len(vkIDs) == 0 {
			return out, nil
		}
		var rows []struct{ VirtualKeyID, ID, Name, Email string }
		err := db.WithContext(ctx).Table("gw_virtual_key_users k").Select("k.virtual_key_id, u.id, u.name, u.email").
			Joins("JOIN gw_users u ON u.id = k.user_id").Where("k.virtual_key_id IN ?", vkIDs).Scan(&rows).Error
		for _, r := range rows {
			out[r.VirtualKeyID] = &tables.AssignedUser{ID: r.ID, Name: r.Name, Email: r.Email}
		}
		return out, err
	}
	s.VirtualKeyBusinessUnitResolver = func(ctx context.Context, ids []string) (map[string]*tables.VirtualKeyBusinessUnit, error) {
		db := lateDB.Load()
		out := map[string]*tables.VirtualKeyBusinessUnit{}
		if db == nil || len(ids) == 0 {
			return out, nil
		}
		var rows []store.BusinessUnit
		err := db.WithContext(ctx).Where("id IN ?", ids).Find(&rows).Error
		for _, r := range rows {
			out[r.ID] = &tables.VirtualKeyBusinessUnit{ID: r.ID, Name: r.Name}
		}
		return out, err
	}
}

var guardDB atomic.Pointer[gorm.DB]

// legacyLimitGuard names the profile governing a team or customer, which
// then may not have limits of its own. Before our tables exist it answers
// "nothing governs".
func legacyLimitGuard(ctx context.Context, holderKind, holderID string) (string, error) {
	db := guardDB.Load()
	if db == nil || !db.Migrator().HasTable("gw_group_access_profiles") {
		return "", nil
	}
	kind := map[string]string{"team": store.HolderTeam, "customer": store.HolderCustomer, "business_unit": store.HolderBusinessUnit}[holderKind]
	if kind == "" {
		return "", nil
	}
	var row struct{ Name string }
	err := db.WithContext(ctx).Table("gw_group_access_profiles g").Select("p.name").
		Joins("JOIN gw_access_profiles p ON p.id = g.profile_id").
		Where("g.group_kind = ? AND g.group_id = ?", kind, holderID).Limit(1).Scan(&row).Error
	return row.Name, err
}

var _ handlers.VirtualKeyAssigneeResolver = (func(context.Context, []string) (map[string]*tables.AssignedUser, error))(nil)
