package gwauth

import (
	"context"
	"errors"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"gorm.io/gorm"
)

// installProfiles sets up access profiles and swaps in the governance
// store that enforces them (note 10 §5). Any failure refuses startup: the
// plain store would grant users nothing and charge no profile.
func (h *Handler) installProfiles(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger, db *gorm.DB) error {
	idx := &profiles.Index{DB: db}
	dac.OnInvalidate(idx.Bump)
	if prev := h.Org.OnChange; prev != nil {
		h.Org.OnChange = func(ids ...string) { prev(ids...); idx.Bump() }
	} else {
		h.Org.OnChange = func(...string) { idx.Bump() }
	}
	mat := &profiles.Materializer{DB: db, Reload: s}
	h.Profiles = &profiles.Service{DB: db, Index: idx, Mat: mat, Catalog: dbCatalog{db}, LegacyLimits: legacyLimits(db)}
	var local *governance.LocalGovernanceStore
	_, err := profiles.SwapGovernance(ctx, s, logger, func(l *governance.LocalGovernanceStore) governance.GovernanceStore {
		local = l
		h.GovStore = &profiles.Store{LocalGovernanceStore: l, Live: s.Config.LiveStore, Index: idx,
			OrgOf: h.DAC.Org, StampOwner: h.stampOwner, Intersect: s.Config.ShouldIntersectEntityAccessProfiles}
		return h.GovStore
	})
	if err != nil {
		return err
	}
	mat.Reset = usageResetter{local}
	lateProfiles.Store(h.Profiles)
	lateGov.Store(h.GovStore)
	if s.GovernanceHandler != nil {
		s.GovernanceHandler.SetExternalGovernanceBatchResolver(batchResolver)
		s.GovernanceHandler.SetExternalEntityGovernanceResolver(entityResolver)
	}
	h.Hooks = append(h.Hooks, h.profileGuard, h.standaloneGuard)
	h.Profiles.Keys = keyMinter{s}
	h.applyFileProfiles(ctx, s, logger)
	// Scheduled rotation of managed keys, with upstream's own rotator
	// (cooldown and previous-value grace).
	if rot, err := handlers.NewVirtualKeyRotator(s.Config.ConfigStore, s, s.Config.LiveStore); err == nil {
		go h.Profiles.RunRotation(ctx, rot, time.Minute, func(err error) { logger.Warn("gateway: key rotation: %v", err) })
	} else {
		logger.Warn("gateway: scheduled key rotation is off: %v", err)
	}
	// Sign-in: IdP mapping rules grant profiles too, and a role the IdP
	// sets brings its default profile.
	h.Accounts.Grants = chainGrants{h.Accounts.Grants, profiles.NewGrants(h.Profiles)}
	prevChange := h.Accounts.OnChange
	h.Accounts.OnChange = func(ctx context.Context, c accounts.AccountChange) {
		if prevChange != nil {
			prevChange(ctx, c)
		}
		_ = h.Profiles.RoleChanged(ctx, c.UserID, c.RoleBefore, c.RoleAfter)
	}
	return nil
}

// chainGrants runs several sign-in grant sinks in order.
type chainGrants []accounts.GrantSink

func (c chainGrants) ApplyGrants(ctx context.Context, tx *gorm.DB, userID string, d identity.Decision) error {
	for _, g := range c {
		if err := g.ApplyGrants(ctx, tx, userID, d); err != nil {
			return err
		}
	}
	return nil
}

func (c chainGrants) Committed(ctx context.Context, userID string) {
	for _, g := range c {
		if cm, ok := g.(accounts.GrantCommitter); ok {
			cm.Committed(ctx, userID)
		}
	}
}

// usageResetter clears in-memory usage on the live store.
type usageResetter struct {
	l *governance.LocalGovernanceStore
}

func (u usageResetter) ResetBudget(ctx context.Context, id string) {
	u.l.ResetBudgetUsageInMemory(ctx, id)
}

func (u usageResetter) ResetRateLimit(ctx context.Context, id string) {
	now := time.Now()
	u.l.RebaseRateLimit(ctx, id, 0, 0, &now, &now)
}

// dbCatalog resolves the names a profile refers to from upstream's tables.
type dbCatalog struct{ db *gorm.DB }

func (c dbCatalog) MCPClientID(ref string) string {
	var row struct{ ClientID string }
	if c.db.Table("config_mcp_clients").Select("client_id").Where("client_id = ? OR name = ?", ref, ref).Limit(1).Scan(&row).Error != nil {
		return ""
	}
	return row.ClientID
}

func (c dbCatalog) VirtualMCPID(name string) uint {
	var row struct{ ID uint }
	c.db.Table("enterprise_mcp_tool_groups").Select("id").Where("name = ?", name).Limit(1).Scan(&row)
	return row.ID
}

func (c dbCatalog) VirtualMCPExists(id uint) bool {
	var n int64
	c.db.Table("enterprise_mcp_tool_groups").Where("id = ?", id).Count(&n)
	return n > 0
}

func (c dbCatalog) RelayRoutes(name string) ([]string, bool) {
	var n int64
	c.db.Table("config_relays").Where("name = ?", name).Count(&n)
	if n == 0 {
		return nil, false
	}
	var ids []string
	c.db.Table("config_relay_routes").Where("relay_name = ?", name).Pluck("id", &ids)
	return ids, true
}

// legacyLimits reports whether a group has budgets or a rate limit of its
// own.
func legacyLimits(db *gorm.DB) func(ctx context.Context, kind, id string) bool {
	return func(ctx context.Context, kind, id string) bool {
		q := db.WithContext(ctx).Session(&gorm.Session{NewDB: true})
		ct := map[string][2]string{
			store.HolderTeam:         {"team_id", "governance_teams"},
			store.HolderCustomer:     {"customer_id", "governance_customers"},
			store.HolderBusinessUnit: {"business_unit_id", "gw_business_units"},
		}[kind]
		col, table := ct[0], ct[1]
		if col == "" {
			return false
		}
		var n int64
		if q.Migrator().HasColumn("governance_budgets", col) {
			q.Table("governance_budgets").Where(col+" = ?", id).Count(&n)
		}
		if n > 0 {
			return true
		}
		q = db.WithContext(ctx).Session(&gorm.Session{NewDB: true})
		q.Table(table).Where("id = ? AND rate_limit_id IS NOT NULL AND rate_limit_id <> ''", id).Count(&n)
		return n > 0
	}
}

// applyFileProfiles applies config.json's access_profile on teams and
// customers, for the entries the last config load wrote (note 10 §1.2):
// a name attaches that profile, an empty value on a changed entry
// detaches. Profiles are matched by name and never created.
func (h *Handler) applyFileProfiles(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger) {
	apply := func(kind, id, name string) {
		if name == "" {
			if err := h.Profiles.DetachGroup(ctx, kind, id); err != nil && !errors.Is(err, profiles.ErrNotFound) {
				logger.Warn("gateway: config.json %s %s: detaching its access profile: %v", kind, id, err)
			}
			return
		}
		p, err := h.Profiles.ByName(ctx, name)
		if err != nil {
			logger.Warn("gateway: config.json %s %s names access profile %q, which doesn't exist; skipped", kind, id, name)
			return
		}
		if _, err := h.Profiles.AttachGroup(ctx, kind, id, p.ID); err != nil {
			logger.Warn("gateway: config.json %s %s: attaching access profile %q: %v", kind, id, name, err)
		}
	}
	for _, t := range s.Config.GovernanceFileSync.Teams {
		apply(store.HolderTeam, t.ID, t.AccessProfile)
	}
	for _, c := range s.Config.GovernanceFileSync.Customers {
		apply(store.HolderCustomer, c.ID, c.AccessProfile)
	}
}
