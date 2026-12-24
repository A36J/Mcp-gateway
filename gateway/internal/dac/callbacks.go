package dac

import (
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/storehooks"
	"gorm.io/gorm"
)

// current is the resolver the store callbacks bump (set by the auth layer
// once it is installed; callbacks run before that are harmless).
var current atomic.Pointer[Resolver]

// SetCurrent makes r the resolver store changes invalidate.
func SetCurrent(r *Resolver) { current.Store(r) }

// listeners are told of the same invalidations (e.g. the profile index).
var listeners atomic.Pointer[[]func()]

// OnInvalidate adds a function called whenever a write invalidates the
// resolver.
func OnInvalidate(f func()) {
	for {
		old := listeners.Load()
		var next []func()
		if old != nil {
			next = append(next, *old...)
		}
		next = append(next, f)
		if listeners.CompareAndSwap(old, &next) {
			return
		}
	}
}

func invalidate(r *Resolver) {
	if r != nil {
		r.Bump()
	}
	if ls := listeners.Load(); ls != nil {
		for _, f := range *ls {
			f()
		}
	}
}

// Settle runs a write request and invalidates once more if it changed who
// sees what. The callbacks below fire inside the write's transaction, so a
// read that lands before the commit would otherwise cache the old answer
// until the TTL.
func (r *Resolver) Settle(write func()) {
	before := r.epoch.Load()
	defer func() {
		if r.epoch.Load() != before {
			invalidate(r)
		}
	}()
	write()
}

// invalidating are the tables whose writes change who sees what.
var invalidating = map[string]bool{
	"governance_teams": true, "governance_customers": true, "governance_virtual_keys": true,
	"gw_team_members": true, "gw_business_unit_members": true, "gw_team_customers": true,
	"gw_business_unit_customers": true, "gw_business_units": true, "gw_virtual_key_users": true,
}

// RegisterCallbacks is a storehooks.PoolOpenedFn: it adds the gateway's
// callbacks to the config store's pool. Register it before Bootstrap, as
// pools opened earlier are not replayed.
//   - Virtual keys created by a signed-in user record them as creator, so
//     an own-data caller can see (and upstream can re-read) the key they
//     just made. Upstream never sets created_by_user_id itself.
//   - Writes to the org tables bump the resolver's epoch.
func RegisterCallbacks(role storehooks.Role, db *gorm.DB) {
	if role != storehooks.RoleConfig || db == nil {
		return
	}
	cb := db.Callback()
	_ = cb.Create().Before("gorm:create").Register("gateway:vk_created_by", stampCreator)
	bump := func(tx *gorm.DB) {
		if tx.Error == nil && tx.Statement != nil && invalidating[tx.Statement.Table] {
			invalidate(current.Load())
		}
	}
	_ = cb.Create().After("gorm:create").Register("gateway:dac_bump_create", bump)
	_ = cb.Update().After("gorm:update").Register("gateway:dac_bump_update", bump)
	_ = cb.Delete().After("gorm:delete").Register("gateway:dac_bump_delete", bump)
	_ = cb.Raw().After("gorm:raw").Register("gateway:dac_bump_raw", bump)
}

func stampCreator(tx *gorm.DB) {
	if tx.Statement == nil || tx.Statement.Context == nil {
		return
	}
	vk, ok := tx.Statement.Dest.(*tables.TableVirtualKey)
	if !ok || vk == nil || vk.CreatedByUserID != nil {
		return
	}
	if uid, _ := tx.Statement.Context.Value(schemas.BifrostContextKeyUserID).(string); uid != "" {
		vk.CreatedByUserID = &uid
	}
}
