// Package dac is data access control: which rows a caller may see, per
// resource, under the five scopes (own, team, business unit, customer, all).
// Design: notes/research/09-dac-integration.md; semantics 06 §3 and
// decision 17 (D1–D4).
//
// The resolver turns a user into id sets (users, teams, business units,
// customers, virtual keys they may see); Expr turns those sets into a SQL
// predicate chosen per table when upstream's stores build their queries.
package dac

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/queryscope"
	"gorm.io/gorm"
)

// Upstream tables the resolver reads.
const (
	teamsTable = "governance_teams"
	vkTable    = "governance_virtual_keys"
)

// Org is where a user sits: the teams and business units they belong to,
// and the customers those link to.
type Org struct {
	Teams, BusinessUnits, Customers []string
}

// Vis is what a user may see under one scope. Every list excludes "".
type Vis struct {
	Scope   string
	Subject string
	Org     Org
	Users   []string // U
	Teams   []string // T (for the teams table, Org.Teams is added: D1)
	BUs     []string // B
	Custs   []string // C
	Keys    []string // K: keys owned by or created by visible users, or owned by visible BUs
}

// Resolver computes and caches Org and Vis per user. Any change to the
// tables they come from bumps the epoch (Bump), which drops every entry;
// a TTL is the backstop for changes made behind our back.
type Resolver struct {
	DB  *gorm.DB
	TTL time.Duration

	epoch atomic.Uint64
	mu    sync.Mutex
	cache map[string]*entry
}

type entry struct {
	epoch   uint64
	expires time.Time
	org     *Org
	vis     map[string]*Vis
}

// NewResolver returns a resolver over the config database.
func NewResolver(db *gorm.DB) *Resolver {
	return &Resolver{DB: db, TTL: time.Minute, cache: map[string]*entry{}}
}

// Bump invalidates every cached principal.
func (r *Resolver) Bump() { r.epoch.Add(1) }

func (r *Resolver) entry(userID string) *entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.cache[userID]
	now := time.Now()
	if e == nil || e.epoch != r.epoch.Load() || now.After(e.expires) {
		if len(r.cache) > 10000 {
			r.cache = map[string]*entry{}
		}
		e = &entry{epoch: r.epoch.Load(), expires: now.Add(r.TTL), vis: map[string]*Vis{}}
		r.cache[userID] = e
	}
	return e
}

// Org returns where the user sits.
func (r *Resolver) Org(ctx context.Context, userID string) Org {
	e := r.entry(userID)
	r.mu.Lock()
	if e.org != nil {
		o := *e.org
		r.mu.Unlock()
		return o
	}
	r.mu.Unlock()
	o := r.loadOrg(ctx, userID)
	r.mu.Lock()
	e.org = &o
	r.mu.Unlock()
	return o
}

// Vis returns what the user may see under scope; nil for all-data.
func (r *Resolver) Vis(ctx context.Context, userID, scope string) *Vis {
	if scope == store.DACAll {
		return nil
	}
	e := r.entry(userID)
	r.mu.Lock()
	if v := e.vis[scope]; v != nil {
		r.mu.Unlock()
		return v
	}
	r.mu.Unlock()
	v := r.loadVis(ctx, userID, scope, r.Org(ctx, userID))
	r.mu.Lock()
	e.vis[scope] = v
	r.mu.Unlock()
	return v
}

func (r *Resolver) db(ctx context.Context) *gorm.DB {
	return r.DB.WithContext(ctx).Session(&gorm.Session{NewDB: true})
}

// pluck runs "SELECT col FROM table WHERE where IN ids" (one bound list).
func (r *Resolver) pluck(ctx context.Context, table, col, where string, ids []string) []string {
	if len(ids) == 0 || !r.DB.Migrator().HasTable(table) {
		return nil
	}
	db := r.db(ctx)
	frag, arg := queryscope.InStrings(db, where, ids)
	var out []string
	db.Table(table).Where(frag, arg).Where(col+" IS NOT NULL AND "+col+" <> ''").Distinct(col).Pluck(col, &out)
	return out
}

func (r *Resolver) loadOrg(ctx context.Context, userID string) Org {
	var o Org
	db := r.db(ctx)
	db.Model(&store.TeamMember{}).Where("user_id = ?", userID).Pluck("team_id", &o.Teams)
	db = r.db(ctx)
	db.Model(&store.BusinessUnitMember{}).Where("user_id = ?", userID).Pluck("business_unit_id", &o.BusinessUnits)
	o.Customers = union(
		r.pluck(ctx, "gw_team_customers", "customer_id", "team_id", o.Teams),
		r.pluck(ctx, teamsTable, "customer_id", "id", o.Teams),
		r.pluck(ctx, "gw_business_unit_customers", "customer_id", "business_unit_id", o.BusinessUnits),
	)
	o.Teams, o.BusinessUnits = clean(o.Teams), clean(o.BusinessUnits)
	return o
}

func (r *Resolver) loadVis(ctx context.Context, userID, scope string, o Org) *Vis {
	v := &Vis{Scope: scope, Subject: userID, Org: o}
	switch scope {
	case store.DACTeam:
		v.Teams = o.Teams
	case store.DACBusinessUnit:
		v.BUs = o.BusinessUnits
	case store.DACCustomer:
		v.Custs = o.Customers
		// Teams and BUs linked to those customers, plus the caller's own (D4).
		v.Teams = union(o.Teams,
			r.pluck(ctx, "gw_team_customers", "team_id", "customer_id", v.Custs),
			r.pluck(ctx, teamsTable, "id", "customer_id", v.Custs))
		v.BUs = union(o.BusinessUnits, r.pluck(ctx, "gw_business_unit_customers", "business_unit_id", "customer_id", v.Custs))
	case store.DACOwn:
	default:
		// Unknown scope: own data only (fail narrow).
		v.Scope = store.DACOwn
	}
	v.Users = union([]string{userID},
		r.pluck(ctx, "gw_team_members", "user_id", "team_id", v.Teams),
		r.pluck(ctx, "gw_business_unit_members", "user_id", "business_unit_id", v.BUs))
	v.Keys = union(
		r.pluck(ctx, "gw_virtual_key_users", "virtual_key_id", "user_id", v.Users),
		r.pluck(ctx, vkTable, "id", "created_by_user_id", v.Users),
		r.pluck(ctx, vkTable, "id", "business_unit_id", v.BUs))
	return v
}

// union merges id lists, dropping "" and duplicates, in a stable order.
func union(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, id := range l {
			if id != "" && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

func clean(ids []string) []string { return union(ids) }

// Names returns the names of ids in table, in the order of ids ("" for an
// id that no longer exists).
func (r *Resolver) Names(ctx context.Context, table string, ids []string) []string {
	if len(ids) == 0 || !r.DB.Migrator().HasTable(table) {
		return nil
	}
	var rows []struct{ ID, Name string }
	db := r.db(ctx)
	frag, arg := queryscope.InStrings(db, "id", ids)
	db.Table(table).Select("id, name").Where(frag, arg).Scan(&rows)
	byID := map[string]string{}
	for _, row := range rows {
		byID[row.ID] = row.Name
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = byID[id]
	}
	return out
}
