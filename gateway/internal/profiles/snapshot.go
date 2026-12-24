package profiles

import (
	"context"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/gorm"
)

// Snapshot is the in-memory index the request path reads: who holds which
// copy, what each copy grants, and the group links charging needs. It is
// rebuilt after any write to the tables it reads (Bump), and at most every
// snapshotTTL otherwise.
type Snapshot struct {
	Profiles  map[uint]*ProfileInfo
	Instances map[uint]*Instance
	byUser    map[string][]uint
	byGroup   map[string]uint // kind + ":" + id
	VKUser    map[string]string
	Owners    map[string]Owner // the people in VKUser, by id
	OwnLogin  map[string]bool  // keys that only accompany their owner's login
	// Group links: customers linked to a team (links and the team's own
	// customer_id) or to a business unit.
	TeamCustomers map[string][]string
	BUCustomers   map[string][]string
	// Business units' own (legacy) limits.
	BUBudgets   map[string][]string
	BURateLimit map[string]string
	// Model config ID -> the instance line it materialises.
	Lines map[string]LineRef
	Built time.Time
}

// ProfileInfo is what the request path needs of a profile.
type ProfileInfo struct {
	ID                uint
	Name              string
	Active            bool
	AllowAllProviders bool
	// DisableContentLogging: the profile's content-logging choice, nil to
	// inherit. It reaches copies at once (a logging switch, not access).
	DisableContentLogging *bool
}

// Instance is one holder's copy.
type Instance struct {
	ID         uint
	ProfileID  uint
	HolderKind string
	HolderID   string
	Active     bool
	ExpiresAt  *time.Time
	Spec       Spec
}

// LineRef locates a materialised model config.
type LineRef struct {
	InstanceID uint
	Line       string
}

// UserInstances lists a user's copies, lowest profile ID first.
func (s *Snapshot) UserInstances(userID string) []*Instance {
	var out []*Instance
	for _, id := range s.byUser[userID] {
		if in := s.Instances[id]; in != nil {
			out = append(out, in)
		}
	}
	return out
}

// GroupInstance is the copy a group holds, nil when none.
func (s *Snapshot) GroupInstance(kind, id string) *Instance {
	if iid, ok := s.byGroup[kind+":"+id]; ok {
		return s.Instances[iid]
	}
	return nil
}

// Usable reports whether a copy currently grants anything.
func (s *Snapshot) Usable(in *Instance, now time.Time) bool {
	p := s.Profiles[in.ProfileID]
	return p != nil && p.Active && in.Active && (in.ExpiresAt == nil || in.ExpiresAt.After(now))
}

const (
	snapshotTTL = 30 * time.Second
	// commitGrace: a bump fires from GORM callbacks, which run inside a
	// transaction before it commits, so a rebuild racing the commit can
	// read the old rows. A second bump this long after the first makes
	// the next request rebuild from committed data.
	commitGrace = 2 * time.Second
	// buildBackoff: after a failed rebuild, requests keep the previous
	// snapshot this long instead of each retrying against the database.
	buildBackoff = 5 * time.Second
)

// Owner is a person who owns managed keys.
type Owner struct {
	ID, Name, Email string
	Active          bool
}

// Index builds and caches snapshots.
type Index struct {
	DB *gorm.DB

	epoch      atomic.Uint64
	mu         sync.Mutex
	cur        atomic.Pointer[indexed]
	lateBump   atomic.Bool  // a delayed bump is pending
	failedAt   atomic.Int64 // unix nanos of the last failed build
	refreshing atomic.Bool  // a background TTL refresh is running
}

type indexed struct {
	snap  *Snapshot
	epoch uint64
}

// Bump marks the snapshot stale now and again after commitGrace.
func (x *Index) Bump() {
	x.epoch.Add(1)
	if x.lateBump.CompareAndSwap(false, true) {
		time.AfterFunc(commitGrace, func() {
			x.lateBump.Store(false)
			x.epoch.Add(1)
		})
	}
}

// Get returns a current snapshot. A write (epoch change) rebuilds before
// answering; a snapshot that is merely old (TTL) is served while a
// background rebuild refreshes it. A rebuild that fails keeps serving the
// previous snapshot, and isn't retried for buildBackoff.
func (x *Index) Get(ctx context.Context) *Snapshot {
	ep := x.epoch.Load()
	c := x.cur.Load()
	if c != nil && c.epoch == ep {
		if time.Since(c.snap.Built) >= snapshotTTL && x.refreshing.CompareAndSwap(false, true) {
			go func() {
				defer x.refreshing.Store(false)
				x.mu.Lock()
				defer x.mu.Unlock()
				if s, err := Build(context.Background(), x.DB); err == nil {
					x.cur.CompareAndSwap(c, &indexed{snap: s, epoch: ep})
				}
			}()
		}
		return c.snap
	}
	if c != nil && time.Since(time.Unix(0, x.failedAt.Load())) < buildBackoff {
		return c.snap
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	ep = x.epoch.Load()
	if c := x.cur.Load(); c != nil && c.epoch == ep {
		return c.snap
	}
	s, err := Build(ctx, x.DB)
	if err != nil {
		x.failedAt.Store(time.Now().UnixNano())
		if c := x.cur.Load(); c != nil {
			return c.snap
		}
		return emptySnapshot()
	}
	x.cur.Store(&indexed{snap: s, epoch: ep})
	return s
}

func emptySnapshot() *Snapshot {
	return &Snapshot{Profiles: map[uint]*ProfileInfo{}, Instances: map[uint]*Instance{}, byUser: map[string][]uint{},
		byGroup: map[string]uint{}, VKUser: map[string]string{}, Owners: map[string]Owner{}, OwnLogin: map[string]bool{}, TeamCustomers: map[string][]string{},
		BUCustomers: map[string][]string{}, BUBudgets: map[string][]string{}, BURateLimit: map[string]string{},
		Lines: map[string]LineRef{}, Built: time.Now()}
}

// Build reads a snapshot from the database.
func Build(ctx context.Context, db *gorm.DB) (*Snapshot, error) {
	db = db.WithContext(ctx).Session(&gorm.Session{NewDB: true})
	s := emptySnapshot()
	var profiles []store.AccessProfile
	if err := db.Select("id", "name", "is_active", "allow_all_providers", "disable_content_logging").Find(&profiles).Error; err != nil {
		return nil, err
	}
	for _, p := range profiles {
		s.Profiles[p.ID] = &ProfileInfo{ID: p.ID, Name: p.Name, Active: p.IsActive, AllowAllProviders: p.AllowAllProviders, DisableContentLogging: p.DisableContentLogging}
	}
	var insts []store.ProfileInstance
	if err := db.Find(&insts).Error; err != nil {
		return nil, err
	}
	for _, r := range insts {
		spec, err := ParseSpec(r.Spec)
		if err != nil {
			continue
		}
		in := &Instance{ID: r.ID, ProfileID: r.ProfileID, HolderKind: r.HolderKind, HolderID: r.HolderID,
			Active: r.IsActive, ExpiresAt: r.ExpiresAt, Spec: spec}
		s.Instances[r.ID] = in
		if r.HolderKind == store.HolderUser {
			s.byUser[r.HolderID] = append(s.byUser[r.HolderID], r.ID)
		} else {
			s.byGroup[r.HolderKind+":"+r.HolderID] = r.ID
		}
	}
	for u := range s.byUser {
		ids := s.byUser[u]
		sort.Slice(ids, func(i, j int) bool {
			a, b := s.Instances[ids[i]], s.Instances[ids[j]]
			if a.ProfileID != b.ProfileID {
				return a.ProfileID < b.ProfileID
			}
			return a.ID < b.ID
		})
	}
	var vku []store.VirtualKeyUser
	if err := db.Find(&vku).Error; err != nil {
		return nil, err
	}
	for _, v := range vku {
		s.VKUser[v.VirtualKeyID] = v.UserID
		if v.OwnLogin {
			s.OwnLogin[v.VirtualKeyID] = true
		}
	}
	if len(vku) > 0 {
		var users []store.User
		if err := db.Select("id", "name", "email", "status").Where("id IN (?)", db.Model(&store.VirtualKeyUser{}).Select("user_id")).Find(&users).Error; err != nil {
			return nil, err
		}
		for _, u := range users {
			s.Owners[u.ID] = Owner{ID: u.ID, Name: u.Name, Email: u.Email, Active: u.Status == "active"}
		}
	}
	var tcs []store.TeamCustomer
	db.Find(&tcs)
	for _, l := range tcs {
		s.TeamCustomers[l.TeamID] = appendOnce(s.TeamCustomers[l.TeamID], l.CustomerID)
	}
	if db.Migrator().HasTable("governance_teams") {
		var rows []struct{ ID, CustomerID string }
		db.Table("governance_teams").Select("id, customer_id").Where("customer_id IS NOT NULL AND customer_id <> ''").Scan(&rows)
		for _, r := range rows {
			s.TeamCustomers[r.ID] = appendOnce(s.TeamCustomers[r.ID], r.CustomerID)
		}
	}
	var bcs []store.BusinessUnitCustomer
	db.Find(&bcs)
	for _, l := range bcs {
		s.BUCustomers[l.BusinessUnitID] = appendOnce(s.BUCustomers[l.BusinessUnitID], l.CustomerID)
	}
	var bus []store.BusinessUnit
	db.Select("id", "rate_limit_id").Find(&bus)
	for _, b := range bus {
		if b.RateLimitID != nil && *b.RateLimitID != "" {
			s.BURateLimit[b.ID] = *b.RateLimitID
		}
	}
	if db.Migrator().HasTable("governance_budgets") && db.Migrator().HasColumn("governance_budgets", "business_unit_id") {
		var rows []struct{ ID, BusinessUnitID string }
		db.Table("governance_budgets").Select("id, business_unit_id").Where("business_unit_id IS NOT NULL AND business_unit_id <> ''").Scan(&rows)
		for _, r := range rows {
			s.BUBudgets[r.BusinessUnitID] = append(s.BUBudgets[r.BusinessUnitID], r.ID)
		}
	}
	var lines []store.InstanceLimit
	db.Find(&lines)
	for _, l := range lines {
		s.Lines[l.ModelConfigID] = LineRef{InstanceID: l.InstanceID, Line: l.Line}
	}
	s.Built = time.Now()
	return s, nil
}

func appendOnce(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func idString(id uint) string { return strconv.FormatUint(uint64(id), 10) }
