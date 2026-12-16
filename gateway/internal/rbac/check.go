package rbac

import (
	"sync"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/gorm"
)

// Set is a role's permissions: resource -> operation -> granted.
type Set map[string]map[string]bool

// Has reports whether the set grants an operation on a resource.
func (s Set) Has(resource, op string) bool { return s[resource][op] }

// Count is the number of granted pairs.
func (s Set) Count() int {
	n := 0
	for _, ops := range s {
		n += len(ops)
	}
	return n
}

// Checker answers permission questions for roles, caching each role's set.
// Role edits call Invalidate; the cache also expires so other paths that
// change roles (config sync) are picked up.
type Checker struct {
	DB  *gorm.DB
	TTL time.Duration

	mu    sync.Mutex
	cache map[uint]cached
}

type cached struct {
	set     Set
	dac     string
	entity  map[string]string
	expires time.Time
}

// NewChecker returns a checker with a one-minute cache.
func NewChecker(db *gorm.DB) *Checker {
	return &Checker{DB: db, TTL: time.Minute, cache: map[uint]cached{}}
}

func (c *Checker) load(roleID uint) (cached, error) {
	c.mu.Lock()
	if e, ok := c.cache[roleID]; ok && time.Now().Before(e.expires) {
		c.mu.Unlock()
		return e, nil
	}
	c.mu.Unlock()

	var role store.Role
	if err := c.DB.First(&role, "id = ?", roleID).Error; err != nil {
		return cached{}, err
	}
	type row struct{ Resource, Operation string }
	var rows []row
	err := c.DB.Table("gw_role_permissions rp").Select("p.resource, p.operation").
		Joins("JOIN gw_permissions p ON p.id = rp.permission_id").Where("rp.role_id = ?", roleID).Scan(&rows).Error
	if err != nil {
		return cached{}, err
	}
	set := Set{}
	for _, r := range rows {
		if set[r.Resource] == nil {
			set[r.Resource] = map[string]bool{}
		}
		set[r.Resource][r.Operation] = true
	}
	entity := map[string]string{}
	var overrides []store.RoleDACOverride
	if c.DB.Migrator().HasTable(&store.RoleDACOverride{}) {
		c.DB.Where("role_id = ?", roleID).Find(&overrides)
	}
	for _, o := range overrides {
		entity[o.Resource] = o.DAC
	}
	e := cached{set: set, dac: role.DAC, entity: entity, expires: time.Now().Add(c.TTL)}
	c.mu.Lock()
	c.cache[roleID] = e
	c.mu.Unlock()
	return e, nil
}

// Permissions returns a role's permission set (empty for no role).
func (c *Checker) Permissions(roleID uint) Set {
	if roleID == 0 {
		return Set{}
	}
	e, err := c.load(roleID)
	if err != nil {
		return Set{}
	}
	return e.set
}

// Scope returns a role's data access scope for a resource: the per-resource
// override if any, else the role's default. A missing role has own-data.
func (c *Checker) Scope(roleID uint, resource string) string {
	if roleID == 0 {
		return store.DACOwn
	}
	e, err := c.load(roleID)
	if err != nil {
		return store.DACOwn
	}
	if s, ok := e.entity[resource]; ok {
		return s
	}
	return e.dac
}

// Unscoped reports whether a role sees all data on every resource (its
// default scope and every override are all-data), so no row filter applies.
func (c *Checker) Unscoped(roleID uint) bool {
	if roleID == 0 {
		return false
	}
	e, err := c.load(roleID)
	if err != nil || e.dac != store.DACAll {
		return false
	}
	for _, s := range e.entity {
		if s != store.DACAll {
			return false
		}
	}
	return true
}

// Allowed reports whether a role may perform an operation on a resource.
// Self permissions only need a role.
func (c *Checker) Allowed(roleID uint, p Permission) bool {
	if p.Resource == Self {
		return roleID != 0
	}
	return c.Permissions(roleID).Has(p.Resource, p.Operation)
}

// Invalidate drops cached roles (all when no id is given).
func (c *Checker) Invalidate(roleIDs ...uint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(roleIDs) == 0 {
		c.cache = map[uint]cached{}
		return
	}
	for _, id := range roleIDs {
		delete(c.cache, id)
	}
}
