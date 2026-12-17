package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/gorm"
)

// Errors the API maps to status codes.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrInvalid  = errors.New("invalid")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func conflict(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConflict, fmt.Sprintf(format, args...))
}

// Service manages profiles, their holders and their copies.
type Service struct {
	DB      *gorm.DB
	Index   *Index
	Mat     *Materializer
	Catalog Catalog // nil: names aren't resolved
	Now     func() time.Time
	// LegacyLimits reports whether a group has budgets or a rate limit of
	// its own, which a profile may not be attached alongside.
	LegacyLimits func(ctx context.Context, kind, id string) bool
	// Keys mints and deletes users' managed keys; nil: none are managed.
	Keys KeyMinter
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Service) db(ctx context.Context) *gorm.DB {
	return s.DB.WithContext(ctx).Session(&gorm.Session{NewDB: true})
}

// Profile is a profile as the API shows it.
type Profile struct {
	ID                    uint             `json:"id"`
	Name                  string           `json:"name"`
	Description           *string          `json:"description"`
	IsActive              bool             `json:"is_active"`
	Version               int              `json:"version"`
	Tags                  []string         `json:"tags"`
	ProviderConfigs       []ProviderConfig `json:"provider_configs"`
	Budgets               []Budget         `json:"budgets"`
	RateLimit             *RateLimit       `json:"rate_limit,omitempty"`
	CalendarAligned       bool             `json:"calendar_aligned"`
	AllowAllProviders     bool             `json:"allow_all_providers"`
	DisableContentLogging *bool            `json:"disable_content_logging"`
	AutoRotationInterval  int64            `json:"auto_rotation_interval"`
	NextRotationAt        *time.Time       `json:"next_rotation_at"`
	LastRotationAt        *time.Time       `json:"last_rotation_at"`
	VirtualMCPs           []VirtualMCPLink `json:"virtual_mcps"`
	RelayConfigs          []RelayConfig    `json:"relay_configs"`
	MCPConfigs            []MCPConfig      `json:"mcp_configs"`
	AgentGrants           []string         `json:"agent_grants"`
	CreatedBy             string           `json:"created_by,omitempty"`
	CreatedAt             time.Time        `json:"created_at"`
	UpdatedAt             time.Time        `json:"updated_at"`
}

// ViewOf renders a stored profile.
func ViewOf(r store.AccessProfile) Profile {
	spec, _ := ParseSpec(r.Spec)
	var tags []string
	_ = json.Unmarshal([]byte(r.Tags), &tags)
	if tags == nil {
		tags = []string{}
	}
	_ = spec.Normalize(nil, nil) // fills empty lists; IDs are already set
	return Profile{
		ID: r.ID, Name: r.Name, Description: r.Description, IsActive: r.IsActive, Version: r.Version, Tags: tags,
		ProviderConfigs: spec.ProviderConfigs, Budgets: spec.Budgets, RateLimit: spec.RateLimit,
		CalendarAligned: r.CalendarAligned, AllowAllProviders: r.AllowAllProviders,
		DisableContentLogging: r.DisableContentLogging, AutoRotationInterval: r.AutoRotationInterval,
		NextRotationAt: r.NextRotationAt, LastRotationAt: r.LastRotationAt, VirtualMCPs: spec.VirtualMCPs,
		RelayConfigs: spec.RelayConfigs, MCPConfigs: spec.MCPConfigs, AgentGrants: spec.AgentGrants,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// Input is a create or (partial) update body. Absent fields keep their
// value on update; RawMessage fields tell absent from null.
type Input struct {
	Name                  *string           `json:"name"`
	Description           json.RawMessage   `json:"description"`
	Tags                  *[]string         `json:"tags"`
	ProviderConfigs       *[]ProviderConfig `json:"provider_configs"`
	Budgets               *[]Budget         `json:"budgets"`
	RateLimit             json.RawMessage   `json:"rate_limit"`
	CalendarAligned       *bool             `json:"calendar_aligned"`
	AllowAllProviders     *bool             `json:"allow_all_providers"`
	DisableContentLogging json.RawMessage   `json:"disable_content_logging"`
	AutoRotationInterval  json.RawMessage   `json:"auto_rotation_interval"`
	NextRotationAt        json.RawMessage   `json:"next_rotation_at"`
	VirtualMCPs           *[]VirtualMCPLink `json:"virtual_mcps"`
	RelayConfigs          *[]RelayConfig    `json:"relay_configs"`
	RelayGrants           *[]struct {
		RelayName string `json:"relay_name"`
	} `json:"relay_grants"`
	MCPConfigs *[]MCPConfig `json:"mcp_configs"`
	MCPServers *[]struct {
		MCPServerID string `json:"mcp_server_id"`
	} `json:"mcp_servers"`
	MCPToolOverrides *[]struct {
		MCPClientID string `json:"mcp_client_id"`
		ToolName    string `json:"tool_name"`
		Action      string `json:"action"`
	} `json:"mcp_tool_overrides"`
	MCPToolGroups *json.RawMessage `json:"mcp_tool_groups"`
	AgentGrants   *[]string        `json:"agent_grants"`
}

func isNull(raw json.RawMessage) bool { return strings.TrimSpace(string(raw)) == "null" }

// apply writes in onto row (and its spec); create says every field is new.
func (s *Service) apply(row *store.AccessProfile, in Input, create bool) error {
	prev, _ := ParseSpec(row.Spec)
	spec := prev
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 255 {
			return invalid("name is required (at most 255 characters)")
		}
		row.Name = name
	} else if create {
		return invalid("name is required")
	}
	if len(in.Description) > 0 {
		if isNull(in.Description) {
			row.Description = nil
		} else {
			var d string
			if err := json.Unmarshal(in.Description, &d); err != nil {
				return invalid("description must be a string")
			}
			row.Description = &d
		}
	}
	if in.Tags != nil {
		if len(*in.Tags) > 50 {
			return invalid("at most 50 tags")
		}
		b, _ := json.Marshal(*in.Tags)
		row.Tags = string(b)
	}
	if in.ProviderConfigs != nil {
		spec.ProviderConfigs = *in.ProviderConfigs
	}
	if in.Budgets != nil {
		spec.Budgets = *in.Budgets
	}
	if len(in.RateLimit) > 0 {
		if isNull(in.RateLimit) {
			spec.RateLimit = nil
		} else {
			var rl RateLimit
			if err := json.Unmarshal(in.RateLimit, &rl); err != nil {
				return invalid("rate_limit: %v", err)
			}
			spec.RateLimit = &rl
		}
	}
	if in.CalendarAligned != nil {
		row.CalendarAligned = *in.CalendarAligned
	}
	if in.AllowAllProviders != nil {
		row.AllowAllProviders = *in.AllowAllProviders
	}
	if len(in.DisableContentLogging) > 0 {
		if isNull(in.DisableContentLogging) {
			row.DisableContentLogging = nil
		} else {
			var b bool
			if err := json.Unmarshal(in.DisableContentLogging, &b); err != nil {
				return invalid("disable_content_logging must be a boolean or null")
			}
			row.DisableContentLogging = &b
		}
	}
	if in.MCPToolGroups != nil {
		return invalid("mcp_tool_groups was removed: use virtual_mcps")
	}
	if in.VirtualMCPs != nil {
		spec.VirtualMCPs = *in.VirtualMCPs
	}
	switch {
	case in.RelayConfigs != nil:
		spec.RelayConfigs = *in.RelayConfigs
	case in.RelayGrants != nil:
		spec.RelayConfigs = nil
		for _, g := range *in.RelayGrants {
			spec.RelayConfigs = append(spec.RelayConfigs, RelayConfig{RelayName: g.RelayName, Routes: []string{"*"}})
		}
	}
	if in.MCPConfigs != nil {
		spec.MCPConfigs = *in.MCPConfigs
	}
	// Retired MCP fields fold into mcp_configs.
	if in.MCPServers != nil {
		for _, m := range *in.MCPServers {
			spec.MCPConfigs = upsertMCP(spec.MCPConfigs, m.MCPServerID, func(c *MCPConfig) { c.ToolsToExecute = []string{"*"} })
		}
	}
	if in.MCPToolOverrides != nil {
		for _, o := range *in.MCPToolOverrides {
			var err error
			spec.MCPConfigs = upsertMCP(spec.MCPConfigs, o.MCPClientID, func(c *MCPConfig) {
				switch o.Action {
				case "include":
					if !slices.Contains(c.ToolsToExecute, o.ToolName) && !slices.Contains(c.ToolsToExecute, "*") {
						c.ToolsToExecute = append(c.ToolsToExecute, o.ToolName)
					}
				case "exclude":
					if slices.Contains(c.ToolsToExecute, "*") {
						err = invalid("mcp_tool_overrides: can't exclude %s from a whole-server grant", o.ToolName)
						return
					}
					c.ToolsToExecute = slices.DeleteFunc(c.ToolsToExecute, func(t string) bool { return t == o.ToolName })
				default:
					err = invalid("mcp_tool_overrides: action must be include or exclude")
				}
			})
			if err != nil {
				return err
			}
		}
	}
	if in.AgentGrants != nil {
		spec.AgentGrants = *in.AgentGrants
	}
	var prevPtr *Spec
	if !create {
		prevPtr = &prev
	}
	if err := spec.Normalize(s.Catalog, prevPtr); err != nil {
		return invalid("%v", err)
	}
	row.Spec = spec.JSON()
	if len(in.AutoRotationInterval) > 0 {
		d, err := ParseRotation(in.AutoRotationInterval)
		if err != nil {
			return invalid("%v", err)
		}
		if int64(d) != row.AutoRotationInterval {
			row.AutoRotationInterval = int64(d)
			if d == 0 {
				row.NextRotationAt = nil
			} else {
				next := s.now().Add(d)
				row.NextRotationAt = &next
			}
		}
	}
	if len(in.NextRotationAt) > 0 {
		if isNull(in.NextRotationAt) {
			if row.AutoRotationInterval != 0 {
				return invalid("next_rotation_at can only be cleared with rotation off")
			}
			row.NextRotationAt = nil
		} else {
			var t time.Time
			if err := json.Unmarshal(in.NextRotationAt, &t); err != nil || !t.After(s.now()) {
				return invalid("next_rotation_at must be a time in the future")
			}
			if row.AutoRotationInterval == 0 {
				return invalid("next_rotation_at needs auto_rotation_interval")
			}
			row.NextRotationAt = &t
		}
	}
	return nil
}

func upsertMCP(list []MCPConfig, id string, f func(*MCPConfig)) []MCPConfig {
	for i := range list {
		if list[i].MCPClientID == id {
			f(&list[i])
			return list
		}
	}
	c := MCPConfig{MCPClientID: id, ToolsToExecute: []string{}}
	f(&c)
	return append(list, c)
}

func (s *Service) snapshot(tx *gorm.DB, row store.AccessProfile, by string) error {
	b, _ := json.Marshal(ViewOf(row))
	return tx.Create(&store.AccessProfileVersion{ProfileID: row.ID, Version: row.Version, Name: row.Name,
		Description: row.Description, Snapshot: string(b), ChangedBy: by, CreatedAt: s.now()}).Error
}

func uniqueViolation(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "unique") || strings.Contains(m, "duplicate")
}

// Create stores a new profile (version 1).
func (s *Service) Create(ctx context.Context, in Input, by string) (store.AccessProfile, error) {
	row := store.AccessProfile{IsActive: true, Version: 1, Tags: "[]", CreatedBy: by}
	if err := s.apply(&row, in, true); err != nil {
		return row, err
	}
	row.CreatedAt, row.UpdatedAt = s.now(), s.now()
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&row).Error; err != nil {
			if uniqueViolation(err) {
				return conflict("a profile named %q exists", row.Name)
			}
			return err
		}
		return s.snapshot(tx, row, by)
	})
	s.Index.Bump()
	return row, err
}

// Get reads one profile.
func (s *Service) Get(ctx context.Context, id uint) (store.AccessProfile, error) {
	var row store.AccessProfile
	if err := s.db(ctx).First(&row, "id = ?", id).Error; err != nil {
		return row, ErrNotFound
	}
	return row, nil
}

// Update applies a partial update. It bumps the version and records a
// snapshot; holders keep their copies until the change is propagated.
// disable_content_logging is the exception and reaches copies at once.
func (s *Service) Update(ctx context.Context, id uint, in Input, by string) (store.AccessProfile, error) {
	row, err := s.Get(ctx, id)
	if err != nil {
		return row, err
	}
	if err := s.apply(&row, in, false); err != nil {
		return row, err
	}
	row.Version++
	row.UpdatedAt = s.now()
	err = s.db(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(&row).Error; err != nil {
			if uniqueViolation(err) {
				return conflict("a profile named %q exists", row.Name)
			}
			return err
		}
		return s.snapshot(tx, row, by)
	})
	s.Index.Bump()
	return row, err
}

// SetActive activates or deactivates a profile; a deactivated profile's
// copies grant nothing.
func (s *Service) SetActive(ctx context.Context, id uint, active bool, by string) (store.AccessProfile, error) {
	row, err := s.Get(ctx, id)
	if err != nil {
		return row, err
	}
	row.IsActive, row.UpdatedAt = active, s.now()
	err = s.db(ctx).Save(&row).Error
	s.Index.Bump()
	return row, err
}

// Holders counts a profile's copies.
func (s *Service) Holders(ctx context.Context, id uint) (users, groups int64) {
	s.db(ctx).Model(&store.ProfileInstance{}).Where("profile_id = ? AND holder_kind = ?", id, store.HolderUser).Count(&users)
	s.db(ctx).Model(&store.ProfileInstance{}).Where("profile_id = ? AND holder_kind <> ?", id, store.HolderUser).Count(&groups)
	return
}

// Delete removes a profile nobody holds.
func (s *Service) Delete(ctx context.Context, id uint) error {
	if _, err := s.Get(ctx, id); err != nil {
		return err
	}
	if u, g := s.Holders(ctx, id); u+g > 0 {
		return conflict("%d users and %d groups hold a copy of this profile; detach them first", u, g)
	}
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		for _, m := range []any{&store.ProfileAssignment{}, &store.ProfileRoleAttachment{}, &store.AccessProfileVersion{}} {
			if err := tx.Where("profile_id = ?", id).Delete(m).Error; err != nil {
				return err
			}
		}
		return tx.Delete(&store.AccessProfile{}, "id = ?", id).Error
	})
	s.Index.Bump()
	return err
}

// Clone copies a profile's definition under a new name.
func (s *Service) Clone(ctx context.Context, id uint, name string, desc *string, by string) (store.AccessProfile, error) {
	src, err := s.Get(ctx, id)
	if err != nil {
		return src, err
	}
	spec, _ := ParseSpec(src.Spec)
	// New IDs for the copy's lines: they are different budgets.
	for i := range spec.Budgets {
		spec.Budgets[i].ID = ""
	}
	if spec.RateLimit != nil {
		spec.RateLimit.ID = ""
	}
	for i := range spec.ProviderConfigs {
		for j := range spec.ProviderConfigs[i].Budgets {
			spec.ProviderConfigs[i].Budgets[j].ID = ""
		}
		if spec.ProviderConfigs[i].RateLimit != nil {
			spec.ProviderConfigs[i].RateLimit.ID = ""
		}
	}
	if err := spec.Normalize(nil, nil); err != nil {
		return src, invalid("%v", err)
	}
	row := store.AccessProfile{Name: strings.TrimSpace(name), Description: desc, IsActive: true, Version: 1, Tags: src.Tags,
		CalendarAligned: src.CalendarAligned, AllowAllProviders: src.AllowAllProviders,
		DisableContentLogging: src.DisableContentLogging, AutoRotationInterval: src.AutoRotationInterval,
		Spec: spec.JSON(), CreatedBy: by, CreatedAt: s.now(), UpdatedAt: s.now()}
	if row.Name == "" {
		return row, invalid("name is required")
	}
	if row.AutoRotationInterval > 0 {
		next := s.now().Add(time.Duration(row.AutoRotationInterval))
		row.NextRotationAt = &next
	}
	err = s.db(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&row).Error; err != nil {
			if uniqueViolation(err) {
				return conflict("a profile named %q exists", row.Name)
			}
			return err
		}
		return s.snapshot(tx, row, by)
	})
	s.Index.Bump()
	return row, err
}

// ensureInstance returns the holder's copy, creating (and materialising)
// it from the profile's current definition when missing.
func (s *Service) ensureInstance(tx *gorm.DB, p store.AccessProfile, kind, id string, expires *time.Time) (*store.ProfileInstance, *Changed, error) {
	var in store.ProfileInstance
	err := tx.Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", p.ID, kind, id).Take(&in).Error
	if err == nil {
		if kind == store.HolderUser {
			in.ExpiresAt = userCopyExpiry(tx, id, p.ID)
		} else {
			in.ExpiresAt = expires
		}
		if err := tx.Model(&store.ProfileInstance{}).Where("id = ?", in.ID).UpdateColumn("expires_at", in.ExpiresAt).Error; err != nil {
			return nil, nil, err
		}
		return &in, nil, nil
	}
	spec, _ := ParseSpec(p.Spec)
	allow := p.AllowAllProviders
	spec.AllowAllProviders = &allow
	in = store.ProfileInstance{ProfileID: p.ID, HolderKind: kind, HolderID: id, ProfileVersion: p.Version,
		IsActive: true, ExpiresAt: expires, Spec: spec.JSON(), CreatedAt: s.now(), UpdatedAt: s.now()}
	if err := tx.Create(&in).Error; err != nil {
		return nil, nil, err
	}
	ch, err := s.Mat.Apply(tx, &in, spec, p.CalendarAligned, false)
	return &in, ch, err
}

// removeInstance deletes a copy and its rows.
func (s *Service) removeInstance(tx *gorm.DB, in store.ProfileInstance) (*Changed, error) {
	ch, err := s.Mat.Remove(tx, in.ID)
	if err != nil {
		return nil, err
	}
	return ch, tx.Delete(&store.ProfileInstance{}, "id = ?", in.ID).Error
}

// commit makes upstream follow a write and refreshes the index.
func (s *Service) commit(ctx context.Context, chs ...*Changed) error {
	s.Index.Bump()
	var errs []error
	for _, ch := range chs {
		if err := s.Mat.Commit(ctx, ch, false); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Assign gives a user a profile from a source (manual, role, idp). The
// user's copy is created on the first assignment.
func (s *Service) Assign(ctx context.Context, userID string, profileID uint, source, ref string, expires *time.Time) (*store.ProfileInstance, bool, error) {
	p, err := s.Get(ctx, profileID)
	if err != nil {
		return nil, false, err
	}
	var inst *store.ProfileInstance
	var ch *Changed
	err = s.db(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		inst, ch, err = s.AssignTx(tx, userID, p, source, ref, expires)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	err = s.commit(ctx, ch)
	if _, kerr := s.SyncKeys(ctx, userID); kerr != nil && err == nil {
		err = kerr
	}
	return inst, ch != nil, err
}

// AssignTx is Assign inside tx; commit the returned change after tx.
func (s *Service) AssignTx(tx *gorm.DB, userID string, p store.AccessProfile, source, ref string, expires *time.Time) (*store.ProfileInstance, *Changed, error) {
	var a store.ProfileAssignment
	if tx.Where("user_id = ? AND profile_id = ? AND source = ?", userID, p.ID, source).Take(&a).Error == nil {
		a.SourceRef, a.ExpiresAt = ref, expires
		if err := tx.Save(&a).Error; err != nil {
			return nil, nil, err
		}
	} else if err := tx.Create(&store.ProfileAssignment{UserID: userID, ProfileID: p.ID, Source: source,
		SourceRef: ref, ExpiresAt: expires, CreatedAt: s.now()}).Error; err != nil {
		return nil, nil, err
	}
	return s.ensureInstance(tx, p, store.HolderUser, userID, expires)
}

// Unassign removes one source's assignment; the copy goes when no
// assignment is left. It reports whether the copy was removed.
func (s *Service) Unassign(ctx context.Context, userID string, profileID uint, source string) (bool, error) {
	var ch *Changed
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		ch, err = s.UnassignTx(tx, userID, profileID, source)
		return err
	})
	if err != nil {
		return false, err
	}
	err = s.commit(ctx, ch)
	if _, kerr := s.SyncKeys(ctx, userID); kerr != nil && err == nil {
		err = kerr
	}
	return ch != nil, err
}

// UnassignTx is Unassign inside tx: a non-nil change means the copy went.
func (s *Service) UnassignTx(tx *gorm.DB, userID string, profileID uint, source string) (*Changed, error) {
	q := tx.Where("user_id = ? AND profile_id = ?", userID, profileID)
	if source != "" {
		q = q.Where("source = ?", source)
	}
	if err := q.Delete(&store.ProfileAssignment{}).Error; err != nil {
		return nil, err
	}
	var left int64
	tx.Model(&store.ProfileAssignment{}).Where("user_id = ? AND profile_id = ?", userID, profileID).Count(&left)
	if left > 0 {
		// The copy stays; its expiry follows the assignments left.
		return nil, tx.Model(&store.ProfileInstance{}).
			Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", profileID, store.HolderUser, userID).
			UpdateColumn("expires_at", userCopyExpiry(tx, userID, profileID)).Error
	}
	var in store.ProfileInstance
	if tx.Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", profileID, store.HolderUser, userID).Take(&in).Error != nil {
		return nil, nil
	}
	ch, err := s.removeInstance(tx, in)
	if ch == nil && err == nil {
		ch = &Changed{}
	}
	return ch, err
}

// Commit makes upstream follow changes written inside a caller's
// transaction (AssignTx, UnassignTx), after it committed.
func (s *Service) Commit(ctx context.Context, chs ...*Changed) error { return s.commit(ctx, chs...) }

// Assignments lists a user's assignments of a profile.
func (s *Service) Assignments(ctx context.Context, userID string, profileID uint) []store.ProfileAssignment {
	var out []store.ProfileAssignment
	s.db(ctx).Where("user_id = ? AND profile_id = ?", userID, profileID).Find(&out)
	return out
}

// AttachGroup gives a team, business unit or customer a profile (one per
// group; a new one replaces the old copy). A group with legacy limits of
// its own is refused unless removeLegacy, which the caller then clears.
func (s *Service) AttachGroup(ctx context.Context, kind, id string, profileID uint) (*store.ProfileInstance, error) {
	if kind != store.HolderTeam && kind != store.HolderBusinessUnit && kind != store.HolderCustomer {
		return nil, invalid("unknown group kind %q", kind)
	}
	if s.LegacyLimits != nil && s.LegacyLimits(ctx, kind, id) {
		return nil, conflict("this %s has budgets or a rate limit of its own; remove them before attaching a profile", strings.ReplaceAll(kind, "_", " "))
	}
	p, err := s.Get(ctx, profileID)
	if err != nil {
		return nil, err
	}
	var inst *store.ProfileInstance
	var chs []*Changed
	err = s.db(ctx).Transaction(func(tx *gorm.DB) error {
		var cur store.GroupAccessProfile
		if tx.Where("group_kind = ? AND group_id = ?", kind, id).Take(&cur).Error == nil {
			if cur.ProfileID == profileID {
				var in store.ProfileInstance
				if err := tx.Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", profileID, kind, id).Take(&in).Error; err == nil {
					inst = &in
					return nil
				}
			}
			var old store.ProfileInstance
			if tx.Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", cur.ProfileID, kind, id).Take(&old).Error == nil {
				ch, err := s.removeInstance(tx, old)
				if err != nil {
					return err
				}
				chs = append(chs, ch)
			}
			if err := tx.Delete(&cur).Error; err != nil {
				return err
			}
		}
		if err := tx.Create(&store.GroupAccessProfile{GroupKind: kind, GroupID: id, ProfileID: profileID, CreatedAt: s.now()}).Error; err != nil {
			return err
		}
		var ch *Changed
		var err error
		inst, ch, err = s.ensureInstance(tx, p, kind, id, nil)
		chs = append(chs, ch)
		return err
	})
	if err != nil {
		return nil, err
	}
	return inst, s.commit(ctx, chs...)
}

// DetachGroup removes a group's profile and copy.
func (s *Service) DetachGroup(ctx context.Context, kind, id string) error {
	var ch *Changed
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		var cur store.GroupAccessProfile
		if tx.Where("group_kind = ? AND group_id = ?", kind, id).Take(&cur).Error != nil {
			return ErrNotFound
		}
		var in store.ProfileInstance
		if tx.Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", cur.ProfileID, kind, id).Take(&in).Error == nil {
			var err error
			if ch, err = s.removeInstance(tx, in); err != nil {
				return err
			}
		}
		return tx.Delete(&cur).Error
	})
	if err != nil {
		return err
	}
	return s.commit(ctx, ch)
}

// GroupProfile is the profile a group holds, if any.
func (s *Service) GroupProfile(ctx context.Context, kind, id string) (*store.AccessProfile, *store.ProfileInstance) {
	var cur store.GroupAccessProfile
	if s.db(ctx).Where("group_kind = ? AND group_id = ?", kind, id).Take(&cur).Error != nil {
		return nil, nil
	}
	p, err := s.Get(ctx, cur.ProfileID)
	if err != nil {
		return nil, nil
	}
	var in store.ProfileInstance
	if s.db(ctx).Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", cur.ProfileID, kind, id).Take(&in).Error != nil {
		return &p, nil
	}
	return &p, &in
}

// PropagateRequest selects which copies get which fields.
type PropagateRequest struct {
	Fields     []string `json:"fields"`
	DryRun     bool     `json:"dry_run"`
	UserIDs    []string `json:"user_ids"`
	GroupIDs   []string `json:"group_ids"`
	ResetUsage bool     `json:"reset_usage"`
	// Visible limits the copies touched (DAC): nil means all.
	Visible func(kind, id string) bool `json:"-"`
}

// PropagateResult reports what a propagation did.
type PropagateResult struct {
	AffectedUsers int      `json:"affected_users"`
	FailedUsers   int      `json:"failed_users"`
	SkippedUsers  int      `json:"skipped_users"`
	UserIDs       []string `json:"user_ids"`
	Fields        []string `json:"fields"`
	Applied       bool     `json:"applied"`
	VKSyncErrors  []string `json:"vk_sync_errors"`
}

// Propagate copies the selected field groups from a profile into its
// holders' copies (and their governance rows). Usage is kept unless
// ResetUsage.
func (s *Service) Propagate(ctx context.Context, profileID uint, req PropagateRequest) (PropagateResult, error) {
	res := PropagateResult{UserIDs: []string{}, VKSyncErrors: []string{}}
	fields, err := NormalizeFields(req.Fields)
	if err != nil {
		return res, invalid("%v", err)
	}
	res.Fields = fields
	p, err := s.Get(ctx, profileID)
	if err != nil {
		return res, err
	}
	src, _ := ParseSpec(p.Spec)
	allow := p.AllowAllProviders
	src.AllowAllProviders = &allow
	var insts []store.ProfileInstance
	s.db(ctx).Where("profile_id = ?", profileID).Order("id").Find(&insts)
	// A selection (user_ids, group_ids or both) picks the named users,
	// every member of the named groups, and the named groups' own copies.
	// With no selection every holder is picked.
	selecting := len(req.UserIDs) > 0 || len(req.GroupIDs) > 0
	users := append([]string(nil), req.UserIDs...)
	if len(req.GroupIDs) > 0 {
		users = append(users, groupMembers(s.db(ctx), req.GroupIDs)...)
	}
	for _, in := range insts {
		if selecting {
			if in.HolderKind == store.HolderUser && !slices.Contains(users, in.HolderID) {
				continue
			}
			if in.HolderKind != store.HolderUser && !slices.Contains(req.GroupIDs, in.HolderID) {
				continue
			}
		}
		if req.Visible != nil && !req.Visible(in.HolderKind, in.HolderID) {
			res.SkippedUsers++
			continue
		}
		res.AffectedUsers++
		res.UserIDs = append(res.UserIDs, in.HolderID)
		if req.DryRun {
			continue
		}
		spec, _ := ParseSpec(in.Spec)
		CopyFields(&spec, src, fields)
		var ch *Changed
		err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
			var err error
			if ch, err = s.Mat.Apply(tx, &in, spec, p.CalendarAligned, req.ResetUsage); err != nil {
				return err
			}
			return tx.Model(&store.ProfileInstance{}).Where("id = ?", in.ID).
				Updates(map[string]any{"spec": spec.JSON(), "profile_version": p.Version, "updated_at": s.now()}).Error
		})
		if err != nil {
			res.FailedUsers++
			res.AffectedUsers--
			continue
		}
		if err := s.Mat.Commit(ctx, ch, req.ResetUsage); err != nil {
			res.VKSyncErrors = append(res.VKSyncErrors, fmt.Sprintf("%s %s: %v", in.HolderKind, in.HolderID, err))
		}
	}
	res.Applied = !req.DryRun
	s.Index.Bump()
	return res, nil
}

// ByName finds a profile by name.
func (s *Service) ByName(ctx context.Context, name string) (store.AccessProfile, error) {
	var row store.AccessProfile
	if err := s.db(ctx).Where("name = ?", name).Take(&row).Error; err != nil {
		return row, ErrNotFound
	}
	return row, nil
}

// userCopyExpiry is when a user's copy of a profile expires: the latest
// expiry over the user's assignments of it, nil (never) when any
// assignment never expires.
func userCopyExpiry(tx *gorm.DB, userID string, profileID uint) *time.Time {
	var as []store.ProfileAssignment
	tx.Select("expires_at").Where("user_id = ? AND profile_id = ?", userID, profileID).Find(&as)
	var latest *time.Time
	for _, a := range as {
		if a.ExpiresAt == nil {
			return nil
		}
		if latest == nil || a.ExpiresAt.After(*latest) {
			t := *a.ExpiresAt
			latest = &t
		}
	}
	return latest
}

// groupMembers lists the users in any of the given teams, business units
// or customers (a customer's members are those of its linked teams and
// business units).
func groupMembers(db *gorm.DB, ids []string) []string {
	var teams, bus []string
	db.Model(&store.TeamCustomer{}).Where("customer_id IN ?", ids).Pluck("team_id", &teams)
	db.Model(&store.BusinessUnitCustomer{}).Where("customer_id IN ?", ids).Pluck("business_unit_id", &bus)
	if db.Migrator().HasTable("governance_teams") {
		var direct []string
		db.Table("governance_teams").Where("customer_id IN ?", ids).Pluck("id", &direct)
		teams = append(teams, direct...)
	}
	teams = append(teams, ids...)
	bus = append(bus, ids...)
	var a, b []string
	db.Model(&store.TeamMember{}).Where("team_id IN ?", teams).Pluck("user_id", &a)
	db.Model(&store.BusinessUnitMember{}).Where("business_unit_id IN ?", bus).Pluck("user_id", &b)
	return append(a, b...)
}
