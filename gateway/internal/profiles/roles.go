package profiles

import (
	"context"
	"strconv"
	"sync"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/gorm"
)

// AttachRoles links a profile to roles. A default attachment is assigned
// to everyone who has the role (at most one default per role); with
// applyToExisting, current holders of the role get it now. It returns how
// many users were given the profile.
func (s *Service) AttachRoles(ctx context.Context, profileID uint, roleIDs []uint, isDefault, applyToExisting bool) (int, error) {
	p, err := s.Get(ctx, profileID)
	if err != nil {
		return 0, err
	}
	if len(roleIDs) == 0 {
		return 0, invalid("role_ids must name at least one role")
	}
	applied := 0
	var chs []*Changed
	var touched []string
	err = s.db(ctx).Transaction(func(tx *gorm.DB) error {
		for _, rid := range roleIDs {
			var n int64
			tx.Model(&store.Role{}).Where("id = ?", rid).Count(&n)
			if n == 0 {
				return invalid("no role with ID %d", rid)
			}
			if isDefault {
				if err := tx.Model(&store.ProfileRoleAttachment{}).Where("role_id = ? AND profile_id <> ?", rid, profileID).
					Update("is_default", false).Error; err != nil {
					return err
				}
			}
			var a store.ProfileRoleAttachment
			if tx.Where("profile_id = ? AND role_id = ?", profileID, rid).Take(&a).Error == nil {
				a.IsDefault = isDefault
				if err := tx.Save(&a).Error; err != nil {
					return err
				}
			} else if err := tx.Create(&store.ProfileRoleAttachment{ProfileID: profileID, RoleID: rid, IsDefault: isDefault, CreatedAt: s.now()}).Error; err != nil {
				return err
			}
			if !applyToExisting || !isDefault {
				continue
			}
			var users []string
			tx.Model(&store.User{}).Where("role_id = ? AND status = ?", rid, "active").Pluck("id", &users)
			for _, u := range users {
				touched = append(touched, u)
				_, ch, err := s.AssignTx(tx, u, p, store.AssignRole, strconv.Itoa(int(rid)), nil)
				if err != nil {
					return err
				}
				chs = append(chs, ch)
				applied++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	err = s.commit(ctx, chs...)
	s.syncAll(ctx, touched)
	return applied, err
}

func (s *Service) syncAll(ctx context.Context, users []string) {
	for _, u := range users {
		_, _ = s.SyncKeys(ctx, u)
	}
}

// DetachRole unlinks a profile from a role and takes back what the role
// gave.
func (s *Service) DetachRole(ctx context.Context, profileID, roleID uint) error {
	var chs []*Changed
	var users []string
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Where("profile_id = ? AND role_id = ?", profileID, roleID).Delete(&store.ProfileRoleAttachment{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		tx.Model(&store.ProfileAssignment{}).Where("profile_id = ? AND source = ? AND source_ref = ?", profileID, store.AssignRole, strconv.Itoa(int(roleID))).Pluck("user_id", &users)
		for _, u := range users {
			ch, err := s.UnassignTx(tx, u, profileID, store.AssignRole)
			if err != nil {
				return err
			}
			chs = append(chs, ch)
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = s.commit(ctx, chs...)
	s.syncAll(ctx, users)
	return err
}

// RoleChanged moves a user's role-given profiles from the old role's
// default to the new one's.
func (s *Service) RoleChanged(ctx context.Context, userID string, oldRole, newRole uint) error {
	if oldRole == newRole {
		return nil
	}
	var chs []*Changed
	err := s.db(ctx).Transaction(func(tx *gorm.DB) error {
		var held []store.ProfileAssignment
		tx.Where("user_id = ? AND source = ?", userID, store.AssignRole).Find(&held)
		var keep uint
		if newRole != 0 {
			var a store.ProfileRoleAttachment
			if tx.Where("role_id = ? AND is_default = ?", newRole, true).Take(&a).Error == nil {
				keep = a.ProfileID
			}
		}
		for _, a := range held {
			if a.ProfileID == keep && a.SourceRef == strconv.Itoa(int(newRole)) {
				continue
			}
			ch, err := s.UnassignTx(tx, userID, a.ProfileID, store.AssignRole)
			if err != nil {
				return err
			}
			chs = append(chs, ch)
		}
		if keep != 0 {
			p, err := s.Get(ctx, keep)
			if err != nil {
				return nil
			}
			_, ch, err := s.AssignTx(tx, userID, p, store.AssignRole, strconv.Itoa(int(newRole)), nil)
			if err != nil {
				return err
			}
			chs = append(chs, ch)
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = s.commit(ctx, chs...)
	s.syncAll(ctx, []string{userID})
	return err
}

// Grants is the sign-in sink for the profiles an identity provider's
// mapping rules grant (note 10 §6.3). Profiles are matched by name and
// never created; manual and role assignments are left alone.
type Grants struct {
	Svc *Service

	mu      sync.Mutex
	pending map[string][]*Changed
}

// NewGrants returns the sink.
func NewGrants(svc *Service) *Grants { return &Grants{Svc: svc, pending: map[string][]*Changed{}} }

// ApplyGrants runs inside the sign-in transaction.
func (g *Grants) ApplyGrants(ctx context.Context, tx *gorm.DB, userID string, d identity.Decision) error {
	want := map[uint]store.AccessProfile{}
	for _, name := range d.AccessProfiles {
		var p store.AccessProfile
		if tx.Where("name = ?", name).Take(&p).Error == nil {
			want[p.ID] = p
		}
	}
	var chs []*Changed
	var held []store.ProfileAssignment
	tx.Where("user_id = ? AND source = ?", userID, store.AssignIdP).Find(&held)
	for _, a := range held {
		if _, ok := want[a.ProfileID]; ok {
			delete(want, a.ProfileID)
			continue
		}
		ch, err := g.Svc.UnassignTx(tx, userID, a.ProfileID, store.AssignIdP)
		if err != nil {
			return err
		}
		chs = append(chs, ch)
	}
	for _, p := range want {
		_, ch, err := g.Svc.AssignTx(tx, userID, p, store.AssignIdP, "mapping", nil)
		if err != nil {
			return err
		}
		chs = append(chs, ch)
	}
	// Appended, not overwritten: two sign-ins of one user can overlap.
	g.mu.Lock()
	g.pending[userID] = append(g.pending[userID], chs...)
	g.mu.Unlock()
	return nil
}

// Committed makes upstream follow the sign-in's changes (also after a
// rollback: reloading rows that aren't there is harmless).
func (g *Grants) Committed(ctx context.Context, userID string) {
	g.mu.Lock()
	chs := g.pending[userID]
	delete(g.pending, userID)
	g.mu.Unlock()
	// Also reload every line of the user's copies as committed now: an
	// overlapping sign-in may have taken this one's changes before they
	// were committed, and reloading committed rows is idempotent.
	chs = append(chs, g.Svc.userLines(ctx, userID))
	_ = g.Svc.Commit(ctx, chs...)
	g.Svc.syncAll(ctx, []string{userID})
}

// userLines is a change reloading every model config of a user's copies.
func (s *Service) userLines(ctx context.Context, userID string) *Changed {
	ch := &Changed{}
	s.db(ctx).Model(&store.InstanceLimit{}).
		Joins("JOIN gw_profile_instances i ON i.id = gw_instance_limits.instance_id").
		Where("i.holder_kind = ? AND i.holder_id = ?", store.HolderUser, userID).
		Pluck("gw_instance_limits.model_config_id", &ch.Reload)
	return ch
}
