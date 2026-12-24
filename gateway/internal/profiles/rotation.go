package profiles

import (
	"context"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"gorm.io/gorm/clause"
)

// Rotator rotates one virtual key the way upstream's rotate endpoint does
// (cooldown and previous-value grace included).
type Rotator interface {
	RotateVirtualKey(ctx context.Context, vkID string) (*tables.TableVirtualKey, error)
}

// RotateDue rotates the managed keys of every profile whose scheduled
// rotation is due: the keys of users holding a copy. Each (key, profile,
// scheduled time) is rotated once, recorded in gw_virtual_key_rotations,
// however often this runs. It returns how many keys were rotated.
func (s *Service) RotateDue(ctx context.Context, r Rotator) (int, error) {
	now := s.now()
	var due []store.AccessProfile
	if err := s.db(ctx).Where("auto_rotation_interval > 0 AND next_rotation_at IS NOT NULL AND next_rotation_at <= ? AND is_active = ?", now, true).
		Find(&due).Error; err != nil {
		return 0, err
	}
	rotated := 0
	for _, p := range due {
		var users []string
		s.db(ctx).Model(&store.ProfileInstance{}).Where("profile_id = ? AND holder_kind = ?", p.ID, store.HolderUser).Pluck("holder_id", &users)
		var keys []string
		if len(users) > 0 {
			// An app's own key is renewed by the app, which would lose a
			// value rotated behind its back.
			s.db(ctx).Model(&store.VirtualKeyUser{}).Where("user_id IN ? AND client_name = ''", users).Pluck("virtual_key_id", &keys)
		}
		scheduled := p.NextRotationAt.UTC()
		for _, k := range keys {
			row := store.VirtualKeyRotation{VirtualKeyID: k, ProfileID: p.ID, ScheduledFor: scheduled, Status: "pending", CreatedAt: now}
			res := s.db(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
			if res.Error != nil || res.RowsAffected == 0 {
				continue // already handled for this schedule
			}
			status, msg := "done", ""
			if _, err := r.RotateVirtualKey(ctx, k); err != nil {
				status, msg = "failed", err.Error()
			} else {
				rotated++
			}
			done := s.now()
			s.db(ctx).Model(&store.VirtualKeyRotation{}).Where("id = ?", row.ID).
				Updates(map[string]any{"status": status, "error": msg, "rotated_at": done})
		}
		// The next run, past now (a long outage doesn't replay every window).
		interval := time.Duration(p.AutoRotationInterval)
		next := scheduled
		for !next.After(now) {
			next = next.Add(interval)
		}
		s.db(ctx).Model(&store.AccessProfile{}).Where("id = ?", p.ID).
			Updates(map[string]any{"next_rotation_at": next, "last_rotation_at": s.now()})
	}
	return rotated, nil
}

// RunRotation checks for due rotations every interval until ctx ends.
func (s *Service) RunRotation(ctx context.Context, r Rotator, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := s.RotateDue(ctx, r); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
