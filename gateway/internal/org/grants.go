package org

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Grants applies the team and business-unit targets of identity-provider
// mapping rules at sign-in (accounts.GrantSink). The IdP owns the
// memberships it grants (source "claims"):
//   - a target team or business unit that doesn't exist is created;
//   - a membership the IdP grants is created, or taken over if it was
//     manual, and from then on follows the IdP, removal included;
//   - claims memberships no longer granted are removed;
//   - manual memberships the IdP doesn't grant are never touched.
//
// Customers are never IdP targets.
type Grants struct {
	Org *Service

	mu      sync.Mutex
	pending map[string][]string // user -> teams created in an uncommitted sign-in
}

// NewGrants returns the sink for svc.
func NewGrants(svc *Service) *Grants { return &Grants{Org: svc, pending: map[string][]string{}} }

// ApplyGrants runs inside the sign-in transaction.
func (g *Grants) ApplyGrants(ctx context.Context, tx *gorm.DB, userID string, d identity.Decision) error {
	teamIDs, created, err := g.resolveTeams(tx, d.Teams)
	if err != nil {
		return err
	}
	buIDs, err := g.resolveBusinessUnits(tx, d.BusinessUnits)
	if err != nil {
		return err
	}
	if err := syncClaims(tx, &store.TeamMember{}, "team_id", userID, teamIDs, func(id string) any {
		return &store.TeamMember{TeamID: id, UserID: userID, Source: store.SourceClaims, CreatedAt: g.Org.Now()}
	}); err != nil {
		return err
	}
	if err := syncClaims(tx, &store.BusinessUnitMember{}, "business_unit_id", userID, buIDs, func(id string) any {
		return &store.BusinessUnitMember{BusinessUnitID: id, UserID: userID, Source: store.SourceClaims, CreatedAt: g.Org.Now()}
	}); err != nil {
		return err
	}
	if len(created) > 0 {
		g.mu.Lock()
		g.pending[userID] = append(g.pending[userID], created...)
		g.mu.Unlock()
	}
	return nil
}

// Committed runs after the sign-in transaction commits: upstream learns
// about teams created for it, and cached principals are dropped.
func (g *Grants) Committed(ctx context.Context, userID string) {
	g.mu.Lock()
	created := g.pending[userID]
	delete(g.pending, userID)
	g.mu.Unlock()
	for _, id := range created {
		g.Org.reloadTeam(ctx, id)
	}
	g.Org.changed(userID)
}

// resolveTeams maps team names to ids, creating missing teams.
func (g *Grants) resolveTeams(tx *gorm.DB, names []string) (ids, created []string, err error) {
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var row struct{ ID string }
		if err := tx.Table(teamsTable).Select("id").Where("name = ?", name).Scan(&row).Error; err != nil {
			return nil, nil, err
		}
		if row.ID == "" {
			row.ID = uuid.NewString()
			now := g.Org.Now()
			if err := tx.Table(teamsTable).Create(map[string]any{
				"id": row.ID, "name": name, "calendar_aligned": false, "created_at": now, "updated_at": now,
			}).Error; err != nil {
				return nil, nil, err
			}
			created = append(created, row.ID)
		}
		ids = append(ids, row.ID)
	}
	return ids, created, nil
}

// resolveBusinessUnits maps business unit names to ids, creating missing ones.
func (g *Grants) resolveBusinessUnits(tx *gorm.DB, names []string) ([]string, error) {
	var ids []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var bu store.BusinessUnit
		err := tx.Where("name = ?", name).First(&bu).Error
		if err == gorm.ErrRecordNotFound {
			bu = store.BusinessUnit{ID: uuid.NewString(), Name: name, Source: "idp"}
			err = tx.Create(&bu).Error
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, bu.ID)
	}
	return ids, nil
}

// syncClaims makes the user's claims memberships equal want.
func syncClaims(tx *gorm.DB, model any, col, userID string, want []string, newRow func(id string) any) error {
	type row struct {
		GroupID string
		Source  string
	}
	var have []row
	if err := tx.Model(model).Select(col+" AS group_id, source").Where("user_id = ?", userID).Scan(&have).Error; err != nil {
		return err
	}
	current := map[string]string{}
	for _, r := range have {
		current[r.GroupID] = r.Source
	}
	for id, src := range current {
		if src == store.SourceClaims && !slices.Contains(want, id) {
			if err := tx.Where(col+" = ? AND user_id = ?", id, userID).Delete(model).Error; err != nil {
				return err
			}
		}
	}
	for _, id := range want {
		src, ok := current[id]
		switch {
		case !ok:
			if err := tx.Create(newRow(id)).Error; err != nil {
				return err
			}
		case src != store.SourceClaims: // takeover
			if err := tx.Model(model).Where(col+" = ? AND user_id = ?", id, userID).Update("source", store.SourceClaims).Error; err != nil {
				return err
			}
		}
	}
	return nil
}
