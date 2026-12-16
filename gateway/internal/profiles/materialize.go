package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"gorm.io/gorm"
)

// Reloader makes upstream's live governance state follow rows we wrote
// (the upstream server satisfies it).
type Reloader interface {
	ReloadModelConfig(ctx context.Context, id string, opts ...livestore.RefreshOption) error
	RemoveModelConfig(ctx context.Context, id string) error
}

// UsageResetter clears the in-memory usage of limits (propagate with
// reset_usage).
type UsageResetter interface {
	ResetBudget(ctx context.Context, id string)
	ResetRateLimit(ctx context.Context, id string)
}

// Materializer keeps an instance's governance rows in line with its spec
// (note 10 §3.3): one governance_model_configs row per line (scope
// access_profile for a user's copy, entity_access_profile for a group's;
// scope_id = the instance ID), owning one budget row per budget and a rate
// limit. Rows are updated in place, so their usage survives an edit.
type Materializer struct {
	DB     *gorm.DB
	Reload Reloader      // nil: rows are written but not loaded (tests)
	Reset  UsageResetter // nil: reset_usage only clears the stored rows
	Now    func() time.Time
}

// ScopeFor is the model-config scope of an instance's rows.
func ScopeFor(holderKind string) string {
	if holderKind == store.HolderUser {
		return tables.ModelConfigScopeAccessProfile
	}
	return tables.ModelConfigScopeEntityAccessProfile
}

func (m *Materializer) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now().UTC()
}

// Changed reports what Apply touched, for the reload that follows commit.
type Changed struct {
	Reload  []string // model configs to (re)load
	Removed []string // model configs to drop from memory
	Budgets []string // every budget row the instance now owns
	Rates   []string // every rate limit row
}

// Apply writes the instance's rows for spec inside tx. Call Commit with
// the result after the transaction commits.
func (m *Materializer) Apply(tx *gorm.DB, inst *store.ProfileInstance, spec Spec, calendarAligned, resetUsage bool) (*Changed, error) {
	ch := &Changed{}
	var existing []store.InstanceLimit
	if err := tx.Where("instance_id = ?", inst.ID).Find(&existing).Error; err != nil {
		return nil, err
	}
	byLine := map[string]*store.InstanceLimit{}
	for i := range existing {
		byLine[existing[i].Line] = &existing[i]
	}
	scope, scopeID := ScopeFor(inst.HolderKind), strconv.FormatUint(uint64(inst.ID), 10)
	now := m.now()
	for _, line := range spec.Lines() {
		row := byLine[line.Key]
		delete(byLine, line.Key)
		if row == nil {
			mc := tables.TableModelConfig{
				ID: uuid.NewString(), ModelName: tables.ModelConfigAllModels, Scope: scope, ScopeID: &scopeID,
				CalendarAligned: calendarAligned, CreatedAt: now, UpdatedAt: now,
			}
			if line.Provider != "" {
				p := line.Provider
				mc.Provider = &p
			}
			if err := tx.Create(&mc).Error; err != nil {
				return nil, fmt.Errorf("model config for %s: %w", line.Key, err)
			}
			row = &store.InstanceLimit{InstanceID: inst.ID, Line: line.Key, ModelConfigID: mc.ID, Budgets: "{}"}
			if err := tx.Create(row).Error; err != nil {
				return nil, err
			}
		} else if err := tx.Model(&tables.TableModelConfig{}).Where("id = ?", row.ModelConfigID).
			UpdateColumns(map[string]any{"calendar_aligned": calendarAligned, "updated_at": now}).Error; err != nil {
			return nil, err
		}
		if err := m.applyBudgets(tx, row, line.Budgets, now, resetUsage, ch); err != nil {
			return nil, err
		}
		if err := m.applyRate(tx, row, line.RateLimit, now, resetUsage, ch); err != nil {
			return nil, err
		}
		if err := tx.Save(row).Error; err != nil {
			return nil, err
		}
		ch.Reload = append(ch.Reload, row.ModelConfigID)
	}
	for _, gone := range byLine {
		if err := m.removeLine(tx, gone); err != nil {
			return nil, err
		}
		ch.Removed = append(ch.Removed, gone.ModelConfigID)
	}
	return ch, nil
}

func (m *Materializer) applyBudgets(tx *gorm.DB, row *store.InstanceLimit, want []Budget, now time.Time, reset bool, ch *Changed) error {
	have := map[string]string{} // template budget ID -> budget row ID
	_ = json.Unmarshal([]byte(row.Budgets), &have)
	next := map[string]string{}
	for _, b := range want {
		id, ok := have[b.ID]
		var rowB tables.TableBudget
		if ok && tx.Where("id = ?", id).Take(&rowB).Error == nil {
			rowB.MaxLimit, rowB.ResetDuration, rowB.ResetConfig = b.MaxLimit, b.ResetDuration, b.ResetConfig
			if reset {
				rowB.CurrentUsage, rowB.LastReset = 0, now
			}
			rowB.UpdatedAt = now
			if err := tx.Save(&rowB).Error; err != nil {
				return fmt.Errorf("budget %s: %w", b.ID, err)
			}
		} else {
			mcID := row.ModelConfigID
			rowB = tables.TableBudget{
				ID: uuid.NewString(), MaxLimit: b.MaxLimit, ResetDuration: b.ResetDuration, ResetConfig: b.ResetConfig,
				LastReset: now, ModelConfigID: &mcID, CreatedAt: now, UpdatedAt: now,
			}
			if err := tx.Create(&rowB).Error; err != nil {
				return fmt.Errorf("budget %s: %w", b.ID, err)
			}
		}
		next[b.ID] = rowB.ID
		delete(have, b.ID)
		ch.Budgets = append(ch.Budgets, rowB.ID)
	}
	for _, id := range have {
		if err := tx.Delete(&tables.TableBudget{}, "id = ?", id).Error; err != nil {
			return err
		}
	}
	b, _ := json.Marshal(next)
	row.Budgets = string(b)
	return nil
}

func (m *Materializer) applyRate(tx *gorm.DB, row *store.InstanceLimit, want *RateLimit, now time.Time, reset bool, ch *Changed) error {
	if want == nil {
		if row.RateLimitID != nil {
			if err := tx.Model(&tables.TableModelConfig{}).Where("id = ?", row.ModelConfigID).UpdateColumn("rate_limit_id", nil).Error; err != nil {
				return err
			}
			if err := tx.Delete(&tables.TableRateLimit{}, "id = ?", *row.RateLimitID).Error; err != nil {
				return err
			}
			row.RateLimitID = nil
		}
		return nil
	}
	var rl tables.TableRateLimit
	if row.RateLimitID != nil && tx.Where("id = ?", *row.RateLimitID).Take(&rl).Error == nil {
		rl.TokenMaxLimit, rl.TokenResetDuration = want.TokenMaxLimit, want.TokenResetDuration
		rl.RequestMaxLimit, rl.RequestResetDuration = want.RequestMaxLimit, want.RequestResetDuration
		rl.ExcludeCachedReadTokens = want.ExcludeCachedReadTokens
		if reset {
			rl.TokenCurrentUsage, rl.RequestCurrentUsage, rl.TokenLastReset, rl.RequestLastReset = 0, 0, now, now
		}
		rl.UpdatedAt = now
		if err := tx.Save(&rl).Error; err != nil {
			return fmt.Errorf("rate limit: %w", err)
		}
	} else {
		rl = tables.TableRateLimit{
			ID: uuid.NewString(), TokenMaxLimit: want.TokenMaxLimit, TokenResetDuration: want.TokenResetDuration,
			RequestMaxLimit: want.RequestMaxLimit, RequestResetDuration: want.RequestResetDuration,
			ExcludeCachedReadTokens: want.ExcludeCachedReadTokens, TokenLastReset: now, RequestLastReset: now,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := tx.Create(&rl).Error; err != nil {
			return fmt.Errorf("rate limit: %w", err)
		}
		if err := tx.Model(&tables.TableModelConfig{}).Where("id = ?", row.ModelConfigID).UpdateColumn("rate_limit_id", rl.ID).Error; err != nil {
			return err
		}
		id := rl.ID
		row.RateLimitID = &id
	}
	ch.Rates = append(ch.Rates, rl.ID)
	return nil
}

func (m *Materializer) removeLine(tx *gorm.DB, row *store.InstanceLimit) error {
	if err := tx.Delete(&tables.TableBudget{}, "model_config_id = ?", row.ModelConfigID).Error; err != nil {
		return err
	}
	if err := tx.Delete(&tables.TableModelConfig{}, "id = ?", row.ModelConfigID).Error; err != nil {
		return err
	}
	if row.RateLimitID != nil {
		if err := tx.Delete(&tables.TableRateLimit{}, "id = ?", *row.RateLimitID).Error; err != nil {
			return err
		}
	}
	return tx.Delete(&store.InstanceLimit{}, "id = ?", row.ID).Error
}

// Remove deletes every row an instance owns, inside tx.
func (m *Materializer) Remove(tx *gorm.DB, instanceID uint) (*Changed, error) {
	var rows []store.InstanceLimit
	if err := tx.Where("instance_id = ?", instanceID).Find(&rows).Error; err != nil {
		return nil, err
	}
	ch := &Changed{}
	for i := range rows {
		if err := m.removeLine(tx, &rows[i]); err != nil {
			return nil, err
		}
		ch.Removed = append(ch.Removed, rows[i].ModelConfigID)
	}
	return ch, nil
}

// Commit makes upstream's memory follow what Apply or Remove wrote. Errors
// are collected: the rows are saved either way.
func (m *Materializer) Commit(ctx context.Context, ch *Changed, resetUsage bool) error {
	if ch == nil || m.Reload == nil {
		return nil
	}
	var errs []error
	for _, id := range ch.Removed {
		if err := m.Reload.RemoveModelConfig(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	for _, id := range ch.Reload {
		if err := m.Reload.ReloadModelConfig(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("model config %s: %w", id, err))
		}
	}
	if resetUsage && m.Reset != nil {
		for _, id := range ch.Budgets {
			m.Reset.ResetBudget(ctx, id)
		}
		for _, id := range ch.Rates {
			m.Reset.ResetRateLimit(ctx, id)
		}
	}
	return errors.Join(errs...)
}
