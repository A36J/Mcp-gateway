package profiles

import (
	"context"
	"encoding/json"
	"math"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
)

// Override sets (amount > 0) or clears (amount == 0) an additive override
// on one budget of a user's copy, on upstream's own override columns.
// budgetRef is the budget row ID or the profile's budget ID. Propagation
// never touches these columns.
func (s *Service) Override(ctx context.Context, userID string, profileID uint, budgetRef string, amount float64, mode string, cycles int) (*tables.TableBudget, error) {
	var in store.ProfileInstance
	if s.db(ctx).Where("profile_id = ? AND holder_kind = ? AND holder_id = ?", profileID, store.HolderUser, userID).Take(&in).Error != nil {
		return nil, ErrNotFound
	}
	var rows []store.InstanceLimit
	s.db(ctx).Where("instance_id = ?", in.ID).Find(&rows)
	rowID, modelConfig := "", ""
	for _, r := range rows {
		ids := map[string]string{}
		_ = json.Unmarshal([]byte(r.Budgets), &ids)
		for tmpl, id := range ids {
			if budgetRef == id || budgetRef == tmpl {
				rowID, modelConfig = id, r.ModelConfigID
			}
		}
	}
	if rowID == "" {
		return nil, ErrNotFound
	}
	var b tables.TableBudget
	if s.db(ctx).Where("id = ?", rowID).Take(&b).Error != nil {
		return nil, ErrNotFound
	}
	if amount == 0 {
		b.ClearOverride()
	} else {
		if math.IsNaN(amount) || math.IsInf(amount, 0) || amount < 0 {
			return nil, invalid("amount must be a positive number")
		}
		var m tables.BudgetOverrideMode
		switch mode {
		case "cycles":
			if cycles <= 0 {
				return nil, invalid("cycles must be positive with mode cycles")
			}
			m = tables.BudgetOverrideModeCycles
		case "forever":
			if cycles != 0 {
				return nil, invalid("cycles must be omitted with mode forever")
			}
			m = tables.BudgetOverrideModeForever
		default:
			return nil, invalid("mode must be cycles or forever")
		}
		if err := b.SetOverrideAt(amount, m, cycles, b.LastReset); err != nil {
			return nil, invalid("%v", err)
		}
	}
	b.UpdatedAt = s.now()
	if err := s.db(ctx).Save(&b).Error; err != nil {
		return nil, err
	}
	if s.Mat != nil && s.Mat.Reload != nil {
		if err := s.Mat.Reload.ReloadModelConfig(ctx, modelConfig); err != nil {
			return &b, err
		}
	}
	return &b, nil
}
