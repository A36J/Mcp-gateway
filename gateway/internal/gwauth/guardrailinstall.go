package gwauth

import (
	"context"
	"strconv"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/encrypt"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"gorm.io/gorm"
)

// guardrailPluginOrder places the plugin among the builtin plugins:
// after governance (4), level with routing (5), which reads nothing it
// writes, and before the semantic cache (7).
const guardrailPluginOrder = 5

func (h *Handler) installGuardrailPlugin(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger, db *gorm.DB) error {
	// Hash-strategy tokens are keyed (HMAC) with the encryption key when
	// one is set, so they stay stable across restarts; otherwise with a
	// random per-process key.
	regex.SetHashKey(encrypt.Key())
	h.GuardrailCallbacks = guardrails.NewCallbacks()
	p := &guardrails.Plugin{Reg: h.Guardrails, Callbacks: h.GuardrailCallbacks, RoleOf: func(ctx context.Context, userID string) string {
		var u store.User
		if db.WithContext(ctx).Select("role_id").Where("id = ?", userID).Take(&u).Error != nil || u.RoleID == nil {
			return ""
		}
		return strconv.FormatUint(uint64(*u.RoleID), 10)
	}}
	if err := s.SyncLoadedPlugin(ctx, guardrails.PluginName, p, schemas.Ptr(schemas.PluginPlacementBuiltin), schemas.Ptr(guardrailPluginOrder)); err != nil {
		return err
	}
	logger.Info("gateway: guardrail plugin loaded; plugin order %v", s.Config.GetPluginOrder())
	return nil
}
