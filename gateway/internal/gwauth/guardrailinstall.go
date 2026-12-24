package gwauth

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"gorm.io/gorm"
)

// guardrailPluginOrder places the plugin among the builtin plugins:
// after governance (4), level with routing (5), which reads nothing it
// writes, and before the semantic cache (7).
const guardrailPluginOrder = 5

// Environment variables for custom guardrails, beside
// webhook.EnvAllowedHosts.
const (
	// EnvGuardrailCallbackURL is the base URL custom guardrails call the
	// gateway back at (default: this server on 127.0.0.1).
	EnvGuardrailCallbackURL = "GATEWAY_GUARDRAIL_CALLBACK_URL"
	// EnvGuardrailHeaders lists the request headers custom guardrails
	// receive (comma-separated). Credential headers never pass.
	EnvGuardrailHeaders = "GATEWAY_GUARDRAIL_WEBHOOK_HEADERS"
)

func (h *Handler) installGuardrailPlugin(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger, db *gorm.DB) error {
	// Hash-strategy tokens are keyed (HMAC) with the encryption key when
	// one is set, so they stay stable across restarts; otherwise with a
	// random per-process key.
	regex.SetHashKey(encrypt.Key())
	h.GuardrailCallbacks = guardrails.NewCallbacks()
	callbackURL := strings.TrimRight(os.Getenv(EnvGuardrailCallbackURL), "/")
	if callbackURL == "" {
		callbackURL = "http://127.0.0.1:" + s.Port + strings.TrimRight(s.BasePath, "/")
	}
	headers := []string{"user-agent", "accept-language", "x-request-id"}
	if v := os.Getenv(EnvGuardrailHeaders); v != "" {
		headers = nil
		for _, k := range strings.Split(v, ",") {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				headers = append(headers, k)
			}
		}
	}
	p := &guardrails.Plugin{Caller: webhook.NewClient(), CallbackURL: callbackURL, Headers: headers,
		Resolve: func(ctx *schemas.BifrostContext, provider schemas.ModelProvider) {
			g, err := lib.FindPluginAs[*governance.GovernancePlugin](s.Config, governance.PluginName)
			if err != nil {
				return
			}
			if provider != "" {
				ctx.SetValue(schemas.BifrostContextKeyGovernanceRequestProvider, string(provider))
			}
			// An error comes back when governance evaluates the request,
			// and refuses it there.
			_, _ = g.ResolveAccess(ctx)
		},
		OnError: func(err error) { logger.Warn("gateway: %v", err) },
		Reg:     h.Guardrails, Callbacks: h.GuardrailCallbacks, RoleOf: func(ctx context.Context, userID string) string {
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
