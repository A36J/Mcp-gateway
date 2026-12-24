package gwauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/org"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"
)

// Environment variables read by Install.
const (
	EnvPublicURL     = "GATEWAY_PUBLIC_URL"     // external base URL, e.g. https://gateway.example.com
	EnvAdminEmail    = "GATEWAY_ADMIN_EMAIL"    // break-glass admin
	EnvAdminPassword = "GATEWAY_ADMIN_PASSWORD" // at least 12 characters
)

// Install puts the gateway's auth layer in front of a bootstrapped upstream
// server. Call it after Bootstrap and before Start.
func Install(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger) (*Handler, error) {
	if s.Server == nil || s.Router == nil || s.Config == nil {
		return nil, errors.New("server is not bootstrapped")
	}
	if s.Config.ConfigStore == nil {
		return nil, errors.New("the gateway needs a config store (its tables live there)")
	}
	db := s.Config.ConfigStore.DB()
	if err := store.Migrate(db); err != nil {
		return nil, fmt.Errorf("gateway migrations: %w", err)
	}
	if err := store.SyncPermissions(db); err != nil {
		return nil, fmt.Errorf("permission catalogue: %w", err)
	}

	acc := accounts.New(db)
	if email, pw := os.Getenv(EnvAdminEmail), os.Getenv(EnvAdminPassword); email != "" || pw != "" {
		if _, err := acc.EnsureLocalAdmin(ctx, email, pw); err != nil {
			return nil, fmt.Errorf("local admin: %w", err)
		}
	}

	hideAuthStep(ctx, s.Config.ConfigStore, logger)

	publicURL := strings.TrimRight(os.Getenv(EnvPublicURL), "/")
	settings := func() Settings {
		cs := s.Config.ClientSettings()
		out := Settings{PublicURL: publicURL, SecureCookies: strings.HasPrefix(publicURL, "https://")}
		if cs != nil {
			out.EnforceInferenceAuth = cs.EnforceAuthOnInference
			out.DualCredential = string(cs.DualCredentialConflictBehavior)
			out.AllowedOrigins = cs.AllowedOrigins
			out.TempTokenAuth = cs.MCPEnableTempTokenAuth
		}
		return out
	}
	registry := &Registry{DB: db}
	h := NewHandler(acc, registry, settings)
	h.Logger = logger
	h.Org.Reload = upstreamReloader{s}
	acc.Grants = org.NewGrants(h.Org)
	dac.SetCurrent(h.DAC)
	lateDB.Store(db)
	h.Tickets = s.WSTicketStore
	h.Logs, h.LogsDB = s.Config.LogsStore, logsDB.Load()
	if s.WebSocketHandler != nil {
		h.CloseWS = s.WebSocketHandler.CloseSessionClients
	}
	h.Inference = NewClassifier(s.Router.List())
	if s.TempTokens != nil {
		h.TempTokens = s.TempTokens
	}

	// The audit log: config.json's audit_logs section; a misconfigured key
	// refuses startup (01 §8.3).
	auditCfg, err := audit.LoadConfig(upstream.GetDefaultConfigDir(s.AppDir))
	if err != nil {
		return nil, fmt.Errorf("audit_logs: %w", err)
	}
	if h.Audit, err = audit.New(db, auditCfg); err != nil {
		return nil, fmt.Errorf("audit_logs: %w", err)
	}
	var applied []audit.AppliedChange
	for _, c := range lib.DrainStartupAuditChanges() {
		applied = append(applied, audit.AppliedChange{EventName: c.EventName, TargetType: c.TargetType, TargetID: c.TargetID})
	}
	if err := h.Audit.Boot(ctx, applied); err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	go h.Audit.RunRetention(ctx)

	// Guardrails (decision 6): rules and regex profiles, compiled.
	h.Guardrails = &guardrails.Registry{DB: db, OnError: func(what string, err error) {
		logger.Warn("gateway: %s doesn't compile and is not enforced: %v", what, err)
	}}
	if err := h.Guardrails.Reload(ctx); err != nil {
		return nil, fmt.Errorf("guardrails: %w", err)
	}

	// Access profiles (decision 2): the governance store that enforces them.
	if err := h.installProfiles(ctx, s, logger, db); err != nil {
		return nil, fmt.Errorf("access profiles: %w", err)
	}

	// The guardrail plugin, after governance (it reads the identity
	// governance stamps) and before routing and the semantic cache.
	if err := h.installGuardrailPlugin(ctx, s, logger, db); err != nil {
		return nil, fmt.Errorf("guardrails: %w", err)
	}

	// Our layer runs inside upstream's root handler (body limits, base path,
	// security headers, CORS preflight, recovery), directly before the router.
	root := handlers.ServerRootHandler(s.CORSMiddleware, s.Config, h.Wrap(s.Router.Handler))
	s.Server.Handler = root

	go swapMCPExecutor(ctx, s, root, logger)
	if publicURL == "" {
		logger.Warn("gateway: %s is not set; SSO callbacks use the request's own host", EnvPublicURL)
	}
	logger.Info("gateway: auth layer installed")
	return h, nil
}

// hideAuthStep marks the dashboard checklist's "set up dashboard auth" step
// as skipped: it is about upstream's own password, and the gateway's sign-in
// is always on. A choice already stored is left alone.
func hideAuthStep(ctx context.Context, cs configstore.ConfigStore, logger schemas.Logger) {
	const key = "onboarding_skipped"
	meta, err := cs.GetClientMetadata(ctx)
	if _, set := meta[key]; err != nil || set {
		return
	}
	if err := cs.UpdateClientMetadata(ctx, map[string]any{key: []string{"dashboard-auth"}}); err != nil {
		logger.Debug("gateway: setup checklist: %v", err)
	}
}

// upstreamReloader refreshes upstream's in-memory teams and customers after
// the org layer changes rows they cache.
type upstreamReloader struct{ s *upstream.BifrostHTTPServer }

func (r upstreamReloader) ReloadTeam(ctx context.Context, id string) error {
	return r.s.ReloadTeam(ctx, id)
}

func (r upstreamReloader) ReloadCustomer(ctx context.Context, id string) error {
	return r.s.ReloadCustomer(ctx, id)
}

// swapMCPExecutor points upstream's internal MCP tool execution at the new
// root handler, so tool calls pass through the auth layer. Until it
// succeeds, tool calls reach upstream's setup lock without our mark and are
// refused (fail closed). Upstream's own reloads keep the swapped executor.
func swapMCPExecutor(ctx context.Context, s *upstream.BifrostHTTPServer, root fasthttp.RequestHandler, logger schemas.Logger) {
	if s.BifrostMCP == nil {
		return
	}
	exec := handlers.NewBifrostMCPExecutor(root, s.Server.MaxRequestBodySize, s.Server.ReadBufferSize)
	delay := 5 * time.Second
	warned := false
	for {
		opts := s.BifrostMCP.Options()
		opts.ExecClient = exec.Client
		err := s.BifrostMCP.Reload(ctx, opts)
		if err == nil && s.BifrostMCP.Options().ExecClient == exec.Client {
			logger.Info("gateway: internal MCP tool calls now pass through the auth layer")
			return
		}
		// Upstream's internal MCP server only runs once bifrost_url is set; until
		// then there is nothing to protect, so warn once and retry quietly.
		if !warned {
			logger.Warn("gateway: internal MCP tool calls not re-pointed yet (they are refused until then): %v", err)
			warned = true
		} else {
			logger.Debug("gateway: internal MCP tool calls still not re-pointed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		// Capped, so setting bifrost_url later takes effect within minutes.
		if delay < 2*time.Minute {
			delay *= 2
		}
	}
}
