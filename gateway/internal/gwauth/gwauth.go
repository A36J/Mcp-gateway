package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/audit"
	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidc"
	"github.com/A36J/Mcp-gateway/gateway/internal/org"
	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/maximhq/bifrost/framework/logstore"
	"github.com/maximhq/bifrost/framework/temptoken"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// SessionCookie is the gateway's dashboard session cookie (HttpOnly).
const SessionCookie = "gw_session"

// Settings are read on every request, so changes made in the dashboard apply
// without a restart. Install wires them to upstream's live client config.
type Settings struct {
	// EnforceInferenceAuth requires a credential on inference routes.
	EnforceInferenceAuth bool
	// DualCredential is prefer_idp (default), prefer_vk or error.
	DualCredential string
	// AllowedOrigins are extra origins allowed to make cookie-authenticated
	// writes (the request's own host is always allowed).
	AllowedOrigins []string
	// PublicURL is the gateway's external base URL, used to build the OIDC
	// callback. Empty derives it from the request.
	PublicURL string
	// SecureCookies sets the Secure flag on the session cookie.
	SecureCookies bool
	// TempTokenAuth lets upstream's scoped temp tokens authorize the pages
	// they were issued for (MCP per-user OAuth and headers pages).
	TempTokenAuth bool
}

// TempTokens validates upstream's scoped temp tokens for a method and path.
type TempTokens interface {
	Validate(ctx context.Context, plaintext, method, path string) (*temptoken.ValidatedToken, error)
}

// Hook runs after a management request is authenticated and authorized.
// Returning false means the hook has written a response.
type Hook func(ctx *fasthttp.RequestCtx, p *Principal) bool

// Handler is the auth layer.
type Handler struct {
	Accounts  *accounts.Service
	Providers Providers
	Settings  func() Settings
	// Tickets consumes upstream WebSocket tickets (issued by upstream's
	// POST /api/session/ws-ticket for our session id).
	Tickets interface{ Consume(string) string }
	// CloseWS closes a session's dashboard WebSocket clients on logout.
	CloseWS func(sessionID string)
	// Inference classifies non-/api routes; nil treats none as inference.
	Inference *Classifier
	// TempTokens validates upstream temp tokens; nil disables them.
	TempTokens TempTokens
	// RBAC checks every authenticated management request against the
	// route table (always set; NewHandler builds it).
	RBAC *rbac.Checker
	// Org serves the org hierarchy API; nil leaves it unregistered.
	Org *org.Service
	// DAC scopes management requests to the caller's data.
	DAC *dac.Resolver
	// OnEscalation is told about refused privilege escalations (the audit
	// log records them; nil ignores them).
	OnEscalation func(p *Principal, action string, err *rbac.EscalationError)
	Hooks        []Hook
	// Audit records management changes and sign-ins; nil records nothing.
	Audit *audit.Recorder
	// Logger reports audit write failures; nil is silent.
	Logger schemas.Logger
	// Profiles manages access profiles; GovStore is the governance store
	// enforcing them (nil until Install swaps it in).
	Profiles *profiles.Service
	GovStore *profiles.Store
	// Guardrails holds the compiled rules; nil serves no guardrail API.
	Guardrails *guardrails.Registry
	// GuardrailCallbacks issues callback tokens to custom guardrails.
	GuardrailCallbacks *guardrails.Callbacks
	// Logs reads request logs and LogsDB is their database, for session
	// transcripts; nil when logging is off.
	Logs   logstore.LogStore
	LogsDB *gorm.DB

	routes map[string]fasthttp.RequestHandler
	flows  *flowStore
	bearer bearerCache
	// refreshLocks serialize refreshes of the same session (striped by id),
	// so parallel dashboard calls don't spend a rotated refresh token twice.
	refreshLocks [64]sync.Mutex
	logins       loginLimiter
}

// NewHandler builds the auth layer and its endpoints.
func NewHandler(acc *accounts.Service, providers Providers, settings func() Settings) *Handler {
	h := &Handler{Accounts: acc, Providers: providers, Settings: settings, flows: newFlowStore(), RBAC: rbac.NewChecker(acc.DB), Org: org.New(acc.DB), DAC: dac.NewResolver(acc.DB)}
	h.Org.OnChange = func(...string) { h.DAC.Bump() }
	acc.OnChange = h.recordAccountChange
	h.registerRoutes()
	return h
}

// AddPublicRoute serves "METHOD /path" without authentication (for example
// the dashboard's branding assets, shown on the login page).
func (h *Handler) AddPublicRoute(methodAndPath string, fn fasthttp.RequestHandler) {
	h.routes[methodAndPath] = fn
}

// publicAPI are /api routes upstream serves without a credential. They are
// passed through unmarked, so upstream's own rules apply to them.
var publicAPIExact = map[string]bool{
	"/api/version":                    true,
	"/api/oauth/callback":             true,
	"/api/oauth/client-metadata.json": true,
}
var publicAPIPrefixes = []string{"/api/dev/", "/api/skills/serve/"}

func isManagement(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/") || path == "/v1/mcp" || strings.HasPrefix(path, "/v1/mcp/")
}

func isPublicAPI(path string) bool {
	if publicAPIExact[path] {
		return true
	}
	for _, p := range publicAPIPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// Wrap puts the auth layer in front of next (upstream's router). Paths are
// matched on PathOriginal, exactly as the router dispatches.
func (h *Handler) Wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		scrubUpstreamCredentials(ctx)
		path := string(ctx.Request.URI().PathOriginal())
		method := string(ctx.Method())

		if fn, ok := h.routes[method+" "+path]; ok {
			fn(ctx)
			return
		}
		switch {
		case path == "/ws":
			h.serveDashboardWS(ctx, next)
		case isManagement(path) && !isPublicAPI(path):
			p, no := h.authenticateManagement(ctx)
			if p == nil {
				if no.status == fasthttp.StatusUnauthorized && h.tryTempToken(ctx, method, path) {
					// Writes made with a temp token are recorded too.
					defer h.auditRequest(ctx, nil, method, path, time.Now())
					next(ctx)
					return
				}
				no.send(ctx)
				return
			}
			stamp(ctx, p)
			defer h.auditRequest(ctx, p, method, path, time.Now())
			ctx.Response.Header.Set("X-Request-ID", requestID(ctx))
			if !h.authorize(ctx, p, method, path) {
				return
			}
			if !h.applyDAC(ctx, p, method, path) {
				return
			}
			for _, hook := range h.Hooks {
				if !hook(ctx, p) {
					return
				}
			}
			serve := func() {
				if h.serveGW(ctx, p, method, path) {
					return
				}
				h.beforeUpstream(ctx, method, path)
				next(ctx)
				h.afterUpstream(ctx, method, path)
				h.revealAfterUpstream(ctx, p, method, path)
			}
			if isSafeMethod(ctx) || h.DAC == nil {
				serve()
			} else {
				h.DAC.Settle(serve)
			}
		case isManagement(path):
			next(ctx) // public upstream /api route
		default:
			h.serveOther(ctx, method, path, next)
		}
	}
}

// authorize checks the caller's role against the route table. Routes the
// table doesn't know are refused, so a new upstream route stays closed until
// it is classified. The break-glass admin is unrestricted.
func (h *Handler) authorize(ctx *fasthttp.RequestCtx, p *Principal, method, path string) bool {
	perm, ok := rbac.Lookup(method, path)
	if p.ViewAs != nil && (!ok || !h.viewAsAllows(ctx, p, perm)) {
		if !ok {
			sendError(ctx, fasthttp.StatusForbidden, "this route is not available")
		}
		return false
	}
	if p.IsLocalAdmin() {
		return true
	}
	switch {
	case !ok:
		sendError(ctx, fasthttp.StatusForbidden, "this route is not available")
		return false
	case p.RoleID == 0:
		sendErrorCode(ctx, fasthttp.StatusForbidden, codeNoRole, "your account has no role; ask an administrator for access")
		return false
	case !h.RBAC.Allowed(p.RoleID, perm) && !h.aliasAllowed(p.RoleID, perm):
		sendError(ctx, fasthttp.StatusForbidden, "missing permission "+perm.Resource+":"+perm.Operation)
		return false
	}
	return true
}

// can reports whether the principal holds a permission (handlers use it
// for finer checks than the route table's).
func (h *Handler) can(p *Principal, resource, op string) bool {
	return p.IsLocalAdmin() || h.RBAC.Allowed(p.RoleID, rbac.Permission{Resource: resource, Operation: op})
}

// tryTempToken accepts an upstream scoped temp token on a request that
// carries no other credential, exactly as upstream's own fallback does: it
// must be valid for this method and path, and its scope is stamped for the
// handler, which checks it. It reports whether the request may continue.
func (h *Handler) tryTempToken(ctx *fasthttp.RequestCtx, method, path string) bool {
	token := string(ctx.Request.Header.Peek("X-Bifrost-Temp-Token"))
	if token == "" || h.TempTokens == nil || !h.Settings().TempTokenAuth {
		return false
	}
	if bearerToken(ctx) != "" || len(ctx.Request.Header.Cookie(SessionCookie)) > 0 {
		return false // a presented credential that failed is not rescued by a temp token
	}
	v, err := h.TempTokens.Validate(ctx, token, method, path)
	if err != nil || v == nil {
		return false
	}
	ctx.SetUserValue(schemas.BifrostContextKeyTempTokenScope, v.Scope)
	ctx.SetUserValue(schemas.BifrostContextKeyTempTokenResourceID, v.ResourceID)
	// Let the request past upstream's setup lock; the handler enforces the scope.
	ctx.SetUserValue(schemas.IsAPIKeyAuthContextKey, true)
	return true
}

// scrubUpstreamCredentials removes upstream's own dashboard credentials from
// every request, so they can never be replayed past the gateway (including
// through internal MCP tool calls).
func scrubUpstreamCredentials(ctx *fasthttp.RequestCtx) {
	ctx.Request.Header.Del("X-Bifrost-Setup-Token")
	ctx.Request.Header.DelCookie("token")
	ctx.Request.Header.DelCookie("bifrost_setup_session")
	if a := ctx.Request.Header.Peek("Authorization"); len(a) >= 6 && strings.EqualFold(string(a[:6]), "basic ") {
		ctx.Request.Header.Del("Authorization")
	}
}

// bearerToken returns the Authorization bearer value, if any.
func bearerToken(ctx *fasthttp.RequestCtx) string {
	a := string(ctx.Request.Header.Peek("Authorization"))
	if len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

// refusal is why a request was not let in; code is for clients ("" if none).
type refusal struct {
	status    int
	code, msg string
}

func (r refusal) send(ctx *fasthttp.RequestCtx) { sendErrorCode(ctx, r.status, r.code, r.msg) }

// authenticateManagement accepts, in order: an admin API key, an identity
// provider token, a dashboard session cookie.
func (h *Handler) authenticateManagement(ctx *fasthttp.RequestCtx) (*Principal, refusal) {
	reqCtx := context.Background()
	if tok := bearerToken(ctx); tok != "" {
		if strings.HasPrefix(tok, accounts.APIKeyPrefix) {
			key, user, err := h.Accounts.AuthenticateAPIKey(reqCtx, tok)
			if err != nil {
				return nil, refusal{fasthttp.StatusUnauthorized, "", "invalid API key"}
			}
			return principalFor(user, CredAPIKey, "", key.ID), refusal{}
		}
		if oidc.LooksLikeJWT(tok) {
			p, err := h.authenticateIDPToken(reqCtx, tok)
			if err != nil {
				var refused *accounts.RefusedError
				if errors.As(err, &refused) {
					return nil, refusal{fasthttp.StatusUnauthorized, codeSignInRefused, "your account may not sign in here (" + refused.Reason + ")"}
				}
				return nil, refusal{fasthttp.StatusUnauthorized, codeInvalidToken, "invalid identity token"}
			}
			return p, refusal{}
		}
		return nil, refusal{fasthttp.StatusUnauthorized, "", "unsupported credential"}
	}
	if raw := string(ctx.Request.Header.Cookie(SessionCookie)); raw != "" {
		p, err := h.sessionPrincipal(ctx, reqCtx, raw)
		if err != nil {
			return nil, refusal{fasthttp.StatusUnauthorized, "", "session expired"}
		}
		if !isSafeMethod(ctx) && !h.sameOrigin(ctx) {
			return nil, refusal{fasthttp.StatusForbidden, "", "cross-origin request refused"}
		}
		return p, refusal{}
	}
	return nil, refusal{fasthttp.StatusUnauthorized, "", "authentication required"}
}

func principalFor(u *store.User, kind CredentialKind, sessionID, apiKeyID string) *Principal {
	p := &Principal{User: *u, Kind: kind, SessionID: sessionID, APIKeyID: apiKeyID}
	if u.RoleID != nil {
		p.RoleID = *u.RoleID
	}
	if u.IsLocalAdmin && kind == CredSession {
		p.Kind = CredLocalAdmin
	}
	return p
}

// sessionPrincipal validates a session cookie, refreshing an expired one
// silently with the identity provider.
func (h *Handler) sessionPrincipal(ctx *fasthttp.RequestCtx, reqCtx context.Context, raw string) (*Principal, error) {
	sess, user, state, err := h.Accounts.ValidateSession(reqCtx, raw)
	if err != nil {
		return nil, err
	}
	switch state {
	case accounts.SessionValid:
		return h.withViewAs(principalFor(user, CredSession, sess.ID, ""), sess), nil
	case accounts.SessionExpired:
		user, err = h.refreshExpired(reqCtx, sess.ID)
		if err != nil {
			clearSessionCookie(ctx, h.Settings())
			return nil, err
		}
		return h.withViewAs(principalFor(user, CredSession, sess.ID, ""), sess), nil
	}
	return nil, accounts.ErrInvalidCredentials
}

// serveOther handles inference routes and dashboard assets.
func (h *Handler) serveOther(ctx *fasthttp.RequestCtx, method, path string, next fasthttp.RequestHandler) {
	if h.Inference == nil || !h.Inference.IsInference(method, path) {
		next(ctx) // dashboard assets and pages
		return
	}
	settings := h.Settings()
	tok := bearerToken(ctx)
	hasVK := hasVirtualKey(ctx)
	if tok == "" && !hasVK && isRealtimeTransport(path) {
		next(ctx) // realtime clients authenticate inside the protocol; upstream checks them
		return
	}
	switch {
	case strings.HasPrefix(tok, accounts.APIKeyPrefix):
		key, user, err := h.Accounts.AuthenticateAPIKey(context.Background(), tok)
		if err != nil {
			sendError(ctx, fasthttp.StatusUnauthorized, "invalid API key")
			return
		}
		ap := principalFor(user, CredAPIKey, "", key.ID)
		stamp(ctx, ap)
		h.stampOrg(ctx, ap)
	case tok != "" && !hasVKPrefix(tok) && oidc.LooksLikeJWT(tok) && h.isProviderToken(tok):
		p, err := h.authenticateIDPToken(context.Background(), tok)
		if err != nil {
			if settings.EnforceInferenceAuth {
				sendError(ctx, fasthttp.StatusUnauthorized, "invalid identity token")
				return
			}
			break // not ours to block: the request continues without an identity
		}
		if hasVK {
			switch settings.DualCredential {
			case "error":
				sendError(ctx, fasthttp.StatusBadRequest, "send either an identity token or a virtual key, not both")
				return
			case "prefer_vk":
				h.forward(ctx, method, path, next) // the virtual key governs; the token is left for MCP token exchange
				return
			default: // prefer_idp: the token governs, the key is ignored
				stripVirtualKeyHeaders(ctx)
			}
		}
		stamp(ctx, p)
		h.stampOrg(ctx, p)
	case settings.EnforceInferenceAuth && tok == "" && !hasVK:
		sendError(ctx, fasthttp.StatusUnauthorized, "authentication required")
		return
	}
	h.forward(ctx, method, path, next)
}

// forward passes an inference request on, after refusing what governance
// is asked about too late or not at all.
func (h *Handler) forward(ctx *fasthttp.RequestCtx, method, path string, next fasthttp.RequestHandler) {
	if h.GovStore != nil {
		if len(ctx.Request.Header.Peek("Sec-WebSocket-Key")) > 0 {
			// The Responses socket dials the provider with a gateway key
			// before governance can refuse the request. Codex's signs in with
			// the caller's own login.
			if !strings.HasPrefix(path, "/chatgpt_passthrough/") && h.anyKey(ctx, func(v string) bool { return h.GovStore.IsOwnLoginKey(ctx, v) }) {
				sendError(ctx, fasthttp.StatusForbidden, profiles.ErrOwnLoginOnly())
				return
			}
		}
		if method == "GET" {
			// Model lists are narrowed to the key's permits without asking
			// whether the key still counts.
			refusal := ""
			h.anyKey(ctx, func(v string) (known bool) { refusal, known = h.GovStore.EndedKey(ctx, v); return known })
			if refusal != "" {
				sendError(ctx, fasthttp.StatusForbidden, refusal)
				return
			}
		}
	}
	next(ctx)
}

// anyKey calls fn with each key value the request presents, x-bf-vk first,
// until one answers true.
func (h *Handler) anyKey(ctx *fasthttp.RequestCtx, fn func(string) bool) bool {
	values := []string{string(ctx.Request.Header.Peek(vkHeader)), bearerToken(ctx)}
	for _, k := range vkKeyHeaders {
		values = append(values, string(ctx.Request.Header.Peek(k)))
	}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" && fn(v) {
			return true
		}
	}
	return false
}

// Virtual keys, read exactly as upstream reads them: x-bf-vk with any value,
// and a bearer or provider-style key header whose value has the virtual key
// prefix (other values in those headers are direct provider keys).
const vkHeader = "x-bf-vk"

var vkKeyHeaders = []string{"x-api-key", "x-goog-api-key", "api-key", "xi-api-key", "ocp-apim-subscription-key"}

func hasVKPrefix(v string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "sk-bf-")
}

func hasVirtualKey(ctx *fasthttp.RequestCtx) bool {
	if strings.TrimSpace(string(ctx.Request.Header.Peek(vkHeader))) != "" || hasVKPrefix(bearerToken(ctx)) {
		return true
	}
	for _, h := range vkKeyHeaders {
		if hasVKPrefix(string(ctx.Request.Header.Peek(h))) {
			return true
		}
	}
	return false
}

// stripVirtualKeyHeaders removes the virtual keys (not provider keys).
func stripVirtualKeyHeaders(ctx *fasthttp.RequestCtx) {
	ctx.Request.Header.Del(vkHeader)
	for _, h := range vkKeyHeaders {
		if hasVKPrefix(string(ctx.Request.Header.Peek(h))) {
			ctx.Request.Header.Del(h)
		}
	}
}

// isProviderToken reports whether a JWT claims to come from the active
// identity provider. Other JWTs (for example those upstream's own OAuth
// server issues for MCP and client gateways) are not ours to verify, and
// checking the claim first keeps made-up tokens from forcing key fetches.
func (h *Handler) isProviderToken(raw string) bool {
	iss := strings.TrimRight(oidc.UnverifiedIssuer(raw), "/")
	if iss == "" {
		return false
	}
	p, err := h.Providers.Active(context.Background())
	if err != nil || p == nil {
		return false
	}
	want, err := ConfigFromRow(p.Row, "", "").Issuer()
	return err == nil && strings.TrimRight(want, "/") == iss
}

// refreshExpired renews an expired session, one refresh per session at a
// time. A caller that waited finds the session already renewed and uses it;
// a refresh that fails revokes the session.
func (h *Handler) refreshExpired(reqCtx context.Context, sessionID string) (*store.User, error) {
	lock := &h.refreshLocks[fnv32(sessionID)%uint32(len(h.refreshLocks))]
	lock.Lock()
	defer lock.Unlock()
	if _, user, ok := h.Accounts.SessionByID(reqCtx, sessionID); ok {
		return user, nil // renewed while we waited
	}
	var sess store.Session
	if err := h.Accounts.DB.WithContext(reqCtx).First(&sess, "id = ?", sessionID).Error; err != nil {
		return nil, accounts.ErrInvalidCredentials
	}
	user, err := h.refreshSession(reqCtx, &sess)
	if err != nil {
		_ = h.Accounts.RevokeSession(reqCtx, sess.ID)
		return nil, err
	}
	return user, nil
}

func fnv32(s string) uint32 {
	x := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		x ^= uint32(s[i])
		x *= 16777619
	}
	return x
}

// serveDashboardWS authenticates the dashboard WebSocket with an upstream
// ticket (issued for our session id). Cookies are not accepted on upgrades.
func (h *Handler) serveDashboardWS(ctx *fasthttp.RequestCtx, next fasthttp.RequestHandler) {
	ticket := string(ctx.QueryArgs().Peek("ticket"))
	if ticket == "" || h.Tickets == nil {
		sendError(ctx, fasthttp.StatusUnauthorized, "ticket required")
		return
	}
	sessionID := h.Tickets.Consume(ticket)
	sess, user, ok := h.Accounts.SessionByID(context.Background(), sessionID)
	if !ok {
		sendError(ctx, fasthttp.StatusUnauthorized, "invalid ticket")
		return
	}
	stamp(ctx, principalFor(user, CredSession, sess.ID, ""))
	next(ctx)
}

func isSafeMethod(ctx *fasthttp.RequestCtx) bool {
	return ctx.IsGet() || ctx.IsHead() || ctx.IsOptions()
}

// sameOrigin checks a cookie-authenticated write comes from the gateway's
// own origin (or an allowed one): cross-site request forgery protection on
// top of SameSite=Lax.
func (h *Handler) sameOrigin(ctx *fasthttp.RequestCtx) bool {
	origin := string(ctx.Request.Header.Peek("Origin"))
	if origin == "" {
		ref := string(ctx.Request.Header.Peek("Referer"))
		if ref == "" {
			return false
		}
		if u, err := url.Parse(ref); err == nil {
			origin = u.Scheme + "://" + u.Host
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, string(ctx.Host())) {
		return true
	}
	s := h.Settings()
	for _, allowed := range s.AllowedOrigins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), origin) {
			return true
		}
	}
	if s.PublicURL != "" {
		if pu, err := url.Parse(s.PublicURL); err == nil && strings.EqualFold(pu.Host, u.Host) {
			return true
		}
	}
	return false
}

// bearerCache remembers verified identity tokens until they expire, so an
// IdP JWT sent on every request is verified and applied once.
type bearerCache struct {
	mu      sync.Mutex
	entries map[string]bearerEntry
}

type bearerEntry struct {
	userID, providerID string
	expires            time.Time
}

func (c *bearerCache) get(raw string) (bearerEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[encrypt.HashSHA256(raw)]
	if !ok || time.Now().After(e.expires) {
		return bearerEntry{}, false
	}
	return e, true
}

func (c *bearerCache) put(raw, userID, providerID string, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil || len(c.entries) > 10000 {
		c.entries = map[string]bearerEntry{}
	}
	// Re-check at most every 5 minutes even for long-lived tokens, so a role
	// removed at the IdP or a disabled user takes effect.
	if limit := time.Now().Add(5 * time.Minute); expires.After(limit) {
		expires = limit
	}
	c.entries[encrypt.HashSHA256(raw)] = bearerEntry{userID: userID, providerID: providerID, expires: expires}
}

// authenticateIDPToken verifies an identity-provider token and signs its
// user in (just-in-time provisioning, role mapping), as an SSO sign-in does.
func (h *Handler) authenticateIDPToken(reqCtx context.Context, raw string) (*Principal, error) {
	prov, err := h.Providers.Active(reqCtx)
	if err != nil || prov == nil || !h.isProviderToken(raw) {
		return nil, accounts.ErrInvalidCredentials
	}
	if e, ok := h.bearer.get(raw); ok && e.providerID == prov.Row.ID {
		var u store.User
		if h.Accounts.DB.WithContext(reqCtx).First(&u, "id = ? AND status = ?", e.userID, "active").Error == nil && u.RoleID != nil {
			return principalFor(&u, CredIDPToken, "", ""), nil
		}
	}
	claims, subject, expiry, err := prov.Client.VerifyBearer(reqCtx, raw)
	if err != nil {
		return nil, err
	}
	user, err := h.Accounts.SignIn(reqCtx, accounts.Identity{ProviderID: prov.Row.ID, Subject: subject, Claims: claims})
	if err != nil {
		return nil, err
	}
	h.bearer.put(raw, user.ID, prov.Row.ID, expiry)
	return principalFor(user, CredIDPToken, "", ""), nil
}

// sendError writes the gateway's JSON error shape, which matches upstream's
// ({error:{message}, status_code, is_bifrost_error}) so the dashboard and
// clients handle it the same way.
func sendError(ctx *fasthttp.RequestCtx, status int, message string) {
	sendErrorCode(ctx, status, "", message)
}

// sendErrorCode adds a stable code clients can act on.
func sendErrorCode(ctx *fasthttp.RequestCtx, status int, code, message string) {
	e := map[string]any{"message": message}
	if code != "" {
		e["code"] = code
	}
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	ctx.Response.Header.Set("Cache-Control", "no-store")
	_ = json.NewEncoder(ctx).Encode(map[string]any{
		"is_bifrost_error": false,
		"status_code":      status,
		"error":            e,
	})
}

func writeJSON(ctx *fasthttp.RequestCtx, status int, v any) {
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	ctx.Response.Header.Set("Cache-Control", "no-store")
	_ = json.NewEncoder(ctx).Encode(v)
}

// permissionAliases: a permission on the alias grants the same operation
// on the resource (note 05 §2.4: GuardrailsConfig grants rule access).
var permissionAliases = map[string]string{"GuardrailRules": "GuardrailsConfig"}

func (h *Handler) aliasAllowed(roleID uint, perm rbac.Permission) bool {
	alias, ok := permissionAliases[perm.Resource]
	return ok && h.RBAC.Allowed(roleID, rbac.Permission{Resource: alias, Operation: perm.Operation})
}
