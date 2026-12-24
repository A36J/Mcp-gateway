package gwauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidc"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/valyala/fasthttp"
)

const (
	// stateCookie binds a pending sign-in to the browser that started it.
	stateCookie   = "gw_sso_state"
	maxFlows      = 10000
	callbackPath  = "/api/scim/oauth/callback"
	loginPath     = "/api/scim/oauth/login"
	flowTTL       = 10 * time.Minute
	cookieMaxAge  = 30 * 24 * time.Hour
	defaultReturn = "/workspace"
)

func (h *Handler) registerRoutes() {
	h.routes = map[string]fasthttp.RequestHandler{
		// Dashboard session state and the break-glass login (upstream paths).
		"GET /api/session/is-auth-enabled": h.isAuthEnabled,
		"GET /api/auth/type":               h.authType,
		"POST /api/session/login":          h.localLogin,
		"POST /api/session/logout":         h.logout,
		"POST /api/session/setup":          gone,
		// SSO (paths the enterprise dashboard uses).
		"GET /api/scim/oauth/config":   h.ssoConfig,
		"GET " + loginPath:             h.ssoLogin,
		"GET " + callbackPath:          h.ssoCallback,
		"POST /api/scim/oauth/refresh": h.refresh,
		"POST /api/scim/oauth/logout":  h.logout,
		"GET /api/gw/me":               h.me,
		"DELETE " + viewAsPath:         h.stopViewAs,
	}
}

func gone(ctx *fasthttp.RequestCtx) {
	sendError(ctx, fasthttp.StatusGone, "setup is managed by the gateway's identity provider configuration")
}

func (h *Handler) activeProvider() *Provider {
	p, err := h.Providers.Active(context.Background())
	if err != nil {
		return nil
	}
	return p
}

func (h *Handler) isAuthEnabled(ctx *fasthttp.RequestCtx) {
	valid := false
	if raw := string(ctx.Request.Header.Cookie(SessionCookie)); raw != "" {
		_, _, st, _ := h.Accounts.ValidateSession(context.Background(), raw)
		// An expired session that can still refresh counts: the next API call refreshes it.
		valid = st == accounts.SessionValid || st == accounts.SessionExpired
	}
	authType := "password"
	if h.activeProvider() != nil {
		authType = "sso"
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{
		"is_auth_enabled":         true,
		"has_valid_token":         valid,
		"auth_type":               authType,
		"inference_auth_enforced": h.Settings().EnforceInferenceAuth,
		"setup_required":          false,
		"setup_token_configured":  false,
	})
}

func (h *Handler) authType(ctx *fasthttp.RequestCtx) {
	t := "password"
	if h.activeProvider() != nil {
		t = "sso"
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"type": t})
}

func (h *Handler) ssoConfig(ctx *fasthttp.RequestCtx) {
	p := h.activeProvider()
	if p == nil {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{
		"enabled":   true,
		"provider":  p.Row.Name,
		"type":      p.Row.Type,
		"login_url": h.basePath() + loginPath,
	})
}

// localLogin is the break-glass admin's password login.
func (h *Handler) localLogin(ctx *fasthttp.RequestCtx) {
	if !h.sameOrigin(ctx) {
		sendError(ctx, fasthttp.StatusForbidden, "cross-origin request refused")
		return
	}
	var body struct{ Username, Password string }
	if err := json.Unmarshal(ctx.PostBody(), &body); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, "invalid request body")
		return
	}
	reqCtx := context.Background()
	limitKey := ctx.RemoteIP().String()
	if !h.logins.allow(limitKey) {
		ctx.Response.Header.Set("Retry-After", "60")
		sendError(ctx, fasthttp.StatusTooManyRequests, "too many sign-in attempts; try again in a minute")
		return
	}
	user, err := h.Accounts.LocalAdminLogin(reqCtx, body.Username, body.Password)
	if err != nil {
		h.logins.fail(limitKey)
		h.recordAuth(ctx, "auth.login", nil, "failure", "invalid username or password", "password")
		sendError(ctx, fasthttp.StatusUnauthorized, "invalid username or password")
		return
	}
	h.logins.reset(limitKey)
	raw, _, err := h.Accounts.CreateSession(reqCtx, accounts.NewSession{
		UserID: user.ID, MinDuration: 12 * time.Hour,
		UserAgent: string(ctx.UserAgent()), IP: ctx.RemoteIP().String(),
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not start a session")
		return
	}
	h.setSessionCookie(ctx, raw)
	h.recordAuth(ctx, "auth.login", user, "success", "break-glass administrator", "password")
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Login successful"})
}

func (h *Handler) logout(ctx *fasthttp.RequestCtx) {
	if !h.sameOrigin(ctx) {
		sendError(ctx, fasthttp.StatusForbidden, "cross-origin request refused")
		return
	}
	raw := string(ctx.Request.Header.Cookie(SessionCookie))
	if raw != "" {
		reqCtx := context.Background()
		if sess, user, _, err := h.Accounts.ValidateSession(reqCtx, raw); err == nil && sess != nil {
			_ = h.Accounts.RevokeSession(reqCtx, sess.ID)
			h.endProviderSession(sess)
			h.recordAuth(ctx, "auth.logout", user, "success", "", sessionMethod(sess))
			if h.CloseWS != nil {
				h.CloseWS(sess.ID)
			}
		}
	}
	clearSessionCookie(ctx, h.Settings())
	// Idempotent, like upstream's logout: 200 whether or not a session existed.
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Logout successful"})
}

// endProviderSession signs the user out at the identity provider too, so the
// next visit asks them to sign in again. Best effort and in the background:
// the gateway session is already gone, and a slow or absent provider must not
// hold up the sign-out.
func (h *Handler) endProviderSession(sess *store.Session) {
	p := h.activeProvider()
	if p == nil || sess.ProviderID == nil || *sess.ProviderID != p.Row.ID {
		return
	}
	rt, err := h.Accounts.RefreshToken(sess)
	if err != nil || rt == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.Client.EndSession(ctx, rt); err != nil && h.Logger != nil {
			h.Logger.Warn("gateway: signing out at the identity provider: %v", err)
		}
	}()
}

// ssoLogin starts an Authorization Code flow with PKCE.
func (h *Handler) ssoLogin(ctx *fasthttp.RequestCtx) {
	p := h.activeProvider()
	if p == nil {
		sendError(ctx, fasthttp.StatusNotFound, "no identity provider is configured")
		return
	}
	returnTo := safeReturnPath(string(ctx.QueryArgs().Peek("redirect")))
	state, nonce, pkce := randomString(), randomString(), oidc.NewPKCE()
	if !h.flows.put(state, flow{providerID: p.Row.ID, nonce: nonce, pkce: pkce, returnTo: returnTo, redirectURL: h.callbackURL(ctx)}) {
		sendError(ctx, fasthttp.StatusServiceUnavailable, "too many sign-ins in progress; try again shortly")
		return
	}
	h.setStateCookie(ctx, encrypt.HashSHA256(state), int(flowTTL.Seconds()))
	ctx.Response.Header.Set("Cache-Control", "no-store")
	ctx.Redirect(p.Client.WithRedirectURL(h.callbackURL(ctx)).AuthURL(state, nonce, pkce), fasthttp.StatusFound)
}

// ssoCallback finishes the flow: verifies the tokens, signs the user in,
// starts a session and returns to the dashboard.
func (h *Handler) ssoCallback(ctx *fasthttp.RequestCtx) {
	q := ctx.QueryArgs()
	state := string(q.Peek("state"))
	// Only the browser that started the sign-in may finish it, so nobody can
	// sign someone else in to their own account with a callback link.
	bound := string(ctx.Request.Header.Cookie(stateCookie))
	h.setStateCookie(ctx, "", -1)
	if state == "" || bound == "" || subtle.ConstantTimeCompare([]byte(bound), []byte(encrypt.HashSHA256(state))) != 1 {
		h.loginError(ctx, "sign_in_expired")
		return
	}
	f, ok := h.flows.take(state)
	if !ok {
		h.loginError(ctx, "sign_in_expired")
		return
	}
	if e := string(q.Peek("error")); e != "" {
		h.loginError(ctx, "provider_error")
		return
	}
	p := h.activeProvider()
	if p == nil || p.Row.ID != f.providerID {
		h.loginError(ctx, "provider_changed")
		return
	}
	reqCtx := context.Background()
	tok, err := p.Client.WithRedirectURL(f.redirectURL).Exchange(reqCtx, string(q.Peek("code")), f.nonce, f.pkce)
	if err != nil {
		h.loginError(ctx, "token_invalid")
		return
	}
	user, err := h.Accounts.SignIn(reqCtx, accounts.Identity{ProviderID: p.Row.ID, Subject: tok.Subject, Claims: tok.Claims})
	var refused *accounts.RefusedError
	if errors.As(err, &refused) {
		h.recordAuth(ctx, "auth.login", h.userBySubject(p.Row.ID, tok.Subject), "failure", refused.Reason, "sso_login")
		h.loginError(ctx, "access_denied:"+refused.Reason)
		return
	}
	if err != nil {
		h.loginError(ctx, "sign_in_failed")
		return
	}
	raw, _, err := h.Accounts.CreateSession(reqCtx, accounts.NewSession{
		UserID: user.ID, ProviderID: p.Row.ID, RefreshToken: tok.RefreshToken,
		IdentityExpiry: tok.Expiry, MinDuration: p.MinSession(),
		UserAgent: string(ctx.UserAgent()), IP: ctx.RemoteIP().String(),
	})
	if err != nil {
		h.loginError(ctx, "sign_in_failed")
		return
	}
	h.setSessionCookie(ctx, raw)
	h.recordAuth(ctx, "auth.login", user, "success", "", "sso_login")
	ctx.Redirect(h.basePath()+f.returnTo, fasthttp.StatusFound)
}

// refresh renews the session now (the dashboard calls it after a 401).
func (h *Handler) refresh(ctx *fasthttp.RequestCtx) {
	if !h.sameOrigin(ctx) {
		sendError(ctx, fasthttp.StatusForbidden, "cross-origin request refused")
		return
	}
	raw := string(ctx.Request.Header.Cookie(SessionCookie))
	reqCtx := context.Background()
	sess, _, state, err := h.Accounts.ValidateSession(reqCtx, raw)
	if err != nil || state == accounts.SessionInvalid {
		sendError(ctx, fasthttp.StatusUnauthorized, "no session")
		return
	}
	if state == accounts.SessionExpired {
		if _, err := h.refreshExpired(reqCtx, sess.ID); err != nil {
			clearSessionCookie(ctx, h.Settings())
			sendError(ctx, fasthttp.StatusUnauthorized, "session expired")
			return
		}
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Session refreshed"})
}

// refreshSession renews an expired session with the identity provider and
// re-applies the provider's claims, as a sign-in does.
func (h *Handler) refreshSession(reqCtx context.Context, sess *store.Session) (*store.User, error) {
	if sess.ProviderID == nil {
		return nil, accounts.ErrInvalidCredentials // local admin: sign in again
	}
	p, err := h.Providers.Active(reqCtx)
	if err != nil || p == nil || p.Row.ID != *sess.ProviderID {
		return nil, accounts.ErrInvalidCredentials
	}
	rt, err := h.Accounts.RefreshToken(sess)
	if err != nil || rt == "" {
		return nil, accounts.ErrInvalidCredentials
	}
	tok, err := p.Client.Refresh(reqCtx, rt)
	if err != nil {
		return nil, err
	}
	if tok.Claims == nil {
		// The provider renewed the grant but sent no identity token, so no
		// new claims apply: the user keeps the role they have, if any.
		var user store.User
		if h.Accounts.DB.WithContext(reqCtx).First(&user, "id = ? AND status = ?", sess.UserID, "active").Error != nil || user.RoleID == nil {
			return nil, accounts.ErrInvalidCredentials
		}
		if err := h.Accounts.ExtendSession(reqCtx, sess, tok.Expiry, p.MinSession(), tok.RefreshToken); err != nil {
			return nil, err
		}
		return &user, nil
	}
	user, err := h.Accounts.SignIn(reqCtx, accounts.Identity{ProviderID: p.Row.ID, Subject: tok.Subject, Claims: tok.Claims})
	if err != nil {
		return nil, err
	}
	if user.ID != sess.UserID {
		return nil, errors.New("refreshed identity belongs to another user")
	}
	if err := h.Accounts.ExtendSession(reqCtx, sess, tok.Expiry, p.MinSession(), tok.RefreshToken); err != nil {
		return nil, err
	}
	return user, nil
}

// me describes the signed-in user for the dashboard.
func (h *Handler) me(ctx *fasthttp.RequestCtx) {
	p, status, msg := h.authenticateManagement(ctx)
	if p == nil {
		sendError(ctx, status, msg)
		return
	}
	var role store.Role
	roleName := ""
	if p.RoleID != 0 && h.Accounts.DB.First(&role, "id = ?", p.RoleID).Error == nil {
		roleName = role.Name
	}
	out := map[string]any{
		"id": p.User.ID, "email": p.User.Email, "name": p.User.Name,
		"role_id": p.RoleID, "role": roleName,
		"is_local_admin": p.User.IsLocalAdmin, "auth_method": string(p.Kind),
	}
	if p.ViewAs != nil {
		out["view_as"] = map[string]string{"id": p.ViewAs.ID, "email": p.ViewAs.Email, "name": p.ViewAs.Name}
	}
	writeJSON(ctx, fasthttp.StatusOK, out)
}

func (h *Handler) loginError(ctx *fasthttp.RequestCtx, code string) {
	ctx.Redirect(h.basePath()+"/login?error="+url.QueryEscape(code), fasthttp.StatusFound)
}

func (h *Handler) basePath() string {
	s := h.Settings()
	if s.PublicURL != "" {
		if u, err := url.Parse(s.PublicURL); err == nil {
			return strings.TrimRight(u.Path, "/")
		}
	}
	return ""
}

// callbackURL is the gateway's OIDC callback: from the configured public URL,
// or from the request's own scheme and host.
func (h *Handler) callbackURL(ctx *fasthttp.RequestCtx) string {
	if s := h.Settings(); s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/") + callbackPath
	}
	scheme := "http"
	if ctx.IsTLS() {
		scheme = "https"
	}
	return scheme + "://" + string(ctx.Host()) + callbackPath
}

func (h *Handler) setSessionCookie(ctx *fasthttp.RequestCtx, raw string) {
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	c.SetKey(SessionCookie)
	c.SetValue(raw)
	c.SetPath(firstNonEmpty(h.basePath(), "/"))
	c.SetHTTPOnly(true)
	c.SetSameSite(fasthttp.CookieSameSiteLaxMode)
	c.SetSecure(h.Settings().SecureCookies)
	c.SetMaxAge(int(cookieMaxAge.Seconds()))
	ctx.Response.Header.SetCookie(c)
}

// setStateCookie sets (or, with maxAge -1, clears) the sign-in binding
// cookie. Lax lets it ride the identity provider's top-level redirect back.
func (h *Handler) setStateCookie(ctx *fasthttp.RequestCtx, value string, maxAge int) {
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	c.SetKey(stateCookie)
	c.SetValue(value)
	c.SetPath(h.basePath() + callbackPath)
	c.SetHTTPOnly(true)
	c.SetSameSite(fasthttp.CookieSameSiteLaxMode)
	c.SetSecure(h.Settings().SecureCookies)
	c.SetMaxAge(maxAge)
	ctx.Response.Header.SetCookie(c)
}

func clearSessionCookie(ctx *fasthttp.RequestCtx, s Settings) {
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	c.SetKey(SessionCookie)
	c.SetValue("")
	path := "/"
	if s.PublicURL != "" {
		if u, err := url.Parse(s.PublicURL); err == nil && strings.TrimRight(u.Path, "/") != "" {
			path = strings.TrimRight(u.Path, "/")
		}
	}
	c.SetPath(path)
	c.SetHTTPOnly(true)
	c.SetSameSite(fasthttp.CookieSameSiteLaxMode)
	c.SetSecure(s.SecureCookies)
	c.SetMaxAge(-1)
	ctx.Response.Header.SetCookie(c)
}

// safeReturnPath only allows a local path, so the login can't be used as an
// open redirect.
func safeReturnPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsAny(p, "\r\n") {
		return defaultReturn
	}
	return p
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func randomString() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// flowStore keeps pending sign-ins in memory (one server in v1). Each state
// can be used once and expires after flowTTL.
type flowStore struct {
	mu        sync.Mutex
	flows     map[string]flow
	lastSweep time.Time
}

type flow struct {
	providerID, nonce, returnTo, redirectURL string
	pkce                                     oidc.PKCE
	expires                                  time.Time
}

func newFlowStore() *flowStore { return &flowStore{flows: map[string]flow{}} }

// put stores a pending sign-in. Expired entries are swept at most once a
// minute, or when the store is full; a full store refuses new sign-ins.
func (s *flowStore) put(state string, f flow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Sub(s.lastSweep) > time.Minute || len(s.flows) >= maxFlows {
		for k, v := range s.flows {
			if now.After(v.expires) {
				delete(s.flows, k)
			}
		}
		s.lastSweep = now
	}
	if len(s.flows) >= maxFlows {
		return false
	}
	f.expires = now.Add(flowTTL)
	s.flows[state] = f
	return true
}

// loginLimiter slows password guessing on the break-glass login: after 5
// failures from one address, it is locked out for a minute.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]loginEntry
}

type loginEntry struct {
	failures int
	until    time.Time
}

const (
	loginMaxFailures = 5
	loginLockout     = time.Minute
)

func (l *loginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	return e.failures < loginMaxFailures || time.Now().After(e.until)
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil || len(l.entries) > 10000 {
		l.entries = map[string]loginEntry{}
	}
	e := l.entries[key]
	if e.failures >= loginMaxFailures && time.Now().After(e.until) {
		e.failures = 0 // lockout over: a fresh window
	}
	e.failures++
	if e.failures >= loginMaxFailures {
		e.until = time.Now().Add(loginLockout)
	}
	l.entries[key] = e
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (s *flowStore) take(state string) (flow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[state]
	delete(s.flows, state)
	if !ok || time.Now().After(f.expires) {
		return flow{}, false
	}
	return f, true
}
