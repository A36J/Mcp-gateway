package gwauth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidctest"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/temptoken"
	"github.com/valyala/fasthttp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const host = "gateway.test"

type env struct {
	h        *Handler
	acc      *accounts.Service
	issuer   *oidctest.Issuer
	settings *Settings
	now      time.Time
	adminID  uint
	viewerID uint
	reached  *fasthttp.RequestCtx // last request that reached upstream
	tickets  map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	e := &env{now: time.Now().UTC(), tickets: map[string]string{}}
	e.acc = accounts.New(db)
	e.acc.Now = func() time.Time { return e.now }
	var roles []store.Role
	db.Find(&roles)
	for _, r := range roles {
		switch r.Name {
		case store.RoleAdmin:
			e.adminID = r.ID
		case store.RoleViewer:
			e.viewerID = r.ID
		}
	}

	e.issuer = oidctest.NewKeycloak("gw", "acme")
	t.Cleanup(e.issuer.Close)
	server := strings.TrimSuffix(e.issuer.URL(), "/realms/acme")
	db.Create(&store.IdentityProvider{ID: "kc", Name: "Keycloak", Type: "keycloak", Enabled: true, ServerURL: server, Realm: "acme",
		ClientID: "gw", EmailClaim: "email", NameClaim: "name", RoleResolution: "highest_permission_count", MinSessionDurationSeconds: 1800})
	db.Create(&store.MappingRule{ID: "r1", ProviderID: "kc", Kind: "role", Position: 0, Attribute: "realm_access.roles", Operator: "equals", Value: "gateway-admin", Target: store.RoleAdmin})
	db.Create(&store.MappingRule{ID: "r2", ProviderID: "kc", Kind: "role", Position: 1, Attribute: "realm_access.roles", Operator: "equals", Value: "gateway-viewer", Target: store.RoleViewer})

	e.settings = &Settings{PublicURL: "http://" + host, DualCredential: "prefer_idp"}
	e.h = NewHandler(e.acc, &Registry{DB: db}, func() Settings { return *e.settings })
	e.h.Tickets = ticketMap(e.tickets)
	e.h.Inference = NewClassifier(map[string][]string{
		"POST": {"/v1/chat/completions", "/api/providers/{provider}", "/v1/mcp"},
		"GET":  {"/", "/{filepath:*}", "/health", "/ws"},
	})
	return e
}

type ticketMap map[string]string

func (m ticketMap) Consume(t string) string { v := m[t]; delete(m, t); return v }

func (e *env) do(method, uri string, headers map[string]string, cookies map[string]string, body string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	ctx.Request.SetRequestURI(uri)
	ctx.Request.Header.SetMethod(method)
	ctx.Request.Header.SetHost(host)
	for k, v := range headers {
		ctx.Request.Header.Set(k, v)
	}
	for k, v := range cookies {
		ctx.Request.Header.SetCookie(k, v)
	}
	if body != "" {
		ctx.Request.SetBodyString(body)
	}
	e.reached = nil
	e.h.Wrap(func(c *fasthttp.RequestCtx) { e.reached = c; c.SetStatusCode(200) })(&ctx)
	return &ctx
}

func (e *env) apiKey(t *testing.T, roleID uint) string {
	t.Helper()
	u := store.User{ID: "u-" + time.Now().Format("150405.000000000"), Email: time.Now().Format("150405.000000000") + "@x.io", Status: "active", RoleID: &roleID}
	e.acc.DB.Create(&u)
	raw, _, err := e.acc.CreateAPIKey(context.Background(), u.ID, "k", nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestManagementDenyMatrix(t *testing.T) {
	e := newEnv(t)
	cases := map[string]struct {
		uri     string
		headers map[string]string
		cookies map[string]string
	}{
		"no credential":           {uri: "/api/providers"},
		"upstream setup token":    {uri: "/api/providers", headers: map[string]string{"X-Bifrost-Setup-Token": "anything"}},
		"upstream basic auth":     {uri: "/api/providers", headers: map[string]string{"Authorization": "Basic YWRtaW46YWRtaW4="}},
		"upstream session cookie": {uri: "/api/providers", cookies: map[string]string{"token": "abc"}},
		"unknown API key":         {uri: "/api/providers", headers: map[string]string{"Authorization": "Bearer bfst-nope"}},
		"virtual key on /api":     {uri: "/api/providers", headers: map[string]string{"Authorization": "Bearer sk-bf-123"}},
		"forged JWT":              {uri: "/api/providers", headers: map[string]string{"Authorization": "Bearer aaa.bbb.ccc"}},
		"encoded traversal":       {uri: "/api/providers/..%2Fskills%2Fserve%2Fx"},
		"bifrost MCP":             {uri: "/v1/mcp"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := e.do("GET", c.uri, c.headers, c.cookies, "")
			if ctx.Response.StatusCode() != 401 || e.reached != nil {
				t.Fatalf("status %d, reached upstream: %v", ctx.Response.StatusCode(), e.reached != nil)
			}
		})
	}
}

func TestUpstreamCredentialsAreScrubbed(t *testing.T) {
	e := newEnv(t)
	key := e.apiKey(t, e.adminID)
	e.do("GET", "/api/providers", map[string]string{"Authorization": "Bearer " + key, "X-Bifrost-Setup-Token": "x"},
		map[string]string{"token": "abc", "bifrost_setup_session": "def"}, "")
	if e.reached == nil {
		t.Fatal("authenticated request did not reach upstream")
	}
	r := &e.reached.Request
	if len(r.Header.Peek("X-Bifrost-Setup-Token")) > 0 || len(r.Header.Cookie("token")) > 0 || len(r.Header.Cookie("bifrost_setup_session")) > 0 {
		t.Fatal("upstream credentials forwarded")
	}
}

func TestAPIKeyStampsUpstreamValues(t *testing.T) {
	e := newEnv(t)
	key := e.apiKey(t, e.adminID)
	ctx := e.do("POST", "/api/providers", map[string]string{"Authorization": "Bearer " + key}, nil, "{}")
	if e.reached == nil {
		t.Fatalf("status %d", ctx.Response.StatusCode())
	}
	if v, _ := e.reached.UserValue(schemas.IsAPIKeyAuthContextKey).(bool); !v {
		t.Fatal("not marked as authenticated for upstream")
	}
	if id, ok := e.reached.UserValue(schemas.BifrostContextKeyUserRoleID).(uint); !ok || id != e.adminID {
		t.Fatalf("role id must be a uint: %#v", e.reached.UserValue(schemas.BifrostContextKeyUserRoleID))
	}
	if cred, _ := e.reached.UserValue(schemas.BifrostContextKeyAuthCredential).(schemas.Credential); cred.Kind != "api_key" {
		t.Fatalf("credential: %+v", cred)
	}
	if uid, _ := e.reached.UserValue(schemas.BifrostContextKeyUserID).(string); uid == "" {
		t.Fatal("user id not stamped")
	}
	if FromRequest(e.reached) == nil {
		t.Fatal("principal missing")
	}
}

func TestPublicAPIRoutesPassUnmarked(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/api/version", "/api/oauth/callback", "/api/skills/serve/x"} {
		e.do("GET", p, nil, nil, "")
		if e.reached == nil {
			t.Fatalf("%s blocked", p)
		}
		if v, _ := e.reached.UserValue(schemas.IsAPIKeyAuthContextKey).(bool); v {
			t.Fatalf("%s should not be marked", p)
		}
	}
	// Not a public prefix: "/api/devices" must not match "/api/dev/".
	if ctx := e.do("GET", "/api/devices", nil, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("/api/devices treated as public")
	}
}

// signIn runs the browser flow against the mock Keycloak and returns the
// session cookie.
// respCookie returns a cookie the response sets.
func respCookie(ctx *fasthttp.RequestCtx, name string) string {
	out := ""
	ctx.Response.Header.VisitAllCookie(func(k, v []byte) {
		var c fasthttp.Cookie
		_ = c.ParseBytes(v)
		if string(c.Key()) == name {
			out = string(c.Value())
		}
	})
	return out
}

func (e *env) signIn(t *testing.T, roles ...string) string {
	t.Helper()
	r := make([]any, len(roles))
	for i, x := range roles {
		r[i] = x
	}
	e.issuer.Claims = map[string]any{"sub": "kc-alice", "email": "alice@acme.io", "email_verified": true, "name": "Alice",
		"realm_access": map[string]any{"roles": r}}
	start := e.do("GET", "/api/scim/oauth/login?redirect=/workspace/logs", nil, nil, "")
	if start.Response.StatusCode() != 302 {
		t.Fatalf("login start: %d %s", start.Response.StatusCode(), start.Response.Body())
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(string(start.Response.Header.Peek("Location")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	back, _ := url.Parse(resp.Header.Get("Location"))
	// Without the browser's state cookie, the callback is refused.
	if lost := e.do("GET", back.RequestURI(), nil, nil, ""); !strings.Contains(string(lost.Response.Header.Peek("Location")), "sign_in_expired") {
		t.Fatalf("callback without the state cookie: %s", lost.Response.Header.Peek("Location"))
	}
	cb := e.do("GET", back.RequestURI(), nil, map[string]string{stateCookie: respCookie(start, stateCookie)}, "")
	if cb.Response.StatusCode() != 302 {
		t.Fatalf("callback: %d", cb.Response.StatusCode())
	}
	loc := string(cb.Response.Header.Peek("Location"))
	cookie := ""
	cb.Response.Header.VisitAllCookie(func(k, v []byte) {
		var c fasthttp.Cookie
		_ = c.ParseBytes(v)
		if string(c.Key()) == SessionCookie {
			cookie = string(c.Value())
			if !c.HTTPOnly() || c.SameSite() != fasthttp.CookieSameSiteLaxMode {
				t.Fatal("session cookie must be HttpOnly and SameSite=Lax")
			}
		}
	})
	if cookie == "" {
		if strings.Contains(loc, "error=") {
			return "refused:" + loc
		}
		t.Fatalf("no session cookie; redirected to %s", loc)
	}
	if strings.TrimPrefix(loc, "http://"+host) != "/workspace/logs" {
		t.Fatalf("returned to %s", loc)
	}
	return cookie
}

func TestSSOSignInSessionAndCSRF(t *testing.T) {
	e := newEnv(t)
	cookie := e.signIn(t, "gateway-viewer")
	jar := map[string]string{SessionCookie: cookie}

	me := e.do("GET", "/api/gw/me", nil, jar, "")
	if me.Response.StatusCode() != 200 || !strings.Contains(string(me.Response.Body()), `"role":"Viewer"`) {
		t.Fatalf("me: %d %s", me.Response.StatusCode(), me.Response.Body())
	}
	if e.do("GET", "/api/providers", nil, jar, ""); e.reached == nil {
		t.Fatal("session GET refused")
	}
	// Cookie-authenticated writes need a same-site Origin.
	if ctx := e.do("POST", "/api/providers", nil, jar, "{}"); ctx.Response.StatusCode() != 403 {
		t.Fatalf("write without Origin: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("POST", "/api/providers", map[string]string{"Origin": "https://evil.example"}, jar, "{}"); ctx.Response.StatusCode() != 403 {
		t.Fatal("cross-site write accepted")
	}
	// A same-origin write passes the origin check and reaches RBAC, which
	// refuses it: a Viewer can't create providers.
	if ctx := e.do("POST", "/api/providers", map[string]string{"Origin": "http://" + host}, jar, "{}"); e.reached != nil ||
		ctx.Response.StatusCode() != 403 || !strings.Contains(string(ctx.Response.Body()), "missing permission ModelProvider:Create") {
		t.Fatalf("same-origin Viewer write: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}

	auth := e.do("GET", "/api/session/is-auth-enabled", nil, jar, "")
	if !strings.Contains(string(auth.Response.Body()), `"has_valid_token":true`) || !strings.Contains(string(auth.Response.Body()), `"auth_type":"sso"`) {
		t.Fatalf("is-auth-enabled: %s", auth.Response.Body())
	}

	// Logout needs a same-origin request (a cross-site page can't sign you out)
	// and revokes the session.
	if ctx := e.do("POST", "/api/session/logout", nil, jar, ""); ctx.Response.StatusCode() != 403 {
		t.Fatalf("logout without Origin: %d", ctx.Response.StatusCode())
	}
	e.do("POST", "/api/session/logout", map[string]string{"Origin": "http://" + host}, jar, "")
	if ctx := e.do("GET", "/api/providers", nil, jar, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("session still valid after logout")
	}
	// The provider's own session ends too.
	select {
	case form := <-e.issuer.LoggedOut:
		if form.Get("path") != "/logout" || form.Get("client_id") != "gw" || !strings.HasPrefix(form.Get("refresh_token"), "rt-") {
			t.Fatalf("provider logout: %v", form)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the provider was not told about the sign-out")
	}
}

func TestRefusedSignInRedirectsWithReason(t *testing.T) {
	e := newEnv(t)
	got := e.signIn(t, "sales")
	if !strings.HasPrefix(got, "refused:") || !strings.Contains(got, "access_denied") {
		t.Fatalf("expected refusal redirect, got %q", got)
	}
}

func TestSilentRefresh(t *testing.T) {
	e := newEnv(t)
	cookie := e.signIn(t, "gateway-admin")
	jar := map[string]string{SessionCookie: cookie}

	e.now = e.now.Add(2 * time.Hour) // past the session's expiry
	if e.do("GET", "/api/providers", nil, jar, ""); e.reached == nil {
		t.Fatal("expired session was not refreshed")
	}

	// The IdP now refuses refresh: the session ends and the cookie is cleared.
	e.issuer.FailRefresh = true
	e.now = e.now.Add(4 * time.Hour)
	ctx := e.do("GET", "/api/providers", nil, jar, "")
	if ctx.Response.StatusCode() != 401 {
		t.Fatalf("failed refresh: %d", ctx.Response.StatusCode())
	}
}

func TestLocalAdminLogin(t *testing.T) {
	e := newEnv(t)
	if _, err := e.acc.EnsureLocalAdmin(context.Background(), "root@local", "a very long password"); err != nil {
		t.Fatal(err)
	}
	origin := map[string]string{"Origin": "http://" + host, "Content-Type": "application/json"}
	if ctx := e.do("POST", "/api/session/login", origin, nil, `{"username":"root@local","password":"wrong password here"}`); ctx.Response.StatusCode() != 401 {
		t.Fatalf("wrong password: %d", ctx.Response.StatusCode())
	}
	ctx := e.do("POST", "/api/session/login", origin, nil, `{"username":"root@local","password":"a very long password"}`)
	raw := string(ctx.Response.Header.PeekCookie(SessionCookie))
	if ctx.Response.StatusCode() != 200 || raw == "" {
		t.Fatalf("login: %d", ctx.Response.StatusCode())
	}
	var c fasthttp.Cookie
	_ = c.ParseBytes([]byte(raw))
	e.do("GET", "/api/providers", nil, map[string]string{SessionCookie: string(c.Value())}, "")
	if e.reached == nil {
		t.Fatal("local admin session refused")
	}
	if v, _ := e.reached.UserValue(schemas.IsLocalAdminContextKey).(bool); !v {
		t.Fatal("local admin not marked")
	}
	if e.do("POST", "/api/session/setup", nil, nil, "").Response.StatusCode() != 410 {
		t.Fatal("upstream setup must be gone")
	}
}

func TestInferenceRules(t *testing.T) {
	e := newEnv(t)
	jwt := func() string {
		e.issuer.Claims = map[string]any{"email": "inf@acme.io", "email_verified": true, "realm_access": map[string]any{"roles": []any{"gateway-viewer"}}}
		return e.issuer.TokenFor("kc-inf", "gw")
	}

	// Dashboard pages and probes are never inference, even with enforcement on.
	e.settings.EnforceInferenceAuth = true
	if e.do("GET", "/health", nil, nil, ""); e.reached == nil {
		t.Fatal("/health blocked")
	}
	if e.do("GET", "/workspace/logs", nil, nil, ""); e.reached == nil {
		t.Fatal("dashboard page blocked")
	}
	if ctx := e.do("POST", "/v1/chat/completions", nil, nil, "{}"); ctx.Response.StatusCode() != 401 {
		t.Fatal("enforced inference without credential allowed")
	}
	if e.do("POST", "/v1/chat/completions", map[string]string{"x-bf-vk": "sk-bf-1"}, nil, "{}"); e.reached == nil {
		t.Fatal("virtual key request blocked")
	}

	// Valid IdP token: provisioned just in time and attributed.
	e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + jwt()}, nil, "{}")
	if e.reached == nil || FromRequest(e.reached) == nil || FromRequest(e.reached).User.Email != "inf@acme.io" {
		t.Fatal("identity token not attributed")
	}

	// Token + virtual key: prefer_idp drops the key.
	e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + jwt(), "x-bf-vk": "sk-bf-1"}, nil, "{}")
	if e.reached == nil || len(e.reached.Request.Header.Peek("x-bf-vk")) > 0 {
		t.Fatal("prefer_idp should strip the virtual key")
	}
	e.settings.DualCredential = "error"
	if ctx := e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + jwt(), "x-bf-vk": "sk-bf-1"}, nil, "{}"); ctx.Response.StatusCode() != 400 {
		t.Fatal("error mode should reject both credentials")
	}
	e.settings.DualCredential = "prefer_vk"
	e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + jwt(), "x-bf-vk": "sk-bf-1"}, nil, "{}")
	if e.reached == nil || FromRequest(e.reached) != nil || len(e.reached.Request.Header.Peek("x-bf-vk")) == 0 {
		t.Fatal("prefer_vk should leave the request to the virtual key")
	}

	// Invalid token with enforcement off: passes without identity.
	e.settings.EnforceInferenceAuth = false
	e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer aaa.bbb.ccc"}, nil, "{}")
	if e.reached == nil || FromRequest(e.reached) != nil {
		t.Fatal("invalid token with enforcement off should pass unattributed")
	}
}

func TestDashboardWebSocketNeedsTicket(t *testing.T) {
	e := newEnv(t)
	cookie := e.signIn(t, "gateway-admin")
	sess, _, _, _ := e.acc.ValidateSession(context.Background(), cookie)
	if ctx := e.do("GET", "/ws", nil, map[string]string{SessionCookie: cookie}, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("cookie alone must not open the dashboard WebSocket")
	}
	e.tickets["t1"] = sess.ID
	e.do("GET", "/ws?ticket=t1", nil, nil, "")
	if e.reached == nil {
		t.Fatal("valid ticket refused")
	}
	if ctx := e.do("GET", "/ws?ticket=t1", nil, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("ticket reused")
	}
}

func TestSafeReturnPath(t *testing.T) {
	for in, want := range map[string]string{
		"/workspace/logs":      "/workspace/logs",
		"//evil.example":       defaultReturn,
		"https://evil.example": defaultReturn,
		"/\\evil.example":      defaultReturn,
		"":                     defaultReturn,
	} {
		if got := safeReturnPath(in); got != want {
			t.Errorf("safeReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

type fakeTempTokens map[string]string // token -> allowed "METHOD path"

func (f fakeTempTokens) Validate(_ context.Context, tok, method, path string) (*temptoken.ValidatedToken, error) {
	if f[tok] == method+" "+path {
		return &temptoken.ValidatedToken{Scope: "mcp_oauth", ResourceID: "client-1"}, nil
	}
	return nil, temptoken.ErrTokenNotFound
}

func TestTempTokens(t *testing.T) {
	e := newEnv(t)
	e.h.TempTokens = fakeTempTokens{"tt": "GET /api/oauth/per-user/flow/1"}
	hdr := map[string]string{"X-Bifrost-Temp-Token": "tt"}
	if ctx := e.do("GET", "/api/oauth/per-user/flow/1", hdr, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("temp tokens must be off unless enabled")
	}
	e.settings.TempTokenAuth = true
	e.do("GET", "/api/oauth/per-user/flow/1", hdr, nil, "")
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyTempTokenScope) != "mcp_oauth" {
		t.Fatal("valid temp token refused or scope not stamped")
	}
	if ctx := e.do("GET", "/api/providers", hdr, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("temp token accepted outside its path")
	}
	if ctx := e.do("GET", "/api/oauth/per-user/flow/1", map[string]string{"X-Bifrost-Temp-Token": "tt", "Authorization": "Bearer bfst-bad"}, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("a failed credential must not be rescued by a temp token")
	}
}

// Parallel dashboard calls on an expired session refresh it once, so a
// provider that rotates refresh tokens doesn't see the old one reused.
func TestConcurrentRefreshWithRotation(t *testing.T) {
	e := newEnv(t)
	e.issuer.RotateRefresh = true
	jar := map[string]string{SessionCookie: e.signIn(t, "gateway-admin")}
	e.now = e.now.Add(2 * time.Hour)
	codes := make(chan int, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var ctx fasthttp.RequestCtx
			ctx.Request.SetRequestURI("/api/providers")
			ctx.Request.Header.SetHost(host)
			ctx.Request.Header.SetCookie(SessionCookie, jar[SessionCookie])
			e.h.Wrap(func(c *fasthttp.RequestCtx) { c.SetStatusCode(200) })(&ctx)
			codes <- ctx.Response.StatusCode()
		}()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("a parallel call failed during refresh: %d", c)
		}
	}
	if e.issuer.Refreshes != 1 {
		t.Fatalf("refreshed %d times", e.issuer.Refreshes)
	}
}

// JWTs from another issuer (upstream's own OAuth server) are left to
// upstream, even with inference auth enforced.
func TestForeignJWTPassesThrough(t *testing.T) {
	e := newEnv(t)
	e.settings.EnforceInferenceAuth = true
	other := oidctest.New("x", "")
	defer other.Close()
	tok := other.TokenFor("someone", "x")
	if ctx := e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + tok}, nil, "{}"); e.reached == nil {
		t.Fatalf("foreign JWT blocked: %d", ctx.Response.StatusCode())
	}
	if e.reached.UserValue(principalKey) != nil {
		t.Fatal("foreign JWT was given an identity")
	}
	// Our provider's tokens are still ours.
	e.issuer.Claims = map[string]any{"sub": "kc-bob", "email": "bob@acme.io", "realm_access": map[string]any{"roles": []any{"gateway-viewer"}}}
	if e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + e.issuer.TokenFor("kc-bob", "gw")}, nil, "{}"); e.reached == nil || e.reached.UserValue(principalKey) == nil {
		t.Fatal("provider token not authenticated")
	}
}

func TestVirtualKeyHeadersMatchUpstream(t *testing.T) {
	e := newEnv(t)
	e.settings.DualCredential = "error"
	e.issuer.Claims = map[string]any{"sub": "kc-bob", "email": "bob@acme.io", "realm_access": map[string]any{"roles": []any{"gateway-viewer"}}}
	idp := "Bearer " + e.issuer.TokenFor("kc-bob", "gw")
	// xi-api-key carrying a virtual key is a second credential.
	if ctx := e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": idp, "xi-api-key": "sk-bf-abc"}, nil, "{}"); ctx.Response.StatusCode() != 400 {
		t.Fatalf("xi-api-key virtual key not seen: %d", ctx.Response.StatusCode())
	}
	// A direct provider key is not a virtual key.
	if e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": idp, "x-api-key": "sk-ant-provider"}, nil, "{}"); e.reached == nil {
		t.Fatal("provider key treated as a virtual key")
	}
	// prefer_idp strips virtual keys but keeps provider keys.
	e.settings.DualCredential = "prefer_idp"
	e.do("POST", "/v1/chat/completions", map[string]string{"Authorization": idp, "api-key": "sk-bf-abc", "x-api-key": "sk-ant-provider"}, nil, "{}")
	if e.reached == nil || len(e.reached.Request.Header.Peek("api-key")) != 0 || string(e.reached.Request.Header.Peek("x-api-key")) != "sk-ant-provider" {
		t.Fatal("prefer_idp stripped the wrong headers")
	}
}

func TestLocalLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	if _, err := e.acc.EnsureLocalAdmin(context.Background(), "root@local", "a very long password"); err != nil {
		t.Fatal(err)
	}
	origin := map[string]string{"Origin": "http://" + host, "Content-Type": "application/json"}
	for i := 0; i < loginMaxFailures; i++ {
		e.do("POST", "/api/session/login", origin, nil, `{"username":"root@local","password":"wrong password here"}`)
	}
	if ctx := e.do("POST", "/api/session/login", origin, nil, `{"username":"root@local","password":"a very long password"}`); ctx.Response.StatusCode() != 429 {
		t.Fatalf("locked-out login: %d", ctx.Response.StatusCode())
	}
}

func TestFlowStoreIsCapped(t *testing.T) {
	s := newFlowStore()
	for i := 0; i < maxFlows; i++ {
		if !s.put(randomString(), flow{}) {
			t.Fatalf("refused at %d", i)
		}
	}
	if s.put("one-more", flow{}) {
		t.Fatal("store grew past its cap")
	}
}
