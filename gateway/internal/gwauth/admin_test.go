package gwauth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/valyala/fasthttp"
)

func bearer(k string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + k, "Content-Type": "application/json"}
}

func TestIdentityEndpointsNeedAdmin(t *testing.T) {
	e := newEnv(t)
	viewer := e.apiKey(t, e.viewerID)
	for _, c := range []struct{ method, uri string }{
		{"GET", "/api/gw/identity-providers"},
		{"POST", "/api/gw/identity-providers"},
		{"PUT", "/api/gw/identity-providers/kc/rules"},
	} {
		if ctx := e.do(c.method, c.uri, bearer(viewer), nil, "{}"); ctx.Response.StatusCode() != 403 {
			t.Errorf("%s %s as Viewer: %d", c.method, c.uri, ctx.Response.StatusCode())
		}
	}
	// Routes RBAC doesn't know are refused before any handler.
	if ctx := e.do("GET", "/api/gw/nope", bearer(viewer), nil, ""); ctx.Response.StatusCode() != 403 {
		t.Errorf("unknown gw route: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("GET", "/api/brand-new-upstream-thing", bearer(viewer), nil, ""); ctx.Response.StatusCode() != 403 || e.reached != nil {
		t.Errorf("unclassified upstream route: %d", ctx.Response.StatusCode())
	}
	// Viewer may list users but, without all-data scope, sees only itself.
	ctx := e.do("GET", "/api/gw/users", bearer(viewer), nil, "")
	var list struct{ Count int }
	_ = json.Unmarshal(ctx.Response.Body(), &list)
	if ctx.Response.StatusCode() != 200 || list.Count != 1 {
		t.Errorf("Viewer user list: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
	if ctx := e.do("GET", "/api/gw/users", nil, nil, ""); ctx.Response.StatusCode() != 401 {
		t.Errorf("unauthenticated: %d", ctx.Response.StatusCode())
	}
}

func TestProviderCRUD(t *testing.T) {
	e := newEnv(t)
	admin := bearer(e.apiKey(t, e.adminID))

	bad := e.do("POST", "/api/gw/identity-providers", admin, nil,
		`{"name":"x","type":"generic","issuer_url":"http://idp.example.com","client_id":"c"}`)
	if bad.Response.StatusCode() != 400 || !strings.Contains(string(bad.Response.Body()), "https") {
		t.Fatalf("plain-http issuer accepted: %d %s", bad.Response.StatusCode(), bad.Response.Body())
	}

	ctx := e.do("POST", "/api/gw/identity-providers", admin, nil,
		`{"name":"Corp","type":"generic","issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s3cret","enabled":true}`)
	if ctx.Response.StatusCode() != 201 {
		t.Fatalf("create: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
	body := string(ctx.Response.Body())
	if strings.Contains(body, "s3cret") || !strings.Contains(body, `"client_secret_set":true`) {
		t.Fatalf("secret leaked or not recorded: %s", body)
	}
	var created providerView
	_ = json.Unmarshal(ctx.Response.Body(), &created)

	// Only one enabled provider: the seeded "kc" was disabled.
	var kc store.IdentityProvider
	e.acc.DB.First(&kc, "id = ?", "kc")
	if kc.Enabled {
		t.Fatal("enabling a provider should disable the others")
	}

	// Update without a secret keeps the stored secret.
	upd := e.do("PUT", "/api/gw/identity-providers/"+created.ID, admin, nil,
		`{"name":"Corp","type":"generic","issuer_url":"https://idp.example.com","client_id":"c2"}`)
	if upd.Response.StatusCode() != 200 || !strings.Contains(string(upd.Response.Body()), `"client_secret_set":true`) {
		t.Fatalf("update: %d %s", upd.Response.StatusCode(), upd.Response.Body())
	}

	list := e.do("GET", "/api/gw/identity-providers", admin, nil, "")
	if strings.Contains(string(list.Response.Body()), "s3cret") {
		t.Fatal("secret in list")
	}

	if ctx := e.do("DELETE", "/api/gw/identity-providers/"+created.ID, admin, nil, ""); ctx.Response.StatusCode() != 204 {
		t.Fatalf("delete: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("DELETE", "/api/gw/identity-providers/"+created.ID, admin, nil, ""); ctx.Response.StatusCode() != 404 {
		t.Fatalf("second delete: %d", ctx.Response.StatusCode())
	}
}

func TestReplaceRules(t *testing.T) {
	e := newEnv(t)
	admin := bearer(e.apiKey(t, e.adminID))
	if ctx := e.do("PUT", "/api/gw/identity-providers/kc/rules", admin, nil,
		`{"rules":[{"kind":"role","attribute":"groups","value":"x","target":"Ghost"}]}`); ctx.Response.StatusCode() != 400 {
		t.Fatalf("unknown role accepted: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("PUT", "/api/gw/identity-providers/kc/rules", admin, nil,
		`{"rules":[{"kind":"role","attribute":"groups","operator":"like","value":"x","target":"Admin"}]}`); ctx.Response.StatusCode() != 400 {
		t.Fatalf("bad operator accepted: %d", ctx.Response.StatusCode())
	}
	ctx := e.do("PUT", "/api/gw/identity-providers/kc/rules", admin, nil,
		`{"rules":[{"kind":"role","attribute":"groups","value":"ops","target":"admin"},{"kind":"team","attribute":"dept","operator":"any","target":"Platform"}]}`)
	if ctx.Response.StatusCode() != 200 || !strings.Contains(string(ctx.Response.Body()), `"target":"Platform"`) {
		t.Fatalf("replace: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
	var n int64
	e.acc.DB.Model(&store.MappingRule{}).Where("provider_id = ?", "kc").Count(&n)
	if n != 2 {
		t.Fatalf("rules stored: %d", n)
	}
}

func TestAPIKeyEndpoints(t *testing.T) {
	e := newEnv(t)
	cookie := e.signIn(t, "gateway-viewer")
	jar := map[string]string{SessionCookie: cookie}
	origin := map[string]string{"Origin": "http://" + host, "Content-Type": "application/json"}

	ctx := e.do("POST", "/api/gw/api-keys", origin, jar, `{"name":"ci"}`)
	if ctx.Response.StatusCode() != 201 {
		t.Fatalf("create: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
	var created struct{ ID, Key string }
	_ = json.Unmarshal(ctx.Response.Body(), &created)
	if !strings.HasPrefix(created.Key, "bfst-") {
		t.Fatalf("key: %q", created.Key)
	}
	// The key works, but can't mint more keys.
	if ctx := e.do("POST", "/api/gw/api-keys", bearer(created.Key), nil, `{"name":"x"}`); ctx.Response.StatusCode() != 403 {
		t.Fatalf("key minting keys: %d", ctx.Response.StatusCode())
	}
	// Another (non-admin) user can't see or revoke it.
	other := bearer(e.apiKey(t, e.viewerID))
	if strings.Contains(string(e.do("GET", "/api/gw/api-keys", other, nil, "").Response.Body()), created.ID) {
		t.Fatal("other user sees the key")
	}
	if ctx := e.do("DELETE", "/api/gw/api-keys/"+created.ID, other, nil, ""); ctx.Response.StatusCode() != 404 {
		t.Fatalf("other user revoked: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("DELETE", "/api/gw/api-keys/"+created.ID, origin, jar, ""); ctx.Response.StatusCode() != 204 {
		t.Fatalf("owner revoke: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("GET", "/api/providers", bearer(created.Key), nil, ""); ctx.Response.StatusCode() != 401 {
		t.Fatal("revoked key still works")
	}
}

func TestRBACOnUpstreamRoutes(t *testing.T) {
	e := newEnv(t)
	viewer := bearer(e.apiKey(t, e.viewerID))
	if e.do("GET", "/api/providers", viewer, nil, ""); e.reached == nil {
		t.Fatal("Viewer read refused")
	}
	if ctx := e.do("DELETE", "/api/providers/openai", viewer, nil, ""); ctx.Response.StatusCode() != 403 || e.reached != nil {
		t.Fatalf("Viewer delete: %d", ctx.Response.StatusCode())
	}
	if e.do("DELETE", "/api/providers/openai", bearer(e.apiKey(t, e.adminID)), nil, ""); e.reached == nil {
		t.Fatal("Admin delete refused")
	}
	// A user with no role (removed at sign-in) can do nothing, not even Self.
	none := bearer(e.apiKey(t, 0))
	for _, uri := range []string{"/api/providers", "/api/governance/users/me"} {
		if ctx := e.do("GET", uri, none, nil, ""); ctx.Response.StatusCode() != 403 || e.reached != nil {
			t.Errorf("role-less %s: %d", uri, ctx.Response.StatusCode())
		}
	}
	// The break-glass admin's password session is unrestricted, even on
	// unclassified routes; its API keys are ordinary credentials (review R4).
	admin, err := e.acc.EnsureLocalAdmin(context.Background(), "root@local", "long-enough-password")
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := e.acc.CreateAPIKey(context.Background(), admin.ID, "k", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ctx := e.do("GET", "/api/brand-new-upstream-thing", bearer(raw), nil, ""); e.reached != nil || ctx.Response.StatusCode() != 403 {
		t.Fatalf("break-glass API key bypassed RBAC: %d", ctx.Response.StatusCode())
	}
	login := e.do("POST", "/api/session/login", map[string]string{"Origin": "http://" + host, "Content-Type": "application/json"}, nil,
		`{"username":"root@local","password":"long-enough-password"}`)
	cookie := map[string]string{SessionCookie: string(login.Response.Header.PeekCookie(SessionCookie))}
	var c fasthttp.Cookie
	_ = c.ParseBytes(login.Response.Header.PeekCookie(SessionCookie))
	cookie[SessionCookie] = string(c.Value())
	if e.do("GET", "/api/brand-new-upstream-thing", nil, cookie, ""); e.reached == nil {
		t.Fatal("break-glass password session refused")
	}
}
