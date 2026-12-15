package gwauth

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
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
		{"GET", "/api/gw/users"},
	} {
		if ctx := e.do(c.method, c.uri, bearer(viewer), nil, "{}"); ctx.Response.StatusCode() != 403 {
			t.Errorf("%s %s as Viewer: %d", c.method, c.uri, ctx.Response.StatusCode())
		}
	}
	if ctx := e.do("GET", "/api/gw/nope", bearer(viewer), nil, ""); ctx.Response.StatusCode() != 404 {
		t.Errorf("unknown gw route: %d", ctx.Response.StatusCode())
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
