package oidc

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidctest"
)

const callback = "http://gateway.test/api/scim/oauth/callback"

// signIn drives a browser-less Authorization Code flow against the mock
// issuer and returns the code and state from the redirect.
func signIn(t *testing.T, c *Client, state, nonce string, pkce PKCE) (code, gotState string) {
	t.Helper()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(c.AuthURL(state, nonce, pkce))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(loc.String(), callback) {
		t.Fatalf("redirected to %s", loc)
	}
	return loc.Query().Get("code"), loc.Query().Get("state")
}

func TestGenericSignInAndRefresh(t *testing.T) {
	is := oidctest.New("gw-client", "")
	defer is.Close()
	is.Claims = map[string]any{"sub": "alice", "email": "alice@example.com", "groups": []any{"gw-admins"}}
	ctx := context.Background()
	c, err := New(ctx, Config{Type: TypeGeneric, IssuerURL: is.URL(), ClientID: "gw-client", ClientSecret: "s", RedirectURL: callback}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pkce := NewPKCE()
	code, state := signIn(t, c, "st-1", "n-1", pkce)
	if state != "st-1" {
		t.Fatalf("state = %q", state)
	}
	tok, err := c.Exchange(ctx, code, "n-1", pkce)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Subject != "alice" || tok.Claims["email"] != "alice@example.com" || tok.RefreshToken == "" {
		t.Fatalf("tokens: %+v", tok)
	}

	// IdP-side change shows up on refresh.
	is.Claims["groups"] = []any{"gw-viewers"}
	ref, err := c.Refresh(ctx, tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := ref.Claims["groups"].([]any); len(g) != 1 || g[0] != "gw-viewers" {
		t.Fatalf("refreshed claims: %v", ref.Claims)
	}

	// A provider that sends no id_token on refresh: the grant renews, with
	// no new claims.
	is.NoRefreshIDToken = true
	bare, err := c.Refresh(ctx, tok.RefreshToken)
	if err != nil || bare.Claims != nil || bare.Expiry.IsZero() {
		t.Fatalf("refresh without id_token: %+v %v", bare, err)
	}
	is.NoRefreshIDToken = false

	is.FailRefresh = true
	if _, err := c.Refresh(ctx, tok.RefreshToken); err == nil {
		t.Fatal("refresh should fail")
	}
}

func TestNonceAndPKCEAreEnforced(t *testing.T) {
	is := oidctest.New("gw-client", "")
	defer is.Close()
	ctx := context.Background()
	c, err := New(ctx, Config{IssuerURL: is.URL(), ClientID: "gw-client", RedirectURL: callback}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pkce := NewPKCE()
	code, _ := signIn(t, c, "s", "right-nonce", pkce)
	if _, err := c.Exchange(ctx, code, "wrong-nonce", pkce); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("nonce mismatch accepted: %v", err)
	}
	code, _ = signIn(t, c, "s", "n", pkce)
	if _, err := c.Exchange(ctx, code, "n", NewPKCE()); err == nil {
		t.Fatal("wrong PKCE verifier accepted")
	}
}

func TestKeycloakPresetReadsAccessToken(t *testing.T) {
	is := oidctest.NewKeycloak("gw-client", "acme")
	defer is.Close()
	is.Claims = map[string]any{"sub": "bob", "realm_access": map[string]any{"roles": []any{"gateway-admin"}}}
	ctx := context.Background()
	server := strings.TrimSuffix(is.URL(), "/realms/acme")
	c, err := New(ctx, Config{Type: TypeKeycloak, ServerURL: server, Realm: "acme", ClientID: "gw-client", RedirectURL: callback}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pkce := NewPKCE()
	code, _ := signIn(t, c, "s", "n", pkce)
	tok, err := c.Exchange(ctx, code, "n", pkce)
	if err != nil {
		t.Fatal(err)
	}
	ra, _ := tok.Claims["realm_access"].(map[string]any)
	if tok.Subject != "bob" || ra == nil {
		t.Fatalf("keycloak claims from access token: %+v", tok)
	}
	if _, ok := tok.Claims["azp"]; !ok {
		t.Fatal("expected access-token claims (azp)")
	}
}

func TestVerifyBearer(t *testing.T) {
	is := oidctest.New("gw-client", "")
	defer is.Close()
	ctx := context.Background()
	c, err := New(ctx, Config{IssuerURL: is.URL(), ClientID: "gw-client"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	good := is.TokenFor("carol", "gw-client")
	if _, sub, exp, err := c.VerifyBearer(ctx, good); err != nil || sub != "carol" || exp.Before(time.Now()) {
		t.Fatalf("valid bearer: %s %v %v", sub, exp, err)
	}
	if _, _, _, err := c.VerifyBearer(ctx, is.TokenFor("carol", "other-client")); err == nil {
		t.Fatal("token for another client accepted")
	}
	other := oidctest.New("gw-client", "")
	defer other.Close()
	if _, _, _, err := c.VerifyBearer(ctx, other.TokenFor("carol", "gw-client")); err == nil {
		t.Fatal("token from another issuer accepted")
	}
	if !LooksLikeJWT(good) || LooksLikeJWT("sk-bf-abc") || LooksLikeJWT("bfst-x.y") {
		t.Fatal("LooksLikeJWT")
	}
}

func TestConfigIssuer(t *testing.T) {
	if got, _ := (Config{Type: TypeKeycloak, ServerURL: "https://sso.x/", Realm: "r"}).Issuer(); got != "https://sso.x/realms/r" {
		t.Fatal(got)
	}
	if _, err := (Config{Type: TypeKeycloak, ServerURL: "https://sso.x"}).Issuer(); err == nil {
		t.Fatal("missing realm accepted")
	}
	if _, err := (Config{Type: "saml"}).Issuer(); err == nil {
		t.Fatal("unknown type accepted")
	}
}
