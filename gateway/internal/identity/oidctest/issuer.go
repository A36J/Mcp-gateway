// Package oidctest is a minimal in-process OpenID Connect provider for tests:
// discovery, JWKS, an authorize endpoint that approves at once, and a token
// endpoint for authorization_code (with PKCE) and refresh_token grants.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Issuer is a running mock provider.
type Issuer struct {
	Server   *httptest.Server
	ClientID string
	// Claims are added to every token for the next sign-in or refresh. Tests
	// change them between calls to simulate IdP-side changes.
	Claims map[string]any
	// AccessTokenAudience is the "aud" of access tokens (Keycloak style).
	AccessTokenAudience any
	// TokenTTL is the lifetime of issued tokens.
	TokenTTL time.Duration
	// FailRefresh makes refresh_token grants fail (invalid_grant).
	FailRefresh bool
	// RotateRefresh makes each refresh token single-use, as providers with
	// refresh token rotation do. Refreshes counts the successful refreshes.
	RotateRefresh bool
	Refreshes     int
	// NoRefreshIDToken leaves the id_token out of refresh responses, as some
	// providers do.
	NoRefreshIDToken bool
	// LoggedOut receives the form of each logout or revocation call.
	LoggedOut chan url.Values

	key    *rsa.PrivateKey
	prefix string // "/realms/<realm>" for a Keycloak-style issuer
	mu     sync.Mutex
	code   map[string]pendingCode
	spent  map[string]bool
}

type pendingCode struct {
	nonce, challenge, subject string
}

// New starts a provider whose path prefix mimics Keycloak when realm is set
// (issuer = server + "/realms/" + realm); otherwise the issuer is the server
// root.
func New(clientID, realm string) *Issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	is := &Issuer{ClientID: clientID, Claims: map[string]any{}, TokenTTL: time.Hour, key: key, code: map[string]pendingCode{}, LoggedOut: make(chan url.Values, 8)}
	mux := http.NewServeMux()
	is.Server = httptest.NewServer(mux)
	prefix := ""
	if realm != "" {
		prefix = "/realms/" + realm
	}
	is.prefix = prefix
	mux.HandleFunc(prefix+"/.well-known/openid-configuration", is.discovery)
	mux.HandleFunc(prefix+"/jwks", is.jwks)
	mux.HandleFunc(prefix+"/authorize", is.authorize)
	mux.HandleFunc(prefix+"/token", is.token)
	for _, path := range []string{"/logout", "/revoke"} {
		mux.HandleFunc(prefix+path, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			r.PostForm.Set("path", path)
			is.LoggedOut <- r.PostForm
			w.WriteHeader(http.StatusNoContent)
		})
	}
	return is
}

// URL is the issuer URL.
func (is *Issuer) URL() string { return is.issuer() }

func (is *Issuer) issuer() string { return is.Server.URL + is.prefix }

// NewKeycloak starts a provider at /realms/<realm>, like Keycloak.
func NewKeycloak(clientID, realm string) *Issuer { return New(clientID, realm) }

// Close stops the server.
func (is *Issuer) Close() { is.Server.Close() }

func (is *Issuer) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := is.issuer()
	writeJSON(w, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"jwks_uri":                              iss + "/jwks",
		"end_session_endpoint":                  iss + "/logout",
		"revocation_endpoint":                   iss + "/revoke",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (is *Issuer) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &is.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

// authorize approves immediately and redirects back with a code, as a
// signed-in user would after consenting. The subject comes from Claims["sub"]
// (default "user-1").
func (is *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != is.ClientID || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	code := randomString()
	sub, _ := is.Claims["sub"].(string)
	if sub == "" {
		sub = "user-1"
	}
	is.mu.Lock()
	is.code[code] = pendingCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), subject: sub}
	is.mu.Unlock()
	back, _ := url.Parse(q.Get("redirect_uri"))
	v := back.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	back.RawQuery = v.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (is *Issuer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var nonce, subject string
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		is.mu.Lock()
		pc, ok := is.code[r.Form.Get("code")]
		delete(is.code, r.Form.Get("code"))
		is.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != pc.challenge {
			oauthError(w, "invalid_grant")
			return
		}
		nonce, subject = pc.nonce, pc.subject
	case "refresh_token":
		rt := r.Form.Get("refresh_token")
		is.mu.Lock()
		reused := is.RotateRefresh && is.spent[rt]
		if !reused && !is.FailRefresh && rt != "" {
			if is.spent == nil {
				is.spent = map[string]bool{}
			}
			is.spent[rt] = true
			is.Refreshes++
		}
		is.mu.Unlock()
		if is.FailRefresh || rt == "" || reused {
			oauthError(w, "invalid_grant")
			return
		}
		subject, _ = is.Claims["sub"].(string)
		if subject == "" {
			subject = "user-1"
		}
	default:
		oauthError(w, "unsupported_grant_type")
		return
	}
	now := time.Now()
	id := is.sign(is.claims(subject, is.ClientID, nonce, now))
	atAud := is.AccessTokenAudience
	if atAud == nil {
		atAud = "account"
	}
	at := is.claims(subject, atAud, "", now)
	at["azp"] = is.ClientID
	resp := map[string]any{
		"access_token":  is.sign(at),
		"id_token":      id,
		"refresh_token": "rt-" + randomString(),
		"token_type":    "Bearer",
		"expires_in":    int(is.TokenTTL.Seconds()),
	}
	if is.NoRefreshIDToken && r.Form.Get("grant_type") == "refresh_token" {
		delete(resp, "id_token")
	}
	writeJSON(w, resp)
}

func (is *Issuer) claims(subject string, aud any, nonce string, now time.Time) map[string]any {
	c := map[string]any{}
	for k, v := range is.Claims {
		c[k] = v
	}
	c["iss"] = is.issuer()
	c["sub"] = subject
	c["aud"] = aud
	c["iat"] = now.Unix()
	c["exp"] = now.Add(is.TokenTTL).Unix()
	if nonce != "" {
		c["nonce"] = nonce
	}
	return c
}

// Sign returns a token signed with the issuer's key; tests use it to mint
// bearer tokens directly.
func (is *Issuer) Sign(claims map[string]any) string { return is.sign(claims) }

// TokenFor mints an access-style token for subject with the current Claims.
func (is *Issuer) TokenFor(subject string, aud any) string {
	return is.sign(is.claims(subject, aud, "", time.Now()))
}

func (is *Issuer) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: is.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		panic(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		panic(err)
	}
	return raw
}

func oauthError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randomString() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprint(err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
