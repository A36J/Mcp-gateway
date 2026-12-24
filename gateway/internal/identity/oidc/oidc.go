// Package oidc is the gateway's OpenID Connect client: Authorization Code
// with PKCE for dashboard sign-in, refresh for silent session renewal, and
// bearer verification for identity-provider tokens sent to inference routes.
//
// Two provider types share it: "generic" (any standards-compliant issuer) and
// "keycloak", a preset that derives the issuer from server URL and realm and
// reads claims from the access token, where Keycloak puts realm roles.
package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Provider types.
const (
	TypeGeneric  = "generic"
	TypeKeycloak = "keycloak"
)

// Token sources: which token's claims identify the user.
const (
	SourceIDToken     = "id_token"
	SourceAccessToken = "access_token"
)

// DefaultScopes are requested when a provider configures none.
var DefaultScopes = []string{gooidc.ScopeOpenID, "profile", "email", gooidc.ScopeOfflineAccess}

// Config describes one identity provider.
type Config struct {
	Type         string
	IssuerURL    string // generic
	ServerURL    string // keycloak, e.g. https://sso.example.com (no /realms/...)
	Realm        string // keycloak
	ClientID     string
	ClientSecret string
	// Audience, if set, must appear in a verified token's "aud". By default
	// ID tokens must be issued to ClientID; access tokens (Keycloak) must
	// name ClientID in "aud" or "azp".
	Audience    string
	Scopes      []string
	TokenSource string // id_token (default) or access_token (keycloak default)
	RedirectURL string // the gateway's callback URL
}

// Issuer returns the issuer URL the provider is discovered at.
func (c Config) Issuer() (string, error) {
	switch c.Type {
	case TypeKeycloak:
		if c.ServerURL == "" || c.Realm == "" {
			return "", errors.New("keycloak provider needs server_url and realm")
		}
		return strings.TrimRight(c.ServerURL, "/") + "/realms/" + c.Realm, nil
	case TypeGeneric, "":
		if c.IssuerURL == "" {
			return "", errors.New("generic provider needs issuer_url")
		}
		return strings.TrimRight(c.IssuerURL, "/"), nil
	}
	return "", fmt.Errorf("unknown provider type %q", c.Type)
}

func (c Config) tokenSource() string {
	if c.TokenSource != "" {
		return c.TokenSource
	}
	if c.Type == TypeKeycloak {
		return SourceAccessToken
	}
	return SourceIDToken
}

// Client talks to one discovered provider.
type Client struct {
	cfg      Config
	provider *gooidc.Provider
	oauth    oauth2.Config
	idVerify *gooidc.IDTokenVerifier
	// atVerify verifies JWT access tokens: signature, issuer and expiry. The
	// audience is checked separately, since access tokens often carry an API
	// audience rather than the client id.
	atVerify *gooidc.IDTokenVerifier
	http     *http.Client
}

// New discovers the provider. httpClient may be nil; it is also used for
// JWKS fetches and token calls.
func New(ctx context.Context, cfg Config, httpClient *http.Client) (*Client, error) {
	if cfg.ClientID == "" {
		return nil, errors.New("client_id is required")
	}
	issuer, err := cfg.Issuer()
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	ctx = gooidc.ClientContext(ctx, httpClient)
	provider, err := gooidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", issuer, err)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = DefaultScopes
	}
	return &Client{
		cfg:      cfg,
		provider: provider,
		http:     httpClient,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
		},
		idVerify: provider.Verifier(&gooidc.Config{ClientID: cfg.ClientID}),
		atVerify: provider.Verifier(&gooidc.Config{SkipClientIDCheck: true}),
	}, nil
}

// Config returns the provider configuration.
func (c *Client) Config() Config { return c.cfg }

// PKCE is a code verifier and its S256 challenge.
type PKCE struct{ Verifier, Challenge string }

// NewPKCE makes a fresh verifier.
func NewPKCE() PKCE {
	v := oauth2.GenerateVerifier()
	sum := sha256.Sum256([]byte(v))
	return PKCE{Verifier: v, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// AuthURL is where the browser is sent to sign in.
func (c *Client) AuthURL(state, nonce string, pkce PKCE) string {
	return c.oauth.AuthCodeURL(state, gooidc.Nonce(nonce), oauth2.S256ChallengeOption(pkce.Verifier))
}

// Tokens is a verified sign-in or refresh result.
type Tokens struct {
	Subject      string
	Claims       map[string]any // claims of the configured token source
	IDToken      string
	AccessToken  string
	RefreshToken string
	Expiry       time.Time // expiry of the identity (the token claims came from)
}

// Exchange trades an authorization code for tokens and verifies them. nonce
// must be the value sent in AuthURL.
func (c *Client) Exchange(ctx context.Context, code, nonce string, pkce PKCE) (*Tokens, error) {
	ctx = gooidc.ClientContext(ctx, c.http)
	tok, err := c.oauth.Exchange(ctx, code, oauth2.VerifierOption(pkce.Verifier))
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	return c.verifyTokenResponse(ctx, tok, nonce, true)
}

// Refresh renews tokens with a refresh token. A provider may omit a new
// refresh token; the caller keeps the old one then.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	ctx = gooidc.ClientContext(ctx, c.http)
	tok, err := c.oauth.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, fmt.Errorf("refresh: %w", err)
	}
	out, err := c.verifyTokenResponse(ctx, tok, "", false)
	if errors.Is(err, errNoIDToken) {
		// Some providers return no id_token on refresh. The refresh itself
		// proves the grant is still alive; no new claims are known, so the
		// caller keeps what it has (Claims stays nil).
		out, err = &Tokens{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, Expiry: tok.Expiry}, nil
	}
	if err != nil {
		return nil, err
	}
	if out.RefreshToken == "" {
		out.RefreshToken = refreshToken
	}
	return out, nil
}

// EndSession ends the sign-in behind a refresh token at the provider, from
// the server, so signing out needs no extra redirect. Keycloak's logout
// endpoint takes the refresh token and ends the whole provider session. Other
// providers get a standard token revocation (RFC 7009), which ends the grant
// but may leave the provider's own browser session. It reports whether the
// provider offers either.
func (c *Client) EndSession(ctx context.Context, refreshToken string) (bool, error) {
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
	if refreshToken == "" || c.provider.Claims(&meta) != nil {
		return false, nil
	}
	form := url.Values{"client_id": {c.cfg.ClientID}}
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	endpoint := meta.Revocation
	if c.cfg.Type == TypeKeycloak && meta.EndSession != "" {
		endpoint = meta.EndSession
		form.Set("refresh_token", refreshToken)
	} else {
		form.Set("token", refreshToken)
		form.Set("token_type_hint", "refresh_token")
	}
	if endpoint == "" {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return true, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return true, fmt.Errorf("the provider answered %d", resp.StatusCode)
	}
	return true, nil
}

var errNoIDToken = errors.New("token response has no id_token")

func (c *Client) verifyTokenResponse(ctx context.Context, tok *oauth2.Token, nonce string, requireIDToken bool) (*Tokens, error) {
	out := &Tokens{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken}
	rawID, _ := tok.Extra("id_token").(string)
	out.IDToken = rawID

	var idClaims map[string]any
	var idSubject string
	if rawID != "" {
		idt, err := c.idVerify.Verify(ctx, rawID)
		if err != nil {
			return nil, fmt.Errorf("id token: %w", err)
		}
		if nonce != "" && idt.Nonce != nonce {
			return nil, errors.New("id token: nonce mismatch")
		}
		if err := idt.Claims(&idClaims); err != nil {
			return nil, fmt.Errorf("id token claims: %w", err)
		}
		idSubject, out.Expiry = idt.Subject, idt.Expiry
	} else if requireIDToken {
		return nil, errors.New("token response has no id_token")
	}

	if c.cfg.tokenSource() == SourceAccessToken {
		claims, subject, expiry, err := c.verifyAccessToken(ctx, tok.AccessToken)
		if err != nil {
			return nil, err
		}
		if idSubject != "" && subject != idSubject {
			return nil, errors.New("access token subject differs from id token subject")
		}
		out.Claims, out.Subject, out.Expiry = claims, subject, expiry
		return out, nil
	}
	if idClaims == nil {
		return nil, errNoIDToken
	}
	if c.cfg.Audience != "" && !audienceHas(idClaims["aud"], c.cfg.Audience) {
		return nil, fmt.Errorf("id token audience does not include %q", c.cfg.Audience)
	}
	out.Claims, out.Subject = idClaims, idSubject
	return out, nil
}

func (c *Client) verifyAccessToken(ctx context.Context, raw string) (map[string]any, string, time.Time, error) {
	t, err := c.atVerify.Verify(ctx, raw)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("access token: %w", err)
	}
	var claims map[string]any
	if err := t.Claims(&claims); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("access token claims: %w", err)
	}
	want := c.cfg.Audience
	if want == "" {
		want = c.cfg.ClientID
		azp, _ := claims["azp"].(string)
		if azp != want && !audienceHas(claims["aud"], want) {
			return nil, "", time.Time{}, errors.New("access token was not issued to this client")
		}
	} else if !audienceHas(claims["aud"], want) {
		return nil, "", time.Time{}, fmt.Errorf("access token audience does not include %q", want)
	}
	return claims, t.Subject, t.Expiry, nil
}

// VerifyBearer verifies an identity-provider token sent as a bearer
// credential (inference routes). It accepts the configured token source.
func (c *Client) VerifyBearer(ctx context.Context, raw string) (claims map[string]any, subject string, expiry time.Time, err error) {
	ctx = gooidc.ClientContext(ctx, c.http)
	if c.cfg.tokenSource() == SourceAccessToken {
		return c.verifyAccessToken(ctx, raw)
	}
	t, err := c.idVerify.Verify(ctx, raw)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if err := t.Claims(&claims); err != nil {
		return nil, "", time.Time{}, err
	}
	if c.cfg.Audience != "" && !audienceHas(claims["aud"], c.cfg.Audience) {
		return nil, "", time.Time{}, fmt.Errorf("token audience does not include %q", c.cfg.Audience)
	}
	return claims, t.Subject, t.Expiry, nil
}

// LooksLikeJWT reports whether a bearer value has JWT shape (three
// base64url segments), so it is worth verifying as an identity token.
// UnverifiedIssuer reads a JWT's "iss" claim without verifying anything.
// It only decides which verifier to try; it is never trusted on its own.
func UnverifiedIssuer(s string) string {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	return c.Iss
}

func LooksLikeJWT(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != ""
}

func audienceHas(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		return slices.ContainsFunc(v, func(x any) bool { s, _ := x.(string); return s == want })
	case []string:
		return slices.Contains(v, want)
	}
	return false
}

// WithRedirectURL returns a copy of the client that uses another callback
// URL (the gateway's external URL can differ per deployment and base path).
func (c *Client) WithRedirectURL(u string) *Client {
	cp := *c
	cp.oauth.RedirectURL = u
	return &cp
}
