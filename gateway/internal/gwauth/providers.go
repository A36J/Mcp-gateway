package gwauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidc"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/fasthttp/router"
	"github.com/maximhq/bifrost/core/providers/elevenlabs"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/integrations"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// Provider is the enabled identity provider with its discovered client.
type Provider struct {
	Row    store.IdentityProvider
	Client *oidc.Client
}

// MinSession is the provider's minimum session lifetime.
func (p *Provider) MinSession() time.Duration {
	if p == nil || p.Row.MinSessionDurationSeconds <= 0 {
		return 30 * time.Minute
	}
	return time.Duration(p.Row.MinSessionDurationSeconds) * time.Second
}

// Providers returns the enabled provider, or nil when none is configured.
type Providers interface {
	Active(ctx context.Context) (*Provider, error)
}

// Registry loads the enabled provider from the database and keeps its
// discovered client until the row changes.
type Registry struct {
	DB          *gorm.DB
	RedirectURL func() string // the gateway's callback URL

	mu      sync.Mutex
	cached  *Provider
	stamp   time.Time
	checked time.Time
}

// Active returns the enabled provider. The row is re-read at most every few
// seconds; a changed row rebuilds the client.
func (r *Registry) Active(ctx context.Context) (*Provider, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && time.Since(r.checked) < 5*time.Second {
		return r.cached, nil
	}
	var row store.IdentityProvider
	err := r.DB.WithContext(ctx).Where("enabled = ?", true).Order("updated_at DESC").First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		r.cached, r.checked = nil, time.Now()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if r.cached != nil && r.cached.Row.ID == row.ID && row.UpdatedAt.Equal(r.stamp) {
		r.checked = time.Now()
		return r.cached, nil
	}
	client, err := r.build(ctx, row)
	if err != nil {
		return nil, err
	}
	r.cached, r.stamp, r.checked = &Provider{Row: row, Client: client}, row.UpdatedAt, time.Now()
	return r.cached, nil
}

// Invalidate forces the next Active call to re-read the row.
func (r *Registry) Invalidate() {
	r.mu.Lock()
	r.cached = nil
	r.mu.Unlock()
}

func (r *Registry) build(ctx context.Context, row store.IdentityProvider) (*oidc.Client, error) {
	secret, err := store.OpenSecret(row.ClientSecretEnc)
	if err != nil {
		return nil, fmt.Errorf("provider %s client secret: %w", row.Name, err)
	}
	redirect := ""
	if r.RedirectURL != nil {
		redirect = r.RedirectURL()
	}
	return oidc.New(ctx, ConfigFromRow(row, secret, redirect), nil)
}

// ConfigFromRow turns a stored provider into an OIDC client configuration.
func ConfigFromRow(row store.IdentityProvider, secret, redirect string) oidc.Config {
	var scopes []string
	if s := strings.TrimSpace(row.Scopes); s != "" {
		scopes = strings.Fields(s)
	}
	return oidc.Config{
		Type: row.Type, IssuerURL: row.IssuerURL, ServerURL: row.ServerURL, Realm: row.Realm,
		ClientID: row.ClientID, ClientSecret: secret, Audience: row.Audience,
		Scopes: scopes, TokenSource: row.TokenSource, RedirectURL: redirect,
	}
}

// Classifier tells inference routes apart from dashboard pages. It is built
// from upstream's registered routes (router.List()) minus /api, /ws and the
// dashboard's catch-all routes, and matched with the same router code.
type Classifier struct {
	r *router.Router
}

// notInference are upstream routes outside /api that are not inference:
// health and metrics probes, robots.txt, the OAuth2 authorization server
// and discovery documents, and the client gateways under /gateway/ (their
// sign-in endpoints are public by protocol and the rest check upstream's own
// gateway bearer). They keep upstream's own handling.
var notInferenceExact = map[string]bool{"/health": true, "/metrics": true, "/robots.txt": true, "/favicon.ico": true, "/handler": true}
var notInferencePrefixes = []string{"/oauth2/", "/.well-known/", "/login", "/assets/", "/gateway/"}

// realtimeTransport are the realtime endpoints whose clients authenticate
// inside the protocol (upstream's own list, built from the same functions).
var realtimeTransport = func() map[string]bool {
	m := map[string]bool{"/elevenlabs" + elevenlabs.NativeScribeRoute: true}
	for _, list := range [][]string{
		integrations.OpenAIRealtimePaths(""), integrations.OpenAIRealtimePaths("/openai"),
		integrations.OpenAIRealtimeWebRTCCallsPaths(""), integrations.OpenAIRealtimeWebRTCCallsPaths("/openai"),
		integrations.GenAIRealtimePaths("/genai"), integrations.GenAIVertexRealtimePaths("/genai"),
	} {
		for _, p := range list {
			m[p] = true
		}
	}
	return m
}()

func isRealtimeTransport(path string) bool { return realtimeTransport[path] }

func isNotInference(p string) bool {
	if notInferenceExact[p] {
		return true
	}
	for _, pre := range notInferencePrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// NewClassifier builds a classifier from a router's registered routes.
func NewClassifier(routes map[string][]string) *Classifier {
	r := router.New()
	marker := func(*fasthttp.RequestCtx) {}
	for method, paths := range routes {
		for _, p := range paths {
			if p == "/" || p == "/{filepath:*}" || p == "/ws" || isManagement(p) || isNotInference(p) {
				continue
			}
			func() {
				defer func() { _ = recover() }() // a route router.New rejects is simply not inference
				r.Handle(method, p, marker)
			}()
		}
	}
	return &Classifier{r: r}
}

// IsInference reports whether method+path is an upstream inference route.
func (c *Classifier) IsInference(method, path string) bool {
	if c == nil {
		return false
	}
	ctx := &fasthttp.RequestCtx{}
	// Lookup's bool means "redirect for a trailing slash", not "found": a
	// route matched only when a handler comes back.
	h, _ := c.r.Lookup(method, path, ctx)
	return h != nil
}
