package gwauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/identity/oidc"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/framework/queryscope"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// adminRoute is an authenticated gateway endpoint. The RBAC route table
// has already checked the caller (identity providers: UserProvisioning;
// users: Users; API keys: the caller's own, or APIKeys for everyone's).
type adminRoute func(ctx *fasthttp.RequestCtx, p *Principal, params []string)

// gwRoutes match "METHOD /api/gw/..." patterns where "{}" is one path
// segment.
type gwRoute struct {
	method  string
	pattern []string
	fn      adminRoute
}

func (h *Handler) gwRoutes() []gwRoute {
	r := func(method, path string, fn adminRoute) gwRoute {
		return gwRoute{method: method, pattern: strings.Split(strings.Trim(path, "/"), "/"), fn: fn}
	}
	routes := []gwRoute{
		r("GET", "/api/gw/identity-providers", h.listProviders),
		r("POST", "/api/gw/identity-providers", h.createProvider),
		r("PUT", "/api/gw/identity-providers/{}", h.updateProvider),
		r("DELETE", "/api/gw/identity-providers/{}", h.deleteProvider),
		r("POST", "/api/gw/identity-providers/{}/verify", h.verifyProvider),
		r("GET", "/api/gw/identity-providers/{}/rules", h.listRules),
		r("PUT", "/api/gw/identity-providers/{}/rules", h.replaceRules),
		r("GET", "/api/gw/users", h.listUsers),
		r("GET", "/api/gw/api-keys", h.listAPIKeys),
		r("POST", "/api/gw/api-keys", h.createAPIKey),
		r("DELETE", "/api/gw/api-keys/{}", h.revokeAPIKey),
		r("POST", viewAsPath, h.startViewAs),
	}
	routes = append(routes, h.rbacRoutes(r)...)
	routes = append(routes, h.auditRoutes(r)...)
	routes = append(routes, h.profileRoutes(r)...)
	routes = append(routes, h.clientKeyRoutes(r)...)
	routes = append(routes, h.transcriptRoutes(r)...)
	routes = append(routes, h.clientRuleRoutes(r)...)
	routes = append(routes, h.guardrailRoutes(r)...)
	return append(routes, h.orgRoutes(r)...)
}

// serveGW dispatches the routes the gateway serves itself (/api/gw/* and
// the enterprise API upstream leaves unregistered) after authentication and
// RBAC. It reports whether it handled the request.
func (h *Handler) serveGW(ctx *fasthttp.RequestCtx, p *Principal, method, path string) bool {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, rt := range h.gwRoutes() {
		params, ok := matchRoute(rt.pattern, segs)
		if !ok || rt.method != method {
			continue
		}
		rt.fn(ctx, p, params)
		return true
	}
	if !strings.HasPrefix(path, "/api/gw/") {
		return false // upstream's
	}
	sendError(ctx, fasthttp.StatusNotFound, "not found")
	return true
}

func matchRoute(pattern, segs []string) ([]string, bool) {
	if len(pattern) != len(segs) {
		return nil, false
	}
	var params []string
	for i, p := range pattern {
		if p == "{}" {
			if segs[i] == "" {
				return nil, false
			}
			v, err := url.PathUnescape(segs[i])
			if err != nil {
				return nil, false
			}
			params = append(params, v)
		} else if p != segs[i] {
			return nil, false
		}
	}
	return params, true
}

func (h *Handler) db() *gorm.DB { return h.Accounts.DB }

// providerView is a provider as the API shows it: never the client secret.
type providerView struct {
	ID                        string `json:"id"`
	Name                      string `json:"name"`
	Type                      string `json:"type"`
	Enabled                   bool   `json:"enabled"`
	IssuerURL                 string `json:"issuer_url,omitempty"`
	ServerURL                 string `json:"server_url,omitempty"`
	Realm                     string `json:"realm,omitempty"`
	ClientID                  string `json:"client_id"`
	ClientSecretSet           bool   `json:"client_secret_set"`
	Audience                  string `json:"audience,omitempty"`
	Scopes                    string `json:"scopes,omitempty"`
	TokenSource               string `json:"token_source"`
	UserIDClaim               string `json:"user_id_claim"`
	EmailClaim                string `json:"email_claim"`
	NameClaim                 string `json:"name_claim"`
	RoleClaim                 string `json:"role_claim,omitempty"`
	RoleResolution            string `json:"role_resolution"`
	MinSessionDurationSeconds int    `json:"min_session_duration_seconds"`
	CallbackURL               string `json:"callback_url"`
}

func (h *Handler) view(ctx *fasthttp.RequestCtx, r store.IdentityProvider) providerView {
	return providerView{
		ID: r.ID, Name: r.Name, Type: r.Type, Enabled: r.Enabled, IssuerURL: r.IssuerURL, ServerURL: r.ServerURL,
		Realm: r.Realm, ClientID: r.ClientID, ClientSecretSet: r.ClientSecretEnc != "", Audience: r.Audience,
		Scopes: r.Scopes, TokenSource: r.TokenSource, UserIDClaim: r.UserIDClaim, EmailClaim: r.EmailClaim,
		NameClaim: r.NameClaim, RoleClaim: r.RoleClaim, RoleResolution: r.RoleResolution,
		MinSessionDurationSeconds: r.MinSessionDurationSeconds, CallbackURL: h.callbackURL(ctx),
	}
}

// auditedProvider is a provider as its audit diff sees it: the view plus a
// digest of the stored secret under a secret-named field, so a rotated
// client secret shows as a redacted change and never as a value.
type auditedProviderView struct {
	providerView
	ClientSecret string `json:"client_secret,omitempty"`
}

func (h *Handler) auditedProvider(ctx *fasthttp.RequestCtx, r store.IdentityProvider) auditedProviderView {
	v := auditedProviderView{providerView: h.view(ctx, r)}
	if r.ClientSecretEnc != "" {
		sum := sha256.Sum256([]byte(r.ClientSecretEnc))
		v.ClientSecret = hex.EncodeToString(sum[:8])
	}
	return v
}

func (h *Handler) listProviders(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var rows []store.IdentityProvider
	h.db().Order("name").Find(&rows)
	out := make([]providerView, 0, len(rows))
	for _, r := range rows {
		out = append(out, h.view(ctx, r))
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"providers": out, "callback_url": h.callbackURL(ctx)})
}

// providerInput is the create/update body. ClientSecret is write-only: an
// update without it keeps the stored secret.
type providerInput struct {
	Name                      string  `json:"name"`
	Type                      string  `json:"type"`
	Enabled                   *bool   `json:"enabled"`
	IssuerURL                 string  `json:"issuer_url"`
	ServerURL                 string  `json:"server_url"`
	Realm                     string  `json:"realm"`
	ClientID                  string  `json:"client_id"`
	ClientSecret              *string `json:"client_secret"`
	Audience                  string  `json:"audience"`
	Scopes                    string  `json:"scopes"`
	TokenSource               string  `json:"token_source"`
	UserIDClaim               string  `json:"user_id_claim"`
	EmailClaim                string  `json:"email_claim"`
	NameClaim                 string  `json:"name_claim"`
	RoleClaim                 string  `json:"role_claim"`
	RoleResolution            string  `json:"role_resolution"`
	MinSessionDurationSeconds int     `json:"min_session_duration_seconds"`
}

func (in providerInput) apply(r *store.IdentityProvider) error {
	r.Name, r.Type = strings.TrimSpace(in.Name), in.Type
	r.IssuerURL, r.ServerURL, r.Realm = strings.TrimRight(in.IssuerURL, "/"), strings.TrimRight(in.ServerURL, "/"), in.Realm
	r.ClientID, r.Audience, r.Scopes = in.ClientID, in.Audience, in.Scopes
	r.TokenSource = firstNonEmpty(in.TokenSource, map[bool]string{true: oidc.SourceAccessToken, false: oidc.SourceIDToken}[in.Type == oidc.TypeKeycloak])
	r.UserIDClaim = firstNonEmpty(in.UserIDClaim, "sub")
	r.EmailClaim = firstNonEmpty(in.EmailClaim, "email")
	r.NameClaim = firstNonEmpty(in.NameClaim, "name")
	r.RoleClaim = in.RoleClaim
	r.RoleResolution = firstNonEmpty(in.RoleResolution, string(identity.ResolveHighestPermissionCount))
	r.MinSessionDurationSeconds = in.MinSessionDurationSeconds
	if r.MinSessionDurationSeconds == 0 {
		r.MinSessionDurationSeconds = 1800
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
	if in.ClientSecret != nil {
		sealed, err := store.SealSecret(*in.ClientSecret)
		if err != nil {
			return err
		}
		r.ClientSecretEnc = sealed
	}
	return validateProvider(*r)
}

func validateProvider(r store.IdentityProvider) error {
	switch {
	case r.Name == "":
		return errors.New("name is required")
	case r.ClientID == "":
		return errors.New("client_id is required")
	case r.Type != oidc.TypeGeneric && r.Type != oidc.TypeKeycloak:
		return errors.New("type must be generic or keycloak")
	case r.TokenSource != oidc.SourceIDToken && r.TokenSource != oidc.SourceAccessToken:
		return errors.New("token_source must be id_token or access_token")
	case r.RoleResolution != string(identity.ResolveHighestPermissionCount) && r.RoleResolution != string(identity.ResolveOrder):
		return errors.New("role_resolution must be highest_permission_count or order")
	case r.MinSessionDurationSeconds < 300 || r.MinSessionDurationSeconds > 7*24*3600:
		return errors.New("min_session_duration_seconds must be between 300 and 604800")
	}
	issuer, err := ConfigFromRow(r, "", "").Issuer()
	if err != nil {
		return err
	}
	return checkIssuerURL(issuer)
}

// checkIssuerURL requires https, except for a provider on this machine.
func checkIssuerURL(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return errors.New("issuer URL is not a valid URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return nil
		}
	}
	return errors.New("the identity provider must use https")
}

func readJSON(ctx *fasthttp.RequestCtx, v any) bool {
	if err := json.Unmarshal(ctx.PostBody(), v); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

// enableOnly keeps one enabled provider: enabling one disables the others.
func enableOnly(tx *gorm.DB, r store.IdentityProvider) error {
	if !r.Enabled {
		return nil
	}
	return tx.Model(&store.IdentityProvider{}).Where("id <> ? AND enabled = ?", r.ID, true).Update("enabled", false).Error
}

func (h *Handler) createProvider(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in providerInput
	if !readJSON(ctx, &in) {
		return
	}
	r := store.IdentityProvider{ID: uuid.NewString(), CreatedBy: &p.User.ID}
	if err := in.apply(&r); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&r).Error; err != nil {
			return err
		}
		return enableOnly(tx, r)
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusConflict, "could not save the provider (is the name taken?)")
		return
	}
	h.invalidateProviders()
	lib.RecordAuditChange(ctx, "identity_provider.created", "identity_provider", r.ID, r.Name, nil, h.view(ctx, r))
	writeJSON(ctx, fasthttp.StatusCreated, h.view(ctx, r))
}

func (h *Handler) updateProvider(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	var r store.IdentityProvider
	if h.db().First(&r, "id = ?", params[0]).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "provider not found")
		return
	}
	before := h.auditedProvider(ctx, r)
	var in providerInput
	if !readJSON(ctx, &in) {
		return
	}
	if err := in.apply(&r); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(&r).Error; err != nil {
			return err
		}
		return enableOnly(tx, r)
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusConflict, "could not save the provider")
		return
	}
	h.invalidateProviders()
	lib.RecordAuditChange(ctx, "identity_provider.updated", "identity_provider", r.ID, r.Name, before, h.auditedProvider(ctx, r))
	writeJSON(ctx, fasthttp.StatusOK, h.view(ctx, r))
}

func (h *Handler) deleteProvider(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	var old store.IdentityProvider
	h.db().First(&old, "id = ?", params[0])
	err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("provider_id = ?", params[0]).Delete(&store.MappingRule{}).Error; err != nil {
			return err
		}
		res := tx.Delete(&store.IdentityProvider{}, "id = ?", params[0])
		if res.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		return res.Error
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusNotFound, "provider not found")
		return
	}
	h.invalidateProviders()
	lib.RecordAuditChange(ctx, "identity_provider.deleted", "identity_provider", old.ID, old.Name, h.view(ctx, old), nil)
	ctx.SetStatusCode(fasthttp.StatusNoContent)
}

// verifyProvider checks the provider can be discovered with its settings.
func (h *Handler) verifyProvider(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	var r store.IdentityProvider
	if h.db().First(&r, "id = ?", params[0]).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "provider not found")
		return
	}
	secret, err := store.OpenSecret(r.ClientSecretEnc)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "stored client secret can't be read")
		return
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := oidc.New(reqCtx, ConfigFromRow(r, secret, h.callbackURL(ctx)), nil); err != nil {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) invalidateProviders() {
	if reg, ok := h.Providers.(*Registry); ok {
		reg.Invalidate()
	}
}

type ruleView struct {
	Kind      string `json:"kind"`
	Attribute string `json:"attribute"`
	Operator  string `json:"operator"`
	Value     string `json:"value"`
	Target    string `json:"target"`
}

func (h *Handler) listRules(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	var rows []store.MappingRule
	h.db().Where("provider_id = ?", params[0]).Order("position").Find(&rows)
	out := make([]ruleView, 0, len(rows))
	for _, r := range rows {
		out = append(out, ruleView{Kind: r.Kind, Attribute: r.Attribute, Operator: r.Operator, Value: r.Value, Target: r.Target})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"rules": out})
}

// replaceRules replaces a provider's mapping rules; list order is position.
// Role rules must name a role that exists.
func (h *Handler) replaceRules(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var r store.IdentityProvider
	if h.db().First(&r, "id = ?", params[0]).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "provider not found")
		return
	}
	var beforeRules []store.MappingRule
	h.db().Where("provider_id = ?", r.ID).Order("position").Find(&beforeRules)
	var body struct {
		Rules []ruleView `json:"rules"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	rows := make([]store.MappingRule, 0, len(body.Rules))
	for i, in := range body.Rules {
		kind := identity.RuleKind(in.Kind)
		switch {
		case kind != identity.KindRole && kind != identity.KindTeam && kind != identity.KindBusinessUnit && kind != identity.KindAccessProfile:
			sendError(ctx, fasthttp.StatusBadRequest, "rule "+strconv.Itoa(i)+": kind must be role, team, business_unit or access_profile")
			return
		case !identity.Operator(firstNonEmpty(in.Operator, "equals")).Valid():
			sendError(ctx, fasthttp.StatusBadRequest, "rule "+strconv.Itoa(i)+": operator must be equals, contains or any")
			return
		case strings.TrimSpace(in.Attribute) == "" || strings.TrimSpace(in.Target) == "":
			sendError(ctx, fasthttp.StatusBadRequest, "rule "+strconv.Itoa(i)+": attribute and target are required")
			return
		}
		if kind == identity.KindRole {
			var role store.Role
			if h.db().Where("LOWER(name) = ?", strings.ToLower(strings.TrimSpace(in.Target))).First(&role).Error != nil {
				sendError(ctx, fasthttp.StatusBadRequest, "rule "+strconv.Itoa(i)+": role "+in.Target+" does not exist")
				return
			}
			// A rule hands its role to whoever signs in matching it: the
			// caller must hold everything that role grants (G-6).
			g, err := roleGrant(h.db(), role.ID)
			if err != nil || h.refuseEscalation(ctx, p, "identity_provider.rules", rbac.CheckGrant(h.caller(p), g)) {
				if err != nil {
					sendError(ctx, fasthttp.StatusInternalServerError, "could not read the role")
				}
				return
			}
		}
		rows = append(rows, store.MappingRule{ID: uuid.NewString(), ProviderID: r.ID, Kind: in.Kind, Position: i,
			Attribute: strings.TrimSpace(in.Attribute), Operator: firstNonEmpty(in.Operator, "equals"), Value: in.Value, Target: strings.TrimSpace(in.Target)})
	}
	err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("provider_id = ?", r.ID).Delete(&store.MappingRule{}).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		return tx.Create(&rows).Error
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the rules")
		return
	}
	lib.RecordAuditChange(ctx, "identity_provider.rules_updated", "identity_provider", r.ID, r.Name,
		map[string]any{"rules": beforeRules}, map[string]any{"rules": rows})
	h.listRules(ctx, nil, params)
}

// listUsers lists users within the caller's data scope (DAC on Users).
func (h *Handler) listUsers(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	type row struct {
		ID           string     `json:"id"`
		Email        string     `json:"email"`
		Name         string     `json:"name"`
		RoleID       *uint      `json:"role_id"`
		Role         string     `json:"role"`
		Status       string     `json:"status"`
		IsLocalAdmin bool       `json:"is_local_admin"`
		LastLoginAt  *time.Time `json:"last_login_at"`
	}
	var rows []row
	q := h.db().Table("gw_users u").
		Select("u.id, u.email, u.name, u.role_id, r.name AS role, u.status, u.is_local_admin, u.last_login_at").
		Joins("LEFT JOIN gw_roles r ON r.id = u.role_id").Order("u.email")
	if ids := visibleIDs(dacFrom(ctx), "Users", func(v *dac.Vis) []string { return v.Users }); ids != nil {
		frag, arg := queryscope.InStrings(q, "u.id", ids)
		q = q.Where(frag, arg)
	}
	q.Scan(&rows)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"users": rows, "count": len(rows)})
}

type apiKeyView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	OwnerID    string     `json:"owner_user_id"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// listAPIKeys lists the caller's keys; an admin sees every key.
func (h *Handler) listAPIKeys(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	q := h.db().Order("created_at DESC")
	switch {
	case p.ViewAs != nil:
		q = q.Where("owner_user_id = ?", p.ViewAs.ID)
	case !h.can(p, "APIKeys", store.OpView):
		q = q.Where("owner_user_id = ?", p.User.ID)
	default:
		if ids := visibleIDs(dacFrom(ctx), "APIKeys", func(v *dac.Vis) []string { return v.Users }); ids != nil {
			frag, arg := queryscope.InStrings(q, "owner_user_id", ids)
			q = q.Where(frag, arg)
		}
	}
	var rows []store.APIKey
	q.Find(&rows)
	out := make([]apiKeyView, 0, len(rows))
	for _, k := range rows {
		out = append(out, apiKeyView{ID: k.ID, Name: k.Name, Prefix: k.KeyPrefix, OwnerID: k.OwnerUserID,
			ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt, CreatedAt: k.CreatedAt})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"api_keys": out})
}

// createAPIKey issues a key owned by the caller. The raw key is returned once.
func (h *Handler) createAPIKey(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	if p.Kind == CredAPIKey {
		sendError(ctx, fasthttp.StatusForbidden, "an API key can't create API keys")
		return
	}
	var body struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		sendError(ctx, fasthttp.StatusBadRequest, "name is required")
		return
	}
	raw, key, err := h.Accounts.CreateAPIKey(context.Background(), p.User.ID, strings.TrimSpace(body.Name), body.ExpiresAt)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not create the key")
		return
	}
	lib.RecordAuditChange(ctx, "api_key.created", "api_key", key.ID, key.Name, nil,
		map[string]any{"name": key.Name, "prefix": key.KeyPrefix, "owner_user_id": key.OwnerUserID, "expires_at": key.ExpiresAt})
	writeJSON(ctx, fasthttp.StatusCreated, map[string]any{"id": key.ID, "name": key.Name, "key": raw, "expires_at": key.ExpiresAt})
}

func (h *Handler) revokeAPIKey(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var key store.APIKey
	others := func() bool { // someone else's key: needs APIKeys:Delete and the owner within the caller's data
		if !h.can(p, "APIKeys", store.OpDelete) {
			return false
		}
		ids := visibleIDs(dacFrom(ctx), "APIKeys", func(v *dac.Vis) []string { return v.Users })
		var owner store.User
		h.db().First(&owner, "id = ?", key.OwnerUserID)
		return (ids == nil || slices.Contains(ids, key.OwnerUserID)) && (!owner.IsLocalAdmin || p.IsLocalAdmin())
	}
	if h.db().First(&key, "id = ?", params[0]).Error != nil || (key.OwnerUserID != p.User.ID && !others()) {
		sendError(ctx, fasthttp.StatusNotFound, "key not found")
		return
	}
	if err := h.Accounts.RevokeAPIKey(context.Background(), key.ID); err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not revoke the key")
		return
	}
	lib.RecordAuditChange(ctx, "api_key.revoked", "api_key", key.ID, key.Name,
		map[string]any{"name": key.Name, "prefix": key.KeyPrefix, "owner_user_id": key.OwnerUserID}, nil)
	ctx.SetStatusCode(fasthttp.StatusNoContent)
}
