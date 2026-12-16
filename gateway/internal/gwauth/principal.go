// Package gwauth is the gateway's authentication layer. It sits directly in
// front of the upstream router (see notes/research/08-auth-integration.md):
// it classifies each request, authenticates gateway credentials (dashboard
// sessions, admin API keys, identity-provider tokens), stamps the values
// upstream's handlers read, and keeps upstream's own setup lock as a
// fail-closed backstop for anything it does not mark.
package gwauth

import (
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/valyala/fasthttp"
)

// CredentialKind says how a principal authenticated.
type CredentialKind string

const (
	CredSession    CredentialKind = "session"
	CredAPIKey     CredentialKind = "api_key"
	CredIDPToken   CredentialKind = "idp_jwt"
	CredLocalAdmin CredentialKind = "local_admin" // a session of the break-glass admin
)

// Principal is an authenticated caller.
type Principal struct {
	User      store.User
	RoleID    uint // 0 when the user holds no role
	Kind      CredentialKind
	SessionID string // stored session id (hash), for session principals
	APIKeyID  string // for API key principals
	// ViewAs is the user being viewed in a read-only view-as session (P2a).
	ViewAs *store.User
}

// IsLocalAdmin reports whether this is the break-glass admin.
// Only its password session is unrestricted: the break-glass account's API
// keys are ordinary credentials of its (Admin) role.
func (p *Principal) IsLocalAdmin() bool {
	return p != nil && p.User.IsLocalAdmin && p.Kind == CredLocalAdmin
}

// principalKey is where the principal lives on the request (fasthttp user
// value). Gateway handlers read it with FromRequest.
const principalKey = "gw-principal"

// FromRequest returns the request's principal, or nil.
func FromRequest(ctx *fasthttp.RequestCtx) *Principal {
	p, _ := ctx.UserValue(principalKey).(*Principal)
	return p
}

// stamp records the principal on the request in the form upstream reads.
// Every user value is copied into the request's BifrostContext, and
// upstream's identity settlement reads the user and credential keys.
func stamp(ctx *fasthttp.RequestCtx, p *Principal) {
	ctx.SetUserValue(principalKey, p)
	// Upstream's setup lock and API/inference auth middlewares skip requests
	// marked as already authenticated.
	ctx.SetUserValue(schemas.IsAPIKeyAuthContextKey, true)
	if p.IsLocalAdmin() {
		ctx.SetUserValue(schemas.IsLocalAdminContextKey, true)
	}
	if p.SessionID != "" {
		ctx.SetUserValue(schemas.BifrostContextKeySessionToken, p.SessionID)
	}
	ctx.SetUserValue(schemas.BifrostContextKeyUserID, p.User.ID)
	ctx.SetUserValue(schemas.BifrostContextKeyUserName, p.User.Name)
	ctx.SetUserValue(schemas.BifrostContextKeyUserEmail, p.User.Email)
	if p.RoleID != 0 {
		// Upstream type-asserts this as uint.
		ctx.SetUserValue(schemas.BifrostContextKeyUserRoleID, p.RoleID)
	}
	ctx.SetUserValue(schemas.BifrostContextKeyAuthCredential, credential(p))
}

func credential(p *Principal) schemas.Credential {
	switch p.Kind {
	case CredAPIKey:
		return grant.NewCredential(grant.CredentialAPIKey, p.APIKeyID)
	case CredIDPToken:
		return grant.NewCredential(grant.CredentialIdentityToken, p.User.ID)
	default:
		return grant.NewCredential(grant.CredentialSessionToken, p.SessionID)
	}
}
