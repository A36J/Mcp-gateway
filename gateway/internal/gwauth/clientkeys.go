package gwauth

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
)

// A person's own app keys (/api/governance/users/me/client-keys). A desktop
// app signs the person in at the identity provider and trades that token
// here for a key governed by their access profile. No VirtualKeys permission
// is needed: the routes only ever touch the caller's own app keys. The keys
// are short-lived, so a person who can no longer sign in loses access even
// if nobody revokes anything.
const (
	clientKeyLifetime = 7 * 24 * time.Hour
	maxClientKeys     = 20
	maxClientKeyName  = 100
)

// Error codes the app can act on, in error.code.
const (
	codeInvalidToken    = "invalid_token"
	codeSignInRefused   = "signin_refused"
	codeNoRole          = "no_role"
	codeNoAccessProfile = "no_access_profile"
	codeKeyNotFound     = "key_not_found"
	codeTooManyKeys     = "too_many_keys"
)

// Kinds of app key. A gateway key runs on the gateway's provider keys, a
// subscription key only on the person's own Claude or ChatGPT login.
const (
	keyKindGateway      = "gateway"
	keyKindSubscription = "subscription"
)

func keyKind(ownLogin bool) string {
	if ownLogin {
		return keyKindSubscription
	}
	return keyKindGateway
}

type clientKeyView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	OwnLogin  bool       `json:"-"`
	Value     string     `json:"value,omitempty"`
	IsActive  *bool      `json:"is_active,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (h *Handler) clientKeyRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	if h.Profiles == nil {
		return nil
	}
	const base = "/api/governance/users/me/client-keys"
	return []gwRoute{
		r("GET", base, h.listClientKeys),
		r("POST", base, h.createClientKey),
		r("POST", base+"/{}/renew", h.renewClientKey),
		r("DELETE", base+"/{}", h.revokeClientKey),
	}
}

func (h *Handler) clientKeyRows(uid string) []clientKeyView {
	out := []clientKeyView{}
	h.db().Table("gw_virtual_key_users k").
		Select("v.id, k.client_name AS name, k.own_login, v.is_active, k.created_at, v.expires_at").
		Joins("JOIN governance_virtual_keys v ON v.id = k.virtual_key_id").
		Where("k.user_id = ? AND k.client_name <> ''", uid).Order("k.created_at, v.id").Scan(&out)
	for i := range out {
		out[i].Kind = keyKind(out[i].OwnLogin)
	}
	return out
}

func (h *Handler) listClientKeys(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	uid := p.User.ID
	if p.ViewAs != nil {
		uid = p.ViewAs.ID
	}
	rows := h.clientKeyRows(uid)
	for i := range rows {
		active := rows[i].IsActive == nil || *rows[i].IsActive
		rows[i].IsActive = &active
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"client_keys": rows})
}

// holdsProfile refuses, with a code the app can show, a caller without a
// usable access profile.
func (h *Handler) holdsProfile(ctx *fasthttp.RequestCtx, uid string) bool {
	if h.Profiles.Keys != nil && h.Profiles.KeyGovernedUser(context.Background(), uid) {
		return true
	}
	sendErrorCode(ctx, fasthttp.StatusForbidden, codeNoAccessProfile, "your account has no access profile; ask an administrator for one")
	return false
}

func (h *Handler) createClientKey(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if len(ctx.PostBody()) > 0 && json.Unmarshal(ctx.PostBody(), &in) != nil {
		sendError(ctx, fasthttp.StatusBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > maxClientKeyName {
		sendError(ctx, fasthttp.StatusBadRequest, "name is required, at most 100 characters: say which device or app the key is for")
		return
	}
	if in.Kind != "" && in.Kind != keyKindGateway && in.Kind != keyKindSubscription {
		sendError(ctx, fasthttp.StatusBadRequest, "kind must be gateway or subscription")
		return
	}
	ownLogin := in.Kind == keyKindSubscription
	uid := p.User.ID
	if !h.holdsProfile(ctx, uid) {
		return
	}
	now := h.Accounts.Now()
	live := 0
	for _, k := range h.clientKeyRows(uid) {
		if k.ExpiresAt != nil && now.Before(*k.ExpiresAt) {
			live++
		}
	}
	if live >= maxClientKeys {
		sendErrorCode(ctx, fasthttp.StatusConflict, codeTooManyKeys, "you have 20 app keys; revoke one you no longer use")
		return
	}
	expires := now.Add(clientKeyLifetime).UTC().Truncate(time.Second)
	id, value, err := h.Profiles.MintClientKey(context.Background(), uid, name, ownLogin, expires)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not create the key")
		return
	}
	lib.RecordAuditChange(ctx, "virtual_key.created", "virtual_key", id, name, nil, map[string]any{"owner_user_id": uid, "client": true, "kind": keyKind(ownLogin), "expires_at": expires})
	writeJSON(ctx, fasthttp.StatusCreated, map[string]any{"client_key": clientKeyView{ID: id, Name: name, Kind: keyKind(ownLogin), Value: value, ExpiresAt: &expires}})
}

// ownClientKey finds the caller's app key named in the path.
func (h *Handler) ownClientKey(ctx *fasthttp.RequestCtx, uid, id string) (clientKeyView, bool) {
	for _, k := range h.clientKeyRows(uid) {
		if k.ID == id {
			return k, true
		}
	}
	sendErrorCode(ctx, fasthttp.StatusNotFound, codeKeyNotFound, "no such key among your app keys")
	return clientKeyView{}, false
}

func (h *Handler) renewClientKey(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid := p.User.ID
	k, ok := h.ownClientKey(ctx, uid, params[0])
	if !ok || !h.holdsProfile(ctx, uid) {
		return
	}
	// A key an administrator switched off stays off: renewing it would only
	// hand the app a value that doesn't work.
	if k.IsActive != nil && !*k.IsActive {
		sendErrorCode(ctx, fasthttp.StatusConflict, "key_disabled", "an administrator disabled this key")
		return
	}
	expires := h.Accounts.Now().Add(clientKeyLifetime).UTC().Truncate(time.Second)
	value, err := h.Profiles.Keys.Renew(context.Background(), k.ID, expires)
	if err != nil {
		if h.Logger != nil {
			h.Logger.Error("gateway: renewing app key %s: %v", k.ID, err)
		}
		sendError(ctx, fasthttp.StatusInternalServerError, "could not renew the key; try again")
		return
	}
	lib.RecordAuditChange(ctx, "virtual_key.rotated", "virtual_key", k.ID, k.Name, map[string]any{"expires_at": k.ExpiresAt}, map[string]any{"expires_at": expires})
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"client_key": clientKeyView{ID: k.ID, Name: k.Name, Kind: k.Kind, Value: value, ExpiresAt: &expires}})
}

func (h *Handler) revokeClientKey(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	if k, ok := h.ownClientKey(ctx, p.User.ID, params[0]); ok {
		h.dropUserKey(ctx, p.User.ID, k.ID)
	}
}
