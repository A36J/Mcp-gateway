package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"
)

// keyMinter creates and deletes managed keys in upstream's store and
// memory (note 10 §6.1). A managed key has no provider configs or limits
// of its own: its owner's profiles decide.
type keyMinter struct{ s *upstream.BifrostHTTPServer }

func (k keyMinter) Mint(ctx context.Context, userID, name string, expires *time.Time) (string, string, error) {
	value := governance.GenerateVirtualKey()
	vk := tables.TableVirtualKey{
		ID: uuid.NewString(), Name: fmt.Sprintf("%s %s", name, uuid.NewString()[:6]), Value: *schemas.NewSecretVar(value),
		IsActive: schemas.Ptr(true), CreatedByUserID: &userID, ExpiresAt: expires,
	}
	if err := k.s.Config.ConfigStore.CreateVirtualKey(ctx, &vk); err != nil {
		return "", "", err
	}
	if err := k.s.ReloadVirtualKey(ctx, vk.ID); err != nil {
		return vk.ID, value, err
	}
	return vk.ID, value, nil
}

// Renew rotates with upstream's own rotator (the retired value's grace
// period is the configured one, normally none), then moves the expiry. In
// that order a failure can't bring an old value back to life.
func (k keyMinter) Renew(ctx context.Context, id string, expires time.Time) (string, error) {
	rot, err := handlers.NewVirtualKeyRotator(k.s.Config.ConfigStore, k.s, k.s.Config.LiveStore)
	if err != nil {
		return "", err
	}
	vk, err := rot.RotateVirtualKey(ctx, id)
	if vk == nil {
		return "", err
	}
	value := vk.Value.GetValue() // valid even if the reload failed: the next one repeats it
	if err := k.s.Config.ConfigStore.DB().WithContext(ctx).Table("governance_virtual_keys").Where("id = ?", id).Update("expires_at", expires).Error; err != nil {
		return "", err
	}
	return value, k.s.ReloadVirtualKey(ctx, id)
}

func (k keyMinter) Drop(ctx context.Context, id string) (string, error) {
	name := id
	if vk, err := k.s.Config.ConfigStore.GetVirtualKey(ctx, id); err == nil && vk != nil {
		name = vk.Name
	}
	if err := k.s.Config.ConfigStore.DeleteVirtualKey(ctx, id); err != nil {
		if errors.Is(err, configstore.ErrNotFound) {
			_ = k.s.RemoveVirtualKey(ctx, id)
			return name, fmt.Errorf("%w: %s", profiles.ErrKeyGone, id)
		}
		return name, err
	}
	return name, k.s.RemoveVirtualKey(ctx, id)
}

// userKeys lists a user's keys (GET /users/{u}/virtual-keys).
func (h *Handler) userKeys(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	var rows []struct {
		ID, Name string
		IsActive *bool
	}
	h.db().Table("governance_virtual_keys v").Select("v.id, v.name, v.is_active").
		Joins("JOIN gw_virtual_key_users k ON k.virtual_key_id = v.id").Where("k.user_id = ?", uid).Order("v.name").Scan(&rows)
	managed := false
	if h.Profiles != nil {
		managed = h.Profiles.KeyGovernedUser(context.Background(), uid)
	}
	out := []map[string]any{}
	for _, r := range rows {
		out = append(out, map[string]any{"id": r.ID, "name": r.Name, "is_active": r.IsActive == nil || *r.IsActive, "is_access_profile_managed": managed})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"virtual_keys": out})
}

// mintUserKey creates an extra managed key for a user holding a profile;
// the value is shown once.
func (h *Handler) mintUserKey(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(ctx.PostBody(), &in)
	if uid != p.User.ID && !unrestricted(ctx, p, "VirtualKeys") {
		// The value is shown once, to the caller: a scoped caller may not
		// mint a key that spends someone else's profile budget.
		sendError(ctx, fasthttp.StatusForbidden, "only the user, or a caller with all-data scope on virtual keys, may create a key for this user")
		return
	}
	if !h.Profiles.KeyGovernedUser(context.Background(), uid) {
		sendError(ctx, fasthttp.StatusNotFound, "the user holds no access profile")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "managed key"
	}
	id, value, err := h.Profiles.MintKey(context.Background(), uid, name)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not create the key")
		return
	}
	lib.RecordAuditChange(ctx, "virtual_key.created", "virtual_key", id, name, nil, map[string]any{"owner_user_id": uid, "managed": true})
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"virtual_key": map[string]string{"id": id, "name": name, "value": value}})
}

// deleteUserKey deletes one of a user's managed keys.
func (h *Handler) deleteUserKey(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	vkID := params[len(params)-1]
	var n int64
	h.db().Model(&store.VirtualKeyUser{}).Where("virtual_key_id = ? AND user_id = ?", vkID, uid).Count(&n)
	if n == 0 || h.Profiles.Keys == nil {
		sendError(ctx, fasthttp.StatusNotFound, "key not found")
		return
	}
	h.dropUserKey(ctx, uid, vkID)
}

// dropUserKey deletes a key the caller was checked to own or manage.
func (h *Handler) dropUserKey(ctx *fasthttp.RequestCtx, uid, vkID string) {
	name, err := h.Profiles.Keys.Drop(context.Background(), vkID)
	if err != nil && !errors.Is(err, profiles.ErrKeyGone) {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not delete the key")
		return
	}
	h.db().Where("virtual_key_id = ?", vkID).Delete(&store.VirtualKeyUser{})
	h.Profiles.Index.Bump()
	lib.RecordAuditChange(ctx, "virtual_key.deleted", "virtual_key", vkID, name, map[string]any{"owner_user_id": uid}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Key deleted"})
}

const standaloneKey = "gw-standalone-owner"

// standaloneGuard applies VirtualKeys:CreateStandalone (note 10 §6.1): a
// caller holding a profile but not the permission gets a key governed by
// their profile, owned by them, whatever the body asked for.
func (h *Handler) standaloneGuard(ctx *fasthttp.RequestCtx, p *Principal) bool {
	if p == nil || h.Profiles == nil || string(ctx.Method()) != "POST" || string(ctx.Path()) != "/api/governance/virtual-keys" {
		return true
	}
	if p.IsLocalAdmin() || h.RBAC.Allowed(p.RoleID, rbac.Permission{Resource: "VirtualKeys", Operation: store.OpCreateStandalone}) {
		return true
	}
	if !h.Profiles.KeyGovernedUser(context.Background(), p.User.ID) {
		return true
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(ctx.PostBody(), &body) != nil {
		return true
	}
	for _, f := range lockedKeyFields {
		delete(body, f)
	}
	b, _ := json.Marshal(body)
	ctx.Request.SetBody(b)
	ctx.SetUserValue(standaloneKey, p.User.ID)
	return true
}

// profileAfterUpstream attaches a key created under standaloneGuard to its
// creator.
func (h *Handler) profileAfterUpstream(ctx *fasthttp.RequestCtx) {
	// A managed key deleted through upstream's own route leaves its link
	// behind; drop it so the owner's key sync stays consistent.
	if string(ctx.Method()) == "DELETE" && ctx.Response.StatusCode() < 300 {
		if id, ok := strings.CutPrefix(string(ctx.Path()), "/api/governance/virtual-keys/"); ok && id != "" && !strings.Contains(id, "/") {
			if res := h.db().Where("virtual_key_id = ?", id).Delete(&store.VirtualKeyUser{}); res.RowsAffected > 0 {
				h.Profiles.Index.Bump()
			}
			return
		}
	}
	uid, ok := ctx.UserValue(standaloneKey).(string)
	if !ok || ctx.Response.StatusCode() >= 300 {
		return
	}
	var created struct {
		ID         string `json:"id"`
		VirtualKey struct {
			ID string `json:"id"`
		} `json:"virtual_key"`
	}
	if json.Unmarshal(ctx.Response.Body(), &created) != nil {
		return
	}
	id := firstNonEmpty(created.VirtualKey.ID, created.ID)
	if id == "" {
		return
	}
	h.db().Create(&store.VirtualKeyUser{VirtualKeyID: id, UserID: uid, CreatedAt: time.Now().UTC()})
	h.Profiles.Index.Bump()
}
