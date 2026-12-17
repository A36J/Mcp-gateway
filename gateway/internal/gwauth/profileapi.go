package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
)

// The access profile API (docs/openapi accessprofiles.yaml; note 10 §4),
// under /api/governance and its legacy /api aliases. Reads are limited to
// profiles the caller can see: all-data, or held by a visible user or
// group, or created by a visible user. Writes to a holder need the holder
// to be visible.

func (h *Handler) profileRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	if h.Profiles == nil {
		return nil
	}
	var out []gwRoute
	for _, base := range []string{"/api/governance", "/api"} {
		ap := base + "/access-profiles"
		out = append(out,
			r("GET", ap, h.listProfiles),
			r("POST", ap, h.createProfile),
			r("GET", ap+"/audit-logs", h.profileAuditLogs),
			r("GET", ap+"/{}", h.getProfile),
			r("PUT", ap+"/{}", h.updateProfile),
			r("DELETE", ap+"/{}", h.deleteProfile),
			r("PUT", ap+"/{}/activate", h.activateProfile(true)),
			r("PUT", ap+"/{}/deactivate", h.activateProfile(false)),
			r("POST", ap+"/{}/clone", h.cloneProfile),
			r("POST", ap+"/{}/propagate", h.propagateProfile),
			r("POST", ap+"/{}/roles", h.attachProfileRoles),
			r("DELETE", ap+"/{}/roles/{}", h.detachProfileRole),
			r("GET", ap+"/{}/versions", h.profileVersions),
			r("GET", ap+"/{}/versions/{}", h.profileVersion),
			r("GET", ap+"/{}/audit-logs", h.profileAuditLogs),
			r("GET", base+"/users/{}/access-profiles", h.userProfiles),
			r("POST", base+"/users/{}/access-profiles", h.assignUserProfile),
			r("DELETE", base+"/users/{}/access-profiles/{}", h.detachUserProfile),
			r("GET", base+"/users/{}/limits", h.userLimits),
			r("PUT", base+"/users/{}/access-profiles/{}/budgets/{}/override", h.overrideBudget(true)),
			r("DELETE", base+"/users/{}/access-profiles/{}/budgets/{}/override", h.overrideBudget(false)),
			r("GET", base+"/users/{}/virtual-keys", h.userKeys),
			r("POST", base+"/users/{}/virtual-keys", h.mintUserKey),
			r("POST", base+"/users/{}/access-profiles/{}/virtual-keys", h.mintUserKey),
			r("DELETE", base+"/users/{}/access-profiles/virtual-keys/{}", h.deleteUserKey),
		)
	}
	out = append(out, r("GET", "/api/governance/users/me/vk-creation-policy", h.vkCreationPolicy))
	for _, kind := range []struct{ path, kind string }{
		{"teams", store.HolderTeam}, {"customers", store.HolderCustomer}, {"business-units", store.HolderBusinessUnit},
	} {
		p := "/api/governance/" + kind.path + "/{}/access-profile"
		out = append(out,
			r("GET", p, h.entityProfile(kind.kind)),
			r("PUT", p, h.attachEntityProfile(kind.kind)),
			r("DELETE", p, h.detachEntityProfile(kind.kind)),
		)
	}
	return out
}

func (h *Handler) profileErr(ctx *fasthttp.RequestCtx, err error) {
	msg := err.Error()
	for _, p := range []string{"invalid: ", "conflict: "} {
		msg = strings.TrimPrefix(msg, p)
	}
	switch {
	case errors.Is(err, profiles.ErrNotFound):
		sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
	case errors.Is(err, profiles.ErrInvalid):
		sendError(ctx, fasthttp.StatusBadRequest, msg)
	case errors.Is(err, profiles.ErrConflict):
		sendError(ctx, fasthttp.StatusConflict, msg)
	default:
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the access profile")
	}
}

func profileID(s string) (uint, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint(n), err == nil && n > 0
}

func actor(p *Principal) string {
	if p == nil {
		return ""
	}
	return firstNonEmpty(p.User.Email, p.User.ID)
}

// profileVis is the caller's AccessProfiles visibility; nil means all.
func profileVis(ctx *fasthttp.RequestCtx) *dac.Vis {
	if req := dacFrom(ctx); req != nil {
		return req.VisFor("AccessProfiles")
	}
	return nil
}

// holderVisible reports whether the caller may see (and so act on) a
// holder.
func holderVisible(v *dac.Vis, kind, id string) bool {
	if v == nil {
		return true
	}
	switch kind {
	case store.HolderUser:
		return slices.Contains(v.Users, id)
	case store.HolderTeam:
		return slices.Contains(v.Teams, id) || slices.Contains(v.Org.Teams, id)
	case store.HolderBusinessUnit:
		return slices.Contains(v.BUs, id) || slices.Contains(v.Org.BusinessUnits, id)
	case store.HolderCustomer:
		return slices.Contains(v.Custs, id)
	}
	return false
}

// visibleProfileIDs lists the profiles a scoped caller may see; nil = all.
func (h *Handler) visibleProfileIDs(ctx *fasthttp.RequestCtx) []uint {
	v := profileVis(ctx)
	if v == nil {
		return nil
	}
	ids := []uint{}
	var insts []store.ProfileInstance
	h.db().Select("profile_id", "holder_kind", "holder_id").Find(&insts)
	for _, in := range insts {
		if holderVisible(v, in.HolderKind, in.HolderID) && !slices.Contains(ids, in.ProfileID) {
			ids = append(ids, in.ProfileID)
		}
	}
	var mine []store.AccessProfile
	if len(v.Users) > 0 {
		var users []store.User
		h.db().Select("id", "email").Where("id IN ?", v.Users).Find(&users)
		var refs []string
		for _, u := range users {
			refs = append(refs, u.ID, u.Email)
		}
		h.db().Select("id").Where("created_by IN ?", refs).Find(&mine)
	}
	for _, p := range mine {
		if !slices.Contains(ids, p.ID) {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

func (h *Handler) profileVisible(ctx *fasthttp.RequestCtx, id uint) bool {
	ids := h.visibleProfileIDs(ctx)
	return ids == nil || slices.Contains(ids, id)
}

// loadProfile reads a visible profile, answering 404 otherwise.
func (h *Handler) loadProfile(ctx *fasthttp.RequestCtx, raw string) (store.AccessProfile, bool) {
	id, ok := profileID(raw)
	if !ok || !h.profileVisible(ctx, id) {
		sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
		return store.AccessProfile{}, false
	}
	p, err := h.Profiles.Get(context.Background(), id)
	if err != nil {
		h.profileErr(ctx, err)
		return p, false
	}
	return p, true
}

func (h *Handler) listProfiles(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	args := ctx.QueryArgs()
	q := h.db().Model(&store.AccessProfile{})
	if ids := h.visibleProfileIDs(ctx); ids != nil {
		if len(ids) == 0 {
			q = q.Where("1 = 0")
		} else {
			q = q.Where("id IN ?", ids)
		}
	}
	if s := strings.TrimSpace(string(args.Peek("search"))); s != "" {
		q = q.Where("LOWER(name) LIKE ?", "%"+strings.ToLower(s)+"%")
	}
	if a := string(args.Peek("is_active")); a == "true" || a == "false" {
		q = q.Where("is_active = ?", a == "true")
	}
	var total int64
	q.Count(&total)
	limit, _ := strconv.Atoi(string(args.Peek("limit")))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset, _ := strconv.Atoi(string(args.Peek("offset")))
	offset = max(offset, 0)
	var rows []store.AccessProfile
	q.Order("name").Offset(offset).Limit(limit).Find(&rows)
	tags := []string{}
	if raw := string(args.Peek("tags")); raw != "" {
		if json.Unmarshal([]byte(raw), &tags) != nil {
			tags = strings.Split(raw, ",")
		}
	}
	out := []profiles.Profile{}
	for _, r := range rows {
		v := profiles.ViewOf(r)
		if len(tags) > 0 && !slices.ContainsFunc(tags, func(t string) bool { return slices.Contains(v.Tags, t) }) {
			continue
		}
		out = append(out, v)
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profiles": out, "count": len(out), "total_count": total, "limit": limit, "offset": offset})
}

func (h *Handler) createProfile(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in profiles.Input
	if !readJSON(ctx, &in) {
		return
	}
	row, err := h.Profiles.Create(context.Background(), in, actor(p))
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	v := profiles.ViewOf(row)
	lib.RecordAuditChange(ctx, "access_profile.created", "access_profile", strconv.Itoa(int(row.ID)), row.Name, nil, v)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": v})
}

type roleAttachment struct {
	ID              uint   `json:"id"`
	AccessProfileID uint   `json:"access_profile_id"`
	RoleID          uint   `json:"role_id"`
	RoleName        string `json:"role_name"`
	IsDefault       bool   `json:"is_default"`
}

func (h *Handler) getProfile(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var atts []store.ProfileRoleAttachment
	h.db().Where("profile_id = ?", row.ID).Find(&atts)
	roles := []roleAttachment{}
	for _, a := range atts {
		var r store.Role
		h.db().Select("name").First(&r, "id = ?", a.RoleID)
		roles = append(roles, roleAttachment{ID: a.ID, AccessProfileID: a.ProfileID, RoleID: a.RoleID, RoleName: r.Name, IsDefault: a.IsDefault})
	}
	users, _ := h.Profiles.Holders(context.Background(), row.ID)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": profiles.ViewOf(row), "roles": roles, "user_count": users})
}

func (h *Handler) updateProfile(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	before, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var in profiles.Input
	if !readJSON(ctx, &in) {
		return
	}
	row, err := h.Profiles.Update(context.Background(), before.ID, in, actor(p))
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	v := profiles.ViewOf(row)
	lib.RecordAuditChange(ctx, "access_profile.updated", "access_profile", params[0], row.Name, profiles.ViewOf(before), v)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": v})
}

func (h *Handler) deleteProfile(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	if err := h.Profiles.Delete(context.Background(), row.ID); err != nil {
		h.profileErr(ctx, err)
		return
	}
	lib.RecordAuditChange(ctx, "access_profile.deleted", "access_profile", params[0], row.Name, profiles.ViewOf(row), nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Access profile deleted"})
}

func (h *Handler) activateProfile(active bool) adminRoute {
	return func(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
		if !requireAllData(ctx, p, "activating or deactivating a profile") {
			return
		}
		before, ok := h.loadProfile(ctx, params[0])
		if !ok {
			return
		}
		row, err := h.Profiles.SetActive(context.Background(), before.ID, active, actor(p))
		if err != nil {
			h.profileErr(ctx, err)
			return
		}
		name := map[bool]string{true: "access_profile.activated", false: "access_profile.deactivated"}[active]
		lib.RecordAuditChange(ctx, name, "access_profile", params[0], row.Name,
			map[string]bool{"is_active": before.IsActive}, map[string]bool{"is_active": active})
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": profiles.ViewOf(row)})
	}
}

func (h *Handler) cloneProfile(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	src, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var in struct {
		Name        string  `json:"name"`
		Description *string `json:"description"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	row, err := h.Profiles.Clone(context.Background(), src.ID, in.Name, in.Description, actor(p))
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	v := profiles.ViewOf(row)
	lib.RecordAuditChange(ctx, "access_profile.created", "access_profile", strconv.Itoa(int(row.ID)), row.Name, nil, v)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": v})
}

func (h *Handler) propagateProfile(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var req profiles.PropagateRequest
	if !readJSON(ctx, &req) {
		return
	}
	if v := profileVis(ctx); v != nil {
		for _, u := range req.UserIDs {
			if !holderVisible(v, store.HolderUser, u) {
				sendError(ctx, fasthttp.StatusNotFound, "user not found")
				return
			}
		}
		req.Visible = func(kind, id string) bool { return holderVisible(v, kind, id) }
	}
	res, err := h.Profiles.Propagate(context.Background(), row.ID, req)
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	if res.Applied {
		lib.RecordAuditChange(ctx, "access_profile.propagated", "access_profile", params[0], row.Name, nil,
			map[string]any{"fields": res.Fields, "holders": res.UserIDs, "reset_usage": req.ResetUsage, "version": row.Version})
	}
	writeJSON(ctx, fasthttp.StatusOK, res)
}

type versionView struct {
	ID              uint      `json:"id"`
	AccessProfileID uint      `json:"access_profile_id"`
	Version         int       `json:"version"`
	Name            string    `json:"name"`
	Description     *string   `json:"description"`
	Snapshot        string    `json:"snapshot"`
	ChangedBy       string    `json:"changed_by"`
	CreatedAt       time.Time `json:"created_at"`
}

func toVersionView(v store.AccessProfileVersion) versionView {
	return versionView{ID: v.ID, AccessProfileID: v.ProfileID, Version: v.Version, Name: v.Name, Description: v.Description,
		Snapshot: v.Snapshot, ChangedBy: v.ChangedBy, CreatedAt: v.CreatedAt}
}

func (h *Handler) profileVersions(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var vs []store.AccessProfileVersion
	h.db().Where("profile_id = ?", row.ID).Order("version DESC").Find(&vs)
	out := []versionView{}
	for _, v := range vs {
		out = append(out, toVersionView(v))
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"versions": out})
}

func (h *Handler) profileVersion(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var v store.AccessProfileVersion
	if h.db().Where("profile_id = ? AND version = ?", row.ID, params[1]).Take(&v).Error != nil {
		sendError(ctx, fasthttp.StatusNotFound, "version not found")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"version": toVersionView(v)})
}

// profileAuditLogs serves a profile's history from the audit log, in the
// access-profile audit shape.
func (h *Handler) profileAuditLogs(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if h.Audit == nil || h.Audit.DB == nil {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"audit_logs": []any{}, "total_count": 0})
		return
	}
	q := scopeAudit(ctx, h.Audit.DB.Model(&store.AuditEvent{})).Where("event_name LIKE ? ESCAPE '\\'", "access\\_profile.%")
	if len(params) > 0 {
		if _, ok := h.loadProfile(ctx, params[0]); !ok {
			return
		}
		q = q.Where("target_id = ?", params[0])
	}
	var rows []store.AuditEvent
	q.Order("seq DESC").Limit(200).Find(&rows)
	out := []map[string]any{}
	for i, e := range rows {
		id, _ := strconv.Atoi(e.TargetID)
		var changes struct {
			Fields []struct {
				Path     string `json:"path"`
				Old, New any
			} `json:"fields"`
		}
		_ = json.Unmarshal([]byte(e.Changes), &changes)
		prev, next := map[string]any{}, map[string]any{}
		for _, f := range changes.Fields {
			if f.Old != nil {
				prev[f.Path] = f.Old
			}
			if f.New != nil {
				next[f.Path] = f.New
			}
		}
		pb, _ := json.Marshal(prev)
		nb, _ := json.Marshal(next)
		out = append(out, map[string]any{
			"id": len(rows) - i, "access_profile_id": id, "user_id": nil, "actor": firstNonEmpty(e.InitiatorName, e.InitiatorID),
			"action": e.EventName, "previous_values": string(pb), "new_values": string(nb), "metadata": nil, "created_at": e.EventTime,
		})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"audit_logs": out, "total_count": len(out)})
}

// targetUser resolves {u} ("me" is the caller) and checks it is visible.
func (h *Handler) targetUser(ctx *fasthttp.RequestCtx, p *Principal, raw string) (string, bool) {
	uid := raw
	if raw == "me" && p != nil {
		uid = p.User.ID
	}
	if v := profileVis(ctx); v != nil && !holderVisible(v, store.HolderUser, uid) {
		sendError(ctx, fasthttp.StatusNotFound, "user not found")
		return "", false
	}
	var n int64
	h.db().Model(&store.User{}).Where("id = ?", uid).Count(&n)
	if n == 0 {
		sendError(ctx, fasthttp.StatusNotFound, "user not found")
		return "", false
	}
	return uid, true
}

type userProfileView struct {
	ID               uint              `json:"id"`
	UserID           string            `json:"user_id"`
	ParentProfileID  *uint             `json:"parent_profile_id"`
	Name             string            `json:"name"`
	IsActive         bool              `json:"is_active"`
	ExpiresAt        *time.Time        `json:"expires_at"`
	ProfileVersion   int               `json:"profile_version"`
	Sources          []string          `json:"sources"`
	VirtualKeyIDs    []string          `json:"virtual_key_ids"`
	VirtualKeyValues map[string]string `json:"virtual_key_values"`
	Budgets          any               `json:"budgets"`
	RateLimit        any               `json:"rate_limit,omitempty"`
	Providers        any               `json:"providers,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

func (h *Handler) userProfiles(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	var insts []store.ProfileInstance
	h.db().Where("holder_kind = ? AND holder_id = ?", store.HolderUser, uid).Order("profile_id").Find(&insts)
	var keys []string
	h.db().Model(&store.VirtualKeyUser{}).Where("user_id = ?", uid).Pluck("virtual_key_id", &keys)
	if keys == nil {
		keys = []string{}
	}
	limits := map[uint]map[string]any{}
	for _, l := range h.ProfileLimits(context.Background(), store.HolderUser, uid) {
		limits[l["instance_id"].(uint)] = l
	}
	out := []userProfileView{}
	for _, in := range insts {
		prof, err := h.Profiles.Get(context.Background(), in.ProfileID)
		if err != nil {
			continue
		}
		pid := in.ProfileID
		var srcs []string
		for _, a := range h.Profiles.Assignments(context.Background(), uid, in.ProfileID) {
			srcs = append(srcs, a.Source)
		}
		out = append(out, userProfileView{ID: in.ID, UserID: uid, ParentProfileID: &pid, Name: prof.Name,
			IsActive: in.IsActive && prof.IsActive, ExpiresAt: in.ExpiresAt, ProfileVersion: in.ProfileVersion,
			Sources: srcs, VirtualKeyIDs: keys, VirtualKeyValues: map[string]string{},
			Budgets: limits[in.ID]["budgets"], RateLimit: limits[in.ID]["rate_limit"], Providers: limits[in.ID]["providers"],
			CreatedAt: in.CreatedAt, UpdatedAt: in.UpdatedAt})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profiles": out})
}

func (h *Handler) assignUserProfile(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	var in struct {
		ProfileID uint       `json:"profile_id"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	if h.refuseSelfGrant(ctx, p, "user.access_profile_assigned", store.HolderUser, uid) {
		return
	}
	if !h.profileVisible(ctx, in.ProfileID) {
		// A scoped caller may hand out a profile they can see, or one
		// nobody holds yet that they created; anything else is hidden.
		sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
		return
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		sendError(ctx, fasthttp.StatusBadRequest, "expires_at must be in the future")
		return
	}
	inst, _, err := h.Profiles.Assign(context.Background(), uid, in.ProfileID, store.SourceManual, actor(p), in.ExpiresAt)
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	lib.RecordAuditChange(ctx, "user.access_profile_assigned", "user", uid, uid, nil,
		map[string]any{"profile_id": in.ProfileID, "source": store.SourceManual, "expires_at": in.ExpiresAt})
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"message": "Access profile assigned", "id": inst.ID})
}

func (h *Handler) detachUserProfile(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	pid, ok := profileID(params[1])
	if !ok {
		sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
		return
	}
	as := h.Profiles.Assignments(context.Background(), uid, pid)
	if len(as) == 0 {
		sendError(ctx, fasthttp.StatusNotFound, "the user does not hold this profile")
		return
	}
	for _, a := range as {
		if a.Source == store.AssignIdP {
			sendError(ctx, fasthttp.StatusConflict, "this profile comes from the identity provider's mapping rules; change the rules instead")
			return
		}
	}
	var keysBefore []struct{ ID, Name string }
	h.db().Table("gw_virtual_key_users k").Select("k.virtual_key_id AS id, COALESCE(v.name, k.virtual_key_id) AS name").
		Joins("LEFT JOIN governance_virtual_keys v ON v.id = k.virtual_key_id").Where("k.user_id = ?", uid).Scan(&keysBefore)
	var names []string
	for _, a := range as {
		if _, err := h.Profiles.Unassign(context.Background(), uid, pid, a.Source); err != nil {
			h.profileErr(ctx, err)
			return
		}
	}
	var keysAfter []string
	h.db().Model(&store.VirtualKeyUser{}).Where("user_id = ?", uid).Pluck("virtual_key_id", &keysAfter)
	for _, k := range keysBefore {
		if !slices.Contains(keysAfter, k.ID) {
			names = append(names, k.Name)
		}
	}
	if names == nil {
		names = []string{}
	}
	lib.RecordAuditChange(ctx, "user.access_profile_detached", "user", uid, uid, map[string]any{"profile_id": pid}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"message": "Access profile detached", "deleted_vk_names": names, "deleted_vk_count": len(names)})
}

// userLimits reports a user's profiles with their budgets and rate
// limits and live usage.
func (h *Handler) userLimits(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	uid, ok := h.targetUser(ctx, p, params[0])
	if !ok {
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"user_id": uid, "profiles": h.ProfileLimits(context.Background(), store.HolderUser, uid)})
}

// vkCreationPolicy tells the dashboard whether the caller's new keys are
// governed by a profile (and which).
func (h *Handler) vkCreationPolicy(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	out := map[string]any{"has_access_profile": false}
	if p != nil {
		rank := map[string]int{store.AssignIdP: 0, store.AssignRole: 1, store.SourceManual: 2}
		var as []store.ProfileAssignment
		h.db().Where("user_id = ?", p.User.ID).Find(&as)
		best, bestRank := uint(0), 9
		for _, a := range as {
			if r := rank[a.Source]; r < bestRank || (r == bestRank && a.ProfileID < best) {
				best, bestRank = a.ProfileID, r
			}
		}
		if best != 0 {
			if prof, err := h.Profiles.Get(context.Background(), best); err == nil && prof.IsActive {
				out = map[string]any{"has_access_profile": true, "profile_name": prof.Name}
			}
		}
	}
	writeJSON(ctx, fasthttp.StatusOK, out)
}

func (h *Handler) groupVisible(ctx *fasthttp.RequestCtx, kind, id string) bool {
	res := map[string]string{store.HolderTeam: "Teams", store.HolderCustomer: "Customers", store.HolderBusinessUnit: "BusinessUnits"}[kind]
	req := dacFrom(ctx)
	if req == nil {
		return true
	}
	return holderVisible(req.VisFor(res), kind, id)
}

func (h *Handler) entityProfile(kind string) adminRoute {
	return func(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
		if !h.groupVisible(ctx, kind, params[0]) {
			sendError(ctx, fasthttp.StatusNotFound, "not found")
			return
		}
		prof, inst := h.Profiles.GroupProfile(context.Background(), kind, params[0])
		if prof == nil {
			writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": nil, "virtual_keys": []any{}})
			return
		}
		out := map[string]any{"id": prof.ID, "entity_type": kind, "entity_id": params[0], "name": prof.Name, "is_active": prof.IsActive}
		if inst != nil {
			out["instance_id"] = inst.ID
			out["profile_version"] = inst.ProfileVersion
		}
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"access_profile": out, "virtual_keys": []any{},
			"limits": h.ProfileLimits(context.Background(), kind, params[0])})
	}
}

func (h *Handler) attachEntityProfile(kind string) adminRoute {
	return func(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
		if !h.groupVisible(ctx, kind, params[0]) {
			sendError(ctx, fasthttp.StatusNotFound, "not found")
			return
		}
		if h.refuseSelfGrant(ctx, p, kind+".access_profile_attached", kind, params[0]) {
			return
		}
		var in struct {
			ProfileID uint `json:"profile_id"`
		}
		if !readJSON(ctx, &in) {
			return
		}
		if !h.profileVisible(ctx, in.ProfileID) {
			sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
			return
		}
		before, _ := h.Profiles.GroupProfile(context.Background(), kind, params[0])
		inst, err := h.Profiles.AttachGroup(context.Background(), kind, params[0], in.ProfileID)
		if err != nil {
			h.profileErr(ctx, err)
			return
		}
		var prev any
		if before != nil {
			prev = map[string]any{"profile_id": before.ID}
		}
		lib.RecordAuditChange(ctx, kind+".access_profile_attached", kind, params[0], params[0], prev, map[string]any{"profile_id": in.ProfileID})
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"message": "Access profile attached", "instance_id": inst.ID})
	}
}

func (h *Handler) detachEntityProfile(kind string) adminRoute {
	return func(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
		if !h.groupVisible(ctx, kind, params[0]) {
			sendError(ctx, fasthttp.StatusNotFound, "not found")
			return
		}
		before, _ := h.Profiles.GroupProfile(context.Background(), kind, params[0])
		if err := h.Profiles.DetachGroup(context.Background(), kind, params[0]); err != nil {
			if errors.Is(err, profiles.ErrNotFound) {
				sendError(ctx, fasthttp.StatusNotFound, "no access profile is attached")
				return
			}
			h.profileErr(ctx, err)
			return
		}
		var prev any
		if before != nil {
			prev = map[string]any{"profile_id": before.ID}
		}
		lib.RecordAuditChange(ctx, kind+".access_profile_detached", kind, params[0], params[0], prev, nil)
		writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Access profile detached"})
	}
}

// ProfileLimits lists a holder's copies with each line's budgets and rate
// limit, with live usage when the governance store holds them.
func (h *Handler) ProfileLimits(ctx context.Context, kind, id string) []map[string]any {
	out := []map[string]any{}
	var insts []store.ProfileInstance
	h.db().Where("holder_kind = ? AND holder_id = ?", kind, id).Order("profile_id").Find(&insts)
	for _, in := range insts {
		prof, err := h.Profiles.Get(ctx, in.ProfileID)
		if err != nil {
			continue
		}
		spec, _ := profiles.ParseSpec(in.Spec)
		var rows []store.InstanceLimit
		h.db().Where("instance_id = ?", in.ID).Find(&rows)
		byLine := map[string]store.InstanceLimit{}
		for _, r := range rows {
			byLine[r.Line] = r
		}
		entry := map[string]any{"profile_id": prof.ID, "profile_name": prof.Name, "instance_id": in.ID,
			"is_active": in.IsActive && prof.IsActive, "expires_at": in.ExpiresAt, "budgets": []any{}, "rate_limit": nil, "providers": []any{}}
		var providers []any
		for _, line := range spec.Lines() {
			lb, lr := h.lineLimits(ctx, byLine[line.Key], line)
			if line.Provider == "" {
				entry["budgets"], entry["rate_limit"] = lb, lr
				continue
			}
			providers = append(providers, map[string]any{"provider": line.Provider, "budgets": lb, "rate_limit": lr})
		}
		if providers != nil {
			entry["providers"] = providers
		}
		out = append(out, entry)
	}
	return out
}

func (h *Handler) lineLimits(ctx context.Context, row store.InstanceLimit, line profiles.Line) ([]map[string]any, map[string]any) {
	ids := map[string]string{}
	_ = json.Unmarshal([]byte(row.Budgets), &ids)
	budgets := []map[string]any{}
	for _, b := range line.Budgets {
		m := map[string]any{"id": ids[b.ID], "template_id": b.ID, "scope": b.Scope, "max_limit": b.MaxLimit,
			"reset_duration": b.ResetDuration, "current_usage": 0.0}
		if h.GovStore != nil && ids[b.ID] != "" {
			if live := h.GovStore.LoadBudget(ctx, ids[b.ID]); live != nil {
				m["current_usage"], m["last_reset"] = live.CurrentUsage, live.LastReset
				if live.HasActiveOverride() {
					m["override_amount"], m["override_mode"] = live.OverrideAmount, live.OverrideMode
					m["override_cycles_remaining"] = live.OverrideCyclesRemaining
				}
			}
		}
		budgets = append(budgets, m)
	}
	var rl map[string]any
	if line.RateLimit != nil {
		r := line.RateLimit
		rl = map[string]any{"token_max_limit": r.TokenMaxLimit, "token_reset_duration": r.TokenResetDuration,
			"request_max_limit": r.RequestMaxLimit, "request_reset_duration": r.RequestResetDuration,
			"token_current_usage": 0, "request_current_usage": 0}
		if h.GovStore != nil && row.RateLimitID != nil {
			rl["id"] = *row.RateLimitID
			if live := h.GovStore.LoadRateLimit(ctx, *row.RateLimitID); live != nil {
				rl["token_current_usage"], rl["request_current_usage"] = live.TokenCurrentUsage, live.RequestCurrentUsage
			}
		}
	}
	return budgets, rl
}

func (h *Handler) attachProfileRoles(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	if !requireAllData(ctx, p, "attaching roles") {
		return
	}
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	var in struct {
		RoleIDs         []uint `json:"role_ids"`
		IsDefault       bool   `json:"is_default"`
		ApplyToExisting bool   `json:"apply_to_existing"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	n, err := h.Profiles.AttachRoles(context.Background(), row.ID, in.RoleIDs, in.IsDefault, in.ApplyToExisting)
	if err != nil {
		h.profileErr(ctx, err)
		return
	}
	lib.RecordAuditChange(ctx, "access_profile.roles_attached", "access_profile", params[0], row.Name, nil,
		map[string]any{"role_ids": in.RoleIDs, "is_default": in.IsDefault, "apply_to_existing": in.ApplyToExisting})
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"message": "Roles attached", "users_applied": n})
}

func (h *Handler) detachProfileRole(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	if !requireAllData(ctx, p, "detaching a role") {
		return
	}
	row, ok := h.loadProfile(ctx, params[0])
	if !ok {
		return
	}
	rid, ok := profileID(params[1])
	if !ok {
		sendError(ctx, fasthttp.StatusNotFound, "role not attached")
		return
	}
	if err := h.Profiles.DetachRole(context.Background(), row.ID, rid); err != nil {
		if errors.Is(err, profiles.ErrNotFound) {
			sendError(ctx, fasthttp.StatusNotFound, "role not attached")
			return
		}
		h.profileErr(ctx, err)
		return
	}
	lib.RecordAuditChange(ctx, "access_profile.role_detached", "access_profile", params[0], row.Name, map[string]any{"role_id": rid}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Role detached"})
}

func (h *Handler) overrideBudget(set bool) adminRoute {
	return func(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
		uid, ok := h.targetUser(ctx, p, params[0])
		if !ok {
			return
		}
		pid, ok := profileID(params[1])
		if !ok {
			sendError(ctx, fasthttp.StatusNotFound, "access profile not found")
			return
		}
		if h.refuseSelfGrant(ctx, p, "budget.override_set", store.HolderUser, uid) {
			return
		}
		var in struct {
			Amount float64 `json:"amount"`
			Mode   string  `json:"mode"`
			Cycles int     `json:"cycles"`
		}
		if set {
			if !readJSON(ctx, &in) {
				return
			}
			if in.Amount <= 0 {
				sendError(ctx, fasthttp.StatusBadRequest, "amount must be greater than 0")
				return
			}
		}
		b, err := h.Profiles.Override(context.Background(), uid, pid, params[2], in.Amount, in.Mode, in.Cycles)
		if err != nil {
			if errors.Is(err, profiles.ErrNotFound) {
				sendError(ctx, fasthttp.StatusNotFound, "budget not found")
				return
			}
			h.profileErr(ctx, err)
			return
		}
		name := map[bool]string{true: "budget.override_set", false: "budget.override_removed"}[set]
		lib.RecordAuditChange(ctx, name, "budget", b.ID, uid, nil, map[string]any{"amount": in.Amount, "mode": in.Mode, "cycles": in.Cycles, "profile_id": pid})
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"budget": b, "effective_max_limit": b.EffectiveMaxLimit()})
	}
}

// unrestricted reports whether the caller holds all-data scope on res
// (ignoring the own-data narrowing of /me routes) or is the break-glass
// admin. Only such callers may change their own access, or act on
// holders and profiles beyond what they can see.
func unrestricted(ctx *fasthttp.RequestCtx, p *Principal, res string) bool {
	if p.IsLocalAdmin() {
		return true
	}
	req := dacFrom(ctx)
	return req == nil || req.Scope(res) == store.DACAll
}

// refuseSelfGrant refuses (decision 12, G-6) a scoped caller giving
// themselves access or money: assigning a profile to themselves,
// overriding their own budget, or attaching a profile to a group they
// belong to.
func (h *Handler) refuseSelfGrant(ctx *fasthttp.RequestCtx, p *Principal, action, kind, id string) bool {
	if p == nil || unrestricted(ctx, p, "AccessProfiles") {
		return false
	}
	self := false
	switch kind {
	case store.HolderUser:
		self = id == p.User.ID
	default:
		if req := dacFrom(ctx); req != nil && req.Resolver != nil {
			org := req.Resolver.Org(req.Ctx, p.User.ID)
			self = slices.Contains(org.Teams, id) || slices.Contains(org.BusinessUnits, id) || slices.Contains(org.Customers, id)
		}
	}
	if !self {
		return false
	}
	return h.refuseEscalation(ctx, p, action, &rbac.EscalationError{WiderScope: []string{"AccessProfiles"}})
}

// requireAllData answers 403 unless the caller is unrestricted on
// AccessProfiles: for writes that reach every holder of a profile.
func requireAllData(ctx *fasthttp.RequestCtx, p *Principal, what string) bool {
	if unrestricted(ctx, p, "AccessProfiles") {
		return true
	}
	sendError(ctx, fasthttp.StatusForbidden, what+" reaches every holder of the profile and needs all-data scope on access profiles")
	return false
}
