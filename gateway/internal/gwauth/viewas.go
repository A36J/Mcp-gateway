package gwauth

import (
	"context"
	"slices"

	"github.com/A36J/Mcp-gateway/gateway/internal/accounts"
	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
)

// View-as (06 §3, 09 §7.5): a dashboard session can look at the gateway as
// another user sees it, read-only. Permissions are the intersection of both
// users'; data is the viewed user's. Starting it needs Users:ViewAs and the
// user must be within the caller's own data.

const viewAsPath = "/api/gw/view-as"

// withViewAs loads the viewed user onto a session principal.
func (h *Handler) withViewAs(p *Principal, sess *store.Session) *Principal {
	if p == nil || sess == nil || sess.ViewAsUserID == nil || *sess.ViewAsUserID == "" {
		return p
	}
	var u store.User
	if h.Accounts.DB.First(&u, "id = ? AND status = ?", *sess.ViewAsUserID, "active").Error == nil {
		p.ViewAs = &u
	}
	return p
}

// viewedRole is the role that limits a view-as request.
func viewedRole(p *Principal) uint {
	if p.ViewAs == nil || p.ViewAs.RoleID == nil {
		return 0
	}
	return *p.ViewAs.RoleID
}

// startViewAs: POST /api/gw/view-as {"user_id"} (RBAC: Users:ViewAs).
func (h *Handler) startViewAs(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	if p.SessionID == "" {
		sendError(ctx, fasthttp.StatusBadRequest, "view-as is for dashboard sessions")
		return
	}
	if p.ViewAs != nil {
		sendError(ctx, fasthttp.StatusConflict, "already viewing as another user; stop first")
		return
	}
	var body userIDBody
	if !readJSON(ctx, &body) {
		return
	}
	var target store.User
	if h.db().First(&target, "id = ? AND status = ?", body.UserID, "active").Error != nil || !within(ctx, visibleUsers(ctx), target.ID, "user") {
		if ctx.Response.StatusCode() != fasthttp.StatusNotFound {
			sendError(ctx, fasthttp.StatusNotFound, "user not found")
		}
		return
	}
	if target.ID == p.User.ID || target.IsLocalAdmin {
		sendError(ctx, fasthttp.StatusBadRequest, "choose another user")
		return
	}
	if err := h.db().Model(&store.Session{}).Where("id = ?", p.SessionID).Update("view_as_user_id", target.ID).Error; err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not start view-as")
		return
	}
	lib.RecordAuditChange(ctx, "view_as.started", "user", target.ID, firstNonEmpty(target.Name, target.Email), nil, map[string]string{"viewed_user_id": target.ID})
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"view_as": map[string]string{"id": target.ID, "email": target.Email, "name": target.Name}})
}

// stopViewAs: DELETE /api/gw/view-as. Served before authorization, so the
// viewed user's permissions can't keep a session stuck in view-as.
func (h *Handler) stopViewAs(ctx *fasthttp.RequestCtx) {
	if !h.sameOrigin(ctx) {
		sendError(ctx, fasthttp.StatusForbidden, "cross-origin request refused")
		return
	}
	raw := string(ctx.Request.Header.Cookie(SessionCookie))
	sess, user, state, err := h.Accounts.ValidateSession(context.Background(), raw)
	if err != nil || sess == nil || state == accounts.SessionInvalid {
		sendError(ctx, fasthttp.StatusUnauthorized, "authentication required")
		return
	}
	h.db().Model(&store.Session{}).Where("id = ?", sess.ID).Update("view_as_user_id", nil)
	if sess.ViewAsUserID != nil {
		h.recordAuth(ctx, "view_as.stopped", user, "success", "stopped viewing as "+*sess.ViewAsUserID, sessionMethod(sess))
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Stopped viewing as another user"})
}

// viewAsAllows enforces read-only view-as and the permission intersection.
// It reports whether the request may continue.
func (h *Handler) viewAsAllows(ctx *fasthttp.RequestCtx, p *Principal, perm rbac.Permission) bool {
	if p.ViewAs == nil {
		return true
	}
	if !isSafeMethod(ctx) {
		sendError(ctx, fasthttp.StatusForbidden, "read-only while viewing as another user")
		return false
	}
	// The right to view as this user is re-checked on every request: losing
	// Users:ViewAs, or the user leaving the caller's data, ends the view.
	if !p.IsLocalAdmin() {
		if !h.RBAC.Allowed(p.RoleID, rbac.Permission{Resource: "Users", Operation: store.OpViewAs}) {
			sendError(ctx, fasthttp.StatusForbidden, "you can no longer view as another user; stop viewing to continue")
			return false
		}
		if v := h.DAC.Vis(context.Background(), p.User.ID, h.RBAC.Scope(p.RoleID, "Users")); v != nil && !slices.Contains(v.Users, p.ViewAs.ID) {
			sendError(ctx, fasthttp.StatusForbidden, "that user is no longer within your data; stop viewing to continue")
			return false
		}
	}
	if !h.RBAC.Allowed(viewedRole(p), perm) {
		sendError(ctx, fasthttp.StatusForbidden, "the user you are viewing as can't open this")
		return false
	}
	ctx.SetUserValue(schemas.BifrostContextKeyTargetUserID, p.ViewAs.ID)
	return true
}
