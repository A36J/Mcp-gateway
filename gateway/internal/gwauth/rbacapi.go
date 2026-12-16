package gwauth

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// The role and permission API (docs/openapi paths/management/rbac.yaml and
// the users role/permissions paths), served by the gateway because upstream
// registers none of it. Every change that could grant something goes
// through the escalation guard (G-6): a caller can only hand out what they
// hold, at no wider data scope than their own.

var roleNameRE = regexp.MustCompile(`^[a-z][a-z0-9_.]*$`)

func (h *Handler) rbacRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	var out []gwRoute
	// Each route under its current path and its legacy alias.
	for _, base := range []struct{ rbac, users string }{
		{"/api/governance/rbac", "/api/governance/users"},
		{"/api", "/api/users"},
	} {
		out = append(out,
			r("GET", base.rbac+"/roles", h.listRoles),
			r("POST", base.rbac+"/roles", h.createRole),
			r("GET", base.rbac+"/roles/{}", h.getRole),
			r("PUT", base.rbac+"/roles/{}", h.updateRole),
			r("DELETE", base.rbac+"/roles/{}", h.deleteRole),
			r("GET", base.rbac+"/roles/{}/permissions", h.getRolePermissions),
			r("PUT", base.rbac+"/roles/{}/permissions", h.setRolePermissions),
			r("GET", base.rbac+"/resources", h.listResources),
			r("GET", base.rbac+"/operations", h.listOperations),
			r("GET", base.rbac+"/permissions", h.listPermissions),
			r("GET", base.users+"/me/permissions", h.myPermissions),
			r("PUT", base.users+"/{}/role", h.assignRole),
		)
	}
	return out
}

type roleView struct {
	ID              uint              `json:"id"`
	Name            string            `json:"name"`
	Description     string            `json:"description"`
	IsSystemRole    bool              `json:"is_system_role"`
	DAC             string            `json:"dac"`
	EntityDAC       map[string]string `json:"entity_dac,omitempty"`
	CreatedByUserID *string           `json:"created_by_user_id"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

func (h *Handler) roleView(db *gorm.DB, r store.Role) roleView {
	v := roleView{ID: r.ID, Name: r.Name, Description: r.Description, IsSystemRole: r.IsSystem, DAC: r.DAC,
		CreatedByUserID: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	var overrides []store.RoleDACOverride
	db.Where("role_id = ?", r.ID).Find(&overrides)
	if len(overrides) > 0 {
		v.EntityDAC = map[string]string{}
		for _, o := range overrides {
			v.EntityDAC[o.Resource] = o.DAC
		}
	}
	return v
}

// caller describes the principal for the escalation guard.
func (h *Handler) caller(p *Principal) rbac.Caller {
	if p.IsLocalAdmin() {
		return rbac.Caller{Unrestricted: true}
	}
	return rbac.Caller{
		Permissions: h.RBAC.Permissions(p.RoleID),
		Scope:       func(res string) string { return h.RBAC.Scope(p.RoleID, res) },
	}
}

// roleGrant reads what a role grants, straight from the database.
func roleGrant(db *gorm.DB, roleID uint) (rbac.Grant, error) {
	var role store.Role
	if err := db.First(&role, "id = ?", roleID).Error; err != nil {
		return rbac.Grant{}, err
	}
	g := rbac.Grant{Permissions: rbac.Set{}, DAC: role.DAC, EntityDAC: map[string]string{}}
	type row struct{ Resource, Operation string }
	var rows []row
	if err := db.Table("gw_role_permissions rp").Select("p.resource, p.operation").
		Joins("JOIN gw_permissions p ON p.id = rp.permission_id").Where("rp.role_id = ?", roleID).Scan(&rows).Error; err != nil {
		return rbac.Grant{}, err
	}
	for _, r := range rows {
		if g.Permissions[r.Resource] == nil {
			g.Permissions[r.Resource] = map[string]bool{}
		}
		g.Permissions[r.Resource][r.Operation] = true
	}
	var overrides []store.RoleDACOverride
	db.Where("role_id = ?", roleID).Find(&overrides)
	for _, o := range overrides {
		g.EntityDAC[o.Resource] = o.DAC
	}
	return g, nil
}

// refuseEscalation answers 403 privilege_escalation and reports it (the
// audit log records these at high severity once P3 lands).
func (h *Handler) refuseEscalation(ctx *fasthttp.RequestCtx, p *Principal, action string, err error) bool {
	var esc *rbac.EscalationError
	if !errors.As(err, &esc) {
		return false
	}
	ctx.SetUserValue(escalationKey, action)
	if h.OnEscalation != nil {
		h.OnEscalation(p, action, esc)
	}
	writeJSON(ctx, fasthttp.StatusForbidden, map[string]any{
		"is_bifrost_error": false,
		"status_code":      fasthttp.StatusForbidden,
		"error": map[string]any{
			"type":                "privilege_escalation",
			"message":             "this change would grant more than you hold",
			"missing_permissions": esc.Missing,
			"wider_scope":         esc.WiderScope,
		},
	})
	return true
}

func parseRoleID(ctx *fasthttp.RequestCtx, s string) (uint, bool) {
	id, err := strconv.ParseUint(s, 10, 32)
	if err != nil || id == 0 {
		sendError(ctx, fasthttp.StatusBadRequest, "invalid role id")
		return 0, false
	}
	return uint(id), true
}

func (h *Handler) loadRole(ctx *fasthttp.RequestCtx, param string) (*store.Role, bool) {
	id, ok := parseRoleID(ctx, param)
	if !ok {
		return nil, false
	}
	var role store.Role
	if err := h.db().First(&role, "id = ?", id).Error; err != nil {
		sendError(ctx, fasthttp.StatusNotFound, "role not found")
		return nil, false
	}
	return &role, true
}

// validEntityDAC checks per-resource scopes name known resources and scopes.
func validEntityDAC(ctx *fasthttp.RequestCtx, m map[string]string) bool {
	for res, dac := range m {
		if !slices.Contains(store.Resources, res) {
			sendError(ctx, fasthttp.StatusBadRequest, "unknown resource in entity_dac: "+res)
			return false
		}
		if !store.ValidDAC(dac) {
			sendError(ctx, fasthttp.StatusBadRequest, "invalid data access scope for "+res+": "+dac)
			return false
		}
	}
	return true
}

func replaceOverrides(tx *gorm.DB, roleID uint, m map[string]string) error {
	if err := tx.Where("role_id = ?", roleID).Delete(&store.RoleDACOverride{}).Error; err != nil {
		return err
	}
	for res, dac := range m {
		if err := tx.Create(&store.RoleDACOverride{RoleID: roleID, Resource: res, DAC: dac}).Error; err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) listRoles(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var roles []store.Role
	h.db().Order("id").Find(&roles)
	out := make([]roleView, 0, len(roles))
	for _, r := range roles {
		out = append(out, h.roleView(h.db(), r))
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"roles": out})
}

func (h *Handler) getRole(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	role, ok := h.loadRole(ctx, params[0])
	if !ok {
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"role": h.roleView(h.db(), *role)})
}

func (h *Handler) createRole(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var body struct {
		Name        string            `json:"name"`
		Description string            `json:"description"`
		DAC         string            `json:"dac"`
		EntityDAC   map[string]string `json:"entity_dac"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if len(body.Name) > 255 || !roleNameRE.MatchString(body.Name) {
		sendError(ctx, fasthttp.StatusBadRequest, "role name must match ^[a-z][a-z0-9_.]*$ (at most 255 characters)")
		return
	}
	// A new role sees its holders' own data until widened (upstream defaults
	// to all-data; narrower is the safe default, and the guard allows it).
	if body.DAC == "" {
		body.DAC = store.DACOwn
	}
	if !store.ValidDAC(body.DAC) {
		sendError(ctx, fasthttp.StatusBadRequest, "invalid data access scope: "+body.DAC)
		return
	}
	if !validEntityDAC(ctx, body.EntityDAC) {
		return
	}
	if h.refuseEscalation(ctx, p, "role.create", rbac.CheckGrant(h.caller(p), rbac.Grant{DAC: body.DAC, EntityDAC: body.EntityDAC})) {
		return
	}
	var taken int64
	h.db().Model(&store.Role{}).Where("LOWER(name) = LOWER(?)", body.Name).Count(&taken)
	if taken > 0 {
		sendError(ctx, fasthttp.StatusConflict, "a role with this name already exists")
		return
	}
	creator := p.User.ID
	role := store.Role{Name: body.Name, Description: body.Description, DAC: body.DAC, CreatedBy: &creator}
	err := h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&role).Error; err != nil {
			return err
		}
		return replaceOverrides(tx, role.ID, body.EntityDAC)
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not create the role")
		return
	}
	lib.RecordAuditChange(ctx, "role.created", "role", strconv.FormatUint(uint64(role.ID), 10), role.Name, nil, h.roleView(h.db(), role))
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"role": h.roleView(h.db(), role)})
}

func (h *Handler) updateRole(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	role, ok := h.loadRole(ctx, params[0])
	if !ok {
		return
	}
	before := h.roleView(h.db(), *role)
	var body struct {
		Name        *string            `json:"name"`
		Description *string            `json:"description"`
		DAC         *string            `json:"dac"`
		EntityDAC   *map[string]string `json:"entity_dac"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if body.Name != nil && *body.Name != role.Name {
		if role.IsSystem {
			sendError(ctx, fasthttp.StatusBadRequest, "system roles can't be renamed")
			return
		}
		if len(*body.Name) > 255 || !roleNameRE.MatchString(*body.Name) {
			sendError(ctx, fasthttp.StatusBadRequest, "role name must match ^[a-z][a-z0-9_.]*$ (at most 255 characters)")
			return
		}
		var taken int64
		h.db().Model(&store.Role{}).Where("LOWER(name) = LOWER(?) AND id <> ?", *body.Name, role.ID).Count(&taken)
		if taken > 0 {
			sendError(ctx, fasthttp.StatusConflict, "a role with this name already exists")
			return
		}
		role.Name = *body.Name
	}
	if body.Description != nil {
		role.Description = *body.Description
	}
	if body.DAC != nil {
		if !store.ValidDAC(*body.DAC) {
			sendError(ctx, fasthttp.StatusBadRequest, "invalid data access scope: "+*body.DAC)
			return
		}
		role.DAC = *body.DAC
	}
	g, err := roleGrant(h.db(), role.ID)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the role")
		return
	}
	g.DAC = role.DAC
	if body.EntityDAC != nil {
		if !validEntityDAC(ctx, *body.EntityDAC) {
			return
		}
		g.EntityDAC = *body.EntityDAC
	}
	// The role as it would stand must be within the caller: nobody edits a
	// role that grants more than they hold, even just its description.
	if h.refuseEscalation(ctx, p, "role.update", rbac.CheckGrant(h.caller(p), g)) {
		return
	}
	err = h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(role).Error; err != nil {
			return err
		}
		if before.Name != role.Name { // mapping rules name roles: keep them pointing here
			if err := tx.Model(&store.MappingRule{}).Where("kind = ? AND LOWER(target) = LOWER(?)", "role", before.Name).
				Update("target", role.Name).Error; err != nil {
				return err
			}
		}
		if body.EntityDAC != nil {
			return replaceOverrides(tx, role.ID, *body.EntityDAC)
		}
		return nil
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not update the role")
		return
	}
	h.RBAC.Invalidate(role.ID)
	lib.RecordAuditChange(ctx, "role.updated", "role", strconv.FormatUint(uint64(role.ID), 10), role.Name, before, h.roleView(h.db(), *role))
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"role": h.roleView(h.db(), *role)})
}

func (h *Handler) deleteRole(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	role, ok := h.loadRole(ctx, params[0])
	if !ok {
		return
	}
	if role.IsSystem {
		writeJSON(ctx, fasthttp.StatusForbidden, map[string]any{"error": "cannot delete system role"})
		return
	}
	g, err := roleGrant(h.db(), role.ID)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the role")
		return
	}
	if h.refuseEscalation(ctx, p, "role.delete", rbac.CheckGrant(h.caller(p), g)) {
		return
	}
	var holders int64
	h.db().Model(&store.User{}).Where("role_id = ?", role.ID).Count(&holders)
	if holders > 0 {
		sendError(ctx, fasthttp.StatusConflict, "the role is assigned to "+strconv.FormatInt(holders, 10)+" user(s); assign them another role first")
		return
	}
	err = h.db().Transaction(func(tx *gorm.DB) error {
		for _, m := range []any{&store.RolePermission{}, &store.RoleDACOverride{}} {
			if err := tx.Where("role_id = ?", role.ID).Delete(m).Error; err != nil {
				return err
			}
		}
		// Identity mapping rules naming the role stop matching; remove them.
		if err := tx.Where("kind = ? AND LOWER(target) = LOWER(?)", "role", role.Name).Delete(&store.MappingRule{}).Error; err != nil {
			return err
		}
		return tx.Delete(role).Error
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not delete the role")
		return
	}
	h.RBAC.Invalidate(role.ID)
	lib.RecordAuditChange(ctx, "role.deleted", "role", strconv.FormatUint(uint64(role.ID), 10), role.Name, h.roleView(h.db(), *role), nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Role deleted"})
}

type permissionView struct {
	ID        int    `json:"id"`
	Resource  string `json:"resource"`
	Operation string `json:"operation"`
}

func (h *Handler) getRolePermissions(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	role, ok := h.loadRole(ctx, params[0])
	if !ok {
		return
	}
	var out []permissionView
	h.db().Table("gw_permissions p").Select("p.id, p.resource, p.operation").
		Joins("JOIN gw_role_permissions rp ON rp.permission_id = p.id").Where("rp.role_id = ?", role.ID).
		Order("p.id").Scan(&out)
	if out == nil {
		out = []permissionView{}
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"permissions": out})
}

func (h *Handler) setRolePermissions(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	role, ok := h.loadRole(ctx, params[0])
	if !ok {
		return
	}
	var body struct {
		PermissionIDs *[]int `json:"permission_ids"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if body.PermissionIDs == nil {
		sendError(ctx, fasthttp.StatusBadRequest, "permission_ids is required")
		return
	}
	ids := slices.Compact(slices.Sorted(slices.Values(*body.PermissionIDs)))
	var perms []store.Permission
	if len(ids) > 0 {
		h.db().Where("id IN ?", ids).Find(&perms)
	}
	if len(perms) != len(ids) {
		sendError(ctx, fasthttp.StatusBadRequest, "unknown permission id")
		return
	}
	var beforePerms []string
	h.db().Table("gw_permissions p").Select("p.resource || ':' || p.operation").
		Joins("JOIN gw_role_permissions rp ON rp.permission_id = p.id").Where("rp.role_id = ?", role.ID).
		Order("p.id").Scan(&beforePerms)
	g, err := roleGrant(h.db(), role.ID)
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the role")
		return
	}
	// Both the role as it stands and as it would stand must be within the
	// caller: you can't strip a role above you, nor build one.
	if h.refuseEscalation(ctx, p, "role.permissions", rbac.CheckGrant(h.caller(p), g)) {
		return
	}
	g.Permissions = rbac.Set{}
	for _, pm := range perms {
		if g.Permissions[pm.Resource] == nil {
			g.Permissions[pm.Resource] = map[string]bool{}
		}
		g.Permissions[pm.Resource][pm.Operation] = true
	}
	if h.refuseEscalation(ctx, p, "role.permissions", rbac.CheckGrant(h.caller(p), g)) {
		return
	}
	err = h.db().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("role_id = ?", role.ID).Delete(&store.RolePermission{}).Error; err != nil {
			return err
		}
		for _, pm := range perms {
			if err := tx.Create(&store.RolePermission{RoleID: role.ID, PermissionID: pm.ID}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not update the permissions")
		return
	}
	h.RBAC.Invalidate(role.ID)
	after := make([]string, 0, len(perms))
	for _, pm := range perms {
		after = append(after, pm.Resource+":"+pm.Operation)
	}
	lib.RecordAuditChange(ctx, "role.permissions_updated", "role", strconv.FormatUint(uint64(role.ID), 10), role.Name,
		map[string]any{"permissions": beforePerms}, map[string]any{"permissions": after})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Permissions updated"})
}

func (h *Handler) listResources(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	type item struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	out := make([]item, 0, len(store.Resources))
	for i, r := range store.Resources {
		out = append(out, item{ID: i + 1, Name: r})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"resources": out})
}

func (h *Handler) listOperations(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	type item struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	var out []item
	seen := map[string]bool{}
	for _, pp := range store.Catalogue() {
		if !seen[pp.Operation] {
			seen[pp.Operation] = true
			out = append(out, item{ID: len(out) + 1, Name: pp.Operation})
		}
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"operations": out})
}

func (h *Handler) listPermissions(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	var out []permissionView
	h.db().Model(&store.Permission{}).Select("id, resource, operation").Order("id").Scan(&out)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"permissions": out})
}

// myPermissions is the caller's permission map, which the dashboard uses to
// show and hide what the caller can do. The break-glass admin has all.
func (h *Handler) myPermissions(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	out := map[string]map[string]bool{}
	var set rbac.Set
	if !p.IsLocalAdmin() {
		set = h.RBAC.Permissions(p.RoleID)
	}
	// Under view-as: what both users may do, and nothing that writes.
	var viewed rbac.Set
	if p.ViewAs != nil {
		viewed = h.RBAC.Permissions(viewedRole(p))
	}
	for _, pp := range store.Catalogue() {
		if out[pp.Resource] == nil {
			out[pp.Resource] = map[string]bool{}
		}
		ok := p.IsLocalAdmin() || set.Has(pp.Resource, pp.Operation)
		if p.ViewAs != nil {
			ok = ok && viewed.Has(pp.Resource, pp.Operation) && pp.Operation == store.OpView
		}
		out[pp.Resource][pp.Operation] = ok
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"permissions": out})
}

// assignRole sets a user's role. The caller must hold everything both the
// new role and the user's current role grant (so nobody demotes someone
// above them), and can't change their own role.
func (h *Handler) assignRole(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body struct {
		RoleID uint `json:"role_id"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if body.RoleID == 0 {
		sendError(ctx, fasthttp.StatusBadRequest, "role_id is required")
		return
	}
	var user store.User
	if err := h.db().First(&user, "id = ?", params[0]).Error; err != nil || !within(ctx, visibleUsers(ctx), user.ID, "user") {
		if err != nil {
			sendError(ctx, fasthttp.StatusNotFound, "user not found")
		}
		return
	}
	if user.IsLocalAdmin {
		sendError(ctx, fasthttp.StatusBadRequest, "the break-glass admin's role can't be changed")
		return
	}
	g, err := roleGrant(h.db(), body.RoleID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		sendError(ctx, fasthttp.StatusNotFound, "role not found")
		return
	}
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the role")
		return
	}
	c := h.caller(p)
	if h.refuseEscalation(ctx, p, "user.role", rbac.CheckAssign(c, p.User.ID, user.ID, g)) {
		return
	}
	if user.RoleID != nil {
		cur, err := roleGrant(h.db(), *user.RoleID)
		if err == nil && h.refuseEscalation(ctx, p, "user.role", rbac.CheckGrant(c, cur)) {
			return
		}
	}
	role := body.RoleID
	var beforeRole any
	var oldRole uint
	if user.RoleID != nil {
		beforeRole, oldRole = *user.RoleID, *user.RoleID
	}
	if err := h.db().Model(&user).Updates(map[string]any{"role_id": role, "role_source": "manual"}).Error; err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not assign the role")
		return
	}
	lib.RecordAuditChange(ctx, "user.role_assigned", "user", user.ID, firstNonEmpty(user.Name, user.Email),
		map[string]any{"role_id": beforeRole}, map[string]any{"role_id": role})
	if h.Profiles != nil {
		// The new role's default profile replaces the old role's.
		_ = h.Profiles.RoleChanged(context.Background(), user.ID, oldRole, role)
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Role assigned"})
}
