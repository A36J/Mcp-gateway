package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/org"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
)

// The org hierarchy API upstream leaves unregistered: business units,
// team and business-unit memberships, and customer links (docs/openapi
// businessunits.yaml, users.yaml team members, governanceextensions.yaml).
// Teams and customers themselves stay upstream's routes. Data scoping
// (DAC) on these is added with the DAC layer.

func (h *Handler) orgRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	if h.Org == nil {
		return nil
	}
	out := []gwRoute{
		r("GET", "/api/governance/business-units", h.listBusinessUnits),
		r("POST", "/api/governance/business-units", h.createBusinessUnit),
		r("GET", "/api/governance/business-units/{}", h.getBusinessUnit),
		r("PUT", "/api/governance/business-units/{}", h.updateBusinessUnit),
		r("DELETE", "/api/governance/business-units/{}", h.deleteBusinessUnit),
		r("GET", "/api/governance/business-units/{}/users", h.listBusinessUnitUsers),
		r("POST", "/api/governance/business-units/{}/users", h.addBusinessUnitUser),
		r("DELETE", "/api/governance/business-units/{}/users/{}", h.removeBusinessUnitUser),
		r("GET", "/api/governance/business-units/{}/customers", h.listBusinessUnitCustomers),
		r("POST", "/api/governance/business-units/{}/customers", h.linkBusinessUnitCustomer),
		r("DELETE", "/api/governance/business-units/{}/customers/{}", h.unlinkBusinessUnitCustomer),
		r("GET", "/api/governance/teams/{}/customers", h.listTeamCustomers),
		r("POST", "/api/governance/teams/{}/customers", h.linkTeamCustomer),
		r("DELETE", "/api/governance/teams/{}/customers/{}", h.unlinkTeamCustomer),
		r("GET", "/api/governance/customers/{}/teams", h.listCustomerTeams),
		r("GET", "/api/governance/customers/{}/business-units", h.listCustomerBusinessUnits),
	}
	for _, base := range []string{"/api/governance/teams", "/api/teams"} {
		out = append(out,
			r("GET", base+"/{}/members", h.listTeamMembers),
			r("POST", base+"/{}/members", h.addTeamMember),
			r("DELETE", base+"/{}/members/{}", h.removeTeamMember),
		)
	}
	for _, base := range []string{"/api/governance/users", "/api/users"} {
		out = append(out,
			r("GET", base+"/{}/teams", h.getUserTeams),
			r("PUT", base+"/{}/teams", h.setUserTeams),
		)
	}
	out = append(out, r("GET", "/api/customers/{}/teams", h.listCustomerTeams))
	return out
}

// orgError maps org errors to responses.
func orgError(ctx *fasthttp.RequestCtx, err error, what string) {
	switch {
	case errors.Is(err, org.ErrNotFound):
		sendError(ctx, fasthttp.StatusNotFound, what+" not found")
	case errors.Is(err, org.ErrConflict):
		sendError(ctx, fasthttp.StatusConflict, what+" already exists")
	case errors.Is(err, org.ErrInvalid):
		sendError(ctx, fasthttp.StatusBadRequest, "invalid "+what)
	default:
		sendError(ctx, fasthttp.StatusInternalServerError, "could not update the "+what)
	}
}

func paging(ctx *fasthttp.RequestCtx) (limit, offset int) {
	limit, offset = 20, 0
	if v, err := strconv.Atoi(string(ctx.QueryArgs().Peek("limit"))); err == nil && v > 0 {
		limit = min(v, 500)
	}
	if v, err := strconv.Atoi(string(ctx.QueryArgs().Peek("offset"))); err == nil && v >= 0 {
		offset = v
	}
	return
}

func bg() context.Context { return context.Background() }

// Visible-set helpers for the org API (DAC, decision 17): nil = all.
func visibleTeams(ctx *fasthttp.RequestCtx) []string {
	return visibleIDs(dacFrom(ctx), "Teams", func(v *dac.Vis) []string { return unionIDs(v.Teams, v.Org.Teams) })
}

func visibleBUs(ctx *fasthttp.RequestCtx) []string {
	return visibleIDs(dacFrom(ctx), "BusinessUnits", func(v *dac.Vis) []string { return unionIDs(v.BUs, v.Org.BusinessUnits) })
}

func visibleCustomers(ctx *fasthttp.RequestCtx) []string {
	return visibleIDs(dacFrom(ctx), "Customers", func(v *dac.Vis) []string { return v.Custs })
}

func visibleUsers(ctx *fasthttp.RequestCtx) []string {
	return visibleIDs(dacFrom(ctx), "Users", func(v *dac.Vis) []string { return v.Users })
}

// within reports whether id is in a visible set (nil set = all-data). A
// group outside the caller's data answers 404, as upstream's scoped stores do.
func within(ctx *fasthttp.RequestCtx, set []string, id, what string) bool {
	if set == nil || slices.Contains(set, id) {
		return true
	}
	sendError(ctx, fasthttp.StatusNotFound, what+" not found")
	return false
}

func unionIDs(a, b []string) []string {
	out := append([]string{}, a...)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func (h *Handler) listBusinessUnits(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	limit, offset := paging(ctx)
	items, total, err := h.Org.ListBusinessUnits(bg(), string(ctx.QueryArgs().Peek("search")), visibleBUs(ctx), limit, offset)
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, map[string]any{
			"id": it.ID, "name": it.Name, "user_count": it.UserCount, "customer_count": it.CustomerCount,
			"disable_content_logging": it.DisableContentLogging, "created_at": it.CreatedAt, "updated_at": it.UpdatedAt,
		})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"business_units": out, "count": len(out), "total_count": total, "limit": limit, "offset": offset})
}

func (h *Handler) getBusinessUnit(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	it, err := h.Org.BusinessUnit(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{
		"id": it.ID, "name": it.Name, "user_count": it.UserCount, "customer_count": it.CustomerCount,
		"disable_content_logging": it.DisableContentLogging, "created_at": it.CreatedAt, "updated_at": it.UpdatedAt,
	})
}

func (h *Handler) createBusinessUnit(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var body struct {
		Name                  string `json:"name"`
		DisableContentLogging *bool  `json:"disable_content_logging"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	bu, err := h.Org.CreateBusinessUnit(bg(), body.Name, body.DisableContentLogging, "", p.User.ID)
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	lib.RecordAuditChange(ctx, "business_unit.created", "business_unit", bu.ID, bu.Name, nil, bu)
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"id": bu.ID, "name": bu.Name})
}

// updateBusinessUnit changes only the content-logging decision (tri-state:
// absent leaves it, null clears it); renaming is refused, as upstream.
func (h *Handler) updateBusinessUnit(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	var raw map[string]json.RawMessage
	if !readJSON(ctx, &raw) {
		return
	}
	cur, err := h.Org.BusinessUnit(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	if n, ok := raw["name"]; ok {
		var name string
		if json.Unmarshal(n, &name) != nil || name != cur.Name {
			sendError(ctx, fasthttp.StatusBadRequest, "business units can't be renamed")
			return
		}
	}
	if v, ok := raw["disable_content_logging"]; ok {
		var value *bool
		if strings.TrimSpace(string(v)) != "null" {
			var b bool
			if json.Unmarshal(v, &b) != nil {
				sendError(ctx, fasthttp.StatusBadRequest, "disable_content_logging must be true, false or null")
				return
			}
			value = &b
		}
		after, err := h.Org.SetBusinessUnitContentLogging(bg(), params[0], value)
		if err != nil {
			orgError(ctx, err, "business unit")
			return
		}
		lib.RecordAuditChange(ctx, "business_unit.updated", "business_unit", cur.ID, cur.Name, cur.BusinessUnit, after)
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"id": cur.ID, "name": cur.Name})
}

func (h *Handler) deleteBusinessUnit(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	old, _ := h.Org.BusinessUnit(bg(), params[0])
	if err := h.Org.DeleteBusinessUnit(bg(), params[0]); err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	if old != nil {
		lib.RecordAuditChange(ctx, "business_unit.deleted", "business_unit", old.ID, old.Name, old.BusinessUnit, nil)
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Business unit deleted"})
}

func (h *Handler) listBusinessUnitUsers(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	limit, offset := paging(ctx)
	members, total, err := h.Org.BusinessUnitMembers(bg(), params[0], limit, offset)
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	users := make([]map[string]string, 0, len(members))
	for _, m := range members {
		users = append(users, map[string]string{"id": m.UserID, "name": m.Name, "email": m.Email, "source": m.Source})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"users": users, "count": len(users), "total_count": total, "limit": limit, "offset": offset})
}

type userIDBody struct {
	UserID string `json:"user_id"`
}

func (h *Handler) addBusinessUnitUser(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body userIDBody
	if !readJSON(ctx, &body) {
		return
	}
	if body.UserID == "" {
		sendError(ctx, fasthttp.StatusBadRequest, "user_id is required")
		return
	}
	if refuseSelfMembership(ctx, p, body.UserID) || !within(ctx, visibleBUs(ctx), params[0], "business unit") || !within(ctx, visibleUsers(ctx), body.UserID, "user") {
		return
	}
	if err := h.Org.AddBusinessUnitMember(bg(), params[0], body.UserID, "", p.User.ID); err != nil {
		orgError(ctx, err, "business unit or user")
		return
	}
	lib.RecordAuditChange(ctx, "business_unit.member_added", "business_unit", params[0], "", nil, map[string]string{"user_id": body.UserID})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "User assigned to business unit"})
}

func (h *Handler) removeBusinessUnitUser(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	if err := h.Org.RemoveBusinessUnitMember(bg(), params[0], params[1]); err != nil {
		orgError(ctx, err, "membership")
		return
	}
	lib.RecordAuditChange(ctx, "business_unit.member_removed", "business_unit", params[0], "", map[string]string{"user_id": params[1]}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "User removed from business unit"})
}

type customerIDBody struct {
	CustomerID string `json:"customer_id"`
}

func (h *Handler) listBusinessUnitCustomers(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") {
		return
	}
	refs, err := h.Org.BusinessUnitCustomers(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "business unit")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"customers": refs})
}

func (h *Handler) linkBusinessUnitCustomer(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body customerIDBody
	if !readJSON(ctx, &body) {
		return
	}
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") || !within(ctx, visibleCustomers(ctx), body.CustomerID, "customer") {
		return
	}
	if err := h.Org.LinkBusinessUnitCustomer(bg(), params[0], body.CustomerID, p.User.ID); err != nil {
		orgError(ctx, err, "business unit or customer")
		return
	}
	lib.RecordAuditChange(ctx, "business_unit.customer_attached", "business_unit", params[0], "", nil, map[string]string{"customer_id": body.CustomerID})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Customer attached"})
}

func (h *Handler) unlinkBusinessUnitCustomer(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleBUs(ctx), params[0], "business unit") || !within(ctx, visibleCustomers(ctx), params[1], "customer") {
		return
	}
	if err := h.Org.UnlinkBusinessUnitCustomer(bg(), params[0], params[1]); err != nil {
		orgError(ctx, err, "link")
		return
	}
	lib.RecordAuditChange(ctx, "business_unit.customer_detached", "business_unit", params[0], "", map[string]string{"customer_id": params[1]}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Customer detached"})
}

func (h *Handler) listTeamCustomers(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleTeams(ctx), params[0], "team") {
		return
	}
	refs, err := h.Org.TeamCustomers(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "team")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"customers": refs})
}

func (h *Handler) linkTeamCustomer(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body customerIDBody
	if !readJSON(ctx, &body) {
		return
	}
	if !within(ctx, visibleTeams(ctx), params[0], "team") || !within(ctx, visibleCustomers(ctx), body.CustomerID, "customer") {
		return
	}
	if err := h.Org.LinkTeamCustomer(bg(), params[0], body.CustomerID, p.User.ID); err != nil {
		orgError(ctx, err, "team or customer")
		return
	}
	lib.RecordAuditChange(ctx, "team.customer_attached", "team", params[0], "", nil, map[string]string{"customer_id": body.CustomerID})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Customer attached"})
}

func (h *Handler) unlinkTeamCustomer(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleTeams(ctx), params[0], "team") || !within(ctx, visibleCustomers(ctx), params[1], "customer") {
		return
	}
	if err := h.Org.UnlinkTeamCustomer(bg(), params[0], params[1]); err != nil {
		orgError(ctx, err, "link")
		return
	}
	lib.RecordAuditChange(ctx, "team.customer_detached", "team", params[0], "", map[string]string{"customer_id": params[1]}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Customer detached"})
}

func (h *Handler) listCustomerTeams(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleCustomers(ctx), params[0], "customer") {
		return
	}
	refs, err := h.Org.CustomerTeams(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "customer")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"teams": refs})
}

func (h *Handler) listCustomerBusinessUnits(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleCustomers(ctx), params[0], "customer") {
		return
	}
	refs, err := h.Org.CustomerBusinessUnits(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "customer")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"business_units": refs})
}

func (h *Handler) listTeamMembers(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleTeams(ctx), params[0], "team") {
		return
	}
	members, err := h.Org.TeamMembers(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "team")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"members": members})
}

func (h *Handler) addTeamMember(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body userIDBody
	if !readJSON(ctx, &body) {
		return
	}
	if body.UserID == "" {
		sendError(ctx, fasthttp.StatusBadRequest, "user_id is required")
		return
	}
	if refuseSelfMembership(ctx, p, body.UserID) || !within(ctx, visibleTeams(ctx), params[0], "team") || !within(ctx, visibleUsers(ctx), body.UserID, "user") {
		return
	}
	if err := h.Org.AddTeamMember(bg(), params[0], body.UserID, "", p.User.ID); err != nil {
		orgError(ctx, err, "team or user")
		return
	}
	lib.RecordAuditChange(ctx, "team.member_added", "team", params[0], "", nil, map[string]string{"user_id": body.UserID})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Member added"})
}

func (h *Handler) removeTeamMember(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleTeams(ctx), params[0], "team") {
		return
	}
	if err := h.Org.RemoveTeamMember(bg(), params[0], params[1]); err != nil {
		orgError(ctx, err, "membership")
		return
	}
	lib.RecordAuditChange(ctx, "team.member_removed", "team", params[0], "", map[string]string{"user_id": params[1]}, nil)
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Member removed"})
}

func (h *Handler) getUserTeams(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if !within(ctx, visibleUsers(ctx), params[0], "user") {
		return
	}
	teams, err := h.Org.UserTeams(bg(), params[0])
	if err != nil {
		orgError(ctx, err, "user")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"teams": teams})
}

func (h *Handler) setUserTeams(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	var body struct {
		TeamIDs *[]string `json:"team_ids"`
	}
	if !readJSON(ctx, &body) {
		return
	}
	if body.TeamIDs == nil {
		sendError(ctx, fasthttp.StatusBadRequest, "team_ids is required")
		return
	}
	if refuseSelfMembership(ctx, p, params[0]) || !within(ctx, visibleUsers(ctx), params[0], "user") {
		return
	}
	for _, t := range *body.TeamIDs {
		if !within(ctx, visibleTeams(ctx), t, "team") {
			return
		}
	}
	if err := h.Org.SetUserTeams(bg(), params[0], *body.TeamIDs, p.User.ID, visibleTeams(ctx)); err != nil {
		orgError(ctx, err, "user or team")
		return
	}
	lib.RecordAuditChange(ctx, "user.teams_updated", "user", params[0], "", nil, map[string]any{"team_ids": *body.TeamIDs})
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"message": "Teams updated"})
}

// afterUpstream keeps our org rows in step with changes made through
// upstream's own team and customer routes.
func (h *Handler) afterUpstream(ctx *fasthttp.RequestCtx, method, path string) {
	if h.Profiles != nil {
		h.profileAfterUpstream(ctx)
	}
	if h.Org == nil || ctx.Response.StatusCode() >= 300 {
		return
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segs) == 4 && segs[1] == "governance" && segs[2] == "teams" && method == "DELETE":
		h.Org.TeamDeleted(bg(), segs[3])
	case len(segs) == 4 && segs[1] == "governance" && segs[2] == "teams" && method == "PUT":
		h.Org.TeamSaved(bg(), segs[3])
		if prev, ok := ctx.UserValue(prevTeamCustomerKey).(string); ok {
			h.Org.TeamCustomerReplaced(bg(), segs[3], prev)
		}
	case len(segs) == 3 && segs[1] == "governance" && segs[2] == "teams" && method == "POST":
		var created struct {
			ID   string `json:"id"`
			Team struct {
				ID string `json:"id"`
			} `json:"team"`
		}
		if json.Unmarshal(ctx.Response.Body(), &created) == nil {
			h.Org.TeamSaved(bg(), firstNonEmpty(created.Team.ID, created.ID))
		}
	case len(segs) == 4 && segs[1] == "governance" && segs[2] == "customers" && method == "DELETE":
		h.Org.CustomerDeleted(bg(), segs[3])
	}
}

const prevTeamCustomerKey = "gw-prev-team-customer"

// beforeUpstream notes what afterUpstream needs to compare: a team's
// customer before upstream's update may move it.
func (h *Handler) beforeUpstream(ctx *fasthttp.RequestCtx, method, path string) {
	if h.Org == nil || method != "PUT" || !isOneBelow(path, "/api/governance/teams/") {
		return
	}
	ctx.SetUserValue(prevTeamCustomerKey, h.Org.TeamCustomer(bg(), path[len("/api/governance/teams/"):]))
}

// refuseSelfMembership stops a caller changing their own memberships, which
// would widen their own data access (P2a review R3). The break-glass admin
// may.
func refuseSelfMembership(ctx *fasthttp.RequestCtx, p *Principal, userID string) bool {
	if userID != p.User.ID || p.IsLocalAdmin() {
		return false
	}
	sendError(ctx, fasthttp.StatusForbidden, "you can't change your own memberships; ask another administrator")
	return true
}
