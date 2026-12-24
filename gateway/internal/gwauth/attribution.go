package gwauth

import (
	"context"

	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"
)

// stampOrg records where a user-credential caller sits (teams, business
// units, customers) in the governance context keys upstream's logging reads,
// so their log rows carry the same attribution a virtual key's would and DAC
// can find them by team, business unit and customer (09 §6). A virtual
// key's own team and customer are stamped by upstream's governance; a
// person's managed key is attributed by stampOwner.
func (h *Handler) stampOrg(ctx *fasthttp.RequestCtx, p *Principal) {
	if p != nil {
		h.stampOrgOf(p.User.ID, func(k schemas.BifrostContextKey, v any) { ctx.SetUserValue(k, v) })
	}
}

// stampOwner records whose managed key made the request: the user the way
// an identity token would, and where they sit.
func (h *Handler) stampOwner(ctx *schemas.BifrostContext, o profiles.Owner) {
	ctx.SetValue(schemas.BifrostContextKeyUserID, o.ID)
	ctx.SetValue(schemas.BifrostContextKeyUserName, o.Name)
	ctx.SetValue(schemas.BifrostContextKeyUserEmail, o.Email)
	h.stampOrgOf(o.ID, func(k schemas.BifrostContextKey, v any) { ctx.SetValue(k, v) })
}

func (h *Handler) stampOrgOf(userID string, put func(k schemas.BifrostContextKey, v any)) {
	if h.DAC == nil {
		return
	}
	c := context.Background()
	o := h.DAC.Org(c, userID)
	set := func(idKey, nameKey, idsKey, namesKey schemas.BifrostContextKey, table string, ids []string) {
		if len(ids) == 0 {
			return
		}
		names := h.DAC.Names(c, table, ids)
		put(idKey, ids[0])
		put(nameKey, names[0])
		put(idsKey, ids)
		put(namesKey, names)
	}
	set(schemas.BifrostContextKeyGovernanceTeamID, schemas.BifrostContextKeyGovernanceTeamName,
		schemas.BifrostContextKeyGovernanceTeamIDs, schemas.BifrostContextKeyGovernanceTeamNames, "governance_teams", o.Teams)
	set(schemas.BifrostContextKeyGovernanceBusinessUnitID, schemas.BifrostContextKeyGovernanceBusinessUnitName,
		schemas.BifrostContextKeyGovernanceBusinessUnitIDs, schemas.BifrostContextKeyGovernanceBusinessUnitNames, "gw_business_units", o.BusinessUnits)
	set(schemas.BifrostContextKeyGovernanceCustomerID, schemas.BifrostContextKeyGovernanceCustomerName,
		schemas.BifrostContextKeyGovernanceCustomerIDs, schemas.BifrostContextKeyGovernanceCustomerNames, "governance_customers", o.Customers)
}
