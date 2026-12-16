package gwauth

import (
	"context"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"
)

// stampOrg records where a user-credential caller sits (teams, business
// units, customers) in the governance context keys upstream's logging reads,
// so their log rows carry the same attribution a virtual key's would and DAC
// can find them by team, business unit and customer (09 §6). Virtual-key
// requests are left alone: upstream's governance stamps those.
func (h *Handler) stampOrg(ctx *fasthttp.RequestCtx, p *Principal) {
	if h.DAC == nil || p == nil {
		return
	}
	c := context.Background()
	o := h.DAC.Org(c, p.User.ID)
	set := func(idKey, nameKey, idsKey, namesKey schemas.BifrostContextKey, table string, ids []string) {
		if len(ids) == 0 {
			return
		}
		names := h.DAC.Names(c, table, ids)
		ctx.SetUserValue(idKey, ids[0])
		ctx.SetUserValue(nameKey, names[0])
		ctx.SetUserValue(idsKey, ids)
		ctx.SetUserValue(namesKey, names)
	}
	set(schemas.BifrostContextKeyGovernanceTeamID, schemas.BifrostContextKeyGovernanceTeamName,
		schemas.BifrostContextKeyGovernanceTeamIDs, schemas.BifrostContextKeyGovernanceTeamNames, "governance_teams", o.Teams)
	set(schemas.BifrostContextKeyGovernanceBusinessUnitID, schemas.BifrostContextKeyGovernanceBusinessUnitName,
		schemas.BifrostContextKeyGovernanceBusinessUnitIDs, schemas.BifrostContextKeyGovernanceBusinessUnitNames, "gw_business_units", o.BusinessUnits)
	set(schemas.BifrostContextKeyGovernanceCustomerID, schemas.BifrostContextKeyGovernanceCustomerName,
		schemas.BifrostContextKeyGovernanceCustomerIDs, schemas.BifrostContextKeyGovernanceCustomerNames, "governance_customers", o.Customers)
}
