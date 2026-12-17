package gwauth

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// The read side of access profiles (note 10 §1.2): upstream's quota and
// list endpoints show a governed key's or group's profile limits in place
// of its own, and its model-config list names the profile behind each
// profile-owned row. Bootstrap copies some hooks before Install runs, so
// they read late-bound pointers and answer "nothing governs" until then.

var lateGov atomic.Pointer[profiles.Store]

func sourceOf(l profiles.GovLine) tables.SourceRef {
	return tables.SourceRef{SourceType: "access_profile", SourceID: strconv.Itoa(int(l.ProfileID)), SourceName: l.ProfileName}
}

// governedRows loads a Governing's budgets and rate limits with live usage.
func governedRows(ctx context.Context, db *gorm.DB, g *profiles.Governing) ([]handlers.SourcedBudget, []handlers.SourcedRateLimit) {
	var budgets []handlers.SourcedBudget
	var rates []handlers.SourcedRateLimit
	gov := lateGov.Load()
	for _, l := range g.Lines {
		var bs []tables.TableBudget
		if len(l.BudgetIDs) > 0 {
			db.WithContext(ctx).Where("id IN ?", l.BudgetIDs).Find(&bs)
		}
		var rl *tables.TableRateLimit
		if l.RateLimitID != "" {
			var r tables.TableRateLimit
			if db.WithContext(ctx).Where("id = ?", l.RateLimitID).Take(&r).Error == nil {
				rl = &r
			}
		}
		if gov != nil {
			var rls []*tables.TableRateLimit
			if rl != nil {
				rls = []*tables.TableRateLimit{rl}
			}
			gov.OverlayLiveUsage(ctx, [][]tables.TableBudget{bs}, rls)
		}
		src := sourceOf(l)
		if l.Provider != "" {
			src.SourceName = l.ProfileName + " / " + l.Provider
		}
		for _, b := range bs {
			budgets = append(budgets, handlers.SourcedBudget{TableBudget: b, SourceRef: src})
		}
		if rl != nil {
			rates = append(rates, handlers.SourcedRateLimit{TableRateLimit: *rl, SourceRef: src})
		}
	}
	return budgets, rates
}

// tightest merges rate limits per dimension: the smallest cap (with its
// usage) wins.
func tightest(rates []handlers.SourcedRateLimit) *tables.TableRateLimit {
	if len(rates) == 0 {
		return nil
	}
	out := rates[0].TableRateLimit
	for _, r := range rates[1:] {
		if r.TokenMaxLimit != nil && (out.TokenMaxLimit == nil || *r.TokenMaxLimit < *out.TokenMaxLimit) {
			out.TokenMaxLimit, out.TokenResetDuration, out.TokenCurrentUsage = r.TokenMaxLimit, r.TokenResetDuration, r.TokenCurrentUsage
		}
		if r.RequestMaxLimit != nil && (out.RequestMaxLimit == nil || *r.RequestMaxLimit < *out.RequestMaxLimit) {
			out.RequestMaxLimit, out.RequestResetDuration, out.RequestCurrentUsage = r.RequestMaxLimit, r.RequestResetDuration, r.RequestCurrentUsage
		}
	}
	return &out
}

// quotaResolver is upstream's ExternalQuotaBudgetResolver.
func quotaResolver(ctx context.Context, vk *tables.TableVirtualKey) (*handlers.ExternalQuotaBudgetResult, error) {
	svc, db := lateProfiles.Load(), lateDB.Load()
	if svc == nil || db == nil || vk == nil {
		return nil, nil
	}
	g := svc.KeyGoverning(ctx, vk.ID, deref(vk.TeamID), deref(vk.BusinessUnitID), deref(vk.CustomerID))
	if g == nil {
		return nil, nil
	}
	budgets, rates := governedRows(ctx, db, g)
	res := &handlers.ExternalQuotaBudgetResult{Budgets: budgets, RateLimit: tightest(rates), Managed: g.Managed, UsageUserID: g.UsageUserID}
	if len(rates) > 1 {
		res.RateLimits = rates
	}
	return res, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func toExternal(ctx context.Context, db *gorm.DB, g *profiles.Governing) handlers.ExternalGovernance {
	budgets, rates := governedRows(ctx, db, g)
	out := handlers.ExternalGovernance{RateLimit: tightest(rates)}
	for _, b := range budgets {
		out.Budgets = append(out.Budgets, b.TableBudget)
	}
	return out
}

func batchResolver(ctx context.Context, vks []*tables.TableVirtualKey) (map[string]handlers.ExternalGovernance, error) {
	out := map[string]handlers.ExternalGovernance{}
	svc, db := lateProfiles.Load(), lateDB.Load()
	if svc == nil || db == nil {
		return out, nil
	}
	for _, vk := range vks {
		if g := svc.KeyGoverning(ctx, vk.ID, deref(vk.TeamID), deref(vk.BusinessUnitID), deref(vk.CustomerID)); g != nil {
			out[vk.ID] = toExternal(ctx, db, g)
		}
	}
	return out, nil
}

func entityResolver(ctx context.Context, kind string, ids []string) (map[string]handlers.ExternalGovernance, error) {
	out := map[string]handlers.ExternalGovernance{}
	svc, db := lateProfiles.Load(), lateDB.Load()
	if svc == nil || db == nil {
		return out, nil
	}
	for _, id := range ids {
		if g := svc.GroupGoverning(ctx, kind, id); g != nil {
			out[id] = toExternal(ctx, db, g)
		}
	}
	return out, nil
}

// registerProfileResolvers registers the model-config label resolvers
// (package globals; called from Prepare).
func registerProfileResolvers() {
	managedBy := func(ctx context.Context, scopeID string) (tables.SourceRef, bool) {
		svc := lateProfiles.Load()
		id, err := strconv.ParseUint(scopeID, 10, 32)
		if svc == nil || err != nil {
			return tables.SourceRef{}, false
		}
		pid, name, _, _, ok := svc.InstanceSource(ctx, uint(id))
		if !ok {
			return tables.SourceRef{}, false
		}
		return tables.SourceRef{SourceType: "access_profile", SourceID: strconv.Itoa(int(pid)), SourceName: name}, true
	}
	scopeName := func(ctx context.Context, scopeID string) (string, bool) {
		svc, db := lateProfiles.Load(), lateDB.Load()
		id, err := strconv.ParseUint(scopeID, 10, 32)
		if svc == nil || db == nil || err != nil {
			return "", false
		}
		_, name, kind, holder, ok := svc.InstanceSource(ctx, uint(id))
		if !ok {
			return "", false
		}
		who := holder
		switch kind {
		case store.HolderUser:
			var u store.User
			if db.WithContext(ctx).Select("email", "name").Where("id = ?", holder).Take(&u).Error == nil {
				who = firstNonEmpty(u.Name, u.Email)
			}
		case store.HolderTeam, store.HolderCustomer:
			var row struct{ Name string }
			db.WithContext(ctx).Table("governance_"+kind+"s").Select("name").Where("id = ?", holder).Scan(&row)
			who = firstNonEmpty(row.Name, holder)
		case store.HolderBusinessUnit:
			var b store.BusinessUnit
			if db.WithContext(ctx).Select("name").Where("id = ?", holder).Take(&b).Error == nil {
				who = b.Name
			}
		}
		return who + " · " + name, true
	}
	for _, scope := range []string{tables.ModelConfigScopeAccessProfile, tables.ModelConfigScopeEntityAccessProfile} {
		handlers.RegisterManagedByResolver(scope, managedBy)
		handlers.RegisterScopeNameResolver(scope, scopeName)
	}
}

// lockedKeyFields are a managed key's fields its profile decides
// (note 10 §6.1): name, description, logging, metadata and is_active stay
// editable.
var lockedKeyFields = []string{"provider_configs", "budget", "budgets", "rate_limit", "mcp_configs", "virtual_mcps",
	"relay_configs", "relay_grants", "agent_grants", "team_id", "customer_id", "business_unit_id", "user_id", "allow_all_providers"}

// profileGuard refuses writes that would bypass a profile: editing a
// profile copy's model-config rows directly, and changing a managed key's
// governance fields (or a profile-governed group key's).
func (h *Handler) profileGuard(ctx *fasthttp.RequestCtx, _ *Principal) bool {
	method := string(ctx.Method())
	if method != "PUT" && method != "PATCH" && method != "DELETE" {
		return true
	}
	path := string(ctx.Path())
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) == 4 && segs[0] == "api" && segs[1] == "governance" && segs[2] == "model-configs" {
		var mc tables.TableModelConfig
		if h.db().Select("scope").Where("id = ?", segs[3]).Take(&mc).Error == nil &&
			(mc.Scope == tables.ModelConfigScopeAccessProfile || mc.Scope == tables.ModelConfigScopeEntityAccessProfile) {
			sendError(ctx, fasthttp.StatusConflict, "this limit belongs to an access profile; edit the profile and propagate it")
			return false
		}
		return true
	}
	if method == "PUT" && len(segs) == 4 && segs[0] == "api" && segs[1] == "governance" && segs[2] == "virtual-keys" && h.Profiles != nil {
		var vk tables.TableVirtualKey
		if h.db().Select("id", "team_id", "customer_id", "business_unit_id").Where("id = ?", segs[3]).Take(&vk).Error != nil {
			return true
		}
		g := h.Profiles.KeyGoverning(context.Background(), vk.ID, deref(vk.TeamID), deref(vk.BusinessUnitID), deref(vk.CustomerID))
		if g == nil {
			return true
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(ctx.PostBody(), &body) != nil {
			return true // upstream answers a bad body
		}
		for _, f := range lockedKeyFields {
			if _, ok := body[f]; ok {
				sendError(ctx, fasthttp.StatusConflict, "this key is governed by an access profile; "+f+" can't be changed on the key")
				return false
			}
		}
	}
	return true
}
