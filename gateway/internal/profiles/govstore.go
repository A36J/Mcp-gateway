package profiles

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/plugins/governance"
)

// Store is the governance store the gateway runs (note 10 §3): upstream's
// local store, with the answers to "which permits does this request
// carry" and "who pays" replaced so that access profiles grant and pay,
// and so that every team, business unit and linked customer above the
// caller is charged once.
type Store struct {
	*governance.LocalGovernanceStore
	Live  *livestore.Store
	Index *Index
	// OrgOf is the caller's teams, business units and customers.
	OrgOf func(ctx context.Context, userID string) dac.Org
	// StampOwner records the person a managed key belongs to on the
	// request, so logs, guardrails and data access know who it is, as for a
	// request made with their identity token.
	StampOwner func(ctx *schemas.BifrostContext, o Owner)
	// Intersect reports entity_access_profile_mode = intersect.
	Intersect func() bool
	Now       func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// group is one team, business unit or customer a request answers to.
type group struct{ kind, id string }

var groupPermit = map[string]grant.PermitType{
	store.HolderTeam:         grant.PermitTeamAccessProfile,
	store.HolderBusinessUnit: grant.PermitBusinessUnitAccessProfile,
	store.HolderCustomer:     grant.PermitCustomerAccessProfile,
}

// Holder kinds per group kind: own (total) line, provider line.
var groupKinds = map[string][2]grant.LimitHolderKind{
	store.HolderUser:         {grant.LimitHolderUserAccessProfile, grant.LimitHolderUserAccessProfileProviderConfig},
	store.HolderTeam:         {grant.LimitHolderTeamAccessProfile, grant.LimitHolderTeamAccessProfileProviderConfig},
	store.HolderBusinessUnit: {grant.LimitHolderBusinessUnitAccessProfile, grant.LimitHolderBusinessUnitAccessProfileProviderConfig},
	store.HolderCustomer:     {grant.LimitHolderCustomerAccessProfile, grant.LimitHolderCustomerAccessProfileProviderConfig},
}

// requestKey carries what ResolvePermits settled to GatherLimits.
type requestKey struct{}

type settled struct {
	userID string  // the user whose own copies may pay ("" for none)
	groups []group // every group the request answers to, each once
	vk     *registry.VirtualKey
	// ownLimits: the key's own limits count (not for a managed key, whose
	// own rows are untracked mirrors, nor an owner-governed group key).
	ownLimits bool
	// ownLogin: the key only accompanies the person's own provider login
	// (see ownlogin.go).
	ownLogin bool
}

// ResolvePermits implements governance.GovernanceStore.
func (s *Store) ResolvePermits(ctx *schemas.BifrostContext) ([]schemas.Permit, grant.CompositionMode, schemas.Permit, grant.CompositionMode) {
	snap := s.Index.Get(ctx)
	levelMode := grant.CompositionMode("")
	if s.Intersect != nil && s.Intersect() {
		levelMode = grant.Intersect
	}
	st := &settled{}
	ctx.SetValue(requestKey{}, st)
	var bases []schemas.Permit
	// managedDenied: a profile-governed key with nothing usable. Upstream
	// reads an empty permit list as unrestricted, so such a key gets an
	// inactive permit, which refuses the request.
	managedDenied := false
	if value := governance.PresentedVirtualKey(ctx); value != "" {
		vk, ok := s.GetVirtualKey(ctx, value)
		if !ok || vk == nil {
			return nil, "", nil, ""
		}
		s.StampVirtualKeyScope(ctx, vk)
		if vk.TeamID != "" {
			s.StampTeamContentLogging(ctx, vk.TeamID)
		}
		st.vk = vk
		if owner := snap.VKUser[vk.ID]; owner != "" {
			who := snap.Owners[owner]
			if who.ID != "" && s.StampOwner != nil {
				s.StampOwner(ctx, who)
			}
			if !who.Active {
				// A disabled or deleted person's keys stop with them.
				return []schemas.Permit{noPermit()}, levelMode, nil, ""
			}
			// A user's managed key: their copies plus their groups'.
			st.groups = s.userGroups(ctx, snap, owner)
			if snap.OwnLogin[vk.ID] {
				st.ownLogin = true
				closeProviderKeys(ctx)
			}
			// A key in gw_virtual_key_users is always a managed key: its
			// own fields are locked mirrors, so it never falls back to
			// them. With no usable copy (expired, profile deactivated) it
			// has only what the owner's groups give.
			st.userID = owner
			bases = append(bases, s.userPermits(ctx, snap, owner)...)
			if len(bases) == 0 {
				managedDenied = true
			}
			bases = append(bases, s.groupPermits(ctx, snap, st.groups, 1)...)
		} else {
			owner := keyOwner(vk)
			if owner.id != "" {
				st.groups = s.groupClosure(snap, owner)
			}
			if in := ownerInstance(snap, owner, s.now()); in != nil {
				// Owner-governed: the key follows its owner's profile.
				bases = append(bases, s.permit(ctx, snap, in, 0))
				bases = append(bases, s.groupPermits(ctx, snap, st.groups[1:], 1)...)
			} else if owner.id != "" && snap.GroupInstance(owner.kind, owner.id) != nil {
				// The owner's copy exists but is unusable (expired or
				// deactivated): the key's own fields were locked while it
				// was governed, so they don't come back.
				bases = append(bases, s.groupPermits(ctx, snap, st.groups[1:], 1)...)
				managedDenied = true
			} else {
				st.ownLimits = true
				bases = append(bases, s.vkPermit(ctx, vk))
			}
		}
	} else {
		id := ctx.Grant().Identity()
		if id == nil || id.User() == nil || id.User().ID == "" {
			return nil, "", nil, ""
		}
		uid := id.User().ID
		st.userID = uid
		st.groups = s.userGroups(ctx, snap, uid)
		bases = append(bases, s.userPermits(ctx, snap, uid)...)
		bases = append(bases, s.groupPermits(ctx, snap, st.groups, 1)...)
		if len(bases) == 0 {
			return nil, "", nil, "" // no profile: refused (upstream's model)
		}
	}
	if st.vk != nil && !st.ownLimits {
		if own := s.endedKey(ctx, st.vk); own != nil {
			// First, so that the refusal is worded from it. What the
			// profiles grant stays beside it: routing finds a provider for a
			// bare model name in it, before the refusal.
			bases = append([]schemas.Permit{own}, bases...)
		}
	}
	if managedDenied && len(bases) == 0 {
		bases = append(bases, noPermit())
	}
	return bases, levelMode, nil, ""
}

// noPermit grants nothing. Upstream reads an empty permit list as
// unrestricted, so a refusal has to be said out loud.
func noPermit() schemas.Permit {
	return grant.NewPermit(grant.PermitAccessProfile, "none", "access profile", false, false, nil, nil)
}

func keyOwner(vk *registry.VirtualKey) group {
	switch {
	case vk.TeamID != "":
		return group{store.HolderTeam, vk.TeamID}
	case vk.BusinessUnitID != "":
		return group{store.HolderBusinessUnit, vk.BusinessUnitID}
	case vk.CustomerID != "":
		return group{store.HolderCustomer, vk.CustomerID}
	}
	return group{}
}

func ownerInstance(snap *Snapshot, owner group, now time.Time) *Instance {
	if owner.id == "" {
		return nil
	}
	if in := snap.GroupInstance(owner.kind, owner.id); in != nil && snap.Usable(in, now) {
		return in
	}
	return nil
}

// groupClosure is a group and the customers linked to it, the group first.
func (s *Store) groupClosure(snap *Snapshot, g group) []group {
	out := []group{g}
	var custs []string
	switch g.kind {
	case store.HolderTeam:
		custs = snap.TeamCustomers[g.id]
	case store.HolderBusinessUnit:
		custs = snap.BUCustomers[g.id]
	}
	for _, c := range custs {
		out = append(out, group{store.HolderCustomer, c})
	}
	return out
}

// userGroups are every team and business unit of the user and every
// customer linked to them, each once.
func (s *Store) userGroups(ctx context.Context, snap *Snapshot, userID string) []group {
	if s.OrgOf == nil {
		return nil
	}
	o := s.OrgOf(ctx, userID)
	var out []group
	for _, t := range o.Teams {
		out = append(out, group{store.HolderTeam, t})
	}
	for _, b := range o.BusinessUnits {
		out = append(out, group{store.HolderBusinessUnit, b})
	}
	for _, c := range o.Customers {
		out = append(out, group{store.HolderCustomer, c})
	}
	return out
}

func (s *Store) userPermits(ctx *schemas.BifrostContext, snap *Snapshot, userID string) []schemas.Permit {
	var out []schemas.Permit
	now := s.now()
	for _, in := range snap.UserInstances(userID) {
		if snap.Usable(in, now) {
			out = append(out, s.permit(ctx, snap, in, 0))
		}
	}
	return out
}

func (s *Store) groupPermits(ctx *schemas.BifrostContext, snap *Snapshot, groups []group, level int) []schemas.Permit {
	var out []schemas.Permit
	now := s.now()
	for _, g := range groups {
		if in := snap.GroupInstance(g.kind, g.id); in != nil && snap.Usable(in, now) {
			out = append(out, s.permit(ctx, snap, in, level))
		}
	}
	return out
}

// endedKey is the key's own permit when the key has expired or is switched
// off, and nil while it may be used. A profile decides what a governed key
// reaches, never for how long: upstream words the refusal from this permit.
func (s *Store) endedKey(ctx *schemas.BifrostContext, vk *registry.VirtualKey) schemas.Permit {
	if vk.Active && !vk.IsExpiredAt(s.now()) {
		return nil
	}
	return s.vkPermit(ctx, vk)
}

// vkPermit is the key's own permit, as upstream builds it.
func (s *Store) vkPermit(ctx *schemas.BifrostContext, vk *registry.VirtualKey) schemas.Permit {
	bases, _, _, _ := s.LocalGovernanceStore.ResolvePermits(ctx)
	for _, p := range bases {
		if p != nil && p.ID() == vk.ID {
			return p
		}
	}
	return grant.NewPermit(grant.PermitVirtualKey, vk.ID, vk.Name, false, false, nil, nil)
}

// permit builds the permit a copy confers. Its ID is the copy's, which is
// also the scope_id of the copy's model configs, so upstream's
// PermitModelLimits and routing find the copy's limits by it.
func (s *Store) permit(ctx *schemas.BifrostContext, snap *Snapshot, in *Instance, level int) schemas.Permit {
	p := snap.Profiles[in.ProfileID]
	name, allowAll := "", false
	if p != nil {
		name, allowAll = p.Name, p.AllowAllProviders
		if p.DisableContentLogging != nil {
			schemas.StampContentLoggingDecision(ctx, schemas.BifrostContextKeyAccessProfileDisableContentLogging, *p.DisableContentLogging)
		}
	}
	if in.Spec.AllowAllProviders != nil {
		// The copy's own flag: a profile edit reaches holders only
		// through propagate.
		allowAll = *in.Spec.AllowAllProviders
	}
	typ := grant.PermitAccessProfile
	if in.HolderKind != store.HolderUser {
		typ = groupPermit[in.HolderKind]
	}
	weight := 1.0
	var providers []schemas.ProviderPermit
	for _, pc := range in.Spec.ProviderConfigs {
		allowed := schemas.WhiteList(pc.AllowedModels)
		if pc.AllModelsAllowed {
			allowed = schemas.WhiteList{grant.Wildcard}
		}
		w := weight
		providers = append(providers, schemas.ProviderPermit{Provider: pc.ProviderName, AllowedModels: allowed,
			KeyIDs: schemas.WhiteList{grant.Wildcard}, Weight: &w})
	}
	var mcp []schemas.MCPPermit
	var relays []schemas.RelayPermit
	if allowAll && s.Live != nil {
		providers = governance.AppendAllProviderPermits(providers, governance.ConfiguredProviderNames(s.Live))
	}
	st, _ := ctx.Value(requestKey{}).(*settled)
	ownLogin := st != nil && st.ownLogin
	if ownLogin {
		providers, allowAll = ownLoginProviders(providers), false
	}
	if s.Live != nil {
		names := governance.MCPClientNames(s.Live)
		acc := governance.NewMCPToolAccumulator(len(in.Spec.MCPConfigs) + len(in.Spec.VirtualMCPs))
		for _, c := range in.Spec.MCPConfigs {
			acc.GrantClientTools(c.MCPClientID, names[c.MCPClientID], c.ToolsToExecute)
		}
		for _, l := range in.Spec.VirtualMCPs {
			if v, ok := s.Live.Collections.VirtualMCPs.Get(registry.VirtualMCPKey(l.VirtualMCPID)); ok && v.Enabled {
				def := v.TableVirtualMCP
				acc.AddVirtualMCP(&def)
				governance.RecordGrantedVirtualMCP(ctx, &def)
			}
		}
		mcp, _ = governance.MCPPermitsOf(acc, names)
		mcp = governance.AppendMCPPermitsAllowedByDefault(mcp, acc.ConfiguredClients(), governance.MCPClientsAllowedByDefault(s.Live))
	}
	for _, r := range in.Spec.RelayConfigs {
		if ownLogin {
			break // a relay adds the gateway's own credentials
		}
		relays = append(relays, schemas.RelayPermit{Relay: r.RelayName, Routes: schemas.WhiteList(r.Routes)})
	}
	active := p != nil && p.Active && in.Active
	expired := in.ExpiresAt != nil && !in.ExpiresAt.After(s.now())
	return grant.NewPermit(typ, idString(in.ID), name, active, expired, providers, mcp,
		grant.WithAllowAllProviders(allowAll), grant.WithRelayPermits(relays),
		grant.WithAgentPermits(in.Spec.AgentGrants), grant.WithLevel(level))
}

// GatherLimits implements governance.GovernanceStore: the deployment's
// limits, then the key's own (when they count), then ONE of the user's
// copies (the payer rule), then every group, each once.
func (s *Store) GatherLimits(ctx *schemas.BifrostContext, access schemas.Access, provider schemas.ModelProvider, model string) ([]schemas.Limit, []schemas.Limit, error) {
	st, _ := ctx.Value(requestKey{}).(*settled)
	if st != nil && st.ownLogin {
		// The provider bills the person, so no limit of ours applies.
		return nil, nil, checkOwnLogin(ctx, provider)
	}
	budgets, rates := s.GlobalProviderLimits(ctx, provider)
	gb, gr := s.GlobalModelLimits(ctx, provider, model)
	budgets, rates = append(budgets, gb...), append(rates, gr...)
	if access == nil {
		return budgets, rates, nil
	}
	snap := s.Index.Get(ctx)
	if st == nil {
		st = &settled{ownLimits: true}
	}
	add := func(b, r []schemas.Limit) { budgets, rates = append(budgets, b...), append(rates, r...) }
	for _, p := range access.Bases() {
		if p != nil && p.Type() == string(grant.PermitVirtualKey) && st.ownLimits {
			if vk := st.vk; vk != nil && vk.ID == p.ID() {
				// The key's own limits; its groups are charged below.
				add(grant.LimitsHeldBy(grant.LimitHolderVirtualKey, vk.ID, vk.Name, "", "", vk.BudgetIDs...),
					grant.LimitsHeldBy(grant.LimitHolderVirtualKey, vk.ID, vk.Name, "", "", vk.RateLimitID))
			}
			add(s.PermitModelLimits(ctx, p, provider, model))
		}
	}
	for _, p := range access.PermitsForModel(string(provider), model) {
		if p != nil && p.Type() == string(grant.PermitVirtualKey) && st.ownLimits {
			add(s.PermitProviderLimits(ctx, p, provider))
		}
	}
	// The personal payer: one copy among those that allow the pair.
	if payer := s.pickPayer(ctx, snap, access, provider, model); payer != nil {
		add(s.instanceLimits(ctx, snap, payer, provider, model))
	}
	// Every group above the request, each once: its copy's lines that
	// cover the pair, or its own (legacy) limits.
	seen := map[group]bool{}
	for _, g := range st.groups {
		if seen[g] {
			continue
		}
		seen[g] = true
		if in := snap.GroupInstance(g.kind, g.id); in != nil && snap.Usable(in, s.now()) {
			add(s.instanceLimits(ctx, snap, in, provider, model))
			continue
		}
		add(s.legacyLimits(ctx, snap, g))
	}
	return budgets, rates, nil
}

// pickPayer applies the personal payer rule (06 §4 [G]): among the user's
// copies whose permit allows the pair, the most specific allow (model,
// then provider, then allow-all), then the first with room, by profile ID.
// When none has room, the first candidate is returned so the refusal names
// it (decision 18, D3). nil when no copy of the user's allows the pair:
// group profiles pay alone.
func (s *Store) pickPayer(ctx *schemas.BifrostContext, snap *Snapshot, access schemas.Access, provider schemas.ModelProvider, model string) *Instance {
	var cands []*Instance
	for _, p := range access.PermitsForModel(string(provider), model) {
		if p == nil || p.Type() != string(grant.PermitAccessProfile) {
			continue
		}
		if in := snap.Instances[parseID(p.ID())]; in != nil {
			cands = append(cands, in)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	spec := func(in *Instance) int {
		for _, pc := range in.Spec.ProviderConfigs {
			if pc.ProviderName != string(provider) {
				continue
			}
			if slices.Contains(pc.AllowedModels, model) {
				return 0
			}
			return 1
		}
		return 2
	}
	slices.SortStableFunc(cands, func(a, b *Instance) int {
		if d := spec(a) - spec(b); d != 0 {
			return d
		}
		return int(a.ProfileID) - int(b.ProfileID)
	})
	for _, in := range cands {
		b, r := s.instanceLimits(ctx, snap, in, provider, model)
		if d, err := s.CheckRateLimits(ctx, r, nil, nil); err != nil || d != governance.DecisionAllow {
			continue
		}
		if d, err := s.CheckBudgets(ctx, b, nil); err != nil || d != governance.DecisionAllow {
			continue
		}
		return in
	}
	return cands[0]
}

func parseID(s string) uint {
	var n uint
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint(c-'0')
	}
	return n
}

// instanceLimits are a copy's lines covering the pair, named for the
// profile so a refusal says which profile ran out.
func (s *Store) instanceLimits(ctx context.Context, snap *Snapshot, in *Instance, provider schemas.ModelProvider, model string) ([]schemas.Limit, []schemas.Limit) {
	b, r := s.ScopedModelLimits(ctx, ScopeFor(in.HolderKind), idString(in.ID), groupKinds[in.HolderKind][0], provider, model)
	name := ""
	if p := snap.Profiles[in.ProfileID]; p != nil {
		name = p.Name
	}
	rename := func(ls []schemas.Limit) []schemas.Limit {
		for i := range ls {
			line := snap.Lines[ls[i].HolderID].Line
			ls[i].HolderName = name
			if prov, ok := strings.CutPrefix(line, "provider:"); ok {
				ls[i].HolderKind = string(groupKinds[in.HolderKind][1])
				ls[i].HolderName = name + " / " + prov
			}
		}
		return ls
	}
	return rename(b), rename(r)
}

// legacyLimits are a group's own budgets and rate limit (no profile).
func (s *Store) legacyLimits(ctx context.Context, snap *Snapshot, g group) ([]schemas.Limit, []schemas.Limit) {
	var bIDs, rIDs []string
	var kind grant.LimitHolderKind
	name := g.id
	switch g.kind {
	case store.HolderTeam:
		kind, name = grant.LimitHolderTeam, s.GetTeamName(ctx, g.id)
		for _, b := range s.CollectTeamBudgets(ctx, g.id) {
			bIDs = append(bIDs, b.ID)
		}
		for _, r := range s.CollectTeamRateLimits(ctx, g.id) {
			rIDs = append(rIDs, r.ID)
		}
	case store.HolderCustomer:
		kind, name = grant.LimitHolderCustomer, s.GetCustomerName(ctx, g.id)
		for _, b := range s.CollectCustomerBudgets(ctx, g.id) {
			bIDs = append(bIDs, b.ID)
		}
		for _, r := range s.CollectCustomerRateLimits(ctx, g.id) {
			rIDs = append(rIDs, r.ID)
		}
	case store.HolderBusinessUnit:
		kind = grant.LimitHolderBusinessUnit
		bIDs = snap.BUBudgets[g.id]
		if r := snap.BURateLimit[g.id]; r != "" {
			rIDs = []string{r}
		}
	}
	if name == "" {
		name = g.id
	}
	return grant.LimitsHeldBy(kind, g.id, name, "", "", bIDs...), grant.LimitsHeldBy(kind, g.id, name, "", "", rIDs...)
}

// GetBudgetAndRateLimitStatus implements governance.GovernanceStore over
// this store's GatherLimits (the embedded one would call its own).
func (s *Store) GetBudgetAndRateLimitStatus(ctx *schemas.BifrostContext, provider schemas.ModelProvider, model string, budgetBaselines map[string]float64, tokenBaselines map[string]int64, requestBaselines map[string]int64) *governance.BudgetAndRateLimitStatus {
	budgets, rates, _ := s.GatherLimits(ctx, ctx.Grant().Access(), provider, model)
	status := &governance.BudgetAndRateLimitStatus{}
	for _, l := range budgets {
		b := s.LoadBudget(ctx, l.ID)
		if b == nil {
			continue
		}
		if m := b.EffectiveMaxLimit(); m > 0 {
			status.BudgetPercentUsed = max(status.BudgetPercentUsed, (b.CurrentUsage+budgetBaselines[b.ID])/m*100)
		}
	}
	for _, l := range rates {
		r := s.LoadRateLimit(ctx, l.ID)
		if r == nil {
			continue
		}
		if r.TokenMaxLimit != nil && *r.TokenMaxLimit > 0 {
			status.RateLimitTokenPercentUsed = max(status.RateLimitTokenPercentUsed,
				float64(r.TokenCurrentUsage+tokenBaselines[r.ID])/float64(*r.TokenMaxLimit)*100)
		}
		if r.RequestMaxLimit != nil && *r.RequestMaxLimit > 0 {
			status.RateLimitRequestPercentUsed = max(status.RateLimitRequestPercentUsed,
				float64(r.RequestCurrentUsage+requestBaselines[r.ID])/float64(*r.RequestMaxLimit)*100)
		}
	}
	return status
}

var _ governance.GovernanceStore = (*Store)(nil)
