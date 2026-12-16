# Access profiles integration (P2b): how profiles reach upstream's governance

Scope: plan phase P2b (decision 2). Sources: upstream Apache-2.0 code in the
fork worktree, `docs/openapi`, notes 01/03/06/08/09. File:line references are
to the fork at the time of writing (`dev@fa9d850` + gateway layer).

## 0. Summary (read this first)

1. **Upstream already has the whole access-profile vocabulary in OSS code**,
   and enforcement is designed to be supplied by a **custom
   `GovernanceStore`**, not by the HTTP resolvers:
   - permit kinds `access_profile`, `team_access_profile`,
     `business_unit_access_profile`, `customer_access_profile`
     (`framework/grant/permit.go:30-48`);
   - limit holder kinds for each, with `_provider_config` / `_model_config`
     variants (`framework/grant/limit.go:28-90`);
   - model-config scopes `access_profile` and `entity_access_profile`
     (`framework/configstore/tables/modelconfig.go:17-22`), which the
     governance store already maps permits onto (`plugins/governance/store.go:3914-3977`);
   - the seams `ResolvePermits`, `GatherLimits`, `HolderLimits`
     ("the seam a deployment reimplements", `store.go:141-230`, `:1913-1926`),
     and `governance.InitFromStore` (`plugins/governance/main.go:253-300`).
2. **The HTTP resolvers (`ExternalQuotaBudgetResolver` and friends) are
   read-path only**: quota display, list sorting, the managed-key lock. They do
   not enforce or charge anything.
3. **Charging can be left entirely to upstream.** Every budget and rate-limit
   row in `governance_budgets` / `governance_rate_limits` is loaded into the
   live store, counted, reset and dumped by ID whatever owns it
   (`framework/livestore/registry/limits.go:15-30`). So each profile
   *instance* materialises as **real upstream rows**: one
   `governance_model_configs` row per budget line, scope `access_profile`
   (user instance) or `entity_access_profile` (group instance),
   `scope_id` = instance ID, owning `governance_budgets` rows
   (`model_config_id`) and one `governance_rate_limits` row. Upstream then
   checks, charges (`ChargeBudgets`, `store.go:4037`), resets and persists
   usage itself. **We need no usage tables** (06 §4 `gw_budget_usage` /
   `gw_rate_limit_usage` are dropped).
4. **What we must write** is a wrapper store (`profiles.Store`, embedding
   `*governance.LocalGovernanceStore`) that overrides `ResolvePermits`,
   `GatherLimits`, `HolderLimits`, `PermitProviderLimits`,
   `CheckProviderCandidateExclusion`, `GetBudgetAndRateLimitStatus` to
   implement 06 §4's rules (union of profiles; one personal instance pays;
   every team, BU and linked customer pays once).
5. **The one awkward part (not cleanly add-only): installing the store.**
   Bootstrap always builds the OSS plugin with `governance.Init`
   (`server/plugins.go:147-162`, `:351-356`). We replace it after Bootstrap,
   before `Start`, with `InitFromStore` + `SyncLoadedPlugin` (upstream's own
   reload path, `server.go:2399-2431`), and then **rebuild the routing plugin**,
   which captured the old governance plugin at Init
   (`server/plugins.go:180-185`, `plugins/routing/main.go:138-150`). Least-bad
   option and its risks: §5.
6. Upstream's "enterprise-mode limit check" is
   `governance.RegisterLegacyLimitGuard` (`plugins/governance/main.go:35-75`):
   a group that holds a profile may not have its own budgets or rate limit.
   It is consulted during **Bootstrap** (config reconcile,
   `lib/config.go:10534`, `:10610`) and by the team/customer update handlers
   (`handlers/governance.go:3895`, `:4343`), so it is registered in
   `gwauth.Prepare` with a pool captured through `storehooks`.

## 1. Every upstream hook, and what we return

### 1.1 Enforcement hooks (the request path)

| Hook | Signature / where | Captured | Our implementation | Failure |
| --- | --- | --- | --- | --- |
| **Custom store via `governance.InitFromStore`** | `InitFromStore(ctx, *Config, logger, GovernanceStore, configstore, modelCatalog, mcpCatalog, live)` `plugins/governance/main.go:253` | Only at plugin construction. Bootstrap uses `governance.Init` (`server/plugins.go:156`) | After Bootstrap: build `profiles.Store{Local: NewLocalGovernanceStore(...)}`, `InitFromStore(... &Config{IsEnterprise:true, LogTimestampPrecision: upstream.GovernanceLogTimestampPrecision(s.Config)} ...)`, `StartResetWorkers`, `s.SyncLoadedPlugin(ctx, "governance", p, builtin, 4)` (§5) | If the swap fails, `Install` fails and the process exits: running the OSS store would serve users with no profile enforcement |
| `GovernanceStore.ResolvePermits` | `store.go:174`; called per request by `ResolveAccess` (`main.go:871-890`) | per request | §3.1 | An error is impossible in the signature; unknown state returns `nil` → a presented credential is refused 401 by the funnel (`main.go:745-750`). Fail closed |
| `GovernanceStore.GatherLimits` | `store.go:185`; per attempt | per request | §3.2 (payer selection) | Returning an error refuses the request 403 "payers cannot be settled" (`main.go:767-772`). Use it when our snapshot is unavailable |
| `HolderLimits`, `PermitProviderLimits`, `PermitModelLimits`, `CheckProviderCandidateExclusion`, `GetBudgetAndRateLimitStatus` | `store.go:194-228`, `:3703` | per request (routing, load balancing) | Our overrides, so routing and load balancing see the same payer set as the funnel. Go embedding has no virtual dispatch: every Local method that calls `gs.GatherLimits` internally (e.g. `GetBudgetAndRateLimitStatus`, `:3704`) must be overridden too | as above |
| `governance.RegisterExtraScopedIDsResolver` | `func(ctx, vkID, userID string) []ScopedID` `store.go:3601-3620`; used only by `CollectModelScopedGovernanceIDs` (`:3535`, batch/job settlement) | package global, per call | Return `{Scope:"access_profile", ScopeID:<instance>, Kind:user_access_profile_model_config}` for the user's (or managed key owner's) instances, and `entity_access_profile` scopes for their groups. Must be in memory (snapshot) | Return nil on any problem (batch spend then misses profile per-model lines; logged) |
| `tables.RegisterModelConfigScope` | `modelconfig.go:47` | package global; checked in `BeforeSave` | Register `access_profile` and `entity_access_profile` in `Prepare` | — |
| `governance.RegisterLegacyLimitGuard` (the "enterprise-mode limit check") | `func(ctx, holderKind, holderID) (governedBy string, err error)` `main.go:52-75` | package global; **called during Bootstrap** (config reconcile) and per team/customer update | Name of the profile in `gw_group_access_profiles` for `(kind,id)`, else `""`. Before our migrations have run (`gw_group_access_profiles` missing) answer `""` | Return an error → upstream fails closed (503 on update, skip-with-error on boot) |

Identity for a user-credential request is already settled by upstream from
our stamp (`gwauth/principal.go:52-71`), so `ResolvePermits` reads
`ctx.Grant().Identity().User()`. Today, with the OSS store, a signed-in user
calling inference is refused 401 "access not found"
(`main.go:745-750`, `utils.go:249-284`): users get access only through
profiles. That is upstream's model and stays.

### 1.2 Read-path hooks (dashboard and API)

| Hook | Signature | Called at | Captured | Our return | Failure |
| --- | --- | --- | --- | --- | --- |
| `ExternalQuotaBudgetResolver` | `func(ctx, *TableVirtualKey) (*ExternalQuotaBudgetResult, error)` `handlers/governance.go:234,281-305` | quota endpoint `:6323`, VK reads `applyExternalBudgets` `:1772-1806`, Warp describe | **Bootstrap** (`server.go:3274`, `:3359`) → late-bound closure in `Prepare` | For a governed key (user-owned whose owner holds an active profile, or group-owned whose group holds one): `Budgets` = the governing instances' budget rows with `SourceRef{source_type:"access_profile", source_id:<profile id>, source_name}`, `RateLimit` = per-dimension tightest of them, `RateLimits` = each tagged, `Managed` = true only for **user**-managed keys (drives the lock), `UsageUserID` = owner user. Rows get live usage through `s.OverlayLiveUsage` (`server.go:601`). Otherwise `(nil,nil)` | `(nil,nil)` until installed (handlers branch on `!= nil`, so the closure must behave like "no override"). A real error → upstream logs and shows the key's own rows (read) or 500 (quota) |
| `ExternalGovernanceBatchResolver` | `func(ctx, []*TableVirtualKey) (map[string]ExternalGovernance, error)` `:246` | usage sorts `vkusagesort.go:100` | Bootstrap, **but** setter `h.SetExternalGovernanceBatchResolver` (`vkusagesort.go:16`) | Set in `Install` on `s.GovernanceHandler` (nil when the plugin is off). Same data as above, keyed by VK ID, governed keys only | error → falls back per key |
| `ExternalEntityGovernanceResolver` | `func(ctx, kind, ids) (map[string]ExternalGovernance, error)` `:252` | team/customer/BU usage sorts | setter `entitysort.go:10` | Groups holding a profile → their instance's budgets + rate limit | error → entity's own limits |
| `VirtualKeyAssigneeResolver` | `:259` | VK reads | Bootstrap | **Exists** (`gwauth/prepare.go:25-37`) | — |
| `VirtualKeyBusinessUnitResolver` | `:264` | VK reads | Bootstrap | **Exists** (`prepare.go:39-52`) | — |
| `handlers.RegisterManagedByResolver(scope, fn)` | `:201-223` | model-config list/get `:4876-4910` | package global | For scopes `access_profile` / `entity_access_profile`: `SourceRef` of the profile behind the instance | `false` → nothing shown |
| `handlers.RegisterScopeNameResolver` (+ batch) | `:140-190` | model-config list | package global | Instance → "user name · profile" / "team X · profile" | `false` |
| `GovernanceRouteOverrides` / `GovernanceTeamRouteOverrides` | `:344-357`, used `server.go:3283-3286` | Bootstrap, only if `managers` (the upstream server itself) implements `GovernanceRouteOverridesProvider` | **Not reachable add-only** (we can't add a method to upstream's server type). Not needed: our auth layer's override mux serves the extra routes |
| Config file `access_profile` on teams/customers | `tables/team.go:38-43`, `customer.go:35-39`; written entries reported in `Config.GovernanceFileSync` (`lib/config.go:764-772`, `:5026-5045`) | Bootstrap | In `Install`: for each entry in `s.Config.GovernanceFileSync.{Teams,Customers}` with `AccessProfile != ""`, attach that profile (by name) to the group; `""` on a changed entry detaches. Unknown name → warn, skip |
| Client setting `entity_access_profile_mode` (`union` \| `intersect`) | `lib/config.go:8409-8413`, `clientconfig.go:150` | per request | `ResolvePermits` puts group permits at level 1 and returns `levelMode = Intersect` when `s.Config.ShouldIntersectEntityAccessProfiles()`, else `Union` (`framework/grant/access.go:12-60`) | — |

### 1.3 User virtual-key hooks

There is no dedicated upstream hook for issuance. Upstream's VK handlers know
nothing about profiles; the enterprise contract shows up as:

- `TableVirtualKey.IsAccessProfileManaged` set from `ExternalQuotaBudgetResult.Managed`
  (`governance.go:1795-1806`), and the UI lock (`ui/app/workspace/virtual-keys/views/virtualKeySheet.tsx:415-450`);
- the `VirtualKeys:CreateStandalone` operation (already in our catalogue,
  `gateway/internal/store/catalog.go:28,37`);
- the routes in §4 (`/users/{id}/virtual-keys`, `/users/me/vk-creation-policy`).

So issuance, lock and rotation are ours, done in the auth layer around
upstream's VK routes (§6).

## 2. How a request is charged today (OSS store)

1. `PreRequestHook` → `ResolveAccess` → `store.ResolvePermits`: the VK permit
   only (`store.go:1466-1490`).
2. `Evaluate` (`main.go:680-806`): identity → access (`evaluateAccess`) →
   `GatherLimits` → `evaluateLimits` (`CheckBudgets`/`CheckRateLimits`,
   `store.go:3999-4035`). The settled list is stored on the grant.
3. `GatherLimits` (`store.go:3659-3700`): deployment provider + global model
   configs; per carried permit `HolderLimits` (VK own + team + team's
   **single** `customer_id` or the key's customer, `:1927-1949`, `:2032-2060`)
   + `permitModelLimits` (model configs in the permit's scope); per paying
   permit `PermitProviderLimits`.
4. `PostLLMHook` → tracker → `ChargeBudgets` / `ChargeRateLimits` on the same
   list (`store.go:4037-4057`), in memory; dumped to the rows periodically and
   on Cleanup (`tracker.go:496-520`); reset by the tracker worker.

Gaps for our org model: BU limits are never charged (BU columns ignored,
`store.go:1563-1600`); only the team's first customer is charged; user
credentials carry no permit. Our store fills all three.

## 3. Design of the charging path

### 3.1 Permits (`profiles.Store.ResolvePermits`)

Snapshot (`atomic.Pointer`, rebuilt on every write to our tables, decision 4):
profiles, instances, user→instances, group→instance, memberships, links,
VK owners.

| Request | Base permits (level 0) | Group permits (level 1) |
| --- | --- | --- |
| VK, no user owner, owner group holds no profile | `Local.ResolvePermits` (the VK's own permit; it also stamps scope) | none |
| VK owned by team/BU/customer **holding a profile** ("owner-governed") | the owner's group instance as `team_/business_unit_/customer_access_profile` permit (the key's own provider configs are ignored, as upstream: "its governance fields follow the owner's profile") | linked customers' instances, if any |
| VK owned by a **user** (`gw_virtual_key_users`) who holds ≥1 active instance ("managed") | the owner's active, unexpired user instances, `access_profile` permits | every team/BU of the owner and their linked customers that hold a profile |
| VK owned by a user holding no profile | the VK's own permit (standalone key) | as above |
| User credential (session, `bfst-` key, IdP JWT) | the user's active instances | as above |
| User credential, no profile and no group profile | nothing → 401 (upstream behaviour) | — |

Permit = `grant.NewPermit(type, instanceID, profileName, active, expired,
providerPermits, mcpPermits, WithAllowAllProviders, WithRelayPermits,
WithAgentPermits, WithLevel)` (`permit.go:134`). Provider permits come from
`gw_profile_provider_configs` (`AllowedModels ["*"]` when
`all_models_allowed`, `KeyIDs ["*"]`), MCP permits from `mcp_configs`.
For VK requests call `Local.StampVirtualKeyScope` (`store.go:1540`) first;
for managed keys also stamp the owner's user/BU/customer attribution keys
(09 §6 "attribution plugin" — done here instead, no extra plugin; verify in a
test that `SettleIdentity` has already run so the VK identity is not turned
into a user identity).

### 3.2 Limits (`profiles.Store.GatherLimits`)

```
budgets, rls = Local.GlobalProviderLimits(p) + Local.GlobalModelLimits(p,m)
payers := access.PermitsForModel(p, m)                 // upstream's "who may pay"
personal := pick ONE base access_profile permit among payers (rule below)
for each base permit:
   VK permit  -> VK own + VK model configs (Local.PermitModelLimits) + provider configs
                 (skipped for a managed key: its own rows are untracked mirrors, governance.go:1793-1796)
   AP permit  -> only `personal`: Local.ScopedModelLimits("access_profile", id, kind, p, m)
                 + ProviderScopedModelLimitsInScope for provider lines
groups := teams ∪ BUs of the user (or the key's owner group) ∪ customers linked to them (each once)
for each group:
   holds profile -> ScopedModelLimits("entity_access_profile", instanceID, <team|bu|customer>_access_profile*, p, m)
   else          -> legacy: team/customer BudgetIDs + RateLimitID from s.Config.LiveStore records;
                    BU: governance_budgets.business_unit_id rows + gw_business_units.rate_limit_id
rewrite HolderName on every profile limit to "<profile name>" (+ " / <provider>" or " / <model>")
```

- Model-config matching gives 06 §4's "a group profile's provider or model
  budget is charged only when it has a line for that provider or model" for
  free (`collectModelConfigsFor`, `store.go:2495`).
- **Personal payer rule** (06 §4 **[G]**): among the user's instances whose
  permit allows the pair, the most specific allow (model > provider > all),
  then the most remaining budget (`Local.CheckBudgets`/`CheckRateLimits` on
  each candidate's limits, exported), then lowest profile ID. If one has room,
  it pays. If all candidates are exhausted, return the first candidate's limits
  so the refusal names it (see open decision D3). If no personal instance
  allows the pair (access came from a group profile), no personal instance pays.
- Duplicate IDs are removed upstream (`limitIDsOf`, `store.go:3504`), so a
  customer reached twice is charged once.
- Holder kinds: `user_access_profile` for `*` lines,
  `user_access_profile_provider_config` for provider lines,
  `user_access_profile_model_config` for model lines (same pattern for
  team/BU/customer). The refusal then reads
  `Budget exceeded: user_access_profile <Profile> budget exceeded: 10.0000 >= 10.0000 dollars`
  (`store.go:2163`, `resolver.go:247`, 402 `budget_exceeded`).

### 3.3 Materialisation (`profiles.Materializer`)

For every instance and every budget/rate-limit line of its profile:

| Line | `governance_model_configs` row | Owned limits |
| --- | --- | --- |
| profile `budgets[]` + `rate_limit` | `model_name "*"`, `provider NULL` | budgets: one row per reset window (`model_config_id`); `rate_limit_id` |
| `provider_configs[i].budgets` + `rate_limit` | `model_name "*"`, `provider = name` | same |
| per-model template (06 `gw_budget_templates.model`) | `model_name = m`, `provider` optional | same |

`scope` = `access_profile` / `entity_access_profile`, `scope_id` = instance
ID, `calendar_aligned` = profile's. The unique index
`(scope, scope_id, model_name, provider)` (`modelconfig.go:89-94`) gives one
row per line. Write in one transaction, then `s.ReloadModelConfig(ctx, id)`
(`server.go:979`) per row, or `s.RemoveModelConfig` on delete. Rows are
read-only through upstream's model-config API (guard in §6.4).

**Usage preserved on propagation:** update `max_limit`/`reset_duration` in
place on the same budget IDs. The live store keeps the usage of a limit it
already holds through a settings change (`store.go:400-420` comment). With
`reset_usage:true` call `s.ResetBudgetUsageInMemory(ctx, owner, ids)`
(`server.go:817`) after the reload, and reset rate-limit rows the same way.
A template line removed → delete its rows; a new line → new rows (usage 0).

**Budget overrides per user:** `PUT /users/{u}/access-profiles/{p}/budgets/{budget_id}/override`
writes upstream's own override columns on that instance's `governance_budgets`
row (`tables/budget.go:50-80`, validated by its `BeforeSave`), then reload.
Propagation never touches override columns.

## 4. API surface to serve (`docs/openapi`)

All under `/api/governance` (the `/api/access-profiles…` and `/api/users/…`
legacy aliases in `governancelegacy.yaml` map to the same handlers). IDs of
profiles and user copies are **integers** (`accessprofiles.yaml` schema
`AccessProfile.id`, `UserAccessProfile.id`).

| Route | RBAC | Body → response (brief) | UI caller |
| --- | --- | --- | --- |
| `GET /access-profiles` `?limit,offset,search,tags,is_active` | AccessProfiles:View | → `AccessProfileListResponse` | profile index view |
| `POST /access-profiles` | AccessProfiles:Create | `CreateAccessProfileRequest` → `AccessProfileResponse` | profile editor |
| `GET /access-profiles/{id}` | View | → `AccessProfileDetailResponse` | editor |
| `PUT /access-profiles/{id}` | Update | `UpdateAccessProfileRequest`; bumps `version`, writes a version snapshot; does **not** touch instances | editor |
| `DELETE /access-profiles/{id}` | Delete | 409 while any user holds a copy | index |
| `PUT …/{id}/activate`, `…/deactivate` | Update | → profile; deactivation makes its instances' permits inactive | index |
| `POST …/{id}/clone` | Create | `{name, description}` | index |
| `POST …/{id}/propagate` | **Create** | `PropagateRequest{fields[], dry_run, user_ids, group_ids, reset_usage}` → `PropagateResponse` | editor "save and propagate" |
| `POST …/{id}/roles`, `DELETE …/{id}/roles/{role_id}` | Create / Delete | `AttachRolesRequest{role_ids, is_default, apply_to_existing}` → `{message, users_applied}` | profile editor, role page |
| `GET …/{id}/versions`, `…/versions/{n}` | View | `VersionListResponse`, `VersionResponse` (snapshot is a JSON string) | editor history |
| `GET …/{id}/audit-logs`, `GET /access-profiles/audit-logs` | View | `AuditLogListResponse` — served from P3 audit; empty list until then | editor history |
| `GET /users/{u}/access-profiles` | View | → `{access_profiles: UserAccessProfile[]}` (copy ID, parent, VK IDs, masked values, budgets with usage) | `useGetUserAccessProfilesQuery` (VK sheet, `useVirtualKeyUsage`), user page |
| `POST /users/{u}/access-profiles` (manual assign; not in the spec file — users page uses it) | Update | `{profile_id, expires_at}` | user page |
| `DELETE /users/{u}/access-profiles/{p}` | Delete | → `{message, deleted_vk_names, deleted_vk_count}`; 409 for an `idp` assignment | user page |
| `PUT/DELETE /users/{u}/access-profiles/{p}/budgets/{b}/override` | Update / Delete | `BudgetOverrideRequest` → `BudgetOverrideResponse` (`governance.yaml`) | user page |
| `POST /users/{u}/access-profiles/{p}/virtual-keys` (deprecated), `DELETE /users/{u}/access-profiles/virtual-keys/{vk}` | Create / Delete | `AddVirtualKeyRequest` → `AddVirtualKeyResponse` | `ManagedVirtualKeyActions` |
| `GET/POST /users/{u}/virtual-keys` (`governanceextensions.yaml:138-244`) | VirtualKeys:View / Create | list with `is_access_profile_managed`; POST mints an extra managed key, 404 if the user holds no profile | user page |
| `GET /users/me/vk-creation-policy` | VirtualKeys:View | `{has_access_profile, profile_name?}` — highest-ranked profile (source `idp` > `role` > `manual`, then lowest ID) | `useGetMyVKCreationPolicyQuery` (VK sheet) |
| `GET /users/{u}/limits`, `/users/me/limits` (`users.yaml:815-900`) | AccessProfiles:View | `UserLimits{profiles[...budgets, rate_limit, providers]}` | user page, Warp |
| **Ours** `GET/PUT/DELETE /{teams\|customers\|business-units}/{id}/access-profile` | Teams/Customers/BusinessUnits: View / Update | `{access_profile:{id, entity_type, entity_id, name, is_active}, virtual_keys:[…]}`; PUT 409 if the group still has legacy limits (detach them or pass `remove_legacy_limits`) | `useGetEntityAccessProfileQuery`, `EntityAccessProfileField`, `EntityUsage` |
| Users API additions | — | `access_profiles[]` and deprecated `access_profile` on the user object (`users.yaml:57-70`) | users table |

The entity route is not in the published spec (the enterprise UI calls an
unpublished route); we define it, since we also write the UI module.

**UI modules to implement** (replace `ui/app/_fallbacks/enterprise/…` via the
gateway's enterprise alias): `lib/store/apis/accessProfileApi.ts` (the three
hooks plus full CRUD), `lib/types/accessProfile.ts` (keep the exported
types), `components/access-profiles/accessProfilesIndexView.tsx` (list +
editor + versions + propagate dialog), `fragments/entityAccessProfileSection.tsx`
(`EntityAccessProfileField`, `EntityUsage`, `EntityProfileLimitsView`),
`managedVirtualKeyNotice.tsx`, `managedVirtualKeyActions.tsx`, and
`lib/registrations/entityGovernance.ts` (registers the probe that hides an
entity's own limit fields while a profile governs it). No upstream product
name in strings or links (decision 7): the fallback's docs link must go.

## 5. Installing the store (least-bad, not strictly add-only)

Order in `main.go`, after `Bootstrap`, before `gwauth.Install` serves
anything and before `Start`:

1. `old := FindPluginAs[*governance.GovernancePlugin](s.Config, "governance")`;
   `old.Cleanup()` — final usage dump, then `Close()` drops the store's
   fixed-name live tables (`store.go:246-252`, `:487-494`). It must go first:
   two stores can't hold the same table names.
2. `local := governance.NewLocalGovernanceStore(ctx, logger, cs, s.Config.LiveStore, s.Config.ModelCatalog)`
   (seeds usage from the rows just dumped).
3. `p := governance.InitFromStore(..., profiles.NewStore(local, snap), ...)`,
   `p.StartResetWorkers(ctx)`.
4. `s.SyncLoadedPlugin(ctx, "governance", p, builtinPlacement, 4)` — swaps the
   core and config plugin lists, rewires batch accounting
   (`server.go:2418-2424`); core calls `old.Cleanup()` again (no-op,
   `cleanupOnce`).
5. **Rebuild routing**: it holds the old plugin (`routing/main.go:150`) and
   would load-balance on the closed store. Upstream's full rebuild path
   (all setters, suggestions, log retention) is `loadPlugin`, reachable only
   through `s.ReloadPlugin(ctx, "routing")`, which needs a plugin record. So:
   `cs.UpsertPlugin({name:"routing", enabled:true, placement:builtin, order:5, config:{}})`
   if none exists, then `s.ReloadPlugin(ctx, "routing")`. Builtins are skipped
   when saved records load at boot (`plugins.go:421-425`), so the row is inert
   on the next boot, and the plugins API refuses to edit fixed builtins
   (`lib/config.go:169-180`).
   Fallback if that proves fragile: `InstantiatePlugin(ctx,"routing",…)` plus
   the exported setters (`server.go:4110-4125`); loses only the unexported
   capture-delete recorder.

Everything after Bootstrap that needs the governance plugin looks it up per
call (`getGovernancePlugin`, 26 call sites; `GovernanceHandler` takes the
server as manager), so only routing captured it. `GovernanceHandler` keeps
working because it calls through `managers`.

Risks and tests:
- An upstream rebase adds another Bootstrap-time capture → a boot test asserts
  every plugin that holds a governance reference holds ours
  (`FindPluginAs` identity on routing's `Governance`, via its behaviour:
  a profile per-provider budget excludes the provider in load balancing).
- Requests arriving before the swap: none (before `Start`).
- `IsEnterprise:true` only changes one refusal message (`main.go:707-709`),
  which names no product.
- Upstream `ReloadPlugin("governance")` can't happen (fixed builtin).

## 6. Keys, propagation, IdP, roles

### 6.1 User keys: issuance, lock, standalone

- **Issue:** when a user's first active instance is created (any source), mint
  one managed key: `governance_virtual_keys` row with no provider configs and
  no limits, owner = user (`gw_virtual_key_users`), then
  `s.ReloadVirtualKey`. Extra keys: `POST /users/{u}/virtual-keys`. Keys are
  per user, not per profile (`governanceextensions.yaml:208-216`); a key
  survives detaching one profile while another remains; detaching the last
  deletes them (`DetachUserProfileResponse.deleted_vk_*`).
- **Lock (derived, 06 §4):** a key is managed when its user owner holds an
  active instance. Enforced in our auth layer on `PUT /api/governance/virtual-keys/{id}`:
  refuse (409) changes to provider configs, budgets, rate limit, MCP and owner;
  allow name, description, content logging, metadata, `is_active`
  (`virtualKeySheet.tsx:1184-1190`). Owner-governed group keys: refuse only
  the governance fields.
- **CreateStandalone:** on `POST /api/governance/virtual-keys` from a user
  principal **without** `VirtualKeys:CreateStandalone` who holds an active
  profile: strip governance fields and owner fields, forward to upstream, then
  attach the new key to the caller (`gw_virtual_key_users`) in the same
  request (wrap `next`, read the response ID). With the permission, or with no
  profile, the key is created as asked (ungoverned).
- **Rotation:** profile `auto_rotation_interval` (ns, 1h–365d). A worker
  (sidekiq is upstream's; use a plain ticker with `gw_virtual_key_rotations`
  for idempotency, unique `(vk, profile, scheduled_for)`) rotates each managed
  key of the profile's holders by calling upstream's rotate route through the
  root handler with an internal principal (same technique as
  `swapMCPExecutor`, `gwauth/install.go:98-131`), so cooldown and
  previous-value grace stay upstream's. Update `next_rotation_at`/`last_rotation_at`.

### 6.2 Propagation

`propagate{fields, user_ids, group_ids, dry_run, reset_usage}`: for each
selected instance, copy only the selected field groups from the profile into
the instance's materialised rows (§3.3) and set `instances.profile_version`.
`budgets`/`rate_limit`/`provider_configs` touch model-config rows;
`mcp_configs`/`virtual_mcps`/`relay_configs`/`agent_grants` touch nothing
upstream (permits are built from the profile snapshot — so these need an
instance-level copy: store per-instance JSON `overrides` of the non-limit
fields, see table below). Dry run = compute and return counts. Failures per
user go to `failed_users`; `SavedNotApplied` when a reload fails.

### 6.3 IdP mappings and roles

- **IdP (sign-in):** `identity.Decision.AccessProfiles` (profile names,
  `identity/decide.go:122-128`). Add a `profiles.Grants` sink next to
  `org.Grants` (chain them in `accounts.GrantSink`): inside the sign-in
  transaction, resolve names → profiles (unknown names are skipped with a
  warning; profiles are **not** auto-created, unlike teams), upsert
  `gw_profile_assignments(source='idp', source_ref=rule)`, delete `idp` rows no
  longer granted; manual and role rows untouched. After commit
  (`GrantCommitter`): materialise new instances, issue the first key,
  rebuild the snapshot. Rule operators stay those of `decide.go` (already
  LiteLLM's trusted-root `equals`/`contains`).
- **Roles:** `gw_profile_role_attachments(profile_id, role_id, is_default)`.
  Role assignment (`PUT /users/{u}/role`) auto-assigns the role's default
  profile (`source='role'`) and removes the old role's; `apply_to_existing`
  back-fills current role holders.
- Instance per user per profile is **one** row even with several sources
  (assignments are per source; the instance exists while any active
  assignment exists). Effective `expires_at` = latest of the sources.

### 6.4 Guards in the auth layer

- `PUT/DELETE /api/governance/model-configs/{id}` with scope
  `access_profile`/`entity_access_profile` → 409 "edit the access profile".
- Team/customer budget writes go through upstream's guard (§1.1); BU limit
  writes in our org API ask the same guard.
- `GET /api/governance/virtual-keys?user_id=` → translate to `ids=` from
  `gw_virtual_key_users` (09 §4).

## 7. DAC

| Object | Visible when |
| --- | --- |
| Profile | all-data; or held by a visible user or group; or created by a visible user (01 §6.2 "roles, access profiles") |
| User copy / instance, user limits | the user is visible (else 404) |
| Group instance | the group is visible |
| AP model-config rows in upstream's model-config list | the instance's holder is visible: add a predicate for `governance_model_configs` in `dac/expr.go` keyed on `scope_id IN (visible instance IDs)` |
| Writes (assign, override, propagate `user_ids`) | target users/groups must be in the caller's writable set (09 §7.4); propagate without `user_ids` applies only to visible holders unless all-data |

Late binding (`gwauth/prepare.go`): `ExternalQuotaBudgetResolver` (and the
legacy-limit guard) are set in `Prepare` to closures that read an
`atomic.Pointer[profiles.Service]`, answering "nothing governs" until
`Install` stores it. The batch and entity resolvers use the setters in
`Install`. Package-global registries (`RegisterExtraScopedIDsResolver`,
`RegisterManagedByResolver`, `RegisterScopeNameResolver`,
`RegisterModelConfigScope`) are registered in `Prepare` with the same
late-bound pointer. The guard needs a DB during Bootstrap: take it from the
`storehooks.RegisterPoolOpened` callback already used by DAC, and answer `""`
if `gw_group_access_profiles` doesn't exist yet.

## 8. Tables (refines 06 §4)

| Table | Change from 06 §4 |
| --- | --- |
| `gw_access_profiles` | `id` **integer autoincrement** (API uses integers). Add `allowed_agents` jsonb, `relay_configs` jsonb, `mcp_configs` jsonb (or keep `gw_profile_resources`; jsonb matches the API 1:1 and is simpler) |
| `gw_access_profile_versions` | as 06 |
| `gw_profile_provider_configs` | as 06 (integer id) |
| `gw_budget_templates`, `gw_rate_limit_templates` | as 06 |
| `gw_profile_assignments` | as 06 |
| `gw_profile_role_attachments` | **new**: `profile_id`, `role_id`, `is_default`; unique `(profile_id, role_id)`; at most one default per role |
| `gw_group_access_profiles` | as 06 §2 |
| `gw_profile_instances` | as 06, `id` integer (it is the API's user-copy ID and the model-config `scope_id`); add `expires_at`, `overrides` jsonb (non-limit fields as last propagated) |
| `gw_instance_limits` | **new, replaces usage tables**: `instance_id`, `template_id` (null for the global line), `model_config_id`, `budget_id`, `rate_limit_id` |
| `gw_budget_usage`, `gw_rate_limit_usage` | **dropped**: usage lives in upstream's rows |
| `gw_virtual_key_users`, `gw_virtual_key_rotations` | as 06 |

## 9. Packages

- `gateway/internal/profiles`: `store.go` (models + migration
  `gw_0007_access_profiles`, really in `internal/store`), `snapshot.go`
  (in-memory index, rebuild), `govstore.go` (the wrapper `GovernanceStore`),
  `payer.go` (selection rule), `materialize.go`, `service.go` (CRUD,
  assign/detach, propagate, overrides, keys), `grants.go` (IdP sink),
  `rotation.go`, `resolvers.go` (HTTP resolvers, guard, registries),
  `api.go` (routes, mounted through `gwauth`'s override mux).
- `gateway/internal/gwauth`: `prepare.go` adds the late-bound closures;
  `install.go` calls `profiles.Install(ctx, s)` which does §5 and §1.2.
- `gateway/internal/rbac/routes.go`: route-table entries for §4.

## 10. Implementer steps (small commits)

1. Tables + migration + models; integer IDs; tests on SQLite and Postgres.
2. Snapshot + permit building (unit tests: union, allow_all_providers, MCP).
3. Materializer: instance → model configs/budgets/rate limit; reload calls;
   unit test that `Local.ScopedModelLimits` finds them.
4. Wrapper store: `ResolvePermits` + `GatherLimits` + payer rule + group
   legacy/profile limits + the other overridden gather methods.
5. Plugin swap + routing rebuild in `Install` (§5); boot test.
6. Legacy-limit guard, model-config scopes, ExtraScopedIDs, ManagedBy/ScopeName
   registries in `Prepare`; HTTP resolvers (late-bound + setters).
7. Profile CRUD, versions, activate/deactivate, clone; RBAC route table; DAC.
8. Assignments (manual, role default, IdP sink), detach, user limits route,
   users API fields.
9. Group attachment routes + config-file `access_profile`.
10. Managed keys: issuance, lock guard, CreateStandalone wrap, extra keys,
    vk-creation-policy, `?user_id=` translation.
11. Propagation (field selection, dry run, keep/reset usage) and overrides.
12. Rotation worker.
13. UI modules (§4) and Playwright.
14. Review subagent (decision 14).

## 11. Test plan

### 11.1 Charging table (integration: real upstream server, our `Install`)

Fixture "Priya" (the notes have no written Priya cases; these encode 01 §4.1
and 06 §4): Priya is in team **Web** (linked to customers **Acme** and
**Beta**) and BU **Eng** (linked to **Acme**). Profiles: **Dev** ($10/day
total, openai all models), **Research** ($50/day, anthropic only, openai
`gpt-4o` $5/day model line), **TeamWeb** on Web ($100/day + openai
provider line $40), Eng has legacy $200/day, Acme profile **AcmeCap**
($1000/mo), Beta legacy $500/mo.

| # | Request | Expected charged set (each once) |
| --- | --- | --- |
| P1 | Priya session, openai/gpt-4o-mini | Dev; TeamWeb total + openai line; Eng legacy; AcmeCap; Beta legacy |
| P2 | Priya, openai/gpt-4o | Research's gpt-4o line is more specific → Research pays (its `gpt-4o` line and total), not Dev; groups as P1 |
| P3 | Priya, anthropic/claude | Research; TeamWeb total only (no anthropic line); Eng; AcmeCap; Beta |
| P4 | Priya, P2 with Research exhausted | Dev pays (has room) |
| P5 | Priya, Dev and Research both exhausted, openai | 402 naming the first candidate's profile (D3) |
| P6 | Priya's managed key | same as P1 (key's own rows untouched) |
| P7 | team-owned key of Web (Web holds TeamWeb) | TeamWeb; Acme; Beta — key's own limits ignored (owner-governed) |
| P8 | BU-owned key of Eng (no profile) | key's own limits; Eng legacy; AcmeCap |
| P9 | customer-owned key of Beta | key's own; Beta legacy |
| P10 | Priya removed from Web | Web, Beta no longer charged |
| P11 | Eng exhausted | Priya refused 402 naming Eng, Dev unchanged (nothing charged on refusal) |
| P12 | `entity_access_profile_mode=intersect`, TeamWeb lacks anthropic | P3 refused 403 model blocked |
| P13 | user with no profile, session | 401 access not found |
| P14 | batch job with model rows | Dev/Research per-model lines charged via ExtraScopedIDs |

Assert by reading usage through `GET /users/{u}/limits` and
`s.OverlayLiveUsage`, after a dump, from `governance_budgets.current_usage`.

### 11.2 Other

- **Propagation keeps usage:** spend $3 on Dev, raise max to $20 and
  propagate `budgets` → usage 3, cap 20; change reset `1d`→`1w` → usage kept
  unless `reset_usage`; with `reset_usage` → 0; dry run writes nothing;
  overrides survive.
- **Lock / standalone:** role without `CreateStandalone` + profile → created
  key is owned by caller, governance fields dropped, `is_access_profile_managed`
  true in list; PUT budgets → 409; PUT name → 200. With `CreateStandalone` →
  ungoverned key. No profile → ungoverned.
- **Guard:** PUT team budgets while team holds a profile → 409 (upstream
  message); config.json budget for a profiled team skipped at boot.
- **IdP:** mapping rule grants Research → instance + key created; claim removed
  on next sign-in → `idp` assignment removed, manual kept; detach of an `idp`
  row → 409.
- **End-to-end budget exceeded:** Priya spends past Dev with openai →
  HTTP 402, `type` budget_exceeded, message contains `Dev`; the dashboard quota
  for her managed key shows Dev's budget at 100%.
- **Swap:** after boot, routing's load balancing skips a provider whose
  profile provider line is exhausted (proves routing holds the new plugin).
- **DAC:** team-data caller sees profiles held by teammates only; model-config
  list hides other users' AP rows.

## 12. Open decisions (with recommendation)

| # | Question | Recommendation |
| --- | --- | --- |
| D1 | Store instance limits as upstream rows (vs our usage tables)? | **Upstream rows** (§3.3). Upstream enforces, resets, overrides and shows them; no second counter |
| D2 | Plugin swap after Bootstrap + routing record, or keep OSS store? | **Swap** (§5). Without it nothing enforces profiles; record-based routing reload keeps all wiring |
| D3 | All personal instances exhausted: refuse, or let groups pay alone? | **Refuse** with the first candidate's budget. 06's "group profiles pay alone" applies only when no personal profile allows the model |
| D4 | Batch settlement charges every instance's per-model lines (ExtraScopedIDs can't see the payer) | Accept for v1; document. Fix later by recording the payer instance on the job row |
| D5 | Entity attach route not in the published spec | Serve `/{kind}/{id}/access-profile` (ours) and accept `access_profile` from config.json |
| D6 | Non-limit profile fields on instances (MCP, relays) | Copy into `instances.overrides` on propagate, so un-propagated edits don't change existing holders — upstream's "template + copies" model |
