# DAC integration (P2a): how row scoping reaches upstream's stores

Scope: data access control (DAC) only. Semantics are 06 §3 and 01 §6.2;
this note is about *mechanics*: what upstream already does with
`framework/queryscope`, where it leaks, and what `gateway/internal/dac` must
do. All references are to the fork worktree (upstream Apache-2.0 source).
Line numbers are from the fork at the time of writing.

---

## 0. Summary (read this first)

1. **Transport works as-is.** A `queryscope.QueryScope` set with
   `ctx.SetUserValue(schemas.BifrostContextKeyQueryScope, queryscope.QueryScope(f))`
   reaches every scoped store read: handlers pass the `*fasthttp.RequestCtx`
   itself (its `Value` *is* `UserValue`), or a context built from it that
   copies all user values. No management handler that reads a scoped table
   uses a bare `context.Background()`.
2. **One scope func, many tables.** Upstream calls the scope *eagerly*
   inside `ScopedDB`, before `.Model/.Table` is set, and one request does read
   several scoped tables (logs + `governance_teams` + `governance_virtual_keys`
   on a logs ranking page). The func **must branch on the table**, and it
   cannot do that at call time. **Recommendation:** the scope adds one
   `clause.Expression` whose `Build` reads `*gorm.Statement.Table` at SQL-build
   time (§2.3).
3. **Log-family predicate = five scalar columns only**
   (`user_id, team_id, business_unit_id, customer_id, virtual_key_id`), never the
   JSON `*_ids` arrays: the matviews only carry those five (§2.2).
4. **Gaps our layer must close itself (§4):** VK/team/customer **create**
   paths, **owner changes** on update, `from_memory=true` reads, budgets and
   rate-limit lists, `DELETE /api/logs` and `/api/mcp-logs`, the
   recalculate-cost job, and `/api/oauth2/sessions` (classified `Self`, but
   it lists everyone's grants).
5. **Hooks (§5):** `ExternalQuotaBudgetResolver`, `VirtualKeyAssigneeResolver`,
   `VirtualKeyBusinessUnitResolver`, `WarpUserGovernanceReader` and
   `WarpCallerRestrictionResolver` are copied by value during `Bootstrap`. Set
   them in `main.go` **before** `Bootstrap` as late-bound closures. The
   batch and entity resolvers have exported setters and can be set in
   `Install`. `storehooks.RegisterPoolOpened` must also be called before
   `Bootstrap`.
6. **Attribution (§6):** OSS governance stamps only team and customer for a
   VK request. It stamps **no business unit for a BU-owned key** and **no
   user for a user-owned key**. v1 compensates at read time
   (`virtual_key_id IN keys-owned-by-visible-users/BUs`). A small gateway
   plugin should stamp them at write time later (P2b).
7. **Non-add-only items:** none is strictly blocked. The least-bad
   workarounds are in §8.

---

## 1. How the scope reaches the store

| Hop | Code | Finding |
| --- | --- | --- |
| Our layer sets it | `gwauth.Wrap` → Hook (after `authorize`) | `ctx.SetUserValue(schemas.BifrostContextKeyQueryScope, queryscope.QueryScope(f))`. The **key must be the typed `schemas.BifrostContextKey`**, not the string `"bifrost-query-scope"`: fasthttp and `BifrostContext` compare `any` keys, so a different type misses. The **value must be the named type**, because `FromContext` type-asserts `.(QueryScope)` (`framework/queryscope/queryscope.go` `FromContext`). Same for `DimensionScope` (`BifrostContextKeyDimensionScope`) |
| Handler passes `*fasthttp.RequestCtx` as `context.Context` | e.g. `handlers/governance.go:2944` `h.configStore.GetVirtualKey(ctx, vkID)` | `RequestCtx.Value(key)` returns `ctx.UserValue(key)` for **any** key type (fasthttp v1.74.0 `server.go:3045`). Works directly |
| `lib.ConvertToBifrostContext` | `lib/ctx.go:330`; parent = the fasthttp ctx (`:376`); `VisitUserValuesAll` → `bifrostCtx.SetValue(key, value)` (`:414`) | Same key, same value (the func is copied, and its named type survives). Neither key is in `reservedKeys` (`core/schemas/context.go:20-69`), so the copy is never dropped |
| `errgroup.WithContext(ctx)` (dashboard, stats) | `handlers/logging.go:2699`, `logstore/rdb.go:1684` | Derived ctx: values kept |
| `RequestWorkContext` (relays, agent registry) | `handlers/utils.go:523` = `WithTimeout(WithoutCancel(ctx))` | Values kept |
| `agentGatewayLogContext` (relay/agent logs) | `handlers/agentgateway.go:838` | `context.Background()` parent, **but** it copies every user value: scope survives |
| `lib.ReadDBRowWithRetries` (post-write re-reads) | `lib/utils.go:23` | Passes the request ctx: **re-reads after create/update are scoped** (consequence in §4) |
| Warp chat goroutine | `handlers/warpchat.go:30-46` | Explicit snapshot of the scope. It **refuses to run** if the value is present but not a `queryscope.QueryScope` |
| Store applies it | `configstore/rdb.go:457` `ScopedDB(ctx, tx...)`; `logstore/rdb.go:180` `ScopedDB`; `logstore/visibility.go:27` `scopedLogsDB` | `scope(db.WithContext(ctx))` is called **immediately**, before the caller adds `.Model/.Table/.Joins` |

**`context.Background()` in handlers:** the sites that exist
(`mcp.go:2528` DNS pre-check, `config.go:1825` URL probe,
`providers.go:897/1855/1873`, `warpmanagement.go`, `clientgateway.go`, live
tables in `logging.go:399`) do not read scoped tables. **No management read
of a scoped table bypasses DAC through the context.** The bypasses are
store methods that don't use `ScopedDB`, and in-memory reads (§4).

**Filter-data cache:** `logging.go:229` `shouldUseFilterDataCache` turns the
cache **off** when a scope is on the context. So with our scope on every
non-all-data request, no cross-user cache leak is possible. Membership
changes then also need no cache purge.

---

## 2. What upstream scopes, and on which columns

### 2.1 Config store (`framework/configstore`)

| Store method(s) | Table (`Statement.Table` at build time) | Ownership columns available |
| --- | --- | --- |
| `GetVirtualKey`, `GetVirtualKeysPaginated`/`getVirtualKeysWindow`, `GetVirtualKeysByIDs`, `GetRedactedVirtualKeys`, `getVirtualKeysPage` (rdb.go:3645–4260) | `governance_virtual_keys` | `id`, `team_id`, `customer_id`, `business_unit_id`, `created_by_user_id` (**never set by OSS**, §4), plus our `gw_virtual_key_users(virtual_key_id,user_id)` in the same DB |
| `GetTeams`, `GetTeamsPaginated`, `GetTeam(…, tx)`, `GetRedactedTeams` (5375–5460, 3668) | `governance_teams` (the select has a correlated `COUNT` subquery on VKs) | `id`, `customer_id`, plus `gw_team_customers`, `gw_team_members` |
| `GetCustomers`, `GetCustomersPaginated`, `GetCustomer(…, tx)`, `GetRedactedCustomers` (5588–5650, 3682) | `governance_customers` | `id`, plus `gw_team_customers`, `gw_business_unit_customers` |
| `GetModelConfigsPaginated`, `GetModelConfigByID` (6328, 6409) | `governance_model_configs` | `scope` (`global`/`virtual_key`/`team`/`customer`/…), `scope_id` |
| `GetVirtualMCPByID/ByName/Paginated` (5141–5164) | `enterprise_mcp_tool_groups` | `created_by_user_id` |
| `GetOauthUserSessionByID`, `GetOauthUserTokenByID`, `ListOauthUserTokens`, `ListPendingOauthUserSessions` (7735, 8473–8517) | `mcp_oauth_flows`, `mcp_oauth_tokens` | `user_id`, `virtual_key_id` |
| `GetMCPPerUserHeaderCredentialByID`, `ListMCPPerUserHeaderCredentials`, `GetMCPPerUserHeaderFlowByID`, `ListPendingMCPPerUserHeaderFlows` (8718–9050) | `mcp_per_user_header_credentials`, `mcp_per_user_header_flows` | `user_id`, `virtual_key_id` |
| `ListOAuth2Sessions`, `GetOAuth2SessionByID` (9950, 10056) | `Table("oauth2_refresh_tokens rt")` gives `Statement.Table = "rt"` (gorm `chainable_api.go:58-74`); joins `oauth2_clients c`, `governance_virtual_keys vk` | `rt.bf_mode` (`user`/`vk`/`session`), `rt.bf_sub` |
| `GetSkill`, `GetSkillLean`, `GetSkillByName`, `ListSkills` (skills.go:658–947) | `skills` | `created_by` |
| `ListSkillVersions`, `GetSkillVersion`, `populateSkillFiles`, `latestCreatedSkillVersion` | `skill_versions` (+ preloads `skill_files`, `skill_file_blobs`, which are unscoped) | `skill_id`, version `created_by` (don't filter children: the parent check covers them) |
| `GetFolders`, `GetPrompts`, `GetPromptByID`, `assertPromptInScope`, `assertFolderPromptsInScope` (prompts.go) | `prompts`, `folders` | **no owner column** (upstream's own tests use `prompts.id <> ?`) |
| `GetModelRouters*`, `GetModelRouter` (modelrouter.go:423–537) | `model_routers` | `scope`, `scope_id` |
| `ListAgentRegistrations`, `GetAgentRegistration` (agent.go:191, 215) | `config_agent_registrations` | no owner column |

Preloads (`Preload("Customer")`, `"Budgets"`, …) run on a `NewDB` session.
They **don't** carry the scope, which is good: a related row is never hidden
by the parent's predicate.

### 2.2 Log store (`framework/logstore`)

| Methods | Table | Columns |
| --- | --- | --- |
| `searchLogs`, `GetStats`, every `Get*Histogram`, `Get*Rankings`, `GetSession*`, `FindByID`, `GetDistinct*`, `HasLogs`, comma-list / JSON-field / dimension-usage rankings, complexity suggestions | `logs`; matviews `mv_logs_hourly`, `mv_filter_*` (`matviews.go:1507…`, `Table("mv_…")`); fan-out subqueries `Table("?", expr)` with `Statement.Table` **forced to `"logs"`** (`rdb.go:556`) | `user_id, team_id, business_unit_id, customer_id, virtual_key_id` (+ JSON `team_ids, …` on raw tables only) |
| `FindMCPToolLog`, `SearchMCPToolLogs`, `GetMCPToolLogStats`, MCP histograms/top tools/filter data (`rdb.go:6832–7379`), `GetMCPToolCountsByDimension` | `mcp_tool_logs`; fan-out `Statement.Table = "logs"` (`rdb.go:7161`) | same five |
| `FindAgentLog`, `ListAgentLogHistory`, ops, stats, histogram, filter data, `FindAgentLogsForDeletion` (`rdb.go:6208–6781`) | `agent_logs`; fan-out `Statement.Table = "logs"` (`rdb.go:6570`) | same five |
| `FindRelayLog`, `SearchRelayLogs`, stats, histograms, top endpoints, filter data, `FindRelayLogsForDeletion`, **`DeleteRelayLogs` (scoped delete)** (`relaylogs.go:548–907`) | `relay_logs`; fan-out `Statement.Table = "logs"` (`relaylogs.go:802`) | same five |
| `warpTopicAssignments`, `ListLogsForWarpTopics` (`warptopics.go:494, 857`) | `warp_topic_assignments`, `logs` | same five (**NOT NULL, `''` for none**) |

**The contract upstream wrote down:** "The scope applies as written for logs.
It is a predicate over user_id, team_id, virtual_key_id, customer_id and
business_unit_id" (`warptopics.go:486-491`). The matviews project exactly
those five, with `COALESCE(...,'')` (`matviews.go:251-271`). A predicate on
`team_ids` or any other column fails on the matview with 42703. Upstream
then treats that as a shape error and **silently disables the matview path
process-wide** (`multi_team_matview_test.go:254-263`). So:

- Log-family predicates use **only** the five scalar columns, **unqualified**
  (the fan-out subqueries are aliased `logs` and the matviews have their own
  names).
- **Never put `''` in an id list.** Matviews and `warp_topic_assignments`
  store "no owner" as `''`, so `'' IN list` would expose unowned rows.
- Multi-team or multi-BU rows (scalar = first team only) are still visible to
  members of the other teams through `user_id IN members`. This is why the
  member expansion is required, not optional.

### 2.3 One scope, several tables per request: detection

These requests do read two or more scoped tables:

- `GET /api/logs/rankings/by-dimension?dimension=team` reads `logs` (or
  `mv_logs_hourly`), then `GetRedactedTeams` reads `governance_teams`
  (`handlers/logging.go:2386`).
- Logs pages resolving VK names: `GetAllRedactedVirtualKeys` →
  `governance_virtual_keys` (`server.go:3627`, `logging.go:2362`).
- Model-config pages: `governance_model_configs` + VK name batch
  (`governance.go:393-405`) → `governance_virtual_keys`.
- MCP sessions: `mcp_oauth_*` + `mcp_per_user_header_*` in one handler
  (`mcpsessions.go:303-309`).
- Skills: `skills` + `skill_versions` (`skills.go:665-670`).

**Why `Statement.Table` can't be read inside the scope func:** `ScopedDB`
calls `scope(db)` before the caller's `.Model/.Table`. Even gorm's deferred
`db.Scopes()` runs before `Statement.Parse` (`gorm callbacks.go:75-118`), so a
`.First(&dest)` without `.Model` has no table yet.

**Recommended mechanism:** the `QueryScope` returns
`db.Where(dacExpr{v, reqRes})`, where `dacExpr` implements
`clause.Expression`. gorm calls `Build(builder)` while rendering the `WHERE`,
after `Parse` (`gorm statement.go:197, 337`). At that point:

- `builder.(*gorm.Statement).Table` is the model's table, the `Table("x")`
  name, the alias for `"x alias"` (`rt`), or the forced `"logs"` on fan-outs;
- `stmt.TableExpr.SQL` lets the expression tell `rt` from other aliases;
- `stmt.DB.Dialector.Name()` drives `queryscope.InSet`-style one-bind lists.
  Re-implement the dialect switch inside `Build`, writing through
  `builder.WriteString` / `builder.AddVar`.

The expression is evaluated per statement, so `Count` + `Find` on a reused
`*gorm.DB` and `Session` clones all render it correctly, and it works for
scoped `DELETE`s (`DeleteRelayLogs`).

**Unknown table → fail closed (`1 = 0`)** and log once per table name.
Tables that are deliberately unfiltered (`prompts`, `folders`,
`skill_versions`, `config_agent_registrations`, `skill_files`, …) are
listed explicitly as `TRUE`. A census test (§9) keeps the list complete as
upstream adds scoped reads.

### 2.4 Choosing the DAC scope per table

`Checker.Scope(role, resource)` gives one of the 5 values per resource. The
resource is picked from **the table**, with one exception:

- **Log-family tables** (`logs`, `mv_*`, `mcp_tool_logs`, `agent_logs`,
  `relay_logs`, `warp_topic_assignments`): use the **request's** resource
  (`rbac.Lookup(method, path).Resource`) when it is a log or analytics
  resource (`Logs`, `MCPLogs`, `AgentLogs`, `RelayLogs`, `Dashboard`,
  `Observability`, `Warp`, `WarpSession`, `Metrics`, `FinOps`). Fan-outs
  report `"logs"` even for MCP, agent and relay reads. Otherwise map by
  table: `logs`/`mv_*`/`warp_topic_assignments` → `Logs`, `mcp_tool_logs` →
  `MCPLogs`, `agent_logs` → `AgentLogs`, `relay_logs` → `RelayLogs`.
- **Other tables:** `governance_virtual_keys` → `VirtualKeys`,
  `governance_teams` → `Teams`, `governance_customers` → `Customers`,
  `governance_model_configs` → `Governance`, `enterprise_mcp_tool_groups` →
  `VirtualMCPs`, `skills` → `SkillsRepository`, `model_routers` → `Routers`,
  `mcp_oauth_*`/`mcp_per_user_header_*` → `MCPGateway`,
  `oauth2_refresh_tokens` → `MCPGateway`.
- **`Self` routes** (`rbac` table, e.g. `/api/oauth/per-user/`,
  `/api/oauth2/sessions`): **own-data** for every table, unless the role's
  default DAC is `all-data`.

---

## 3. DimensionScope

**Consumers:** `applyDimensionCeiling` / `…Complement` (`logstore/rdb.go:7650,
7713`) at `rdb.go:3786, 3916, 3947, 4022, 4830, 4933, 5057, 5327, 6579, 7167,
7700`, `matviews.go:2450-2953`, `dimensionusage.go:120, 277`,
`relaylogs.go:809`, and the filter matviews at `matviews.go:3200`.

- `scope(idCol)` returns `(allowed, bounded)`. `bounded=false` means no
  ceiling. `bounded` with an empty list means only the "Unassigned" bucket.
- Rows with an empty id are always kept (Unassigned).
- Rankings add hidden ids back as one "Other" row.

**What we return, per `idCol`**, for the resource's scope. For all-data,
return a **nil** DimensionScope.

| idCol | allowed | Note |
| --- | --- | --- |
| `user_id` | U (visible users, always including p) | |
| `team_id` | T_vis ∪ teams(p) | p may always see the names of its own teams on its own rows |
| `business_unit_id` | B_vis ∪ BUs(p) | |
| `customer_id` | C_vis ∪ customers(p) | customers(p) = customers linked to p's teams and BUs |
| `virtual_key_id` | VK ids visible under `VirtualKeys` DAC ∪ K(U) | |
| `project_id`, `selected_key_id`, `model_router…`, `alias`, `app`, `user_agent`, … | `bounded=false` | These describe the request, not the organisation |

**Caveat:** the filter-matview path binds `id IN ?` **per element**
(`matviews.go:3205`, not `InSet`). A customer-data principal with more than
~60k visible users would exceed Postgres's parameter limit there. This is
acceptable for v1; note it in the test plan.

---

## 4. Writes and reads that bypass the scoped store

| Path (handler) | Scoped pre-read? | Gap → guard in our layer |
| --- | --- | --- |
| `POST /api/governance/virtual-keys` (`governance.go:2407`) | none; `CreateVirtualKey` writes with `DB()`; post-create re-read **is** scoped (`:2689`) | (a) `team_id`/`customer_id`/`business_unit_id` in the body must be in the caller's writable sets, and the user assignment (ours) must be within U. (b) **`created_by_user_id` is never set by OSS**: stamp it in a `storehooks` before-create callback from ctx `BifrostContextKeyUserID`, otherwise the re-read 404s for own-data callers and gets retried until it times out |
| `PUT /api/governance/virtual-keys/{id}` (`:2894`, pre-read `:2944`) | yes (404 outside scope) | The **new owner** in the body is unchecked, and the post-update re-read is scoped. Validate the target owner before `next()` |
| `DELETE …/virtual-keys/{id}` (`:3621`), rotate (`virtualkeyrotation.go:60`), budget override (`:2774`) | yes | none |
| `POST …/virtual-keys/rotate` (bulk, `:3546`) | per id via `rotateVirtualKeyByID` | none (out-of-scope ids → 404 entries) |
| `GET …/virtual-keys?from_memory=true`, `GET …/virtual-keys/{id}?from_memory=true` (`:2101`, `:2711`), model configs (`:4649`), provider governance (`:5400`) | **in-memory, unscoped** | For non-all-data callers, delete the `from_memory` query arg before `next()` (falls back to the scoped DB path) |
| `GET /api/governance/budgets`, `/rate-limits` (`:4551`, `:4565` → `configstore/rdb.go:5876`, `5750`, plain `DB()`) | **unscoped** | Serve our own filtered version for non-all-data callers (`governance_budgets` has `virtual_key_id, team_id, customer_id, business_unit_id`), or refuse. Rate limits are visible only through their owners |
| `POST /api/governance/teams` (`:3726`) | none; re-read scoped (`:3832`) | Body `customer_id` must be visible. The creator usually can't see a team it isn't in, so the re-read fails: **don't attach a QueryScope to POST-create of teams and customers** (only that route) |
| `PUT /api/governance/teams/{id}` (`:3872`, pre-read `GetTeam`) | yes | new `customer_id` must be visible |
| `DELETE …/teams/{id}` (`:4090`), `PUT`/`DELETE …/customers/{id}` (`:4320`, `:4515`) | yes | none |
| `POST /api/governance/customers` (`:4190`) | none | same as team create |
| `POST/PUT /api/governance/model-configs` | `GetModelConfigByID` scoped on update | `scope_id` must name a visible VK/team/customer |
| `DELETE /api/logs` (`logging.go:582` → `logstore/rdb.go:5986`, `s.db`) | **unscoped delete** | Before `next()`: count the ids through `LogsStore.(interface{ ScopedDB(ctx) *gorm.DB })` with our scope. 404 if count ≠ len(ids) |
| `DELETE /api/mcp-logs` (`logging.go:596` → `rdb.go:7040`) | **unscoped** | same check on `mcp_tool_logs` |
| `DELETE /api/relay-logs`, `/api/agents/history` | scoped (`relaylogs.go:883`, `rdb.go:6794`) | none |
| `POST /api/logs/recalculate-cost` | background job, filters only, no scope | Require all-data on `Logs` (403 otherwise) |
| `GET /api/oauth2/sessions`, `DELETE …/{id}` (`mcpoauth2sessions.go:33`) | scoped store, but `rbac` says **`Self`** and no handler filter → **every signed-in user lists all grants today** | Own predicate for `Self` (§2.4): `(rt.bf_mode='user' AND rt.bf_sub = :p)` (plus VKs the user owns when `bf_mode='vk'`) |
| VK list `?user_id=` (`configstore/rdb.go:4156`) | fails closed (`1=0`) in OSS | Not DAC. Our layer may translate it to `ids=` from `gw_virtual_key_users` (P2b) |
| Upstream-owned rows we own: `gw_business_units`, `gw_users`, `gw_audit_events`, membership APIs | our handlers | Apply the same predicate functions directly (no QueryScope needed) |

**Safety net:** a `storehooks` before-create and before-update callback on
`governance_virtual_keys` and `governance_teams`. When `stmt.Context`
carries our principal marker, the owner columns must be in the writable
sets. This also catches paths we don't parse. Register it in `main.go`
before `Bootstrap` (§5).

---

## 5. Server hooks: which are copied at Bootstrap

`Bootstrap` (`server.go:3834`) calls `RegisterAPIRoutes` (`:4143`), which
**copies** the fields into handlers. `gwauth.Install` runs after
`Bootstrap`, so anything copied by value there must be a late-bound closure
set in `main.go` before `Bootstrap`.

| Field | Where captured | Captured at Bootstrap? | What to do |
| --- | --- | --- | --- |
| `ExternalQuotaBudgetResolver` | `NewGovernanceHandler(...)` `:3274`; `WarpResolvers` `:3359` | **yes** | Pre-Bootstrap closure that delegates to an `atomic.Pointer` filled by `Install`. **It must behave like nil until filled**, because handlers branch on `!= nil` (`governance.go:6323`, `vkusagesort.go:108`). Return `(nil, nil)` = "use the key's own budget rows" (`applyExternalQuotaBudgets`) |
| `VirtualKeyAssigneeResolver` | `:3274`, `:3360` | **yes** | Same; empty map until installed (`governance.go:1823-1840`) |
| `VirtualKeyBusinessUnitResolver` | `:3274` | **yes** | Same (`governance.go:1858-1875`) |
| `WarpUserGovernanceReader`, `WarpCallerRestrictionResolver` | `WarpResolvers` `:3361-3362` | **yes** | Same. The restriction resolver is only precision (`warp/scope.go:60-80`): our scope is on the context, so `ScopeFromContext` already sees it |
| `ExternalGovernanceBatchResolver`, `ExternalEntityGovernanceResolver` | `h.Set…` `:3276-3277` | yes, **but** exported setters exist (`vkusagesort.go:16`, `entitysort.go:10`) | `Install` can call `s.GovernanceHandler.SetExternal…(…)` (nil-check `s.GovernanceHandler`; it is nil when the governance plugin is off) |
| `AuthMiddleware` | built inside `Bootstrap` (`:4086`) | n/a | We don't set it. Our layer bypasses it with `IsAPIKeyAuthContextKey` |
| `storehooks.RegisterPoolOpened` | stores call `PoolOpened` when the pool opens (`configstore/postgres.go:83`, `logstore/postgres.go:270`) | **yes** (pools opened earlier are not replayed) | Register in `main.go` before `Bootstrap`; also on refreshed pools (`configstore/postgres.go:119`) |
| `governance.RegisterExtraScopedIDsResolver` | package-global, read per request | no | Can be registered any time (P2b access profiles) |

---

## 6. Attribution on log rows (what we must stamp)

**Reading** (logging plugin): the scalar `team_id/customer_id/business_unit_id`
and user come from `BifrostContextKeyGovernanceTeamID`, `…CustomerID`,
`…BusinessUnitID` and `BifrostContextKeyUserID`/`Name`
(`plugins/logging/main.go:2540-2547`). The arrays come from
`…TeamIDs`/`…BusinessUnitIDs`/`…CustomerIDs` (`:2631-2645`). Empty columns
are then filled from `ctx.Grant().Identity()`
(`realtimetranscript.go:64-97`). Relay and MCP rows follow the same path.

**Writing** (OSS governance, VK path): `StampVirtualKeyScope`
(`plugins/governance/store.go:1540`) → `keyOrganizationOf` (`:1563`) looks at
the VK's `TeamID` and `CustomerID` **only**. It stamps the team, the team's
single `governance_teams.customer_id`, and the key's own customer
(`:1580-1596`; identity: `:1686-1711`).

| Request | Stamped by upstream | Missing → ours |
| --- | --- | --- |
| Team-owned VK | team_id, customer_id (team's first customer) | nothing for DAC (customer-data sees it via `team_id ∈ T_C`). Optionally `CustomerIDs` = all linked customers |
| Customer-owned VK | customer_id | — |
| **BU-owned VK** | **nothing** (`BusinessUnitID` ignored) | `business_unit_id`/name/ids = owner BU (+ `CustomerIDs` of the BU) |
| **User-owned VK** (`gw_virtual_key_users`) | nothing | `user_id`/name/email = assignee. Plus the assignee's teams, BUs and customers in the `*IDs` keys |
| User credential (session, `bfst-` API key, IdP JWT) | `user_id` (from our stamp) | team/BU/customer = the user's memberships: scalar = first, arrays = all |

**How to stamp:**

- **User-credential requests:** set the governance keys as fasthttp user
  values in `serveOther` with `stamp`. They are copied into the
  `BifrostContext` and nothing on the non-VK path overwrites them.
- **VK requests:** do **not** set `BifrostContextKeyUserID` before routing.
  `lib.SettleIdentity` (`lib/grant.go:77-106`) would turn the request into
  a user identity (upstream's own doc: on a VK request "User() stays nil,
  even when … `BifrostContextKeyUserID` names that user", `core/schemas/bifrost.go:546-548`).
  The clean fix is a small gateway LLM/MCP plugin ordered after governance.
  Its pre-hook reads `BifrostContextKeyGovernanceVirtualKeyID` and sets
  `UserID`/`BusinessUnitID`/arrays. The logging post-hook runs after it,
  since post-hooks run in reverse order. **Planned for P2b**; register it
  through the same mechanism P2b uses for governance.
- **v1 fallback (needed anyway for history and ownership changes):** the read
  predicate includes `virtual_key_id IN K(U) ∪ K(B)`: keys **currently**
  owned by visible users and BUs. Without write-time stamps, those rows rank
  as "Unassigned" on user and BU dimensions. This is acceptable for v1.

---

## 7. Design: `gateway/internal/dac`

### 7.1 Principal resolution

All tables live in the config DB (`s.Config.ConfigStore.DB()`).

```
Org(p) = {
  Teams    = gw_team_members(user=p)
  BUs      = gw_business_unit_members(user=p)
  Customers= gw_team_customers(team∈Teams) ∪ governance_teams.customer_id(id∈Teams)
             ∪ gw_business_unit_customers(bu∈BUs)
}
Vis(p, scope) → {U, T, B, C, K} (id sets, '' removed):
  own:      U={p} T=∅ B=∅ C=∅
  team:     T=Teams;  U={p} ∪ members(T)
  bu:       B=BUs;    U={p} ∪ members(B)
  customer: C=Customers; T=teams linked to C (gw_team_customers ∪ governance_teams.customer_id∈C);
            B=BUs linked to C (gw_business_unit_customers); U={p} ∪ members(T ∪ B)
  all:      nil (no scope at all)
  K = gw_virtual_key_users(user∈U) ∪ governance_virtual_keys(created_by_user_id∈U)
      ∪ governance_virtual_keys(business_unit_id∈B)        // §6 fallback
```

- Compute lazily per scope; at most 4 scopes per user.
- **Cache:** `map[userID]*entry{org, vis[scope], epoch, expires}`.
  - A global `atomic.Uint64` epoch is bumped by `storehooks` after-create,
    after-update and after-delete callbacks on `gw_team_members`,
    `gw_business_unit_members`, `gw_team_customers`,
    `gw_business_unit_customers`, `gw_business_units`,
    `gw_virtual_key_users`, `governance_teams`, `governance_customers` and
    `governance_virtual_keys` (owner columns).
  - Role and role-override edits already call `Checker.Invalidate`. The scope
    is read from the Checker per request, so nothing else is needed.
  - TTL is 60 s as a backstop (config sync, raw SQL).
  - One server (decision 4), so an in-process cache is fine.
- Store the `Vis` on the principal (user value `gw-dac`) so our own handlers
  (BUs, users, audit, membership APIs) use the same sets.

### 7.2 Request flow (a `gwauth.Hook`, after `authorize`)

1. Skip if local admin, if the route is public, or if the route is
   inference/`/v1/mcp`. Never scope inference: governance and MCP per-user
   token lookups read `ScopedDB` during execution. Internal MCP tool calls
   re-enter `Wrap` as management requests and are scoped there.
2. `perm := rbac.Lookup(method, path)`; `reqRes := perm.Resource`.
3. `subject := p.ViewAs ?? &p.User`. Role for the scope: the viewed user's
   role under view-as (see 7.5), else `p.RoleID`.
4. If every scope the request could touch is all-data (cheap check: the
   role's default and all overrides are all-data): set nothing.
5. Otherwise set
   `ctx.SetUserValue(schemas.BifrostContextKeyQueryScope, queryscope.QueryScope(func(db){ return db.Where(dacExpr{…}) }))`
   and the `DimensionScope` for `reqRes`.
   - **Exception:** don't set the QueryScope on `POST /api/governance/teams`
     and `POST /api/governance/customers` (§4). Their body guards still run.
6. Run the write guards for the route (§4): body owner check,
   `from_memory` strip, logs-delete pre-check, refusals.

### 7.3 Predicates (`dacExpr.Build` by table)

`IN :X` is one bound list (Postgres `= ANY(?::text[])`, SQLite `json_each`).
An empty set drops its clause. If every clause is dropped, emit `1 = 0`.
`p` = subject id.

| Table | own | team / bu / customer (sets from 7.1) |
| --- | --- | --- |
| log family (unqualified) | `user_id = :p OR virtual_key_id IN :K` | `user_id IN :U OR team_id IN :T OR business_unit_id IN :B OR customer_id IN :C OR virtual_key_id IN :K` |
| `governance_virtual_keys` (qualified) | `gvk.created_by_user_id = :p OR gvk.id IN :Kp` | `gvk.created_by_user_id IN :U OR gvk.id IN :K OR gvk.team_id IN :T OR gvk.business_unit_id IN :B OR gvk.customer_id IN :C` |
| `governance_teams` | `governance_teams.id IN :Teams(p)` **[decision D1]** | `governance_teams.id IN :(T ∪ Teams(p))` |
| `governance_customers` | `1=0` **[D2]** | team/bu: `1=0` [D2]; customer: `governance_customers.id IN :C` |
| `governance_model_configs` | `scope='global' OR (scope='virtual_key' AND scope_id IN :VKvis) OR (scope='team' AND scope_id IN :Tvis) OR (scope='customer' AND scope_id IN :Cvis) OR (scope='business_unit' AND scope_id IN :Bvis) OR (scope='user' AND scope_id IN :U)` | same |
| `model_routers` | same shape as model configs | same |
| `enterprise_mcp_tool_groups`, `skills` | `created_by… = :p OR created_by… IS NULL` | `created_by… IN :U OR … IS NULL` (no owner = everyone, 06 §3) |
| `mcp_oauth_*`, `mcp_per_user_header_*` | `user_id = :p OR virtual_key_id IN :Kp` | `user_id IN :U OR virtual_key_id IN :VKvis` |
| `rt` / `oauth2_refresh_tokens` | `(rt.bf_mode='user' AND rt.bf_sub = :p) OR (rt.bf_mode='vk' AND rt.bf_sub IN :Kp)` | `(bf_mode='user' AND bf_sub IN :U) OR (bf_mode='vk' AND bf_sub IN :VKvis)` |
| `prompts`, `folders`, `skill_versions`, `skill_files`, `skill_file_blobs`, `config_agent_registrations` | `TRUE` | `TRUE` |
| anything else | `1 = 0` + log | `1 = 0` + log |
| ours: `gw_users` | `id = :p` | `id IN :U` |
| ours: `gw_business_units` | `id IN :BUs(p)` | `id IN :(B ∪ BUs(p))` |
| ours: `gw_audit_events` | `actor_user_id = :p` | `actor_user_id IN :U` |

`VKvis`/`Tvis`/`Cvis`/`Bvis` mean the id sets visible under *that* table's own
resource scope (the matrix row "budgets on visible entities"). Compute them
through the same 7.1 sets and the VK predicate.

### 7.4 Writable sets (body guards)

For VirtualKeys Create/Update, the target owner must satisfy:

- team ∈ T ∪ Teams(p);
- BU ∈ B ∪ BUs(p);
- customer ∈ C;
- user assignee ∈ U;
- no owner: allowed. The creator owns it through `created_by_user_id`.

Teams: the target `customer_id` must be in `C` (customer-data). Otherwise it
must be empty or unchanged. Model configs: `scope_id` must be in the visible
set for its `scope`.

### 7.5 View-as

- Only `GET`/`HEAD`. Everything else gets 403 before RBAC.
- Starting view-as requires `Users:ViewAs`, and the viewed user must be in
  the viewer's `Users` visibility U. Check this when the session is created
  (P2a).
- RBAC: the viewed user's permissions ∩ the viewer's.
- DAC: computed for the viewed user, with the viewed user's role scopes. The
  page shows what they see. It can't widen past the viewer, because the
  viewer could see that user.
- `stamp` keeps the real user in `BifrostContextKeyUserID` (audit,
  filterdata identity) and sets `BifrostContextKeyTargetUserID` to the
  viewed user. With a scope present the filter cache is off (§1), so there
  is no cross-identity cache.

---

## 8. Not add-only, or awkward: least-bad options

| Issue | Least-bad option |
| --- | --- |
| Scope func can't see the table at call time | Build-time `clause.Expression` (§2.3). Relies on gorm passing `*gorm.Statement` as the builder (true in v1.31.1). Pin it with a test |
| OSS never writes `created_by_user_id` | `storehooks` before-create callback (pre-`Bootstrap` registration in our `main.go`) |
| Resolvers copied at Bootstrap | Late-bound nil-equivalent closures in `main.go` (§5) |
| BU and user attribution missing on VK rows | v1: read-time `K` predicate. P2b: gateway plugin after governance (§6) |
| `from_memory`, budgets, rate limits, log deletes, recalculate-cost | Guards in our layer (§4); no upstream edit |
| `/api/oauth2/sessions` is `Self` but unfiltered upstream | Own-data predicate on `rt` for `Self` routes; alternatively reclassify to `MCPGateway` |
| Team or customer create re-read fails for scoped creators | No QueryScope on those two POST routes, plus a body guard |
| Matview filter path binds `id IN ?` per element | Accept for v1; a principal with >60k visible users hits the PG limit only on dropdowns |
| Upstream evidence for a wider team-data: upstream's own helper `teamDataScope` ORs `customer_id`/`business_unit_id` (`multi_team_matview_test.go:245-252`, `matviews.go:262-266`) | **[D3]** Follow 06 §3 (team-data = teams only), which is narrower and safer. Widening is a one-line change in 7.1 |

**Decisions to confirm (rule 13 subagent if no answer):**

- **D1:** own-data and BU-data still see the teams p is a member of.
- **D2:** customers are visible only with customer-data.
- **D3:** team-data stays narrow.
- **D4:** customer-data excludes p's own teams and BUs that link to no
  customer, as written ("everything under the customers…"). Recommend adding
  Teams(p) and BUs(p) to the group sets anyway, because "every scope includes
  own data".

---

## 9. Test plan

### 9.1 Unit (`internal/dac`, SQLite + Postgres from `framework/docker-compose.yml`)

- **Expression renders per table:** dry-run statements for every table in
  §7.3, including `Table("?", expr)` with forced `"logs"`, `Table("mv_logs_hourly")`,
  `Table("oauth2_refresh_tokens rt")`, `Count` followed by `Session().Find`,
  and a scoped `Delete`.
- **Named types:** reading back through `queryscope.FromContext` and
  `DimensionFromContext` on (a) the fasthttp ctx, (b) a `ConvertToBifrostContext`
  result, (c) `agentGatewayLogContext`, (d) the warpchat snapshot.
- **`''` never in lists:** an unowned matview row (`user_id=''`) stays
  hidden from every non-all scope.
- **Census test:** call every `ScopedDB` store method listed in §2 with a
  recording scope. Assert that every `Statement.Table` seen is in the
  predicate map, and fail on new tables.

### 9.2 DAC matrix (integration: real upstream server + `gwauth.Install`)

Fixture org:

- Customers C1, C2.
- Teams: T1 → C1; T2 → C1 and C2 (multi-link via `gw_team_customers`);
  T3 → none.
- BUs: B1 → C1; B2 → none.
- Users:
  - **me**: T1, B1;
  - **mate**: T1;
  - **bu**: B1 only;
  - **cust**: T2 only (shares C1);
  - **multi**: T2 and T3;
  - **stranger**: B2;
  - **loner**: no group.

Keys:

- one per user (user-owned);
- one per team, one per BU, one per customer (group-owned);
- one unowned key created by **me**;
- one unowned key created by an admin.

Log, MCP-log, relay and agent rows for each key plus user-credential rows,
plus **unowned rows** (all columns empty).

For each scope (own, team, bu, customer, all) × resource (`Logs`,
`MCPLogs`, `RelayLogs`, `AgentLogs`, `VirtualKeys`, `Teams`, `Customers`,
`BusinessUnits`, `Users`, `AuditLogs`, `Governance` budgets, `Self` oauth2
sessions), assert the exact visible id set on list, get-by-id (404 outside),
count, stats, histogram, rankings and filterdata. Do it twice: matview path
(`matViewsReady=true`, long window) and raw path (short window). Expected
per relationship:

| Relationship | own | team | bu | customer | all |
| --- | --- | --- | --- | --- | --- |
| self rows and self-owned key rows | ✓ | ✓ | ✓ | ✓ | ✓ |
| mate (shares T1) | – | ✓ | – | ✓ (T1 → C1) | ✓ |
| bu (shares B1) | – | – | ✓ | ✓ (B1 → C1) | ✓ |
| cust (T2, linked to C1) | – | – | – | ✓ | ✓ |
| multi (T2 + T3; rows scalar `team_id=T3`) | – | – | – | ✓ via `user_id ∈ members(T2)` | ✓ |
| stranger (B2, no customer) | – | – | – | – | ✓ |
| loner | – | – | – | – | ✓ |
| team-key T1 rows | – | ✓ | – | ✓ | ✓ |
| BU-key B1 rows (no BU stamp, §6) | – | – | ✓ via `K(B)` | ✓ | ✓ |
| customer-key C1 rows | – | – | – | ✓ | ✓ |
| customer-key C2 rows (me reaches only C1) | – | – | – | – | ✓ |
| unowned rows / unowned admin key | – | – | – | – | ✓ |
| unowned key created by me | ✓ | ✓ | ✓ | ✓ | ✓ |

Then:

- **Dimension assertions:** with team-data, a **multi** row visible via T2
  membership names T3 on `team_id`, and the ranking puts it under "Other".
  Filter dropdowns never list C2/T3/B2 for a team-data user.
- **Write guards:**
  - create or move a VK to an invisible team/BU/customer → 403;
  - update or delete an invisible VK/team/customer → 404;
  - `from_memory=true` returns only visible keys;
  - `DELETE /api/logs` with one invisible id → 404 and nothing deleted;
  - recalculate-cost by a non-all-data user → 403;
  - an own-data create of an unowned VK succeeds and is visible (the
    `created_by` stamp works).
- **View-as:** an admin viewing **mate** sees exactly mate's sets; `PUT`
  → 403.
- **Invalidation:** add **me** to T2 → the next request sees cust's rows
  (epoch); edit a role override → immediate.
- **Regression:** Warp chat under a team-data user runs (scope snapshot
  accepted) and reports a restricted scope.

---

## 10. Implementer steps

1. **`main.go`, before `Bootstrap`:**
   - install late-bound closures for `ExternalQuotaBudgetResolver`,
     `VirtualKeyAssigneeResolver`, `VirtualKeyBusinessUnitResolver`,
     `WarpUserGovernanceReader` and `WarpCallerRestrictionResolver` (nil
     behaviour until filled);
   - `storehooks.RegisterPoolOpened(dac.RegisterCallbacks)`, which adds
     epoch bumps, the `created_by_user_id` stamp and the owner-column safety
     net.
2. **`internal/dac`:**
   - `Resolver` (7.1) with cache and epoch;
   - `Vis`;
   - `Expr` (`clause.Expression`, table switch §7.3, dialect one-bind lists,
     `''` filtering);
   - `DimensionScope` (§3);
   - `TableResource` map (§2.4);
   - `Writable` checks (7.4).
3. **`gwauth`:**
   - a DAC `Hook` (7.2) that sets the typed user values;
   - per-route guards (§4) in the hook or as route wrappers;
   - `Install` fills the late-bound pointers and calls
     `s.GovernanceHandler.SetExternal…` (nil-check it).
4. **Our own handlers** (BUs, users, audit, memberships): use `dac.Vis` from
   the request.
5. **Attribution:** in `serveOther`, stamp the governance team/BU/customer
   keys for user-credential requests. Track the VK attribution plugin as a
   P2b item (§6).
6. **Tests:** §9.1, then the §9.2 matrix. Add the census test to CI so a
   rebase that adds a scoped table fails loudly.
