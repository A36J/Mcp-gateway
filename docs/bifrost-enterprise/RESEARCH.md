# Bifrost + white-room enterprise features: research

Phase 0 of the project: fork the open-source Bifrost gateway unchanged ("no
pruning, only additions") and add our own versions of the features Bifrost
sells in its closed Enterprise build:

1. **SSO**: OIDC login, SCIM provisioning, identity sync
2. **RBAC**: roles × resources × operations
3. **DAC**: which rows each role can see, based on the org hierarchy
4. **Guardrails**: rules plus profiles, block, redact, detect
5. **Audit logs**: signed, diffed, exportable

This document records what we learned, where it came from, and a proposed
plan. It contains no code.

---

## 0. Method and sources (white-room rules)

| Source | What it is | License | Used for |
| --- | --- | --- | --- |
| `github.com/maximhq/bifrost` at `fa9d850` (2026-12-15) | OSS gateway: Go core, framework, transports, React UI | Apache-2.0 | The base we fork, and the extension points it leaves for an enterprise build |
| `bifrost/docs/enterprise/**` (same repo) | Public product docs for the Enterprise features | Apache-2.0 (in repo) | **Behavioural spec**: what each feature does, its rules and config shapes |
| `bifrost/docs/openapi/openapi.json` versus `openapi-oss.json` | Public API spec, with and without enterprise routes | Apache-2.0 | **Interface spec**: 118 enterprise-only paths with request and response schemas |
| `bifrost/ui/app/_fallbacks/enterprise/**` | 91 OSS stub files for what the enterprise UI must export | Apache-2.0 | **UI contract**: the component and hook names our UI must provide |

**We have not seen and will not use** any Enterprise binary, container image,
private repository or decompiled code. Everything below comes from the public
sources above. Rules for the build phase:

- Implement from this document and the docs and OpenAPI only. Don't paste
  prose from the docs into code comments.
- Don't use "Bifrost Enterprise" or Maxim branding for our additions. Give
  them our own name. "Bifrost" stays only where the Apache-2.0 upstream
  already uses it, and the upstream `NOTICE` and `LICENSE` are kept.
- Matching the published **API shapes** (paths, JSON field names) is a
  deliberate choice for compatibility with the upstream UI hooks. If that
  needs legal sign-off, get it before phase 1. This document is not legal
  advice.

---

## 1. Key findings

1. **Upstream is built to accept an enterprise build on top.** OSS Bifrost
   already contains the extension points the Enterprise build plugs into:
   - **Go:** resolver and manager fields on `BifrostHTTPServer`, a
     `QueryScope` row filter that both stores apply, `storehooks` (GORM
     callbacks on every DB pool), `RecordAuditChange` (before/after diffs
     collected by every OSS handler), an `IsEnterprise` context flag,
     guardrail and redaction context keys, and `grant` (the logic that
     combines access profiles and projects).
   - **UI:** Vite resolves `@enterprise` to `ui/app/enterprise` if that folder
     exists, and otherwise to `ui/app/_fallbacks/enterprise`, which holds
     "contact us" stubs and an RBAC context that allows everything.

   So "add only, never prune" is realistic. We put our code in **new
   directories**, wire it in through these extension points, and keep
   upstream files nearly untouched. That makes rebasing on upstream cheap.
2. **The interface is already specified.** The public OpenAPI lists every
   enterprise route for users, roles, permissions, teams and members,
   business units, customers, access profiles, projects, API keys and audit
   logs. Guardrail and SCIM/IdP management routes are **missing** from the
   OpenAPI, so we derive those from the docs (§6, §7.3).
3. **Bifrost's hierarchy is fixed and shallow.** It has Customer → (Business
   Unit | Team) → User. BUs and Teams are flat siblings that cannot nest. DAC
   scopes are **separate choices, not a ladder**: "BU data" does not include
   "team data". That fits SaaS resellers but not a real org chart (division →
   department → group → squad). This is the main design decision, covered in
   §4.
4. **RBAC, DAC and access profiles are intertwined.** Roles grant
   permissions, DAC is set on the role, access profiles attach to roles, and
   the IdP decides the role. SSO has to come first, or very early, because
   **there is no default role**: every sign-in must resolve to one.
5. **Clustering is assumed everywhere.** Enterprise docs speak of changes
   that "propagate across the cluster within moments" (gossip). Our first
   version can be single-node, or multi-node with Postgres LISTEN/NOTIFY for
   cache invalidation. Gossip clustering is out of scope.

---

## 2. Upstream architecture and extension points

### 2.1 Layout (OSS, Go 1.2x, ~10k commits)

```
core/          engine: providers, plugin pipeline, MCP, schemas (context keys, plugin interfaces)
framework/     configstore (GORM: sqlite/postgres), logstore (sqlite/postgres/clickhouse),
               queryscope, storehooks, grant, objectstore, sidekiq (jobs), featureflags …
plugins/       governance (VKs, budgets, rate limits), logging, otel, semanticcache, …
transports/bifrost-http/   fasthttp server, handlers (~27), middlewares, lib, main.go
ui/            React + Vite + TanStack Router, Redux Toolkit Query, i18n
docs/          Mintlify docs incl. enterprise/** and openapi/**
```

Request pipeline: `HTTPTransportPreHook` → `PreLLMHook` chain (registration
order) → provider → `PostLLMHook` (reverse order) → `HTTPTransportPostHook`.
MCP tool calls have `PreMCPHook` and `PostMCPHook`. Streams pass through
`HTTPTransportStreamChunkHook`.

### 2.2 Go extension points the enterprise build uses (OSS has them all; we fill them in)

| Extension point | Where | What we hang on it |
| --- | --- | --- |
| `server.BifrostHTTPServer` exported fields: `AuthMiddleware`, `ShellRewriter`, `OAuth2IdentityResolver`, `External*Resolver`, `VirtualKeyAssigneeResolver`, `VirtualKeyBusinessUnitResolver`, `Warp*Resolver`, … | `transports/bifrost-http/server/server.go` | Our own `main` builds the server, sets these fields, then calls `Bootstrap` and `Start` |
| `Managers` interface passed to `RegisterAPIRoutes` | same | Wrap governance and config managers, for example to add audit records or cluster reloads |
| `RegisterAPIRoutes(ctx, managers, middlewares...)`, `RegisterInferenceRoutes(...)`, `PrepareCommonMiddlewares()` | same | Inject our authN, RBAC and DAC middlewares and register our extra `/api/...` routes |
| `schemas.BifrostContextKeyIsEnterprise` | `core/schemas/bifrost.go` | When set, OSS skips its setup lock and basic-auth assumptions (`server.go:4097,4168`, `plugins.go:330,351`) |
| `queryscope.WithQueryScope(ctx, func(*gorm.DB)*gorm.DB)` and `DimensionScope` | `framework/queryscope` | **DAC**: one middleware puts a row filter on the request context, and the config and log stores apply it on read |
| `storehooks.RegisterPoolOpened` | `framework/storehooks` | Register GORM callbacks on every pool, e.g. extra DAC enforcement on writes and owner stamping |
| `lib.RecordAuditChange(ctx, event, type, id, name, before, after)` and `configstore.AuditChangesUserValueKey` | `transports/bifrost-http/lib/auditchange.go` | **Audit**: OSS handlers already record named before/after changes, and they are dropped in OSS. Our audit middleware collects and signs them |
| `BifrostContextKeyUserRoleID`, `IsLocalAdminContextKey`, `BifrostContextKeyTargetUserID`, `BifrostContextKeySessionToken` | `core/schemas/bifrost.go` | Identity on the request context |
| `BifrostContextKeyGuardrailMetadata`, `…GuardrailHeaders`, `…RedactionData`, `…DeferredGuardrail` | same | **Guardrails**: the logging plugin already understands these. Our guardrail plugin sets them |
| `configstore` list filters `UserID`, `BusinessUnitID`, `ExcludeAccessProfileManagedVirtual` | `framework/configstore/store.go` | Labelled "Enterprise-only" upstream: these are the hooks for user- and BU-owned virtual keys |
| `TableTeam.AccessProfile`, `TableCustomer.AccessProfile` (config-file-only fields) | `framework/configstore/tables` | Config sync for profiles, already parsed |
| `plugins/governance` `IsEnterprise` flag and its limit-ownership check | `plugins/governance/main.go` | Lets entities carry profile-based limits in place of legacy budgets |
| `framework/grant` (permit, access, limit, identity) | `framework/grant` | OSS implementation of profile and project composition (`intersect` / `union`). Reuse it, don't rewrite it |

### 2.3 UI extension point

- `ui/vite.config.mts`: if `ui/app/enterprise` exists it is the `@enterprise`
  alias, otherwise `ui/app/_fallbacks/enterprise`.
- 91 stub files define the contract. The ones that matter here:
  - `lib/contexts/rbacContext.tsx`: `RbacResource` enum (55 resources),
    `RbacOperation` (`View, Create, Update, Delete, Reveal, Download,
    CreateStandalone, ViewAs, Read`), `RbacProvider`, `useRbac`,
    `useRbacContext`
  - `components/rbac/rbacView.tsx`, `user-groups/{usersView, teamsView,
    businessUnitsView, sheets/customerDetailSheet}`,
    `org-chart/views/orgChartView`
  - `components/scim/scimView.tsx` and its wizard, `login/loginView.tsx`,
    `view-as/*`
  - `components/audit-logs/auditLogsView.tsx`
  - `components/guardrails/{guardrailsConfigurationView,
    guardrailsProviderView, guardrailIncidentsView}`
  - `components/access-profiles/*`, `projects/*`, `api-keys/*`
  - `lib/store/apis/*` (RTK Query slices: `accessProfileApi`, `scimApi`,
    `virtualKeyUsersApi`), `lib/store/utils/{tokenManager,
    baseQueryWithRefresh, viewAs}`
  - `lib/registrations/*`: plug-in points for pickers, logs filters and the
    dashboard

  Our UI work means **creating `ui/app/enterprise/` with the same exports**.
  No upstream UI file needs to change.

### 2.4 What OSS already has (don't rebuild)

- Virtual keys (VKs), with budgets, rate limits, model and provider limits
  and MCP tool grants. Owners can be a team or customer, and the user and
  business unit fields are already in the schema.
- Teams and Customers, where a team belongs to **one** customer (`customer_id`
  FK). Enterprise makes this many-to-many through link tables.
- Request and MCP logs, with content-logging toggles and object-storage
  offload.
- An OAuth2 authorization server for MCP, and per-user MCP OAuth.
- Dashboard auth with one local admin (username and password), a setup
  token and temp tokens.
- Plugin system, including WASM and dynamic plugins.

---

## 3. SSO and identity (OIDC, SCIM, sync)

### 3.1 Concepts

- **User**: a person, identified by the IdP subject and email. Has exactly
  **one role** (or none, in which case sign-in is refused). Belongs to N
  teams and N BUs. Holds N access profiles.
- **Identity provider config** (`scim_config` in upstream naming): one
  active provider. Types include `okta | entra | keycloak | zitadel | google |
  auth0 | generic | sailpoint`. All share the same mapping fields. The
  provider-specific parts are discovery and directory APIs.
- **Attribute memory**: for each user, the last value the IdP sent for each
  attribute. A token that *omits* an attribute keeps the stored value. A
  token that *includes* it, even empty, replaces it. This stops slim refresh
  tokens from removing access by accident.
- **Membership source**: each team and BU membership is tagged `manual |
  claims | scim_attr | scim_group`. Syncs only touch memberships of their own
  source. If an IdP grants a membership that already exists as `manual`, the
  IdP **takes it over**.

### 3.2 Sign-in flow (OIDC Authorization Code + PKCE)

1. Redirect to the IdP with scopes `openid profile email offline_access`.
2. On callback, exchange the code, validate the JWT with JWKS (cached), and
   check `iss` and `aud`. Keycloak reads the access token; all others read
   the ID token.
3. Find the user, or create them (refused in SCIM-only mode).
4. Merge the claims with attribute memory.
5. **Decide the role** from `attributeRoleMappings: [{attribute, value,
   role}]`, where `value: "*"` matches any value but only when the attribute
   is present. If several match, `roleResolutionStrategy` picks:
   `highestPermissionCount` (default; ties go by list order) or `order`. With
   no role mappings, match the IdP's role claim to a role name, ignoring
   case.
6. Refusal rules (**there is no default role**):

   | Situation | Sign-in | User's role |
   | --- | --- | --- |
   | Role attribute matches a mapping | ok | set |
   | No role mappings, no role claim, user already has a role | ok | kept |
   | Token and memory have none of the attributes the role mappings read | 403 | kept (the token is not applied) |
   | Attribute present, but its value matches no mapping | 403 | **removed** |
   | A mapping names a role that doesn't exist | 403 | removed |

   A refused sign-in never deletes a user. Admins get a rate-limited "Sign-in
   refused" notification.
7. Apply the team, BU, access-profile and project mappings. Each takes
   `{attribute, value, team|businessUnit|accessProfile|project}`, all
   matching rules apply, and a missing team or BU is **auto-created**.
   Claim paths can be dotted, e.g. `realm_access.roles`.
8. Store the refresh token on the server. The session cookie is `HttpOnly`.
   Session lifetime is `max(IdP token lifetime, minSessionDuration)`, where
   `minSessionDuration` defaults to 30m and ranges from 5m to 7d.

### 3.3 Session refresh, directory sync, deprovisioning

- On expiry, refresh silently and re-apply the claims. If the refresh fails
  *and* the IdP directory says the user is inactive, **remove the user**. A
  failed refresh on its own only signs the user out.
- **Directory sync** runs when SCIM is off and directory API credentials
  exist. The interval is `bulkSyncInterval`: default 24h, range 1h to 30d.
  It creates, updates and removes users. A 24h session sweep also runs.
- **Bulk import**: preview up to 50 users matching a filter, then import.
- **Reconcile existing users** after a rule change: dry-run preview, a
  per-user check, and a "keep users with missing data unchanged" toggle.
  Service accounts and hand-made users are skipped.
- **Removing a user** deletes their VKs, access profiles, team, BU and MCP
  memberships, sessions, and personal budget and rate limit. Service
  accounts are never removed this way.

### 3.4 Inbound SCIM 2.0 (`/scim/v2`)

- Bearer provisioning token, one per provider, which admins can rotate.
  Rotating it is a `high`-severity audit event.
- Handles Users and Groups: create, replace, patch, delete. `active:false`
  removes keys, profiles and memberships but **keeps the stored profile**, so
  reactivation restores access. DELETE also clears the stored profile.
- Each write re-evaluates every mapping **synchronously**. Group pushes with
  more than 500 members are applied in the background.
- `claimScimAttributes: { "<claim>": { attributeType: user|group,
  attributeValue } }` says whether a mapping's claim comes from a SCIM User
  attribute or a SCIM Group (`displayName`). The enterprise extension
  attributes are flattened (`department`, `costCenter`, `organization`,
  `division`, `employeeNumber`). SCIM attribute names and values match
  case-insensitively; JWT claim names match exactly.
- `claimsSyncMode` (only when SCIM is on):
  - `both` (default): the most recent of sign-in and SCIM wins.
  - `scim`: sign-in ignores the token's claims and re-applies the rules to
    what SCIM last sent. New users must be pushed first.

### 3.5 Other ways to authenticate

| Credential | Header | Governed as |
| --- | --- | --- |
| Virtual key `sk-bf-*` | `Authorization: Bearer`, `x-bf-vk`, `x-api-key`, `x-goog-api-key`, `api-key` | VK (or its owning user) |
| IdP access token (JWT) | `Authorization: Bearer` | that user (just-in-time provisioning; 401 or 403 when `enforce_auth_on_inference` is on) |
| Gateway session token `ck-bf-agent-*` (CLI or edge sign-in) | Bearer | signed-in user |
| Admin API key `bfst-*` | Bearer | the user who owns it. Bypasses the OIDC middleware |

`dual_credential_conflict_behavior` decides what happens when a request
carries both an IdP JWT and a VK:

- `prefer_idp` (default)
- `prefer_vk` (the JWT is kept only for MCP token exchange)
- `error` (400)

**Identity-aware proxy** (oauth2-proxy, Cloudflare Access, AWS ALB): the
proxy sends a signed JWT in a configurable header. We validate it against the
proxy's JWKS or issuer and `aud`, then resolve the user by the `email` claim.

- `login_only` mode: the user must already exist.
- `full` mode: the role, team and BU mappings run on the proxy's claims.

If the header is missing, fall back to IdP login. Deployment must ensure
traffic can't bypass the proxy. `trusted_networks` (a CIDR allowlist) lets
the SSRF guard reach private IdPs.

### 3.6 Audit events (subset)

- `auth.login` (success and failure), `auth.logout`, `auth.session_refreshed`
- `identity_provider.{created,updated,deleted}` (high),
  `scim.provisioning_token_rotated` (high)
- `scim.user_{created,updated,deactivated,deleted}` and `scim.group_*`
  (initiator `system:scim`)
- `directory.synced`, `identity.reconciled`, `user.role_synced` (high),
  `user.status_reconciled` (high)

---

## 4. Org hierarchy: what Bifrost does, and what we propose

### 4.1 Bifrost's model (from the docs)

| Entity | Belongs to | Members | Owns VKs | Access profile |
| --- | --- | --- | --- | --- |
| Customer | none | Teams and BUs (M:N) | yes | 1 |
| Business unit | N customers | users | yes | 1 |
| Team | N customers | users | yes | 1 |
| User | N teams and N BUs | none | yes | N |

- Users reach customers **only through** teams and BUs. There is no direct
  user-to-customer membership.
- A virtual key has **at most one owner** (user | team | BU | customer).
  Setting one clears the others.
- **Spend rolls up.** A user's request is charged to one of their personal
  profiles, plus **every** team, **every** BU, and every customer above them
  (each counted once). It is allowed only if **every** charged budget has
  room.
- Customers are never synced from the IdP. Teams and BUs can be, and are
  auto-created by mapping rules.
- Deleting a group keeps its keys but unowns them. A customer delete unlinks
  its teams and BUs without deleting them. BU names are immutable.
- Memberships carry no per-member role ("no team managers"). Visibility comes
  from the person's role and its DAC scope.

### 4.2 The limitation for us

Real organizations are trees of **arbitrary depth with typed levels**, such
as Company → Division → Department → Team → Squad, plus matrix overlays like
regions, cost centers and projects. Bifrost flattens this into two fixed
sibling kinds under a reseller-style "customer". Its DAC scopes do not
follow descendants: being in Engineering doesn't let you see the Platform
team under it.

### 4.3 Proposal (decision needed: see §9, Q1)

**A generalized org-unit tree, with Bifrost's three kinds as the default
unit types.**

- `org_unit_types`: admin-defined levels. Seeded with `customer`,
  `business_unit` and `team`. Organizations can add `division`, `department`,
  `squad`, and so on. Each type has flags: `can_own_keys`,
  `can_hold_profile`, `allows_direct_members`, `synced_from_idp`.
- `org_units(id, type, name, parent_id)` stores one primary reporting line,
  plus `org_unit_links(child, parent)` for matrix memberships. This keeps
  Bifrost's M:N team↔customer.
- Ancestry lives in a closure table, `org_unit_closure(ancestor, descendant,
  depth)`, so "this unit and below" is one indexed join (Postgres and SQLite).
- `memberships(user_id, unit_id, source)`, where `source ∈ {manual, claims,
  scim_attr, scim_group}`.
- **DAC scopes become cumulative and tree-aware:**
  - `own`
  - `unit` (units I belong to)
  - `unit_subtree` (my units and everything below them)
  - `unit_type:<type>` (e.g. "my department and below")
  - `all`

  Bifrost's `team-data`, `business-unit-data` and `customer-data` map onto
  these exactly. For example, `customer-data` is the subtree of my
  customer-type ancestors.
- **Spend roll-up** follows the ancestor chain plus matrix links, each unit
  counted once. This is the same rule as Bifrost, generalized.
- **API compatibility:** we still serve Bifrost's `/api/governance/teams`,
  `/business-units` and `/customers` routes, as views over units of those
  types. That way the upstream UI extension points and the OpenAPI clients
  keep working. New `/api/org/units` routes expose the general tree.

Optional addition, not in Bifrost: **per-membership roles**, e.g. unit
manager. Bifrost explicitly has none. Keep it as a later extension.

---

## 5. RBAC

### 5.1 Model

- `roles(id, name, description, is_system, dac_scope, entity_dac jsonb)`
- `permissions(id, resource, operation)`: the catalogue is fixed in code
- `role_permissions(role_id, permission_id)`
- System roles: **Admin** (everything), **Developer** (CRUD on technical
  resources; view logs and cluster), **Viewer** (read-only). They cannot be
  deleted, but their permissions can be edited.
- One role per user. The role comes from the IdP (§3.2). Hand assignment is
  allowed only when no role mapping applies.
- The local admin (password session) bypasses RBAC
  (`IsLocalAdminContextKey`).

### 5.2 Resources and operations

Operations: `View, Create, Update, Delete`, plus special operations:

- `Download`: audit export
- `Reveal`: un-redact reversible log placeholders; on `Logs` and `MCPLogs`
- `CreateStandalone`: on `VirtualKeys`. Without it, a key a user creates is
  owned by them and locked to their profiles
- `ViewAs`: on `Users`; impersonate read-only
- per-surface `Inference` operations: chat, embeddings, images, audio,
  moderations

Resources: the `RbacResource` enum in the UI stub (55 entries) is the
authoritative list the UI expects. The ones that matter for our scope:

- `Users`, `Teams`, `BusinessUnits`, `Customers`, `RBAC`, `UserProvisioning`
- `AuditLogs`, `GuardrailsConfig`, `GuardrailRules`, `GuardrailsProviders`
- `Logs`, `MCPLogs`, `VirtualKeys`, `ModelProvider`, `Plugins`, `Settings`
- `MCPGateway`, `VirtualMCPs`, `AccessProfiles`, `Projects`, `APIKeys`
- `Inference`, `Observability`, `Dashboard`, `Governance`

`Cluster` and several others exist only for the UI. We register them so the
UI renders, even when nothing enforces them yet.

### 5.3 Enforcement

- A **route → (resource, operation) table** is checked in one API middleware
  after authN. Unknown `/api` routes are denied by default (fail closed).
- `GET /api/governance/users/me/permissions` returns
  `{resource: {operation: bool}}`, which feeds the UI's `RbacProvider`.
- The permission check runs on *every* request, including view-as tabs.
- Warning from the docs, which we keep: anyone who can edit roles or assign
  them is effectively an admin. Holding `RBAC:Update` should require
  `all-data` scope, or we block privilege escalation outright: a user can't
  grant permissions they don't hold, or a scope wider than their own. **Our
  version is stricter than Bifrost here.**

### 5.4 API (from the OpenAPI)

```
GET/POST  /api/governance/rbac/roles            GET/PUT/DELETE /api/governance/rbac/roles/{id}
GET/PUT   /api/governance/rbac/roles/{id}/permissions   {"permission_ids":[…]}
GET       /api/governance/rbac/{resources,operations,permissions}
PUT       /api/governance/users/{id}/role
(+ legacy aliases /api/roles…, /api/users…)
```

Audit events: `role.created`, `role.updated`, `role.deleted`,
`role.permissions_updated` (high), `user.role_assigned` (high).

### 5.5 View as user

- New tab only, read-only (only GET, HEAD and OPTIONS are allowed; writes
  return 403).
- Permissions, DAC and `/me` resolve as the viewed user.
- `Users:ViewAs` is re-checked on every request.
- Audited as `user.view_as_started`.
- No nesting (you can't start a view from inside a view).

---

## 6. DAC (data access control)

### 6.1 Rules from the docs

- The scope is set on the **role**: `dac`, plus optional `entity_dac`
  overrides keyed by resource (`Logs`, `MCPLogs`, `AuditLogs`, `VirtualKeys`,
  `Users`, `Teams`, `Customers`, `BusinessUnits`, `RBAC`, `APIKeys`,
  `AccessProfiles`, `PromptRepository`, `RoutingRules`, `Routers`,
  `GuardrailsConfig`, `MCPGateway`, `VirtualMCPs`, `Projects`, …).
- Values: `own-data | team-data | business-unit-data | customer-data |
  all-data`. The middle three are **not** nested.
- A person sees the union over all their memberships.
- Changes apply within moments: cache the user → unit set, and invalidate it
  on membership or role change.
- **Writes need both checks.** RBAC must allow the operation, *and* the row
  must be visible. Rows outside scope behave as 404. Creating a key for a
  group requires that the group is visible. Adding a member requires that
  both the group and the person are visible. Replacing a user's teams leaves
  invisible memberships alone.
- **Requests made with a group key stay with the group,** even after the
  sender leaves.
- **Rows with no owner:**
  - Shared libraries (prompts, API keys, guardrails, access profiles,
    projects) are visible to everyone.
  - Keys, users, groups, logs and audit entries with no owner are visible
    only to `all-data`.
  - Users in no group are visible only to themselves and to `all-data`.
- **Non-dashboard credentials** are scoped as follows:

  | Credential | Scoped as |
  | --- | --- |
  | User VK | its user (or its creator, if unassigned) |
  | Team VK | team scope |
  | BU VK | BU scope |
  | Customer VK | customer scope |
  | Unowned VK | unscoped |
  | API key | its owner |
  | JWT | that user |

- **Fail closed.** Invalid scope values are rejected. A team-scoped user
  with no teams sees an empty set. Background jobs run unscoped.

### 6.2 Per-resource visibility matrix (the key reference)

| Data | own | team | BU | customer |
| --- | --- | --- | --- | --- |
| Users | self | + teammates | + BU members | + all members under their customers |
| VKs | assigned or created | + team-owned + teammates' | + BU-owned + members' | + all under customers |
| Request and MCP logs | own requests or own keys | + members' + team-key requests | + members' + BU-attributed | + all attributed under customers |
| Dashboards | built only from visible logs | same | same | same |
| Audit logs | own changes | + members' changes | same as team | same as team |
| Roles, access profiles | own role, members' roles, ones created by visible people | same | same | same |
| Budgets and rate limits | those on visible entities | same | same | same |

Rows the table leaves out follow the docs page. The full matrix is at
`docs/enterprise/data-access-control.mdx` upstream.

### 6.3 Implementation sketch

- After authN, resolve a `Principal`: `{user_id, role, dac per resource,
  unit_ids (expanded by scope through the closure table), via_key_owner}`.
- One middleware sets `queryscope.WithQueryScope(ctx, f)`, where `f` is
  chosen **per resource** from the route table. Each scoped table needs
  owner columns (`created_by`, `owner_user_id`, `owner_unit_id`). Request
  logs already carry the VK, team and customer, and we add `user_id` and
  `unit_ids` attribution at write time.
- `DimensionScope` bounds group-by values in analytics, so a team lead's
  "top users" chart shows only users they can see.
- Writes: handlers re-read the target through the scoped store before
  updating, plus a GORM callback through `storehooks` as a safety net.
- Tests: a matrix test, one row per (scope × resource × relationship).

---

## 7. Guardrails

### 7.1 Model

- **Profile**: a configured detector. Fields: `provider_name`,
  `policy_name`, `enabled`, `timeout`, and a provider-specific `config`.
- **Rule**: says *when*, as a CEL expression over request metadata. It links
  an ordered list of profiles.

Rule fields:

| Field | Values (default first) |
| --- | --- |
| `target` | `llm`, `mcp` |
| `cel_expression` | CEL over request metadata |
| `apply_to` | `input`, `output`, `both` |
| `sampling_rate` | 0–100 |
| `timeout` | seconds, default 60 |
| `fail_closed` | `false` |
| `profile_execution_mode` | `independent`, `chained` |
| `output_mode` | `enforce`, `monitor` |
| `input_timing` | `pre_call`, `parallel` |
| `evaluation_mode` | `bundled`, `per_turn` |
| `send_all_conversation_turns`, `max_turns_to_send` | conversation window |
| `exclude_system_prompt` | `false` |
| `stream_replay_event_interval_ms` | 0–1000 |

**CEL variables.** Shared: `headers`, `virtual_key`, `customer`, `team`,
`teams`, `user`, `business_units`. These hold **IDs, not names**.

- LLM only: `model`, `provider`, `params`, `service_tier`
- MCP only: `mcp_client`, `mcp_tool`, `mcp_arguments`

Message content is **not** available to CEL: profiles inspect the content.
With our tree (§4), we add `units` (all ancestor unit IDs) and `unit_types`.

### 7.2 Runtime semantics

- **Order within a rule:** profiles run top to bottom.
  - A block stops the rule.
  - A provider error fails open (the next profile runs), unless `fail_closed`.
  - `chained` passes each profile the payload as earlier profiles redacted
    it, so later ones never see the flagged values.
- Separate rules run **in parallel**.
- **Actions per detection:** `detect_only | block | redact`.
  - Redaction strategy: `replace` → `[EMAIL]`, `mask` → `[EMAIL:****]`,
    `hash` → `[EMAIL:8c7d…]`.
  - Redaction mode: `runtime` (live payload and logs), `logs_only` (live
    payload raw; logs get reversible placeholders), `runtime_reversible`
    (placeholders everywhere).
  - The mapping `{EMAIL-1: …}` is stored with the log row. Reading it needs
    `Logs:Reveal`. It is never sent to export connectors.
- **Rewrite conflicts:** only one owner may rewrite a phase. A
  provider-side transformation together with gateway-side redaction on the
  same phase fails closed.
- **Streaming:**
  - Detect-only and logs-only output rules don't delay the stream.
  - Runtime redaction buffers segments.
  - If any matched rule can **block**, the whole stream is held, then
    replayed at the interval or immediately.
- **Monitor mode** (output only): the response is delivered untouched and
  evaluated in the background. Each detection is logged as
  `guardrail_debug.detections[]` with `enforced:false`. Bounded at 90s per
  evaluation.
- **Block response:** HTTP 400, body
  `{type:"guardrail_intervention", error:{type, message, code?}}`.
  `code:"guardrail_unavailable"` means a fail-closed provider outage.
- **Per-request selection** (in addition to rules): the `x-bf-guardrail-id`
  and `x-bf-guardrail-ids` headers, or `bifrost_config.guardrails.{input,
  output, async}` in the body.
- Semantic cache runs before guardrails, a known leak. We keep upstream
  order, document it, and consider an option to put guardrails first.

### 7.3 Profiles to build (white-room, local first)

| Provider | Kind | Notes |
| --- | --- | --- |
| `regex` | local RE2 | Pattern fields: `pattern`, `description`, `entity_type`, `flags` (i, m, s and combinations), `action`, `redaction_strategy`, `redaction_mode`, `allowed_values` (exact whole-match, case-insensitive). Ships a PII template: email, US phone, SSN, card-like numbers, IPv4 |
| `secrets` | local | Bifrost embeds the **Gitleaks v8.30.1 default rules** (222). Gitleaks is MIT-licensed, so we can embed its `config/gitleaks.toml` with attribution. Config: `ignored_secret_keywords`, `disabled_rules`, `rule_entropy` (0–6), `action` (default block), strategy, mode |
| `prompt-guardrail` | LLM-as-judge through Bifrost itself | `judge_provider`, `judge_model`, `rule`, `prompt_template`, `max_output_tokens`. Returns strict JSON `ALLOW|BLOCK` + reason. The judge call skips the guardrail pipeline (no recursion). Judge errors fail open |
| External, later | HTTP adapters | Presidio, Azure Content Safety, Azure PII, AWS Bedrock Guardrails, Google Model Armor, Lakera, … one adapter each, behind a common interface `Evaluate(ctx, phase, texts) → {verdict, spans[], transformed?}` |

API (from the docs; not in the OpenAPI):

```
/api/guardrails/rules            GET, POST
/api/guardrails/rules/{id}       GET, PUT, DELETE
/api/guardrails                  GET (all profiles, grouped by provider)
/api/guardrails/{provider}       GET, POST, PUT, DELETE
/api/guardrails/{provider}/verify   POST
```

- The rule API uses camelCase: `celExpression`, `applyTo`,
  `selectedGuardrailProfiles: ["regex:1", "bedrock:2"]`.
- Config files use snake_case.
- RBAC resources: `GuardrailsConfig` and `GuardrailRules` (rules),
  `GuardrailsProviders` (profiles).
- Audit events: `guardrail_rule.{created,updated,deleted,enabled,disabled}`
  and `guardrail_config.{created,updated,deleted}`.

### 7.4 Where it plugs in

One plugin implementing `LLMPlugin`, `MCPPlugin` and `HTTPTransportPlugin`:

- The transport pre-hook captures `headers`.
- `PreLLMHook` / `PreMCPHook` run the input phase.
- `PostLLMHook` / `PostMCPHook` and `HTTPTransportStreamChunkHook` run the
  output phase.
- It sets `BifrostContextKeyGuardrailMetadata`, `RedactionData` and
  `DeferredGuardrail`. The OSS logging plugin already reads these.
- CEL: `github.com/google/cel-go` (Apache-2.0). Compile at save time; reject
  unknown variables per target.

---

## 8. Audit logs

### 8.1 What gets recorded

- **Every** create, update and delete on the management API (including
  `/api/config`).
- Reads only when they disclose a secret (VK reveal or copy), export data,
  or are SSO callbacks. `include_reads:true` records every GET.
- Test, preview and verify POSTs are recorded with action `read`.
- MCP (`/v1/mcp`) tool calls are recorded under the event of the route they
  map to.
- Event name `<resource>.<verb>` comes from `RecordAuditChange`, or is
  derived from the route.
- `severity` is `info` or `high`. High covers role assignment, permission
  changes, API key create and update, IdP changes, SCIM token rotation and
  trusted networks.
- **Background jobs** record `initiator_type=system`,
  `initiator_id=system:<job>`, and `on_behalf_of_id` = the user who queued
  the job.
- **Tamper evidence of config:** at boot, compare the `audit_logs` settings
  with the previous boot. Write `audit.settings_changed` if they differ, and
  `audit.logging_disabled` once, on the first boot with logging off.

### 8.2 Row schema

The column list is published:

```
id, type_uri, event_type, event_time, event_name, action, outcome, severity,
initiator_id, initiator_type, initiator_name, initiator_host,
target_id, target_type, target_name, observer_id, observer_name,
reason_code, reason_type, reason_message, attachments, changes, tags,
request_method, request_path, request_ip, user_agent, request_id,
session_id (one-way hash), auth_method, on_behalf_of_id, duration,
signature, created_at
```

- `action`: create, update, delete, authenticate, authorize, export, import,
  read, access.
- `outcome`: success, failure, pending.
- `auth_method`: `sso_login | sso_session | idp_token | auth_proxy |
  agent_token | api_key`.
- `changes`: `{fields:[{path, old, new} | {path, redacted:true}],
  truncated?}`, capped at 200 fields or 16 KB.
  - Fields whose names look like secrets are redacted: `value`, `key`,
    `secret`, `token`, `password`, `api_key`, `client_secret`,
    `private_key`, `authorization`, `cookie`, `credential(s)`, and
    `*_key`, `*_secret`, `*_token`, `*_password`.
  - URL credentials and query values are masked.
  - Bookkeeping fields are dropped: timestamps, counters, hashes, nested
    row IDs.
- Storage: the log store (Postgres or ClickHouse), table
  `enterprise_audit_events`. We should use our own table name. SQLite is
  per-node, so audit stays in the config store there.

### 8.3 Integrity

- HMAC-SHA256, format `v2:<key_id>:<hex>`. The signature covers every field
  except `tags`, `attachments`, `reason`, IP fields and `created_at`.
- Keys: `hmac_key` (ID `default`) or `hmac_keys[{id, key}]` plus
  `active_key_id`.
  - Each key must be at least 32 bytes. Startup is refused on misconfig.
  - If no key is configured, generate one, encrypt it and store it as
    `generated` (shared across nodes).
  - Retired keys stay in the list so old rows still verify.
- `GET …/audit-logs/{id}/verify` returns `{valid, algorithm, key_id,
  reason}`. It never returns the computed MAC.
- **Our improvement:** add a per-row `prev_hash` chain so that a *deleted*
  row is detectable. Bifrost's HMAC-per-row can't detect deletions. Retention
  purges would write a checkpoint row.

### 8.4 Operations

- **Config:**

  | Field | Default |
  | --- | --- |
  | `disabled` | false |
  | `retention_days` | — (`0` = keep forever) |
  | `omit_ip_addresses` | false |
  | `include_reads` | false |
  | `connectors` | — |
  | `object_storage` | — |
  | `archive_interval` | 24h (minimum 5m) |
  | `archive_grace_period` | 15m (must be < interval) |
  | `archive_max_object_bytes` | 128 MiB |

- **IP omission:** never read `X-Forwarded-For`; hide IPs from old rows in
  every API and export; disable IP search and filter (so nobody can probe
  old rows by address).
- **UI and API:**
  - List with search on initiator, target, IP and path.
  - Filters: event, action, outcome, severity, date range.
  - Detail view with the diff, and a deep link (`?audit_log=`).
  - Export (needs `AuditLogs:Download`) as JSON, JSONL or Syslog RFC 5424.
  - Routes: `/api/governance/audit-logs`, `/filterdata`, `/export`,
    `/{id}`, `/{id}/verify`.
- **Archival to S3 or GCS** (a mirror, not an offload):
  - Fixed time windows, at-least-once, one window in flight, persisted
    watermark, no backfill.
  - Parts are size-bounded JSONL(.gz). `manifest.json` is the commit point.
  - Key layout:
    `{prefix}/audit-logs/YYYY/MM/DD/{start}-{end}/part-NNNNN.jsonl[.gz]`.
  - OSS `framework/objectstore` already exists.
- **SIEM connectors:** Splunk HEC (JSON), Sumo Logic HTTP source (JSONL),
  Amazon Security Lake (OCSF API Activity, Parquet). Each connector gets its
  own copy, with a "send test event" button. Connectors are phase 3+.

---

## 9. Open questions for you

1. **Hierarchy model.** Should we use the generalized typed org-unit tree
   with Bifrost-compatible views (§4.3, recommended), or copy Bifrost's
   fixed Customer / BU / Team exactly?
2. **Access profiles and projects.** They aren't in your list, but RBAC
   (role → profile), SSO (profile mappings) and budget roll-up depend on
   them. Should we include access profiles in phase 2, or keep budgets on
   the existing OSS VK, team and customer rows for now?
3. **Repo layout.** This branch (`claude/busy-ride-48wraf`) currently holds
   the Python MCP gateway history. Should the Bifrost fork:
   - (a) replace the tree on this branch, as an import of upstream at
     `fa9d850` plus our additions;
   - (b) live in a subfolder; or
   - (c) go to a new repo or orphan branch?

   (a) or (c) keeps clean upstream rebases (`git remote add upstream`).
4. **Clustering.** Is single-node with Postgres OK for v1? If not, use
   Postgres LISTEN/NOTIFY for cache invalidation (no gossip).
5. **IdP coverage for v1.** Generic OIDC, plus Keycloak and Entra? (Generic
   covers Okta, Auth0, Zitadel and Google login. Directory sync is
   per-vendor.)
6. **Guardrail providers for v1.** Local only (regex, secrets, LLM judge), or
   also one external provider (e.g. Presidio, which is self-hostable)?
7. **Naming** for our enterprise layer, for packages, UI and docs. Keep it
   distinct from "Bifrost Enterprise".

---

## 10. Proposed phases (after the answers above)

| Phase | Content | Depends on |
| --- | --- | --- |
| **P0** | Import upstream unchanged; add `enterprise/` Go module with own `main` wrapping `server.BifrostHTTPServer`; empty `ui/app/enterprise` re-exporting fallbacks; CI builds both OSS and our build | – |
| **P1 Identity** | users, sessions, OIDC login (generic + Keycloak), attribute memory, role/team/BU mapping, refusal rules, admin API keys, `/me`, local-admin break-glass | P0 |
| **P2 Org + RBAC + DAC** | org-unit tree + memberships (with sources), roles/permissions catalogue + route table middleware, DAC via `QueryScope`, Bifrost-compatible teams/BU/customer routes, view-as; UI: users/teams/BU/org-chart/RBAC views + real `RbacProvider` | P1 |
| **P3 Audit** | audit middleware consuming `RecordAuditChange`, signing + key rotation, hash chain, list/detail/verify/export, retention, boot-settings diff; UI audit view | P1 (actor), P2 (DAC of audit rows) |
| **P4 Guardrails** | rules + CEL, regex, secrets (gitleaks rules), LLM judge; block/redact/detect, redaction modes + reveal, streaming hold, monitor mode, fail-closed; UI config/provider views | P2 (RBAC), P3 (events) |
| **P5 SCIM + sync** | `/scim/v2` Users/Groups, `claimScimAttributes`, sync modes, directory sync (per vendor), reconcile preview, deprovisioning | P1, P2 |
| **P6+** | access profiles & spend roll-up, auth proxy, archival to object storage, SIEM connectors, external guardrail adapters | as needed |

Every phase gets tests: a DAC matrix, the sign-in refusal table, guardrail
streaming cases, and audit signature verification.
