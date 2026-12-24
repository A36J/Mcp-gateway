# Implementation plan (approved 2026-12-16)

## Progress checklist

Tick a box when its step is committed and pushed on `claude/gateway-fork`.
A resumed session continues from the first unchecked box.

Standing rules: run a review subagent after each phase and fix its findings
before ticking the phase (decision 14). When unsure about the way forward,
ask a fresh Opus subagent and follow it (decision 13).

- [x] Step 0: wake-up prompt updated; plan saved here
- [x] P0.1 `gateway/` module and `cmd/gateway/main.go` (no enterprise flag)
- [x] P0.2 `gateway/ui/` re-export stubs + `gateway/scripts/build.sh`
- [x] P0.3 `NOTICE`, gateway `.gitignore`
- [x] P0.4 `.github/workflows/gateway-ci.yml`
- [x] P0 verify: both binaries start, same responses, UI loads; reviewed, fixes in `fbb8e6749`
- [x] P1 identity (steps 1–5 + verify; rebrand done). Reviewed; fixes in `c0bdd7e11`
- [x] P1 follow-ups (`549b03ec3`, `1c8e9f84f`): CSP `connect-src` for the dashboard's outbound calls (getbifrost.ai, jsdelivr); tailor the setup checklist (dashboard auth, SCIM items); IdP end-session on logout
- [x] P2a org hierarchy, RBAC, DAC (steps 1–6 + verify). Reviewed; fixes in `f8f4eda99`
  - [x] route table (`8cc055b4d`), checker + G-6 guard + DAC overrides (`f144e0f54`), RBAC enforced on every authenticated `/api` request (`5882b3c03`)
  - [x] role/permission endpoints with the guard (`8f87d5b56`)
  - [x] org tables + upstream-compatible routes (`27f9664b0`); `GrantSink` for IdP team/BU mappings (`dd55274c8`); dashboard RbacProvider + barrel fix (`9b64dfc89`)
  - [x] DAC per `research/09-dac-integration.md` §10: core (`f50ee20d5`), enforcement + guards + late-bound resolvers + store callbacks (`9d9076c7a`), attribution (`246df3529`)
  - [x] view-as (`76ca4539d`)
  - [x] UI: users, business units, roles views (`586285c78`)
  - [x] DAC census test: not built, unknown tables are hidden by default (handoff update 17); setup checklist tailored (`1c8e9f84f`)
  - [x] DAC matrix test (store level, SQLite + Postgres); Playwright Admin vs Viewer, live DAC on Postgres
  - [x] P2a review subagent: findings fixed (`f8f4eda99`); open items in handoff update 12
- [x] P2b access profiles (steps 1–4 + verify): design `research/10-access-profiles-integration.md` (decision 18), 14-step list there
  - [x] step 1 tables, step 3 materializer (`4fd06c48c`)
  - [x] steps 2–13: store, swap, service (`b75eb22b8`), API + e2e (`9b8b1688f`), resolvers/guards (`ebe3e499a`), roles + IdP (`fbac5e32a`), managed keys (`5cc2b2a91`), overrides/rotation/config file (`bd787176d`), UI (`7d7749277`)
  - [x] step 14 review subagent and fixes (`ffe2be7e8`; accepted limits in handoff update 15)
- [x] P3 audit (steps 1–4 + verify). Reviewed; fixes in `c48092d21`
  - [x] recorder, keys, chain, diff (`16fe3c809`); collector, auth events, our change records (`03f0a049c`)
  - [x] API (list, filterdata, export, detail, verify, chain verify), DAC on initiator, omit_ip, UI view (`d101cfc04`), review fixes (`c48092d21`)
- [x] P4 regex guardrails (steps 1–4 + verify; plugin built on the `Evaluator` interface, see 07 §9)
  - [x] regex engine + catalogue (`fecb1ff04`); store, rules, registry, API (`7b8c14e18`); evaluator (`12ed42286`)
  - [x] runtime plugin (`012a06e88`), Reveal (`48e477022`), UI (`2ea205619`), live e2e
  - [x] review subagent and fixes (`1488b75ae`, `a73687bcc`)
- [x] P4b custom code guardrails: `webhook` profiles + `guardrail.v1` (`research/07-custom-guardrails.md` §9)
- [x] P5 additions for the desktop client. Reviewed; fixes in `e90ea3867` (handoff update 17)
  - [x] app keys and session transcripts (`89e8820db`)
  - [x] client rules, reported approvals and blocks, their pages (`bf45fe8e4`)
  - [x] keys for people's own Claude and ChatGPT logins (`b5f4080fb`)
  - [x] guardrail checks on the Codex route (`de2a12922`)

---


## Context

The research phase is done. Specs, decisions and handoffs are on branch
`claude/gateway-research-notes` in `notes/`. The fork branch
`claude/gateway-fork` is upstream `maximhq/bifrost` `dev@fa9d850` with full
history, plus `GATEWAY_FORK.md`. **No code exists yet.**

The user wants a plan approved before any implementation. A scheduled
wake-up (`trig_01R38PBRv2jqYDZbZyyWH5qj`, 05:41 IST on 16 Dec) will resume
this session at the usage-limit reset and **continue from wherever work
stopped**. So this plan doubles as the work queue: each step is small,
committed and pushed on its own, and logged in the handoff, so a resumed
session can pick up the next unchecked step.

Outcome:

- SSO (generic OIDC + Keycloak)
- RBAC with the escalation guard (G-6)
- DAC on upstream's Customer / BU / Team model
- Access profiles
- Audit logs
- Regex guardrails

All of it is **add-only** on the fork. Upstream files stay unchanged.

## Fixed inputs (from the notes branch; don't re-decide)

- `notes/decisions.md` items 1–12. Specs:
  - `research/01-upstream-enterprise-spec.md` (behaviour)
  - `05-guardrails-api-spec.md`
  - `06-data-model.md` (all `gw_*` tables)
  - `03-litellm-reference.md` (access groups, regex catalogue)
- **Naming:** "the gateway". No upstream name in our packages, UI text or
  docs. Keep `x-bf-*`, `sk-bf-*`, `bfst-*` and `bifrost_config`.
- **v1:** one server, Postgres only, no SCIM, regex-only guardrails.
- **White-room:** only the notes, upstream's Apache-2.0 repo, and LiteLLM
  MIT code outside `litellm/enterprise/`.

## Facts from the code that shape the plan

1. **Module layout.** Every upstream module is versioned separately: `core`,
   `framework`, `transports/v2`, `plugins/*`. Upstream builds use
   `GOWORK=off` and published versions; `make setup-workspace` creates a
   local `go.work`.
   - Our module uses `replace` directives to the fork's local dirs, so it
     always builds against the fork's code.
   - The modules need **Go 1.27.4**. The container has 1.24.7, so use
     `GOTOOLCHAIN=go1.27.4`; it downloads from `proxy.golang.org`, which is
     allowed.
2. **UI embedding.** The UI is embedded with `//go:embed all:ui` in
   `transports/bifrost-http/main.go`, and `ui` `npm run copy-build` copies
   `ui/out` into `transports/bifrost-http/ui`. Our `main` needs its **own**
   embed dir.
3. **The enterprise UI is expected to be a symlink.**
   - `ui/vite.config.mts` treats `ui/app/enterprise` as the `@enterprise`
     alias, with `preserveSymlinks: true`.
   - `.gitignore` ignores `ui/app/enterprise`.
   - `make install-ui` **deletes** it (`cleanup-enterprise`).

   So our UI source lives in `gateway/ui/`, and our build script symlinks it
   in each time.
4. **[SUPERSEDED by decision 16 / `research/08-auth-integration.md`: never set the flag; wrap the router instead]** **Setting `BifrostContextKeyIsEnterprise` on the `Bootstrap` ctx does
   more than flip a flag** (`server/server.go:4097,4168`;
   `server/plugins.go:330,351`). It **removes**:
   - OSS API auth (setup lock and `APIMiddleware`)
   - OSS inference auth
   - the prompts plugin
   - the governance plugin

   The enterprise build is expected to supply these itself. The exported
   `SyncLoadedPlugin(ctx, name, plugin, placement, order)`
   (`server/server.go:2399`) lets us re-register governance (with
   `governance.Config{IsEnterprise:true}`) and prompts.

   Consequence: **P0 does not set the flag**. P1 sets it together with our
   own auth.
5. **Extension points to reuse:**
   - **Server fields**, set before `RegisterAPIRoutes`:
     `AuthMiddleware`, `ShellRewriter`, `ExternalQuotaBudgetResolver`,
     `ExternalGovernanceBatchResolver`, `ExternalEntityGovernanceResolver`,
     `VirtualKeyAssigneeResolver`, `VirtualKeyBusinessUnitResolver`.
   - **Server lifecycle:** `RegisterAPIRoutes(ctx, managers, mw...)`,
     `RegisterInferenceRoutes`, `PrepareCommonMiddlewares`, the `Managers`
     interface.
   - **Framework packages:**
     - `framework/queryscope` (`WithQueryScope`, `DimensionScope`) for DAC
       row filters
     - `framework/storehooks.RegisterPoolOpened` for GORM callbacks
     - `framework/migrator` for migrations
     - `framework/encrypt` for secrets at rest
     - `framework/grant` for access composition
     - `framework/objectstore` (later)
   - **Audit:** `transports/bifrost-http/lib/auditchange.go`
     (`RecordAuditChange`; changes are collected under
     `configstore.AuditChangesUserValueKey`).
   - **Guardrail and log context keys** in `core/schemas/bifrost.go`,
     `core/schemas/guardrailmetadata.go`, `core/schemas/redaction.go`.
   - **Plugin interfaces** in `core/schemas/plugin.go`: `LLMPlugin`,
     `MCPPlugin`, `HTTPTransportPlugin`.
   - **Log attribution** columns in `framework/logstore` (`team_ids`,
     `business_unit_ids`, `customer_ids`, `user_id`), filled from governance
     context keys.

## Layout (all new paths)

```
gateway/                      Go module github.com/A36J/Mcp-gateway/gateway, replace → ../core ../framework ../transports ../plugins/*
  cmd/gateway/main.go         wraps server.NewBifrostHTTPServer; //go:embed all:ui (built copy, gitignored)
  internal/store/             gw_* models + migrations (framework/migrator)
  internal/identity/          OIDC (generic, Keycloak), sessions, users, API keys, attribute memory, mapping rules
  internal/org/               business units, team/BU↔customer links, memberships (upstream teams/customers via store API)
  internal/rbac/              permission catalogue, roles, route→permission table, escalation guard (G-6), view-as
  internal/dac/               Principal resolution + QueryScope builders per resource
  internal/profiles/          access profiles, instances, charging, resolvers for upstream hooks
  internal/audit/             collector middleware, HMAC + hash chain, retention, API
  internal/guardrails/        rules (CEL), regex engine, catalogue, plugin (LLM/MCP/stream)
  ui/                         enterprise UI source; symlinked to ui/app/enterprise at build
  scripts/build.sh            link UI → vite build → copy ui/out → gateway/cmd/gateway/ui → go build
  deploy/docker-compose.yml   postgres + keycloak + gateway (dev/test)
NOTICE                        fork notice + third-party (LiteLLM MIT for patterns)
.github/workflows/gateway-ci.yml
```

## Steps (each = one commit, pushed, handoff line on the notes branch)

The user chose to **build UI with each phase**: a phase isn't done until
its screens work in the browser. UI components replace the matching
`gateway/ui` re-export stub, one file at a time, keeping the same exports.

### Step 0: housekeeping (first thing after approval)

- Update trigger `trig_01R38PBRv2jqYDZbZyyWH5qj` with `update_trigger`. New
  prompt: "Resume: continue the approved plan `notes/plan/IMPLEMENTATION_PLAN.md`
  from the first unchecked step; check the latest handoff entry first."
- Copy this plan to the notes branch as `notes/plan/IMPLEMENTATION_PLAN.md`,
  with checkboxes per step.

### P0: skeleton, no behaviour change

1. Create the `gateway/` module and `cmd/gateway/main.go`. It mirrors
   upstream `transports/bifrost-http/main.go`: flags, logger,
   `Bootstrap`, `Start`. It does **not** set the enterprise flag.
2. Create `gateway/ui/` re-exporting every `ui/app/_fallbacks/enterprise/**`
   module (91 files; generate the re-export stubs once with a script).
   `scripts/build.sh` symlinks it into place, builds, and copies into
   `gateway/cmd/gateway/ui`.
3. Add `NOTICE`, and add the build output to the gateway's own `.gitignore`.
   Don't touch upstream's `.gitignore`.
4. Add `.github/workflows/gateway-ci.yml`: build the upstream binary (as
   upstream does) and the gateway binary; `go vet`/`go test ./gateway/...`.

**Verify:** both binaries start on SQLite and Postgres configs. Compare
`GET` responses for `/health`, `/api/config` and `/v1/models`, and the UI
loads (Playwright screenshot). Upstream tests are untouched.

### P1: identity

1. `gw_identity_providers`, `gw_idp_mapping_rules`, `gw_users`,
   `gw_user_identities`, `gw_user_attributes`, `gw_sessions`,
   `gw_api_keys`, `gw_signin_refusals`, plus RBAC seed tables
   (`gw_permissions`, `gw_roles` with Admin, Developer, Viewer). Field
   lists are in 06 §1 and §3.
2. **OIDC.** Authorization Code + PKCE, discovery and JWKS cache (use
   `github.com/coreos/go-oidc` and `golang.org/x/oauth2`). Generic provider
   first, then a Keycloak preset (realm URL, `access_token` source,
   `realm_access.roles`).
3. **Sign-in pipeline** (01 §3.2):
   - attribute-memory merge
   - role resolution (`highest_permission_count` \| `order`)
   - the refusal table (no default role)
   - team and BU mappings (P2a fills these in)
   - silent refresh with `min_session_duration`
4. **Auth middlewares:**
   - API: session cookie, `bfst-` API key, or local admin
   - Inference: VK, IdP JWT, or `ck-bf-agent-`; `dual_credential_conflict_behavior`

   Then **set `BifrostContextKeyIsEnterprise`** and re-register governance
   (`IsEnterprise:true`) and prompts with `SyncLoadedPlugin`.
5. Endpoints: login, callback, logout, `/me`, provider CRUD with verify,
   mapping rules, and users (read).

**Verify:**

- Unit tests against an in-process mock OIDC issuer: every row of the
  refusal table, attribute memory, and refresh.
- End to end against **Keycloak** from GitHub release + JDK via apt, or the
  compose file: realm, client and roles → login → `/me` shows the mapped
  role.
- Inference with a VK still works. Upstream inference tests still pass.

### P2a: org hierarchy, RBAC, DAC

1. Tables: `gw_business_units`, `gw_team_customers`,
   `gw_business_unit_customers`, `gw_team_members`,
   `gw_business_unit_members`, `gw_virtual_key_users`,
   `gw_role_permissions`, `gw_role_dac_overrides`.
   - Teams and customers go through the upstream store and governance
     manager reloads (`ReloadTeam`, `ReloadCustomer`).
   - `governance_teams.customer_id` is kept as the first link.
2. Upstream-compatible routes, with shapes from `docs/openapi`
   (`users.yaml`, `businessunits.yaml`, `rbac.yaml`, governance
   extensions): teams and members, BUs, customers' teams and BUs, users,
   roles, permissions, `/me/permissions`.
3. **RBAC:** a route→(resource, operation) table checked in one middleware.
   Unknown `/api` routes are denied. Includes the **G-6 guard**
   (escalation → `403 privilege_escalation` plus an audit hook) and
   view-as (`Users:ViewAs`, GET-only).
4. **DAC:** `Principal` resolution (06 §3), cached and invalidated on
   change. One middleware sets `queryscope.WithQueryScope` per resource
   (a filter on owner, team, BU and customer columns) and `DimensionScope`
   for analytics. Writes re-read through the scoped store.
5. IdP team and BU mapping rules go live, including auto-creating teams and
   BUs and the takeover rule.
6. **UI:** a real `RbacProvider`/`useRbac` from `/me/permissions`; users,
   teams, BUs and customers views; the RBAC view; login view; view-as
   banner.

**Verify:**

- A **DAC matrix test**: each of the 5 scopes × resources (users, VKs, logs,
  audit) × relationships (self, teammate, BU member, customer member,
  stranger), including group-owned keys and rows with no owner.
- RBAC route-table test: every registered `/api` route is mapped.
- Guard tests. UI smoke test with Playwright as Admin and as Viewer.

### P2b: access profiles

1. Tables from 06 §4: profiles, versions, provider configs, resources,
   budget and rate-limit templates, assignments, `gw_group_access_profiles`,
   instances, usage, rotations.
2. **Resolution and charging** (06 §4): access is the union; one personal
   instance pays, plus every team, BU and linked customer. Plugged in
   through upstream resolvers (`ExternalQuotaBudgetResolver`,
   `ExternalGovernanceBatchResolver`, `ExternalEntityGovernanceResolver`,
   `VirtualKeyAssigneeResolver`) and the governance plugin's
   enterprise-mode limit check. Reuse `framework/grant` for composition.
3. **Key behaviour:** user VKs issued and locked; the `CreateStandalone`
   permission; IdP profile mappings with LiteLLM-style trusted-root
   `equals`/`contains`; propagation with field selection; budget overrides;
   scheduled rotation.
4. API per `docs/openapi` `accessprofiles.yaml`. UI: profile views and the
   entity profile section.

**Verify:** a charging test table (01 §4.1 and access-profiles scenarios:
Priya cases), propagation keeping usage, lock and standalone permission,
and the end-to-end budget-exceeded message.

### P3: audit

1. `gw_audit_events` (log store), `gw_audit_signing_keys`,
   `gw_audit_state`.
2. A collector middleware that reads `RecordAuditChange` entries plus our
   own events. It builds diffs with secret redaction and the 200-field /
   16 KB cap, handles severity, signs with HMAC v2 and key rotation, and
   writes the **hash chain** (G-5).
3. **Boot checks:** a settings diff (`audit.settings_changed`) and
   `audit.logging_disabled` once. Retention with a checkpoint row. The
   `omit_ip_addresses` and `include_reads` settings.
4. API: list, filterdata, detail, verify and export (JSON, JSONL, RFC 5424
   syslog; `AuditLogs:Download`). DAC scoping. UI audit view.

**Verify:** sign/verify and rotation tests; tamper and delete detection
through the chain; event-name coverage for CRUD routes; export formats.

### P4: regex guardrails

1. Tables `gw_guardrail_rules`, `gw_guardrail_profiles`,
   `gw_guardrail_rule_profiles`, and config-file sync of
   `guardrails_config`.
2. **CEL** with `github.com/google/cel-go`, variables per 05 §2.3. A regex
   engine (RE2) covering allowed values, keywords, span merge and the
   strategies. A catalogue from LiteLLM `patterns.json` with RE2 rewrites
   of the 8 incompatible patterns. Add the MIT notice to `NOTICE`.
3. **A plugin** implementing `LLMPlugin`, `MCPPlugin` and
   `HTTPTransportPlugin`: the 05 §5 algorithm, streaming hold and holdback,
   monitor mode, fail-closed, `guardrail_intervention` errors. It fills
   `GuardrailMetadata`, `RedactionData` and `DeferredGuardrail` on the
   context. Reveal goes through `Logs:Reveal` with an audit event (G-4).
4. API and UI per 05 §2.4 and §3.5.

**Verify:**

- RE2 compile test over the catalogue.
- Per-action, per-mode and per-strategy tests.
- Streaming tests: a split match caught by holdback; a block holds the
  stream.
- MCP argument and result redaction.
- End to end: a blocked chat request returns 400 `guardrail_intervention`
  and the log shows the detection.

## Global checks (every step)

- `git diff fa9d850 -- ':!gateway' ':!NOTICE' ':!GATEWAY_FORK.md' ':!.github/workflows/gateway-ci.yml'`
  must be **empty**. That proves no upstream file was edited. Any
  exception goes in `GATEWAY_FORK.md`.
- `GOTOOLCHAIN=go1.27.4 GOWORK=off go build ./...` and `go test ./...` in
  `gateway/` (`GOWORK=off`: a local root `go.work`, used to build upstream,
  must not leak into the gateway build).
  The upstream build stays green.
- No upstream product name in new user-facing strings (grep check in CI).
- Before stopping, or near the usage limit: commit, push
  `claude/gateway-fork`, and add a handoff entry ("done / next step / open
  issues") on the notes branch.

## Risks

- **R-1:** the enterprise flag side effects (fact 4). If re-registering
  governance or prompts through `SyncLoadedPlugin` turns out not to be
  enough, the fallback is to keep the flag off and run our auth in front of
  OSS auth. Decided at P1 step 4 with a test.
- **R-2:** the Go 1.27.4 toolchain download, or Keycloak/JDK availability in
  the container. Fallback for Keycloak: the mock OIDC issuer plus a
  recorded Keycloak token fixture.
- **R-3:** the UI fallback contract (91 modules) can change upstream. The
  build script checks that every fallback path has a counterpart in
  `gateway/ui`.
