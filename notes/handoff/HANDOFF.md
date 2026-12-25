# Handoff

Newest entry first. Each agent adds an entry before it stops.

---

## 2026-12-25: update 18 (ended keys are refused)

`ea99fa322` on `claude/gateway-fork`. The client work found that a person's own key
kept working after `expires_at` and with `is_active` false. Keys owned by a
team, business unit or customer with a profile had the same gap.

- `Store.ResolvePermits` now puts the key's own permit first when the key has
  ended, so governance refuses with "virtual key has expired" or "virtual key
  is inactive". The profile's permits stay beside it: without them routing
  can't place a bare model name and answers 400 before the refusal.
- Model lists are narrowed by permits but never refused, so `Handler.forward`
  refuses GET requests made with an ended key.
- The same function now covers the "prefer the key" setting, which had skipped
  the check on subscription keys over WebSockets.

Tests: `profiles/keystate_test.go`; live on Postgres with Keycloak, including
renewing an expired key.

---

## 2026-12-24: update 17 (guardrails finished; gateway additions for the desktop client built)

**On `claude/gateway-fork`.** Phases P4, P4b, the P1 follow-ups and the new
phase P5 (what the desktop client needs) are done and reviewed. No pull
request is open. CI runs only on pull requests or by hand, to save Actions
minutes; it last ran on `1488b75ae`.

| Commit | What |
|---|---|
| `1488b75ae`, `a73687bcc` | Custom code guardrails (P4b), P4 and P4b review fixes, CI trigger change |
| `549b03ec3` | Content security policy, local Monaco, sign-out at the identity provider |
| `1c8e9f84f` | SSO settings page, setup checklist |
| `89e8820db` | App keys for people, session transcripts, requests attributed to key owners |
| `bf45fe8e4` | Client rules, reported approvals and blocks, pages for sessions, approvals and rules |
| `b5f4080fb` | Subscription keys: a person's own Claude or ChatGPT login |
| `de2a12922` | Guardrail checks on the Codex and OpenAI Responses passthrough routes |
| `e90ea3867` | Fixes for the review of `a73687bcc..de2a12922` |

The route contract for the client is `gateway/client-routes-v1.md` in the
project files, not in this repository.

**How the passthrough checks work** (`guardrails/passthrough.go`):

- Only Responses calls to OpenAI are read. Every other passthrough request
  is still refused when a rule selects it.
- Input: the body is parsed for the rules, and texts the parse doesn't map
  are checked too. Replacements go into the original bytes, and the request
  is refused if any original text is left. A body whose fields can be read
  in two ways (repeated, or `input` beside `Input`) counts as unreadable.
- Output over HTTP: each event goes through the Responses stream checks and
  is rebuilt from its data. Fields and events we don't know are checked as
  text.
- Codex over WebSocket: input is checked. A turn that an acting answer rule
  selects is refused, because the answer reaches the client before plugins.
- Upstream governance skips passthrough requests in its pre-request hook, so
  the plugin resolves access itself (`Plugin.Resolve`). Without that, rules
  naming a user, team or key never selected them.

**Subscription keys never open a gateway provider key** (`profiles/ownlogin.go`).
Three guards: permits without provider keys, a check on every attempt, and a
403 for WebSockets other than Codex's. The last one exists because the
Responses socket dials the provider before any hook runs. Exception: if an
operator turns on semantic caching or a classifier for routing, those
internal calls use the operator's keys for these requests too, like a
guardrail's judge.

**Environment variables:** `GATEWAY_GUARDRAIL_ENV` (names custom guardrails
may read), `GATEWAY_GUARDRAIL_WEBHOOK_HOSTS`, `GATEWAY_GUARDRAIL_WEBHOOK_HEADERS`,
`GATEWAY_GUARDRAIL_CALLBACK_URL`.

**Accepted limits**

- Judge usage is display-only, and `per_turn` doesn't apply to custom guardrails.
- Conflicting transforms block.
- Responses streams are checked per finished text, so text arrives in pieces.
- Raw provider logs are lost for guarded streams.
- Not scanned: JSON numbers under 9 characters, argument keys of plain
  letters, tool definitions, other request parameters, identifiers,
  encrypted content.
- Custom guardrails see the conversation as mapped. Passthrough fields we
  don't know reach regex rules only on input.
- A blocked request's input is logged as received, except what a matching
  redact profile covers (`ec8cb01bd`).
- Redacting signed reasoning may break replay.
- Passthrough answers that aren't streamed stay refused when an answer rule acts.

**Decisions on older open items**

- R5 and the DAC census test are not built: a table nobody mapped is hidden
  by default, so the failure is safe.
- R7: view-as holds for the whole dashboard session. Accepted.
- R8: the dashboard WebSocket leaks no data.

**Checks run on the final code:** all Go tests on SQLite and Postgres 16,
vet, gofmt, name check, UI stub check, and no upstream file changed. Live on
Postgres: Codex over HTTP and WebSocket against a local stand-in for
chatgpt.com (its address is fixed, so a hosts entry and a test certificate),
and every review finding.
**Not tested:** the real ChatGPT, Claude and OpenAI services. The dependency
check, UI typecheck and build passed on the code before the review fixes,
which touch no UI file or dependency.

**Next:** nothing is queued. The desktop client is built in its own thread.

---

## 2026-12-17: agent session 1, update 16 (P4 built; review running)

**On `claude/gateway-fork`, `2ea205619`.**

- **P4 commits:**
  - `012a06e88`, the runtime plugin (`guardrails/plugin.go`). Registered
    builtin at order 5: after governance, level with routing.
    - Input is evaluated once in PreRequestHook, and a block is answered
      from PreLLMHook with a 400 `guardrail_intervention`.
    - Raw passthrough bodies go through the integration's
      `RawRequestBodyTextRewriter`, or the request is refused.
    - Output streams:
      - block-capable rules **hold**: the text is blanked per chunk and
        released in the final chunk, or the stream ends with the error;
      - redact-only rules use **holdback** (default 64 characters, cut
        moved before any straddling match and onto a rune boundary);
      - otherwise **pass**, and the text is evaluated at the end.
    - Responses streams are held until `output_text.done`.
    - MCP tool arguments and results.
  - `3a919828a`, a name-check fix.
  - `48e477022`, Reveal:
    - the plugin keeps reversible mappings by request ID (not when content
      logging is off);
    - a GORM create hook on the logs pool (storehooks RoleLogs) stamps
      `logs.redaction_mapping` (`enc:`/`json:` prefixed; encrypted when a
      key is set);
    - the wrapper adds `redaction_mapping` to GET `/api/logs/{id}` for
      `Logs:Reveal`, with `no-store`, and audits
      `log.redaction_revealed` (high).
  - `2ea205619`, UI: Providers (regex profiles) and Rules pages, each with
    a try-it box.
- **Why held chunks are blanked, not skipped:** a stream-control skip
  error makes the logging plugin end the log entry as an error (its
  `isTerminal` treats any post-hook error as terminal). Upstream's
  jsonparser plugin has the same issue.
- **Live e2e** (`scratchpad/gr-e2e.sh`, `reveal-e2e.sh`, `gr-ui-e2e.js`;
  the mock now echoes prompts that start with `echo:` and streams SSE):
  - redaction rewrites the provider input;
  - a block returns the 400 with only the profile name and description;
  - a held stream returns the redacted text;
  - the log shows detections under `guardrail_debug`;
  - Reveal returns the mapping, and the audit event is written;
  - the browser run creates a profile and a rule and tests both, with no
    page errors.
- **Known limits / not done:**
  - MCP reveal (MCP tool logs get no mapping);
  - the incidents view is still the fallback;
  - `stream_replay_event_interval_ms` is ignored (one final chunk);
  - `fail_closed` doesn't apply (regex can't fail);
  - a blocked request's own input is logged by the logging plugin as
    received.
- **Next:**
  1. P4 review findings.
  2. P4b, custom code guardrails (webhook profiles + `guardrail.v1`, note
     07 §9).
  3. Follow-ups.

---

## 2026-12-17: agent session 1, update 15 (P2b reviewed and done; P4 underway)

**On `claude/gateway-fork`, `ffe2be7e8`.**

- **P4 so far:**
  - part 1, regex engine and catalogue (`fecb1ff04`);
  - part 2, guardrail store, rules (CEL), registry and API (`7b8c14e18`);
  - part 3, the rule evaluator `guardrails/evaluate.go` with tests (`12ed42286`).
- **P2b review** (Opus subagent, 15 findings). Fixed in `ffe2be7e8`, with
  tests (`profiles/review_test.go`, `gwauth/profilereview_test.go`):
  - self-grant refused with G-6 (assign to yourself, override your own
    budget, attach to your own group); assign maps to `AccessProfiles:Update`;
  - activate/deactivate and role attach/detach need all-data scope;
  - `allow_all_providers` copied per holder and moved by propagate;
  - managed keys never fall back to their own fields (an inactive permit
    when nothing is usable, because upstream reads an empty permit list as
    unrestricted); lock kept; `relay_grants` locked;
  - only the user or an all-data caller may mint a user's key;
  - keys deleted through upstream: link removed, sync tolerant of not-found;
  - copy expiry recomputed from the remaining assignments;
  - propagate `group_ids` resolves to the groups' members;
  - `disable_content_logging` stamped on the access-profile layer;
  - overlapping sign-ins (grant changes append; commit reloads all of the
    user's lines);
  - snapshot: post-commit second bump, background TTL refresh, backoff;
  - duplicate budget IDs; `ESCAPE` on SQLite; `created_by` widened
    (`gw_0010`, Postgres only, because SQLite's AlterColumn drops indexes).
- **Live e2e re-run on Postgres:** the rate limit refuses the 3rd request;
  deactivating the only profile refuses the managed key (403), and the key
  stays locked (409).
- **Not fixed (accepted limits):**
  - Finding 10: routing exclusion uses every copy's provider lines (already
    in update 14's list).
  - Finding 15 nits:
    - batch settlement misses group copies' per-model lines;
    - entity attach PUT lacks `remove_legacy_limits`;
    - access-profile-scope model-config POSTs by all-data callers aren't
      refused;
    - propagate always writes `calendar_aligned`;
    - override and propagate save whole budget rows;
    - the agent-gateway validator holds the old store.
  - The `/users/me/vk-creation-policy` route is already Self:View (the
    reviewer misread it).
- **Next:**
  1. The guardrail plugin (LLM and MCP hooks, register in Install, CEL vars
     from context).
  2. Reveal.
  3. UI.
  4. Review.
  5. P4b.
- **Test note:** run Postgres package tests with `-p 1`; packages share the
  test database.

---

## 2026-12-17: agent session 1, update 14 (P2b built; review running)

**On `claude/gateway-fork`, `7d7749277`.** The container restarted on
16–17 Dec: the uncommitted work survived, but Postgres had to be started
again.

- **P2b steps 2–13 are done.** Commits `b75eb22b8` → `7d7749277`.
  - **Wrapper store.** `profiles.Store` (note 10 §3) is swapped in after
    Bootstrap. Routing's old instance is cleaned up before
    `ReloadPlugin`, because its live tables have fixed names too.
  - **API.** Profiles, users and groups. Role defaults and IdP grants
    (rule kind `access_profile`).
  - **Managed keys.** Minted on a user's first copy and dropped when the
    last copy goes. They are locked, and `CreateStandalone` applies.
  - **Read side.** Quota, batch and entity resolvers; model-config labels
    and the guard on profile-owned model configs.
  - **Limits and schedules.** Per-user budget overrides; scheduled
    rotation through upstream's `VirtualKeyRotator`.
  - **Config file.** config.json `access_profile` on teams and customers.
  - **Dashboard.** The profile view; the key-sheet hooks; the group
    profile picker.
- **Verified live** on Postgres with a mock OpenAI (`scratchpad/mock`).
  The scripts are `scratchpad/ap-e2e.sh`, `ap-e2e2.sh` and `ap-keys.sh`.
  - The profile's rate limit refuses the third request, naming the
    profile, and the budget is charged.
  - The team copy is charged once per request, and not for the refused
    one. `reset_usage` clears usage.
  - Models outside the profile get 403.
  - Managed keys are minted and locked, and they stop working (401)
    after detach.
- **Known limits, accepted for v1:**
  - Routing exclusion checks every personal copy's provider lines, not
    just the payer's.
  - Batch settlement charges every copy's matching lines (D4).
  - The relay/endpoint usage sweeper may still hold the old plugin's
    reporter. Check this in review.
  - Lists show each entity's own limits; only the entity sheet shows the
    profile's.
  - Profiles have no per-model lines.

**Next:** apply the P2b review's findings, then P4 (regex guardrails).

---

## 2026-12-16: agent session 1, update 13 (P3 done; P2b started)

**On `claude/gateway-fork`, `c48092d21`.**

- **P3 is done.**
  - `d101cfc04`: the audit-log API (list with the published filters,
    filterdata, export as JSON/JSONL/syslog, detail, per-row verify,
    whole-chain verify for all-data callers, legacy aliases) and the
    dashboard view. Checked in the browser: Bob sees events, verifies a
    signature and downloads an export; Alice has no AuditLogs permission
    and gets the no-access page.
  - `c48092d21`: the review fixes. Chain verify now pages by seq (it gave
    false gaps over 500 rows). The chain head is signed (`gw_0008`).
    Purge runs by seq in one transaction, and a full purge still
    verifies. Fields are sanitised and cut to their column width, because
    a long User-Agent used to drop the event on Postgres. Temp-token
    writes and IdP-driven account and role changes are now recorded. The
    response carries `X-Request-ID`. A configured key id can't change its
    secret, and "generated" is reserved.
- **P3 open items, accepted:**
  - A few `initiator_type`/`target_type` values fall outside the
    published enums: `anonymous`, `temp_token`, `identity_provider`,
    `business_unit`, `audit_log`.
  - Export builds up to 100k rows in memory instead of streaming.
  - The export event doesn't record which filters were used.
  - A customer-data scope with more than about 65k visible users would
    exceed Postgres's parameter limit.
  - Someone with DB access can still delete every row and reset the
    state to empty without detection. This needs an external anchor,
    such as exporting the head.
- **P2b:**
  - `4fd06c48c`: tables (`gw_0007`), `profiles.Spec`, and the
    `Materializer`. Instance limits are upstream model-config, budget and
    rate-limit rows, updated in place so usage is kept. Tested on SQLite
    and Postgres.
  - **Drafted, not committed:** `profiles/snapshot.go` and
    `profiles/govstore.go`, the wrapper store from note 10 §3.
    - Permit IDs are instance IDs, so upstream's `PermitModelLimits` and
      routing find each copy's rows.
    - Group copies come in as level-1 permits.
    - `GatherLimits` charges the deployment, then the key's own limits,
      then one personal copy (the payer rule), then every group once,
      each through its copy or its legacy limits.
    - `CheckProviderCandidateExclusion` is not overridden. Routing
      therefore checks the provider lines of every personal copy that
      allows the model, not just the payer's. Accepted for v1.
  - Profiles have no per-model lines: the API has only total and
    per-provider budgets.

**Next:** test the wrapper store against a real `LocalGovernanceStore`,
then the plugin swap (step 5), resolvers (6), API (7–12), UI (13), and
review.

---

## 2026-12-16: agent session 1, update 12 (P2a reviewed and done; P3 collector in; P2b designed)

**On `claude/gateway-fork`, `f8f4eda99`.** This resumed after the second
usage-limit reset.

- **P3:** the audit core (`16fe3c809`) and the collector (`03f0a049c`).
  - Every authenticated management request is recorded after it runs: one
    event per `RecordAuditChange` (upstream's and ours), or one derived
    from the route.
  - Reads are recorded only for export or disclosure, unless
    `include_reads` is set.
  - Escalations are recorded as `<action>.refused` at high severity.
    Sign-ins (success and refusal) and sign-outs are recorded too.
  - `Install` reads config.json's `audit_logs`, refuses bad keys, records
    the boot evidence and the config-file sections applied at startup, and
    runs retention.
- **P2a review fixes (`f8f4eda99`):**
  - **B1:** a user-named resource like "search-bot" no longer turns a
    write into a read.
  - **B2:** Self routes are own-data unless the caller holds MCPGateway.
  - **B3–B7:** model-config targets, user-teams replace, team customer
    move, API-key DAC, view-as re-check.
  - **R1–R4:** view-as never widens, role mapping rules go through G-6, no
    self-membership changes, only the break-glass password session is
    unrestricted.
  - New roles now default to own-data. **P2a is done.**
- **Open items from the P2a review:**
  - R5: storehooks safety net on owner columns.
  - R6: DAC epoch bumps fire inside upstream transactions, before commit,
    so a stale cache is possible for up to the 60 s TTL.
  - R7: view-as updates the whole session (every tab), not a separate
    session row.
  - R8: the dashboard WebSocket has no DAC.
  - Nits:
    - member lists don't filter by visible users;
    - the model-config and MCP OAuth predicates use the route's scope, not
      the table's;
    - `CustomerDeleted` doesn't reload upstream teams;
    - every sign-in bumps the DAC epoch;
    - `RbacProvider` doesn't refetch after a sign-out and sign-in in the
      same tab;
    - `RoleEditor` saves with two PUTs.

  R9 is moot: team names are unique upstream.
- **P2b is designed** in `research/10-access-profiles-integration.md`,
  decision 18. It swaps in a wrapper governance store after Bootstrap and
  stores instance limits as upstream rows. Its "Priya" fixture was written
  by the subagent from the spec, because the notes had no written
  scenarios.
- **Environment:** Postgres stops when the container restarts. Run
  `service postgresql start` before the smoke test or the Postgres tests.

**Next:** the P3 API and UI, then the P3 review, then P2b following the
step list in note 10.

---

## 2026-12-16: agent session 1, update 11 (DAC, view-as and P2a views done; P2a review running)

**On `claude/gateway-fork`, `586285c78`.**

- **DAC is live.** `internal/dac` builds a per-table predicate when gorm
  renders the SQL. The auth layer stamps upstream's typed `QueryScope` and
  `DimensionScope` for every caller who isn't all-data.
  - Guards cover what upstream leaves unscoped: `from_memory` is stripped;
    budget and rate-limit lists, log deletes and cost recalculation need
    all-data; key and team owners must be within the caller's data.
  - Team and customer creation run unscoped, with the body checked.
  - A store callback stamps `created_by_user_id` on new keys and bumps the
    DAC epoch on org changes. It is registered by `gwauth.Prepare` before
    Bootstrap, together with the late-bound assignee and BU-name resolvers.
- **Live on Postgres with Keycloak:**
  - Alice (Viewer, own-data) sees no keys (`from_memory` included) and only
    her IdP team, and gets 404 on Bob's.
  - A VirtualKeys team-data override shows exactly her team's key.
  - Log, stats, histogram, filterdata and rankings queries all run under
    the scope, and no unknown tables were logged.
- **Attribution:** user-credential inference (API key, IdP token) carries the
  caller's teams, BUs and customers in the governance keys.
- **View-as:**
  - `POST/DELETE /api/gw/view-as` makes the session read-only, with the
    permission intersection and the viewed user's data.
  - The dashboard banner and dialog are real.
- **Dashboard views:** Users (role picker), Business units (create, delete,
  members) and Roles (scope plus permission matrix).
- **Note:** the `contains` operator is list membership, as in LiteLLM, not
  substring. A rule like `email contains "@acme.io"` never matches.
  Document this in the UI later.

**Running:** the P2a review subagent (decision 14). Next: fix its findings,
add the DAC census test, then P2b (access profiles).

---

## 2026-12-16: agent session 1, update 10 (role API, org hierarchy, dashboard RBAC; DAC designed)

**On `claude/gateway-fork`, `9b64dfc89`.**

- **`8f87d5b56`:** the role and permission API.
  - `/api/governance/rbac/*`, `/api/governance/users/me/permissions` and
    `/users/{id}/role`, plus their legacy aliases.
  - Every change goes through the G-6 guard: no granting beyond yourself,
    no editing roles above you, no re-roling users above you, no changing
    your own role.
  - Roles support `entity_dac` overrides.
- **`27f9664b0`:** the org hierarchy.
  - Tables `gw_business_units`, `gw_team_customers`,
    `gw_business_unit_customers`, `gw_team_members`,
    `gw_business_unit_members`, `gw_virtual_key_users` (migration
    `gw_0005`).
  - Upstream-compatible routes for business units, memberships, customer
    links and user teams.
  - A team's first customer link is mirrored into
    `governance_teams.customer_id`.
  - Upstream team and customer deletes clean up our rows.
  - The smoke test covers it on Postgres.
- **`dd55274c8`:** IdP team and business-unit mapping rules apply at
  sign-in: missing targets are auto-created, IdP-granted memberships taken
  over, manual ones untouched.
- **`9b64dfc89`:**
  - The dashboard's `RbacProvider` is real.
  - **Fixed a P1-era bug:** barrel stubs (`lib/index.ts`, …) re-exported
    upstream's fallback barrel, so `@enterprise/lib` gave the allow-all RBAC
    and the no-op token manager. `ui-stubs.mjs` now copies barrels verbatim,
    and `--check` catches drift.
  - `/api/oauth2/sessions` is admin-only until DAC scopes it (it listed
    every grant).
- **Browser end to end with Keycloak:** Alice (Viewer, IdP team "Readers")
  gets a disabled create button and 403s on writes and the role API. Bob
  (Admin) has full access. The break-glass login still works.

**DAC designed (decision 17, `research/09-dac-integration.md`).** Next is
its §10 implementer steps:

1. Late-bound resolvers and `storehooks` in `main.go`.
2. The `internal/dac` package (resolver, cache with epoch, predicate
   expression, dimension scope, writable sets).
3. The gwauth DAC hook and route guards.
4. Our handlers use `Vis`.
5. Attribution stamps.
6. The matrix and census tests.

Then view-as, the UI views, and the P2a review.

---

## 2026-12-16: agent session 1, update 9 (P1 reviewed and fixed; RBAC enforced)

**On `claude/gateway-fork`, `c0bdd7e11`.** Resumed by the scheduled wake-up.

- **P2a part 2 (`f144e0f54`):** `rbac.Checker` (per-role cache, scope with
  per-resource overrides), the G-6 guard (`CheckGrant`, `CheckAssign`,
  `ScopeWithin`), the `gw_role_dac_overrides` table (`gw_0004`).
- **`8e7a4a89a`:** gofmt, and CI now fails on unformatted Go.
- **P2a part 3 (`5882b3c03`):** every authenticated `/api` (and `/v1/mcp`)
  request is checked against the route table.
  - Unclassified routes are refused with 403.
  - A user with no role gets 403 (`/api/gw/me` still answers, so the
    dashboard can explain why).
  - The break-glass admin is unrestricted.
  - `admin.go` now checks permissions, not the role name.
  - `/api/gw/users` honours the Users scope; until the org tables exist,
    anything below all-data shows only the caller.
- **P1 review fixes (`c0bdd7e11`):** every bug and risk from the review
  was fixed and tested:
  - login CSRF (a state cookie), concurrent refresh with rotation
  - foreign JWTs pass through to upstream
  - virtual-key headers match upstream
  - sessions are revoked when a role is removed
  - email linking only through the `email` claim
  - the flow-store cap and the login rate limit
  - realtime and `/gateway/` routes go to upstream
  - refresh works without an `id_token`
  - savepoint notices, the bearer-cache provider check, and the MCP retry cap

  The smoke test passes on SQLite and Postgres. `go test -race` passes,
  including against Postgres.

**Still open from the review (nits, deliberately deferred):**
- `UserIDClaim` is ignored (`sub` is always used).
- No `azp` check on ID tokens whose `aud` has several values.
- No `__Host-` cookie prefix (it would break base-path deployments).
- No end-session at the IdP on logout (listed in P1 follow-ups).

**Next:** the role and permission endpoints with the guard
(`/api/governance/rbac/*`, `/api/governance/users/me/permissions`). Then
the org tables and DAC, as in the plan checklist.

---

## 2026-12-16: agent session 1, update 8 (P1 verified end to end with Keycloak)

**On `claude/gateway-fork`, `d7e71dc25`.** Since update 7:

- **Admin endpoints:** identity providers, mapping rules, users and API keys
  under `/api/gw/*`.
- **Temp tokens** go through our layer. The known gap from update 7 is
  closed.
- **Branding:** `internal/brand` provides the logo, icon, shell rewrite and
  `/api/branding`.
- **Gateway dashboard:** `gateway/ui` has a login view (SSO + break-glass),
  cookie sessions, refresh-on-401, and an i18n rebrand hook.
  `GATEWAY_ENTERPRISE_UI` now defaults to 1.

**Real Keycloak end to end (Chromium):**

- SSO sign-in lands Alice in the workspace as Admin, via the realm role
  `gateway-admin` → Admin rule.
- An IdP role change (to viewer) shows up at the next sign-in.
- Removing all gateway roles gives a refusal with a reason on the login
  page; the account is kept and its role removed.
- No visible upstream name on the login or workspace pages.

**How to reproduce:**

1. Keycloak 26.8.3 comes from **Maven Central**:
   `org/keycloak/keycloak-quarkus-dist`. GitHub access to the keycloak repo
   isn't enabled in this session.
2. Run `bin/kc.sh start-dev --http-port 8085` with
   `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD` set.
   Java 21 is preinstalled.
3. Through the admin REST API, create:
   - realm `acme`;
   - realm roles `gateway-admin` and `gateway-viewer`;
   - confidential client `gateway` with redirect
     `<gateway>/api/scim/oauth/callback` and PKCE S256;
   - user `alice`, with a verified email.
4. Register the provider in the gateway with `POST /api/gw/identity-providers`
   (`type keycloak`, `server_url`, `realm`) and
   `PUT .../rules`: `realm_access.roles` equals `gateway-admin` → Admin.

**P1 follow-ups** (not blocking):

- The dashboard tries to reach upstream's website and a CDN (upstream UI
  code, probably its update check). Consider a CSP `connect-src` added
  through the shell rewriter.
- The setup checklist still suggests "dashboard auth" and "SCIM". Tailor it.
- One uninformative page error ("Event") on the workspace.

**Waiting on:** the P1 review subagent. Apply its fixes, then tick P1 and
start **P2a**.

---

## 2026-12-16: agent session 1, update 7 (P1 mostly done)

**On `claude/gateway-fork`, `fd073bac9`.** Packages under `gateway/internal/`:

| Package | What it does |
| --- | --- |
| `identity` | sign-in decision logic: the refusal table and attribute memory |
| `identity/oidc` | generic + Keycloak OIDC client, PKCE, nonce, refresh, bearer verification |
| `identity/oidctest` | mock identity provider for tests |
| `store` | `gw_*` tables in their own `gw_migrations` table; permission catalogue = the dashboard enum; Admin, Developer and Viewer seeded; `gw_roles.id` is an integer |
| `accounts` | sign-in, sessions, `bfst-` API keys, break-glass admin |
| `gwauth` | the auth layer in front of upstream's router (decision 16), plus session, SSO and `/api/gw/me` endpoints; `Install()` is called from main |

**Verified live (SQLite + Postgres):** upstream's real handlers accept
requests our layer authenticates. `gateway/scripts/smoke.sh` covers this.

**Run it locally:**

1. `service postgresql start`
2. Build: `SKIP_UI=1 gateway/scripts/build.sh tmp/gateway`.
   `tmp/upstream` needs a `go.work`; see the CI file.
3. Run with `GATEWAY_ADMIN_EMAIL` and `GATEWAY_ADMIN_PASSWORD` (12+
   characters), plus a `config.json` pointing pricing at the `file://`
   fixtures (see `smoke.sh`).

**Behaviour notes:**

- **Inference is enforced by default.** Upstream's
  `enforce_auth_on_inference` default (true) now takes effect, because
  dashboard auth is always on. Virtual-key requests pass to upstream as
  before.
- **Internal Bifrost-MCP tool calls** are re-pointed through our layer once
  upstream's Bifrost MCP is running, which needs `bifrost_url`. Until then
  they are refused.

**Still to do in P1:**

- **P1 step 5 endpoints:** identity provider CRUD + verify, mapping rules,
  users (read), admin API keys (create/list/revoke). Gate them on Admin role
  until P2a's RBAC.
- **Known gap:** upstream's temp-token pages (`/api/oauth/per-user/*`, MCP
  per-user OAuth) are refused by our layer. Handle `X-Bifrost-Temp-Token`
  via `s.TempTokens`, and test it.
- **P1.d:**
  - enterprise UI in `gateway/ui`: `loginView`, `tokenManager`,
    `baseQueryWithRefresh`, `scimApi`;
  - set `GATEWAY_ENTERPRISE_UI=1` as the default;
  - rebrand (`ShellRewriter`, branding stubs, i18n override);
  - Keycloak end-to-end login (Keycloak from its GitHub release + JDK);
  - the **review subagent**.

---

## 2026-12-16: agent session 1, update 6 (P0 done; custom guardrails designed)

**P0** is on `claude/gateway-fork` @ `8f72be4d2`. A review subagent is
running; its fixes come next.

- **Gateway build:** `gateway/` module plus `cmd/gateway` (no behaviour
  change); 91 UI stubs (`scripts/ui-stubs.mjs`); `build.sh`, `smoke.sh`,
  `NOTICE`, CI.
- **Verified:** upstream and the gateway answer 7 routes identically; the
  enterprise-linked dashboard builds and type-checks; `go vet` is clean; no
  upstream file changed.

**Findings to carry forward:**

- **Enterprise UI mode.** Linking `ui/app/enterprise` puts the dashboard in
  enterprise mode (`IS_ENTERPRISE`, used in 26 files). So
  `GATEWAY_ENTERPRISE_UI=1` stays off until P1 flips the backend flag.
- **Building upstream itself.** The upstream binary only builds with a
  local `go.work` at this commit; its published framework module lacks new
  packages. The gateway uses `replace` and is unaffected.
- **Offline boot.** At first boot, upstream fetches pricing from its website,
  which this sandbox blocks. Point `framework.pricing.pricing_url` and
  `model_parameters_url` at `file://` fixtures in
  `framework/modelcatalog/datasheet/testdata/` (smoke.sh does).
- **Branding.** The dashboard still shows the upstream name and logo on the
  login and setup screens. Rebranding goes in **P1**, through
  `ShellRewriter` and the `components/branding/*` stubs. Check how far
  i18n strings carry the name; edits to upstream locale files would break
  the add-only rule, so prefer an i18n resource override from
  `gateway/ui/lib/i18n/resources.ts`.
- **Node.** The UI's `.nvmrc` asks for 26; Node 22 builds fine locally. CI
  uses `.nvmrc`.

**New requirement (decision 15):** custom code guardrails. Designed by a
fresh subagent (`research/07-custom-guardrails.md`); added as phase **P4b**.

**P0 review:** done; all findings fixed in `fbb8e6749` (smoke false passes, CI path filter, name check, build flags, stubs, NOTICE). Smoke test identical on SQLite and Postgres.

**Next:** **P1** is in progress. The sign-in decision logic is written and tested (`gateway/internal/identity`), the identity and RBAC tables and migrations are written and tested (SQLite + Postgres), commit `36cf46daa`. The auth integration is decided (decision 16, `research/08-auth-integration.md`). **Next in P1:** the OIDC client (generic + Keycloak), sessions, API keys, local admin, then `internal/gwauth` per 08.

---

## 2026-12-16: agent session 1, update 5 (plan approved)

- The implementation plan is approved: `plan/IMPLEMENTATION_PLAN.md`. The
  UI is built **with each phase** (user's choice).
- The scheduled wake-up (`trig_01R38PBRv2jqYDZbZyyWH5qj`, 05:41 IST, 16
  Dec) now resumes the plan from the first unchecked box.
- **Next:** P0.1.

---

## 2026-12-15: agent session 1, update 4 (guard kept, fork branch created)

- **G-6 kept:** the RBAC privilege-escalation guard stays, at the user's
  request. Spec in 01 §5.3; recorded as decision 12.
- **Fork branch created:** `claude/gateway-fork`.
  - Upstream `maximhq/bifrost` `dev@fa9d850973929a63e50ee4515b23d0b9df1229b9`,
    imported with its **full history** (10,099 commits, ~1.3 GB), so
    upstream updates are a normal `git merge`.
  - One commit on top adds `GATEWAY_FORK.md`. No upstream file is changed.
  - Upstream history has blobs of 60–72 MB (old test binaries,
    `bifrost-server`). GitHub warns above 50 MB but accepts them.
- **No code written yet.**

### Next step: P0

P0 is the first code. Wait for the user's go-ahead, then on
`claude/gateway-fork`:

1. Add a gateway Go module with its own `main`. It wraps upstream's
   `server.BifrostHTTPServer`, sets `BifrostContextKeyIsEnterprise`, and
   leaves every resolver nil for now.
2. Add `ui/app/enterprise/` re-exporting `ui/app/_fallbacks/enterprise`, so
   the UI builds unchanged.
3. Add `NOTICE`.
4. Set up CI that builds both the plain upstream server and the gateway
   build.

Check: the gateway build serves exactly what upstream does.

---

## 2026-12-15: agent session 1, update 3 (hierarchy reverted to upstream's model)

The user revised decision 1: **use upstream's org hierarchy, RBAC and DAC
exactly**, with "the exact flexibility Bifrost offers".

- **Model:** Customer / Business unit / Team; teams and BUs many-to-many
  with customers; users in many teams and BUs; the 5 fixed DAC scopes plus
  per-resource overrides. The tree design is dropped.
- **G-1 and G-2 are resolved upstream's way:**
  - A group-owned key is scoped to that group only.
  - Deleting a group never deletes or re-parents others. A customer delete
    unlinks its teams and BUs.
- **RBAC privilege-escalation guard: KEPT** at the user's request, as
  **G-6**. It's the one RBAC deviation from upstream; spec in 01 §5.3.
- **`06-data-model.md` §2–§5 rewritten:**
  - Teams and customers use upstream's own tables.
  - New tables: `gw_business_units`, `gw_team_customers`,
    `gw_business_unit_customers`, `gw_team_members`,
    `gw_business_unit_members`, `gw_group_access_profiles`,
    `gw_virtual_key_users`.
  - Log attribution uses upstream's existing team, BU and customer ID
    columns, so the log sidecar is gone.
  - Removed: the closure table, the custom unit types, and the `units` /
    `unit_types` CEL variables (05).
- **G-3 to G-6 stand:** seconds timeout, audited reveal, audit hash
  chain.

---

## 2026-12-15: agent session 1, update 2 (H-6, H-7 done)

- **H-6 done:** `research/05-guardrails-api-spec.md`. Regex-only rule and
  profile API, built from upstream's config schema, core log types and doc
  examples.
- **H-7 done:** `research/06-data-model.md`. All new tables use the `gw_`
  prefix; upstream tables are never altered. Mirror kinds (team, customer,
  business unit) sync into upstream's own tables, and other unit types live
  only in sidecars.
- Gateway-specific decisions are marked **[G]** in both files. Five of them
  depart from upstream behaviour, so the user should see them before
  implementation:
  - **G-1:** a key owned by a unit is scoped to that unit **and its
    subtree**. Upstream scopes it to that group only.
  - **G-2:** deleting a unit re-parents its children to its parent.
  - **G-3:** guardrail rule `timeout` is in seconds. Upstream's examples are
    inconsistent here.
  - **G-4:** every reveal of a redacted log value writes a high-severity
    audit event.
  - **G-5:** the audit hash chain (`seq`, `prev_hash`) is in addition to
    upstream's per-row HMAC.
- **Research phase complete.** Next is implementation on a new fork branch,
  starting with P0, once the user says go. Implementation-level open points
  are D-1 to D-4 in 06 §9.

---

## 2026-12-15: agent session 1, update (decisions closed)

The user answered H-1 to H-5:

- **H-1:** typed org-unit tree. **Confirmed** (later reverted to upstream's model; see update 3).
- **H-2:** keep `x-bf-*`, `sk-bf-*` and `bifrost_config` as wire identifiers.
- **H-3:** Keycloak (open source, Apache-2.0) is the second identity
  provider. It can run in docker compose for development and tests.
- **H-4:** no SCIM in v1. P5 is dropped from v1.
- **H-5:** no contracts or NDAs signed. Confirmed.

`decisions.md` (items 1, 5, 9, 10, 11) and `research/04-compliance.md` are
updated. The plan in the entry below still stands, except: P1 is "generic
OIDC + Keycloak", and P5 (SCIM) is out of v1.

**Remaining open items:** H-6 (guardrail API spec) and H-7 (DB schema / ER
diagram for the tree, RBAC, profiles, audit and guardrails). Both are
research tasks for the next agent. After those, implementation can start on
a new fork branch, once the user gives the go-ahead.

---

## 2026-12-15: agent session 1 (research)

### Status

- Research on SSO, RBAC, DAC, guardrails and audit logs is **done**:
  `research/01-upstream-enterprise-spec.md`.
- User decisions recorded: `decisions.md`.
- Decision 1 was checked against the docs. Upstream's levels are **fixed**;
  roles and profiles are extensible. See `research/02-…`. The tree design
  is recommended and still **awaiting the user's confirmation**.
- LiteLLM studied for access groups and regex guardrails: `research/03-…`.
- Compliance rules written: `research/04-compliance.md`.
- **No code written. The fork branch hasn't been created.**

An earlier draft of 01 was also committed on branch `claude/busy-ride-48wraf`
at `docs/bifrost-enterprise/RESEARCH.md`. That copy is superseded by this
branch; ignore it.

### Reproduce the sources

Clone these into a scratch folder, never into the repo:

```bash
git clone https://github.com/maximhq/bifrost.git && git -C bifrost checkout fa9d850973929a63e50ee4515b23d0b9df1229b9
git clone https://github.com/BerriAI/litellm.git && git -C litellm checkout b8de3d1474db57d36b2cf0e43b79af6f20cf1503
```

The litellm commit needs a full clone, or a shallow fetch of that commit.
Don't open `litellm/litellm/enterprise/**`.

Places to read in upstream:

- Specs: `docs/enterprise/{rbac,data-access-control,teams-business-units-customers,access-profiles,how-identity-sync-works,user-provisioning,audit-logs,guardrails}.mdx` and `docs/enterprise/guardrails/{redaction,custom-regex}.mdx`
- API contract: diff `docs/openapi/openapi.json` against `openapi-oss.json`. 118 enterprise-only paths
- Go extension points: `transports/bifrost-http/server/server.go` (exported resolver fields, `RegisterAPIRoutes`), `framework/queryscope`, `framework/storehooks`, `framework/grant`, `transports/bifrost-http/lib/auditchange.go`, `core/schemas/bifrost.go` (context keys `…IsEnterprise`, `…QueryScope`, `…Guardrail*`, `…RedactionData`)
- UI extension point: `ui/vite.config.mts` (`@enterprise` alias), `ui/app/_fallbacks/enterprise/**` (91 stub files = the contract)

### Proposed phase plan (updated for the decisions)

| Phase | Content |
| --- | --- |
| P0 | Fork branch: import upstream unchanged. Add a gateway module with its own `main` wrapping the upstream server. Add `ui/app/enterprise/` re-exporting the fallbacks. CI builds the OSS and the gateway variants |
| P1 Identity | users, sessions, generic OIDC login, attribute memory, role mapping and refusal rules, admin API keys, `/me`, local-admin break-glass. Then Keycloak (realm roles via the access token, `realm_access.roles`) |
| P2a Org + RBAC + DAC | upstream's Customer/BU/Team model, many-to-many customer links and memberships with sources; role and permission catalogue; route→permission middleware; DAC through `QueryScope`; upstream-compatible team, BU and customer routes; view-as |
| P2b Access profiles | upstream semantics plus LiteLLM's access-group resource arrays and trusted-root IdP rules; budget templates, per-user and per-unit instances; charging per upstream (personal + every team, BU and linked customer) |
| P3 Audit | consume `RecordAuditChange`; HMAC signing and key rotation; hash chain; list, detail, verify and export; retention; boot-settings diff |
| P4 Guardrails (regex only) | rules (CEL) and regex profiles; prebuilt catalogue (RE2 rewrites for 8 patterns); block, redact and detect; redaction modes and Reveal; streaming holdback; monitor mode; fail-closed |
| ~~P5~~ | SCIM 2.0 and directory sync: **out of v1** (decision 10) |

### Open items for the next agent or the user

- **H-1:** confirm decision 1 (typed tree vs. upstream's 3 fixed levels).
- **H-2:** naming of wire-level identifiers. Upstream uses `x-bf-*` headers,
  `sk-bf-*` key prefixes and the `bifrost_config` body field. Do we keep
  them for client compatibility (functional identifiers) or rename them
  (stricter reading of decision 7)? Needs the user's call.
- **H-3:** Keycloak or Entra as the second identity provider.
- **H-4:** is SCIM in v1 scope? The decisions only mention OIDC.
- **H-5:** the user should confirm the contract and NDA question in
  `research/04-compliance.md`.
- **H-6:** research gap: upstream's guardrail rule and profile API isn't in
  its OpenAPI, so the shapes come from the docs (01 §7.3). Write a full
  request and response spec before P4.
- **H-7:** research gap: an ER diagram and DB schema for the gateway's
  tables (org units, closure table, memberships, roles and permissions,
  profiles and budgets, audit events, guardrail rules and profiles). Good
  next research task.
