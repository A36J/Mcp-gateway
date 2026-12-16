# Decisions

The user answered the questions in §9 of `research/01-upstream-enterprise-spec.md`
on 2026-12-15. Their answers are below with what the research found.

| # | Question | User's answer | Status |
| --- | --- | --- | --- |
| 1 | Hierarchy model | "Upstream has 3 levels, but I believe those are extensible, same with roles and budget profiles. Check against the docs." Then "yes tree design please". **Revised the same day:** "let's go with the Bifrost approach for the RBAC and DAC, that is the organisation hierarchy; we need the exact flexibility Bifrost offers" | **Decided: upstream's fixed model, exactly.** Customer / Business unit / Team, any number of each, no nesting; teams and BUs link to many customers; upstream's 5 DAC scopes. The tree design is **dropped**. See below |
| 2 | Access profiles | Build them. Use LiteLLM's OSS core as a reference (it does the same with *access groups*) | **Decided.** Moved into scope. See `research/03-litellm-reference.md` §2 |
| 3 | Where the fork lives | A new branch | **Done.** Branch `claude/gateway-fork`: upstream `dev@fa9d850` with full history, plus only `GATEWAY_FORK.md` |
| 4 | Deployment for v1 | One server, Postgres | **Decided.** No clustering. Caches are in-process and invalidated on write |
| 5 | Identity providers for v1 | Generic OIDC, plus Keycloak or Entra. Then: **Keycloak** | **Decided: generic OIDC + Keycloak.** Keycloak is open source (Apache-2.0, a CNCF project), so we can run it in docker compose for development and tests. Entra is out of v1 |
| 6 | Guardrails | Regex only. LiteLLM's OSS code has a regex filter we can use as reference. No third-party guardrail providers for now | **Decided.** See `research/03-litellm-reference.md` §3 |
| 7 | Naming | The upstream name is not used at all. Call it "the gateway" | **Decided** |
| 9 | Wire identifiers (`x-bf-*` headers, `sk-bf-*` key prefixes, `bifrost_config` body field) | **Keep** | **Decided.** They are functional identifiers that keep existing clients working. Decision 7 applies to product names, UI, packages and docs, not to these |
| 10 | SCIM 2.0 / directory sync in v1 | **No** | **Decided.** v1 identity is OIDC sign-in only (claims, attribute memory, mapping rules, session refresh). SCIM, directory sync and bulk import are deferred |
| 11 | Contracts and NDAs (compliance risk 1) | User confirms nobody on the project has signed an enterprise trial, NDA or terms with Maxim or BerriAI | **Confirmed** |
| 12 | RBAC privilege-escalation guard | **Keep it** (asked after being told upstream has none) | **Decided.** The only RBAC behaviour stricter than upstream. Spec: `research/01-upstream-enterprise-spec.md` §5.3 (G-6) |
| 13 | Working rule while the user is offline | "Whenever in doubt regarding the path forward, spawn an Opus subagent so that it won't be biased with the existing context, and move forward" | **Standing rule.** Give the subagent only the question and the relevant notes and files, not the conversation. Follow its recommendation, and log the question and answer in the handoff |
| 14 | Review rule | "After you deem the work finished, run a review subagent as well" | **Standing rule.** When a phase is finished, a fresh review subagent reviews its diff against the plan and the notes. Fix the findings, then tick the phase |
| 15 | Custom code guardrails | "Define custom guardrails using code with env loading (may define LLM-based guardrails), full conversation state, provider-independent structure" | **Decided (via subagent, rule 13):** a `webhook` profile type ("Custom (code)") calling the user's own HTTP service with the gateway's versioned `guardrail.v1` schema; regex and webhook share one Go `Evaluator` interface; `env.` secret references; LLM callbacks with a skip-guardrails-only token. Amends decision 6: regex **plus custom webhook**, still no third-party vendors. Design: `research/07-custom-guardrails.md`; plan phase P4b |
| 16 | How the gateway's auth plugs into upstream | (subagent, rule 13) | **Decided:** never set upstream's enterprise flag (it drops governance routes); wrap the router with our auth via `ServerRootHandler`, mark requests so upstream's checks pass them, keep upstream's setup lock as a fail-closed backstop, route internal MCP tool calls through our layer. `gw_roles.id` is an integer (upstream type-asserts `uint`). Design: `research/08-auth-integration.md`. Supersedes plan facts 4–5 and risk R-1 |
| 17 | How DAC reaches upstream's stores, and the open DAC semantics D1–D4 | (subagent, rule 13; design `research/09-dac-integration.md`) | **Decided:** a `clause.Expression` scope that picks its predicate from the table at SQL-build time; scalar log columns only; guards in our layer for the write and read paths upstream leaves unscoped; resolvers copied at Bootstrap are late-bound closures in `main.go`. **D1** own-data and business-unit-data callers still see the teams they belong to. **D2** customers are visible only with customer-data. **D3** team-data stays narrow (teams only, per 06 §3), not upstream's wider test helper. **D4** customer-data also includes the caller's own teams and BUs that link to no customer ("every scope includes own data") |
| 18 | Access profiles: how they plug into upstream (subagent, rule 13; design `research/10-access-profiles-integration.md`) | (subagent) | **Decided, per its recommendations D1–D6:** instance limits are real upstream `governance_model_configs`/budget/rate-limit rows (upstream counts and resets them); a wrapper governance store (embedding upstream's local store, `governance.InitFromStore`) is swapped in after Bootstrap with `SyncLoadedPlugin` plus a routing rebuild; when every personal profile allowing a model is exhausted the request is refused (groups pay alone only when no personal profile allows it); batch settlement charging every instance's line is accepted for v1; we serve our own entity access-profile attach route and honour config-file `access_profile`; MCP/relay edits reach holders per instance on propagate. `RegisterLegacyLimitGuard` keeps a profile-holding group from also having its own budgets |
| 8 | Way of working | Research only. Notes go on a new branch in a `notes/` folder so several agents can hand work over | **Decided.** This branch |

## Decision 1: what the check found

The user was **half right**:

| Thing | Can you add as many as you like? | Can you change its *shape*? |
| --- | --- | --- |
| Customers, business units, teams (instances) | Yes | **No.** There are exactly 3 fixed kinds. Teams and BUs have no parent field and can't nest. You can't add a "division" or "department" kind. The only links are customer ↔ team and customer ↔ BU (many-to-many) |
| Roles | Yes: Admin, Developer and Viewer, plus any custom roles | Partly. The resources and operations a role can grant are a fixed list in code. The visibility (DAC) scope is one of 5 fixed values |
| Access profiles | Yes, and they compose (a user can hold several) | Yes, within their fields: providers, models, budgets, rate limits, MCP, relays |

**Decided (revised by the user):** copy upstream's model exactly. That
means its flexibility and no more:

- any number of customers, BUs and teams;
- teams and BUs each linked to any number of customers;
- users in any number of teams and BUs;
- unlimited custom roles, with the 5 fixed DAC scopes plus per-resource
  overrides;
- unlimited, composable access profiles.

There is no nesting and no custom level types. This also settles the
earlier **[G]** choices the other way:

- A group-owned key is scoped to that group only.
- Deleting a group never deletes or re-parents other groups. A customer
  delete only unlinks its teams and BUs.

Design: `research/06-data-model.md` §2 and §3. The earlier tree proposal in
`research/01-upstream-enterprise-spec.md` §4.2–4.3 is **superseded**.

## Effects on the plan

- Access profiles move from "later" into core scope (P2b in the handoff).
- Guardrails are now: regex profiles plus rules (CEL), with block, redact and
  detect actions and the three redaction modes. No external providers, no
  secrets-scanner provider and no LLM judge for now. Secret-shaped patterns
  can be covered with regex (LiteLLM ships some).
- Product naming: every package, UI string and doc uses gateway-neutral
  names. Wire identifiers (`x-bf-*`, `sk-bf-*`, `bifrost_config`) are kept
  for compatibility (decision 9).
- Identity in v1 is generic OIDC + Keycloak, sign-in only. No SCIM
  (decision 10).
