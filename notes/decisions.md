# Decisions

The user answered the questions in §9 of `research/01-upstream-enterprise-spec.md`
on 2026-12-15. Their answers are below with what the research found.

| # | Question | User's answer | Status |
| --- | --- | --- | --- |
| 1 | Hierarchy model | "Upstream has 3 levels, but I believe those are extensible, same with roles and budget profiles. Check against the docs." Then, after the check: **"yes tree design please"** | **Decided: typed org-unit tree.** See below and `research/02-hierarchy-extensibility.md` |
| 2 | Access profiles | Build them. Use LiteLLM's OSS core as a reference (it does the same with *access groups*) | **Decided.** Moved into scope. See `research/03-litellm-reference.md` §2 |
| 3 | Where the fork lives | A new branch | **Decided.** The fork branch is separate from this notes branch and hasn't been created yet |
| 4 | Deployment for v1 | One server, Postgres | **Decided.** No clustering. Caches are in-process and invalidated on write |
| 5 | Identity providers for v1 | Generic OIDC, plus Keycloak or Entra. Then: **Keycloak** | **Decided: generic OIDC + Keycloak.** Keycloak is open source (Apache-2.0, a CNCF project), so we can run it in docker compose for development and tests. Entra is out of v1 |
| 6 | Guardrails | Regex only. LiteLLM's OSS code has a regex filter we can use as reference. No third-party guardrail providers for now | **Decided.** See `research/03-litellm-reference.md` §3 |
| 7 | Naming | The upstream name is not used at all. Call it "the gateway" | **Decided** |
| 9 | Wire identifiers (`x-bf-*` headers, `sk-bf-*` key prefixes, `bifrost_config` body field) | **Keep** | **Decided.** They are functional identifiers that keep existing clients working. Decision 7 applies to product names, UI, packages and docs, not to these |
| 10 | SCIM 2.0 / directory sync in v1 | **No** | **Decided.** v1 identity is OIDC sign-in only (claims, attribute memory, mapping rules, session refresh). SCIM, directory sync and bulk import are deferred |
| 11 | Contracts and NDAs (compliance risk 1) | User confirms nobody on the project has signed an enterprise trial, NDA or terms with Maxim or BerriAI | **Confirmed** |
| 8 | Way of working | Research only. Notes go on a new branch in a `notes/` folder so several agents can hand work over | **Decided.** This branch |

## Decision 1: what the check found

The user was **half right**:

| Thing | Can you add as many as you like? | Can you change its *shape*? |
| --- | --- | --- |
| Customers, business units, teams (instances) | Yes | **No.** There are exactly 3 fixed kinds. Teams and BUs have no parent field and can't nest. You can't add a "division" or "department" kind. The only links are customer ↔ team and customer ↔ BU (many-to-many) |
| Roles | Yes: Admin, Developer and Viewer, plus any custom roles | Partly. The resources and operations a role can grant are a fixed list in code. The visibility (DAC) scope is one of 5 fixed values |
| Access profiles | Yes, and they compose (a user can hold several) | Yes, within their fields: providers, models, budgets, rate limits, MCP, relays |

**Decided (user confirmed):** a typed org-unit tree with admin-defined
levels. It still serves upstream's customer, business-unit and team API as
views over the tree, so upstream's UI extension points keep working. Design
outline: `research/01-upstream-enterprise-spec.md` §4.3.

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
