# Decisions

The user answered the questions in §9 of `research/01-upstream-enterprise-spec.md`
on 2026-12-15. Their answers are below with what the research found.

| # | Question | User's answer | Status |
| --- | --- | --- | --- |
| 1 | Hierarchy model | "Upstream has 3 levels, but I believe those are extensible, same with roles and budget profiles. Check against the docs." | **Checked, needs confirmation.** See below and `research/02-hierarchy-extensibility.md` |
| 2 | Access profiles | Build them. Use LiteLLM's OSS core as a reference (it does the same with *access groups*) | **Decided.** Moved into scope. See `research/03-litellm-reference.md` §2 |
| 3 | Where the fork lives | A new branch | **Decided.** The fork branch is separate from this notes branch and hasn't been created yet |
| 4 | Deployment for v1 | One server, Postgres | **Decided.** No clustering. Caches are in-process and invalidated on write |
| 5 | Identity providers for v1 | Generic OIDC, plus Keycloak or Entra | **Decided.** Generic OIDC first, then one of Keycloak or Entra (pick one at build time) |
| 6 | Guardrails | Regex only. LiteLLM's OSS code has a regex filter we can use as reference. No third-party guardrail providers for now | **Decided.** See `research/03-litellm-reference.md` §3 |
| 7 | Naming | The upstream name is not used at all. Call it "the gateway" | **Decided** |
| 8 | Way of working | Research only. Notes go on a new branch in a `notes/` folder so several agents can hand work over | **Decided.** This branch |

## Decision 1: what the check found

The user was **half right**:

| Thing | Can you add as many as you like? | Can you change its *shape*? |
| --- | --- | --- |
| Customers, business units, teams (instances) | Yes | **No.** There are exactly 3 fixed kinds. Teams and BUs have no parent field and can't nest. You can't add a "division" or "department" kind. The only links are customer ↔ team and customer ↔ BU (many-to-many) |
| Roles | Yes: Admin, Developer and Viewer, plus any custom roles | Partly. The resources and operations a role can grant are a fixed list in code. The visibility (DAC) scope is one of 5 fixed values |
| Access profiles | Yes, and they compose (a user can hold several) | Yes, within their fields: providers, models, budgets, rate limits, MCP, relays |

**Recommendation (unchanged):** a typed org-unit tree with admin-defined
levels. It would still serve upstream's customer, business-unit and team API
as views over the tree, so upstream's UI extension points keep working.

**Still needed from the user:** confirm the tree design, or ask to copy
upstream's 3 fixed levels exactly.

## Effects on the plan

- Access profiles move from "later" into core scope (P2b in the handoff).
- Guardrails are now: regex profiles plus rules (CEL), with block, redact and
  detect actions and the three redaction modes. No external providers, no
  secrets-scanner provider and no LLM judge for now. Secret-shaped patterns
  can be covered with regex (LiteLLM ships some).
- Product naming: every package, UI string, header prefix and config key
  needs a gateway-neutral name. Wire-compatibility headers (`x-bf-*`) are
  an open item (H-2 in the handoff).
