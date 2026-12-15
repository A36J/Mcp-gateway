# Gateway enterprise layer: notes

This branch (`claude/gateway-research-notes`) holds **notes only**: research,
decisions and handoffs. It contains no code. Several agents will work on this
project in turn, so anything one agent learns or decides goes here for the
next.

## What the project is

We will fork an Apache-2.0 LLM/MCP gateway and change none of its upstream
code. On top of it we add our own clean-room versions of these features:

- SSO (OIDC; SCIM later)
- RBAC and DAC on upstream's Customer / Business unit / Team hierarchy
- Access profiles (policy and budget bundles)
- Regex guardrails
- Audit logs

The fork lives on its own branch, **`claude/gateway-fork`**: upstream
`dev@fa9d850` imported unchanged with full history, plus `GATEWAY_FORK.md`
(the fork's rules). Code goes there; notes stay here.

**Naming rule:** our product is called **"the gateway"**. The upstream
project's name is used only to cite where information came from (sources,
upstream paths and links). It never appears in our product, packages, UI or
docs.

## Layout

| Path | What |
| --- | --- |
| `notes/decisions.md` | Decisions the user has made, plus decisions still open. **Read first.** |
| `notes/research/01-upstream-enterprise-spec.md` | Main spec from upstream: its extension points, plus SSO, RBAC, DAC, guardrails and audit behaviour taken from its public enterprise docs and OpenAPI |
| `notes/research/02-hierarchy-extensibility.md` | Checks whether upstream's hierarchy, roles and profiles can be extended (decision 1) |
| `notes/research/03-litellm-reference.md` | LiteLLM's MIT core used as a reference for access groups and regex guardrails, including license boundaries |
| `notes/research/04-compliance.md` | Licence and clean-room rules every agent must follow |
| `notes/research/05-guardrails-api-spec.md` | Guardrail rules and regex-profile API, CEL variables, runtime algorithm, log contract |
| `notes/research/06-data-model.md` | Logical DB schema: identity, Customer/BU/Team hierarchy (upstream model), RBAC/DAC, access profiles, audit, guardrails, ER diagram |
| `notes/research/07-custom-guardrails.md` | Custom code guardrails: `webhook` profile, provider-independent `guardrail.v1` conversation schema, verdicts, env secrets, LLM callbacks |
| `notes/research/08-auth-integration.md` | How the gateway's auth plugs into upstream without the enterprise flag (wrapper, upstream context values, MCP executor swap, login/session routes, tests) |
| `notes/plan/IMPLEMENTATION_PLAN.md` | **Approved implementation plan** with a progress checklist. Resumed sessions continue from the first unchecked box |
| `notes/handoff/HANDOFF.md` | Current status, next steps, how to reproduce the source checkouts |

## Rules for every agent

1. This phase is research only. Don't write code here.
2. White-room. Read only public sources:
   - the upstream Apache-2.0 repo, including its docs and OpenAPI
   - LiteLLM's MIT code, which means **nothing under `litellm/enterprise/`**

   Never use closed binaries, images, private repos or decompiled code.
3. Record new findings under `notes/research/` and new decisions in
   `notes/decisions.md`. Update `notes/handoff/HANDOFF.md` before you stop.
4. Pin every source to a commit hash.
