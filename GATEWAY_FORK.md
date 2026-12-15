# Gateway fork

This branch, `claude/gateway-fork`, is a fork of the Apache-2.0 upstream
project `github.com/maximhq/bifrost`.

- **Base:** upstream commit `fa9d850973929a63e50ee4515b23d0b9df1229b9`
  (branch `dev`, 2026-12-15), imported unchanged with its full history.
- **No upstream file has been modified.** The gateway's additions are:
  - `gateway/`: the gateway's Go module (`cmd/gateway`), its dashboard
    modules (`ui/`), and build, smoke-test and UI-contract scripts
    (`scripts/`). `gateway/UPSTREAM_BASE` holds the upstream commit we're on.
  - `NOTICE`, this file, and `.github/workflows/gateway-ci.yml`.

## Building

```bash
gateway/scripts/build.sh tmp/gateway          # dashboard + binary (needs Node, Go 1.27.4 via GOTOOLCHAIN)
gateway/scripts/smoke.sh tmp/upstream tmp/gateway
```

`GATEWAY_ENTERPRISE_UI=1` builds the dashboard with `gateway/ui` linked in as
`ui/app/enterprise`. That switches the dashboard into enterprise mode, so
it's off until the backend runs in enterprise mode (plan step P1).

## Plan

We are adding an enterprise layer:

- SSO (generic OIDC + Keycloak)
- RBAC and DAC on the Customer / Business unit / Team hierarchy
- Access profiles
- Regex guardrails
- Audit logs

The research, decisions and handoff notes are on the branch
**`claude/gateway-research-notes`**, in `notes/`. Read
`notes/decisions.md` and `notes/handoff/HANDOFF.md` there before changing
anything here.

## Rules for this branch

1. **Add, don't prune.** Upstream files stay as they are. New code goes in
   new directories and plugs into upstream's extension points:
   - **Go:** the server's resolver fields, `framework/queryscope`,
     `framework/storehooks`, `lib.RecordAuditChange`, plugin interfaces.
   - **UI:** an `ui/app/enterprise/` folder, picked up by the `@enterprise`
     alias in `ui/vite.config.mts`.

   Any unavoidable upstream edit must be small, marked, and listed in this
   file.
2. **New database tables use the prefix `gw_`.** Upstream tables are never
   altered.
3. **Naming:** the product is "the gateway". Don't use the upstream name or
   logo for our product, packages, UI text or docs. Wire identifiers
   (`x-bf-*` headers, `sk-bf-*` key prefixes, `bifrost_config`) are kept
   for client compatibility.
4. **White-room:** implement only from the notes, the public upstream docs
   and OpenAPI, and MIT-licensed LiteLLM code outside `litellm/enterprise/`.
5. **Licence:** keep upstream's `LICENSE`. A `NOTICE` for the fork and any
   third-party notices (e.g. LiteLLM's MIT notice for regex patterns) are
   added with the first code that needs them.

## Updating from upstream

```bash
git remote add upstream https://github.com/maximhq/bifrost.git
git fetch upstream dev
git merge upstream/dev   # history is shared, so this is an ordinary merge
```

Record the new upstream base commit in `gateway/UPSTREAM_BASE` after each
merge, then run `node gateway/scripts/ui-stubs.mjs` and the smoke test.
