# MCP Gateway: design

## 1. Spike and base choice

The spike cloned the two candidate forks on 2026-12-10 and measured them
against the brief's criteria, in the brief's order.

| | IBM ContextForge | LiteLLM MCP part | Lean build on the MCP Python SDK |
|---|---|---|---|
| Python code | ~271,000 lines in `mcpgateway/` | ~59,000 lines in `litellm/proxy/mcp_server/` (moved there from `_experimental/mcp_server/`, which is now a 4-line shim), plus the ~105,000 lines of the proxy it imports | the gateway in this repo (a few thousand lines) |
| Storage | 73 SQLAlchemy tables, 137 Alembic migrations | Prisma schema shared with the LLM proxy | 4 tables, 1 SQL migration |
| What would have to be pruned | virtual servers, A2A (7 services), REST and gRPC translation, plugin framework (51 plugins), LLM provider configs, observability, rate limits, SSO, email auth, export/import, the admin UI (HTMX/Alpine, not React) | the whole LLM proxy it is embedded in (`proxy_server.py` alone is 24k lines), guardrails, BYOK caches, auth profiles, cost tracking. 88 of its files import `litellm.*` internals | nothing |
| Coverage of the brief | Good: catalog, CIMD, DCR, elicitation forwarding, session affinity are all there, but shaped for gateway-held credentials and for virtual servers | Partial: per-user BYOK OAuth, but built around LiteLLM keys and teams, which the brief forbids ("no user or team tables") | Everything is built for the brief; the SDK supplies the 2026-07-28 client (`server/discover` with `initialize` fallback) and is used by the CLI, the probes and one mock upstream |
| Licence | Apache-2.0 | MIT outside `enterprise/` | SDK: MIT. This repo: Apache-2.0 |
| Readability for a small team | Hard: `main.py` is 11.8k lines, `gateway_service.py` 10.8k, `tool_service.py` 9.2k, `streamablehttp_transport.py` 7.2k | Hard: the MCP logic is tied into LiteLLM's auth, key and team model | Small modules, one concern each |

**Decision: a lean build on the official MCP Python SDK, using ContextForge
and LiteLLM as reference.** It wins on the first criterion by a wide margin:
pruning ContextForge down to the brief would delete more than 95% of it, and
what is left (its streamable-HTTP transport, its session registry) is built
around virtual servers and gateway-held credentials. The brief needs neither,
so it would have to be rewritten anyway. LiteLLM cannot be separated from its
LLM proxy without a rewrite, and its key and team model contradicts the
brief's access-control rules. The relay at the centre of this gateway is
small, because it forwards bytes and edits only `tools/list` and `tools/call`.
A small relay is easier to keep correct than a pruned 271k-line codebase.

No upstream code is copied verbatim, so there are no upstream `LICENSE` or
`NOTICE` files to carry. The SDK is a normal dependency under its MIT licence.
`NOTICE` lists the projects consulted.

Ideas taken from the references:

- **ContextForge:** sealing an upstream session into the gateway session id
  (the idea behind `upstream_session_registry.py`, but here the state rides
  in the sealed id, with no Redis); a CIMD document per deployment
  (`cimd_service.py`).
- **LiteLLM:** forwarding the per-user upstream token in its own header
  (BYOK), with the gateway's identity header kept separate.
- **Obot:** catalog refresh endpoint; an entry removed from the feed while in
  use becomes *detached* rather than deleted; missing entries are not
  reconciled when a sync had errors.
- **ToolHive registry server:** a sync status record (last attempt, last
  success, failure count, data hash); an unchanged fetch moves only the next
  due time; one replica syncs at a time, under a lease.
- **docker/mcp-gateway `registry_to_catalog.go`:** splitting a server.json's
  variables into secret and non-secret parts. Here the secret part is refused
  outright, because the brief forbids shared credentials.
- **modelcontextprotocol/registry:** the `2025-12-11` server.json schema
  (the newest dated one), the `/v0.1` list and version routes, and the
  guidance that subregistries put their own data under a namespaced `_meta`
  key.

**Source of the protocol facts.** `modelcontextprotocol.io` was blocked by
this build environment's network policy. The 2026-07-28 behaviour (stateless
per-request envelope, `server/discover`, the `Mcp-Method`/`Mcp-Name` headers,
the `-32022` unsupported-version error, `InputRequiredResult` in place of
server-to-client requests) is taken from the official Python SDK 2.3.0
(`mcp_types.version`, `mcp.client._probe`, `mcp.server._streamable_http_modern`),
which implements that revision. Check against the published spec before
production.
