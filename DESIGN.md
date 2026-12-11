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
this build environment's network policy. The build first took the 2026-07-28
behaviour from the official Python SDK 2.3.0. It was then checked against the
published spec in the `modelcontextprotocol/modelcontextprotocol` repository
(`docs/specification/2026-07-28/`, `schema/2026-07-28/schema.ts`): the
changelog, Streamable HTTP (request metadata headers, server validation,
backward compatibility), versioning (era detection, compatibility matrix),
`server/discover`, MRTR and `subscriptions/listen`. §6 cites the sections
the gateway relies on.

### 1b. ContextForge as the design reference (review of 2026-12-11)

A review of `70444b9` asked that the fork candidate be studied before its fixes
were made. The table records what ContextForge (`IBM/mcp-context-forge` at
`5cfa082`, 2026-12-09) does in each area the review touches, and what this
gateway takes from it. No code was copied.

| Area | ContextForge | Here |
|---|---|---|
| JWT audience (W1) | `jwt_audience_verification=True` by default, with a concrete default audience (`config.py`, `verify_credentials.py`) | Adopted, stricter: the gateway refuses to start without `MCPGW_JWT_AUDIENCE`, and it also rejects ID tokens |
| Upstream pool (W3) | one shared `httpx` pool (`http_client_service.py`); per-minute rate limits per IP, user and team in Redis (`rate_limit_middleware.py`) | Not adopted: one shared pool is what W3 exhausts, and Redis is out of scope. Instead: one pool per upstream host, and an in-process concurrency cap per (user, server) that answers 429 |
| Inbound body cap (W9) | `_drain_request_body` reads ASGI `receive` chunk by chunk against a cap (`streamablehttp_transport.py`) | Adopted: the same chunked read, but answering 413 at the cap |
| Admin audit (C) | `audit_trails` table: action, resource, user, `old_values`/`new_values`/`changes` (`audit_trail_service.py`, `db.py`) | Adopted as a subset: the `admin_actions` table |
| Edit conflicts (C) | a `version` counter on gateways and servers, incremented on update, not checked as a precondition | Adopted, and enforced: `If-Match` on the version, 412 on mismatch (RFC 9110 §13.1.1), 428 when it is missing |
| SSRF (item 21) | blocked networks (link-local, CGNAT, `fd00::1`) and blocked host names `metadata.google.internal`, `metadata.internal` (`config.py`) | The blocked host names are adopted. Azure WireServer `168.63.129.16` and `fec0::/10`, which ContextForge does not list, are added |
| Security headers (W19) | middleware sets CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy` (`security_headers.py`) | Adopted, in the console's nginx |
| Catalog (W16) | a local YAML file, cached, not signed (`catalog_service.py`) | Nothing to borrow; the signed feed goes further |
| Sessions (C) | session affinity through Redis (`session_affinity.py`) | Unchanged: sealed session ids, now also bound to the credential binding |

## 2. Architecture

```
            browser (console)                    user's MCP client (desktop app, mcpgw-cli)
                  │                                Authorization: Bearer <gateway JWT>
                  │ JWT                            X-Upstream-Authorization: <user's upstream credential>
                  ▼                                       │
        ┌──────────────────── load balancer ──────────────┴───────────┐
        ▼                         ▼                                   ▼
  ┌───────────┐             ┌───────────┐                       ┌───────────┐
  │ gateway   │   ...       │ gateway   │   stateless replicas  │ gateway   │
  └─────┬─────┘             └─────┬─────┘                       └─────┬─────┘
        └────────────┬────────────┴───────────────┬───────────────────┘
                     ▼                            ▼
               ┌──────────┐            outbound, through the network policy:
               │ Postgres │              upstream MCP servers, their OAuth
               └──────────┘              metadata and token endpoints,
                                         the signed catalog feed, the JWKS
```

One Python process (`mcpgw`, FastAPI on Starlette and uvicorn) serves
everything. Modules map to the brief:

| Module | Job |
|---|---|
| `auth/inbound.py` | Pluggable `Authenticator`; `JWTAuthenticator` (JWKS, configurable claims, admin group). |
| `catalog/models.py` | `server.json` + recipe models, cross-field rules, template resolution. |
| `catalog/feed.py` | Feed poll: conditional GET, Ed25519, sha256, per-entry validation, detach. |
| `servers.py` | Server rows, typed `auth_config`, sign-in pin, update diff and apply. |
| `upstream/discovery.py` | Connect probe, RFC 9728, RFC 8414/OIDC, Detect evaluation. |
| `upstream/relay.py` | The MCP relay: negotiation, allow-list, session sealing, audit. |
| `upstream/credentials.py` | Where the upstream credential comes from (the gateway-held seam). |
| `upstream/protocol.py` | Versions, JSON-RPC helpers, SSE parser. |
| `oauth.py` | Connection-info, token relay, CIMD document. |
| `netsafe.py` | SSRF policy, enforced in an httpx transport and at TCP connect. |
| `audit.py` | Audit sink (Postgres + JSON stdout) and query. |
| `main.py` | Routes and wiring. |

Supporting code, not part of the product: `mcpgw_mocks` (mock OAuth server,
mock upstreams, test-feed writer), `mcpgw_cli` (reference client), `ui/`
(console page).

**Kubernetes.** `deploy/k8s/` has a Deployment (2+ replicas, liveness and
readiness on `/healthz`), a Service, a ConfigMap and a Secret template. The
replicas hold no state, so any of them can serve any request, and no session
affinity is needed. Migrations run at start under a Postgres advisory lock, so
replicas can start together.

**No Redis.** The only cross-replica state a gateway needs is the upstream
session id, and it travels inside the sealed `Mcp-Session-Id` (§5). Catalog
polling is coordinated with a Postgres advisory lock. With no concrete need,
Redis is not added.

## 3. Data model

Five tables (`src/mcpgw/migrations/`: `001_init.sql` plus later additions). There are no user or team
tables: identity and groups come from the JWT.

**`catalog_state`** (one row): the loaded catalog `version`, index `sequence`
and `sha256`, the `index_etag` / `index_last_modified` for conditional GET,
`loaded_at`, `last_check_at`, `last_success_at`, `last_error`,
`failure_count`, and `skipped` (JSON list of invalid entries in the loaded
version).

**`catalog_entries`**: `id` (recipe id, the stable link), `name`, `version`
(entry semver), `sha256` (canonical JSON hash), `catalog_version` (last feed
version it was seen in), `document` (the `server.json` as published), and
`removed_at` (set when it leaves the feed).

**`servers`**:

| Column | Notes |
|---|---|
| `id`, `slug`, `title`, `description` | `slug` is unique; it names the server in the registry API. |
| `catalog_entry_id`, `catalog_version`, `catalog_sha256` | All null for manual servers. `catalog_version` is the **entry's** semver at create/apply. |
| `catalog_document` | The entry as applied. The update diff compares it with the current entry. |
| `detached_at` | Set while the entry is missing from the feed. |
| `url`, `inputs` | Resolved URL and the input values. |
| `auth_method`, `auth_config` | Typed union validated by Pydantic (`servers.AuthConfig`): scopes (+ `scopes_overridden`), org app `client`, `client_id`, `redirect_uri`, `token_endpoint_auth_method`; API key `header`, `scheme`, `fields`. |
| `client_secret_enc` | Fernet-encrypted (`MCPGW_SECRET_KEY`, rotatable). Never returned or logged. |
| `oauth_endpoints` | The entry's explicit `oauth` block, for providers with no metadata. |
| `sign_in_host`, `sign_in_status`, `sign_in_last_seen`, `sign_in_checked_at` | The pin (§4.5). |
| `grants`, `allowed_tools` | Group names; tool names. |
| `known_tools` | Tool names seen in upstream `tools/list` answers, so admins can allow tools that appear later. |

**`audit_log`**: `at`, `user_id`, `server_id`, `server_slug`, `tool`,
`outcome`, `latency_ms`, `protocol_version`, `error`, and `arguments` (null
unless `MCPGW_AUDIT_LOG_ARGUMENTS=true`). Results are never stored.

**`admin_actions`** (migration 004): `at`, `actor`, `action`
(`server.create_manual`, `server.update`, `server.grants`, `server.delete`, …),
`server_id` (no foreign key, so a deletion's record outlives the server) and
`changes`: non-secret fields as `{before, after}`; the client secret and the
OAuth endpoints only as `"set"`, `"changed"` or `"removed"`. Read through
`GET /api/admin/admin-actions`. Not pruned by the audit retention job. The
shape is a subset of ContextForge's `audit_trails` (§1b). The row is written
right after the change, not in the same transaction: if Postgres fails in
between, the change stands and the request returns 500 (the stdout log line is
not written either), which an operator sees.

## 4. Flows

### 4.1 Detect (manual server)

```
admin ──POST /api/admin/servers/detect {url}──▶ gateway
gateway: network policy check of url (refuse → 422 unsafe_url)
gateway ──POST server/discover (2026-07-28 envelope, no credentials)──▶ upstream
   positive answer listing 2026-07-28 → tools/list (modern)            ─┐
   anything else → POST initialize (2025-11-25 offer)                   │ step 1: connect
                   → notifications/initialized → tools/list → DELETE   ─┘ success ⇒ `none` works
   401/403 → keep WWW-Authenticate
gateway ──GET resource_metadata from WWW-Authenticate, else            ─┐
          /.well-known/oauth-protected-resource/<path>, else root ──▶   │ step 2: RFC 9728
gateway ──GET AS metadata, spec order:                                  │ step 3: RFC 8414/OIDC
          /.well-known/oauth-authorization-server/<path>,               │ (every URL checked
          /.well-known/openid-configuration/<path>,                     │  against the network
          <issuer>/.well-known/openid-configuration ──▶ AS              │  policy, redirects too)
   (no resource metadata: the AS is at the server's origin, as in      ─┘
    2025-03-26)
gateway ──▶ admin: connect result, resource metadata, AS metadata,
            scopes_supported, sign_in_host, and every method with
            {usable, reason}; api_key is always usable.
```

Evaluation: `none` usable iff the connect succeeded. `oauth_*` need AS
metadata **with S256** (otherwise greyed out with the reason). `oauth_dcr`
needs `registration_endpoint`; `oauth_cimd` needs
`client_id_metadata_document_supported: true`; `oauth_org_app` is offered
with `public` only if `token_endpoint_auth_methods_supported` contains
`none`. The suggestion order is none, CIMD, DCR, org app, API key. The form
is only pre-filled: the stored row is what the admin submits. The Detect
result's `sign_in_host` is sent with the create and becomes the pin.

### 4.2 Add from catalog

```
admin → console: pick entry; fill inputs (pattern-validated text, or choices with derived values)
console → gateway: POST /api/admin/servers {entry_id, inputs, auth: {method, ...}, grants, allowed_tools}
gateway: resolve_inputs (pattern/choices; derived `sets`; reject template metacharacters)
         url = fill(remotes[0].url); sign_in_host = fill(recipe.sign_in_host)   (the pin)
         network policy on url (save time; a name that does not resolve yet is accepted)
         build_auth_config: the method must be offered by the entry; curated values
           (org-app client type, API-key header/scheme/fields, scopes) come from the entry
         confidential org app: client_secret required, encrypted
         store catalog_entry_id, catalog_version = entry.version, catalog_document
```

Catalog servers are not probed. Their OAuth endpoints are discovered at
connect time like any other server, unless the entry has an `oauth` block.

### 4.3 Client-held sign-in

Every method starts with `GET /api/client/servers/{id}/connection-info`
(gateway JWT; 404 unless granted). For OAuth methods the gateway runs
discovery (cached `MCPGW_DISCOVERY_CACHE_SECONDS`, default 60 s), refuses
missing S256, applies the pin, and answers the endpoints. The client never
runs discovery.

| Method | Client steps |
|---|---|
| `none` | Nothing; send no `X-Upstream-Authorization`. |
| `api_key` | Ask the user for `fields`; build the value from `scheme` (`Bearer <token>`, `Basic base64(user:secret)`, `<Vendor> <token>`, or the raw value). Send it in `X-Upstream-Authorization`. The gateway sends it upstream on `header`. |
| `oauth_dcr` | `POST registration_endpoint` (public client, its own redirect URI); authorize with PKCE S256 + `resource` + `scope`; exchange the code at `token_endpoint` directly. |
| `oauth_cimd` | `client_id` = the gateway's CIMD URL (`/oauth/client-metadata.json`), `redirect_uri` one of its `redirect_uris` (deployment config); authorize with PKCE; exchange directly. |
| `oauth_org_app` public | `client_id` and `redirect_uri` from connection-info; authorize with PKCE; exchange directly. |
| `oauth_org_app` confidential | Same authorize step; exchange **through the token relay** (§4.4). |

Then every MCP request carries `Authorization: Bearer <gateway JWT>` and
`X-Upstream-Authorization: Bearer <upstream access token>`. On
`401 upstream_auth_required` with `reason: rejected`, the client refreshes
(directly, or through the relay) and retries once, else signs in again. The
reference CLI (`mcpgw-cli`) implements all of this and checks `state` and the
RFC 9207 `iss` redirect parameter (a MUST since 2026-07-28). It sends
`application_type: native` when it registers with DCR (SEP-837), and keys
its stored credentials to the issuer that granted them: it refuses to refresh
them against a different authorization server and asks the user to sign in
again (SEP-2352). It connects with the SDK's `Client` in
`auto` mode (`server/discover` first, then `initialize`), so one client works
with every revision the gateway relays.

### 4.4 Token relay (confidential org apps)

```
client ──POST /api/client/servers/{id}/oauth/token {code, code_verifier, redirect_uri?}──▶ gateway
gateway: JWT + grant; method must be oauth_org_app/confidential (else 400 relay_not_applicable)
         code_verifier 43..128 chars; redirect_uri, if sent, must equal the configured one
         discovery (cached) → PKCE S256 check → pin check (refuse on mismatch)
         form: grant_type, code, code_verifier, redirect_uri (configured), client_id, resource
         client auth: entry/admin `token_endpoint_auth_method`, else client_secret_post when the AS
           lists it (or lists nothing), else client_secret_basic
gateway ──POST token_endpoint (network policy, no redirects)──▶ provider
gateway ──▶ client: provider status + body unchanged, Cache-Control: no-store
```

`/oauth/refresh` is the same with `grant_type=refresh_token`. Nothing is
stored, and token bodies are never logged. The relay adds only what the
client cannot hold, which is the secret.

### 4.5 Sign-in host pin

The pin is the host of the authorization endpoint. A catalog server takes it
from `recipe.sign_in_host` (placeholders filled; `null` keeps it pending
forever). A manual server takes it from Detect when the admin creates it, or
from an admin's `POST /api/admin/servers/{id}/sign-in/confirm`. **Discovery
never sets a pin**: there is no trust on first use. It records only
`sign_in_last_seen`, which the console offers for confirmation. Detect and
the server view flag a sign-in host whose registrable domain differs from the
MCP server's (`sign_in_warning`, `sign_in.differs_from_mcp_host`). Every
connection-info answer and token relay compares the pin with the current
discovery result:

| Result | Action | Reported status |
|---|---|---|
| same host | proceed | `ok` |
| other host, same registrable domain | proceed, record `sign_in_last_seen` | `ok_same_domain` |
| other registrable domain | refuse (403 `sign_in_host_mismatch`) until an admin confirms the new host | `mismatch` |
| no pin | connection-info proceeds; the token relay refuses (403 `sign_in_host_unpinned`) | `pending`, never a pass |

"Registrable domain" uses the Public Suffix List (`publicsuffixlist`,
including private suffixes, so `a.github.io` and `b.github.io` differ). Two
exceptions (review W4): an IP literal is compared as an IP and is only ever
equal to itself; and on multi-tenant identity-provider domains (`okta.com`,
`auth0.com`, `microsoftonline.com`, `salesforce.com`, … in
`servers.MULTI_TENANT_DOMAINS`), tenants never count as "the same domain".
**The token relay is stricter still:** the token endpoint and issuer must be
exactly the pinned host, or a token host an admin confirmed
(`token_hosts` on confirm, e.g. `oauth2.googleapis.com` next to
`accounts.google.com`). A
mismatch stays a mismatch even if the host later changes back, until an admin
clears it with `POST /api/admin/servers/{id}/sign-in/confirm`.

### 4.6 Relay

```
client ──POST /mcp/{id}──▶ gateway
  1. JWT → principal (401 Bearer challenge with resource_metadata if missing)
  2. server granted to one of the user's groups? (else 404)
  3. upstream credential from the CredentialSource (client-held: X-Upstream-Authorization);
     required unless method = none → else 401 upstream_auth_required {reason: missing}
  4. Mcp-Session-Id → unseal → must match (server, user) → upstream session id (else 404)
  5. version checks (§6); allow-list on tools/call (refuse -32602 tool_not_allowed, audited `denied`)
  6. forward with an allow-list of headers: Accept, Content-Type, MCP-Protocol-Version,
     Mcp-Method, Mcp-Name, Mcp-Param-*, Last-Event-ID, the upstream session id, and the
     credential on the configured header. Authorization, Cookie and everything else are dropped.
  7. upstream 401/403 → 401 upstream_auth_required {reason: rejected | forbidden | insufficient_scope,
     upstream_status, upstream_challenge: {error, scope}}; 3xx → 502 (not followed)
  8. JSON or SSE answer: transform tools/list, initialize, server/discover answers; audit tools/call
     answers; seal any new upstream session id. Everything else passes byte-for-byte in meaning.
```

The `upstream_auth_required` 401 uses the challenge scheme
`X-Upstream-Authorization`, not `Bearer`. A spec-compliant client therefore
does not confuse it with a gateway sign-in challenge.

```json
{"error": {"code": "upstream_auth_required",
  "message": "Sign in to Linear (oauth_dcr) and send the credential in X-Upstream-Authorization.",
  "server": {"id": "…", "slug": "linear", "title": "Linear"},
  "auth": {"method": "oauth_dcr", "reason": "missing", "upstream_header": "Authorization",
           "connection_info_url": "https://gw/api/client/servers/…/connection-info"}}}
```

**Allow-list and `list_changed`.** `notifications/tools/list_changed` passes
through. When the client re-lists, a new tool is filtered out, because only
listed names are allowed. The gateway records every tool name it sees in
`known_tools`, so the admin sees the new tool and can allow it.

### 4.7 Update

```
feed poll stores entry v1.1.0 ──▶ servers with catalog_version 1.0.0 report update_available
admin ──GET /api/admin/servers/{id}/update──▶ diff of the applied catalog_document vs the current entry:
        title, description, url_template, url (resolved with the server's inputs), sign_in_host,
        inputs, auth_methods, scopes (unless the admin overrode them), the server's auth option,
        oauth endpoints, read_tools, tags.
        credential_affecting = url | auth method dropped/changed | scopes | sign_in_host | oauth endpoints
        → upgrade_note + "users will have to reconnect"
admin ──POST …/update/apply {inputs?, auth?}──▶ recompute url/pin from the new entry; keep grants,
        allow-list, org-app client_id/secret/redirect_uri and overridden scopes; reset the pin status
        to pending when the host changed. 422 if the server's method was removed and no `auth` given.
```

**The URL is fixed by the feed.** A catalog server's URL is the entry's
template filled with the inputs given at create time. No admin path changes it
afterwards: `PATCH` has no `url` or `inputs`, and apply accepts only the
inputs the new version *adds* (`new_inputs`). Any other key is refused with
422 `input_locked`. A wrong input value means deleting the server and
creating it again.

### 4.8 Editing a server (review 2026-12-11, C)

- **Concurrent edits.** Every server view carries an `etag` (also the `ETag`
  header): its `updated_at` in microseconds. All edits (PATCH, PUT grants and
  tools, apply, sign-in confirm, DELETE) need `If-Match`. Without it: **428**
  `precondition_required`. With an ETag that no longer matches: **412**
  `precondition_failed`, and nothing is written; the write itself re-checks
  `updated_at` in its `WHERE`, so two admins racing cannot both win. The
  review suggested 409; 412 is what RFC 9110 §13.1.1 requires for a failed
  If-Match, and 428 (RFC 6585) for a missing one, so clients and proxies
  handle them as preconditions. The console sends the ETag of the server it
  showed.
- **A switch to OAuth pins the sign-in host in the same request.** PATCH from a
  non-OAuth method to an OAuth one needs `sign_in_host` (from Detect) or
  `"detect": true`, which runs Detect on the server's URL now. Otherwise 422
  `sign_in_host_required`. A catalog server keeps the pin the feed gave it.
  `sign_in_host` is refused in any other PATCH; a pin changes through
  `/sign-in/confirm`.
- **A new client_id needs a new secret.** The stored secret is kept only when
  the method and `client_id` stay the same (PATCH and apply).
- **Sessions follow the configuration.** The sealed session id (§5) includes
  the server's credential binding, so after a change of URL, auth, scopes,
  OAuth endpoints or pin, an old session is unknown (404) and the client
  starts a new one, as with a stale credential.

### 4.9 What the gateway tells clients (review 2026-12-11, D)

- **`"forwarded": false`** marks every answer on `/mcp/{id}` that the gateway
  made without sending anything upstream: a refused tool, a missing or stale
  credential, an unknown session or server, a bad request, a body over the
  cap, the concurrency cap, a full upstream pool, an upstream connection that
  never opened. It is `error.forwarded` in gateway error bodies and
  `error.data.forwarded` in JSON-RPC errors. Gateway-made answers after the
  request went out (upstream 401/403, redirect, unreadable or oversized
  response, a read timeout) carry `"forwarded": true`; the client must treat
  those as uncertain. Answers relayed from the upstream carry no flag. The
  reference client (`client-ts/`) classifies outcomes with it.
- **`trusted_annotations`** (server setting, default false; migration 005) is
  in connection-info, the registry `server.json` `_meta` and the server view.
  It means the admin vouches for the server's tool annotations
  (`readOnlyHint`, `destructiveHint`, …). Without it, clients treat them as
  untrusted hints, as the MCP spec says annotations from untrusted servers are.

"Update available" means the entry's semver is newer than the server's
`catalog_version`, **or** the versions are equal and the content hash differs
(a curator forgot to bump). Nothing changes until apply.

## 5. Sessions across replicas

2025 revisions use `Mcp-Session-Id`: the upstream holds the session state,
and every later request must carry its id. The gateway is a pass-through for
that state, so the state can live in the id itself:

- When an upstream answers with `Mcp-Session-Id: U`, the gateway returns
  `Mcp-Session-Id: seal({srv: server_id, usr: user_id, bnd: credential_binding, sid: U})`. The seal is
  Fernet (AES-128-CBC + HMAC-SHA256) under `MCPGW_SESSION_KEY`, shared by all
  replicas (several keys are allowed, for rotation).
- On each request, any replica opens the seal, checks that the server and the
  user match the request and that the server's configuration has not changed
  since (`bnd`; else 404, so the client re-initializes), and
  forwards `U` upstream.
- The client's answers to server-to-client requests (elicitation, sampling,
  roots) are ordinary POSTs with the same session id. Any replica forwards
  them, and the upstream matches them to its pending request.
- GET streams and `Last-Event-ID` resumption are forwarded the same way;
  event ids are the upstream's own.
- 2026-07-28 requests are stateless (no session id), so any replica serves
  them as they are.

This needs no shared store and no sticky routing. The compose stack runs two
replicas behind round-robin nginx, and the tests run two gateway processes on
one session. The upstream id is encrypted, not just signed, because some
servers use bearer-like session ids.

Limits: the gateway cannot end a session itself (a client's DELETE is
forwarded). An upstream that keeps sessions in memory behind its own load
balancer needs its own affinity, which is outside the gateway.

### 5a. Input and output hygiene (review 2026-12-11, B-low)

- **JSON-RPC shape** is checked before any field is used: `id` must be a
  string, an integer or null (not a bool, object or array); `method` must be a
  string; `params` must be an object or array; the `name`/`uri` of
  `tools/call`, `prompts/get` and `resources/read` must be a string. Absurdly
  deep nesting is a parse error (400), not a 500. A batch with duplicate ids is
  refused (W10, W11).
- **Method names** must be ASCII: look-alikes such as U+2215 `∕`, `ſ`, `ı` or
  zero-width spaces are refused (400, `-32600`).
- **Auth errors** tell clients only "invalid or expired token" (or "missing
  bearer token"); the detail, which can name the JWKS host, goes to the logs
  (W12).
- **The issuer** in authorization-server metadata must equal the expected
  issuer exactly, without trailing-slash or case folding (W13, RFC 8414 §3.3).
- **`known_tools`** holds at most 500 names of up to 128 characters (W14).
- **Own endpoints:** the host and port of `MCPGW_PUBLIC_URL` and of the feed
  are refused as upstreams automatically, on top of `MCPGW_OWN_HOSTS` (W15).
  Matching by port as well keeps other services on the same address usable.
- **Cloud metadata:** `168.63.129.16` (Azure WireServer), `fec0::/10`, and
  the host names `metadata.google.internal`, `metadata.internal`,
  `metadata.goog`, `metadata.azure.com`, `instance-data` are refused (the host
  names come from ContextForge's `ssrf_blocked_hosts`).
- **Audit** writes go through a bounded queue (`MCPGW_AUDIT_QUEUE_SIZE`,
  10,000) drained by one background writer, so the relay never waits on
  Postgres. Overflow is dropped from Postgres, still logged to stdout, and
  counted. Rows older than `MCPGW_AUDIT_RETENTION_DAYS` (90; 0 keeps
  everything) are pruned hourly by one replica. `resources/read` and
  `prompts/get` are audited too (`method` column; `tool` holds the name or
  URI) (W17).
- **Images:** `docker build .` produces the production gateway with no mocks,
  no dev IdP and no dev feed key; `--target dev` adds them for compose. The
  console's production image has no `/dev-idp` route (W18), and nginx sets
  CSP (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options:
  DENY`, `nosniff` and `Referrer-Policy: no-referrer` (W19).
- **The CLI's credential file** is created 0600 (in a 0700 directory) before
  anything is written to it (W21).

### 5b. Limits per replica

- **Concurrency per (user, server):** at most
  `MCPGW_MAX_CONCURRENT_PER_USER_SERVER` (16) calls in flight on one replica,
  streams included. Past that the answer is 429 at once, with `Retry-After`
  and `"forwarded": false`. The count is per replica: with N replicas a user
  can hold up to N × 16, which bounds the damage without shared state.
- **A pool per upstream host:** each upstream origin has its own connection
  pool (`MCPGW_UPSTREAM_HOST_MAX_CONNECTIONS`, 50). A call that cannot get a
  connection within `MCPGW_UPSTREAM_POOL_TIMEOUT_SECONDS` (5 s) answers
  `503 upstream_busy`, and other upstreams are unaffected. ContextForge uses
  one shared pool (DESIGN §1b), which is the shape review W3 exhausted:
  105 held streams from one user starved every other upstream.
- **Inbound JWT:** `MCPGW_JWT_AUDIENCE` is required, and the gateway refuses
  to start without it (W1). The audience is always verified, and ID tokens
  (`nonce`, `at_hash`, `c_hash`, or `token_use: id`) are refused.

## 6. Protocol versions

Supported: 2025-03-26, 2025-06-18, 2025-11-25 (`initialize` handshake) and
2026-07-28 (stateless per-request envelope, `server/discover`). 2024-11-05
and its HTTP+SSE transport are out of scope, and `remotes[].type: "sse"` is
refused.

**Client ↔ gateway.**
- `initialize` with an offer outside the handshake set (2024-11-05 or a
  2026-style string) is forwarded as 2025-11-25, which is the counter-offer.
  The client decides whether it can use the answer.
- A 2026-07-28 request (header or `_meta` names the version, or the method is
  `server/discover`) naming a version the gateway does not know gets `-32022`
  with the gateway's versions.
- 2026-07-28 `tools/call` must have `Mcp-Name` equal to the body's `name`
  (else `-32020`), so the allow-list cannot be split from what the upstream
  executes.

**Gateway ↔ upstream.**
- `initialize` answers must name a handshake revision the gateway supports,
  otherwise the client gets a JSON-RPC error. An upstream on an older 2025
  revision is never refused for that reason.
- `server/discover` answers have `supportedVersions` narrowed to the
  gateway's. If the upstream does not answer it positively (HTTP 4xx, missing
  session, method not found), the client gets `-32022` with the handshake
  revisions, and a 2026-aware client then falls back to `initialize`. This is
  the "newest discovery mechanism fails, fall back to `initialize`" rule.
- The gateway's own probes (Detect, live tool lists) do the same: they try
  `server/discover` first, then `initialize`.

**2026-07-28 request headers** (Streamable HTTP, "Request Metadata" and
"Server Validation"). The gateway enforces policy on the body (the tool
allow-list), while the upstream or another intermediary may route on the
mirrored headers. So it validates them itself before forwarding: it checks
that `MCP-Protocol-Version` is present and equals `_meta`
`io.modelcontextprotocol/protocolVersion`, that `Mcp-Method` equals
`method`, and that `Mcp-Name` equals `params.name` / `params.uri` for
`tools/call`, `resources/read` and `prompts/get`. `Mcp-Name` is compared
after decoding the `=?base64?…?=` sentinel form, so an encoded name cannot
bypass the allow-list. Failures get 400 with `-32020` (HeaderMismatch).
Batches do not exist in 2026-07-28 and are refused.

**Era detection** (Versioning, "Backward Compatibility with
Initialization-Based Versions"; Streamable HTTP, "Backward Compatibility"). A
client falls back to `initialize` only when a 4xx body is *not* a recognised
modern error. A recognised `-32022` tells it to retry with a version from
`supported`. The gateway acts as a dual-era server in front of each upstream:
for a 2025-only upstream it answers `server/discover` with `-32022` and
`supported` = the 2025 revisions, which is the shape a dual-era server returns
(the spec's own example lists `2025-11-25` in `supported`). The client picks
2025-11-25 and uses `initialize`. The SDK client does this through the
gateway, as the tests show.

**Streams.** `subscriptions/listen` (which replaces the GET stream in
2026-07-28) is a POST with a long-lived SSE response, relayed like any other.
Request-scoped notifications stay on their request's stream. The gateway
sends `X-Accel-Buffering: no` on every SSE response, and passes standalone
keep-alive comment lines (`:\r\n`) on at once rather than waiting for an
event boundary. Closing a response stream is cancellation in 2026-07-28: when
the client goes away, the gateway closes the upstream stream. `Last-Event-ID`
is forwarded only for 2025 sessions; 2026-07-28 has no resumability.

**Removed in 2026-07-28** and therefore only relayed, never generated, for
2025 sessions: `Mcp-Session-Id`, the GET stream, server-to-client requests on
SSE (replaced by `InputRequiredResult`), `ping`, `logging/setLevel`. The
audit log records `input_required` for an interim MRTR result. The retry is a
new `tools/call` with its own audit row.

Tested against one mock per revision, a mock built on the official SDK, and
the SDK client through the gateway in both `legacy` and `auto` modes. In
`auto` mode against a 2025-only upstream, the SDK receives the gateway's
`-32022` and falls back to `initialize`, which is the real fallback path.

## 7. Network safety

| Where | What |
|---|---|
| save time (create, Detect) | scheme http(s), no userinfo, name not `localhost`/own host; every address the name resolves to is checked. A name that does not resolve **yet** is accepted, because the connect-time check is authoritative. |
| every request (`SafeTransport`) | the same check on each request's URL. This covers every redirect hop, because httpx sends each hop through the transport. |
| connect time (`_SafeBackend.connect_tcp`) | the backend resolves the name itself, checks **every** address, and connects to the checked address (TLS still uses the name). This closes DNS rebinding. |
| discovery | `resource_metadata`, each authorization server, AS metadata URLs, and the authorization, token and registration endpoints are checked before use, as well as by the transport. |
| relay | MCP redirects are not followed (502). |

Allowed: https to public addresses; http or https to RFC 1918, 100.64/10 and
fc00::/7. Refused: loopback and `localhost`, link-local (169.254.169.254),
unspecified, multicast, reserved/benchmark/documentation ranges, IPv4-mapped
forms of those, and `MCPGW_OWN_HOSTS` (names or CIDRs). Unix sockets and
non-http schemes are refused. `MCPGW_UNSAFE_ALLOW_LOOPBACK` exists only for
the test suite.

## 8. Gateway-held mode (design only)

**Why.** Standard third-party MCP clients send one `Authorization` header and
cannot hold a second credential. They can still use authenticated upstreams
if the gateway holds each user's upstream token.

**Seam.** The relay gets its upstream credential from a `CredentialSource`
(`upstream/credentials.py`). Client-held mode is `ClientHeldCredentials`.
Gateway-held mode is a second implementation; the relay, the allow-list,
audit and sessions do not change.

**Storage.** A new table `upstream_tokens (server_id, user_id, access_token_enc,
refresh_token_enc, expires_at, scope, client_id, updated_at, PRIMARY KEY
(server_id, user_id))`. Token columns are encrypted with a dedicated key
(envelope encryption with a KMS in production). A row is deleted when the
server or its auth method changes, or when a credential-affecting update is
applied.

**Flow.**
1. The client calls `/mcp/{id}` with only `Authorization: Bearer <gateway
   JWT>`. With no stored token, the gateway answers 401 with a
   *gateway-hosted* sign-in URL. For a spec MCP client this can be a URL-mode
   elicitation (2025-11-25 and later) on the first request.
2. The user opens `/connect/{id}` in a browser. The gateway runs the
   authorization-code + PKCE flow as the OAuth client, with its own redirect
   URI, `state` bound to the user's JWT `sub`, the `resource` parameter, the
   pin and the S256 checks.
3. The callback exchanges the code (adding the secret for confidential apps)
   and stores the tokens.
4. Later requests: the gateway looks up `(server, user)`, refreshes under a
   per-row advisory lock when the token is near expiry, and sends it upstream.
   An upstream 401 triggers one refresh and retry, then 401 with the sign-in
   URL.
5. API keys: a gateway-hosted form stores the user's key in the same table.

**Switching modes.** A per-server `credential_mode: client_held |
gateway_held` column. Client-held stays the default. Switching to gateway-held
keeps working for clients that still send `X-Upstream-Authorization` (it takes
precedence, so desktop clients are unaffected). Switching back deletes the
stored tokens. Connection-info reports the mode, so clients know which flow
applies.

**One-header clients.** In gateway-held mode the client's `Authorization`
is the gateway JWT. The gateway publishes its protected-resource metadata
(already served), so a spec client can sign in to the gateway's issuer and
then use every granted server with no further client-side work.

**Costs.** The gateway becomes a token store (encryption, rotation, breach
impact, user offboarding: delete rows on deprovisioning), and refresh needs
coordination across replicas, which the advisory lock provides.

## 9. Schema changes from §3

| Change | Reason |
|---|---|
| `OAuthOrgApp.token_endpoint_auth_method` (optional: `client_secret_post` or `client_secret_basic`) | Slack accepts only `client_secret_post`; GitHub accepts both. Null picks from AS metadata (post preferred). |
| `remotes[0].headers` must be absent | Static headers would be shared credentials or config the gateway cannot attribute to a user; credentials are per user. |
| `remotes[0].variables.*.isSecret: true` is refused | A secret variable is a shared credential (the docker/mcp-gateway mapper turns these into secrets; here they are out of scope). |
| `remotes[0].url` may be `http://` | Only for internal servers; the network policy allows plain http to private addresses only. Same for the `oauth` block. |
| `ApiKey.fields`: 1 field unless `scheme: "Basic"`, which needs exactly 2; at least one `secret`; `header` must not be one the gateway owns (`Mcp-*`, `Content-Type`, `Cookie`, …) | Makes the "client builds the value" rule unambiguous and stops a recipe from overriding protocol headers. |
| `KeyField.key` matches `^[a-z0-9_]{1,32}$` | Keys appear in UI forms and value templates. |
| `InputExtra.pattern` must be anchored `^…$` | The brief says anchored; enforced. |
| Every choice of a variable must `sets` the same keys | Otherwise a derived placeholder (e.g. `{sign_in_host}`) could be undefined for some choice. |
| A choice may not `sets` a key that is also a variable | Two sources for one placeholder. |
| `version` must be semver | The brief says semver; enforced so "update available" can compare. |
| Input values may not contain `{ } ? # @ \` whitespace or `..` | Template injection and path traversal through inputs (e.g. GitHub's `toolset`). |
| Entries are keyed by `recipe.id`; a duplicate id in one catalog version is skipped | `id` is the stable link from servers. |

The schema URL stays `2025-12-11`, which was the newest dated `server.json`
schema in `modelcontextprotocol/registry` at the spike.

## 10. Decisions where the brief left room

- **Gateway endpoint per server:** `/mcp/{server_id}` (UUID, stable across
  renames). The registry name is `<MCPGW_REGISTRY_NAMESPACE>/<slug>`, and the
  registry exposes one version per server.
- **DCR is deprecated** in 2026-07-28 in favour of CIMD. It stays in the
  dropdown, because three of the five fixtures (Datadog, Linear, Atlassian)
  offer only DCR among OAuth methods. Detect marks it deprecated, and the
  suggestion order already prefers CIMD.
- **The token relay needs an admin-set sign-in host** (a tightening of the
  brief, which says "no pin yet: proceed"). Connection-info still follows the
  brief and answers with status `pending`. But the relay sends the org's
  client secret only when a pin exists, and only an admin sets one (Detect at
  create, or confirm). The secret goes only to a token endpoint and issuer
  that pass the pin check (403 `sign_in_host_unpinned` /
  `token_endpoint_mismatch`). *Corrected 2026-12-11:* until then a manual
  server pinned itself on the first discovery, so the second relay call
  trusted whatever host it had seen first (review W2). Otherwise hostile metadata could keep the real
  authorization host and point `token_endpoint` at itself to collect the
  secret. Revert in `oauth.py` if the brief's wording must hold literally;
  see open question 5.
- **Admins are users too:** admin rights do not grant access to servers;
  only group grants do.
- **Not-granted servers answer 404**, not 403, so server ids cannot be probed.
- **Batches (2025-03-26 only):** a batch containing a disallowed call is
  refused whole, with an error per request id. Splitting it would reorder the
  client's messages.
- **Scopes:** non-empty means exactly these. Empty means the server's
  `scopes_supported` (resource metadata first, then AS metadata). An admin
  edit sets `scopes_overridden`, which later catalog updates respect.
- **Redirect URI rules for org apps:** https anywhere; http only on loopback;
  or a reverse-DNS private-use scheme (RFC 8252). Stored exactly as typed.
- **The CIMD document** is one per deployment, at
  `<public_url>/oauth/client-metadata.json`, with `redirect_uris` from
  `MCPGW_CIMD_REDIRECT_URIS`. `public_url` must be https in production.
- **Audit outcomes:** `ok`, `tool_error`, `input_required`, `error`,
  `denied`, `upstream_auth_required`, `upstream_unreachable`, `no_response`,
  `cancelled`.
- **Live tool list for an authenticated server:** the admin sends their own
  upstream credential for that one request. The gateway holds none.
- **Save-time DNS:** a name that does not resolve yet is accepted (split
  horizons, servers not yet up), because the connect-time check is
  authoritative.

## 10a. Tested against real servers

Beyond the mocks, `pytest -m real` runs the gateway in front of two
open-source MCP servers, built from pinned commits
(`scripts/real-upstreams.sh`): the reference "everything" server from
`modelcontextprotocol/servers` (TypeScript SDK v2, dual-era) and the
`simple-auth` example from `modelcontextprotocol/python-sdk` (OAuth
authorization server plus protected MCP server). What they showed:

- Detect against the dual-era server picks 2026-07-28, while 2025 clients
  still get a stateful session through the gateway at 2025-03-26, 2025-06-18
  and 2025-11-25. The sealed session id works across replicas with a real
  upstream session.
- The tool filter keeps the required `ttlMs` / `cacheScope` on 2026-07-28 list
  results.
- The real authorization server's issuer has a trailing slash
  (`http://localhost:9310/`). Discovery tolerates it.
- Its `token_endpoint_auth_methods_supported` lacks `none`, so Detect offers
  org apps as confidential only, and does not offer CIMD (unsupported). Both
  are correct.
- It signs users in with an HTML form. The reference CLI's `--headless` mode
  (dev and test only) submits simple pre-filled forms, and otherwise the CLI
  opens a browser.
- It issues no refresh tokens. The CLI says "sign in again", and the
  refresh relay returns the provider's `invalid_grant` unchanged.
- With `--oauth-strict`, the server checks the RFC 8707 audience: sign-in
  through the gateway works because connection-info hands out the `resource`
  from the server's protected-resource metadata.

## 10b. Checked against the Greenlight MCP design review

A design review of another MCP gateway in the same programme (Greenlight
`dev`, 2026-11-25) listed findings M1–M34. Each was checked against this
gateway.

**Fixed here** (tests in `tests/test_hardening.py`, `tests/test_auth.py`,
`tests/test_netsafe.py`):

| Review | Same class of issue here | Fix |
|---|---|---|
| M5 sign-in steering | `discover_oauth` took the protected-resource `resource` as published | `resource` must have the MCP URL's origin and a path that is a segment prefix of it (RFC 9728 §3.3, §7.3); otherwise discovery fails |
| M15 issuer match | AS metadata without `issuer` was accepted | `issuer` must be present and equal the issuer it was fetched for |
| M6 secret to any token endpoint | the relay posted the org secret to the discovered `token_endpoint` | token endpoint and issuer must share the pinned registrable domain; no pin means no secret (§10) |
| M21 config change keeps tokens flowing | a client-held token was forwarded to whatever `url` the server had now | `credential_binding`: a fingerprint of URL, auth method and config, scopes, client id, OAuth endpoints and pin. Clients echo it in `X-Upstream-Credential-Binding`. A mismatch is 401 `upstream_auth_required` with reason `stale`, and nothing is forwarded |
| M24 gzip bomb, unbounded streams | relay and discovery let httpx inflate whole chunks | `limits.py` reads raw bytes and inflates at most 64 KiB per step: 16 MiB per JSON body or SSE event (comment lines included), 64 MiB in total per SSE response (except `subscriptions/listen` and the 2025 GET stream, bounded per event only), 1 MiB per metadata document or token response. Upstreams are asked for `identity` encoding, and unknown encodings are refused. DELETE takes the same path. Inbound bodies: one middleware stops reading at 1 MiB (8 MiB on `/mcp/`) and answers 413. *Corrected 2026-12-11: until then DELETE was read unbounded (W5), SSE comment lines inside an event were not counted and no stream had a total cap (W8), and inbound bodies were read whole before the size check, with no cap on the token relay (W9)* |
| M26 queued call runs after the client left | the relay kept waiting for a pooled connection | the relay watches for client disconnect while waiting; a queued request is never sent (audit `cancelled`, 499) |
| M27 cancel not propagated | same, while waiting for upstream headers or a JSON body | the upstream request is closed, which is cancellation in 2026-07-28 |
| R7-F8 broken stream ends cleanly | the relay ended the client's SSE response normally | it aborts the client's stream so the client sees the break and re-issues |
| M33 silent downgrade | an upstream `-32020`/`-32021` on `server/discover` became "use 2025" | modern errors pass through; the gateway's own probe reports them instead of falling back |
| R5-T5 case variants | `Tools/Call` reached the upstream unchecked | core method names in another case, or with whitespace or control characters, are refused (400, `-32600`) |
| M8 private ranges | AWS (`fd00:ec2::254`) and GCP (`fd20:ce::254`) IPv6 metadata and Alibaba's `100.100.100.200` sat in allowed private ranges | explicitly refused |
| M9 no egress backstop | no NetworkPolicy shipped | `deploy/k8s/networkpolicy.yaml`; the ConfigMap's `MCPGW_OWN_HOSTS` carries the cluster CIDRs |
| M18 credentials not per person | the CLI store was keyed by server only | keyed by gateway user, gateway URL and server |
| R3-C7 upstream text relayed | the challenge's `scope` and `error` were echoed as is | well-formed tokens only, at most 512 characters |
| audit gaps | admin changes were not logged | `admin_actions` table in Postgres (and a log line): actor, action, before/after of non-secret fields, secrets only as "set/changed" (§3, §4.8) |
| `X-Forwarded-*` | uvicorn trusted them from anyone | only from `FORWARDED_ALLOW_IPS` (default loopback) |

**Already handled by this design:**

- **M4 token passthrough.** The client's upstream token is obtained for the
  *upstream's* resource (connection-info hands out the resource from the
  upstream's own metadata, now validated). The gateway's JWT is a separate
  credential and is never forwarded (tested). This is the "transparent relay"
  option the review recommends.
- **M3 access control.** Every MCP request needs the JWT and a group grant;
  there are no other key kinds.
- **M7/M16 unauthenticated OAuth endpoints.** Connection-info and the relay
  need the JWT and a grant on every call. The discovery cache never skips
  either check. The PKCE verifier stays with the client, so a leaked code
  cannot be redeemed through the gateway.
- **M22 DNS rebinding.** Connect-time resolution pins the judged address.
- **M25 well-known.** The protected-resource documents make no outbound calls,
  reveal no server data and use the configured `public_url`.
- **R5-T6 legacy sessions.** Sealed session ids are bound to user and server.
- **M20 alias reuse.** Grants live on the server row (by id), and clients key
  credentials by server id.
- **M1/M2 annotations, duplicates.** The allow-list is by name and set by an
  admin; server-supplied hints are never trusted.
- **Body/header confusion.** The relay forwards its own re-serialisation of
  the JSON it judged, so duplicate JSON keys cannot make the upstream see
  something else. Repeated protocol or credential headers (`Mcp-Name`,
  `Mcp-Method`, `MCP-Protocol-Version`, `Mcp-Session-Id`, `Last-Event-ID`,
  `X-Upstream-Authorization`, `X-Upstream-Credential-Binding`,
  `Content-Type`) are refused with 400 / `-32020`. A `tools/call` sent as a
  notification is refused with `-32600`, because the allow-list and audit key
  on request ids. *Corrected 2026-12-11: until then the header check read the
  first `Mcp-Name` while the forwarder sent the last, so an upstream could
  receive a tool the gateway never checked (W6); and a notification-form
  `tools/call` skipped the allow-list (W7).*
- **M29/M30 deleting logins on a 400.** The CLI never deletes a credential;
  it asks the user to sign in again.

**Not applicable:** client-sidecar policy, idempotency and approval items
(M10–M14, M28, M31, M32, M34), and the backend-specific M19 and M23.

## 11. Known limits

- **Era caching per origin.** The spec says clients SHOULD cache a server's
  era per HTTP origin. Every gateway endpoint shares one origin, but the
  upstreams behind them can be in different eras. A client that caches "this
  origin is 2025-only" after talking to one endpoint could then fail on an
  endpoint whose upstream speaks only 2026-07-28. Clients built for this
  gateway should cache the era per endpoint URL. See open question 4.
- **No cross-era translation.** A client that speaks only 2025 revisions
  cannot use an upstream that speaks only 2026-07-28, and the reverse holds
  too. The client gets a clear version error. See open question 1.
- **Outbound proxy weakens the connect-time check.** With
  `MCPGW_OUTBOUND_PROXY`, the TCP connect goes to the proxy, so only the
  pre-request DNS check applies, and DNS rebinding is open again. Enforce
  egress at the proxy in that setup.
- **Feed freeze.** The index has no expiry, so a host that keeps serving an
  old index is not detected beyond `last_success_at` (see FEED_FORMAT.md).
- **Session ids are not revocable.** A sealed session id is valid as long as
  the upstream session lives and the key is configured. Rotating
  `MCPGW_SESSION_KEY` ends all sessions.
- **The discovery cache is per replica** (60 s). A pin change can take that
  long to take effect on every replica.
- **`known_tools` grows** with every tool name an upstream ever reports. It
  is informational.
- **Registrable domain** comes from the Public Suffix List snapshot that ships
  with the `publicsuffixlist` package, so updates need a package upgrade.
- **The mock OAuth server accepts `http://` CIMD URLs** (dev only). Real
  authorization servers will require https.
- **No rate limits, health checks or OpenTelemetry** (out of scope).

## 12. Open questions

1. **Cross-era bridging.** Should the gateway translate a 2025 session to a
   2026-07-28-only upstream (and the reverse)? Options: (a) no, as built:
   report version errors; (b) translate legacy → modern only, by answering
   `initialize` itself, wrapping each request in the per-request envelope, and
   turning `InputRequiredResult` into server-to-client elicitation on the
   session's stream (this needs per-session state, so Redis or sticky
   routing); (c) wait for vendors, since current SDKs serve both eras.
   Recommendation: (a) until a real upstream is modern-only.
2. **Feed expiry.** Add `expires_at` to `index.json` and stop serving catalog
   *updates* (but keep servers working) after it passes? This needs a
   publishing cadence commitment from the central team.
3. **Revoking user sessions on group removal.** Grants are checked on every
   request from the JWT, so removal takes effect when the JWT expires. Is the
   issuer's token lifetime short enough, or do we need introspection?
4. **One origin, many eras.** Clients SHOULD cache a server's era per HTTP
   origin, but all gateway endpoints share one origin. Options: (a) document
   that Greenlight's client caches per endpoint URL (no cost, but third-party
   clients may still cache per origin); (b) give each server its own host
   name (`<slug>.mcp-gateway.example.com`), which needs wildcard DNS and TLS;
   (c) make every endpoint look dual-era by translating (open question 1).
   Recommendation: (a) now, (b) if third-party clients matter.
5. **Relay without a pin.** The brief says an unpinned server proceeds with
   status `pending`. The relay now refuses to send an org secret until a pin
   exists (§10). Keep this tightening, or follow the brief literally?
6. **Audit retention.** How long should audit rows be kept, and should they be
   exported? Nothing prunes them today.
