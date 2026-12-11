# MCP Gateway

A minimal MCP gateway with a curated marketplace registry for remote MCP
servers. A central team publishes a signed catalog. Each deployment pulls it,
admins add servers (from the catalog or by URL) and grant them to groups, and
users' clients connect through one gateway endpoint per server. **The client
holds the user's upstream credential**, and the gateway relays MCP traffic.

- Python 3.12+ (FastAPI, asyncpg, the official MCP SDK), Postgres, no Redis
- MCP 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28, streamable HTTP only
- Console page: React 19, Vite, TypeScript, Tailwind CSS 4, TanStack Query

Docs: [DESIGN.md](DESIGN.md) (architecture, flows, decisions, limits, open
questions) · [openapi.yaml](openapi.yaml) (API contract) ·
[FEED_FORMAT.md](FEED_FORMAT.md) (signed catalog feed).

## Run the whole stack

```bash
docker compose up --build
```

This starts Postgres, two gateway replicas, the console (http://localhost:8080),
a mock OAuth server (http://localhost:9000), mock upstream MCP servers (one
per spec revision, plus OAuth, API-key and SDK variants) and a signed dev
feed. The feed holds the five fixtures from `fixtures/catalog/` plus entries
for the mocks.

1. Open http://localhost:8080 and press **Sign in**. The dev issuer gives you
   a JWT for `admin` in `mcp-admins,eng`.
2. **Marketplace**: pick *Mock OAuth server*, choose an auth method, grant
   `eng`, and press **Add server**. On the server page, press **Fetch live
   tools** (no-auth servers) or rely on the tools users list, then allow some
   tools.
3. **Add manually**: type `http://mock-upstreams:9100/oauth/v2025-11-25/mcp`
   and press **Detect**.

Use the reference CLI as user `alice` (group `eng`), inside the compose
network:

```bash
docker compose run --rm cli servers
docker compose run --rm cli info mock-oauth
docker compose run --rm cli login mock-oauth --headless      # DCR / CIMD / org app; --field token=... for API keys
docker compose run --rm cli call mock-oauth echo '{"message":"hi"}'
docker compose run --rm cli call mock-oauth elicit --elicit-answer '{"name":"Ada"}'
docker compose run --rm cli refresh mock-oauth
```

`--headless` follows the mock's auto-approving authorize redirect. Against a
real provider, leave it off: the CLI opens a browser and listens on the
loopback redirect URI.

For a confidential org app, create the server with client id `org-app`,
secret `org-secret` and redirect URI `http://127.0.0.1:8765/callback`. The
mock OAuth server has that client registered, and the CLI then exchanges and
refreshes through the gateway's token relay.

## Develop and test

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest                 # about 170 tests; needs PostgreSQL 16 binaries or MCPGW_TEST_DATABASE_URL
.venv/bin/pytest -m smoke        # one public no-auth MCP server (MCPGW_SMOKE_URL), needs internet
scripts/real-upstreams.sh && .venv/bin/pytest -m real   # real open-source MCP servers behind the gateway
cd ui && npm ci && npm run dev   # console on :5173, proxied to a gateway on :8080 (MCPGW_URL)
```

The tests start a throwaway Postgres cluster (or use
`MCPGW_TEST_DATABASE_URL`), the mock OAuth server, the mock upstreams and
gateways on real sockets. They cover every auth method; the inbound
`Authorization` never reaching an upstream; the sign-in pin outcomes; SSRF
refusals (save time, DNS rebinding at connect, redirects, URLs in metadata);
tool allow-list filtering; feed signature, key, hash and rollback failures
keeping the last good catalog; update-available, diff and apply; detach;
version negotiation against each mock revision; and sessions across two
gateway replicas.

`pytest -m real` puts the gateway in front of real open-source MCP servers,
built from pinned commits by `scripts/real-upstreams.sh` (needs git, Node 20+
and Python 3.11+):

- the reference **"everything" server** (`modelcontextprotocol/servers`,
  TypeScript SDK v2, dual-era): 2025 sessions and 2026-07-28 requests, older
  handshake revisions, progress, a real elicitation through the SDK client,
  and one session across two replicas;
- the Python SDK's **`simple-auth`** example (a separate OAuth authorization
  server and an RFC 9728 protected MCP server with strict RFC 8707 resource
  checks): Detect, DCR sign-in and tool calls, a confidential org app through
  the token relay, and a rejected token surfacing as `upstream_auth_required`.

These stand in for the live smoke test when the public host is unreachable.

## Configure

Settings are read from `MCPGW_*` environment variables (`src/mcpgw/config.py`).
The essentials:

| Variable | Meaning |
|---|---|
| `MCPGW_DATABASE_URL` | Postgres DSN. Migrations run on start. |
| `MCPGW_PUBLIC_URL` | The URL clients use; https in production. The CIMD URL is derived from it. |
| `MCPGW_SECRET_KEY`, `MCPGW_SESSION_KEY` | Fernet keys (`python -m mcpgw.crypto`), the same on every replica; comma-separate to rotate. |
| `MCPGW_JWT_ISSUER`, `MCPGW_JWT_AUDIENCE` (required), `MCPGW_JWT_USER_CLAIM`, `MCPGW_JWT_GROUPS_CLAIM`, `MCPGW_JWT_ADMIN_GROUP` | Inbound JWT validation and claim mapping. The gateway refuses to start without an audience, and refuses ID tokens. |
| `MCPGW_FEED_URL`, `MCPGW_FEED_PUBLIC_KEYS`, `MCPGW_FEED_POLL_SECONDS` | The signed catalog feed. |
| `MCPGW_CIMD_REDIRECT_URIS` | `redirect_uris` in the gateway's Client ID Metadata Document. |
| `MCPGW_OWN_HOSTS` | Names or CIDRs of the gateway's own services, never allowed as upstreams. |
| `MCPGW_OUTBOUND_PROXY` | Optional egress proxy (see DESIGN.md §11 for what that changes). |
| `MCPGW_AUDIT_LOG_ARGUMENTS` | `true` stores tool arguments in the audit log (off by default). |

Kubernetes manifests are in `deploy/k8s/` (`kubectl apply -k deploy/k8s`
after creating the Secret from `secret.example.yaml`).

## Layout

```
src/mcpgw/          the gateway (see DESIGN.md §2 for the module map)
src/mcpgw_cli/      reference CLI for the client-held flow
client-ts/          TypeScript reference client library + harness (official MCP SDK); see client-ts/README.md
src/mcpgw_mocks/    mock OAuth server, mock upstreams, test-feed writer (dev and tests only)
ui/                 the MCP Servers console page
fixtures/catalog/   the five catalog fixtures
deploy/             dev feed entries and keys (dev only), Kubernetes manifests
tests/              pytest suite
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
