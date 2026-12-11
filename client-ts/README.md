# client-ts: TypeScript reference desktop client library

A library a desktop MCP host can use to reach servers through the gateway
with client-held credentials, plus a test harness that runs it against the
real gateway and mocks. No LLM is involved anywhere. The Python reference CLI
(`src/mcpgw_cli/`) stays as it is.

MCP itself goes through the official TypeScript SDK, v2 (`Client`,
`StreamableHTTPClientTransport`, `listTools`, version negotiation, MRTR).
The v2 SDK is published as `@modelcontextprotocol/client` (pinned to 2.4.0).
The `@modelcontextprotocol/sdk` package on npm is the v1 line (latest 1.32.2),
which has no 2026-07-28 support (`server/discover`, `input_required`, `ttlMs`,
`x-mcp-header`).

## Run the tests

```bash
cd client-ts
PATH=/opt/node22/bin:$PATH npm install
PATH=/opt/node22/bin:$PATH npm test          # vitest: 63 tests
PATH=/opt/node22/bin:$PATH npx tsc --noEmit  # type check
```

Prerequisites: the repo's Python environment (`../.venv`, `pip install -e '.[dev]'`)
and PostgreSQL 16 binaries in `/usr/lib/postgresql/16/bin`, or
`MCPGW_TEST_DATABASE_URL`, the same as the pytest suite. `MCPGW_PYTHON`
overrides the interpreter. `HARNESS_VERBOSE=1` shows the servers' logs.

`test/harness/global-setup.ts` starts `test/harness/launch.py` once per run.
The launcher reuses `tests/conftest.py` (`ServerThread`, `gateway_settings`,
`run_gateway`) and starts a throwaway Postgres, the repo's mock OAuth server
and mock upstreams, one gateway, and `test/harness/xmock.py`. That extra mock
lives only in client-ts. It provides an OAuth AS with switchable behaviour
(iss modes, the iss-support flag, token errors, redirects, a lost refresh
response, strict rotation) and an MCP upstream (2025-11-25, 2026-07-28, or
dual-era with modern support switchable). The upstream logs request bodies,
cancellations and closed streams. Every MCP request in the tests goes through
the gateway. The test files run one at a time because the mock switches are
global.

## Using it

```ts
import { CredentialManager, CredentialStore, GatewayApi, ServerConnection, fileKeyProvider, consoleLogger } from './src/index.ts';

const gateway = new GatewayApi('https://gw.example.com', () => currentGatewayJwt());
const store = new CredentialStore(dataDir, keychainKeyProvider /* or fileKeyProvider(dir) */);
const credentials = new CredentialManager({ store, gateway, log: consoleLogger, openBrowser: (url) => shell.openExternal(url) });
const conn = new ServerConnection({ gateway, serverId, credentials, log: consoleLogger, onElicit: askTheUser });

const { tools } = await conn.listTools();            // intake: qualified names, hints, caps
const call = conn.call(tools[0].qualifiedName, args); // queued; call.stop() is the Stop button
const outcome = await call.outcome;                  // completed | error | refused | uncertain | not_completed
if (outcome.kind === 'uncertain') { /* show outcome.advice; conn.retry(call) only if the user agrees */ }
await credentials.signOut();                          // wipes this user's store
```

| Module | What it does |
|---|---|
| `gateway.ts` | connection-info (its `mcp_url` must be on the gateway's origin), the registry listing |
| `oauth.ts` | sign-in: PKCE S256, 127.0.0.1 loopback listener, state, RFC 9207 iss; token requests without redirects; DCR, CIMD, org app (relay) |
| `credentials.ts` | proactive and reactive refresh (coalesced), fatal vs transient errors, rotation, lost responses, step-up scope, sign-out |
| `store.ts` | AES-256-GCM file per user, 0600 / 0700, keyed by (gateway URL, server id) |
| `connection.ts` | SDK client and transport, auth headers and recovery, era cache, queue and Stop, tasks, MRTR, outcomes |
| `tools.ts` | tool intake |
| `outcome.ts`, `untrusted.ts`, `urls.ts`, `era.ts` | classification, untrusted text, endpoint checks, era verdicts |

## Requirement → test

Files are under `test/`. Each row names the `describe` › `it` that covers it.

| Requirement | Test |
|---|---|
| Start from connection-info; PKCE S256; loopback redirect on 127.0.0.1; state | `signin` › *signs in with DCR at the client-ts AS…*, *…at the repo mock AS*, *…confidential org app on its fixed loopback redirect…*, *refuses a redirect whose state does not match* |
| RFC 9207: refuse a mismatched iss | `signin` › *refuses an iss that is not the issuer* |
| RFC 9207: refuse a missing iss when the AS advertises support | `signin` › *refuses a missing iss when the AS advertises…* (and *accepts a missing iss when the AS does not…*) |
| Endpoints: https only (http only to loopback), no userinfo | `signin` › *accepts https and loopback http only, never userinfo*, *refuses a plain-http token endpoint the gateway passed on…* |
| No redirect following on token requests | `signin` › *does not follow a redirect from the token endpoint* |
| Store per (user, gateway URL, server id), encrypted, 0600, never shared, sign-out wipes that user | `signin` › *the credential store › is per user, encrypted, created 0600…* |
| credential_binding kept and always sent with the credential (JWT in Authorization) | `signin` › *is sent with every credential, alongside the gateway JWT* |
| Never send a credential without its binding | `signin` › *never sends a credential that has no binding* |
| 401 stale: discard and sign in again | `signin` › *on 401 stale, discards the credential and signs in again* |
| Proactive refresh before expiry | `refresh` › *refreshes proactively before expiry…* |
| Refresh once after 401 rejected | `refresh` › *refreshes once after a 401 "rejected"…*, *does not loop when the refreshed token is rejected too* |
| Coalesce concurrent refreshes | `refresh` › *coalesces concurrent refreshes into one request* |
| Delete only on invalid_grant / invalid_client / unauthorized_client | `refresh` › *deletes the credential on …* (×3), *keeps the credential on server_error / temporarily_unavailable*, *…when the token endpoint cannot be reached* |
| Rotated refresh tokens saved before use | `refresh` › *saves a rotated refresh token before using the new access token* |
| Lost refresh response: keep the old set, "may need to sign in again" | `refresh` › *keeps the old set and says "may need to sign in again"…* |
| Step-up: challenge scope plus current scopes | `refresh` › *steps up on insufficient_scope…* |
| Era cached per endpoint URL | `protocol` › *caches the modern / legacy era per endpoint URL…* |
| Re-probe on -32022; downgrade logged loudly | `protocol` › *re-probes on -32022 and logs the downgrade loudly* |
| Re-probe after a 404 on a legacy session | `protocol` › *re-probes after a 404 on a legacy session* |
| -32020 / -32021 never mean "legacy" | `protocol` › *never treats -32020 / -32021 as "legacy"* |
| Honest capabilities | `protocol` › *declares nothing it does not implement* (2025 initialize, 2026 `_meta`) |
| input_required answered by the harness, or "not completed"; no automatic loop | `protocol` › *answers through the harness on 2026-07-28 (MRTR)*, *ends as not completed without an answer…*, *answers server-sent elicitation on 2025 sessions* |
| Long calls: no fixed ceiling, deadline moves with progress | `protocol` › *keeps a call alive while progress arrives, and times out a silent one* (both eras) |
| Tasks where offered | `protocol` › *uses tasks where the server offers them (2025-11-25 tasks)* (and Stop sends `tasks/cancel`) |
| Stop closes the stream (2026-07-28), upstream sees it | `cancel` › *closes the stream on 2026-07-28…* |
| Stop sends notifications/cancelled (2025), upstream sees it | `cancel` › *sends notifications/cancelled on 2025 revisions…* |
| A call queued before Stop is never sent | `cancel` › *never sends a call that was still queued* |
| SDK listTools: pagination, x-mcp-header exclusion | `tools` › *uses the SDK's listTools across pages* (both eras), *excludes tools with an invalid x-mcp-header* |
| ttlMs / cacheScope honoured | `tools` › *honours ttlMs and cacheScope* |
| Unique names: identical duplicates collapse, conflicts dropped | `tools` › *collapses identical duplicates, drops conflicts…* |
| Qualified `<server>__<tool>` + stable hash, never a built-in name | `tools` › *builds stable qualified names that never collide with built-ins* |
| Hints untrusted unless `trusted_annotations` | `tools` › *treats hint annotations as untrusted unless the gateway says otherwise* (it skips the gateway half, with a message, on a gateway without the field) |
| Caps on description and schema; invalid definitions dropped; tool text untrusted | `tools` › *collapses identical duplicates, drops conflicts, caps and cleans text…*, *drops malformed definitions the SDK refuses…* |
| Output-schema drift logged, never fatal | `tools` › *logs output-schema drift and never fails a call that ran* |
| Refused: `"forwarded": false` | `outcomes` › *a gateway refusal with "forwarded": false (429…)*, *a gateway refusal in a JSON-RPC error (tool not on the allow-list)* |
| Refused: connection never opened | `outcomes` › *a connection that never opened* |
| Uncertain: timeouts, broken streams, 5xx, 408, after forwarding | `outcomes` › *timeouts, broken streams, 5xx and 408* (both eras), `refresh` › *does not loop…* (upstream 401 after forwarding) |
| Uncertain: 499 | `outcomes` › *classifies 499, 5xx, 408…* (unit only, see below) |
| Idempotency: fresh random key per call | `outcomes` › *sends a fresh random key per call…* |
| Retry after uncertain is a new call; check remote state | `outcomes` › *a retry after an uncertain outcome is a new call…* |
| Untrusted error text: framed, bounded, stripped | `outcomes` › *frames, bounds and cleans error bodies* |

## Behaviour notes

- **Outcomes.** The gateway's flag decides first. With `"forwarded": false`
  (in `error.forwarded` or a JSON-RPC error's `data.forwarded`) the outcome is
  *refused*. With `"forwarded": true`, for example an upstream 401 after the
  refresh-and-resend, the outcome is *uncertain*. A gateway from before the
  flag: `missing`/`stale` count as refused, because they never leave the
  gateway. A JSON-RPC error without the flag is *error*: the server answered.
- **Auth recovery resends inside the same call.** These resends happen once
  each: after `missing`/`stale` (never forwarded), after `rejected` (refresh),
  and after `insufficient_scope` (step-up). An HTTP 401/403 means the
  upstream's auth layer refused the request before processing it. Every
  other retry is the caller's choice, through `retry()`.
- **Idempotency field.** An input property named `idempotencyKey`,
  `idempotency_key` or `idempotency-key` (any case) gets a new UUID on every
  call. A key the caller passed is replaced.
- **Hints.** Untrusted hints read as the worst case: not read-only,
  destructive, not idempotent, open world. The raw definition stays available
  as `definition`.
- **RFC 9207 support flag.** connection-info carries it
  (`auth.oauth.authorization_response_iss_parameter_supported`) when the
  gateway read it from the AS metadata. When it is absent (an entry with
  explicit endpoints), the client reads the AS's RFC 8414 metadata itself,
  checking the issuer. If that fails too, a missing `iss` is accepted and a
  warning is logged.

## Residual risks

- **Rotated refresh token, lost response.** The AS may rotate the refresh
  token and the response may never arrive (connection cut, crash before the
  save). The client then keeps the old set and reports "may need to sign in
  again". The old token is usually dead at the AS: the next refresh gets
  `invalid_grant`, the credential is deleted, and the user signs in again. An
  AS with refresh-token replay detection may also revoke the whole grant when
  it sees the old token again. Nothing leaks, but the user must sign in. The
  new set is saved (fsync, then rename) before the new access token is used,
  so a crash after the save loses nothing. A crash between the response and
  the save has the same effect as a lost response.
- **Key storage.** `fileKeyProvider` keeps the data key in a 0600 file next to
  the store. That protects against the store file leaking on its own, not
  against an attacker who can read the user's files. A desktop host should
  pass a KeyProvider backed by the OS keychain. Tokens are plaintext in
  process memory while in use.
- **User partition.** The user is the gateway JWT's `sub`, read without
  verification. It only partitions local storage. The gateway verifies the
  JWT.
- **iss support unknown.** Only for entries with explicit OAuth endpoints
  (no AS metadata): if the client cannot read the metadata either, a missing
  `iss` is accepted (with a warning).
- **Tasks.** Only the 2025-11-25 task wire format is implemented (`task`
  param, `tasks/get`, `tasks/result`, `tasks/cancel`). The SDK has no runtime
  for the 2026-07-28 Tasks extension (SEP-2663), and no mock offers it. On
  2026-07-28 a long call relies on the deadline moving with progress
  notifications. `maxTotalMs` can set an overall ceiling, which is off by
  default.
- **499.** The gateway answers 499 only to a client that has already gone, so
  the client can never observe it. It is unit-tested through `classifyHttp`.
- **Stop just after dequeue.** A call stopped after it left the queue counts
  as *uncertain*, even if no bytes were sent yet. This is conservative.
- **-32020.** The SDK may resend once on HeaderMismatch after it refreshes its
  tool index. The client never treats -32020 or -32021 as a reason to
  downgrade.
- **Malformed tool pages.** If the SDK refuses a page, the client reads the
  list loosely and drops tools that declare `x-mcp-header`, because the SDK's
  check did not run on them.
- **Output schemas** are checked only to log drift. A host that needs typed
  output must validate it itself.
