# How the gateway's auth plugs into upstream (decision 16)

**Decided by:** a fresh Opus subagent (decision 13), adopted unchanged on
2026-12-16. It corrects plan "facts" 4 and 5 and risk R-1.

## Recommendation: B+

Leave the enterprise flag off. Put our auth directly in front of the router,
and route internal MCP tool calls through it.

### Why not set `BifrostContextKeyIsEnterprise` (the old plan)

Bootstrap then skips the governance plugin (`server/plugins.go:351`). The
consequences:

- `RegisterAPIRoutes` never builds `GovernanceHandler` (`server.go:3272-3289`),
  so the governance routes for VKs, teams, customers and budgets are
  **never registered**.
- The routing plugin (`plugins.go:359-362`) is skipped.
- The async job executor (`server.go:3941`) is skipped.

`SyncLoadedPlugin` after Bootstrap can't bring any of these back.

Two other plan facts were also wrong:

- `AuthMiddleware` can't be preset; Bootstrap overwrites it at `server.go:4086`.
- Option C (re-implementing Bootstrap) is impossible: it uses unexported
  state and helpers.

### Why B+ is safe

Upstream's OSS auth stays behind ours as a backstop that fails closed. We
never configure OSS `auth_config`, so OSS `SetupLockMiddleware`
(`middlewares.go:2533-2577`) refuses any `/api` request we haven't marked.

## Placement

### 1. One wrapper for everything

After `Bootstrap`, before `Start`:

```
s.Server.Handler = handlers.ServerRootHandler(s.CORSMiddleware, s.Config, gwauth.Wrap(s.Router.Handler))
```

`ServerRootHandler` is exported (`middlewares.go:192`).

- **Where it runs:** after body handling, base path, security headers, CORS
  preflight and recovery; directly before the router.
- **Path matching:** routes are matched on `PathOriginal()`, as the router
  does.
- **Order inside `Wrap`:**
  1. classify
  2. authenticate
  3. view-as (P2a)
  4. RBAC route table (P2a)
  5. DAC (P2a)
  6. next
- **Classifier:** built from `s.Router.List()` plus our table.

  | Class | Routes |
  | --- | --- |
  | `api` | `/api/*` and `/v1/mcp`. **Default deny** |
  | `public` | our auth endpoints, `/health`, `/api/version`, `/api/oauth/*`, OAuth2 and `.well-known` |
  | `inference` | everything else |
  | `ui` | static assets |

  Unknown `/api` routes are denied.

### 2. Internal Bifrost-MCP tool calls

Bootstrap binds the executor to the **old** root handler
(`server.go:4238/4273`). The fix:

1. Build `handlers.NewBifrostMCPExecutor(newRoot, MaxRequestBodySize, ReadBufferSize)`.
2. Call `s.BifrostMCP.Reload(ctx, opts)` with `opts = s.BifrostMCP.Options()`,
   with `ExecClient` replaced.
3. Set `Served: handlers.BifrostMCPServedRoutes(s.Router.List())` and
   `ToolAccess` (P2a).

`Reload` fetches the spec and keeps the old options if that fails. So:

- run the swap in a goroutine;
- re-check `Options().ExecClient` before every `/v1/mcp` request, and swap
  again if it was reverted.

Until the swap lands, tool calls hit the backstop and **fail closed**.

Tool calls carry the forwarded `Authorization` header (a `bfst-` key or a
JWT), since cookies are stripped (`bifrostmcp.go:681-693`).

### 3. New routes

- **New paths** go on `s.Router`, plus an inner `gwauth.RequirePrincipal`
  as a second check.
- **Paths that replace upstream routes** (`/api/session/*`,
  `/api/auth/type`, `/api/scim/oauth/*`) are handled inside the wrapper.
  Registering them on the router again would panic on the duplicate route.

## Upstream values to stamp on authenticated requests

User values are copied into the BifrostContext (`lib/ctx.go:414`).

| Value | Set to | Notes |
| --- | --- | --- |
| `IsAPIKeyAuthContextKey` | `true` | Upstream SetupLock, API and Inference middlewares then skip the request |
| `IsLocalAdminContextKey` | `true` | Break-glass admin only; later also Admin with all-data |
| `BifrostContextKeyAuthBypassed` | `true` | **Only** on public routes let through without a credential |
| `BifrostContextKeySessionToken` | our session **row id** | Never the raw cookie |
| `BifrostContextKeyUserID` / `UserName` / `UserEmail` | the user | |
| `BifrostContextKeyUserRoleID` | the role id | Must be a **`uint`** (type-asserted at `warp.go:764`, `logging.go:267`, `notifications.go:324`). It also keys the filterdata cache, so a missing value leaks the shared `anon` entry. **So `gw_roles.id` is an integer.** |
| `BifrostContextKeyTargetUserID` | the viewed user | View-as |
| `BifrostContextKeyQueryScope` | a value of the named type `queryscope.QueryScope` | A plain func fails the type assertions |
| `BifrostContextKeyDimensionScope` | a value of the named type `queryscope.DimensionScope` | Same |

**Header hygiene:** strip `X-Bifrost-Setup-Token`, the OSS `token` and
`bifrost_setup_session` cookies, and `Basic` auth from every request.

**Inference:**

| Credential | Handling |
| --- | --- |
| `bfst-` key or IdP JWT | Ours: authenticate, mark, stamp. `dual_credential_conflict_behavior` applies |
| VK, `ck-bf-*`, unknown bearer | Pass through unmarked; upstream decides |
| None | 401 if `enforce_auth_on_inference`, otherwise pass |

Realtime transports keep their own token checks.

**WebSocket:**

- Dashboard `/ws` uses a ticket from upstream's
  `POST /api/session/ws-ticket`, issued for our session id. The wrapper calls
  `s.WSTicketStore.Consume` on the upgrade.
- No cookie auth on WS upgrades (cross-site WebSocket hijacking).
- Inference WS works like HTTP inference.

## Session and login routes

- **OSS setup lock and token:** stay as the backstop. `POST /api/session/setup`
  returns **410**.
- **`GET /api/session/is-auth-enabled`:** served by us, returning
  `{is_auth_enabled:true, auth_type:"sso", has_valid_token}`.
- **`POST /api/session/login`:** the break-glass login, against
  `gw_users.is_local_admin`.
- **`POST /api/session/logout` and `/api/scim/oauth/logout`:** both end our
  session, then call `s.WebSocketHandler.CloseSessionClients(id)`.
- **Endpoints the enterprise UI needs:**
  - `GET /api/session/is-auth-enabled`
  - `GET /api/auth/type`
  - `POST /api/session/ws-ticket`
  - both logout calls
  - `/api/scim/oauth/{config,callback,refresh}`

  The UI must implement `tokenManager`, `baseQueryWithRefresh` (refresh once
  on 401, then go to `/login`), `scimApi` (`useGetAuthTypeQuery`,
  `useGetSCIMProvidersQuery`), `loginView` and `rbacContext`.
- **`IS_ENTERPRISE`** in the UI is build-time only and doesn't depend on the
  backend flag.

## P1 packages (gateway/)

- `internal/store`
- `internal/identity`: `oidc` (PKCE, JWKS, Keycloak preset), `signin`,
  `sessions`, `apikeys`, `localadmin`
- `internal/gwauth`: `Classifier`, `Authenticate`, `stampUpstream`, `Wrap`,
  the override mux, `SwapMCPExecutor`, `RequirePrincipal`
- `main`: `Bootstrap`, then `gwauth.Install`, then `Start`, with the flag
  **off**
- P2a adds `rbac.Check`, `dac.Scope` and `ToolAccess`

## Tests

- **`/api` deny matrix:** requests with no credential, with OSS setup
  tokens, OSS Basic auth or OSS cookies get 401/403. Ours get 200.
- **Encoded traversal:** `/api/providers/..%2Fskills%2Fserve%2Fx` without a
  credential gets 401.
- **Base path:** `-base-path /gw` still enforces auth.
- **Classification:** every route in `s.Router.List()` is classified.
- **MCP:** before the swap, 401; after, `bfst-` works; a Viewer write gets
  403 (P2a); the swap survives a `reloadBifrostMCP`.
- **WS:** a ticket works; no ticket gets 401; logout closes the socket.
- **Inference:** VK requests are unchanged; a JWT request is attributed in
  the log row; dual-credential modes behave as configured.
- **Governance routes exist:** `GET /api/governance/virtual-keys` = 200.
- **Isolation:** the filterdata cache is isolated per user.
- **Types:** RoleID is a `uint`; QueryScope has its named type.
- **Temp tokens:** `X-Bifrost-Temp-Token` pages work. The wrapper checks
  them via `s.TempTokens`.
- **Playwright:** login, refresh and logout, with no `/login` loop.

## Risks

- An upstream rebase changes the `ServerRootHandler` or `StartBifrostMCP`
  wiring. The tests above catch it.
- New upstream public routes are blocked until classified, which fails
  closed.
- P2b must re-register governance with `IsEnterprise:true` through
  `SyncLoadedPlugin` while the flag stays off.
