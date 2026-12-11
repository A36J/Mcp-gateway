"""The gateway application: admin API, client API, registry API, MCP endpoints."""

from __future__ import annotations

import logging
import os
import random
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import anyio
import httpx2 as httpx
from fastapi import Body, Depends, FastAPI, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from .audit import AuditSink, prune_audit, setup_logging
from .auth.inbound import Authenticator, AuthError, JWTAuthenticator, Principal
from .catalog.feed import FeedClient, catalog_status
from .catalog.models import RECIPE_KEY, SERVER_SCHEMA_URL, parse_entry
from .config import Settings, get_settings
from .crypto import Sealer
from .db import create_pool
from .limits import MAX_INBOUND_BYTES, MAX_INBOUND_MCP_BYTES, BodyLimitMiddleware
from .netsafe import NetPolicy, endpoint_of, make_client
from .oauth import OAuthService
from .servers import (
    ApplyUpdate,
    CreateFromCatalog,
    CreateManual,
    ServerError,
    ServerService,
    UpdateServer,
    parse_auth_config,
    precondition,
    upstream_header,
)
from .upstream.discovery import DiscoveryError, detect, list_tools
from .upstream.relay import Relay, mark_forwarded

log = logging.getLogger("mcpgw")
_MAINT_LOCK = 0x6D63706D  # "mcpm"


class Gateway:
    """Everything a request handler needs, built once per process."""

    def __init__(self, settings: Settings, pool, *, authenticator: Authenticator | None = None,
                 upstream_http: httpx.AsyncClient | None = None, feed_http: httpx.AsyncClient | None = None):
        self.settings = settings
        self.pool = pool
        # The gateway's own public endpoint and its feed are never upstreams (W15).
        own = [e for e in (endpoint_of(settings.public_url), endpoint_of(settings.feed_url or "")) if e]
        self.policy = NetPolicy(own_hosts=settings.own_hosts, allow_loopback=settings.unsafe_allow_loopback,
                                proxied=bool(settings.outbound_proxy), own_endpoints=own)
        # The feed has its own client: the network policy without the
        # own-endpoint rule (it must reach the feed), size caps, no redirects (W16).
        feed_policy = NetPolicy(own_hosts=settings.own_hosts, allow_loopback=settings.unsafe_allow_loopback,
                                proxied=bool(settings.outbound_proxy))
        proxy = settings.outbound_proxy or None
        self.http = upstream_http or make_client(self.policy, timeout=settings.upstream_timeout_seconds,
                                                 read_timeout=None, proxy=proxy,
                                                 max_per_host=settings.upstream_host_max_connections,
                                                 pool_timeout=settings.upstream_pool_timeout_seconds)
        self.probe_http = make_client(self.policy, timeout=15, read_timeout=15, proxy=proxy)
        self.authenticator = authenticator or JWTAuthenticator(
            issuer=settings.jwt_issuer, jwks_url=settings.jwt_jwks_url, audience=settings.jwt_audience,
            user_claim=settings.jwt_user_claim, groups_claim=settings.jwt_groups_claim,
            admin_group=settings.jwt_admin_group)
        self.secrets = Sealer(settings.secret_key, "MCPGW_SECRET_KEY") if settings.secret_key else None
        self.servers = ServerService(pool, self.secrets)
        self.audit = AuditSink(pool, log_arguments=settings.audit_log_arguments,
                               queue_size=settings.audit_queue_size)
        self.relay = Relay(http=self.http, sessions=Sealer(settings.session_key, "MCPGW_SESSION_KEY"),
                           audit=self.audit, servers=self.servers, public_url=settings.public_url,
                           max_concurrent=settings.max_concurrent_per_user_server,
                           max_stream_bytes=settings.max_stream_bytes)
        self.oauth = OAuthService(servers=self.servers, http=self.probe_http, policy=self.policy,
                                  public_url=settings.public_url, cimd_redirect_uris=settings.cimd_redirect_uris,
                                  cimd_client_name=settings.cimd_client_name,
                                  cache_seconds=settings.discovery_cache_seconds)
        self.feed = FeedClient(pool, base_url=settings.feed_url, public_keys=settings.feed_public_keys,
                               http=feed_http or make_client(feed_policy, timeout=30, read_timeout=30, proxy=proxy),
                               min_sequence=settings.feed_min_sequence)

    async def maintain_forever(self) -> None:
        """Hourly housekeeping; one replica at a time (advisory lock)."""
        while True:
            try:
                async with self.pool.acquire() as conn:
                    if await conn.fetchval("SELECT pg_try_advisory_lock($1)", _MAINT_LOCK):
                        try:
                            n = await prune_audit(self.pool, self.settings.audit_retention_days)
                            if n:
                                log.info("audit rows pruned", extra={"deleted": n})
                        finally:
                            await conn.execute("SELECT pg_advisory_unlock($1)", _MAINT_LOCK)
            except Exception:
                log.exception("housekeeping failed")
            await anyio.sleep(3600 * random.uniform(0.9, 1.1))

    async def poll_forever(self) -> None:
        interval = max(30, self.settings.feed_poll_seconds)
        await anyio.sleep(random.uniform(0, 3))
        while True:
            try:
                await self.feed.poll(min_age=interval * 0.9)
            except Exception:
                log.exception("catalog poll crashed")
            await anyio.sleep(interval * random.uniform(0.9, 1.1))


def create_app(settings: Settings | None = None, *, gateway_factory=None, poll: bool = True) -> FastAPI:
    settings = settings or get_settings()
    if not settings.jwt_audience.strip():
        raise ValueError("MCPGW_JWT_AUDIENCE is required: the gateway only accepts tokens issued for it")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        pool = await create_pool(settings.database_url)
        gw = gateway_factory(settings, pool) if gateway_factory else Gateway(settings, pool)
        app.state.gw = gw
        async with anyio.create_task_group() as tg:
            tg.start_soon(gw.audit.run_writer)
            tg.start_soon(gw.maintain_forever)
            if poll and settings.feed_url:
                tg.start_soon(gw.poll_forever)
            try:
                yield
            finally:
                with anyio.CancelScope(shield=True):
                    await gw.audit.flush()
                tg.cancel_scope.cancel()
                await pool.close()

    app = FastAPI(title="MCP Gateway", version="0.1.0", lifespan=lifespan, docs_url="/api/docs",
                  openapi_url="/api/openapi.json")
    _install_handlers(app)
    _routes(app, settings)
    app.add_middleware(BodyLimitMiddleware, default_limit=MAX_INBOUND_BYTES,
                       prefix_limits={"/mcp/": MAX_INBOUND_MCP_BYTES})
    return app


def gw_of(request: Request) -> Gateway:
    return request.app.state.gw


def _err(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, **extra}}, status_code=status)


def _install_handlers(app: FastAPI) -> None:
    def _on_mcp(request: Request, resp: JSONResponse) -> Response:
        # On the MCP endpoint, an error raised here never reached the upstream.
        return mark_forwarded(resp, False) if request.url.path.startswith("/mcp/") else resp

    @app.exception_handler(ServerError)
    async def _server_error(request: Request, e: ServerError):
        return _on_mcp(request, _err(e.status, e.code, e.message, **e.extra))

    @app.exception_handler(DiscoveryError)
    async def _discovery_error(_: Request, e: DiscoveryError):
        return _err(422 if e.code == "unsafe_url" else 502, e.code, e.message)

    @app.exception_handler(AuthError)
    async def _auth_error(request: Request, e: AuthError):
        gw = gw_of(request)
        rm = f"{gw.settings.public_url}/.well-known/oauth-protected-resource"
        path = request.url.path
        if path.startswith("/mcp/"):
            rm += path
        # Clients get a fixed text; the detail (which may name the JWKS host or
        # a library message) goes to the logs only (W12).
        log.info("authentication failed", extra={"auth_error": e.error, "detail": e.message, "path": path})
        public = "invalid or expired token" if e.error == "invalid_token" else (
            "missing bearer token" if e.error == "invalid_request" else "authentication unavailable")
        www = f'Bearer error="{e.error}", error_description="{public}", resource_metadata="{rm}"'
        return _on_mcp(request, JSONResponse({"error": {"code": "unauthorized", "message": public}}, status_code=401,
                                             headers={"WWW-Authenticate": www}))

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, e: RequestValidationError):
        errs = [{"loc": ".".join(str(x) for x in err["loc"]), "msg": err["msg"]} for err in e.errors()[:10]]
        return _on_mcp(request, _err(422, "invalid_request", "request validation failed", details=errs))


async def principal(request: Request) -> Principal:
    return await gw_of(request).authenticator.authenticate(request)


async def admin(request: Request) -> Principal:
    p = await principal(request)
    if not p.is_admin:
        raise ServerError(403, "admin_required", "this needs the admin group")
    return p


_audit_log = logging.getLogger("mcpgw.admin")
_LOGGED_FIELDS = ("slug", "title", "description", "url", "inputs", "auth_method", "auth_config", "grants",
                  "allowed_tools", "catalog_version", "sign_in", "trusted_annotations")


def _presence(before: Any, after: Any) -> str | None:
    if before == after:
        return None
    return "set" if before is None else ("removed" if after is None else "changed")


def _changes(before: dict | None, after: dict | None, before_row: Any, after_row: Any) -> dict[str, Any]:
    """What an admin action changed. Non-secret fields as before/after; the
    client secret and the OAuth endpoints only as "set"/"changed"/"removed"
    (review C), so the log never holds a secret and stays small."""
    b, a = before or {}, after or {}
    out: dict[str, Any] = {}
    for f in _LOGGED_FIELDS:
        if b.get(f) != a.get(f):
            out[f] = {"before": b.get(f), "after": a.get(f)}
    if (mark := _presence(b.get("oauth_endpoints"), a.get("oauth_endpoints"))) is not None:
        out["oauth_endpoints"] = mark
    secret_b = before_row["client_secret_enc"] if before_row is not None else None
    secret_a = after_row["client_secret_enc"] if after_row is not None else None
    if (mark := _presence(secret_b, secret_a)) is not None:
        out["client_secret"] = mark
    return out


async def _record(request: Request, p: Principal, action: str, before: dict | None, after: dict | None,
                  before_row: Any = None, after_row: Any = None) -> None:
    """Store an admin action in Postgres (admin_actions) and log it."""
    changes = jsonable_encoder(_changes(before, after, before_row, after_row))
    server_id = (after or before or {}).get("id")
    await gw_of(request).pool.execute(
        "INSERT INTO admin_actions (actor, action, server_id, changes) VALUES ($1, $2, $3, $4)",
        p.user_id, action, uuid.UUID(server_id) if server_id else None, changes)
    _audit_log.info("admin_action", extra={"admin": {
        "actor": p.user_id, "action": action, "server_id": server_id, "changes": changes}})


def _with_etag(view: dict[str, Any], status: int = 200) -> JSONResponse:
    return JSONResponse(jsonable_encoder(view), status_code=status, headers={"ETag": view["etag"]})


def _granted(p: Principal, row) -> bool:
    return bool(p.groups & set(row["grants"]))


async def _granted_row(request: Request, p: Principal, server_id: str):
    row = await gw_of(request).servers.get_row(server_id)
    if not _granted(p, row):
        # Not distinguishable from "no such server", so ids cannot be probed.
        raise ServerError(404, "server_not_found", "no such server")
    return row


def _entry_summary(r) -> dict[str, Any]:
    doc = r["document"]
    recipe = (doc.get("_meta") or {}).get(RECIPE_KEY) or {}
    return {
        "id": r["id"], "name": r["name"], "version": r["version"], "title": doc.get("title"),
        "description": doc.get("description"), "websiteUrl": doc.get("websiteUrl"), "icons": doc.get("icons"),
        "tags": recipe.get("tags", []), "auth_methods": [a.get("method") for a in recipe.get("auth", [])],
        "catalog_version": r["catalog_version"], "removed_at": r["removed_at"],
    }


def _routes(app: FastAPI, settings: Settings) -> None:
    # ------------------------------------------------------------------ health

    @app.get("/healthz", include_in_schema=False)
    async def healthz(request: Request):
        await gw_of(request).pool.fetchval("SELECT 1")
        return {"ok": True}

    # ------------------------------------------------------------------ well-known

    def _prm(request: Request, resource: str) -> dict[str, Any]:
        gw = gw_of(request)
        return {
            "resource": resource,
            "authorization_servers": [gw.settings.jwt_issuer],
            "bearer_methods_supported": ["header"],
            "resource_name": "MCP Gateway",
        }

    @app.get("/.well-known/oauth-protected-resource", tags=["well-known"])
    async def prm_root(request: Request):
        return _prm(request, gw_of(request).settings.public_url)

    @app.get("/.well-known/oauth-protected-resource/mcp/{server_id}", tags=["well-known"])
    async def prm_server(request: Request, server_id: str):
        return _prm(request, f"{gw_of(request).settings.public_url}/mcp/{server_id}")

    @app.get("/oauth/client-metadata.json", tags=["well-known"])
    async def cimd(request: Request):
        return JSONResponse(gw_of(request).oauth.cimd_document(), headers={"Cache-Control": "public, max-age=300"})

    # ------------------------------------------------------------------ me

    @app.get("/api/me", tags=["client"])
    async def me(p: Principal = Depends(principal)):
        return {"user_id": p.user_id, "groups": sorted(p.groups), "is_admin": p.is_admin}

    # ------------------------------------------------------------------ admin: catalog

    @app.get("/api/admin/catalog", tags=["admin-catalog"])
    async def catalog_list(request: Request, search: str | None = None, tag: str | None = None,
                           _: Principal = Depends(admin)):
        rows = await gw_of(request).pool.fetch("SELECT * FROM catalog_entries WHERE removed_at IS NULL ORDER BY id")
        out = [_entry_summary(r) for r in rows]
        if search:
            s = search.lower()
            out = [e for e in out if s in " ".join(str(e[k] or "") for k in ("id", "name", "title", "description")).lower()]
        if tag:
            out = [e for e in out if tag in e["tags"]]
        return {"entries": out}

    @app.get("/api/admin/catalog/status", tags=["admin-catalog"])
    async def catalog_status_(request: Request, _: Principal = Depends(admin)):
        return await catalog_status(gw_of(request).pool)

    @app.post("/api/admin/catalog/refresh", tags=["admin-catalog"])
    async def catalog_refresh(request: Request, _: Principal = Depends(admin)):
        return await gw_of(request).feed.poll(force=True, wait=True)

    @app.get("/api/admin/catalog/{entry_id}", tags=["admin-catalog"])
    async def catalog_detail(request: Request, entry_id: str, _: Principal = Depends(admin)):
        gw = gw_of(request)
        row = await gw.pool.fetchrow("SELECT * FROM catalog_entries WHERE id=$1", entry_id)
        if row is None:
            raise ServerError(404, "entry_not_found", f"no catalog entry {entry_id!r}")
        entry = parse_entry(row["document"])
        in_use = await gw.pool.fetchval("SELECT count(*) FROM servers WHERE catalog_entry_id=$1", entry_id)
        return {**_entry_summary(row), "server_json": row["document"],
                "recipe": entry.recipe.model_dump(by_alias=True),
                "variables": {k: v.model_dump(exclude_none=True) for k, v in entry.remote.variables.items()},
                "url_template": entry.remote.url, "servers_using": in_use}

    # ------------------------------------------------------------------ admin: servers

    @app.get("/api/admin/servers", tags=["admin-servers"])
    async def servers_list(request: Request, _: Principal = Depends(admin)):
        return {"servers": await gw_of(request).servers.list_views()}

    @app.post("/api/admin/servers", status_code=201, tags=["admin-servers"])
    async def servers_create(request: Request, body: CreateFromCatalog, p: Principal = Depends(admin)):
        gw = gw_of(request)
        out = await gw.servers.create_from_catalog(body, p.user_id, gw.policy)
        await _record(request, p, "server.create_from_catalog", None, out, None, await gw.servers.get_row(out["id"]))
        return _with_etag(out, 201)

    @app.post("/api/admin/servers/manual", status_code=201, tags=["admin-servers"])
    async def servers_create_manual(request: Request, body: CreateManual, p: Principal = Depends(admin)):
        gw = gw_of(request)
        out = await gw.servers.create_manual(body, p.user_id, gw.policy)
        await _record(request, p, "server.create_manual", None, out, None, await gw.servers.get_row(out["id"]))
        return _with_etag(out, 201)

    @app.post("/api/admin/servers/detect", tags=["admin-servers"])
    async def servers_detect(request: Request, body: dict = Body(..., examples=[{"url": "https://mcp.example.com/mcp"}]),
                             _: Principal = Depends(admin)):
        url = body.get("url")
        if not isinstance(url, str) or not url:
            raise ServerError(422, "invalid_request", "url is required")
        gw = gw_of(request)
        return await detect(gw.probe_http, url, gw.policy)

    @app.get("/api/admin/servers/{server_id}", tags=["admin-servers"])
    async def servers_get(request: Request, server_id: str, _: Principal = Depends(admin)):
        return _with_etag(await gw_of(request).servers.get_view(server_id))

    async def _edit(request: Request, p: Principal, server_id: str, action: str, change) -> JSONResponse | None:
        """Run an admin edit under If-Match (428 without it, 412 on a stale ETag;
        the service re-checks updated_at in the same statement) and record it."""
        svc = gw_of(request).servers
        row = await svc.get_row(server_id)
        expected = precondition(row, request.headers.get("if-match"))
        before = await svc.get_view(server_id)
        out = await change(svc, expected)
        after_row = await svc.get_row(server_id) if out is not None else None
        await _record(request, p, action, before, out, row, after_row)
        return _with_etag(out) if out is not None else None

    @app.patch("/api/admin/servers/{server_id}", tags=["admin-servers"])
    async def servers_update(request: Request, server_id: str, body: UpdateServer, p: Principal = Depends(admin)):
        gw = gw_of(request)
        if body.detect and not body.sign_in_host and body.auth is not None:
            row = await gw.servers.get_row(server_id)
            found = (await detect(gw.probe_http, row["url"], gw.policy)).get("sign_in_host")
            body = body.model_copy(update={"sign_in_host": found})
        return await _edit(request, p, server_id, "server.update", lambda svc, exp: svc.update(server_id, body, exp))

    @app.delete("/api/admin/servers/{server_id}", status_code=204, tags=["admin-servers"])
    async def servers_delete(request: Request, server_id: str, p: Principal = Depends(admin)):
        async def change(svc, exp):
            await svc.delete(server_id, exp)

        await _edit(request, p, server_id, "server.delete", change)
        return Response(status_code=204)

    @app.put("/api/admin/servers/{server_id}/grants", tags=["admin-servers"])
    async def servers_grants(request: Request, server_id: str, body: dict = Body(..., examples=[{"grants": ["eng"]}]),
                             p: Principal = Depends(admin)):
        grants = body.get("grants")
        if not isinstance(grants, list) or not all(isinstance(g, str) for g in grants):
            raise ServerError(422, "invalid_request", "grants must be a list of group names")
        return await _edit(request, p, server_id, "server.grants",
                           lambda svc, exp: svc.update(server_id, UpdateServer(grants=grants), exp))

    @app.get("/api/admin/servers/{server_id}/tools", tags=["admin-servers"])
    async def servers_tools(request: Request, server_id: str, live: bool = True, _: Principal = Depends(admin)):
        gw = gw_of(request)
        row = await gw.servers.get_row(server_id)
        cfg = parse_auth_config(row["auth_config"])
        out: dict[str, Any] = {"allowed_tools": list(row["allowed_tools"]), "known_tools": row["known_tools"],
                               "live": None, "live_error": None}
        if live:
            header = upstream_header(cfg)
            cred = request.headers.get("x-upstream-authorization")
            if header and not cred:
                out["live_error"] = {"code": "upstream_auth_required",
                                     "message": "send your own upstream credential in X-Upstream-Authorization to list live tools"}
            else:
                res = await list_tools(gw.probe_http, row["url"], {header: cred} if header and cred else {})
                if res.ok:
                    out["live"] = res.tools
                    out["protocol_version"] = res.protocol_version
                    await gw.servers.record_tools(row["id"], res.tools or [], row["known_tools"])
                else:
                    code = "upstream_auth_required" if res.status in (401, 403) else "upstream_error"
                    out["live_error"] = {"code": code, "message": res.error}
        return out

    @app.put("/api/admin/servers/{server_id}/tools", tags=["admin-servers"])
    async def servers_set_tools(request: Request, server_id: str,
                                body: dict = Body(..., examples=[{"allowed_tools": ["search"]}]),
                                p: Principal = Depends(admin)):
        tools = body.get("allowed_tools")
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise ServerError(422, "invalid_request", "allowed_tools must be a list of tool names")
        return await _edit(request, p, server_id, "server.allowed_tools",
                           lambda svc, exp: svc.update(server_id, UpdateServer(allowed_tools=tools), exp))

    @app.get("/api/admin/servers/{server_id}/update", tags=["admin-servers"])
    async def servers_diff(request: Request, server_id: str, _: Principal = Depends(admin)):
        return await gw_of(request).servers.diff(server_id)

    @app.post("/api/admin/servers/{server_id}/update/apply", tags=["admin-servers"])
    async def servers_apply(request: Request, server_id: str, body: ApplyUpdate = Body(default_factory=ApplyUpdate),
                            p: Principal = Depends(admin)):
        policy = gw_of(request).policy
        return await _edit(request, p, server_id, "server.apply_update",
                           lambda svc, exp: svc.apply_update(server_id, body, policy, exp))

    @app.post("/api/admin/servers/{server_id}/sign-in/confirm", tags=["admin-servers"])
    async def servers_confirm_pin(request: Request, server_id: str,
                                  body: dict = Body(..., examples=[{"host": "login.example.com"}]),
                                  p: Principal = Depends(admin)):
        host = body.get("host")
        if not isinstance(host, str) or not host or "/" in host:
            raise ServerError(422, "invalid_request", "host is required")
        token_hosts = body.get("token_hosts") or []
        if not isinstance(token_hosts, list) or not all(isinstance(h, str) and h and "/" not in h for h in token_hosts):
            raise ServerError(422, "invalid_request", "token_hosts must be a list of host names")
        return await _edit(request, p, server_id, "server.confirm_sign_in_host",
                           lambda svc, exp: svc.confirm_pin(server_id, host, token_hosts, exp))

    @app.get("/api/admin/admin-actions", tags=["admin-audit"])
    async def admin_actions(request: Request, server_id: str | None = None, actor: str | None = None,
                            limit: int = Query(100, ge=1, le=1000), _: Principal = Depends(admin)):
        try:
            sid = uuid.UUID(server_id) if server_id else None
        except ValueError:
            raise ServerError(422, "invalid_request", "server_id must be a UUID") from None
        rows = await gw_of(request).pool.fetch(
            "SELECT id, at, actor, action, server_id, changes FROM admin_actions"
            " WHERE ($1::uuid IS NULL OR server_id=$1) AND ($2::text IS NULL OR actor=$2)"
            " ORDER BY id DESC LIMIT $3", sid, actor, limit)
        return {"actions": [{**dict(r), "server_id": str(r["server_id"]) if r["server_id"] else None} for r in rows]}

    # ------------------------------------------------------------------ admin: audit

    @app.get("/api/admin/audit", tags=["admin-audit"])
    async def audit_query(request: Request, server_id: str | None = None, user_id: str | None = None,
                          tool: str | None = None, outcome: str | None = None, since: datetime | None = None,
                          until: datetime | None = None, limit: int = Query(100, ge=1, le=1000),
                          before_id: int | None = None, _: Principal = Depends(admin)):
        if server_id:
            try:
                uuid.UUID(server_id)
            except ValueError:
                raise ServerError(422, "invalid_request", "server_id must be a uuid") from None
        items = await gw_of(request).audit.query(server_id=server_id, user_id=user_id, tool=tool, outcome=outcome,
                                                 since=since, until=until, limit=limit, before_id=before_id)
        return {"items": items, "next_before_id": items[-1]["id"] if len(items) == limit else None}

    # ------------------------------------------------------------------ client: connection-info, relay

    @app.get("/api/client/servers/{server_id}/connection-info", tags=["client"])
    async def connection_info(request: Request, server_id: str, p: Principal = Depends(principal)):
        row = await _granted_row(request, p, server_id)
        return JSONResponse(await gw_of(request).oauth.connection_info(row), headers={"Cache-Control": "no-store"})

    async def _relay_body(request: Request) -> dict[str, Any]:
        ctype = request.headers.get("content-type", "")
        if "application/json" in ctype:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        form = await request.form()
        return {k: v for k, v in form.items() if isinstance(v, str)}

    async def _relay(request: Request, server_id: str, p: Principal, grant: str):
        row = await _granted_row(request, p, server_id)
        status, body, ctype = await gw_of(request).oauth.relay(row, grant, await _relay_body(request))
        headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        if isinstance(body, (bytes, bytearray)):
            return Response(body, status_code=status, media_type=ctype, headers=headers)
        return JSONResponse(body, status_code=status, headers=headers)

    @app.post("/api/client/servers/{server_id}/oauth/token", tags=["client"])
    async def token_exchange(request: Request, server_id: str, p: Principal = Depends(principal)):
        return await _relay(request, server_id, p, "authorization_code")

    @app.post("/api/client/servers/{server_id}/oauth/refresh", tags=["client"])
    async def token_refresh(request: Request, server_id: str, p: Principal = Depends(principal)):
        return await _relay(request, server_id, p, "refresh_token")

    # ------------------------------------------------------------------ client: registry API

    def _server_json(gw: Gateway, row) -> dict[str, Any]:
        cfg = parse_auth_config(row["auth_config"])
        sid = str(row["id"])
        doc: dict[str, Any] = {
            "$schema": SERVER_SCHEMA_URL,
            "name": f"{gw.settings.registry_namespace}/{row['slug']}",
            "title": row["title"],
            "description": row["description"] or row["title"],
            "version": row["catalog_version"] or "1.0.0",
            "remotes": [{
                "type": "streamable-http",
                "url": f"{gw.settings.public_url}/mcp/{sid}",
                "headers": [{
                    "name": "X-Upstream-Authorization",
                    "description": "Your credential for the upstream server; see connection-info.",
                    "isRequired": cfg.method != "none",
                    "isSecret": True,
                }],
            }],
            "_meta": {"ai.greenlight/gateway": {
                "server_id": sid,
                "auth_method": cfg.method,
                "upstream_header": upstream_header(cfg),
                "trusted_annotations": bool(row["trusted_annotations"]),
                "connection_info_url": f"{gw.settings.public_url}/api/client/servers/{sid}/connection-info",
                "source": "manual" if not row["catalog_entry_id"] else ("detached" if row["detached_at"] else "catalog"),
                "catalog_entry_id": row["catalog_entry_id"],
            }},
        }
        if row["catalog_document"]:
            for k in ("websiteUrl", "icons"):
                if row["catalog_document"].get(k):
                    doc[k] = row["catalog_document"][k]
            recipe = (row["catalog_document"].get("_meta") or {}).get(RECIPE_KEY) or {}
            doc["_meta"]["ai.greenlight/gateway"]["read_tools"] = recipe.get("read_tools", [])
            doc["_meta"]["ai.greenlight/gateway"]["tags"] = recipe.get("tags", [])
        return {"server": doc, "_meta": {"ai.greenlight/gateway": {
            "status": "active", "updatedAt": row["updated_at"].isoformat(), "isLatest": True}}}

    async def _visible(request: Request, p: Principal) -> list:
        rows = await gw_of(request).pool.fetch(
            "SELECT * FROM servers WHERE grants && $1::text[] ORDER BY slug", sorted(p.groups))
        return list(rows)

    @app.get("/v0.1/servers", tags=["registry"])
    async def registry_list(request: Request, search: str | None = None, cursor: str | None = None,
                            limit: int = Query(30, ge=1, le=100), version: str | None = None,
                            updated_since: datetime | None = None, p: Principal = Depends(principal)):
        gw = gw_of(request)
        rows = await _visible(request, p)
        if updated_since:
            rows = [r for r in rows if r["updated_at"] >= updated_since]
        items = [_server_json(gw, r) for r in rows]
        if search:
            items = [i for i in items if search.lower() in i["server"]["name"].lower()]
        if version and version != "latest":
            items = [i for i in items if i["server"]["version"] == version]
        if cursor:
            items = [i for i in items if i["server"]["name"] > cursor]
        page = items[:limit]
        next_cursor = page[-1]["server"]["name"] if len(items) > limit else None
        return {"servers": page, "metadata": {"count": len(page), "nextCursor": next_cursor}}

    async def _by_name(request: Request, p: Principal, name: str):
        gw = gw_of(request)
        prefix = gw.settings.registry_namespace + "/"
        if not name.startswith(prefix):
            raise ServerError(404, "server_not_found", "Server not found")
        slug = name[len(prefix):]
        row = await gw.pool.fetchrow("SELECT * FROM servers WHERE slug=$1", slug)
        if row is None or not _granted(p, row):
            raise ServerError(404, "server_not_found", "Server not found")
        return row

    @app.get("/v0.1/servers/{server_name:path}/versions/{version}", tags=["registry"])
    async def registry_version(request: Request, server_name: str, version: str, p: Principal = Depends(principal)):
        row = await _by_name(request, p, server_name)
        item = _server_json(gw_of(request), row)
        if version not in ("latest", item["server"]["version"]):
            raise ServerError(404, "server_not_found", "Server version not found")
        return item

    @app.get("/v0.1/servers/{server_name:path}/versions", tags=["registry"])
    async def registry_versions(request: Request, server_name: str, p: Principal = Depends(principal)):
        row = await _by_name(request, p, server_name)
        return {"servers": [_server_json(gw_of(request), row)], "metadata": {"count": 1}}

    # ------------------------------------------------------------------ MCP endpoints

    @app.api_route("/mcp/{server_id}", methods=["GET", "POST", "DELETE"], tags=["mcp"])
    async def mcp_endpoint(request: Request, server_id: str):
        gw = gw_of(request)
        p = await gw.authenticator.authenticate(request)
        try:
            row = await _granted_row(request, p, server_id)
        except ServerError as e:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32001, "message": e.message, "data": {"forwarded": False}}}, status_code=e.status)
        return await gw.relay.handle(request, p, row)


def run() -> None:
    import uvicorn

    setup_logging()
    s = get_settings()
    # Trust X-Forwarded-* only from the proxies named in FORWARDED_ALLOW_IPS
    # (uvicorn's own setting; default: none but loopback).
    uvicorn.run(create_app(s), host="0.0.0.0", port=8080, log_config=None, proxy_headers=True,
                forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"))

