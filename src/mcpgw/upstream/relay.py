"""The MCP relay: one gateway endpoint per upstream server.

The relay forwards streamable-HTTP traffic byte-for-byte in spirit. It looks
inside JSON-RPC messages for only five things:

  * `tools/list` results: tools not on the allow-list are removed.
  * `tools/call` requests: tools not on the allow-list are refused, and every
    call is audited when its answer arrives.
  * `initialize`: the offered version is checked and counter-offered, and the
    version the upstream picks must be one the gateway supports.
  * `server/discover` (2026-07-28): the advertised versions are narrowed to
    the gateway's, and an upstream that does not speak 2026-07-28 is reported
    with -32022 so the client falls back to `initialize`.
  * `Mcp-Session-Id`: the upstream's id is sealed (encrypted and bound to the
    server and user) into the id the client sees. Any replica can open it, so
    no session state is kept in the gateway (see DESIGN.md §Sessions).

Everything else (resources, prompts, completions, notifications, progress,
cancellation, server-to-client requests such as elicitation, sampling and
roots, and the client's answers to them) passes through unchanged.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

import anyio
import httpx2 as httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from ..audit import AuditRecord, AuditSink
from ..auth.inbound import Principal
from ..crypto import CryptoError, Sealer
from ..limits import (
    MAX_EVENT_BYTES,
    MAX_JSON_BYTES,
    NO_COMPRESSION,
    ResponseTooLarge,
    UnsupportedEncoding,
    iter_bounded,
    read_bounded,
)
from ..netsafe import is_policy_refusal
from ..servers import credential_binding, parse_auth_config, upstream_header
from . import protocol as P
from .credentials import ClientHeldCredentials, CredentialSource, InvalidCredential, StaleCredential
from .discovery import parse_www_authenticate

log = logging.getLogger("mcpgw.relay")

MAX_BODY = 8 * 1024 * 1024

# Client headers that may be forwarded upstream. Everything else is dropped,
# in particular Authorization (the gateway JWT), Cookie and
# X-Upstream-Authorization itself (it is re-emitted under the configured name).
_FORWARD = {"accept", "content-type", P.H_VERSION, P.H_METHOD, P.H_NAME, "last-event-id"}
_FORWARD_PREFIX = "mcp-param-"
# Upstream response headers passed back to the client.
_RETURN = {"content-type", "cache-control", P.H_VERSION}


@dataclass
class _Pending:
    method: str
    started: float
    tool: str | None = None
    arguments: Any = None


@dataclass
class CallContext:
    principal: Principal
    server: Any  # asyncpg.Record
    version: str | None
    modern: bool
    pending: dict[Any, _Pending] = field(default_factory=dict)
    tools_seen: list[dict] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)


def upstream_auth_required(server: Any, method: str, reason: str, *, header: str | None,
                           public_url: str, upstream_status: int | None = None,
                           challenge: dict[str, str] | None = None) -> JSONResponse:
    """401 telling the client to sign in to the upstream, or ask for a key.

    The challenge scheme is `X-Upstream-Authorization`, never `Bearer`, so a
    spec client does not mistake it for a gateway sign-in challenge.
    """
    sid = str(server["id"])
    info_url = f"{public_url}/api/client/servers/{sid}/connection-info"
    body: dict[str, Any] = {
        "error": {
            "code": "upstream_auth_required",
            "message": (f"Sign in to {server['title']} ({method}) and send the credential in X-Upstream-Authorization."
                        if reason == "missing" else
                        f"{server['title']} changed (URL, auth, scopes or sign-in host) since this credential was "
                        "obtained, or X-Upstream-Credential-Binding is missing; sign in again." if reason == "stale" else
                        f"{server['title']} rejected the upstream credential ({reason})."),
            "server": {"id": sid, "slug": server["slug"], "title": server["title"]},
            "auth": {"method": method, "reason": reason, "upstream_header": header,
                     "connection_info_url": info_url},
        }
    }
    if upstream_status is not None:
        body["error"]["auth"]["upstream_status"] = upstream_status
    if challenge:
        # Only the parts a client needs for step-up; nothing else is echoed.
        # Upstream-chosen text: only well-formed values, bounded in size.
        hints = {k: challenge[k][:512] for k in ("error", "scope")
                 if k in challenge and re.fullmatch(r"[\x21\x23-\x5B\x5D-\x7E ]+", challenge[k])}
        if hints:
            body["error"]["auth"]["upstream_challenge"] = hints
    www = f'X-Upstream-Authorization realm="{sid}", method="{method}", reason="{reason}", connection_info="{info_url}"'
    return JSONResponse(body, status_code=401, headers={"WWW-Authenticate": www, "Cache-Control": "no-store"})


def mark_forwarded(resp: Response, forwarded: bool) -> Response:
    """Mark a response the gateway made itself with whether the request reached
    the upstream (review D). False means it never left the gateway, so a client
    may retry safely; true means the upstream may have acted on it. The flag is
    "forwarded" in {"error": {...}} bodies and in a JSON-RPC error's data. An
    existing flag is kept, so the most specific site decides. Responses relayed
    from the upstream are plain Responses and never touched."""
    if not isinstance(resp, JSONResponse):
        return resp
    try:
        body = json.loads(resp.body)
    except ValueError:
        return resp
    changed = False
    for obj in body if isinstance(body, list) else [body]:
        err = obj.get("error") if isinstance(obj, dict) else None
        if not isinstance(err, dict):
            continue
        if "jsonrpc" in obj:
            if err.get("data") is None:
                err["data"] = {}
            if isinstance(err["data"], dict) and "forwarded" not in err["data"]:
                err["data"]["forwarded"] = forwarded
                changed = True
        elif "forwarded" not in err:
            err["forwarded"] = forwarded
            changed = True
    if not changed:
        return resp
    headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(body, status_code=resp.status_code, headers=headers)


def _jsonrpc_reply(payload: Any, *, modern: bool, status: int | None = None) -> JSONResponse:
    if status is None:
        status = 200
        if modern and isinstance(payload, dict) and "error" in payload:
            status = {-32700: 400, -32600: 400, -32602: 400, -32020: 400, -32022: 400, -32601: 404}.get(
                payload["error"]["code"], 200)
    return JSONResponse(payload, status_code=status)


class Relay:
    def __init__(self, *, http: httpx.AsyncClient, sessions: Sealer, audit: AuditSink, servers, public_url: str,
                 credentials: CredentialSource | None = None, max_concurrent: int = 16,
                 max_stream_bytes: int = 64 * 1024 * 1024):
        self.credentials = credentials or ClientHeldCredentials()
        self.max_concurrent = max_concurrent
        self.max_stream_bytes = max_stream_bytes
        self._inflight: dict[tuple[str, str], int] = {}
        self.http = http
        self.sessions = sessions
        self.audit = audit
        self.servers = servers
        self.public_url = public_url

    # ------------------------------------------------------------------
    # entry point
    # ------------------------------------------------------------------

    async def handle(self, request: Request, principal: Principal, server: Any) -> Response:
        """Relay one request, holding a slot of the (user, server) concurrency cap
        until the response, including a streamed one, is finished."""
        key = (principal.user_id, str(server["id"]))
        if self._inflight.get(key, 0) >= self.max_concurrent:
            return JSONResponse({"error": {
                "code": "too_many_concurrent_calls", "forwarded": False,
                "message": f"at most {self.max_concurrent} calls to this server may be in flight per user"}},
                status_code=429, headers={"Retry-After": "1"})
        self._inflight[key] = self._inflight.get(key, 0) + 1
        released = False

        def release() -> None:
            nonlocal released
            if not released:
                released = True
                n = self._inflight.get(key, 1) - 1
                if n <= 0:
                    self._inflight.pop(key, None)
                else:
                    self._inflight[key] = n

        try:
            resp = await self._handle(request, principal, server)
        except BaseException:
            release()
            raise
        if isinstance(resp, StreamingResponse):
            inner = resp.body_iterator

            async def held():
                try:
                    async for chunk in inner:
                        yield chunk
                finally:
                    release()
            resp.body_iterator = held()
            return resp
        release()
        # Anything the gateway answered itself without a flag never reached the upstream.
        return mark_forwarded(resp, False)

    async def _handle(self, request: Request, principal: Principal, server: Any) -> Response:
        # One value per protocol or credential header: a validator reading the
        # first and a forwarder sending the last would disagree (review W6).
        for name in _SINGLE_HEADERS:
            if len(request.headers.getlist(name)) > 1:
                return JSONResponse(P.error(None, P.HEADER_MISMATCH, f"duplicate {name} header"), status_code=400)
        cfg = parse_auth_config(server["auth_config"])
        header_name = upstream_header(cfg)
        try:
            credential = await self.credentials.credential(request, principal, server) if header_name else None
        except InvalidCredential as e:
            return JSONResponse({"error": {"code": "invalid_upstream_credential", "message": str(e)}}, 400)
        except StaleCredential:
            return upstream_auth_required(server, cfg.method, "stale", header=header_name, public_url=self.public_url)
        if header_name and not credential:
            return upstream_auth_required(server, cfg.method, "missing", header=header_name, public_url=self.public_url)

        upstream_sid: str | None = None
        inbound_sid = request.headers.get(P.H_SESSION)
        if inbound_sid:
            upstream_sid = self._open_session(inbound_sid, server, principal)
            if upstream_sid is None:
                return JSONResponse(P.error(None, -32001, "Session not found"), status_code=404)

        headers = self._upstream_headers(request, header_name, credential, upstream_sid)
        if request.method == "POST":
            return await self._post(request, principal, server, headers, cfg.method, header_name)
        if request.method == "GET":
            if upstream_sid is None:
                return JSONResponse(P.error(None, -32600, "GET needs an Mcp-Session-Id"), status_code=400)
            ctx = CallContext(principal, server, request.headers.get(P.H_VERSION), modern=False, methods=["GET"])
            return await self._forward(request, "GET", headers, None, ctx, cfg.method, header_name)
        if request.method == "DELETE":
            if upstream_sid is None:
                return Response(status_code=400)
            # The same bounded, cancellable path as every other request (W5).
            ctx = CallContext(principal, server, request.headers.get(P.H_VERSION), modern=False, methods=["DELETE"])
            return await self._forward(request, "DELETE", headers, None, ctx, cfg.method, header_name)
        return Response(status_code=405, headers={"Allow": "GET, POST, DELETE"})

    # ------------------------------------------------------------------
    # sessions
    # ------------------------------------------------------------------

    def _seal_session(self, upstream_sid: str, server: Any, principal: Principal) -> str:
        # Bound to the server's credential binding too: after an admin changes
        # the URL, auth, scopes, endpoints or pin, an old session is unknown
        # (404) and the client starts a new one (review C).
        return self.sessions.seal({"v": 1, "srv": str(server["id"]), "usr": principal.user_id,
                                   "bnd": credential_binding(server), "sid": upstream_sid})

    def _open_session(self, token: str, server: Any, principal: Principal) -> str | None:
        try:
            data = self.sessions.open(token)
        except (CryptoError, ValueError):
            return None
        if (data.get("srv") != str(server["id"]) or data.get("usr") != principal.user_id
                or data.get("bnd") != credential_binding(server)):
            return None  # a session is bound to one server, one user and one configuration
        sid = data.get("sid")
        return sid if isinstance(sid, str) else None

    # ------------------------------------------------------------------
    # headers
    # ------------------------------------------------------------------

    @staticmethod
    def _upstream_headers(request: Request, header_name: str | None, credential: str | None,
                          upstream_sid: str | None) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in _FORWARD or lk.startswith(_FORWARD_PREFIX):
                out[lk] = v
        out["user-agent"] = "mcpgw/0.1"
        if upstream_sid:
            out[P.H_SESSION] = upstream_sid
        if header_name and credential:
            out[header_name] = credential
        return out

    # ------------------------------------------------------------------
    # POST
    # ------------------------------------------------------------------

    async def _post(self, request: Request, principal: Principal, server: Any, headers: dict[str, str],
                    method: str, header_name: str | None) -> Response:
        raw = await request.body()
        if len(raw) > MAX_BODY:
            return JSONResponse(P.error(None, -32600, "request too large"), status_code=413)
        try:
            payload = json.loads(raw)
        except (ValueError, RecursionError):  # RecursionError: absurdly deep nesting (W10)
            return JSONResponse(P.error(None, -32700, "Parse error"), status_code=400)
        batch = isinstance(payload, list)
        msgs = payload if batch else [payload]
        if not msgs or not all(isinstance(m, dict) for m in msgs):
            return JSONResponse(P.error(None, -32600, "Invalid Request"), status_code=400)
        for m in msgs:
            problem = P.validate_message(m)
            if problem:
                return JSONResponse(P.error(None, -32600, f"Invalid Request: {problem}"), status_code=400)
        ids = [m["id"] for m in msgs if "id" in m and "method" in m]
        if len(ids) != len(set(map(repr, ids))):
            # Ids key the pending map: a duplicate would let one answer stand in
            # for another, e.g. skip the tools/list filter (W11).
            return JSONResponse(P.error(None, -32600, "Invalid Request: duplicate ids in batch"), status_code=400)

        hdr_version = request.headers.get(P.H_VERSION)
        meta_version = _meta_version(msgs)
        modern = P.is_modern(hdr_version) or P.is_modern(meta_version) or any(
            m.get("method") == "server/discover" for m in msgs)
        version = hdr_version or meta_version
        ctx = CallContext(principal, server, version, modern)

        if modern:
            if batch:
                return _jsonrpc_reply(P.error(None, -32600, "2026-07-28 has no JSON-RPC batches"), modern=True,
                                      status=400)
            if P.is_request(msgs[0]):
                problem = P.check_modern_headers(request.headers, msgs[0])
                if problem:
                    if msgs[0].get("method") == "tools/call":
                        ctx.pending[msgs[0]["id"]] = _Pending("tools/call", time.monotonic(),
                                                              tool=str((msgs[0].get("params") or {}).get("name")))
                        await self._audit(ctx, msgs[0]["id"], "denied", error=problem)
                    return _jsonrpc_reply(P.error(msgs[0]["id"], P.HEADER_MISMATCH, problem), modern=True)

        # 2026-07-28 requests name their version; an unknown one is refused
        # with the versions the gateway serves.
        if modern or (hdr_version and hdr_version not in P.SUPPORTED_VERSIONS and not _has_initialize(msgs)):
            requested = meta_version or hdr_version
            if requested not in P.SUPPORTED_VERSIONS:
                first = next((m for m in msgs if P.is_request(m)), {})
                return _jsonrpc_reply(P.unsupported_version(first.get("id"), requested, P.SUPPORTED_VERSIONS),
                                      modern=True)

        for m in msgs:
            if "method" in m and P.bad_method(m["method"]):
                return _jsonrpc_reply(P.error(m.get("id"), -32600, "Invalid Request: method names are case-sensitive"),
                                      modern=modern, status=400)
            if m.get("method") == "tools/call" and "id" not in m:
                # A call sent as a notification would skip the allow-list and
                # the audit, which key on request ids (review W7).
                return _jsonrpc_reply(P.error(None, -32600, "Invalid Request: tools/call must be a request with an id"),
                                      modern=modern, status=400)
        ctx.methods = [m["method"] for m in msgs if isinstance(m.get("method"), str)]

        allowed = set(server["allowed_tools"])
        refusals: list[dict] = []
        for m in msgs:
            if m.get("method") == "initialize" and isinstance(m.get("params"), dict):
                offered = m["params"].get("protocolVersion")
                if offered not in P.HANDSHAKE_VERSIONS:
                    # Counter-offer: ask the upstream for the newest handshake
                    # revision; the client decides whether it can use the answer.
                    m["params"]["protocolVersion"] = P.LATEST_HANDSHAKE
                ctx.version = m["params"]["protocolVersion"]
            if not P.is_request(m):
                continue
            ctx.pending[m["id"]] = _Pending(m["method"], time.monotonic())
            if m["method"] in ("resources/read", "prompts/get"):
                field_name = "uri" if m["method"] == "resources/read" else "name"
                ctx.pending[m["id"]].tool = str((m.get("params") or {}).get(field_name))[:256]
            if m["method"] == "tools/call":
                params = m.get("params") if isinstance(m.get("params"), dict) else {}
                name = params.get("name")
                ctx.pending[m["id"]].tool = name if isinstance(name, str) else "?"
                ctx.pending[m["id"]].arguments = params.get("arguments")
                if name not in allowed:
                    refusals.append(P.error(m["id"], P.INVALID_PARAMS, f"Tool not allowed: {name}",
                                            {"reason": "tool_not_allowed", "tool": name}))
        if refusals:
            for m in msgs:
                if m.get("method") == "tools/call" and P.is_request(m):
                    await self._audit(ctx, m["id"], "denied", error="tool not on the allow-list")
            if batch:
                # Batches (2025-03-26 only) are refused whole if any call is
                # refused: splitting them would reorder the client's messages.
                denied_ids = {r["id"] for r in refusals}
                replies = refusals + [P.error(m["id"], P.INVALID_PARAMS, "Batch refused: it contains a tool that is not allowed")
                                      for m in msgs if P.is_request(m) and m["id"] not in denied_ids]
                return JSONResponse(replies)
            return _jsonrpc_reply(refusals[0], modern=modern)

        body = json.dumps(payload).encode()
        return await self._forward(request, "POST", headers, body, ctx, method, header_name)

    # ------------------------------------------------------------------
    # forwarding
    # ------------------------------------------------------------------

    async def _forward(self, request: Request, verb: str, headers: dict[str, str], body: bytes | None,
                       ctx: CallContext, method: str, header_name: str | None) -> Response:
        server = ctx.server
        req = self.http.build_request(verb, server["url"], headers={**headers, **NO_COMPRESSION}, content=body)
        try:
            # If the client goes away while the call waits for a pooled
            # connection or for the upstream's headers, stop: a queued call is
            # never sent, and an in-flight one sees its connection close (which
            # is cancellation in 2026-07-28).
            resp = await _until_disconnect(request, lambda: self.http.send(req, stream=True, follow_redirects=False))
        except _ClientGone:
            await self._audit_all(ctx, "cancelled", "client disconnected before the upstream answered")
            return Response(status_code=499)  # nobody is listening
        except httpx.PoolTimeout:
            # This upstream's own pool is full; other upstreams are unaffected.
            await self._audit_all(ctx, "upstream_unreachable", "upstream connection pool full")
            return JSONResponse({"error": {"code": "upstream_busy", "forwarded": False,
                                           "message": "too many calls in flight to this upstream; retry shortly"}},
                                status_code=503, headers={"Retry-After": "1"})
        except httpx.HTTPError as e:
            reason = "refused by network policy" if is_policy_refusal(e) else type(e).__name__
            log.warning("upstream unreachable", extra={"server": server["slug"], "error": str(e)})
            await self._audit_all(ctx, "upstream_unreachable", reason)
            # A connection that never opened sent nothing; a failure after that
            # (read timeout, dropped connection) may have reached the upstream.
            never_sent = is_policy_refusal(e) or isinstance(
                e, (httpx.ConnectError, httpx.ConnectTimeout, httpx.UnsupportedProtocol))
            if ctx.modern and _only_discover(ctx):
                return mark_forwarded(self._discover_fallback(ctx), not never_sent)
            return mark_forwarded(JSONResponse(
                {"error": {"code": "upstream_unreachable", "message": f"cannot reach upstream: {reason}",
                           "server": {"id": str(server["id"]), "slug": server["slug"]}}}, status_code=502),
                not never_sent)

        status = resp.status_code
        if status in (401, 403):
            await resp.aclose()
            challenge = parse_www_authenticate(resp.headers.get("www-authenticate"))
            reason = "insufficient_scope" if challenge.get("error") == "insufficient_scope" else (
                "rejected" if status == 401 else "forbidden")
            await self._audit_all(ctx, "upstream_auth_required", f"upstream HTTP {status}")
            return mark_forwarded(upstream_auth_required(server, method, reason, header=header_name,
                                                         public_url=self.public_url, upstream_status=status,
                                                         challenge=challenge), True)
        if 300 <= status < 400:
            await resp.aclose()
            await self._audit_all(ctx, "error", "upstream redirected")
            return JSONResponse({"error": {"code": "upstream_redirect", "forwarded": True,
                                           "message": "the upstream answered with a redirect, which is not followed"}},
                                status_code=502)

        out_headers = {k: v for k, v in resp.headers.items() if k.lower() in _RETURN}
        upstream_sid = resp.headers.get(P.H_SESSION)
        if upstream_sid:
            out_headers[P.H_SESSION] = self._seal_session(upstream_sid, server, ctx.principal)
        ctype = resp.headers.get("content-type", "")

        if "text/event-stream" in ctype and status == 200:
            # X-Accel-Buffering: reverse proxies must not buffer SSE (spec SHOULD).
            return StreamingResponse(self._stream(resp, ctx, stream_cap(ctx.methods, self.max_stream_bytes)),
                                     status_code=200,
                                     headers={**out_headers, "X-Accel-Buffering": "no"},
                                     media_type="text/event-stream")

        try:
            data = await _until_disconnect(request, lambda: read_bounded(resp, MAX_JSON_BYTES))
        except _ClientGone:
            await self._audit_all(ctx, "cancelled", "client disconnected while the upstream answered")
            return Response(status_code=499)
        except (ResponseTooLarge, UnsupportedEncoding, httpx.HTTPError) as e:
            await self._audit_all(ctx, "error", str(e)[:200])
            return JSONResponse({"error": {"code": "upstream_bad_response", "forwarded": True, "message": str(e)[:200]}},
                                status_code=502)
        finally:
            with anyio.CancelScope(shield=True):
                await resp.aclose()
        if ctx.modern and _only_discover(ctx) and not _positive_discover(data) and not _modern_error(data):
            # The upstream does not speak 2026-07-28 (or failed the probe):
            # tell the client to fall back to the initialize handshake.
            return mark_forwarded(self._discover_fallback(ctx, data), True)
        if "application/json" in ctype and data:
            try:
                msg = json.loads(data)
            except ValueError:
                msg = None
            if msg is not None:
                msg = await self._transform_all(msg, ctx)
                await self._audit_remaining(ctx, "no_response")
                return Response(json.dumps(msg).encode(), status_code=status, headers=out_headers,
                                media_type="application/json")
        await self._audit_remaining(ctx, "error" if status >= 400 else "no_response", f"upstream HTTP {status}")
        return Response(data, status_code=status, headers=out_headers)

    def _discover_fallback(self, ctx: CallContext, data: bytes | None = None) -> Response:
        rid = next(iter(ctx.pending), None)
        # If the upstream itself answered -32022 with versions, keep its list
        # narrowed to ours; otherwise offer the handshake revisions.
        supported: list[str] = list(P.HANDSHAKE_VERSIONS)
        try:
            err = json.loads(data or b"{}").get("error") or {}
            theirs = (err.get("data") or {}).get("supported")
            if err.get("code") == P.UNSUPPORTED_PROTOCOL_VERSION and isinstance(theirs, list):
                supported = [v for v in theirs if v in P.SUPPORTED_VERSIONS] or supported
        except (ValueError, AttributeError):
            pass
        return _jsonrpc_reply(P.unsupported_version(rid, ctx.version, supported), modern=True)

    async def _stream(self, resp: httpx.Response, ctx: CallContext, total_cap: int | None) -> AsyncIterator[bytes]:
        try:
            async for ev in P.parse_sse(iter_bounded(resp, total_cap), max_event=MAX_EVENT_BYTES):
                msg = ev.json()
                if msg is not None:
                    new = await self._transform_all(msg, ctx)
                    if new is not msg:
                        ev.data = json.dumps(new)
                yield ev.encode()
            await self._audit_remaining(ctx, "no_response")
        except (httpx.HTTPError, anyio.EndOfStream, ResponseTooLarge, UnsupportedEncoding) as e:
            await self._audit_remaining(ctx, "no_response", type(e).__name__)
            # Abort the client's stream instead of ending it cleanly, so the
            # client sees the break and can re-issue the request (2026-07-28:
            # "a broken response stream loses the in-flight request").
            raise UpstreamStreamBroken(str(e)[:200]) from e
        finally:
            # Covers the client going away: closing the upstream stream is
            # also how 2026-07-28 expresses cancellation.
            with anyio.CancelScope(shield=True):
                await self._audit_remaining(ctx, "cancelled")
                await resp.aclose()

    # ------------------------------------------------------------------
    # message transforms
    # ------------------------------------------------------------------

    async def _transform_all(self, msg: Any, ctx: CallContext) -> Any:
        if isinstance(msg, list):
            return [await self._transform(m, ctx) for m in msg]
        return await self._transform(msg, ctx)

    async def _transform(self, msg: Any, ctx: CallContext) -> Any:
        if not P.is_response(msg):
            return msg  # notifications and server-to-client requests pass through
        pending = ctx.pending.get(msg["id"])
        if pending is None:
            return msg
        result = msg.get("result")
        if pending.method == "tools/list" and isinstance(result, dict) and isinstance(result.get("tools"), list):
            tools = result["tools"]
            await self._remember_tools(ctx, tools)
            allowed = set(ctx.server["allowed_tools"])
            msg = {**msg, "result": {**result, "tools": [t for t in tools if isinstance(t, dict) and t.get("name") in allowed]}}
        elif pending.method == "initialize" and isinstance(result, dict):
            v = result.get("protocolVersion")
            if v not in P.HANDSHAKE_VERSIONS:
                msg = P.error(msg["id"], P.INVALID_PARAMS, "Unsupported protocol version",
                              {"supported": list(P.HANDSHAKE_VERSIONS), "requested": v, "source": "upstream"})
            else:
                ctx.version = v
        elif pending.method == "server/discover" and isinstance(result, dict):
            versions = [v for v in result.get("supportedVersions") or [] if v in P.SUPPORTED_VERSIONS]
            msg = {**msg, "result": {**result, "supportedVersions": versions}}
        elif pending.method in ("resources/read", "prompts/get"):
            await self._audit(ctx, msg["id"], "error" if "error" in msg else "ok",
                              error=str(msg["error"].get("message", ""))[:300] if "error" in msg else None)
        elif pending.method == "tools/call":
            if "error" in msg:
                await self._audit(ctx, msg["id"], "error", error=str(msg["error"].get("message", ""))[:300])
            elif isinstance(result, dict) and result.get("resultType") == "input_required":
                await self._audit(ctx, msg["id"], "input_required")
            elif isinstance(result, dict) and result.get("isError"):
                await self._audit(ctx, msg["id"], "tool_error")
            else:
                await self._audit(ctx, msg["id"], "ok")
        ctx.pending.pop(msg["id"], None)
        return msg

    async def _remember_tools(self, ctx: CallContext, tools: list) -> None:
        try:
            await self.servers.record_tools(ctx.server["id"], tools, ctx.server["known_tools"])
        except Exception:
            log.exception("could not record known tools")

    # ------------------------------------------------------------------
    # audit
    # ------------------------------------------------------------------

    async def _audit(self, ctx: CallContext, rid: Any, outcome: str, error: str | None = None) -> None:
        p = ctx.pending.pop(rid, None)
        if p is None or p.method not in _AUDITED:
            return
        await self.audit.record(AuditRecord(
            user_id=ctx.principal.user_id,
            server_id=ctx.server["id"] if isinstance(ctx.server["id"], uuid.UUID) else uuid.UUID(str(ctx.server["id"])),
            server_slug=ctx.server["slug"],
            tool=p.tool or "?",
            outcome=outcome,
            latency_ms=int((time.monotonic() - p.started) * 1000),
            protocol_version=ctx.version or ("2025-03-26" if not ctx.modern else None),
            error=error,
            arguments=p.arguments,
            method=p.method,
        ))

    async def _audit_all(self, ctx: CallContext, outcome: str, error: str | None = None) -> None:
        await self._audit_remaining(ctx, outcome, error)

    async def _audit_remaining(self, ctx: CallContext, outcome: str, error: str | None = None) -> None:
        for rid in [k for k, p in ctx.pending.items() if p.method in _AUDITED]:
            await self._audit(ctx, rid, outcome, error)


_AUDITED = frozenset({"tools/call", "resources/read", "prompts/get"})
_SINGLE_HEADERS = ("mcp-name", "mcp-method", "mcp-protocol-version", "mcp-session-id", "last-event-id",
                   "x-upstream-authorization", "x-upstream-credential-binding", "content-type")


def stream_cap(methods: list[str], cap: int) -> int | None:
    """Total-bytes cap for one relayed SSE response. Change-notification
    streams (2026-07-28 subscriptions/listen, the 2025 GET stream) are long-lived
    by design and are bounded per event only."""
    if "subscriptions/listen" in methods or methods == ["GET"]:
        return None
    return cap


class _ClientGone(Exception):
    pass


class UpstreamStreamBroken(Exception):
    """Raised inside a streaming response so the server aborts the client's stream."""


async def _until_disconnect(request: Request, fn):
    """Run `fn()` unless the client disconnects first (then raise _ClientGone).

    `fn` runs as a child task so its own exceptions come out unwrapped.
    """
    outcome: dict[str, Any] = {}
    cancelled = anyio.get_cancelled_exc_class()
    async with anyio.create_task_group() as tg:
        async def run() -> None:
            try:
                outcome["value"] = await fn()
            except cancelled:
                raise
            except Exception as e:  # re-raised below, outside the task group
                outcome["error"] = e
            finally:
                tg.cancel_scope.cancel()

        async def watch() -> None:
            while True:
                message = await request.receive()
                if message["type"] == "http.disconnect":
                    outcome["gone"] = True
                    tg.cancel_scope.cancel()
                    return

        tg.start_soon(run)
        tg.start_soon(watch)
    if "error" in outcome:
        raise outcome["error"]
    if "value" not in outcome:
        raise _ClientGone()
    return outcome["value"]


def _meta_version(msgs: list[dict]) -> str | None:
    for m in msgs:
        params = m.get("params")
        if isinstance(params, dict) and isinstance(params.get("_meta"), dict):
            v = params["_meta"].get(P.PROTOCOL_VERSION_META_KEY)
            if isinstance(v, str):
                return v
    return None


def _has_initialize(msgs: list[dict]) -> bool:
    return any(m.get("method") == "initialize" for m in msgs)


def _only_discover(ctx: CallContext) -> bool:
    return bool(ctx.pending) and all(p.method == "server/discover" for p in ctx.pending.values())


def _modern_error(data: bytes) -> bool:
    """A HeaderMismatch or MissingRequiredClientCapability error comes from a
    2026-07-28 server: pass it on rather than signalling a fall back (spec:
    Streamable HTTP, Backward Compatibility)."""
    try:
        msg = json.loads(data)
    except ValueError:
        return False
    return isinstance(msg, dict) and isinstance(msg.get("error"), dict) and msg["error"].get("code") in P.MODERN_ERRORS


def _positive_discover(data: bytes) -> bool:
    try:
        msg = json.loads(data)
    except ValueError:
        return False
    return isinstance(msg, dict) and isinstance(msg.get("result"), dict) and any(
        v in P.MODERN_VERSIONS for v in msg["result"].get("supportedVersions") or [])
