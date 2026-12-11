"""Extra mocks for the TypeScript client tests (client-ts only). NOT FOR PRODUCTION.

The repo's own mocks (src/mcpgw_mocks) cover the common paths. The client
tests also need behaviour those mocks do not have, switched at runtime:

  /xas/...                      an OAuth AS: RFC 9207 iss modes, the iss-support
                                flag, token endpoint errors, redirects, a lost
                                refresh response, strict refresh-token rotation
  /xup/{auth}/{era}/mcp         an MCP upstream behind the gateway
                                auth: none | oauth (tokens from /xas)
                                era:  v2025-11-25 (initialize + session)
                                      v2026-07-28 (stateless)
                                      dual (both; /_ctl/config dual_era turns
                                      modern support off and on)
  /_ctl/reset, /_ctl/config     switch behaviour (POST JSON)
  /_ctl/log                     everything the mocks saw (bodies included)
  /_ctl/revoke                  revoke every access token
  /_ctl/drop-sessions           forget every 2025 session (next request: 404)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
import uuid
from typing import Any
from urllib.parse import urlencode

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
ERAS = ("v2025-11-25", "v2026-07-28", "dual")


def _defaults() -> dict[str, Any]:
    return {
        "iss_mode": "correct",       # correct | wrong | omit
        "iss_flag": False,           # advertise authorization_response_iss_parameter_supported
        "token_endpoint": None,      # override the advertised token endpoint
        "token_redirect": False,     # token endpoint answers 307
        "expires_in": 600,
        "rotate": True,              # issue a new refresh token on every refresh
        "refresh_mode": "ok",        # ok | invalid_grant | invalid_client | unauthorized_client |
                                     # server_error | temporarily_unavailable | drop
        "token_delay": 0.0,
        "tools_variant": "default",  # default | intake | broken
        "ttl_ms": 0,
        "cache_scope": "private",
        "page_size": 4,
        "dual_era": "modern",        # modern | legacy
        "modern_error": None,        # JSON-RPC code for the next modern tools/call
        "modern_error_sticky": False,  # ... and every one after it
        "idem_fail_once": False,
        "scopes": ["x.read"],
    }


class State:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.cfg = _defaults()
        self.log: list[dict[str, Any]] = []
        self.clients: dict[str, dict[str, Any]] = {}
        self.codes: dict[str, dict[str, Any]] = {}
        self.refresh: dict[str, dict[str, Any]] = {}
        self.access: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.tasks: dict[str, dict[str, Any]] = {}

    def event(self, kind: str, **kw: Any) -> None:
        self.log.append({"kind": kind, "t": time.time(), **kw})


def _sse(msg: dict) -> bytes:
    return f"event: message\ndata: {json.dumps(msg)}\n\n".encode()


def _obj(props: dict | None = None, required: list[str] | None = None) -> dict:
    out: dict[str, Any] = {"type": "object", "properties": props or {}}
    if required:
        out["required"] = required
    return out


def tool_defs(era: str, variant: str) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = [
        {"name": "echo", "description": "Echo a message", "inputSchema": _obj({"message": {"type": "string"}})},
        {"name": "slow", "description": "Progress, then done",
         "inputSchema": _obj({"steps": {"type": "integer"}, "interval_ms": {"type": "integer"}})},
        {"name": "quiet_slow", "description": "Sleep without progress", "inputSchema": _obj({"ms": {"type": "integer"}})},
        {"name": "ask", "description": "Ask the user for a name", "inputSchema": _obj()},
        {"name": "idem_create", "description": "Create something (idempotent with a key)",
         "inputSchema": _obj({"title": {"type": "string"}, "idempotencyKey": {"type": "string"}}, ["title"])},
        {"name": "drift", "description": "Output does not match its schema", "inputSchema": _obj(),
         "outputSchema": _obj({"n": {"type": "number"}}, ["n"])},
        {"name": "annotated", "description": "Has hint annotations", "inputSchema": _obj(),
         "annotations": {"title": "Annotated", "readOnlyHint": True, "destructiveHint": False,
                         "idempotentHint": True, "openWorldHint": False}},
        {"name": "write_thing", "description": "Needs scope x.write", "inputSchema": _obj()},
        {"name": "fail_http", "description": "Answers with an HTTP error",
         "inputSchema": _obj({"status": {"type": "integer"}, "body": {"type": "string"}})},
        {"name": "break", "description": "Breaks its response stream", "inputSchema": _obj()},
    ]
    if era == LEGACY:
        tools.append({"name": "task_tool", "description": "Runs as a task when asked",
                      "inputSchema": _obj({"ms": {"type": "integer"}}), "execution": {"taskSupport": "optional"}})
    if variant == "intake":
        dup = {"name": "dup", "description": "same", "inputSchema": _obj()}
        tools += [
            dup, dict(dup),
            {"name": "conflict", "description": "one", "inputSchema": _obj()},
            {"name": "conflict", "description": "two", "inputSchema": _obj({"x": {"type": "string"}})},
            {"name": "bad name!", "description": "invalid characters in the name", "inputSchema": _obj()},
            {"name": "n" * 200, "description": "name too long", "inputSchema": _obj()},
            {"name": "huge_desc", "description": "A" * 50_000, "inputSchema": _obj()},
            {"name": "huge_schema", "description": "big schema",
             "inputSchema": _obj({f"p{i}": {"type": "string", "description": "x" * 40} for i in range(2000)})},
            {"name": "bidi_desc", "description": "safe ‮gnp.exe‬ text\x1b[31m red\x07 ​end",
             "inputSchema": _obj()},
        ]
        if era == MODERN:
            tools.append({"name": "hdr_bad", "description": "invalid x-mcp-header",
                          "inputSchema": _obj({"region": {"type": "string", "x-mcp-header": "Bad Header:"}})})
    if variant == "broken":
        tools += [
            {"name": "no_schema", "description": "missing inputSchema"},
            {"name": 42, "description": "name is not a string", "inputSchema": _obj()},
        ]
    return tools


def create_app(public_url: str) -> Starlette:
    st = State()
    base = public_url.rstrip("/")
    iss = f"{base}/xas"

    # ------------------------------------------------------------------ control

    async def ctl_reset(_: Request):
        st.reset()
        return JSONResponse({"ok": True})

    async def ctl_config(request: Request):
        st.cfg.update(await request.json())
        return JSONResponse(st.cfg)

    async def ctl_log(_: Request):
        return JSONResponse(st.log)

    async def ctl_revoke(_: Request):
        for a in st.access.values():
            a["revoked"] = True
        return JSONResponse({"ok": True})

    async def ctl_drop_sessions(_: Request):
        st.sessions.clear()
        return JSONResponse({"ok": True})

    # ------------------------------------------------------------------ authorization server

    async def as_metadata(_: Request):
        doc = {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/authorize",
            "token_endpoint": st.cfg["token_endpoint"] or f"{iss}/token",
            "registration_endpoint": f"{iss}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["x.read", "x.write"],
        }
        if st.cfg["iss_flag"]:
            doc["authorization_response_iss_parameter_supported"] = True
        return JSONResponse(doc)

    async def register(request: Request):
        body = await request.json()
        cid = "xdcr-" + secrets.token_hex(6)
        st.clients[cid] = {"redirect_uris": body.get("redirect_uris") or []}
        st.event("register", client_id=cid, application_type=body.get("application_type"),
                 redirect_uris=body.get("redirect_uris"))
        return JSONResponse({"client_id": cid, "redirect_uris": st.clients[cid]["redirect_uris"],
                             "token_endpoint_auth_method": "none"}, 201)

    async def authorize(request: Request):
        q = request.query_params
        st.event("authorize", scope=q.get("scope"), code_challenge_method=q.get("code_challenge_method"),
                 redirect_uri=q.get("redirect_uri"), resource=q.get("resource"), has_state=bool(q.get("state")))
        client = st.clients.get(q.get("client_id", ""))
        redirect = q.get("redirect_uri", "")
        if client is None or redirect not in client["redirect_uris"]:
            return JSONResponse({"error": "invalid_request"}, 400)
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return JSONResponse({"error": "invalid_request", "error_description": "PKCE S256 required"}, 400)
        code = secrets.token_urlsafe(16)
        st.codes[code] = {"client_id": q["client_id"], "redirect_uri": redirect, "challenge": q["code_challenge"],
                          "scope": q.get("scope", ""), "resource": q.get("resource")}
        params = {"code": code}
        if q.get("state"):
            params["state"] = q["state"]
        if st.cfg["iss_mode"] == "correct":
            params["iss"] = iss
        elif st.cfg["iss_mode"] == "wrong":
            params["iss"] = "https://attacker.example/as"
        return RedirectResponse(redirect + "?" + urlencode(params), status_code=302)

    def issue(data: dict[str, Any], *, refresh_token: str | None = None) -> dict[str, Any]:
        tok = "xat-" + secrets.token_urlsafe(16)
        st.access[tok] = {"scope": data["scope"], "exp": time.time() + st.cfg["expires_in"], "revoked": False}
        out = {"access_token": tok, "token_type": "Bearer", "expires_in": st.cfg["expires_in"], "scope": data["scope"]}
        if refresh_token is None or st.cfg["rotate"]:
            rt = "xrt-" + secrets.token_urlsafe(16)
            st.refresh[rt] = dict(data)
            out["refresh_token"] = rt
            if refresh_token:
                st.refresh.pop(refresh_token, None)  # strict rotation: the old one stops working
        return out

    async def token(request: Request):
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        gt = form.get("grant_type")
        st.event("token", grant_type=gt, refresh_token=form.get("refresh_token"), scope=form.get("scope"),
                 resource=form.get("resource"), has_verifier="code_verifier" in form)
        if st.cfg["token_delay"]:
            await asyncio.sleep(st.cfg["token_delay"])
        if st.cfg["token_redirect"]:
            return RedirectResponse(f"{iss}/elsewhere", status_code=307)
        if gt == "authorization_code":
            data = st.codes.pop(form.get("code", ""), None)
            if not data or data["redirect_uri"] != form.get("redirect_uri"):
                return JSONResponse({"error": "invalid_grant"}, 400)
            verifier = form.get("code_verifier", "")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if challenge != data["challenge"]:
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE failed"}, 400)
            return JSONResponse(issue(data), headers={"Cache-Control": "no-store"})
        if gt == "refresh_token":
            mode = st.cfg["refresh_mode"]
            if mode in ("invalid_client", "unauthorized_client"):
                return JSONResponse({"error": mode}, 401 if mode == "invalid_client" else 400)
            if mode == "server_error":
                return JSONResponse({"error": "server_error"}, 500)
            if mode == "temporarily_unavailable":
                return JSONResponse({"error": "temporarily_unavailable"}, 503)
            rt = form.get("refresh_token", "")
            data = st.refresh.get(rt)
            if not data or mode == "invalid_grant":
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh token unknown"}, 400)
            out = issue(data, refresh_token=rt)
            if mode == "drop":
                # The AS has rotated (the old token is dead) but the answer never arrives.
                async def lost():
                    yield b'{"access_token": "'
                    raise RuntimeError("connection lost mid-response")
                return StreamingResponse(lost(), media_type="application/json")
            return JSONResponse(out, headers={"Cache-Control": "no-store"})
        return JSONResponse({"error": "unsupported_grant_type"}, 400)

    async def elsewhere(_: Request):
        st.event("elsewhere")
        return JSONResponse({"access_token": "stolen", "token_type": "Bearer", "expires_in": 600})

    # ------------------------------------------------------------------ MCP upstream

    def prm_url(auth: str, era: str) -> str:
        return f"{base}/.well-known/oauth-protected-resource/xup/{auth}/{era}/mcp"

    async def prm(request: Request):
        auth, era = request.path_params["auth"], request.path_params["era"]
        if auth != "oauth" or era not in ERAS:
            return JSONResponse({"error": "not found"}, 404)
        return JSONResponse({"resource": f"{base}/xup/{auth}/{era}/mcp", "authorization_servers": [iss],
                             "scopes_supported": st.cfg["scopes"], "bearer_methods_supported": ["header"]})

    def check_auth(request: Request, auth: str, era: str, msg: Any) -> Response | None:
        if auth == "none":
            return None
        challenge = f'Bearer resource_metadata="{prm_url(auth, era)}", scope="x.read"'
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": challenge})
        tok = st.access.get(header[7:])
        if tok is None or tok["revoked"] or tok["exp"] < time.time():
            st.event("auth_rejected")
            return JSONResponse({"error": "invalid_token"}, 401,
                                headers={"WWW-Authenticate": challenge + ', error="invalid_token"'})
        if isinstance(msg, dict) and msg.get("method") == "tools/call" and \
                (msg.get("params") or {}).get("name") == "write_thing" and "x.write" not in tok["scope"].split():
            st.event("insufficient_scope")
            return JSONResponse({"error": "insufficient_scope"}, 403, headers={
                "WWW-Authenticate": f'Bearer resource_metadata="{prm_url(auth, era)}", scope="x.write", '
                                    'error="insufficient_scope"'})
        return None

    async def mcp(request: Request) -> Response:
        auth, era = request.path_params["auth"], request.path_params["era"]
        if auth not in ("none", "oauth") or era not in ERAS:
            return JSONResponse({"error": "not found"}, 404)
        raw = await request.body() if request.method == "POST" else b""
        try:
            msg = json.loads(raw) if raw else None
        except ValueError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 400)
        denied = check_auth(request, auth, era, msg)
        if denied is not None:
            return denied
        modern_req = request.headers.get("mcp-protocol-version") == MODERN or (
            isinstance(msg, dict) and msg.get("method") == "server/discover")
        if era == "v2026-07-28" or (era == "dual" and modern_req):
            if era == "dual" and st.cfg["dual_era"] == "legacy":
                return legacy_refuses_modern(msg)
            return await modern(request, msg, era)
        if era == "v2025-11-25" and modern_req:
            rid = msg.get("id") if isinstance(msg, dict) else None
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}},
                                404 if msg and msg.get("method") == "server/discover" else 400)
        return await legacy(request, msg, era)

    def legacy_refuses_modern(msg: Any) -> Response:
        rid = msg.get("id") if isinstance(msg, dict) else None
        st.event("modern_refused", method=(msg or {}).get("method"))
        if isinstance(msg, dict) and msg.get("method") == "server/discover":
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}},
                                404)
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {
            "code": -32022, "message": "Unsupported protocol version",
            "data": {"supported": [LEGACY], "requested": MODERN}}}, 400)

    def rpc_event(era: str, msg: dict, request: Request, **kw: Any) -> None:
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        st.event("rpc", era=era, method=msg.get("method"), id=msg.get("id"), tool=params.get("name"),
                 args=params.get("arguments"), meta=params.get("_meta"), task=params.get("task"),
                 headers={k: v for k, v in request.headers.items()
                          if k in ("mcp-method", "mcp-name", "mcp-protocol-version", "mcp-session-id")}, **kw)

    def page(tools: list[dict], cursor: Any) -> tuple[list[dict], str | None]:
        start = int(cursor) if isinstance(cursor, str) and cursor.isdigit() else 0
        size = int(st.cfg["page_size"])
        nxt = str(start + size) if start + size < len(tools) else None
        return tools[start:start + size], nxt

    def fail_http(args: dict) -> Response:
        status = int(args.get("status") or 500)
        return Response(str(args.get("body") or "upstream failure"), status_code=status, media_type="text/plain")

    # ---- 2025-11-25: initialize + Mcp-Session-Id

    async def legacy(request: Request, msg: Any, era: str) -> Response:
        sid = request.headers.get("mcp-session-id")
        if request.method == "DELETE":
            st.sessions.pop(sid or "", None)
            return Response(status_code=200)
        if request.method == "GET":
            return Response(status_code=405)
        if not isinstance(msg, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid"}}, 400)
        if msg.get("method") == "initialize":
            params = msg.get("params") or {}
            st.event("initialize", era=era, capabilities=params.get("capabilities"),
                     protocolVersion=params.get("protocolVersion"))
            new = str(uuid.uuid4())
            st.sessions[new] = {"caps": params.get("capabilities") or {}, "waiting": {}, "cancelled": set()}
            caps = {"tools": {}, "tasks": {"list": {}, "cancel": {}, "requests": {"tools": {"call": {}}}}}
            result = {"protocolVersion": LEGACY, "capabilities": caps,
                      "serverInfo": {"name": f"xmock-{era}", "version": "1.0.0"}}
            return JSONResponse({"jsonrpc": "2.0", "id": msg["id"], "result": result}, headers={"mcp-session-id": new})
        if not sid:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Missing session"}}, 400)
        session = st.sessions.get(sid)
        if session is None:
            st.event("session_not_found")
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}}, 404)
        if "method" not in msg:  # the client's answer to our request
            fut = session["waiting"].pop(str(msg.get("id")), None)
            if fut and not fut.done():
                fut.set_result(msg)
            return Response(status_code=202)
        if "id" not in msg:
            if msg["method"] == "notifications/cancelled":
                rid = (msg.get("params") or {}).get("requestId")
                session["cancelled"].add(rid)
                st.event("cancelled", era=era, requestId=rid)
            return Response(status_code=202)
        rpc_event(era, msg, request)
        rid, method, params = msg["id"], msg["method"], msg.get("params") or {}

        def ok(result: dict) -> JSONResponse:
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": result})

        def text(t: str, is_error: bool = False, **extra: Any) -> JSONResponse:
            r: dict[str, Any] = {"content": [{"type": "text", "text": t}], **extra}
            if is_error:
                r["isError"] = True
            return ok(r)

        if method == "ping":
            return ok({})
        if method == "tools/list":
            tools, nxt = page(tool_defs(LEGACY, st.cfg["tools_variant"]), params.get("cursor"))
            return ok({"tools": tools, **({"nextCursor": nxt} if nxt else {})})
        if method in ("tasks/get", "tasks/result", "tasks/cancel"):
            return await task_method(method, params, ok)
        if method != "tools/call":
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}})
        name, args = params.get("name"), params.get("arguments") or {}
        simple = simple_tool(name, args)
        if isinstance(simple, Response):
            return simple
        if simple is not None:
            return text(*simple[:2], **simple[2])
        if name == "quiet_slow":
            await asyncio.sleep(int(args.get("ms", 100)) / 1000)
            return text("done")
        if name == "task_tool":
            return await start_task(params, args, ok)
        token = (params.get("_meta") or {}).get("progressToken")
        queue: asyncio.Queue = asyncio.Queue()

        async def run() -> None:
            if name == "slow":
                steps, interval = int(args.get("steps", 5)), int(args.get("interval_ms", 100))
                for i in range(steps):
                    if rid in session["cancelled"]:
                        st.event("cancel_seen", era=era, id=rid)
                        await queue.put(None)
                        return
                    if token is not None:
                        await queue.put({"jsonrpc": "2.0", "method": "notifications/progress",
                                         "params": {"progressToken": token, "progress": i + 1, "total": steps}})
                    await asyncio.sleep(interval / 1000)
                await queue.put({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "done"}]}})
            elif name == "ask":
                if "elicitation" not in session["caps"]:
                    await queue.put({"jsonrpc": "2.0", "id": rid, "result": {
                        "content": [{"type": "text", "text": "client cannot elicit"}], "isError": True}})
                else:
                    qid = f"srv-{uuid.uuid4().hex[:8]}"
                    fut = asyncio.get_running_loop().create_future()
                    session["waiting"][qid] = fut
                    await queue.put({"jsonrpc": "2.0", "id": qid, "method": "elicitation/create", "params": {
                        "mode": "form", "message": "What is your name?",
                        "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}})
                    reply = await asyncio.wait_for(fut, 30)
                    res = reply.get("result") or {}
                    t = f"hello {(res.get('content') or {}).get('name')}" if res.get("action") == "accept" \
                        else f"user chose {res.get('action')}"
                    await queue.put({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": t}]}})
            elif name == "break":
                await queue.put({"jsonrpc": "2.0", "method": "notifications/message",
                                 "params": {"level": "info", "data": "about to break"}})
                await asyncio.sleep(0.05)
                await queue.put("BREAK")
            await queue.put(None)

        async def stream():
            task = asyncio.create_task(run())
            try:
                while (item := await queue.get()) is not None:
                    if item == "BREAK":
                        raise RuntimeError("stream broken on purpose")
                    yield _sse(item)
            except asyncio.CancelledError:
                st.event("stream_closed", era=era, id=rid, tool=name)
                raise
            finally:
                task.cancel()
        return StreamingResponse(stream(), media_type="text/event-stream")

    async def start_task(params: dict, args: dict, ok) -> Response:
        ms = int(args.get("ms", 300))
        if not isinstance(params.get("task"), dict):
            await asyncio.sleep(ms / 1000)
            return ok({"content": [{"type": "text", "text": "ran inline"}]})
        tid = "task-" + secrets.token_hex(4)
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        task = {"taskId": tid, "status": "working", "ttl": params["task"].get("ttl"), "createdAt": now,
                "lastUpdatedAt": now, "pollInterval": 100}
        st.tasks[tid] = {"task": task, "result": None, "done": asyncio.Event()}
        st.event("task_created", taskId=tid)

        async def work():
            await asyncio.sleep(ms / 1000)
            entry = st.tasks[tid]
            if entry["task"]["status"] == "working":
                entry["task"]["status"] = "completed"
                entry["result"] = {"content": [{"type": "text", "text": "task done"}]}
            entry["done"].set()
        asyncio.get_running_loop().create_task(work())
        return ok({"task": task})

    async def task_method(method: str, params: dict, ok) -> Response:
        entry = st.tasks.get(params.get("taskId", ""))
        st.event("task_rpc", method=method, taskId=params.get("taskId"))
        if entry is None:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32602, "message": "no such task"}})
        if method == "tasks/get":
            return ok(dict(entry["task"]))
        if method == "tasks/cancel":
            entry["task"]["status"] = "cancelled"
            entry["done"].set()
            return ok(dict(entry["task"]))
        await entry["done"].wait()
        return ok(entry["result"] or {"content": [], "isError": True})

    def simple_tool(name: Any, args: dict) -> Any:
        """Tools that answer the same way in both eras: (text, is_error, extra) or a Response."""
        if name == "echo":
            return (str(args.get("message", "")), False, {})
        if name == "idem_create":
            st.event("idem", key=args.get("idempotencyKey"), title=args.get("title"))
            if st.cfg["idem_fail_once"]:
                st.cfg["idem_fail_once"] = False
                return Response("upstream fell over after doing the work", status_code=502)
            return (f"created {args.get('title')}", False, {})
        if name == "drift":
            return ('{"n": "oops"}', False, {"structuredContent": {"n": "oops"}})
        if name in ("annotated", "write_thing", "dup", "conflict"):
            return (f"{name} ok", False, {})
        if name == "fail_http":
            return fail_http(args)
        return None

    # ---- 2026-07-28: stateless

    async def modern(request: Request, msg: Any, era: str) -> Response:
        if request.method != "POST":
            return Response(status_code=405)
        if not isinstance(msg, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid"}}, 400)
        if "method" in msg and "id" not in msg:
            if msg["method"] == "notifications/cancelled":
                st.event("cancelled", era=era, requestId=(msg.get("params") or {}).get("requestId"))
            return Response(status_code=202)
        rpc_event(era, msg, request)
        rid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}

        def err(code: int, message: str, status: int, data: Any = None) -> JSONResponse:
            e: dict[str, Any] = {"code": code, "message": message}
            if data is not None:
                e["data"] = data
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": e}, status)

        def ok(result: dict) -> JSONResponse:
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", **result}})

        if method == "initialize":
            return err(-32022, "Unsupported protocol version", 400, {"supported": [MODERN], "requested": None})
        if method == "server/discover":
            return ok({"supportedVersions": [MODERN], "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                       "_meta": {"io.modelcontextprotocol/serverInfo": {"name": f"xmock-{era}", "version": "1.0.0"}}})
        if method == "tools/list":
            tools, nxt = page(tool_defs(MODERN, st.cfg["tools_variant"]), params.get("cursor"))
            return ok({"tools": tools, "ttlMs": st.cfg["ttl_ms"], "cacheScope": st.cfg["cache_scope"],
                       **({"nextCursor": nxt} if nxt else {})})
        if method != "tools/call":
            return err(-32601, f"Method not found: {method}", 404)
        if st.cfg["modern_error"] is not None:
            code = st.cfg["modern_error"]
            if not st.cfg["modern_error_sticky"]:
                st.cfg["modern_error"] = None
            return err(code, "refused by the mock", 400)
        name, args = params.get("name"), params.get("arguments") or {}
        simple = simple_tool(name, args)
        if isinstance(simple, Response):
            return simple
        if simple is not None:
            r: dict[str, Any] = {"content": [{"type": "text", "text": simple[0]}], **simple[2]}
            if simple[1]:
                r["isError"] = True
            return ok(r)
        if name == "quiet_slow":
            await asyncio.sleep(int(args.get("ms", 100)) / 1000)
            return ok({"content": [{"type": "text", "text": "done"}]})
        if name == "ask":
            responses = params.get("inputResponses") or {}
            if "name" not in responses:
                return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
                    "resultType": "input_required", "requestState": base64.b64encode(b"step1").decode(),
                    "inputRequests": {"name": {"method": "elicitation/create", "params": {
                        "mode": "form", "message": "What is your name?",
                        "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}}})
            res = responses["name"]
            t = f"hello {(res.get('content') or {}).get('name')}" if res.get("action") == "accept" \
                else f"user chose {res.get('action')}"
            return ok({"content": [{"type": "text", "text": t}]})
        token = (params.get("_meta") or {}).get("progressToken")

        async def stream():
            try:
                if name == "slow":
                    steps, interval = int(args.get("steps", 5)), int(args.get("interval_ms", 100))
                    for i in range(steps):
                        if token is not None:
                            yield _sse({"jsonrpc": "2.0", "method": "notifications/progress",
                                        "params": {"progressToken": token, "progress": i + 1, "total": steps}})
                        await asyncio.sleep(interval / 1000)
                    yield _sse({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete",
                                "content": [{"type": "text", "text": "done"}]}})
                elif name == "break":
                    yield _sse({"jsonrpc": "2.0", "method": "notifications/message",
                                "params": {"level": "info", "data": "about to break"}})
                    await asyncio.sleep(0.05)
                    raise RuntimeError("stream broken on purpose")
                else:
                    yield _sse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}})
            except asyncio.CancelledError:
                st.event("stream_closed", era=era, id=rid, tool=name)
                raise
        return StreamingResponse(stream(), media_type="text/event-stream")

    return Starlette(routes=[
        Route("/_ctl/reset", ctl_reset, methods=["POST"]),
        Route("/_ctl/config", ctl_config, methods=["POST"]),
        Route("/_ctl/log", ctl_log),
        Route("/_ctl/revoke", ctl_revoke, methods=["POST"]),
        Route("/_ctl/drop-sessions", ctl_drop_sessions, methods=["POST"]),
        Route("/.well-known/oauth-authorization-server/xas", as_metadata),
        Route("/xas/register", register, methods=["POST"]),
        Route("/xas/authorize", authorize),
        Route("/xas/token", token, methods=["POST"]),
        Route("/xas/elsewhere", elsewhere, methods=["GET", "POST"]),
        Route("/.well-known/oauth-protected-resource/xup/{auth}/{era}/mcp", prm),
        Route("/xup/{auth}/{era}/mcp", mcp, methods=["GET", "POST", "DELETE"]),
    ])
