"""Mock upstream MCP servers for tests and `docker compose up`. NOT FOR PRODUCTION.

Routes: /{auth}/{flavor}/mcp
  auth:   none | oauth | oauth-nopkce | apikey
  flavor: v2025-03-26 | v2025-06-18 | v2025-11-25   (initialize handshake, stateful Mcp-Session-Id)
          v2026-07-28                              (stateless per-request envelope, modern only)

Each flavor speaks exactly one revision, so the gateway's negotiation can be
tested against each. Tools:
  echo, add          plain calls
  counter            per-session state (stateless flavor: always 1)
  slow               progress notifications, honours cancellation
  elicit             asks the user via elicitation (2025-06-18+); InputRequiredResult on 2026-07-28
  sample, roots      server-to-client sampling/createMessage and roots/list (handshake flavors)
  add_tool           adds a `bonus` tool and sends notifications/tools/list_changed
  danger             a tool for allow-list tests

/_inspect/requests returns the headers of recent requests (tests use it to
prove the gateway's Authorization header never arrives here).

A separate app built on the official MCP SDK (`sdk_app`) serves /mcp.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import uuid
from collections import deque
from typing import Any

import httpx2 as httpx
import jwt
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

FLAVORS = {"v2025-03-26": "2025-03-26", "v2025-06-18": "2025-06-18", "v2025-11-25": "2025-11-25",
           "v2026-07-28": "2026-07-28"}
AUTHS = ("none", "oauth", "oauth-nopkce", "apikey")
MODERN = "2026-07-28"
API_KEY_HEADER = "x-api-key"


def _tools(version: str, extra: bool) -> list[dict[str, Any]]:
    obj = {"type": "object"}
    tools = [
        {"name": "echo", "description": "Echo a message", "inputSchema": {**obj, "properties": {"message": {"type": "string"}}}},
        {"name": "add", "description": "Add two numbers", "inputSchema": {**obj, "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}},
        {"name": "counter", "description": "Count calls in this session", "inputSchema": obj},
        {"name": "slow", "description": "Report progress, then finish", "inputSchema": {**obj, "properties": {"steps": {"type": "integer"}}}},
        {"name": "add_tool", "description": "Add the bonus tool", "inputSchema": obj},
        {"name": "danger", "description": "Deletes everything (mock)", "inputSchema": obj},
    ]
    if version >= "2025-06-18":
        tools.append({"name": "elicit", "description": "Ask the user for a name", "inputSchema": obj})
    if version != MODERN:
        tools.append({"name": "sample", "description": "Ask the client's model", "inputSchema": obj})
        tools.append({"name": "roots", "description": "List the client's roots", "inputSchema": obj})
    if extra:
        tools.append({"name": "bonus", "description": "Appeared after list_changed", "inputSchema": obj})
    return tools


class Session:
    def __init__(self, version: str):
        self.version = version
        self.counter = 0
        self.extra_tool = False
        self.waiting: dict[str, asyncio.Future] = {}
        self.cancelled: set[Any] = set()


def _sse(msg: dict) -> bytes:
    return f"event: message\ndata: {json.dumps(msg)}\n\n".encode()


def create_app(*, as_url: str | None = None, api_keys: list[str] | None = None,
               public_url: str | None = None) -> Starlette:
    sessions: dict[str, Session] = {}
    inspect: deque[dict[str, Any]] = deque(maxlen=200)
    api_keys = api_keys or ["mock-key-alice", "mock-key-bob"]
    jwks_cache: dict[str, Any] = {}

    def base(request: Request) -> str:
        return (public_url or str(request.base_url)).rstrip("/")

    def as_base(request: Request) -> str:
        return (as_url or os.environ.get("MOCK_AS_URL") or "http://127.0.0.1:9000").rstrip("/")

    # ------------------------------------------------------------- auth

    async def check_auth(request: Request, auth: str, flavor: str) -> Response | None:
        resource = f"{base(request)}/{auth}/{flavor}/mcp"
        if auth == "none":
            return None
        if auth == "apikey":
            value = request.headers.get(API_KEY_HEADER, "")
            if value.startswith("Key ") and value[4:] in api_keys:
                return None
            return JSONResponse({"error": "invalid api key"}, 401)
        prm = f"{base(request)}/.well-known/oauth-protected-resource/{auth}/{flavor}/mcp"
        challenge = f'Bearer resource_metadata="{prm}", scope="mcp.read"'
        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            return JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": challenge})
        token = header[7:]
        as_name = "main" if auth == "oauth" else "nopkce"
        try:
            key = await _key(request, as_name, jwt.get_unverified_header(token).get("kid"))
            claims = jwt.decode(token, key=key, algorithms=["RS256"], audience=resource,
                                issuer=f"{as_base(request)}/as/{as_name}")
        except Exception as e:  # noqa: BLE001 - any failure is a 401 here
            return JSONResponse({"error": "invalid_token", "detail": str(e)}, 401,
                                headers={"WWW-Authenticate": challenge + ', error="invalid_token"'})
        if "mcp.read" not in claims.get("scope", "").split():
            return JSONResponse({"error": "insufficient_scope"}, 403,
                                headers={"WWW-Authenticate": challenge + ', error="insufficient_scope"'})
        return None

    async def _key(request: Request, as_name: str, kid: str | None):
        if kid not in jwks_cache:
            async with httpx.AsyncClient(timeout=5) as c:
                r = await c.get(f"{as_base(request)}/as/{as_name}/jwks")
            for k in r.json()["keys"]:
                jwks_cache[k["kid"]] = jwt.PyJWK.from_dict(k).key
        return jwks_cache[kid]

    async def prm(request: Request):
        auth, flavor = request.path_params["auth"], request.path_params["flavor"]
        if auth not in ("oauth", "oauth-nopkce"):
            return JSONResponse({"error": "not found"}, 404)
        as_name = "main" if auth == "oauth" else "nopkce"
        return JSONResponse({
            "resource": f"{base(request)}/{auth}/{flavor}/mcp",
            "authorization_servers": [f"{as_base(request)}/as/{as_name}"],
            "scopes_supported": ["mcp.read", "mcp.write"],
            "bearer_methods_supported": ["header"],
        })

    # ------------------------------------------------------------- MCP

    async def mcp(request: Request) -> Response:
        auth, flavor = request.path_params["auth"], request.path_params["flavor"]
        if auth not in AUTHS or flavor not in FLAVORS:
            return JSONResponse({"error": "not found"}, 404)
        inspect.append({"path": request.url.path, "method": request.method,
                        "headers": {k: v for k, v in request.headers.items()}})
        denied = await check_auth(request, auth, flavor)
        if denied is not None:
            return denied
        version = FLAVORS[flavor]
        if version == MODERN:
            return await modern(request)
        return await handshake(request, version)

    # ---- 2025 revisions: initialize + Mcp-Session-Id

    async def handshake(request: Request, version: str) -> Response:
        sid = request.headers.get("mcp-session-id")
        if request.method == "DELETE":
            sessions.pop(sid or "", None)
            return Response(status_code=200)
        if request.method == "GET":
            if not sid or sid not in sessions:
                return Response(status_code=404 if sid else 400)
            if version == "2025-03-26":
                return Response(status_code=405)

            async def idle():
                yield b": open\n\n"
                await asyncio.sleep(0.2)
            return StreamingResponse(idle(), media_type="text/event-stream")
        try:
            payload = json.loads(await request.body())
        except ValueError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 400)
        msgs = payload if isinstance(payload, list) else [payload]
        if isinstance(payload, list) and version != "2025-03-26":
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "batches not supported"}}, 400)

        if any(m.get("method") == "initialize" for m in msgs):
            m = msgs[0]
            new = str(uuid.uuid4())
            sessions[new] = Session(version)
            result = {"protocolVersion": version,
                      "capabilities": {"tools": {"listChanged": True}, "resources": {}, "prompts": {}, "logging": {}},
                      "serverInfo": {"name": f"mock-{version}", "version": "1.0.0"}}
            return JSONResponse({"jsonrpc": "2.0", "id": m["id"], "result": result}, headers={"mcp-session-id": new})
        if not sid:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Missing session ID"}}, 400)
        session = sessions.get(sid)
        if session is None:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Session not found"}}, 404)
        hv = request.headers.get("mcp-protocol-version")
        if hv is not None and hv != version:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"bad MCP-Protocol-Version {hv}"}}, 400)

        requests_ = [m for m in msgs if "method" in m and "id" in m]
        for m in msgs:
            if "method" not in m and "id" in m:  # a client's answer to our request
                fut = session.waiting.pop(str(m["id"]), None)
                if fut and not fut.done():
                    fut.set_result(m)
            elif m.get("method") == "notifications/cancelled":
                session.cancelled.add((m.get("params") or {}).get("requestId"))
        if not requests_:
            return Response(status_code=202)
        streaming = [m for m in requests_ if m["method"] == "tools/call"
                     and (m.get("params") or {}).get("name") in ("slow", "elicit", "sample", "roots", "add_tool")]
        if not streaming:
            out = [await answer(m, session, None) for m in requests_]
            return JSONResponse(out if isinstance(payload, list) else out[0])

        queue: asyncio.Queue = asyncio.Queue()

        async def run_all():
            for m in requests_:
                await queue.put(await answer(m, session, queue))
            await queue.put(None)

        async def stream():
            task = asyncio.create_task(run_all())
            try:
                while (item := await queue.get()) is not None:
                    yield _sse(item)
            finally:
                task.cancel()
        return StreamingResponse(stream(), media_type="text/event-stream")

    async def ask(session: Session, queue: asyncio.Queue, method: str, params: dict) -> dict:
        rid = f"srv-{uuid.uuid4().hex[:8]}"
        fut = asyncio.get_running_loop().create_future()
        session.waiting[rid] = fut
        await queue.put({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return await asyncio.wait_for(fut, 30)

    async def answer(m: dict, session: Session, queue: asyncio.Queue | None) -> dict:
        rid, method, params = m["id"], m["method"], m.get("params") or {}

        def ok(result: dict) -> dict:
            return {"jsonrpc": "2.0", "id": rid, "result": result}

        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": _tools(session.version, session.extra_tool)})
        if method == "resources/list":
            return ok({"resources": [{"uri": "mock://readme", "name": "readme", "mimeType": "text/plain"}]})
        if method == "resources/read":
            return ok({"contents": [{"uri": params.get("uri"), "mimeType": "text/plain", "text": "hello from the mock"}]})
        if method == "prompts/list":
            return ok({"prompts": [{"name": "greet", "description": "Say hello"}]})
        if method == "prompts/get":
            return ok({"messages": [{"role": "user", "content": {"type": "text", "text": "Hello!"}}]})
        if method != "tools/call":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        name, args = params.get("name"), params.get("arguments") or {}

        def text(t: str, is_error: bool = False) -> dict:
            r: dict[str, Any] = {"content": [{"type": "text", "text": t}]}
            if is_error:
                r["isError"] = True
            return ok(r)

        if name not in {t["name"] for t in _tools(session.version, session.extra_tool)}:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        if name == "echo":
            return text(str(args.get("message", "")))
        if name == "add":
            return text(str(args.get("a", 0) + args.get("b", 0)))
        if name == "counter":
            session.counter += 1
            return text(str(session.counter))
        if name == "danger":
            return text("boom", is_error=True)
        if name == "bonus":
            return text("bonus!")
        assert queue is not None
        if name == "slow":
            token = (params.get("_meta") or {}).get("progressToken")
            steps = int(args.get("steps", 3))
            for i in range(steps):
                if rid in session.cancelled:
                    return text("cancelled", is_error=True)
                if token is not None:
                    await queue.put({"jsonrpc": "2.0", "method": "notifications/progress",
                                     "params": {"progressToken": token, "progress": i + 1, "total": steps}})
                await asyncio.sleep(0.05)
            return text("done")
        if name == "add_tool":
            session.extra_tool = True
            await queue.put({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            return text("added")
        if name == "elicit":
            reply = await ask(session, queue, "elicitation/create", {
                "message": "What is your name?",
                "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}})
            res = reply.get("result") or {}
            if res.get("action") != "accept":
                return text(f"user chose {res.get('action')}")
            return text(f"hello {res.get('content', {}).get('name')}")
        if name == "sample":
            reply = await ask(session, queue, "sampling/createMessage", {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Say hi"}}], "maxTokens": 10})
            return text("model said: " + str(((reply.get("result") or {}).get("content") or {}).get("text")))
        if name == "roots":
            reply = await ask(session, queue, "roots/list", {})
            return text(json.dumps((reply.get("result") or {}).get("roots", [])))
        return text("?")

    # ---- 2026-07-28: stateless per-request envelope

    async def modern(request: Request) -> Response:
        if request.method != "POST":
            return Response(status_code=405)
        try:
            m = json.loads(await request.body())
        except ValueError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 400)
        if not isinstance(m, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}, 400)
        if "method" in m and "id" not in m:
            return Response(status_code=202)
        rid, method, params = m.get("id"), m.get("method"), m.get("params") or {}

        def err(code: int, msg: str, status: int, data: Any = None) -> JSONResponse:
            e: dict[str, Any] = {"code": code, "message": msg}
            if data is not None:
                e["data"] = data
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": e}, status)

        if method == "initialize":
            # A modern-only server names its versions in the initialize error.
            return err(-32022, "Unsupported protocol version: this server speaks only 2026-07-28", 400,
                       {"supported": [MODERN], "requested": params.get("protocolVersion")})
        # The official SDK's validation ladder: envelope, mirrored headers, version.
        from mcp.shared.inbound import InboundLadderRejection, classify_inbound_request

        verdict = classify_inbound_request(m, headers={k.lower(): v for k, v in request.headers.items()},
                                           supported_modern_versions=[MODERN])
        if isinstance(verdict, InboundLadderRejection):
            return err(verdict.code, verdict.message, 400, verdict.data)

        def ok(result: dict) -> JSONResponse:
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", **result}})

        if method == "server/discover":
            return ok({"supportedVersions": [MODERN], "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                       "ttlMs": 0, "cacheScope": "private",
                       "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "mock-2026-07-28", "version": "1.0.0"}}})
        if method == "tools/list":
            return ok({"tools": _tools(MODERN, False), "ttlMs": 0, "cacheScope": "private"})
        if method == "subscriptions/listen":
            wanted = params.get("notifications") or {}

            async def listen():
                sub = {"io.modelcontextprotocol/subscriptionId": rid}
                granted = {k: True for k in ("toolsListChanged",) if wanted.get(k)}
                yield _sse({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                            "params": {"notifications": granted, "_meta": sub}})
                if granted:
                    await asyncio.sleep(0.05)
                    yield _sse({"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {"_meta": sub}})
                while True:  # stays open until the client closes it
                    await asyncio.sleep(15)
                    yield b":\r\n"
            return StreamingResponse(listen(), media_type="text/event-stream")
        if method == "resources/list":
            return ok({"resources": [{"uri": "mock://readme", "name": "readme"}], "ttlMs": 0, "cacheScope": "private"})
        if method != "tools/call":
            return err(-32601, f"Method not found: {method}", 404)
        name, args = params.get("name"), params.get("arguments") or {}

        def text(t: str, is_error: bool = False) -> JSONResponse:
            r: dict[str, Any] = {"content": [{"type": "text", "text": t}]}
            if is_error:
                r["isError"] = True
            return ok(r)

        if name == "echo":
            return text(str(args.get("message", "")))
        if name == "add":
            return text(str(args.get("a", 0) + args.get("b", 0)))
        if name == "counter":
            return text("1")
        if name == "danger":
            return text("boom", is_error=True)
        if name == "elicit":
            responses = params.get("inputResponses") or {}
            if "name" not in responses:
                return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
                    "resultType": "input_required", "requestState": base64.b64encode(b"step1").decode(),
                    "inputRequests": {"name": {"method": "elicitation/create", "params": {
                        "mode": "form", "message": "What is your name?",
                        "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}}})
            res = responses["name"]
            return text(f"hello {(res.get('content') or {}).get('name')}")
        if name == "slow":
            token = (params.get("_meta") or {}).get("progressToken")
            steps = int(args.get("steps", 3))

            async def stream():
                for i in range(steps):
                    if token is not None:
                        yield _sse({"jsonrpc": "2.0", "method": "notifications/progress",
                                    "params": {"progressToken": token, "progress": i + 1, "total": steps}})
                    await asyncio.sleep(0.05)
                yield _sse({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete",
                            "content": [{"type": "text", "text": "done"}]}})
            return StreamingResponse(stream(), media_type="text/event-stream")
        if name == "add_tool":
            return text("not supported on the stateless mock")
        return err(-32602, f"Unknown tool: {name}", 400)

    async def inspect_requests(_: Request):
        return JSONResponse(list(inspect))

    async def inspect_clear(_: Request):
        inspect.clear()
        return JSONResponse({"ok": True})

    return Starlette(routes=[
        Route("/healthz", lambda r: JSONResponse({"ok": True})),
        Route("/.well-known/oauth-protected-resource/{auth}/{flavor}/mcp", prm),
        Route("/{auth}/{flavor}/mcp", mcp, methods=["GET", "POST", "DELETE"]),
        Route("/_inspect/requests", inspect_requests),
        Route("/_inspect/clear", inspect_clear, methods=["POST"]),
    ])


def sdk_app():
    """A no-auth upstream built on the official MCP SDK (speaks every revision it knows)."""
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings

    server = MCPServer("mock-sdk")

    @server.tool()
    def echo(message: str) -> str:
        """Echo a message."""
        return message

    @server.tool()
    def add(a: int, b: int) -> int:
        """Add two numbers."""
        return a + b

    return server.streamable_http_app(
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))


def run() -> None:
    import uvicorn

    if os.environ.get("MOCK_KIND") == "sdk":
        uvicorn.run(sdk_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "9200")))
        return
    app = create_app(as_url=os.environ.get("MOCK_AS_URL"), public_url=os.environ.get("MOCK_UPSTREAM_PUBLIC_URL"))
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9100")))


if __name__ == "__main__":
    run()
