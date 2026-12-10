"""Relay hardening prompted by the Greenlight MCP design review (DESIGN.md §13):
gzip bombs (M24), client disconnects before the upstream answers (M26, M27),
broken upstream streams (R7-F8), method case variants (R5-T5) and modern
errors on server/discover (M33)."""

from __future__ import annotations

import asyncio
import gzip
import json
import time

import anyio
import httpx2 as httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from conftest import ServerThread
from mcpclient import RawClient
from mcpgw.limits import ResponseTooLarge, iter_bounded

INIT = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
BOMB = gzip.compress(b" " * (200 * 1024 * 1024), compresslevel=9)  # ~200 KiB -> 200 MiB


def _hostile_app(state: dict) -> Starlette:
    async def mcp(request: Request):
        body = json.loads(await request.body())
        method = body.get("method")
        if method == "initialize":
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {
                "protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "h", "version": "1"}}})
        if "id" not in body:
            return Response(status_code=202)
        name = (body.get("params") or {}).get("name")
        if method == "tools/call" and name == "bomb_json":
            return Response(BOMB, headers={"content-type": "application/json", "content-encoding": "gzip"})
        if method == "tools/call" and name == "bomb_sse":
            return Response(BOMB, headers={"content-type": "text/event-stream", "content-encoding": "gzip"})
        if method == "tools/call" and name == "slow":
            state["started"] = time.monotonic()
            for _ in range(40):
                if await request.is_disconnected():
                    state["saw_disconnect"] = True
                    return Response(status_code=499)
                await asyncio.sleep(0.05)
            state["finished"] = True
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}})
        if method == "tools/call" and name == "breaks":
            async def gen():
                yield b'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}\n\n'
                await asyncio.sleep(0.05)
                raise RuntimeError("upstream crashed mid-stream")
            return StreamingResponse(gen(), media_type="text/event-stream")
        if method == "tools/list":
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": "x", "inputSchema": {}}]}})
        if method == "server/discover":
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"],
                                 "error": {"code": -32020, "message": "Mcp-Method header does not match"}}, 400)
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"), "result": {}})
    return Starlette(routes=[Route("/mcp", mcp, methods=["POST", "DELETE"])])


@pytest.fixture
def hostile():
    state: dict = {}
    with ServerThread(_hostile_app(state)) as srv:
        srv.state = state
        yield srv


@pytest.fixture
def hc(gateway, hostile):
    s = gateway.add_manual(hostile.url + "/mcp", "hostile", {"method": "none"},
                           tools=("bomb_json", "bomb_sse", "slow", "breaks"))
    c = RawClient(gateway.http, f"/mcp/{s['id']}", gateway.user_headers())
    c.initialize()
    return gateway, s, c


def test_iter_bounded_never_inflates_a_whole_chunk():
    async def go():
        resp = httpx.Response(200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(BOMB))
        sizes = []
        with pytest.raises(ResponseTooLarge):
            async for chunk in iter_bounded(resp, 8 * 1024 * 1024):
                sizes.append(len(chunk))
        return sizes
    sizes = anyio.run(go)
    assert max(sizes) <= 64 * 1024 and sum(sizes) <= 8 * 1024 * 1024 + 64 * 1024


def test_gzip_bomb_json_refused(hc):
    gw, s, c = hc
    r, msg, _ = c.call("bomb_json")
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_bad_response"


def test_gzip_bomb_sse_aborts_stream(hc):
    gw, s, c = hc
    with pytest.raises(httpx.HTTPError):
        c.call("bomb_sse")


def test_client_disconnect_cancels_upstream_call(hc, hostile):
    """M26/M27: the client gives up before the upstream answers; the gateway
    closes the upstream request instead of letting it finish."""
    gw, s, c = hc
    with pytest.raises(httpx.ReadTimeout):
        c.http.post(c.url, json={"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "slow", "arguments": {}}},
                    headers=c._hdrs(), timeout=0.3)
    deadline = time.time() + 5
    while "saw_disconnect" not in hostile.state and time.time() < deadline:
        time.sleep(0.05)
    assert hostile.state.get("saw_disconnect") and not hostile.state.get("finished")
    time.sleep(0.2)
    items = gw.admin("GET", "/api/admin/audit", params={"server_id": s["id"], "tool": "slow"}).json()["items"]
    assert items and items[0]["outcome"] == "cancelled"


def test_broken_upstream_stream_breaks_client_stream(hc):
    """R7-F8: a stream that breaks upstream is not ended cleanly towards the client."""
    gw, s, c = hc
    got = []
    with pytest.raises(httpx.HTTPError):
        with c.http.stream("POST", c.url, json={"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                                "params": {"name": "breaks", "arguments": {}}}, headers=c._hdrs()) as r:
            for chunk in r.iter_text():
                got.append(chunk)
    assert any("notifications/progress" in g for g in got)


@pytest.mark.parametrize("method", ["Tools/Call", "TOOLS/CALL", "tools/Call"])
def test_method_case_variants_refused(gateway, mock_upstreams, upstream_log, method):
    s = gateway.add_manual(f"{mock_upstreams.url}/none/v2025-11-25/mcp", "case", {"method": "none"}, tools=("echo",))
    c = RawClient(gateway.http, f"/mcp/{s['id']}", gateway.user_headers())
    c.initialize()
    httpx.post(mock_upstreams.url + "/_inspect/clear")
    r, msg, _ = c.request(method, {"name": "danger", "arguments": {}})
    assert r.status_code == 400 and msg["error"]["code"] == -32600
    assert upstream_log() == []


def test_modern_error_on_discover_is_not_a_downgrade(gateway, hostile):
    """M33: -32020/-32021 from server/discover come from a modern server; pass them on
    instead of telling the client to fall back to initialize."""
    s = gateway.add_manual(hostile.url + "/mcp", "modern-err", {"method": "none"})
    c = RawClient(gateway.http, f"/mcp/{s['id']}", gateway.user_headers())
    r, msg = c.modern("server/discover")
    assert msg["error"]["code"] == -32020


def test_admin_changes_are_logged_with_before_and_after(gateway, mock_upstreams, caplog):
    import logging

    s = gateway.add_manual(f"{mock_upstreams.url}/none/v2025-11-25/mcp", "logged", {"method": "none"}, tools=("echo",))
    with caplog.at_level(logging.INFO, logger="mcpgw.admin"):
        gateway.admin("PUT", f"/api/admin/servers/{s['id']}/grants", json={"grants": ["eng", "ops"]})
    rec = next(r for r in caplog.records if r.name == "mcpgw.admin")
    assert rec.admin["action"] == "server.grants" and rec.admin["actor"] == "root"
    assert rec.admin["changes"] == {"grants": {"before": ["eng"], "after": ["eng", "ops"]}}
