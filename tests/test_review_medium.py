"""B-medium from the 2026-12-11 review: W4-W9."""

from __future__ import annotations

import gzip
import json

import anyio
import httpx2 as httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from conftest import ServerThread, gateway_settings, run_gateway
from mcpclient import RawClient

REDIRECT = "http://127.0.0.1:8765/callback"
BOMB = gzip.compress(b" " * (160 * 1024 * 1024), compresslevel=9)


# ---------------------------------------------------------------------------
# W4: exact hosts; IP literals compared as IPs; shared IdP domains
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("expected,seen,outcome", [
    ("acme.okta.com", "evil.okta.com", "mismatch"),          # shared IdP: tenants are not "the same domain"
    ("acme.auth0.com", "evil.auth0.com", "mismatch"),
    ("login.microsoftonline.com", "evil.microsoftonline.com", "mismatch"),
    ("acme.my.salesforce.com", "evil.my.salesforce.com", "mismatch"),
    ("10.0.0.1", "127.0.0.1", "mismatch"),                     # was "0.1" == "0.1"
    ("10.0.0.1", "10.0.0.1", "same_host"),
    ("::1", "0:0:0:0:0:0:0:1", "same_host"),                   # IPs compared as IPs
    ("app.datadoghq.com", "us3.datadoghq.com", "same_domain"),  # ordinary domains keep the brief's rule
])
def test_pin_comparison(expected, seen, outcome):
    from mcpgw.servers import compare_pin
    assert compare_pin(expected, seen) == outcome


def _as_app(port_box, token_host):
    async def mcp(_):
        b = f"http://127.0.0.1:{port_box['p']}"
        return JSONResponse({}, 401, headers={"WWW-Authenticate":
                                              f'Bearer resource_metadata="{b}/.well-known/oauth-protected-resource/mcp"'})

    async def prm(_):
        b = f"http://127.0.0.1:{port_box['p']}"
        return JSONResponse({"resource": b + "/mcp", "authorization_servers": [b + "/as"]})

    async def asm(_):
        b = f"http://127.0.0.1:{port_box['p']}"
        return JSONResponse({"issuer": b + "/as", "authorization_endpoint": b + "/as/authorize",
                             "token_endpoint": f"http://{token_host}:{port_box['p']}/as/token",
                             "code_challenge_methods_supported": ["S256"]})
    return Starlette(routes=[Route("/mcp", mcp, methods=["POST", "DELETE"]),
                             Route("/.well-known/oauth-protected-resource/mcp", prm),
                             Route("/.well-known/oauth-authorization-server/as", asm)])


def _org_server(gw, url, slug):
    return gw.add_manual(url, slug, {"method": "oauth_org_app", "client": "confidential", "client_id": "c",
                                     "client_secret": "org-secret", "redirect_uri": REDIRECT}, sign_in_host="127.0.0.1")


def test_token_endpoint_must_be_the_pinned_host_or_admin_confirmed(gateway):
    from conftest import free_port

    port = free_port()
    box = {"p": port}
    with ServerThread(_as_app(box, "localhost"), port=port) as srv:  # same machine, different host name
        s = _org_server(gateway, srv.url + "/mcp", "exact-host")
        url = f"/api/client/servers/{s['id']}/oauth/token"
        r = gateway.http.post(url, json={"code": "x", "code_verifier": "v" * 50}, headers=gateway.user_headers())
        assert r.status_code == 403 and r.json()["error"]["code"] == "token_endpoint_mismatch"
        # The admin confirms the token host explicitly.
        r = gateway.admin("POST", f"/api/admin/servers/{s['id']}/sign-in/confirm",
                          json={"host": "127.0.0.1", "token_hosts": ["localhost"]})
        assert r.status_code == 200 and r.json()["sign_in"]["token_hosts"] == ["localhost"]
        r = gateway.http.post(url, json={"code": "x", "code_verifier": "v" * 50}, headers=gateway.user_headers())
        assert r.status_code != 403, r.text  # past the check (the mock has no token endpoint)


# ---------------------------------------------------------------------------
# hostile upstream for W5-W8
# ---------------------------------------------------------------------------


def _hostile(state):
    async def mcp(request: Request):
        state.setdefault("seen", []).append((request.method, dict(request.headers),
                                             await request.body() if request.method == "POST" else b""))
        if request.method == "DELETE":
            return Response(BOMB, headers={"content-type": "application/json", "content-encoding": "gzip"})
        body = json.loads(await request.body())
        method = body.get("method")
        if method == "initialize":
            return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {
                "protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "h", "version": "1"}}},
                headers={"mcp-session-id": "S1"})
        if "id" not in body:
            return Response(status_code=202)
        name = (body.get("params") or {}).get("name")
        if name == "comments":
            async def gen():
                yield b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n"
                for _ in range(400):
                    yield b":" + b"x" * 65536 + b"\n"   # 26 MB of comment lines inside one event
                yield b"\n"
            return StreamingResponse(gen(), media_type="text/event-stream")
        if name == "flood":
            async def gen():
                for i in range(40000):  # ~2.6 MB of small, valid events
                    yield b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":%d}}\n\n' % i
            return StreamingResponse(gen(), media_type="text/event-stream")
        return JSONResponse({"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": name}]}})
    return Starlette(routes=[Route("/mcp", mcp, methods=["POST", "DELETE", "GET"])])


@pytest.fixture
def hostile():
    state: dict = {}
    with ServerThread(_hostile(state)) as srv:
        srv.state = state
        yield srv


def _client(gw, srv, tools=("echo", "comments", "flood")):
    s = gw.add_manual(srv.url + "/mcp", "h-" + str(abs(hash(tuple(tools))) % 10000), {"method": "none"}, tools=tools)
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    return s, c


# W5 -------------------------------------------------------------------------

def test_delete_is_bounded(gateway, hostile):
    s, c = _client(gateway, hostile)
    r = gateway.http.delete(f"/mcp/{s['id']}", headers=c._hdrs())
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_bad_response"
    delete = [h for m, h, _ in hostile.state["seen"] if m == "DELETE"][-1]
    assert delete.get("accept-encoding") == "identity"


# W6 -------------------------------------------------------------------------

@pytest.mark.parametrize("dup", ["Mcp-Name", "Mcp-Method", "MCP-Protocol-Version", "X-Upstream-Authorization",
                                 "Mcp-Session-Id"])
def test_duplicate_protocol_headers_refused(gateway, hostile, dup):
    s, c = _client(gateway, hostile)
    hostile.state["seen"].clear()
    base = c._hdrs()
    pairs = [(k, v) for k, v in base.items()] + [(dup, "echo"), (dup, "secret_admin_tool")]
    body = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "echo", "arguments": {}}}
    r = gateway.http.post(f"/mcp/{s['id']}", content=json.dumps(body), headers=pairs)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020, r.text
    assert hostile.state["seen"] == []


# W7 -------------------------------------------------------------------------

def test_tools_call_as_notification_refused(gateway, hostile):
    s, c = _client(gateway, hostile)
    hostile.state["seen"].clear()
    r = c.post({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "secret_admin_tool", "arguments": {}}})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32600
    assert hostile.state["seen"] == []
    r = c.post([{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "secret_admin_tool"}}])
    assert r.status_code == 400 and hostile.state["seen"] == []


# W8 -------------------------------------------------------------------------

def test_comment_lines_count_toward_the_event_cap(gateway, hostile):
    s, c = _client(gateway, hostile)
    with pytest.raises(httpx.HTTPError):
        c.call("comments")


def test_stream_total_cap(db_url, mock_oauth, hostile):
    with run_gateway(gateway_settings(db_url, mock_oauth, max_stream_bytes=1024 * 1024)) as gw:
        s, c = _client(gw, hostile)
        with pytest.raises(httpx.HTTPError):
            c.call("flood")


def test_listen_streams_are_exempt_from_the_total_cap():
    from mcpgw.upstream.relay import stream_cap
    assert stream_cap(["subscriptions/listen"], 100) is None
    assert stream_cap(["tools/call"], 100) == 100


# W9 -------------------------------------------------------------------------

def test_body_cap_stops_reading_at_the_cap():
    """The cap trips on the chunk that crosses it; the rest is never awaited."""
    from mcpgw.limits import BodyTooLarge, BodyLimitMiddleware

    sent = []

    async def receive():
        if len(sent) < 3:
            sent.append(1)
            return {"type": "http.request", "body": b"x" * 600_000, "more_body": True}
        await anyio.sleep_forever()

    async def app(scope, receive_, send):
        req = Request(scope, receive_)
        await req.body()

    messages = []

    async def send(m):
        messages.append(m)

    async def go():
        mw = BodyLimitMiddleware(app, default_limit=1_000_000)
        with anyio.fail_after(5):
            await mw({"type": "http", "method": "POST", "path": "/x", "headers": []}, receive, send)
    anyio.run(go)
    assert messages[0]["status"] == 413 and len(sent) == 2
    assert BodyTooLarge


def test_token_relay_body_is_capped(gateway, mock_upstreams):
    s = gateway.add_manual(f"{mock_upstreams.url}/oauth/v2025-11-25/mcp", "cap-relay", {
        "method": "oauth_org_app", "client": "confidential", "client_id": "org-app", "client_secret": "org-secret",
        "redirect_uri": REDIRECT}, sign_in_host="127.0.0.1")
    big = json.dumps({"code": "x" * (2 * 1024 * 1024), "code_verifier": "v" * 50})
    r = gateway.http.post(f"/api/client/servers/{s['id']}/oauth/token", content=big,
                          headers={**gateway.user_headers(), "content-type": "application/json"})
    assert r.status_code == 413


def test_mcp_body_over_cap_is_413(gateway, hostile):
    s, c = _client(gateway, hostile)
    big = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"x": "y" * (9 << 20)}}}
    r = gateway.http.post(f"/mcp/{s['id']}", content=json.dumps(big), headers=c._hdrs())
    assert r.status_code == 413
