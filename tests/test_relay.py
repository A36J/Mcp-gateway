"""Relay behaviour: version negotiation, passthrough, allow-list, sessions, audit."""

from __future__ import annotations

import time

import pytest

from conftest import gateway_settings, run_gateway
from mcpclient import MODERN, RawClient, parse_sse

HANDSHAKE = ["2025-03-26", "2025-06-18", "2025-11-25"]


def client(gw, server, user=("alice", ("eng",)), cred: str | None = None) -> RawClient:
    headers = gw.user_headers(*user)
    if cred:
        headers["X-Upstream-Authorization"] = cred
    return RawClient(gw.http, f"/mcp/{server['id']}", headers)


def none_server(gw, flavor: str, slug: str | None = None, tools=("echo", "add", "counter", "elicit", "slow", "add_tool",
                                                                   "sample", "roots")):
    url = f"{gw.upstreams}/none/v{flavor}/mcp"
    return gw.add_manual(url, slug or "none-" + flavor.replace("-", ""), {"method": "none"}, tools=tools)


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


# ---------------------------------------------------------------------------
# version negotiation, one mock per revision
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flavor", HANDSHAKE)
def test_handshake_revisions(gw, flavor):
    s = none_server(gw, flavor)
    c = client(gw, s)
    result = c.initialize(flavor)
    assert result["protocolVersion"] == flavor
    assert c.session and c.session.startswith("gA")  # sealed (Fernet), not the upstream id
    names = c.tool_names()
    assert "danger" not in names and "echo" in names
    _, msg, _ = c.call("echo", {"message": "hi"})
    assert msg["result"]["content"][0]["text"] == "hi"


@pytest.mark.parametrize("flavor", HANDSHAKE)
def test_client_offers_newer_revision_gets_upstream_choice(gw, flavor):
    """The client offers 2025-11-25; an older upstream answers its own revision."""
    s = none_server(gw, flavor)
    c = client(gw, s)
    assert c.initialize("2025-11-25")["protocolVersion"] == flavor


def test_unsupported_offer_is_counter_offered(gw):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s)
    # 2024-11-05 is out of scope; the gateway asks the upstream for 2025-11-25.
    assert c.initialize("2024-11-05")["protocolVersion"] == "2025-11-25"


def test_modern_revision(gw):
    s = none_server(gw, "2026-07-28", tools=("echo",))
    c = client(gw, s)
    r, msg = c.modern("server/discover")
    assert r.status_code == 200, r.text
    assert msg["result"]["supportedVersions"] == [MODERN]
    r, msg = c.modern("tools/list")
    assert [t["name"] for t in msg["result"]["tools"]] == ["echo"]
    r, msg = c.modern("tools/call", {"name": "echo", "arguments": {"message": "yo"}}, name="echo")
    assert msg["result"]["content"][0]["text"] == "yo"
    assert "mcp-session-id" not in r.headers


def test_modern_client_falls_back_on_legacy_upstream(gw):
    s = none_server(gw, "2025-06-18")
    c = client(gw, s)
    r, msg = c.modern("server/discover")
    assert msg["error"]["code"] == -32022
    assert set(msg["error"]["data"]["supported"]) == set(HANDSHAKE)
    # ...so the client falls back to initialize, which works.
    assert c.initialize("2025-11-25")["protocolVersion"] == "2025-06-18"


def test_unknown_modern_version_refused_by_gateway(gw):
    s = none_server(gw, "2026-07-28")
    c = client(gw, s)
    r, msg = c.modern("tools/list", version="2099-01-01")
    assert r.status_code == 400
    assert msg["error"]["code"] == -32022
    assert "2026-07-28" in msg["error"]["data"]["supported"]


def test_legacy_client_on_modern_only_upstream_gets_clear_error(gw):
    """Known limit (DESIGN.md): no cross-era translation."""
    s = none_server(gw, "2026-07-28")
    c = client(gw, s)
    r, msg, _ = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                         "clientInfo": {"name": "t", "version": "1"}})
    assert msg["error"]["code"] == -32022


def test_sdk_client_through_gateway(gw, mock_sdk):
    """The official SDK client (auto negotiation) through the gateway to an SDK upstream."""
    import anyio
    import httpx2
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    s = gw.add_manual(mock_sdk.url + "/mcp", "sdk", {"method": "none"}, tools=("echo",))
    headers = gw.user_headers()

    async def go():
        async with httpx2.AsyncClient(headers=headers, timeout=30) as http:
            async with streamable_http_client(f"{gw.url}/mcp/{s['id']}", http_client=http) as (read, write, *_):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert [t.name for t in tools.tools] == ["echo"]
                    res = await session.call_tool("echo", {"message": "sdk"})
                    return res
    res = anyio.run(go)
    assert res.content[0].text == "sdk"


# ---------------------------------------------------------------------------
# allow-list
# ---------------------------------------------------------------------------


def test_allow_list_hides_and_refuses(gw):
    s = none_server(gw, "2025-11-25", tools=("echo",))
    c = client(gw, s)
    c.initialize()
    assert c.tool_names() == ["echo"]
    r, msg, _ = c.call("danger")
    assert msg["error"]["code"] == -32602
    assert msg["error"]["data"]["reason"] == "tool_not_allowed"


def test_modern_name_header_mismatch_refused(gw):
    s = none_server(gw, "2026-07-28", tools=("echo",))
    c = client(gw, s)
    r, msg = c.modern("tools/call", {"name": "danger", "arguments": {}}, name="echo")
    assert r.status_code == 400 and msg["error"]["code"] == -32020


def test_batch_with_disallowed_call_refused(gw):
    s = none_server(gw, "2025-03-26", tools=("echo",))
    c = client(gw, s)
    c.initialize("2025-03-26")
    r = c.post([{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "echo", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "danger", "arguments": {}}}])
    msgs = r.json()
    assert {m["id"] for m in msgs} == {10, 11} and all("error" in m for m in msgs)
    r = c.post([{"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "a"}}},
                {"jsonrpc": "2.0", "id": 13, "method": "tools/list"}])
    msgs = {m["id"]: m for m in r.json()}
    assert msgs[12]["result"]["content"][0]["text"] == "a"
    assert [t["name"] for t in msgs[13]["result"]["tools"]] == ["echo"]


def test_list_changed_new_tool_hidden_until_allowed(gw):
    s = none_server(gw, "2025-11-25", tools=("echo", "add_tool"))
    c = client(gw, s)
    c.initialize()
    _, msg, msgs = c.call("add_tool")
    assert any(m.get("method") == "notifications/tools/list_changed" for m in msgs)
    assert "bonus" not in c.tool_names()
    _, msg, _ = c.call("bonus")
    assert msg["error"]["data"]["reason"] == "tool_not_allowed"
    # The gateway noticed the new tool, so the admin can see and allow it.
    known = gw.admin("GET", f"/api/admin/servers/{s['id']}/tools", params={"live": "false"}).json()["known_tools"]
    assert "bonus" in {t["name"] for t in known}
    r = gw.admin("PUT", f"/api/admin/servers/{s['id']}/tools", json={"allowed_tools": ["echo", "add_tool", "bonus"]})
    assert r.status_code == 200
    assert "bonus" in c.tool_names()
    _, msg, _ = c.call("bonus")
    assert msg["result"]["content"][0]["text"] == "bonus!"


# ---------------------------------------------------------------------------
# passthrough of server-to-client traffic
# ---------------------------------------------------------------------------


def test_elicitation_passthrough(gw):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s)
    c.initialize()
    seen = []

    def answer(req):
        seen.append(req["method"])
        return {"action": "accept", "content": {"name": "Ada"}}
    _, msg, _ = c.call("elicit", on_server_request=answer)
    assert seen == ["elicitation/create"]
    assert msg["result"]["content"][0]["text"] == "hello Ada"


def test_sampling_and_roots_passthrough(gw):
    s = none_server(gw, "2025-06-18")
    c = client(gw, s)
    c.initialize("2025-06-18")
    _, msg, _ = c.call("sample", on_server_request=lambda r: {"role": "assistant", "model": "m",
                                                               "content": {"type": "text", "text": "hi"}})
    assert msg["result"]["content"][0]["text"] == "model said: hi"
    _, msg, _ = c.call("roots", on_server_request=lambda r: {"roots": [{"uri": "file:///w", "name": "w"}]})
    assert "file:///w" in msg["result"]["content"][0]["text"]


def test_modern_input_required_passthrough(gw):
    s = none_server(gw, "2026-07-28", tools=("elicit",))
    c = client(gw, s)
    r, msg = c.modern("tools/call", {"name": "elicit", "arguments": {}}, name="elicit")
    assert msg["result"]["resultType"] == "input_required"
    r, msg = c.modern("tools/call", {"name": "elicit", "arguments": {}, "requestState": msg["result"]["requestState"],
                                     "inputResponses": {"name": {"action": "accept", "content": {"name": "Bo"}}}},
                      name="elicit")
    assert msg["result"]["content"][0]["text"] == "hello Bo"


def test_progress_notifications_pass(gw):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s)
    c.initialize()
    _, msg, msgs = c.request("tools/call", {"name": "slow", "arguments": {"steps": 3}, "_meta": {"progressToken": "p1"}})
    progress = [m for m in msgs if m.get("method") == "notifications/progress"]
    assert [p["params"]["progress"] for p in progress] == [1, 2, 3]
    assert msg["result"]["content"][0]["text"] == "done"


def test_resources_and_prompts_pass(gw):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s)
    c.initialize()
    _, msg, _ = c.request("resources/read", {"uri": "mock://readme"})
    assert msg["result"]["contents"][0]["text"] == "hello from the mock"
    _, msg, _ = c.request("prompts/get", {"name": "greet"})
    assert msg["result"]["messages"][0]["content"]["text"] == "Hello!"


def test_cancellation_notification_forwarded(gw, upstream_log):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s)
    c.initialize()
    r = c.post({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}})
    assert r.status_code == 202
    assert any(e["method"] == "POST" for e in upstream_log())


# ---------------------------------------------------------------------------
# sessions across replicas
# ---------------------------------------------------------------------------


def test_stateful_session_across_replicas(db_url, mock_oauth, mock_upstreams):
    settings_a = gateway_settings(db_url, mock_oauth)
    settings_b = gateway_settings(db_url, mock_oauth)
    with run_gateway(settings_a) as a, run_gateway(settings_b) as b:
        a.upstreams = mock_upstreams.url
        s = none_server(a, "2025-11-25")
        ca = client(a, s)
        ca.initialize()
        assert ca.call("counter")[1]["result"]["content"][0]["text"] == "1"
        # Replica B, same client session id: the upstream session continues.
        cb = client(b, s)
        cb.session, cb.version = ca.session, ca.version
        assert cb.call("counter")[1]["result"]["content"][0]["text"] == "2"
        assert ca.call("counter")[1]["result"]["content"][0]["text"] == "3"


def test_session_bound_to_user(gw):
    s = none_server(gw, "2025-11-25")
    s_other = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "other", {"method": "none"})
    a = client(gw, s)
    a.initialize()
    bob = client(gw, s, user=("bob", ("eng",)))
    bob.session, bob.version = a.session, a.version
    r, msg, _ = bob.call("counter")
    assert r.status_code == 404
    # ...and to the server.
    a2 = client(gw, s_other)
    a2.session, a2.version = a.session, a.version
    assert a2.call("counter")[0].status_code == 404


# ---------------------------------------------------------------------------
# access and audit
# ---------------------------------------------------------------------------


def test_ungranted_user_gets_404(gw):
    s = none_server(gw, "2025-11-25")
    c = client(gw, s, user=("mallory", ("sales",)))
    r, msg, _ = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                         "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 404


def test_no_jwt_gets_bearer_challenge(gw):
    s = none_server(gw, "2025-11-25")
    r = gw.http.post(f"/mcp/{s['id']}", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code == 401
    www = r.headers["www-authenticate"]
    assert www.startswith("Bearer ") and f"/.well-known/oauth-protected-resource/mcp/{s['id']}" in www
    prm = gw.http.get(f"/.well-known/oauth-protected-resource/mcp/{s['id']}").json()
    assert prm["authorization_servers"] == [gw.settings.jwt_issuer]


def test_audit_records_calls_without_arguments(gw):
    s = none_server(gw, "2025-06-18", tools=("echo",))
    c = client(gw, s)
    c.initialize("2025-06-18")
    c.call("echo", {"message": "secret-arg"})
    c.call("danger")
    time.sleep(0.2)
    items = gw.admin("GET", "/api/admin/audit", params={"server_id": s["id"]}).json()["items"]
    by_tool = {i["tool"]: i for i in items}
    assert by_tool["echo"]["outcome"] == "ok"
    assert by_tool["echo"]["protocol_version"] == "2025-06-18"
    assert by_tool["echo"]["user_id"] == "alice"
    assert by_tool["echo"]["arguments"] is None
    assert by_tool["danger"]["outcome"] == "denied"
    assert "secret-arg" not in str(items)
    r = gw.http.get("/api/admin/audit", headers=gw.user_headers())
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# 2026-07-28 header rules (Streamable HTTP §Request Metadata)
# ---------------------------------------------------------------------------


def _modern_body(method, params=None, rid=1):
    p = dict(params or {})
    p["_meta"] = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {},
                  "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"}}
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": p}


@pytest.mark.parametrize("headers,why", [
    ({"Mcp-Method": "tools/call", "Mcp-Name": "echo"}, "MCP-Protocol-Version header is required"),
    ({"MCP-Protocol-Version": MODERN, "Mcp-Name": "echo"}, "Mcp-Method header is required"),
    ({"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call"}, "Mcp-Name header is required"),
    ({"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/list", "Mcp-Name": "echo"}, "Mcp-Method header does not match"),
    ({"MCP-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/call", "Mcp-Name": "echo"}, "does not match _meta"),
    ({"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call", "Mcp-Name": "=?base64?not base64?="}, "malformed"),
])
def test_modern_header_validation(gw, upstream_log, headers, why):
    s = none_server(gw, "2026-07-28", tools=("echo",))
    r = gw.http.post(f"/mcp/{s['id']}", json=_modern_body("tools/call", {"name": "echo", "arguments": {}}),
                     headers={**gw.user_headers(), "Accept": "application/json, text/event-stream", **headers})
    assert r.status_code == 400, r.text
    assert r.json()["error"]["code"] == -32020 and why in r.json()["error"]["message"]
    assert not [e for e in upstream_log() if "2026" in e["path"]]  # refused before the upstream


def test_modern_base64_mcp_name_is_decoded(gw):
    s = none_server(gw, "2026-07-28", tools=("echo",))
    headers = {**gw.user_headers(), "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": MODERN,
               "Mcp-Method": "tools/call", "Mcp-Name": "=?base64?ZWNobw==?="}
    r = gw.http.post(f"/mcp/{s['id']}", json=_modern_body("tools/call", {"name": "echo", "arguments": {"message": "b64"}}),
                     headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["result"]["content"][0]["text"] == "b64"
    # Encoding cannot smuggle a disallowed tool past the allow-list.
    headers["Mcp-Name"] = "=?base64?ZGFuZ2Vy?="  # "danger"
    r = gw.http.post(f"/mcp/{s['id']}", json=_modern_body("tools/call", {"name": "danger", "arguments": {}}),
                     headers=headers)
    assert r.json()["error"]["data"]["reason"] == "tool_not_allowed"


def test_modern_subscriptions_listen_passthrough(gw):
    """subscriptions/listen (which replaces the GET stream) streams through the gateway."""
    s = none_server(gw, "2026-07-28", tools=("echo",))
    headers = {**gw.user_headers(), "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": MODERN,
               "Mcp-Method": "subscriptions/listen"}
    body = _modern_body("subscriptions/listen", {"notifications": {"toolsListChanged": True}}, rid=7)
    got = []
    with gw.http.stream("POST", f"/mcp/{s['id']}", json=body, headers=headers) as r:
        assert r.status_code == 200 and r.headers["x-accel-buffering"] == "no"
        buf = ""
        for chunk in r.iter_text():
            buf += chunk
            while "\n\n" in buf:
                block, buf = buf.split("\n\n", 1)
                got += parse_sse(block + "\n\n")
            if len(got) >= 2:
                break
    assert got[0]["method"] == "notifications/subscriptions/acknowledged"
    assert got[1]["method"] == "notifications/tools/list_changed"
    assert got[1]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"] == 7


def test_sse_keepalive_comment_passes_immediately():
    import anyio

    from mcpgw.upstream.protocol import parse_sse as gw_parse

    async def chunks():
        yield b":\r\n"
        await anyio.sleep(0)
        yield b'data: {"x": 1}\n\n'

    async def go():
        return [e async for e in gw_parse(chunks())]
    events = anyio.run(go)
    assert events[0].comments == [""] and events[0].data == ""
    assert events[1].json() == {"x": 1}
