"""Gateway side of section D from the 2026-12-11 review.

- The gateway marks its own refusals with "forwarded": false, so a client can
  tell "never reached the upstream" (safe to retry) from "uncertain".
- An admin can mark a server's tool annotations as trusted; connection-info
  and server.json carry the flag. Clients treat hints as untrusted otherwise.
"""

from __future__ import annotations

import socket
import uuid

import pytest

from mcpclient import RawClient

INIT = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


def _forwarded(body) -> object:
    """Where the flag lives: {"error": {...}} bodies, or a JSON-RPC error's data."""
    err = body["error"]
    if "jsonrpc" in body:
        return (err.get("data") or {}).get("forwarded")
    return err.get("forwarded")


def test_tool_not_allowed_is_not_forwarded(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "fw-tool", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    _, msg, _ = c.request("tools/call", {"name": "add", "arguments": {"a": 1, "b": 2}})
    assert msg["error"]["data"]["reason"] == "tool_not_allowed"
    assert _forwarded(msg) is False


def test_missing_credential_and_unknown_session_are_not_forwarded(gw):
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "fw-cred",
                      {"method": "api_key", "header": "X-Api-Key", "scheme": "Key"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    r, _, _ = c.request("initialize", INIT)
    assert r.status_code == 401 and _forwarded(r.json()) is False

    n = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "fw-sess", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{n['id']}", gw.user_headers())
    c.session = "not-a-sealed-session"
    r, _, _ = c.request("tools/list", {})
    assert r.status_code == 404 and _forwarded(r.json()) is False


def test_bad_request_and_unknown_server_are_not_forwarded(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "fw-bad", {"method": "none"}, tools=("echo",))
    h = {**gw.user_headers(), "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    r = gw.http.post(f"/mcp/{s['id']}", content=b"{not json", headers=h)
    assert r.status_code == 400 and _forwarded(r.json()) is False
    r = gw.http.post(f"/mcp/{uuid.uuid4()}", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=h)
    assert r.status_code == 404 and _forwarded(r.json()) is False
    r = gw.http.post(f"/mcp/{s['id']}", content=b"x" * (9 * 1024 * 1024), headers=h)
    assert r.status_code == 413 and _forwarded(r.json()) is False


def test_connection_never_opened_is_not_forwarded(gw):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]  # closed again before use: nothing listens
    s = gw.add_manual(f"http://127.0.0.1:{port}/mcp", "fw-closed", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    r, _, _ = c.request("initialize", INIT)
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_unreachable"
    assert _forwarded(r.json()) is False


def test_upstream_rejection_is_marked_forwarded(gw):
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "fw-rejected",
                      {"method": "api_key", "header": "X-Api-Key", "scheme": "Key"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", {**gw.user_headers(), **gw.upstream_headers(s["id"], "Key wrong")})
    r, _, _ = c.request("initialize", INIT)
    assert r.status_code == 401 and r.json()["error"]["auth"]["reason"] == "rejected"
    assert _forwarded(r.json()) is True


# ---------------------------------------------------------------------------
# trusted annotations
# ---------------------------------------------------------------------------


def test_trusted_annotations_flag(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "trusty", {"method": "none"}, tools=("echo",))
    assert s["trusted_annotations"] is False
    info = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers()).json()
    assert info["trusted_annotations"] is False

    r = gw.edit("PATCH", f"/api/admin/servers/{s['id']}", json={"trusted_annotations": True})
    assert r.status_code == 200 and r.json()["trusted_annotations"] is True
    info = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers()).json()
    assert info["trusted_annotations"] is True
    reg = gw.http.get("/v0.1/servers", headers=gw.user_headers()).json()
    doc = next(i["server"] for i in reg["servers"] if i["server"]["name"].endswith("/trusty"))
    assert doc["_meta"]["ai.greenlight/gateway"]["trusted_annotations"] is True
    acts = gw.admin("GET", "/api/admin/admin-actions", params={"server_id": s["id"]}).json()["actions"]
    assert acts[0]["changes"]["trusted_annotations"] == {"before": False, "after": True}


def test_trusted_annotations_at_create(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "trusty2", {"method": "none"}, trusted_annotations=True)
    assert s["trusted_annotations"] is True


def test_forwarded_flag_does_not_touch_upstream_answers(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "fw-ok", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    _, msg, _ = c.request("tools/call", {"name": "echo", "arguments": {"message": "hi"}})
    assert "result" in msg and "forwarded" not in str(msg)


def test_connection_info_carries_the_rfc9207_flag(gw):
    """So clients need not fetch the AS metadata themselves to know iss is required."""
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "iss-flag", {"method": "oauth_dcr"},
                      sign_in_host="127.0.0.1")
    info = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers()).json()
    assert info["auth"]["oauth"]["authorization_response_iss_parameter_supported"] is False
