"""B-high from the 2026-12-11 review: W1 (JWT audience), W2 (sign-in pin TOFU),
W3 (one user exhausting the upstream pool)."""

from __future__ import annotations

import threading
import time

import anyio
import httpx2 as httpx
import pytest

from conftest import gateway_settings, run_gateway
from mcpclient import RawClient

REDIRECT = "http://127.0.0.1:8765/callback"


# ---------------------------------------------------------------------------
# W1: the JWT audience is required, and ID tokens are refused
# ---------------------------------------------------------------------------


def _token(oauth, **params):
    return httpx.get(oauth.url + "/idp/dev-token", params={"sub": "alice", "groups": "eng", **params}).json()["access_token"]


def test_token_for_another_audience_refused(gateway, mock_oauth):
    t = _token(mock_oauth, aud="some-other-app")
    r = gateway.http.get("/api/me", headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 401


def test_id_token_refused(gateway, mock_oauth):
    t = _token(mock_oauth, nonce="n-123")
    r = gateway.http.get("/api/me", headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 401


def test_gateway_refuses_to_start_without_audience(db_url, mock_oauth):
    with pytest.raises(Exception, match="MCPGW_JWT_AUDIENCE"):
        with run_gateway(gateway_settings(db_url, mock_oauth, jwt_audience="")):
            pass


# ---------------------------------------------------------------------------
# W2: discovery never sets a manual server's pin; the relay needs an admin-set pin
# ---------------------------------------------------------------------------


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


def _org(gw, slug, **kw):
    return gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", slug, {
        "method": "oauth_org_app", "client": "confidential", "client_id": "org-app",
        "client_secret": "org-secret", "redirect_uri": REDIRECT}, **kw)


def test_discovery_never_pins_a_manual_server(gw):
    s = _org(gw, "tofu")
    for _ in range(2):
        info = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers()).json()
        assert info["auth"]["sign_in"]["status"] == "pending"
    view = gw.admin("GET", f"/api/admin/servers/{s['id']}").json()
    assert view["sign_in"]["expected_host"] is None and view["sign_in"]["status"] == "pending"
    # So the relay keeps refusing to send the org secret, on every call.
    for _ in range(2):
        r = gw.http.post(f"/api/client/servers/{s['id']}/oauth/token", json={"code": "x", "code_verifier": "v" * 50},
                         headers=gw.user_headers())
        assert r.status_code == 403 and r.json()["error"]["code"] == "sign_in_host_unpinned"


def test_admin_pin_enables_the_relay(gw):
    s = _org(gw, "pinned-by-admin")
    gw.admin("POST", f"/api/admin/servers/{s['id']}/sign-in/confirm", json={"host": "127.0.0.1"})
    r = gw.http.post(f"/api/client/servers/{s['id']}/oauth/token", json={"code": "bogus", "code_verifier": "v" * 50},
                     headers=gw.user_headers())
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"  # reached the provider


def test_detect_and_view_flag_a_sign_in_host_on_another_domain():
    from mcpgw.servers import sign_in_differs
    assert sign_in_differs("https://mcp.linear.app/mcp", "mcp.linear.app") is False
    assert sign_in_differs("https://mcp.datadoghq.eu/v1/mcp", "app.datadoghq.eu") is False
    assert sign_in_differs("https://api.githubcopilot.com/mcp/", "github.com") is True
    assert sign_in_differs("https://mcp.example.com/mcp", None) is False


# ---------------------------------------------------------------------------
# W3: per-(user, server) concurrency cap and a pool per upstream host
# ---------------------------------------------------------------------------


def _hold_stream(gw, server_id, headers, started: threading.Event, release: threading.Event, out: list):
    c = RawClient(gw.http, f"/mcp/{server_id}", headers)
    c.session, c.version = out[0], "2025-11-25"
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "slow", "arguments": {"steps": 200}, "_meta": {"progressToken": "p"}}}
    with httpx.Client(base_url=gw.url, timeout=30) as http:
        with http.stream("POST", f"/mcp/{server_id}", json=body, headers=c._hdrs()) as r:
            out.append(r.status_code)
            started.set()
            release.wait(10)


def test_per_user_server_cap_answers_429_at_once(db_url, mock_oauth, mock_upstreams):
    with run_gateway(gateway_settings(db_url, mock_oauth, max_concurrent_per_user_server=2)) as gw:
        s = gw.add_manual(f"{mock_upstreams.url}/none/v2025-11-25/mcp", "capped", {"method": "none"}, tools=("slow", "echo"))
        c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
        c.initialize()
        release = threading.Event()
        threads = []
        for _ in range(2):
            started, out = threading.Event(), [c.session]
            t = threading.Thread(target=_hold_stream, args=(gw, s["id"], gw.user_headers(), started, release, out))
            t.start()
            assert started.wait(10) and out[1] == 200
            threads.append(t)
        try:
            t0 = time.monotonic()
            r, msg, _ = c.call("echo", {"message": "x"})
            assert r.status_code == 429 and time.monotonic() - t0 < 2
            assert r.json()["error"]["code"] == "too_many_concurrent_calls" and r.json()["error"]["forwarded"] is False
            assert r.headers.get("retry-after")
            # Another user is not affected.
            other = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers("bob", ("eng",)))
            other.initialize()
            assert other.call("echo", {"message": "bob"})[1]["result"]["content"][0]["text"] == "bob"
        finally:
            release.set()
            for t in threads:
                t.join(10)
        # Slots are released when streams end.
        assert c.call("echo", {"message": "again"})[1]["result"]["content"][0]["text"] == "again"


def test_one_upstream_host_cannot_starve_another(db_url, mock_oauth, mock_upstreams, mock_sdk):
    """Each upstream host has its own pool: filling host A's pool does not stall calls to host B."""
    with run_gateway(gateway_settings(db_url, mock_oauth, upstream_host_max_connections=2,
                                      upstream_pool_timeout_seconds=1, max_concurrent_per_user_server=50)) as gw:
        a = gw.add_manual(f"{mock_upstreams.url}/none/v2025-11-25/mcp", "host-a", {"method": "none"}, tools=("slow",))
        b = gw.add_manual(mock_sdk.url + "/mcp", "host-b", {"method": "none"}, tools=("echo",))
        ca = RawClient(gw.http, f"/mcp/{a['id']}", gw.user_headers())
        ca.initialize()
        release = threading.Event()
        threads = []
        for _ in range(2):
            started, out = threading.Event(), [ca.session]
            t = threading.Thread(target=_hold_stream, args=(gw, a["id"], gw.user_headers(), started, release, out))
            t.start()
            assert started.wait(10)
            threads.append(t)
        try:
            # Host A is full: a third call to it is refused quickly, not queued for long.
            t0 = time.monotonic()
            r, _, _ = ca.call("slow", {"steps": 1})
            assert r.status_code == 503 and r.json()["error"]["code"] == "upstream_busy"
            assert time.monotonic() - t0 < 5
            cb = RawClient(gw.http, f"/mcp/{b['id']}", gw.user_headers("bob", ("eng",)))
            t0 = time.monotonic()
            cb.initialize()
            assert cb.call("echo", {"message": "b"})[1]["result"]["content"][0]["text"] == "b"
            assert time.monotonic() - t0 < 5
        finally:
            release.set()
            for t in threads:
                t.join(10)
