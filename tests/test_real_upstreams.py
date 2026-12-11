"""The gateway in front of real open-source MCP servers (not mocks).

Prepare once with `scripts/real-upstreams.sh`, then run `pytest -m real`.
Skipped when the servers are not built (MCPGW_REAL_UPSTREAMS_DIR, default
.real-upstreams).

  everything   modelcontextprotocol/servers src/everything: the reference
               server on the TypeScript SDK v2. Dual-era: 2026-07-28 and the
               stateful 2025 handshake.
  simple-auth  modelcontextprotocol/python-sdk examples/servers/simple-auth: a
               separate OAuth authorization server and an RFC 9728 protected
               MCP server with RFC 8707 strict resource checks.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest

from conftest import ROOT, free_port, gateway_settings, run_gateway
from mcpclient import MODERN, RawClient
from mcpgw_cli import flows

pytestmark = pytest.mark.real

REAL = Path(os.environ.get("MCPGW_REAL_UPSTREAMS_DIR", ROOT / ".real-upstreams"))
EVERYTHING = REAL / "servers" / "src" / "everything" / "dist" / "index.js"
AUTH_BIN = REAL / "venv-simple-auth" / "bin"
REDIRECT = "http://127.0.0.1:8765/callback"


def _wait_port(port: int, proc: subprocess.Popen, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited: {proc.stdout.read() if proc.stdout else ''}")
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


class Procs:
    def __init__(self):
        self.procs: list[subprocess.Popen] = []

    def start(self, args: list[str], port: int, env: dict[str, str] | None = None) -> None:
        p = subprocess.Popen(args, env={**os.environ, **(env or {})}, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        self.procs.append(p)
        _wait_port(port, p)

    def stop(self) -> None:
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


@pytest.fixture(scope="module")
def everything():
    if not EVERYTHING.exists():
        pytest.skip("run scripts/real-upstreams.sh first")
    port = free_port()
    procs = Procs()
    procs.start(["node", str(EVERYTHING), "streamableHttp"], port, {"PORT": str(port)})
    yield f"http://localhost:{port}/mcp"
    procs.stop()


@pytest.fixture(scope="module")
def simple_auth():
    if not (AUTH_BIN / "mcp-simple-auth-rs").exists():
        pytest.skip("run scripts/real-upstreams.sh first")
    as_port, rs_port = free_port(), free_port()
    procs = Procs()
    procs.start([str(AUTH_BIN / "mcp-simple-auth-as"), f"--port={as_port}"], as_port)
    procs.start([str(AUTH_BIN / "mcp-simple-auth-rs"), f"--port={rs_port}", f"--auth-server=http://localhost:{as_port}",
                 "--transport=streamable-http", "--oauth-strict"], rs_port)
    yield {"mcp": f"http://localhost:{rs_port}/mcp", "as": f"http://localhost:{as_port}"}
    procs.stop()


@pytest.fixture
def gw(db_url, mock_oauth):
    # The real servers listen on localhost, which only the test-only setting allows.
    with run_gateway(gateway_settings(db_url, mock_oauth)) as g:
        yield g


def detect(gw, url):
    r = gw.admin("POST", "/api/admin/servers/detect", json={"url": url})
    assert r.status_code == 200, r.text
    return r.json(), {m["method"]: m for m in r.json()["methods"]}


# ---------------------------------------------------------------------------
# everything: reference server, dual-era
# ---------------------------------------------------------------------------


def test_everything_detect_picks_modern(gw, everything):
    d, m = detect(gw, everything)
    assert d["connect"]["ok"] and d["connect"]["era"] == "modern"
    assert d["connect"]["protocol_version"] == MODERN
    assert m["none"]["usable"] and d["suggested_method"] == "none"
    assert {"echo", "get-sum", "trigger-long-running-operation"} <= {t["name"] for t in d["connect"]["tools"]}


def test_everything_legacy_session_through_gateway(gw, everything):
    s = gw.add_manual(everything, "everything", {"method": "none"}, tools=("echo", "get-sum"))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    assert c.initialize("2025-11-25")["protocolVersion"] == "2025-11-25"
    assert c.session and c.session.startswith("gA")  # the real server's session id, sealed
    assert sorted(c.tool_names()) == ["echo", "get-sum"]
    _, msg, _ = c.call("echo", {"message": "real"})
    assert "real" in msg["result"]["content"][0]["text"]
    _, msg, _ = c.call("get-sum", {"a": 2, "b": 40})
    assert "42" in msg["result"]["content"][0]["text"]
    _, msg, _ = c.call("get-env")
    assert msg["error"]["data"]["reason"] == "tool_not_allowed"


@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18"])
def test_everything_older_handshake_revisions(gw, everything, version):
    s = gw.add_manual(everything, "ev-" + version.replace("-", ""), {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    assert c.initialize(version)["protocolVersion"] == version
    assert c.tool_names() == ["echo"]


def test_everything_modern_through_gateway(gw, everything):
    s = gw.add_manual(everything, "everything-modern", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    r, msg = c.modern("server/discover")
    assert msg["result"]["supportedVersions"] == [MODERN]
    r, msg = c.modern("tools/list")
    assert [t["name"] for t in msg["result"]["tools"]] == ["echo"]
    assert "ttlMs" in msg["result"] and "cacheScope" in msg["result"]  # kept by the filter
    r, msg = c.modern("tools/call", {"name": "echo", "arguments": {"message": "modern"}}, name="echo")
    assert "modern" in msg["result"]["content"][0]["text"]
    assert "mcp-session-id" not in r.headers


def test_everything_progress_through_gateway(gw, everything):
    s = gw.add_manual(everything, "ev-progress", {"method": "none"}, tools=("trigger-long-running-operation",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    _, msg, msgs = c.request("tools/call", {"name": "trigger-long-running-operation",
                                            "arguments": {"duration": 1, "steps": 3},
                                            "_meta": {"progressToken": "p"}})
    assert [m["params"]["progress"] for m in msgs if m.get("method") == "notifications/progress"] == [1, 2, 3]
    assert "result" in msg


def test_everything_sdk_client_auto_mode_and_elicitation(gw, everything):
    """The reference CLI (SDK Client, auto mode) through the gateway, including a real MRTR elicitation."""
    s = gw.add_manual(everything, "ev-cli", {"method": "none"}, tools=("echo", "trigger-elicitation-request"))
    cg = flows.Gateway(gw.url, gw.token())

    async def run(client):
        echo = (await client.call_tool("echo", {"message": "cli"})).content[0].text
        names = [t.name for t in (await client.list_tools()).tools]
        return echo, names
    echo, names = anyio.run(flows.with_session, cg, s["id"], None, run)
    assert "cli" in echo and sorted(names) == ["echo", "trigger-elicitation-request"]

    asked = []

    def answer(message, schema):
        asked.append(message)
        return {k: "x" if v.get("type") == "string" else (1 if v.get("type") in ("number", "integer") else True)
                for k, v in (schema.get("properties") or {}).items()}

    async def elicit(client):
        return (await client.call_tool("trigger-elicitation-request", {})).content
    content = anyio.run(flows.with_session, cg, s["id"], None, elicit, answer)
    assert asked and content


def test_everything_session_across_replicas(db_url, mock_oauth, everything):
    with run_gateway(gateway_settings(db_url, mock_oauth)) as a, run_gateway(gateway_settings(db_url, mock_oauth)) as b:
        s = a.add_manual(everything, "ev-replicas", {"method": "none"}, tools=("echo",))
        ca = RawClient(a.http, f"/mcp/{s['id']}", a.user_headers())
        ca.initialize()
        cb = RawClient(b.http, f"/mcp/{s['id']}", b.user_headers())
        cb.session, cb.version = ca.session, ca.version
        _, msg, _ = cb.call("echo", {"message": "other replica"})
        assert "other replica" in msg["result"]["content"][0]["text"]


# ---------------------------------------------------------------------------
# simple-auth: real OAuth authorization server + protected MCP server
# ---------------------------------------------------------------------------


def test_simple_auth_detect(gw, simple_auth):
    d, m = detect(gw, simple_auth["mcp"])
    assert not m["none"]["usable"]
    assert m["oauth_dcr"]["usable"]
    assert not m["oauth_cimd"]["usable"] and "Client ID Metadata" in m["oauth_cimd"]["reason"]
    assert m["oauth_org_app"]["clients"] == ["confidential"]  # the AS has no `none` client auth
    assert d["scopes_supported"] == ["user"] and d["sign_in_host"] == "localhost"
    assert d["resource"] == simple_auth["mcp"]
    assert d["suggested_method"] == "oauth_dcr"


def test_simple_auth_dcr_sign_in_call_refresh(gw, simple_auth):
    s = gw.add_manual(simple_auth["mcp"], "simple-auth", {"method": "oauth_dcr"}, tools=("get_time",),
                      sign_in_host="localhost")
    cg = flows.Gateway(gw.url, gw.token())
    info = cg.connection_info(s["id"])
    assert info["auth"]["oauth"]["resource"] == simple_auth["mcp"]
    assert info["auth"]["sign_in"]["status"] == "ok"
    cred = flows.login(cg, s["id"], headless=True)  # submits the demo login form

    async def run(client):
        return [t.name for t in (await client.list_tools()).tools], (await client.call_tool("get_time", {})).content
    names, content = anyio.run(flows.with_session, cg, s["id"], cred, run)
    assert names == ["get_time"] and content
    # This demo AS issues no refresh tokens ("not supported in this example"),
    # so the client is told to sign in again rather than failing obscurely.
    assert cred.refresh_token is None
    with pytest.raises(flows.FlowError, match="sign in again"):
        flows.refresh(cg, cred)


def test_simple_auth_rejects_bad_token_as_upstream_auth_required(gw, simple_auth):
    s = gw.add_manual(simple_auth["mcp"], "simple-auth-bad", {"method": "oauth_dcr"}, tools=("get_time",))
    headers = {**gw.user_headers(), **gw.upstream_headers(s["id"], "Bearer not-a-real-token")}
    c = RawClient(gw.http, f"/mcp/{s['id']}", headers)
    r, _, _ = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 401
    err = r.json()["error"]
    assert err["code"] == "upstream_auth_required" and err["auth"]["reason"] == "rejected"
    assert err["auth"]["upstream_challenge"]["error"] == "invalid_token"


def test_simple_auth_confidential_org_app_through_token_relay(gw, simple_auth):
    """Register a confidential client at the real AS, configure it as the org app,
    and sign in with the gateway's token relay holding the secret."""
    reg = httpx.post(simple_auth["as"] + "/register", json={
        "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
        "application_type": "native", "client_name": "org app"}).json()
    assert reg.get("client_secret"), reg
    s = gw.add_manual(simple_auth["mcp"], "simple-auth-org", {
        "method": "oauth_org_app", "client": "confidential", "client_id": reg["client_id"],
        "client_secret": reg["client_secret"], "redirect_uri": REDIRECT}, tools=("get_time",),
        sign_in_host="localhost")  # the pin Detect reports
    cg = flows.Gateway(gw.url, gw.token())
    info = cg.connection_info(s["id"])
    assert reg["client_secret"] not in str(info) and "token_relay" in info["auth"]["oauth"]
    cred = flows.login(cg, s["id"], headless=True)
    assert cred.relay_refresh_url and cred.token_endpoint is None

    async def run(client):
        return (await client.call_tool("get_time", {})).content
    assert anyio.run(flows.with_session, cg, s["id"], cred, run)
    # Refresh through the relay: this AS does not support refresh tokens, and the
    # relay hands its OAuth error back unchanged (status and body, no-store).
    r = gw.http.post(f"/api/client/servers/{s['id']}/oauth/refresh", json={"refresh_token": "anything"},
                     headers=gw.user_headers())
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert r.headers["cache-control"] == "no-store"
