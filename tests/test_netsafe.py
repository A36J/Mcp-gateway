"""Network safety: save time, after DNS, at connect, on redirects, and for
every URL that discovery metadata names."""

from __future__ import annotations

import ipaddress
import socket

import anyio
import httpx2 as httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from conftest import ServerThread, free_port
from mcpgw.netsafe import NetPolicy, UnsafeURLError, make_client
from mcpgw.upstream.discovery import DiscoveryError, detect, discover_oauth


@pytest.mark.parametrize("url,ok", [
    ("https://8.8.8.8/mcp", True),
    ("http://10.1.2.3/mcp", True),
    ("http://192.168.1.10:8080/mcp", True),
    ("http://172.20.0.5/mcp", True),
    ("http://[fd00::1]/mcp", True),
    ("http://8.8.8.8/mcp", False),          # public over plain http
    ("http://127.0.0.1/mcp", False),
    ("http://localhost/mcp", False),
    ("http://api.localhost/mcp", False),
    ("http://[::1]/mcp", False),
    ("http://[::ffff:127.0.0.1]/mcp", False),
    ("http://169.254.169.254/latest/meta-data", False),
    ("http://[fd00:ec2::254]/latest/meta-data", False),   # AWS IMDS, IPv6 (inside fc00::/7)
    ("http://[fd20:ce::254]/computeMetadata/v1", False),  # GCP metadata, IPv6
    ("http://100.100.100.200/latest/meta-data", False),   # Alibaba (inside 100.64/10)
    ("http://[::ffff:169.254.169.254]/", False),
    ("http://[fe80::1]/mcp", False),
    ("http://0.0.0.0/mcp", False),
    ("http://224.0.0.1/mcp", False),
    ("http://240.0.0.1/mcp", False),         # reserved
    ("https://user:pw@8.8.8.8/", False),
    ("file:///etc/passwd", False),
    ("http://10.9.9.9/mcp", False),          # the gateway's own service (CIDR)
    ("https://gateway.internal/mcp", False), # the gateway's own service (name)
])
def test_policy_table(url, ok):
    p = NetPolicy(own_hosts=["10.9.0.0/16", "gateway.internal"])

    async def check():
        await p.check_url(url)
    if ok:
        anyio.run(check)
    else:
        with pytest.raises(UnsafeURLError):
            anyio.run(check)


@pytest.fixture
def strict_gw(db_url, mock_oauth):
    from conftest import gateway_settings, run_gateway

    with run_gateway(gateway_settings(db_url, mock_oauth, unsafe_allow_loopback=False,
                                      own_hosts=["gateway.internal"])) as gw:
        yield gw


@pytest.mark.parametrize("url", ["http://169.254.169.254/mcp", "http://127.0.0.1:9/mcp", "http://8.8.8.8/mcp",
                                 "https://gateway.internal/mcp", "http://localhost/mcp"])
def test_save_time_refusal(strict_gw, url):
    r = strict_gw.admin("POST", "/api/admin/servers/manual",
                        json={"url": url, "slug": "x", "title": "x", "auth": {"method": "none"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsafe_url"
    r = strict_gw.admin("POST", "/api/admin/servers/detect", json={"url": url})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsafe_url"


def test_connect_time_check_closes_dns_rebinding(monkeypatch):
    """The name resolves to a private address at check time and to loopback
    at connect time; the connect-time check sees the second answer."""
    p = NetPolicy()
    answers = [[ipaddress.ip_address("10.0.0.7")], [ipaddress.ip_address("127.0.0.1")]]

    async def fake_resolve(host, port):
        return answers.pop(0) if len(answers) > 1 else answers[0]
    monkeypatch.setattr(p, "resolve", fake_resolve)

    async def go():
        async with make_client(p) as c:
            await c.get("http://rebind.example:8080/mcp")
    with pytest.raises(UnsafeURLError, match="loopback"):
        anyio.run(go)


def _private_ip() -> str | None:
    """A non-loopback private address of this machine, for redirect tests."""
    candidates = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.add(info[4][0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            candidates.add(s.getsockname()[0])
    except OSError:
        pass
    import subprocess
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        candidates.update(out)
    except OSError:
        pass
    for c in candidates:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            continue
        if NetPolicy().classify(ip) == "private" and not ip.is_loopback:
            return c
    return None


def test_redirect_to_loopback_refused():
    ip = _private_ip()
    if ip is None:
        pytest.skip("no private interface address to bind a redirecting server on")
    target_port = free_port()

    async def redirect(_):
        return RedirectResponse(f"http://127.0.0.1:{target_port}/secret", status_code=302)
    app = Starlette(routes=[Route("/r", redirect)])
    with ServerThread(app, host="0.0.0.0") as srv:
        p = NetPolicy()

        async def go():
            async with make_client(p, follow_redirects=True) as c:
                r = await c.get(f"http://{ip}:{srv.port}/r")
                return r
        with pytest.raises(httpx.ConnectError, match="loopback"):
            anyio.run(go)

        # And through the discovery code path used by Detect.
        async def det():
            async with make_client(p, follow_redirects=True) as c:
                return await detect(c, f"http://{ip}:{srv.port}/r", p)
        res = anyio.run(det)
        assert not res["connect"]["ok"]


def test_redirect_in_metadata_fetch_refused(monkeypatch):
    """Metadata fetches follow redirects; each hop is checked (loopback allowed
    for the mock itself, link-local refused)."""
    async def redirect(_):
        return RedirectResponse("http://169.254.169.254/latest/meta-data", status_code=302)

    async def mcp(_):
        return JSONResponse({"error": "unauthorized"}, 401)
    app = Starlette(routes=[Route("/.well-known/oauth-protected-resource/mcp", redirect),
                            Route("/mcp", mcp, methods=["POST", "DELETE"])])
    with ServerThread(app) as srv:
        p = NetPolicy(allow_loopback=True)

        async def go():
            async with make_client(p, follow_redirects=True) as c:
                return await discover_oauth(c, srv.url + "/mcp", p)
        with pytest.raises(DiscoveryError) as e:
            anyio.run(go)
        assert e.value.code == "unsafe_url"


@pytest.mark.parametrize("bad", ["resource_metadata", "authorization_server", "token_endpoint"])
def test_urls_named_by_metadata_are_checked(bad):
    port_box = {}

    async def mcp(_):
        rm = ("http://169.254.169.254/prm" if bad == "resource_metadata"
              else f"http://127.0.0.1:{port_box['p']}/.well-known/oauth-protected-resource/mcp")
        return JSONResponse({}, 401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{rm}"'})

    async def prm(_):
        a = "http://169.254.169.254/as" if bad == "authorization_server" else f"http://127.0.0.1:{port_box['p']}/as"
        return JSONResponse({"resource": f"http://127.0.0.1:{port_box['p']}/mcp", "authorization_servers": [a]})

    async def asm(_):
        b = f"http://127.0.0.1:{port_box['p']}/as"
        tok = "http://169.254.169.254/token" if bad == "token_endpoint" else f"{b}/token"
        return JSONResponse({"issuer": b, "authorization_endpoint": f"{b}/authorize", "token_endpoint": tok,
                             "code_challenge_methods_supported": ["S256"]})
    app = Starlette(routes=[Route("/mcp", mcp, methods=["POST", "DELETE"]),
                            Route("/.well-known/oauth-protected-resource/mcp", prm),
                            Route("/.well-known/oauth-authorization-server/as", asm)])
    port = free_port()
    port_box["p"] = port
    with ServerThread(app, port=port) as srv:
        p = NetPolicy(allow_loopback=True)

        async def go():
            async with make_client(p, follow_redirects=True) as c:
                return await discover_oauth(c, srv.url + "/mcp", p)
        with pytest.raises(DiscoveryError) as e:
            anyio.run(go)
        assert e.value.code == "unsafe_url" and "169.254.169.254" in e.value.message


def test_relay_refuses_upstream_that_now_resolves_to_loopback(strict_gw, db_url):
    """A server saved earlier whose URL is now unsafe is refused at request time."""
    import asyncio
    import uuid

    import asyncpg

    async def insert():
        conn = await asyncpg.connect(db_url)
        sid = uuid.uuid4()
        await conn.execute(
            "INSERT INTO servers (id, slug, title, url, auth_method, auth_config, grants, allowed_tools, created_by)"
            " VALUES ($1, 'sneaky', 'x', 'http://127.0.0.1:9/mcp', 'none', '{\"method\":\"none\"}', '{eng}', '{echo}', 't')",
            sid)
        await conn.close()
        return sid
    sid = asyncio.run(insert())
    r = strict_gw.http.post(f"/mcp/{sid}", json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                            headers={**strict_gw.user_headers(), "Accept": "application/json, text/event-stream"})
    assert r.status_code == 502 and "network policy" in r.json()["error"]["message"]


def test_redirect_to_link_local_refused_always_runs():
    """Same check as above without needing a private interface: loopback is
    allowed for the test server, and the redirect target (metadata IP) is not."""
    async def redirect(_):
        return RedirectResponse("http://169.254.169.254/latest/meta-data", status_code=302)
    app = Starlette(routes=[Route("/r", redirect), Route("/mcp", redirect, methods=["POST"])])
    with ServerThread(app) as srv:
        p = NetPolicy(allow_loopback=True)

        async def go():
            async with make_client(p, follow_redirects=True) as c:
                await c.get(srv.url + "/r")
        with pytest.raises(httpx.ConnectError, match="link-local"):
            anyio.run(go)
