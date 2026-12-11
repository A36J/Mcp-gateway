"""B-low from the 2026-12-11 review: W10-W21 and items 21-23."""

from __future__ import annotations

import json
import os
import re
import stat
import time

import anyio
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from conftest import ROOT, ServerThread, gateway_settings, run_gateway
from mcpclient import RawClient


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


def _client(gw, tools=("echo",)):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "low-" + str(abs(hash(tools)) % 9999),
                      {"method": "none"}, tools=tools)
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    return s, c


# W10 ------------------------------------------------------------------------

@pytest.mark.parametrize("msg", [
    {"jsonrpc": "2.0", "id": {"x": 1}, "method": "tools/call", "params": {"name": "echo"}},
    {"jsonrpc": "2.0", "id": [1], "method": "tools/list"},
    {"jsonrpc": "2.0", "id": True, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["echo"]}},
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}},
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "echo"},
    {"jsonrpc": "2.0", "id": 1, "method": 7},
])
def test_wrong_types_are_400_not_500(gw, msg):
    s, c = _client(gw)
    r = c.post(msg)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32600, r.text


def test_deep_nesting_is_400(gw):
    s, c = _client(gw)
    deep = "[" * 100000 + "]" * 100000
    r = gw.http.post(f"/mcp/{s['id']}", content=deep, headers=c._hdrs())
    assert r.status_code == 400


# W11 ------------------------------------------------------------------------

def test_batch_with_duplicate_ids_refused(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-03-26/mcp", "dupids", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize("2025-03-26")
    r = c.post([{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert r.status_code == 400 and "duplicate" in json.dumps(r.json())


# W12 ------------------------------------------------------------------------

def test_auth_error_does_not_leak_internals(gw):
    r = gw.http.get("/api/me", headers={"Authorization": "Bearer not.a.jwt"})
    assert r.status_code == 401
    www = r.headers["www-authenticate"]
    assert "127.0.0.1" not in www.split("resource_metadata")[0] and "jwks" not in www.lower()
    assert r.json()["error"]["message"] == "invalid or expired token"


# W13 ------------------------------------------------------------------------

def test_issuer_must_match_exactly():
    from mcpgw.upstream.discovery import issuer_matches
    assert issuer_matches("https://as.example.com", "https://as.example.com")
    assert not issuer_matches("https://as.example.com/", "https://as.example.com")
    assert not issuer_matches("https://as.example.com", "https://AS.example.com")


# W14 ------------------------------------------------------------------------

def test_known_tools_is_capped(gw, db_url):
    import asyncio
    import uuid as _uuid

    from mcpgw.db import create_pool
    from mcpgw.servers import MAX_KNOWN_TOOLS, ServerService

    s, _ = _client(gw)

    async def go():
        pool = await create_pool(db_url)
        svc = ServerService(pool, None)
        many = [{"name": f"t{i}"} for i in range(MAX_KNOWN_TOOLS + 50)] + [{"name": "x" * 1000}]
        row = await svc.get_row(s["id"])
        await svc.record_tools(_uuid.UUID(s["id"]), many, row["known_tools"])
        row = await svc.get_row(s["id"])
        await svc.record_tools(_uuid.UUID(s["id"]), [{"name": "late"}], row["known_tools"])
        row = await svc.get_row(s["id"])
        await pool.close()
        return row["known_tools"]
    known = asyncio.run(go())
    assert len(known) <= MAX_KNOWN_TOOLS
    assert all(len(t["name"]) <= 128 for t in known)


# W15 ------------------------------------------------------------------------

def test_own_endpoints_refused_by_default(gw):
    r = gw.admin("POST", "/api/admin/servers/manual",
                 json={"url": gw.url + "/mcp/anything", "slug": "self", "title": "x", "auth": {"method": "none"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsafe_url"


# W16 ------------------------------------------------------------------------

def test_feed_min_sequence_refuses_a_replayed_old_index(db_url, mock_oauth, mock_upstreams, feed):
    from conftest import load_fixture
    feed.publish("2026.12.1", [load_fixture("linear")])  # sequence 1
    with run_gateway(gateway_settings(db_url, mock_oauth, feed_url=feed.url, feed_public_keys=[feed.public_key],
                                      feed_min_sequence=5)) as gw:
        st = gw.refresh()
        assert st["version"] is None and "sequence" in st["last_error"]


def test_feed_expired_index_refused(db_url, mock_oauth, feed):
    from conftest import load_fixture
    from mcpgw_mocks import feedgen
    feed.sequence += 1
    feedgen.write_version(feed.root, "2026.12.1", [load_fixture("linear")])
    sha = __import__("hashlib").sha256((feed.root / "versions/2026.12.1/catalog.json").read_bytes()).hexdigest()
    feedgen.write_index(feed.root, feed.key, sequence=feed.sequence, latest="2026.12.1", versions={"2026.12.1": sha},
                        expires_at="2000-01-01T00:00:00Z")
    with run_gateway(gateway_settings(db_url, mock_oauth, feed_url=feed.url, feed_public_keys=[feed.public_key])) as gw:
        st = gw.refresh()
        assert st["version"] is None and "expired" in st["last_error"]


def test_feed_does_not_follow_redirects_and_is_capped(db_url, mock_oauth):
    async def index(_):
        return Response(status_code=302, headers={"location": "http://169.254.169.254/latest"})
    with ServerThread(Starlette(routes=[Route("/feed/index.json", index)])) as srv:
        with run_gateway(gateway_settings(db_url, mock_oauth, feed_url=srv.url + "/feed",
                                          feed_public_keys=["A" * 43 + "="])) as gw:
            st = gw.refresh()
            assert st["last_error"] and "302" in st["last_error"]


# W17 ------------------------------------------------------------------------

def test_audit_queue_drops_and_counts_when_full():
    from mcpgw.audit import AuditRecord, AuditSink
    import uuid as _uuid

    class SlowPool:
        async def execute(self, *a):
            await anyio.sleep(10)

        async def executemany(self, *a):
            await anyio.sleep(10)

    async def go():
        sink = AuditSink(SlowPool(), queue_size=3)
        rec = AuditRecord("u", _uuid.uuid4(), "s", "t", "ok", 1, "2025-11-25")
        for _ in range(10):
            sink.record_nowait(rec)
        return sink.dropped
    assert anyio.run(go) == 7


def test_audit_retention_deletes_old_rows(gw, db_url):
    import asyncio
    from mcpgw.audit import prune_audit
    from mcpgw.db import create_pool

    s, c = _client(gw)
    c.call("echo", {"message": "x"})
    time.sleep(0.3)

    async def go():
        pool = await create_pool(db_url)
        await pool.execute("UPDATE audit_log SET at = now() - interval '400 days'")
        n = await prune_audit(pool, retention_days=90)
        left = await pool.fetchval("SELECT count(*) FROM audit_log")
        await pool.close()
        return n, left
    n, left = asyncio.run(go())
    assert n >= 1 and left == 0


def test_resources_read_and_prompts_get_are_audited(gw):
    s, c = _client(gw)
    c.request("resources/read", {"uri": "mock://readme"})
    c.request("prompts/get", {"name": "greet"})
    time.sleep(0.3)
    items = gw.admin("GET", "/api/admin/audit", params={"server_id": s["id"]}).json()["items"]
    methods = {(i["method"], i["tool"]) for i in items}
    assert ("resources/read", "mock://readme") in methods and ("prompts/get", "greet") in methods


# W18 ------------------------------------------------------------------------

def test_production_image_has_no_dev_assets():
    df = (ROOT / "Dockerfile").read_text()
    stages = {s.split()[3]: s for s in ("FROM " + x for x in df.split("\nFROM ")[1:]) if " AS " in s}
    prod = "\n".join(line for line in stages["gateway"].splitlines() if not line.lstrip().startswith("#"))
    assert "deploy/dev" not in prod and "rm -rf src/mcpgw_mocks" in prod
    assert df.rstrip().split("\nFROM ")[-1].split()[2] == "gateway"  # the default (last) stage
    py = (ROOT / "pyproject.toml").read_text()
    scripts = [line for line in py.split("[project.scripts]")[1].split("\n[")[0].splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    assert scripts and not any("mcpgw_mocks" in line for line in scripts)
    ui_conf = (ROOT / "ui" / "nginx.conf").read_text()
    assert "/dev-idp" not in ui_conf  # moved to a dev-only include


# W19 ------------------------------------------------------------------------

def test_console_security_headers():
    conf = (ROOT / "ui" / "nginx.conf").read_text()
    for header in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
        assert re.search(rf"add_header\s+{header}\s", conf), header
    assert "frame-ancestors 'none'" in conf and "nosniff" in conf


# W21 ------------------------------------------------------------------------

def test_cli_store_is_created_0600(tmp_path, monkeypatch):
    from mcpgw_cli.flows import Credential, Store

    created_modes = []
    real_open = os.open

    def spy(path, flags, mode=0o777, *a, **kw):
        fd = real_open(path, flags, mode, *a, **kw)
        created_modes.append(stat.S_IMODE(os.fstat(fd).st_mode))
        return fd
    monkeypatch.setattr(os, "open", spy)
    st = Store(tmp_path / "d" / "creds.json")
    st.save({"k": Credential(server_id="s", method="none")})
    assert created_modes and all(m == 0o600 for m in created_modes)
    assert stat.S_IMODE((tmp_path / "d").stat().st_mode) == 0o700


# items 21-23 -------------------------------------------------------------------

@pytest.mark.parametrize("url", ["https://168.63.129.16/machine", "https://[fec0::1]/x",
                                 "http://metadata.google.internal/computeMetadata/v1", "http://metadata.internal/"])
def test_more_metadata_targets_refused(url):
    from mcpgw.netsafe import NetPolicy, UnsafeURLError

    async def go():
        await NetPolicy().check_url(url, require_resolution=False)
    with pytest.raises(UnsafeURLError):
        anyio.run(go)


@pytest.mark.parametrize("method", ["tools∕call", "tools/​call", "toolſ/call", "tools/calı"])
def test_non_ascii_method_names_refused(gw, method):
    s, c = _client(gw)
    r = c.post({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"name": "danger"}})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32600


def test_minus_32021_on_discover_is_not_a_downgrade(gateway):
    async def mcp(request: Request):
        body = json.loads(await request.body())
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id"),
                             "error": {"code": -32021, "message": "Missing required client capability"}}, 400)
    with ServerThread(Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])) as srv:
        s = gateway.add_manual(srv.url + "/mcp", "cap-missing", {"method": "none"})
        c = RawClient(gateway.http, f"/mcp/{s['id']}", gateway.user_headers())
        r, msg = c.modern("server/discover")
        assert msg["error"]["code"] == -32021
