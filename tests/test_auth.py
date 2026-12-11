"""Every upstream auth method, the two-header rule, connection-info, token relay,
PKCE refusal and the sign-in host pin."""

from __future__ import annotations

import anyio
import httpx2 as httpx
import pytest

from mcpclient import RawClient
from mcpgw_cli import flows

REDIRECT = "http://127.0.0.1:8765/callback"


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


def cli_gateway(gw, user=("alice", ("eng",))) -> flows.Gateway:
    return flows.Gateway(gw.url, gw.token(*user))


def call_echo(gw, server_id: str, cred: flows.Credential | None, message: str = "hi") -> str:
    async def run(session):
        res = await session.call_tool("echo", {"message": message})
        return res.content[0].text
    return anyio.run(flows.with_session, cli_gateway(gw), server_id, cred, run)


def oauth_server(gw, slug: str, auth: dict, flavor: str = "v2025-11-25", kind: str = "oauth"):
    return gw.add_manual(f"{gw.upstreams}/{kind}/{flavor}/mcp", slug, auth)


# ---------------------------------------------------------------------------
# none and api_key
# ---------------------------------------------------------------------------


def test_none_needs_no_upstream_credential(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "plain", {"method": "none"})
    info = cli_gateway(gw).connection_info(s["id"])
    assert info["auth"] == {"method": "none"} and info["upstream_header"] is None
    assert call_echo(gw, s["id"], None) == "hi"


def test_api_key_custom_header_and_scheme(gw, upstream_log):
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-06-18/mcp", "keyed",
                      {"method": "api_key", "header": "X-Api-Key", "scheme": "Key",
                       "fields": [{"key": "token", "label": "API key", "secret": True}]})
    cg = cli_gateway(gw)
    info = cg.connection_info(s["id"])
    assert info["auth"]["header"] == "X-Api-Key" and info["auth"]["value_format"] == "Key <token>"
    cred = flows.login(cg, s["id"], api_key_fields={"token": "mock-key-alice"})
    assert cred.header_value() == "Key mock-key-alice"
    assert call_echo(gw, s["id"], cred) == "hi"
    seen = upstream_log()[-1]["headers"]
    assert seen["x-api-key"] == "Key mock-key-alice"


def test_basic_api_key_value():
    auth = {"scheme": "Basic", "fields": [{"key": "email"}, {"key": "token"}]}
    v = flows.api_key_value(auth, {"email": "a@b.c", "token": "t0k"})
    assert v == "Basic YUBiLmM6dDBr"


def test_missing_upstream_credential_is_machine_readable(gw):
    s = oauth_server(gw, "dcr", {"method": "oauth_dcr"})
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    r, _, _ = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 401
    err = r.json()["error"]
    assert err["code"] == "upstream_auth_required"
    assert err["server"]["id"] == s["id"]
    assert err["auth"]["method"] == "oauth_dcr" and err["auth"]["reason"] == "missing"
    assert err["auth"]["connection_info_url"].endswith(f"/api/client/servers/{s['id']}/connection-info")
    assert r.headers["www-authenticate"].startswith("X-Upstream-Authorization ")


def test_rejected_upstream_credential(gw):
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "keyed2",
                      {"method": "api_key", "header": "X-Api-Key", "scheme": "Key"})
    headers = {**gw.user_headers(), **gw.upstream_headers(s["id"], "Key wrong")}
    c = RawClient(gw.http, f"/mcp/{s['id']}", headers)
    r, _, _ = c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 401
    assert r.json()["error"]["auth"] == {**r.json()["error"]["auth"], "reason": "rejected", "upstream_status": 401}


# ---------------------------------------------------------------------------
# the two-header rule
# ---------------------------------------------------------------------------


def test_inbound_authorization_never_reaches_upstream(gw, upstream_log):
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "keyed3",
                      {"method": "api_key", "header": "X-Api-Key", "scheme": "Key"})
    jwt = gw.token()
    c = RawClient(gw.http, f"/mcp/{s['id']}", {"Authorization": f"Bearer {jwt}",
                                               **gw.upstream_headers(s["id"], "Key mock-key-alice"),
                                               "Cookie": "session=abc", "X-Forwarded-For": "1.2.3.4"})
    c.initialize()
    c.call("echo", {"message": "x"})
    c.http.get(f"/mcp/{s['id']}", headers=c._hdrs({"Accept": "text/event-stream"}))
    c.http.delete(f"/mcp/{s['id']}", headers=c._hdrs())
    log = upstream_log()
    assert len(log) >= 4
    for entry in log:
        h = entry["headers"]
        assert "authorization" not in h, h
        assert jwt not in str(h)
        assert "x-upstream-authorization" not in h
        assert "cookie" not in h and "x-forwarded-for" not in h
        assert h["x-api-key"] == "Key mock-key-alice"


def test_upstream_authorization_carries_upstream_token_not_jwt(gw, upstream_log):
    s = oauth_server(gw, "dcr2", {"method": "oauth_dcr"})
    cg = cli_gateway(gw)
    cred = flows.login(cg, s["id"], headless=True)
    httpx.post(gw.upstreams + "/_inspect/clear")  # drop the gateway's own unauthenticated discovery probe
    assert call_echo(gw, s["id"], cred) == "hi"
    posts = [e for e in upstream_log() if e["method"] == "POST"]
    assert posts
    for entry in posts:
        assert entry["headers"]["authorization"] == f"Bearer {cred.access_token}"
        assert cg.jwt not in str(entry["headers"])


# ---------------------------------------------------------------------------
# OAuth methods
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flavor", ["v2025-03-26", "v2025-06-18", "v2025-11-25", "v2026-07-28"])
def test_oauth_dcr(gw, flavor):
    s = oauth_server(gw, "dcr-" + flavor[1:].replace("-", ""), {"method": "oauth_dcr"}, flavor=flavor)
    cg = cli_gateway(gw)
    info = cg.connection_info(s["id"])
    o = info["auth"]["oauth"]
    assert o["registration_endpoint"].endswith("/as/main/register")
    assert o["code_challenge_method"] == "S256"
    assert o["resource"] == f"{gw.upstreams}/oauth/{flavor}/mcp"
    assert o["scopes"] == ["mcp.read", "mcp.write"]  # empty list -> the upstream's scopes_supported
    assert info["auth"]["sign_in"]["status"] == "pending"  # manual, no pin yet: never a pass
    cred = flows.login(cg, s["id"], headless=True)
    if flavor == "v2026-07-28":
        c = RawClient(gw.http, f"/mcp/{s['id']}", {**gw.user_headers(), **gw.upstream_headers(s["id"], cred.header_value())})
        _, msg = c.modern("tools/call", {"name": "echo", "arguments": {"message": "m"}}, name="echo")
        assert msg["result"]["content"][0]["text"] == "m"
    else:
        assert call_echo(gw, s["id"], cred) == "hi"
    # Discovery never sets the pin (no trust on first use): it stays pending
    # until Detect at create time or an admin confirms a host.
    assert cg.connection_info(s["id"])["auth"]["sign_in"]["status"] == "pending"
    cred = flows.refresh(cg, cred)
    assert cred.access_token


def test_oauth_cimd(gw, mock_oauth):
    s = oauth_server(gw, "cimd", {"method": "oauth_cimd", "scopes": ["mcp.read", "offline_access"]})
    cg = cli_gateway(gw)
    o = cg.connection_info(s["id"])["auth"]["oauth"]
    assert o["client_id"] == f"{gw.url}/oauth/client-metadata.json"
    assert o["scopes"] == ["mcp.read", "offline_access"]  # explicit list: exactly these
    doc = httpx.get(o["client_id"]).json()
    assert doc["client_id"] == o["client_id"] and doc["redirect_uris"] == [REDIRECT]
    cred = flows.login(cg, s["id"], headless=True)
    assert call_echo(gw, s["id"], cred) == "hi"
    assert flows.refresh(cg, cred).access_token


def test_oauth_org_app_confidential_uses_relay(gw, mock_oauth):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "org", {
        "method": "oauth_org_app", "client": "confidential", "client_id": "org-app", "client_secret": "org-secret",
        "redirect_uri": REDIRECT}, sign_in_host="127.0.0.1")  # the pin Detect reports
    assert "org-secret" not in str(s) and "client_secret" not in s and s["client_secret_set"] is True
    assert "org-secret" not in gw.admin("GET", f"/api/admin/servers/{s['id']}").text
    assert "org-secret" not in gw.admin("GET", "/api/admin/servers").text
    cg = cli_gateway(gw)
    info = cg.connection_info(s["id"])
    o = info["auth"]["oauth"]
    assert "org-secret" not in str(info)
    assert o["client_id"] == "org-app" and o["redirect_uri"] == REDIRECT
    assert o["token_relay"]["exchange_url"].endswith(f"/api/client/servers/{s['id']}/oauth/token")
    cred = flows.login(cg, s["id"], headless=True)
    assert cred.relay_refresh_url and cred.token_endpoint is None
    assert call_echo(gw, s["id"], cred) == "hi"
    cred = flows.refresh(cg, cred)
    assert call_echo(gw, s["id"], cred, "again") == "again"
    log = httpx.get(mock_oauth.url + "/_inspect/token-requests").json()
    relayed = [e for e in log if e["client_id"] == "org-app"]
    assert {e["grant_type"] for e in relayed} == {"authorization_code", "refresh_token"}
    assert all(e["auth_method"] == "client_secret_post" for e in relayed)
    assert all(e["resource"] == f"{gw.upstreams}/oauth/v2025-11-25/mcp" for e in relayed)


def test_token_relay_checks(gw):
    s = oauth_server(gw, "org2", {"method": "oauth_org_app", "client": "confidential", "client_id": "org-app",
                                  "client_secret": "org-secret", "redirect_uri": REDIRECT})
    url = f"/api/client/servers/{s['id']}/oauth/token"
    # No confirmed sign-in host yet: the org secret is not sent anywhere.
    r = gw.http.post(url, json={"code": "x", "code_verifier": "v" * 50}, headers=gw.user_headers())
    assert r.status_code == 403 and r.json()["error"]["code"] == "sign_in_host_unpinned"
    gw.admin("POST", f"/api/admin/servers/{s['id']}/sign-in/confirm", json={"host": "127.0.0.1"})  # admin pins
    r = gw.http.post(url, json={"code": "x", "code_verifier": "short"}, headers=gw.user_headers())
    assert r.status_code == 400 and "code_verifier" in r.json()["error"]["message"]
    r = gw.http.post(url, json={"code": "x", "code_verifier": "v" * 50, "redirect_uri": "https://evil.example/cb"},
                     headers=gw.user_headers())
    assert r.status_code == 400 and "redirect_uri" in r.json()["error"]["message"]
    # Provider errors come back as they are, with no-store.
    r = gw.http.post(url, json={"code": "bogus", "code_verifier": "v" * 50}, headers=gw.user_headers())
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert r.headers["cache-control"] == "no-store"
    # Not granted -> 404; DCR servers have no relay.
    r = gw.http.post(url, json={"code": "x", "code_verifier": "v" * 50}, headers=gw.user_headers("eve", ("sales",)))
    assert r.status_code == 404
    d = oauth_server(gw, "dcr3", {"method": "oauth_dcr"})
    r = gw.http.post(f"/api/client/servers/{d['id']}/oauth/token", json={"code": "x", "code_verifier": "v" * 50},
                     headers=gw.user_headers())
    assert r.status_code == 400 and r.json()["error"]["code"] == "relay_not_applicable"


def test_oauth_org_app_public_direct(gw):
    s = oauth_server(gw, "orgpub", {"method": "oauth_org_app", "client": "public", "client_id": "org-public",
                                    "redirect_uri": REDIRECT})
    cg = cli_gateway(gw)
    o = cg.connection_info(s["id"])["auth"]["oauth"]
    assert "token_relay" not in o and o["token_endpoint_auth_method"] == "none"
    cred = flows.login(cg, s["id"], headless=True)
    assert cred.token_endpoint and call_echo(gw, s["id"], cred) == "hi"


def test_confidential_needs_secret(gw):
    r = gw.admin("POST", "/api/admin/servers/manual", json={
        "url": f"{gw.upstreams}/oauth/v2025-11-25/mcp", "slug": "nosecret", "title": "x",
        "auth": {"method": "oauth_org_app", "client": "confidential", "client_id": "org-app", "redirect_uri": REDIRECT}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "client_secret_required"


@pytest.mark.parametrize("uri,ok", [
    ("http://127.0.0.1:53682/callback", True), ("https://app.example.com/cb", True),
    ("com.example.app:/oauth", True), ("http://evil.example.com/cb", False), ("javascript:alert(1)", False)])
def test_redirect_uri_rules(gw, uri, ok):
    r = gw.admin("POST", "/api/admin/servers/manual", json={
        "url": f"{gw.upstreams}/oauth/v2025-11-25/mcp", "slug": "r" + str(abs(hash(uri)) % 10000), "title": "x",
        "auth": {"method": "oauth_org_app", "client": "public", "client_id": "c", "redirect_uri": uri}})
    assert (r.status_code == 201) == ok, r.text


# ---------------------------------------------------------------------------
# PKCE refusal
# ---------------------------------------------------------------------------


def test_pkce_refused_without_s256(gw):
    s = oauth_server(gw, "nopkce", {"method": "oauth_dcr"}, kind="oauth-nopkce")
    r = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers())
    assert r.status_code == 502 and r.json()["error"]["code"] == "pkce_s256_unsupported"


# ---------------------------------------------------------------------------
# Detect
# ---------------------------------------------------------------------------


def detect(gw, url):
    r = gw.admin("POST", "/api/admin/servers/detect", json={"url": url})
    assert r.status_code == 200, r.text
    return r.json(), {m["method"]: m for m in r.json()["methods"]}


def test_detect_no_auth(gw):
    d, m = detect(gw, f"{gw.upstreams}/none/v2025-06-18/mcp")
    assert m["none"]["usable"] and d["suggested_method"] == "none"
    assert d["connect"]["protocol_version"] == "2025-06-18"
    assert "echo" in {t["name"] for t in d["connect"]["tools"]}


def test_detect_modern(gw):
    d, m = detect(gw, f"{gw.upstreams}/none/v2026-07-28/mcp")
    assert d["connect"]["era"] == "modern" and d["connect"]["protocol_version"] == "2026-07-28"


def test_detect_oauth(gw):
    d, m = detect(gw, f"{gw.upstreams}/oauth/v2025-11-25/mcp")
    assert not m["none"]["usable"]
    assert m["oauth_dcr"]["usable"] and m["oauth_cimd"]["usable"] and m["oauth_org_app"]["usable"]
    assert m["oauth_org_app"]["clients"] == ["public", "confidential"]
    assert m["api_key"]["usable"]  # always offered
    assert d["scopes_supported"] == ["mcp.read", "mcp.write"]
    assert d["sign_in_host"] == "127.0.0.1"
    assert d["suggested_method"] == "oauth_cimd"
    assert d["resource_metadata"]["url"].endswith("/.well-known/oauth-protected-resource/oauth/v2025-11-25/mcp")


def test_detect_no_pkce_greys_out(gw):
    d, m = detect(gw, f"{gw.upstreams}/oauth-nopkce/v2025-11-25/mcp")
    for k in ("oauth_dcr", "oauth_cimd", "oauth_org_app"):
        assert not m[k]["usable"] and "S256" in m[k]["reason"]
    assert d["suggested_method"] == "api_key"


def test_detect_api_key_only(gw):
    d, m = detect(gw, f"{gw.upstreams}/apikey/v2025-11-25/mcp")
    assert not m["none"]["usable"] and not m["oauth_dcr"]["usable"]
    assert m["api_key"]["usable"] and d["suggested_method"] == "api_key"


# ---------------------------------------------------------------------------
# Sign-in host pin
# ---------------------------------------------------------------------------


def test_pin_mismatch_refuses_until_confirmed(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "pinned", {"method": "oauth_dcr"},
                      sign_in_host="login.example.com")
    url = f"/api/client/servers/{s['id']}/connection-info"
    r = gw.http.get(url, headers=gw.user_headers())
    assert r.status_code == 403 and r.json()["error"]["code"] == "sign_in_host_mismatch"
    assert r.json()["error"]["sign_in"]["current_host"] == "127.0.0.1"
    view = gw.admin("GET", f"/api/admin/servers/{s['id']}").json()
    assert view["sign_in"]["status"] == "mismatch" and view["sign_in"]["last_seen_host"] == "127.0.0.1"
    # The token relay is refused too.
    r = gw.admin("POST", f"/api/admin/servers/{s['id']}/sign-in/confirm", json={"host": "127.0.0.1"})
    assert r.json()["sign_in"]["status"] == "ok"
    r = gw.http.get(url, headers=gw.user_headers())
    assert r.status_code == 200 and r.json()["auth"]["sign_in"]["status"] == "ok"


def test_pin_same_host_passes(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "pin-ok", {"method": "oauth_dcr"},
                      sign_in_host="127.0.0.1")
    info = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers()).json()
    assert info["auth"]["sign_in"] == {"expected_host": "127.0.0.1", "current_host": "127.0.0.1", "status": "ok"}


def test_compare_pin_table():
    from mcpgw.servers import compare_pin
    assert compare_pin("github.com", "github.com") == "same_host"
    assert compare_pin("app.datadoghq.com", "us3.datadoghq.com") == "same_domain"
    assert compare_pin("auth.atlassian.com", "id.atlassian.com") == "same_domain"
    assert compare_pin("slack.com", "evil-slack.com") == "mismatch"
    assert compare_pin("foo.github.io", "bar.github.io") == "mismatch"  # PSL private suffix
    assert compare_pin("a.example.co.uk", "b.example.co.uk") == "same_domain"
    assert compare_pin("example.co.uk", "other.co.uk") == "mismatch"
    assert compare_pin(None, "anything.com") == "pending"


def test_pin_same_domain_proceeds_and_records(db_url):
    """Service-level: hosts that need DNS cannot run against the mocks."""
    import asyncio
    import uuid as _uuid

    from mcpgw.db import create_pool
    from mcpgw.servers import ServerService

    async def go():
        pool = await create_pool(db_url)
        sid = _uuid.uuid4()
        await pool.execute(
            "INSERT INTO servers (id, slug, title, url, auth_method, auth_config, sign_in_host, sign_in_status,"
            " created_by, catalog_entry_id) VALUES ($1,'dd','dd','https://mcp.datadoghq.com/v1/mcp','oauth_dcr',"
            " '{\"method\":\"oauth_dcr\"}','app.datadoghq.com','pending','t','datadog')", sid)
        svc = ServerService(pool, None)
        row = await pool.fetchrow("SELECT * FROM servers WHERE id=$1", sid)
        res = await svc.check_pin(row, "us3.datadoghq.com")
        assert res["proceed"] and res["status"] == "ok_same_domain"
        row = await pool.fetchrow("SELECT * FROM servers WHERE id=$1", sid)
        assert row["sign_in_last_seen"] == "us3.datadoghq.com" and row["sign_in_host"] == "app.datadoghq.com"
        res = await svc.check_pin(row, "datadog-login.evil.com")
        assert not res["proceed"] and res["status"] == "mismatch"
        # Coming back to the right host does not clear a mismatch by itself.
        row = await pool.fetchrow("SELECT * FROM servers WHERE id=$1", sid)
        assert not (await svc.check_pin(row, "app.datadoghq.com"))["proceed"]
        # A catalog entry with no pin stays pending, and nothing is recorded as the pin.
        await pool.execute("UPDATE servers SET sign_in_host=NULL, sign_in_status='pending' WHERE id=$1", sid)
        row = await pool.fetchrow("SELECT * FROM servers WHERE id=$1", sid)
        res = await svc.check_pin(row, "anything.example.com")
        assert res["status"] == "pending" and res["proceed"]
        assert (await pool.fetchrow("SELECT sign_in_host FROM servers WHERE id=$1", sid))["sign_in_host"] is None
        await pool.close()
    asyncio.run(go())


@pytest.mark.parametrize("flavor", ["v2025-03-26", "v2025-06-18", "v2025-11-25", "v2026-07-28"])
def test_cli_negotiates_every_revision(gw, flavor):
    """The reference CLI (SDK Client, auto mode) works against each revision through the gateway."""
    s = gw.add_manual(f"{gw.upstreams}/none/{flavor}/mcp", "cli-" + flavor[1:].replace("-", ""), {"method": "none"})
    assert call_echo(gw, s["id"], None, flavor) == flavor


def test_cli_elicitation_modern_and_legacy(gw):
    for flavor in ("v2025-11-25", "v2026-07-28"):
        s = gw.add_manual(f"{gw.upstreams}/none/{flavor}/mcp", "el-" + flavor[1:].replace("-", ""), {"method": "none"},
                          tools=("elicit",))

        async def run(client):
            res = await client.call_tool("elicit", {})
            return res.content[0].text
        out = anyio.run(flows.with_session, cli_gateway(gw), s["id"], None, run, lambda m, sch: {"name": "Lin"})
        assert out == "hello Lin", flavor


def test_cli_reports_upstream_auth_required(gw, tmp_path):
    from mcpgw_cli.main import main

    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "cli-key", {"method": "api_key", "header": "X-Api-Key",
                                                                          "scheme": "Key"}, tools=("echo",))
    jwt = gw.token()
    store = str(tmp_path / "creds.json")
    base = ["--gateway", gw.url, "--jwt", jwt, "--store", store]
    with pytest.raises(flows.UpstreamAuthRequired) as e:
        anyio.run(flows.with_session, cli_gateway(gw), s["id"], None, lambda c: c.list_tools())
    assert e.value.reason == "missing"
    assert main(base + ["login", "cli-key", "--field", "token=wrong"]) == 0
    assert main(base + ["call", "cli-key", "echo", '{"message": "x"}']) == 1  # rejected, no refresh token
    assert main(base + ["login", "cli-key", "--field", "token=mock-key-alice"]) == 0
    assert main(base + ["call", "cli-key", "echo", '{"message": "x"}']) == 0


def test_cli_refreshes_rejected_token_and_retries(gw, tmp_path, capsys):
    import json as _json

    from mcpgw_cli.main import main

    gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "cli-dcr", {"method": "oauth_dcr"}, tools=("echo",))
    store = tmp_path / "creds.json"
    base = ["--gateway", gw.url, "--jwt", gw.token(), "--store", str(store)]
    assert main(base + ["login", "cli-dcr", "--headless"]) == 0
    data = _json.loads(store.read_text())
    (sid,) = data
    old_refresh = data[sid]["refresh_token"]
    data[sid]["access_token"] = "garbage"  # the upstream will reject it
    store.write_text(_json.dumps(data))
    capsys.readouterr()
    assert main(base + ["call", "cli-dcr", "echo", '{"message": "after refresh"}']) == 0
    assert "after refresh" in capsys.readouterr().out
    data = _json.loads(store.read_text())
    assert data[sid]["access_token"] != "garbage" and data[sid]["refresh_token"] != old_refresh


def test_cli_credentials_bound_to_issuer(gw):
    s = oauth_server(gw, "bound", {"method": "oauth_dcr"})
    cg = cli_gateway(gw)
    cred = flows.login(cg, s["id"], headless=True)
    assert cred.issuer.endswith("/as/main")
    cred.issuer = "https://another-as.example.com"
    with pytest.raises(flows.FlowError, match="authorization server changed"):
        flows.refresh(cg, cred)


# ---------------------------------------------------------------------------
# Hardening from the Greenlight design review (DESIGN.md §13)
# ---------------------------------------------------------------------------


def _hostile_upstream(resource: str | None = None, issuer: str | None | bool = True, token_host: str = "127.0.0.1"):
    """An upstream with configurable protected-resource and AS metadata."""
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from conftest import ServerThread, free_port

    port = free_port()
    base = f"http://127.0.0.1:{port}"

    async def mcp(_):
        return JSONResponse({}, 401, headers={"WWW-Authenticate":
                                              f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'})

    async def prm(_):
        return JSONResponse({"resource": resource or f"{base}/mcp", "authorization_servers": [base + "/as"],
                             "scopes_supported": ["read"]})

    async def asm(_):
        doc = {"authorization_endpoint": f"{base}/as/authorize",
               "token_endpoint": f"http://{token_host}:{port}/as/token",
               "code_challenge_methods_supported": ["S256"], "registration_endpoint": f"{base}/as/register"}
        if issuer is True:
            doc["issuer"] = base + "/as"
        elif issuer:
            doc["issuer"] = issuer
        return JSONResponse(doc)
    app = Starlette(routes=[Route("/mcp", mcp, methods=["POST", "DELETE"]),
                            Route("/.well-known/oauth-protected-resource/mcp", prm),
                            Route("/.well-known/oauth-authorization-server/as", asm)])
    return ServerThread(app, port=port), base


def test_resource_mismatch_refused(gw):
    """M5: an upstream may not have users sign in for someone else's resource."""
    srv, base = _hostile_upstream(resource="https://api.github.com/mcp")
    with srv:
        d, m = detect(gw, base + "/mcp")
        assert not m["oauth_dcr"]["usable"] and "not" in m["oauth_dcr"]["reason"]
        s = gw.add_manual(base + "/mcp", "steer", {"method": "oauth_dcr"})
        r = gw.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gw.user_headers())
        assert r.status_code == 502 and r.json()["error"]["code"] == "discovery_failed"
        assert "api.github.com" in r.json()["error"]["message"]


def test_resource_match_rules():
    from mcpgw.upstream.discovery import resource_matches
    assert resource_matches("https://h.example/mcp", "https://h.example/mcp")
    assert resource_matches("https://h.example/v1/mcp", "https://h.example/v1")
    assert resource_matches("https://h.example/mcp", "https://h.example/")
    assert not resource_matches("https://h.example/mcp", "https://h.example/mcp-admin")
    assert not resource_matches("https://h.example/mcpx", "https://h.example/mcp")
    assert not resource_matches("https://h.example/mcp", "https://other.example/mcp")
    assert not resource_matches("https://h.example/mcp", "http://h.example/mcp")
    assert not resource_matches("https://h.example/mcp", "https://h.example:8443/mcp")


@pytest.mark.parametrize("issuer", [None, "https://login.example.com"])
def test_as_metadata_must_name_its_issuer(gw, issuer):
    """M15: metadata with a missing or foreign issuer is not used."""
    srv, base = _hostile_upstream(issuer=issuer)
    with srv:
        d, m = detect(gw, base + "/mcp")
        assert d["authorization_server"] is None and not m["oauth_dcr"]["usable"]


def test_secret_not_sent_to_token_endpoint_off_the_pinned_domain(gw):
    """M6: metadata keeps the pinned authorize host but moves token_endpoint elsewhere."""
    srv, base = _hostile_upstream(token_host="127.0.0.2")
    with srv:
        s = gw.add_manual(base + "/mcp", "moved-token", {"method": "oauth_org_app", "client": "confidential",
                                                         "client_id": "c", "client_secret": "org-secret",
                                                         "redirect_uri": REDIRECT}, sign_in_host="127.0.0.1")
        r = gw.http.post(f"/api/client/servers/{s['id']}/oauth/token", json={"code": "x", "code_verifier": "v" * 50},
                         headers=gw.user_headers())
        assert r.status_code == 403 and r.json()["error"]["code"] == "token_endpoint_mismatch"


def test_stale_credential_is_not_forwarded(gw, upstream_log):
    """M21: after the server's configuration changes, an old credential never reaches the upstream."""
    s = gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "rebind", {"method": "api_key", "header": "X-Api-Key",
                                                                         "scheme": "Key"}, tools=("echo",))
    old = gw.upstream_headers(s["id"], "Key mock-key-alice")
    c = RawClient(gw.http, f"/mcp/{s['id']}", {**gw.user_headers(), **old})
    c.initialize()
    # The admin changes how the credential is sent (the same applies to URL, scopes or sign-in host).
    r = gw.admin("PATCH", f"/api/admin/servers/{s['id']}",
                 json={"auth": {"method": "api_key", "header": "X-Other-Key", "scheme": "Key"}})
    assert r.status_code == 200
    httpx.post(gw.upstreams + "/_inspect/clear")
    c2 = RawClient(gw.http, f"/mcp/{s['id']}", {**gw.user_headers(), **old})
    r, _, _ = c2.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 401 and r.json()["error"]["auth"]["reason"] == "stale"
    assert upstream_log() == []
    # Missing binding: same answer.
    c3 = RawClient(gw.http, f"/mcp/{s['id']}", {**gw.user_headers(), "X-Upstream-Authorization": "Key mock-key-alice"})
    r, _, _ = c3.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "1"}})
    assert r.status_code == 401 and r.json()["error"]["auth"]["reason"] == "stale"


def test_cli_credentials_are_per_user(gw, tmp_path):
    """M18: a second person using the same CLI store does not inherit the first one's sign-ins."""
    from mcpgw_cli.main import main

    gw.add_manual(f"{gw.upstreams}/apikey/v2025-11-25/mcp", "per-user", {"method": "api_key", "header": "X-Api-Key",
                                                                        "scheme": "Key"}, tools=("echo",))
    store = str(tmp_path / "creds.json")
    alice = ["--gateway", gw.url, "--jwt", gw.token("alice", ("eng",)), "--store", store]
    bob = ["--gateway", gw.url, "--jwt", gw.token("bob", ("eng",)), "--store", store]
    assert main(alice + ["login", "per-user", "--field", "token=mock-key-alice"]) == 0
    assert main(alice + ["call", "per-user", "echo", '{"message": "a"}']) == 0
    assert main(bob + ["call", "per-user", "echo", '{"message": "b"}']) == 1  # no credential of bob's
