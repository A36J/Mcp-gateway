"""Catalog entries, the signed feed, update-available and apply."""

from __future__ import annotations

import copy
import json

import pytest

from conftest import load_fixture, mock_entry
from mcpgw.catalog.models import EntryError, InputError, parse_entry, resolve_inputs

FIXTURES = ["github", "datadog", "linear", "slack", "atlassian"]


# ---------------------------------------------------------------------------
# entry format
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", FIXTURES)
def test_fixtures_are_valid(name):
    e = parse_entry(load_fixture(name))
    assert e.id == name


def test_datadog_choice_sets_sign_in_host():
    e = parse_entry(load_fixture("datadog"))
    url, host, _ = resolve_inputs(e, {"site": "us5.datadoghq.com"})
    assert url == "https://mcp.us5.datadoghq.com/v1/mcp" and host == "us5.datadoghq.com"
    with pytest.raises(InputError):
        resolve_inputs(e, {"site": "evil.com"})
    with pytest.raises(InputError):
        resolve_inputs(e, {})


def test_github_pattern_input():
    e = parse_entry(load_fixture("github"))
    assert resolve_inputs(e, {"toolset": "x/actions"})[0] == "https://api.githubcopilot.com/mcp/x/actions"
    assert resolve_inputs(e, {})[0] == "https://api.githubcopilot.com/mcp/"
    for bad in ("x/../admin", "y/actions", "x/actions?a=b"):
        with pytest.raises(InputError):
            resolve_inputs(e, {"toolset": bad})


def _mutate(name, fn):
    doc = copy.deepcopy(load_fixture(name))
    fn(doc)
    return doc


def _recipe(doc):
    return doc["_meta"]["ai.greenlight/recipe"]


@pytest.mark.parametrize("name,mutation,message", [
    ("linear", lambda d: d["remotes"][0].update(type="sse"), "sse"),
    ("linear", lambda d: d["remotes"].append(d["remotes"][0]), "exactly one"),
    ("linear", lambda d: _recipe(d).update(schema=3), "unknown recipe schema"),
    ("linear", lambda d: _recipe(d)["auth"].append({"method": "oauth_dcr"}), "appears twice"),
    ("linear", lambda d: _recipe(d).update(auth=[]), "auth"),
    ("linear", lambda d: _recipe(d).update(client_secret="x"), "Extra inputs"),
    ("linear", lambda d: _recipe(d)["auth"][1].update(api_secret="x"), "Extra inputs"),
    ("linear", lambda d: d["remotes"][0].update(url="https://{tenant}.linear.app/mcp"), "unknown placeholders"),
    ("linear", lambda d: d.update(version="one"), "semver"),
    ("linear", lambda d: d.update(name="linear"), "reverse-DNS"),
    ("linear", lambda d: d["remotes"][0].update(headers=[{"name": "X-Key", "value": "s3cret"}]), "headers"),
    ("github", lambda d: _recipe(d).update(inputs={}), "inputs keys"),
    ("github", lambda d: _recipe(d)["inputs"]["toolset"].update(choices={"a": {"label": "A"}}), "exactly one"),
    ("github", lambda d: _recipe(d)["inputs"]["toolset"].update(pattern="x/[a-z]+"), "anchored"),
    ("github", lambda d: d["remotes"][0]["variables"]["toolset"].update(isSecret=True), "secret"),
    ("datadog", lambda d: d["remotes"][0]["variables"]["site"]["choices"].pop(), "choices keys"),
    ("datadog", lambda d: _recipe(d).update(sign_in_host="{region}"), "unknown placeholders"),
])
def test_invalid_entries(name, mutation, message):
    with pytest.raises(EntryError) as e:
        parse_entry(_mutate(name, mutation))
    assert message in e.value.message


# ---------------------------------------------------------------------------
# feed
# ---------------------------------------------------------------------------


def entries_for(gw, extra=()):
    up = gw.upstreams
    return [load_fixture(n) for n in FIXTURES] + [
        mock_entry("mock-dcr", f"{up}/oauth/v2025-11-25/mcp", [{"method": "oauth_dcr"}, {"method": "oauth_cimd"}]),
        mock_entry("mock-none", f"{up}/none/v2025-11-25/mcp", [{"method": "none"}]),
    ] + list(extra)


@pytest.fixture
def gwf(gateway_with_feed, mock_upstreams, feed):
    gateway_with_feed.upstreams = mock_upstreams.url
    gateway_with_feed.feed = feed
    return gateway_with_feed


def test_valid_feed_loads(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    st = gwf.refresh()
    assert st["version"] == "2026.12.1" and st["last_error"] is None and st["entry_count"] == 7
    assert st["last_check_at"] and st["skipped"] == []
    ids = {e["id"] for e in gwf.admin("GET", "/api/admin/catalog").json()["entries"]}
    assert ids == set(FIXTURES) | {"mock-dcr", "mock-none"}
    d = gwf.admin("GET", "/api/admin/catalog/datadog").json()
    assert d["recipe"]["auth"][0]["method"] == "oauth_dcr" and "site" in d["variables"]
    assert [e["id"] for e in gwf.admin("GET", "/api/admin/catalog", params={"search": "jira"}).json()["entries"]] == ["atlassian"]


def test_invalid_entries_skipped_not_fatal(gwf):
    bad_schema = _mutate("linear", lambda d: _recipe(d).update(schema=99, id="linear-v99"))
    sse = _mutate("slack", lambda d: (d["remotes"][0].update(type="sse"), _recipe(d).update(id="slack-sse")))
    gwf.feed.publish("2026.12.1", entries_for(gwf, [bad_schema, sse, {"not": "an entry"}]))
    st = gwf.refresh()
    assert st["last_error"] is None and st["entry_count"] == 7
    skipped = {s["id"]: s["error"] for s in st["skipped"]}
    assert "unknown recipe schema 99" in skipped["linear-v99"]
    assert "sse" in skipped["slack-sse"]
    assert None in skipped  # the entry with no id is still reported


def _tamper(gwf, fn):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    good = gwf.refresh()
    assert good["version"] == "2026.12.1"
    fn(gwf.feed.root)
    st = gwf.refresh()
    assert st["version"] == "2026.12.1", "last good catalog must stay"
    assert st["entry_count"] == 7 and st["failure_count"] == 1
    return st


def test_bad_signature_keeps_last_good(gwf):
    def tamper(root):
        gwf.feed.publish("2026.12.2", entries_for(gwf)[:2])
        idx = json.loads((root / "index.json").read_text())
        idx["sequence"] += 1  # changed after signing
        (root / "index.json").write_text(json.dumps(idx))
    st = _tamper(gwf, tamper)
    assert "signature" in st["last_error"]


def test_wrong_key_keeps_last_good(gwf):
    from mcpgw_mocks import feedgen

    def tamper(root):
        gwf.feed.key = feedgen.new_key()  # an attacker's key
        gwf.feed.publish("2026.12.2", entries_for(gwf)[:1])
    st = _tamper(gwf, tamper)
    assert "signature" in st["last_error"]


def test_hash_mismatch_keeps_last_good(gwf):
    def tamper(root):
        gwf.feed.publish("2026.12.2", entries_for(gwf))
        path = root / "versions" / "2026.12.2" / "catalog.json"
        doc = json.loads(path.read_text())
        doc["entries"] = doc["entries"][:1]
        path.write_text(json.dumps(doc))
    st = _tamper(gwf, tamper)
    assert "sha256 mismatch" in st["last_error"]


def test_unreachable_feed_keeps_last_good(gwf):
    def tamper(root):
        (root / "index.json").unlink()
    st = _tamper(gwf, tamper)
    assert "unreachable" in st["last_error"] or "404" in st["last_error"]


def test_rollback_refused(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    gwf.feed.publish("2026.12.2", entries_for(gwf))
    assert gwf.refresh()["version"] == "2026.12.2"
    gwf.feed.sequence = 0
    gwf.feed.publish("2026.12.1", entries_for(gwf))  # validly signed, but older
    st = gwf.refresh()
    assert st["version"] == "2026.12.2" and "rollback" in st["last_error"]


def test_error_clears_after_good_poll(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    gwf.refresh()
    (gwf.feed.root / "index.json.sig").write_text("{}")
    assert gwf.refresh()["last_error"]
    gwf.feed.publish("2026.12.2", entries_for(gwf))
    st = gwf.refresh()
    assert st["last_error"] is None and st["failure_count"] == 0 and st["version"] == "2026.12.2"


def test_conditional_get(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    st1 = gwf.refresh()
    # A normal (non-forced) poll sends If-None-Match and gets 304.
    import asyncio

    from mcpgw.catalog.feed import FeedClient
    from mcpgw.db import create_pool

    async def poll():
        pool = await create_pool(gwf.settings.database_url)
        fc = FeedClient(pool, base_url=gwf.feed.url, public_keys=[gwf.feed.public_key])
        sent = []

        async def hook(req):
            sent.append(dict(req.headers))
        fc.http.event_hooks["request"].append(hook)
        st = await fc.poll()
        await pool.close()
        return st, sent
    st2, sent = asyncio.run(poll())
    assert "if-none-match" in sent[0] and len(sent) == 1  # nothing else fetched
    assert st2["version"] == st1["version"] and st2["last_error"] is None


# ---------------------------------------------------------------------------
# servers from the catalog: create, update available, apply, detach
# ---------------------------------------------------------------------------


def _create(gwf, entry_id, auth, **kw):
    r = gwf.admin("POST", "/api/admin/servers", json={"entry_id": entry_id, "auth": auth, "grants": ["eng"],
                                                      "allowed_tools": ["echo"], **kw})
    assert r.status_code == 201, r.text
    return r.json()


def test_create_from_catalog_validates(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    gwf.refresh()
    # The dropdown only has the entry's methods.
    r = gwf.admin("POST", "/api/admin/servers", json={"entry_id": "slack", "auth": {"method": "oauth_dcr"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "auth_method_not_offered"
    r = gwf.admin("POST", "/api/admin/servers", json={"entry_id": "datadog", "inputs": {"site": "nope"},
                                                      "auth": {"method": "oauth_dcr"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_inputs"
    s = _create(gwf, "datadog", {"method": "api_key"}, inputs={"site": "datadoghq.eu"})
    assert s["url"] == "https://mcp.datadoghq.eu/v1/mcp"
    assert s["sign_in"]["expected_host"] == "app.datadoghq.eu"
    assert s["auth_config"]["header"] == "Authorization" and s["auth_config"]["scheme"] == "Bearer"
    assert s["source"] == "catalog" and s["catalog_version"] == "1.0.0"
    g = _create(gwf, "github", {"method": "oauth_org_app", "client_id": "Iv1.abc", "client_secret": "s3",
                                "redirect_uri": "http://127.0.0.1/callback"}, slug="gh")
    assert g["auth_config"]["client"] == "confidential" and g["client_secret_set"]


def test_registry_api_filters_by_grant(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf))
    gwf.refresh()
    s = _create(gwf, "mock-none", {"method": "none"})
    _create(gwf, "mock-dcr", {"method": "oauth_dcr"}, grants=["sales"])
    r = gwf.http.get("/v0.1/servers", headers=gwf.user_headers()).json()
    assert [x["server"]["name"] for x in r["servers"]] == ["local.mcpgw/mock-none"]
    item = r["servers"][0]["server"]
    assert item["remotes"][0]["url"] == f"{gwf.url}/mcp/{s['id']}"
    assert item["_meta"]["ai.greenlight/gateway"]["auth_method"] == "none"
    one = gwf.http.get("/v0.1/servers/local.mcpgw%2Fmock-none/versions/latest", headers=gwf.user_headers())
    assert one.status_code == 200 and one.json()["server"]["version"] == "1.0.0"
    assert gwf.http.get("/v0.1/servers/local.mcpgw%2Fmock-none/versions", headers=gwf.user_headers()).json()["metadata"]["count"] == 1
    hidden = gwf.http.get("/v0.1/servers/local.mcpgw%2Fmock-dcr/versions/latest", headers=gwf.user_headers())
    assert hidden.status_code == 404
    # Filters combine without misaligning results.
    _create(gwf, "mock-dcr", {"method": "oauth_dcr"}, slug="dcr-eng")
    r = gwf.http.get("/v0.1/servers", params={"search": "dcr", "updated_since": "2000-01-01T00:00:00Z"},
                     headers=gwf.user_headers()).json()
    assert [x["server"]["name"] for x in r["servers"]] == ["local.mcpgw/dcr-eng"]
    r = gwf.http.get("/v0.1/servers", params={"limit": 1}, headers=gwf.user_headers()).json()
    assert r["metadata"]["nextCursor"] == "local.mcpgw/dcr-eng"
    r = gwf.http.get("/v0.1/servers", params={"limit": 1, "cursor": r["metadata"]["nextCursor"]},
                     headers=gwf.user_headers()).json()
    assert [x["server"]["name"] for x in r["servers"]] == ["local.mcpgw/mock-none"]


def test_update_available_diff_and_apply(gwf):
    entries = entries_for(gwf)
    gwf.feed.publish("2026.12.1", entries)
    gwf.refresh()
    s = _create(gwf, "mock-dcr", {"method": "oauth_dcr"}, title="My DCR")
    gwf.admin("PUT", f"/api/admin/servers/{s['id']}/grants", json={"grants": ["eng", "ops"]})
    assert gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()["update_available"] is False

    # v1.1.0: a non-credential change (description, tags).
    v11 = copy.deepcopy(entries)
    m = next(e for e in v11 if _recipe(e)["id"] == "mock-dcr")
    m.update(version="1.1.0", description="Better mock")
    _recipe(m)["tags"] = ["mock"]
    gwf.feed.publish("2026.12.2", v11)
    gwf.refresh()
    view = gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()
    assert view["update_available"] and view["available_version"] == "1.1.0"
    d = gwf.admin("GET", f"/api/admin/servers/{s['id']}/update").json()
    assert {c["field"] for c in d["changes"]} == {"description", "tags"}
    assert d["credential_affecting"] is False and d["upgrade_note"] is None

    # v2.0.0: scopes change + an upgrade note -> credential-affecting.
    v2 = copy.deepcopy(v11)
    m = next(e for e in v2 if _recipe(e)["id"] == "mock-dcr")
    m["version"] = "2.0.0"
    _recipe(m)["auth"][0]["scopes"] = ["mcp.read", "offline_access"]
    _recipe(m)["upgrade_note"] = "Reconnect to grant offline access."
    gwf.feed.publish("2026.12.3", v2)
    gwf.refresh()
    d = gwf.admin("GET", f"/api/admin/servers/{s['id']}/update").json()
    assert d["available_version"] == "2.0.0" and d["credential_affecting"] is True
    assert d["upgrade_note"] == "Reconnect to grant offline access." and "reconnect" in d["warning"]
    scopes = next(c for c in d["changes"] if c["field"] == "scopes")
    assert scopes["new"] == ["mcp.read", "offline_access"] and scopes["credential_affecting"]
    # Nothing changed yet.
    before = gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()
    assert before["catalog_version"] == "1.0.0" and before["auth_config"]["scopes"] == []

    r = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply", json={})
    assert r.status_code == 200, r.text
    after = r.json()
    assert after["catalog_version"] == "2.0.0" and after["update_available"] is False
    assert after["auth_config"]["scopes"] == ["mcp.read", "offline_access"]
    # Admin-owned fields survive.
    assert after["grants"] == ["eng", "ops"] and after["allowed_tools"] == ["echo"] and after["title"] == "My DCR"
    assert after["description"] == "Better mock"


def test_apply_keeps_admin_scopes_and_org_app_credentials(gwf):
    entries = entries_for(gwf) + [mock_entry("mock-org", f"{gwf.upstreams}/oauth/v2025-11-25/mcp",
                                             [{"method": "oauth_org_app", "client": "confidential"}])]
    gwf.feed.publish("2026.12.1", entries)
    gwf.refresh()
    s = _create(gwf, "mock-org", {"method": "oauth_org_app", "client_id": "org-app", "client_secret": "org-secret",
                                  "redirect_uri": "http://127.0.0.1:8765/callback", "scopes": ["mcp.read"]})
    assert s["auth_config"]["scopes_overridden"] is True
    v2 = copy.deepcopy(entries)
    m = next(e for e in v2 if _recipe(e)["id"] == "mock-org")
    m["version"] = "1.0.1"
    _recipe(m)["auth"][0]["scopes"] = ["mcp.write"]
    gwf.feed.publish("2026.12.2", v2)
    gwf.refresh()
    d = gwf.admin("GET", f"/api/admin/servers/{s['id']}/update").json()
    assert "scopes" not in {c["field"] for c in d["changes"]}  # the admin's override wins
    after = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply").json()
    assert after["auth_config"]["scopes"] == ["mcp.read"]
    assert after["auth_config"]["client_id"] == "org-app" and after["client_secret_set"]


def test_apply_when_method_dropped_needs_choice(gwf):
    entries = entries_for(gwf)
    gwf.feed.publish("2026.12.1", entries)
    gwf.refresh()
    s = _create(gwf, "mock-dcr", {"method": "oauth_cimd"})
    v2 = copy.deepcopy(entries)
    m = next(e for e in v2 if _recipe(e)["id"] == "mock-dcr")
    m["version"] = "1.1.0"
    _recipe(m)["auth"] = [{"method": "oauth_dcr"}]
    gwf.feed.publish("2026.12.2", v2)
    gwf.refresh()
    d = gwf.admin("GET", f"/api/admin/servers/{s['id']}/update").json()
    assert d["auth_method_dropped"] and d["credential_affecting"]
    r = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply", json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "auth_method_removed"
    r = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply", json={"auth": {"method": "oauth_dcr"}})
    assert r.status_code == 200 and r.json()["auth_method"] == "oauth_dcr"


def test_removed_entry_detaches_server_which_keeps_working(gwf):
    from mcpclient import RawClient

    entries = entries_for(gwf)
    gwf.feed.publish("2026.12.1", entries)
    gwf.refresh()
    s = _create(gwf, "mock-none", {"method": "none"})
    gwf.feed.publish("2026.12.2", [e for e in entries if _recipe(e)["id"] != "mock-none"])
    st = gwf.refresh()
    assert st["entry_count"] == 6
    view = gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()
    assert view["source"] == "detached" and view["detached_at"] and not view["update_available"]
    c = RawClient(gwf.http, f"/mcp/{s['id']}", gwf.user_headers())
    c.initialize()
    assert c.call("echo", {"message": "still here"})[1]["result"]["content"][0]["text"] == "still here"
    # An entry that becomes invalid is skipped, not removed: no detach.
    s2 = _create(gwf, "linear", {"method": "api_key"})
    broken = [e if _recipe(e)["id"] != "linear" else _mutate("linear", lambda d: _recipe(d).update(schema=7))
              for e in entries if _recipe(e)["id"] != "mock-none"]
    gwf.feed.publish("2026.12.3", broken)
    gwf.refresh()
    assert gwf.admin("GET", f"/api/admin/servers/{s2['id']}").json()["source"] == "catalog"
    # Back in the feed -> attached again.
    gwf.feed.publish("2026.12.4", entries)
    gwf.refresh()
    assert gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()["source"] == "catalog"


def test_admin_only(gwf):
    for method, path in [("GET", "/api/admin/catalog"), ("POST", "/api/admin/catalog/refresh"),
                         ("GET", "/api/admin/servers"), ("POST", "/api/admin/servers/detect")]:
        r = gwf.http.request(method, path, headers=gwf.user_headers(), json={})
        assert r.status_code == 403, (path, r.text)
        assert gwf.http.request(method, path, json={}).status_code == 401


def test_explicit_oauth_block_skips_discovery(gwf, mock_oauth, upstream_log):
    """An entry for a provider with no metadata gives its endpoints; connection-info uses them as is."""
    as_base = mock_oauth.url + "/as/main"
    entry = mock_entry("explicit", f"{gwf.upstreams}/oauth/v2025-11-25/mcp",
                       [{"method": "oauth_org_app", "client": "public", "scopes": ["mcp.read"]}],
                       oauth={"issuer": as_base, "authorization_url": as_base + "/authorize",
                              "token_url": as_base + "/token"})
    gwf.feed.publish("2026.12.1", entries_for(gwf, [entry]))
    gwf.refresh()
    s = _create(gwf, "explicit", {"method": "oauth_org_app", "client_id": "org-public",
                                  "redirect_uri": "http://127.0.0.1:8765/callback"})
    assert s["oauth_endpoints"]["token_url"] == as_base + "/token"
    import httpx2

    httpx2.post(gwf.upstreams + "/_inspect/clear")
    info = gwf.http.get(f"/api/client/servers/{s['id']}/connection-info", headers=gwf.user_headers()).json()
    o = info["auth"]["oauth"]
    assert (o["authorization_endpoint"], o["token_endpoint"]) == (as_base + "/authorize", as_base + "/token")
    assert o["scopes"] == ["mcp.read"] and info["auth"]["sign_in"]["status"] == "ok"
    assert upstream_log() == []  # no probe of the upstream for its metadata

    from mcpgw_cli import flows
    cg = flows.Gateway(gwf.url, gwf.token())
    cred = flows.login(cg, s["id"], headless=True)
    assert cred.access_token


# ---------------------------------------------------------------------------
# Section A (review 2026-12-11): a catalog server's URL is fixed by the feed
# ---------------------------------------------------------------------------


def _with_region(version: str, extra_var: bool = False):
    remote_vars = {"region": {"description": "Region", "isRequired": True, "choices": ["eu", "us"]}}
    inputs = {"region": {"label": "Region", "choices": {"eu": {"label": "EU"}, "us": {"label": "US"}}}}
    url = "{base}/none/v2025-11-25/mcp?r={region}"
    if extra_var:
        remote_vars["tier"] = {"description": "Tier", "isRequired": True, "choices": ["a", "b"]}
        inputs["tier"] = {"label": "Tier", "choices": {"a": {"label": "A"}, "b": {"label": "B"}}}
        url += "&t={tier}"
    return remote_vars, inputs, url


def _region_entry(base: str, version: str, extra_var: bool = False):
    remote_vars, inputs, url = _with_region(version, extra_var)
    e = mock_entry("regional", url.replace("{base}", base), [{"method": "none"}], version=version, inputs=inputs)
    e["remotes"][0]["variables"] = remote_vars
    return e


def test_apply_cannot_change_existing_inputs(gwf):
    """Only inputs the new version adds may be given at apply; the URL stays fixed by the feed."""
    gwf.feed.publish("2026.12.1", entries_for(gwf, [_region_entry(gwf.upstreams, "1.0.0")]))
    gwf.refresh()
    s = _create(gwf, "regional", {"method": "none"}, inputs={"region": "eu"})
    assert s["url"].endswith("r=eu")
    gwf.feed.publish("2026.12.2", entries_for(gwf, [_region_entry(gwf.upstreams, "1.1.0", extra_var=True)]))
    gwf.refresh()
    d = gwf.admin("GET", f"/api/admin/servers/{s['id']}/update").json()
    assert d["new_inputs"] == ["tier"]
    r = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply", json={"inputs": {"region": "us", "tier": "a"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "input_locked", r.text
    assert gwf.admin("GET", f"/api/admin/servers/{s['id']}").json()["url"].endswith("r=eu")
    r = gwf.admin("POST", f"/api/admin/servers/{s['id']}/update/apply", json={"inputs": {"tier": "a"}})
    assert r.status_code == 200, r.text
    assert r.json()["url"].endswith("r=eu&t=a") and r.json()["inputs"] == {"region": "eu", "tier": "a"}


def test_patch_cannot_change_url_or_inputs(gwf):
    gwf.feed.publish("2026.12.1", entries_for(gwf, [_region_entry(gwf.upstreams, "1.0.0")]))
    gwf.refresh()
    s = _create(gwf, "regional", {"method": "none"}, inputs={"region": "eu"})
    for body in ({"url": "https://evil.example/mcp"}, {"inputs": {"region": "us"}}):
        r = gwf.admin("PATCH", f"/api/admin/servers/{s['id']}", json=body)
        assert r.status_code == 422
