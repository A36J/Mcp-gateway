"""Section C from the 2026-12-11 review: gaps in editing a server.

C1  switching a server to an OAuth method needs a sign-in pin (or Detect) in the same request
C2  a new client secret is required whenever client_id changes
C3  If-Match on admin edits: 428 without it, 412 when the server changed meanwhile
C4  admin actions are stored in Postgres; secrets appear only as "set"/"changed"
C5  a sealed session is bound to the server's credential binding; a changed server answers 404
"""

from __future__ import annotations

import json

import pytest

from mcpclient import RawClient

REDIRECT = "http://127.0.0.1:8765/callback"


@pytest.fixture
def gw(gateway, mock_upstreams):
    gateway.upstreams = mock_upstreams.url
    return gateway


def _etag(gw, sid: str) -> str:
    r = gw.admin("GET", f"/api/admin/servers/{sid}")
    assert r.status_code == 200 and r.headers.get("etag")
    assert r.json()["etag"] == r.headers["etag"]
    return r.headers["etag"]


def _edit(gw, method: str, path: str, sid: str, **kw):
    return gw.admin(method, path, headers={"If-Match": _etag(gw, sid)}, **kw)


def _org_auth(**kw):
    return {"method": "oauth_org_app", "client": "confidential", "client_id": "org-app",
            "client_secret": "org-secret", "redirect_uri": REDIRECT, **kw}


# ---------------------------------------------------------------------------
# C1
# ---------------------------------------------------------------------------


def test_switch_to_oauth_needs_a_pin(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "to-oauth", {"method": "none"})
    path = f"/api/admin/servers/{s['id']}"
    r = _edit(gw, "PATCH", path, s["id"], json={"auth": {"method": "oauth_dcr"}})
    assert r.status_code == 422 and r.json()["error"]["code"] == "sign_in_host_required"
    assert gw.admin("GET", path).json()["auth_method"] == "none"  # nothing changed

    r = _edit(gw, "PATCH", path, s["id"], json={"auth": {"method": "oauth_dcr"}, "sign_in_host": "127.0.0.1"})
    assert r.status_code == 200, r.text
    assert r.json()["sign_in"]["expected_host"] == "127.0.0.1" and r.json()["sign_in"]["status"] == "ok"


def test_switch_to_oauth_with_detect(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "to-oauth-detect", {"method": "none"})
    r = _edit(gw, "PATCH", f"/api/admin/servers/{s['id']}", s["id"],
              json={"auth": {"method": "oauth_dcr"}, "detect": True})
    assert r.status_code == 200, r.text
    assert r.json()["sign_in"]["expected_host"] == "127.0.0.1"


def test_detect_that_finds_no_sign_in_host_refuses(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "to-oauth-nothing", {"method": "none"})
    r = _edit(gw, "PATCH", f"/api/admin/servers/{s['id']}", s["id"],
              json={"auth": {"method": "oauth_dcr"}, "detect": True})
    assert r.status_code == 422 and r.json()["error"]["code"] == "sign_in_host_required"


def test_pin_in_patch_only_with_an_oauth_change(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "pin-alone", {"method": "none"})
    r = _edit(gw, "PATCH", f"/api/admin/servers/{s['id']}", s["id"], json={"sign_in_host": "evil.example"})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# C2
# ---------------------------------------------------------------------------


def test_new_client_id_needs_new_secret(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "rotate-id", _org_auth(), sign_in_host="127.0.0.1")
    path = f"/api/admin/servers/{s['id']}"
    auth = {"method": "oauth_org_app", "client_id": "another-app"}
    r = _edit(gw, "PATCH", path, s["id"], json={"auth": auth})
    assert r.status_code == 422 and r.json()["error"]["code"] == "client_secret_required"
    r = _edit(gw, "PATCH", path, s["id"], json={"auth": {**auth, "client_secret": "another-secret"}})
    assert r.status_code == 200, r.text
    # The same client_id keeps the stored secret.
    r = _edit(gw, "PATCH", path, s["id"], json={"auth": {"method": "oauth_org_app", "scopes": ["a"]}})
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------------------
# C3
# ---------------------------------------------------------------------------


EDITS = [
    ("PATCH", "", {"json": {"title": "new title"}}),
    ("PUT", "/grants", {"json": {"grants": ["ops"]}}),
    ("PUT", "/tools", {"json": {"allowed_tools": ["echo"]}}),
    ("POST", "/sign-in/confirm", {"json": {"host": "127.0.0.1"}}),
    ("DELETE", "", {}),
]


@pytest.mark.parametrize(("method", "suffix", "kw"), EDITS, ids=[f"{m}{s}" for m, s, _ in EDITS])
def test_edit_needs_if_match(gw, method, suffix, kw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "im-" + method.lower(), {"method": "none"})
    path = f"/api/admin/servers/{s['id']}{suffix}"
    etag = _etag(gw, s["id"])
    r = gw.admin(method, path, **kw)
    assert r.status_code == 428 and r.json()["error"]["code"] == "precondition_required"
    # Someone else changes the server in between.
    other = gw.admin("PATCH", f"/api/admin/servers/{s['id']}", headers={"If-Match": etag},
                     json={"description": "edited elsewhere"})
    assert other.status_code == 200 and other.headers["etag"] != etag
    r = gw.admin(method, path, headers={"If-Match": etag}, **kw)
    assert r.status_code == 412 and r.json()["error"]["code"] == "precondition_failed"
    r = gw.admin(method, path, headers={"If-Match": other.headers["etag"]}, **kw)
    assert r.status_code in (200, 204), r.text


def test_if_match_star_and_list(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "im-list", {"method": "none"})
    path = f"/api/admin/servers/{s['id']}"
    etag = _etag(gw, s["id"])
    r = gw.admin("PATCH", path, headers={"If-Match": f'"nope", {etag}'}, json={"title": "a"})
    assert r.status_code == 200
    r = gw.admin("PATCH", path, headers={"If-Match": "*"}, json={"title": "b"})
    assert r.status_code == 200


def test_apply_update_needs_if_match(gateway_with_feed, mock_upstreams, feed):
    from conftest import mock_entry

    gwf = gateway_with_feed
    url = f"{mock_upstreams.url}/none/v2025-11-25/mcp"
    feed.publish("2026.12.1", [mock_entry("mock-none", url, [{"method": "none"}])])
    gwf.refresh()
    r = gwf.admin("POST", "/api/admin/servers", json={"entry_id": "mock-none", "auth": {"method": "none"}})
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    etag = _etag(gwf, sid)
    feed.publish("2026.12.2", [mock_entry("mock-none", url, [{"method": "none"}], version="1.0.1")])
    gwf.refresh()
    path = f"/api/admin/servers/{sid}/update/apply"
    assert gwf.admin("POST", path, json={}).status_code == 428
    gwf.admin("PATCH", f"/api/admin/servers/{sid}", headers={"If-Match": etag}, json={"title": "renamed"})
    assert gwf.admin("POST", path, json={}, headers={"If-Match": etag}).status_code == 412
    r = gwf.admin("POST", path, json={}, headers={"If-Match": _etag(gwf, sid)})
    assert r.status_code == 200 and r.json()["catalog_version"] == "1.0.1"


# ---------------------------------------------------------------------------
# C4
# ---------------------------------------------------------------------------


def test_admin_actions_are_stored_without_secrets(gw):
    s = gw.add_manual(f"{gw.upstreams}/oauth/v2025-11-25/mcp", "logged", _org_auth(), sign_in_host="127.0.0.1")
    path = f"/api/admin/servers/{s['id']}"
    r = _edit(gw, "PATCH", path, s["id"], json={"auth": {"method": "oauth_org_app", "client_secret": "rotated-secret"}})
    assert r.status_code == 200
    _edit(gw, "PUT", path + "/grants", s["id"], json={"grants": ["ops"]})

    r = gw.admin("GET", "/api/admin/admin-actions", params={"server_id": s["id"]})
    assert r.status_code == 200, r.text
    actions = r.json()["actions"]
    assert [a["action"] for a in actions] == ["server.grants", "server.update", "server.create_manual"]
    assert all(a["actor"] == "root" for a in actions)
    create, update = actions[2], actions[1]
    assert create["changes"]["client_secret"] == "set"
    assert update["changes"] == {"client_secret": "changed"}
    assert actions[0]["changes"]["grants"] == {"before": ["eng"], "after": ["ops"]}
    dump = json.dumps(actions)
    assert "org-secret" not in dump and "rotated-secret" not in dump
    # Only admins read it.
    assert gw.http.get("/api/admin/admin-actions", headers=gw.user_headers()).status_code == 403


def test_admin_action_survives_delete(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "gone", {"method": "none"})
    assert _edit(gw, "DELETE", f"/api/admin/servers/{s['id']}", s["id"]).status_code == 204
    actions = gw.admin("GET", "/api/admin/admin-actions", params={"server_id": s["id"]}).json()["actions"]
    assert actions[0]["action"] == "server.delete"


def test_oauth_endpoints_logged_as_changed_only():
    from mcpgw.main import _changes

    before = {"oauth_endpoints": {"token_endpoint": "https://a/token"}, "title": "t"}
    after = {"oauth_endpoints": {"token_endpoint": "https://b/token"}, "title": "t"}
    assert _changes(before, after, None, None) == {"oauth_endpoints": "changed"}
    assert _changes({"oauth_endpoints": None, "title": "t"}, after, None, None) == {"oauth_endpoints": "set"}


# ---------------------------------------------------------------------------
# C5
# ---------------------------------------------------------------------------


def test_session_bound_to_credential_binding(gw):
    s = gw.add_manual(f"{gw.upstreams}/none/v2025-11-25/mcp", "sess-bind", {"method": "none"}, tools=("echo",))
    c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
    c.initialize()
    assert c.session
    r, _, _ = c.request("tools/list", {})
    assert r.status_code == 200
    # The admin re-pins the sign-in host: the credential binding changes.
    r = _edit(gw, "POST", f"/api/admin/servers/{s['id']}/sign-in/confirm", s["id"], json={"host": "login.example.com"})
    assert r.status_code == 200
    r, _, _ = c.request("tools/list", {})
    assert r.status_code == 404
