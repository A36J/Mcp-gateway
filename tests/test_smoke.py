"""Smoke test against one public, no-auth remote MCP server.

Not in the default run (needs the internet):  pytest -m smoke
URL: MCPGW_SMOKE_URL (default: DeepWiki's public MCP server). Honors
HTTPS_PROXY through MCPGW_OUTBOUND_PROXY semantics.
"""

from __future__ import annotations

import os

import pytest

from conftest import gateway_settings, run_gateway
from mcpclient import RawClient

pytestmark = pytest.mark.smoke

URL = os.environ.get("MCPGW_SMOKE_URL", "https://mcp.deepwiki.com/mcp")


def test_public_server_detect_and_relay(db_url, mock_oauth):
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
    with run_gateway(gateway_settings(db_url, mock_oauth, outbound_proxy=proxy)) as gw:
        r = gw.admin("POST", "/api/admin/servers/detect", json={"url": URL})
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["connect"]["ok"], d["connect"]
        names = [t["name"] for t in d["connect"]["tools"]]
        assert names
        s = gw.add_manual(URL, "public", {"method": "none"}, tools=names[:1])
        c = RawClient(gw.http, f"/mcp/{s['id']}", gw.user_headers())
        c.initialize()
        assert c.tool_names() == names[:1]
        print(f"\n{URL}: protocol {c.version}, {len(names)} tools, allowed {names[:1]}")
