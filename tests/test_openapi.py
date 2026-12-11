"""openapi.yaml is valid and documents every route the app serves."""

import re
from pathlib import Path

import yaml
from openapi_spec_validator import validate

from mcpgw.config import Settings
from mcpgw.main import create_app

UNDOCUMENTED = {"/api/docs", "/api/openapi.json", "/docs/oauth2-redirect", "/healthz", "/redoc"}


def test_openapi_matches_app():
    doc = yaml.safe_load((Path(__file__).parent.parent / "openapi.yaml").read_text())
    validate(doc)
    app = create_app(Settings(session_key="x", jwt_audience="mcp-gateway"), poll=False)
    norm = lambda p: re.sub(r"\{\w+(:path)?\}", "{}", p)  # noqa: E731
    served = {norm(r.path) for r in app.routes if hasattr(r, "path")} - UNDOCUMENTED
    documented = {norm(p) for p in doc["paths"]}
    assert served == documented
