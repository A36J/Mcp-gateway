"""Test harness: a throwaway Postgres, mock servers and gateways on real sockets.

Postgres: MCPGW_TEST_DATABASE_URL if set (any database the user may CREATE
DATABASE on), else a temporary cluster started with the local PostgreSQL 16
binaries. Every test gets its own fresh database.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import httpx2 as httpx
import pytest
import uvicorn
from cryptography.fernet import Fernet
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from mcpgw.config import Settings
from mcpgw.main import create_app
from mcpgw_mocks import feedgen
from mcpgw_mocks.oauth import create_app as oauth_app
from mcpgw_mocks.upstreams import create_app as upstream_app
from mcpgw_mocks.upstreams import sdk_app

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "catalog"
PG_BIN = Path("/usr/lib/postgresql/16/bin")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerThread:
    def __init__(self, app, host: str = "127.0.0.1", port: int | None = None):
        self.port = port or free_port()
        self.host = host
        config = uvicorn.Config(app, host=host, port=self.port, log_level="warning", lifespan="on")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "ServerThread":
        self.thread.start()
        deadline = time.time() + 20
        while not self.server.started:
            if time.time() > deadline or not self.thread.is_alive():
                raise RuntimeError("server did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)

    @property
    def url(self) -> str:
        host = "127.0.0.1" if self.host == "0.0.0.0" else self.host
        return f"http://{host}:{self.port}"


# ---------------------------------------------------------------------------
# Postgres
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def pg_admin_url() -> Iterator[str]:
    url = os.environ.get("MCPGW_TEST_DATABASE_URL")
    if url:
        yield url
        return
    if not (PG_BIN / "initdb").exists():
        pytest.skip("no PostgreSQL: set MCPGW_TEST_DATABASE_URL")
    tmp = Path(tempfile.mkdtemp(prefix="mcpgw-pg-"))
    port = free_port()
    as_root = os.geteuid() == 0
    prefix = ["runuser", "-u", "postgres", "--"] if as_root else []
    if as_root:
        shutil.chown(tmp, "postgres")
    data = tmp / "data"
    subprocess.run(prefix + [str(PG_BIN / "initdb"), "-D", str(data), "-A", "trust", "-U", "postgres"],
                   check=True, capture_output=True)
    subprocess.run(prefix + [str(PG_BIN / "pg_ctl"), "-D", str(data), "-l", str(tmp / "log"), "-w", "-o",
                             f"-p {port} -k {tmp} -c listen_addresses=127.0.0.1 -c fsync=off", "start"],
                   check=True, capture_output=True)
    try:
        yield f"postgresql://postgres@127.0.0.1:{port}/postgres"
    finally:
        subprocess.run(prefix + [str(PG_BIN / "pg_ctl"), "-D", str(data), "-m", "immediate", "stop"],
                       capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture
def db_url(pg_admin_url: str) -> str:
    import asyncio

    import asyncpg

    name = "t_" + uuid.uuid4().hex[:12]

    async def create():
        conn = await asyncpg.connect(pg_admin_url)
        await conn.execute(f'CREATE DATABASE "{name}"')
        await conn.close()

    asyncio.run(create())
    return pg_admin_url.rsplit("/", 1)[0] + "/" + name


# ---------------------------------------------------------------------------
# Mocks
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def mock_oauth() -> Iterator[ServerThread]:
    port = free_port()
    with ServerThread(oauth_app(f"http://127.0.0.1:{port}"), port=port) as s:
        yield s


@pytest.fixture(scope="session")
def mock_upstreams(mock_oauth: ServerThread) -> Iterator[ServerThread]:
    port = free_port()
    with ServerThread(upstream_app(as_url=mock_oauth.url, public_url=f"http://127.0.0.1:{port}"), port=port) as s:
        yield s


@pytest.fixture(scope="session")
def mock_sdk() -> Iterator[ServerThread]:
    with ServerThread(sdk_app()) as s:
        yield s


@pytest.fixture
def upstream_log(mock_upstreams: ServerThread):
    """Clear, then read, the headers the mock upstream received."""
    httpx.post(mock_upstreams.url + "/_inspect/clear")

    def read() -> list[dict[str, Any]]:
        return httpx.get(mock_upstreams.url + "/_inspect/requests").json()
    return read


# ---------------------------------------------------------------------------
# Feed
# ---------------------------------------------------------------------------


class Feed:
    def __init__(self, root: Path):
        self.root = root
        self.key = feedgen.new_key()
        self.versions: dict[str, str] = {}
        self.sequence = 0
        self.server: ServerThread | None = None

    @property
    def url(self) -> str:
        assert self.server
        return self.server.url + "/feed"

    @property
    def public_key(self) -> str:
        return feedgen.public_key_b64(self.key)

    def publish(self, version: str, entries: list[dict[str, Any]]) -> None:
        self.sequence += 1
        self.versions = feedgen.build(self.root, self.key, version, entries, sequence=self.sequence,
                                      keep=self.versions)


@pytest.fixture
def feed(tmp_path: Path) -> Iterator[Feed]:
    root = tmp_path / "feed"
    root.mkdir()
    f = Feed(root)
    app = Starlette(routes=[Mount("/feed", StaticFiles(directory=root))])
    with ServerThread(app) as s:
        f.server = s
        yield f


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.json").read_text())


def mock_entry(entry_id: str, url: str, auth: list[dict[str, Any]], *, version: str = "1.0.0",
               sign_in_host: str | None = "127.0.0.1", **recipe: Any) -> dict[str, Any]:
    return {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": f"test.mock/{entry_id}",
        "title": f"Mock {entry_id}",
        "description": "A mock upstream",
        "version": version,
        "remotes": [{"type": "streamable-http", "url": url}],
        "_meta": {"ai.greenlight/recipe": {"schema": 2, "id": entry_id, "sign_in_host": sign_in_host,
                                           "auth": auth, **recipe}},
    }


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


class GW:
    def __init__(self, server: ServerThread, oauth: ServerThread, settings: Settings):
        self.server = server
        self.oauth = oauth
        self.settings = settings
        self.url = server.url
        self.http = httpx.Client(base_url=server.url, timeout=30)

    def token(self, sub: str = "alice", groups: tuple[str, ...] = ("eng",)) -> str:
        r = httpx.get(self.oauth.url + "/idp/dev-token", params={"sub": sub, "groups": ",".join(groups)})
        return r.json()["access_token"]

    def admin_headers(self) -> dict[str, str]:
        return {"Authorization": "Bearer " + self.token("root", ("mcp-admins",))}

    def user_headers(self, sub: str = "alice", groups: tuple[str, ...] = ("eng",)) -> dict[str, str]:
        return {"Authorization": "Bearer " + self.token(sub, groups)}

    def upstream_headers(self, server_id: str, credential: str, user=("alice", ("eng",))) -> dict[str, str]:
        """The two headers plus the credential binding from connection-info."""
        info = self.http.get(f"/api/client/servers/{server_id}/connection-info", headers=self.user_headers(*user)).json()
        return {"X-Upstream-Authorization": credential, "X-Upstream-Credential-Binding": info["credential_binding"]}

    def admin(self, method: str, path: str, **kw) -> httpx.Response:
        return self.http.request(method, path, headers={**self.admin_headers(), **kw.pop("headers", {})}, **kw)

    def edit(self, method: str, path: str, **kw) -> httpx.Response:
        """An admin edit of /api/admin/servers/<id>/...: reads the ETag first and
        sends it as If-Match, as the console does."""
        sid = path.split("/")[4]
        etag = self.admin("GET", f"/api/admin/servers/{sid}").headers.get("etag", "*")
        return self.admin(method, path, headers={"If-Match": etag, **kw.pop("headers", {})}, **kw)

    def refresh(self) -> dict[str, Any]:
        r = self.admin("POST", "/api/admin/catalog/refresh")
        assert r.status_code == 200, r.text
        return r.json()

    def add_manual(self, url: str, slug: str, auth: dict[str, Any], *, grants=("eng",), tools=("echo", "add", "counter"),
                   **kw) -> dict[str, Any]:
        body = {"url": url, "slug": slug, "title": slug, "auth": auth, "grants": list(grants),
                "allowed_tools": list(tools), **kw}
        r = self.admin("POST", "/api/admin/servers/manual", json=body)
        assert r.status_code == 201, r.text
        return r.json()


SESSION_KEY = Fernet.generate_key().decode()
SECRET_KEY = Fernet.generate_key().decode()


def gateway_settings(db_url: str, oauth: ServerThread, **overrides: Any) -> Settings:
    base = dict(
        database_url=db_url,
        jwt_issuer=oauth.url + "/idp",
        jwt_audience="mcp-gateway",
        jwt_admin_group="mcp-admins",
        secret_key=SECRET_KEY,
        session_key=SESSION_KEY,
        unsafe_allow_loopback=True,
        discovery_cache_seconds=0,
    )
    base.update(overrides)
    return Settings(**base)


@contextmanager
def run_gateway(settings: Settings, port: int | None = None) -> Iterator[GW]:
    port = port or free_port()
    settings.public_url = f"http://127.0.0.1:{port}"
    oauth_url = settings.jwt_issuer.rsplit("/idp", 1)[0]
    with ServerThread(create_app(settings, poll=False), port=port) as s:
        yield GW(s, _Url(oauth_url), settings)  # type: ignore[arg-type]


class _Url:
    def __init__(self, url: str):
        self.url = url


@pytest.fixture
def gateway(db_url: str, mock_oauth: ServerThread, mock_upstreams: ServerThread) -> Iterator[GW]:
    with run_gateway(gateway_settings(db_url, mock_oauth)) as gw:
        yield gw


@pytest.fixture
def gateway_with_feed(db_url: str, mock_oauth: ServerThread, mock_upstreams: ServerThread, feed: Feed) -> Iterator[GW]:
    with run_gateway(gateway_settings(db_url, mock_oauth, feed_url=feed.url, feed_public_keys=[feed.public_key])) as gw:
        yield gw
