"""Start the real stack for the TypeScript client tests and print its URLs.

Postgres (a throwaway cluster, or MCPGW_TEST_DATABASE_URL), the repo's mock
OAuth server and mock upstreams, one gateway, and the client-ts extra mocks
(xmock.py), each on a real socket. Reuses the pytest harness in
tests/conftest.py. Prints one JSON line, then runs until stdin closes.

    .venv/bin/python client-ts/test/harness/launch.py
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from contextlib import ExitStack
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(HERE)]

from tests.conftest import PG_BIN, ServerThread, free_port, gateway_settings, run_gateway  # noqa: E402
from mcpgw_mocks.oauth import create_app as oauth_app  # noqa: E402
from mcpgw_mocks.upstreams import create_app as upstream_app  # noqa: E402
import xmock  # noqa: E402


def start_postgres(stack: ExitStack) -> str:
    url = os.environ.get("MCPGW_TEST_DATABASE_URL")
    if url:
        return url
    if not (PG_BIN / "initdb").exists():
        raise SystemExit("no PostgreSQL: set MCPGW_TEST_DATABASE_URL")
    tmp = Path(tempfile.mkdtemp(prefix="mcpgw-ts-pg-"))
    port = free_port()
    prefix = ["runuser", "-u", "postgres", "--"] if os.geteuid() == 0 else []
    if prefix:
        shutil.chown(tmp, "postgres")
    data = tmp / "data"
    subprocess.run(prefix + [str(PG_BIN / "initdb"), "-D", str(data), "-A", "trust", "-U", "postgres"],
                   check=True, capture_output=True)
    subprocess.run(prefix + [str(PG_BIN / "pg_ctl"), "-D", str(data), "-l", str(tmp / "log"), "-w", "-o",
                             f"-p {port} -k {tmp} -c listen_addresses=127.0.0.1 -c fsync=off", "start"],
                   check=True, capture_output=True)

    def stop() -> None:
        subprocess.run(prefix + [str(PG_BIN / "pg_ctl"), "-D", str(data), "-m", "immediate", "stop"],
                       capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
    stack.callback(stop)
    return f"postgresql://postgres@127.0.0.1:{port}/postgres"


def new_database(admin_url: str) -> str:
    import asyncpg

    name = "ts_" + uuid.uuid4().hex[:12]

    async def create() -> None:
        conn = await asyncpg.connect(admin_url)
        await conn.execute(f'CREATE DATABASE "{name}"')
        await conn.close()
    asyncio.run(create())
    return admin_url.rsplit("/", 1)[0] + "/" + name


def main() -> None:
    with ExitStack() as stack:
        db_url = new_database(start_postgres(stack))
        port = free_port()
        oauth = stack.enter_context(ServerThread(oauth_app(f"http://127.0.0.1:{port}"), port=port))
        port = free_port()
        ups = stack.enter_context(ServerThread(upstream_app(as_url=oauth.url, public_url=f"http://127.0.0.1:{port}"),
                                               port=port))
        port = free_port()
        extra = stack.enter_context(ServerThread(xmock.create_app(f"http://127.0.0.1:{port}"), port=port))
        gw = stack.enter_context(run_gateway(gateway_settings(db_url, oauth)))
        print(json.dumps({"gateway": gw.url, "oauth": oauth.url, "upstreams": ups.url, "xmock": extra.url}), flush=True)
        sys.stdin.read()  # until the test runner closes our stdin


if __name__ == "__main__":
    main()
