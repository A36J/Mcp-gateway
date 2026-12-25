"""Run the central server for a test, with the settings in ``server/``."""

from __future__ import annotations

import os
import random
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from chain.keycloak import SERVER_CLIENT, Keycloak
from trial.real_gateway import INHERITED
from trial.runner import REPO, find_program

SETTINGS = REPO / "server"
START_TIMEOUT = 60


def port_for_later() -> int:
    """A free port that the system doesn't give to another program in the meantime.

    Keycloak has to know the server's address, and starts most of a minute before it.
    """
    while True:
        port = random.randrange(20_000, 30_000)
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)):
                return port


class CentralServer:
    """Serve it on 127.0.0.1 for the duration of a ``with`` block."""

    def __init__(self, data: Path, keycloak: Keycloak, port: int) -> None:
        self.data = data
        self.url = f"http://127.0.0.1:{port}"
        self._port = port
        self._keycloak = keycloak
        self._process: subprocess.Popen | None = None

    def __enter__(self) -> CentralServer:
        shutil.copytree(SETTINGS / "agent", self.data / "agent", dirs_exist_ok=True)
        env = {name: value for name, value in os.environ.items() if name.upper() in INHERITED}
        env |= {
            "HOME": str(self.data),
            "OMNIGENT_CONFIG_HOME": str(self.data / "config"),
            "OMNIGENT_DATA_DIR": str(self.data / "data"),
            "OMNIGENT_AUTH_PROVIDER": "oidc",
            "OMNIGENT_OIDC_ISSUER": self._keycloak.issuer,
            "OMNIGENT_OIDC_CLIENT_ID": SERVER_CLIENT,
            "OMNIGENT_OIDC_CLIENT_SECRET": self._keycloak.server_secret,
            "OMNIGENT_OIDC_REDIRECT_URI": f"{self.url}/auth/callback",
            "OMNIGENT_OIDC_COOKIE_SECRET": secrets.token_hex(32),
            "OMNIGENT_BUILTIN_AGENT_DIRS": str(self.data / "agent" / "gateway-pi"),
            "OMNIGENT_SEEDED_AGENTS": "",  # None of the packaged ones.
            # The server loads the agent too and wants a value for each of these. Each
            # person's computer fills in its own.
            "GATEWAY_URL": "http://gateway.invalid",
            "GATEWAY_TOKEN": "filled-in-on-each-computer",
            "OMNIGENT_DISABLE_CATALOG_LOOKUP": "1",
            "OMNIGENT_NO_UPDATE_CHECK": "1",
            "DO_NOT_TRACK": "1",
            "NO_PROXY": "127.0.0.1",
        }
        command = [find_program("omnigent", Path(sys.executable).parent), "server"]
        command += ["--host", "127.0.0.1", "--port", str(self._port)]
        command += ["--config", str(SETTINGS / "config.yaml")]
        with (self.data / "server.log").open("wb") as log:
            self._process = subprocess.Popen(
                command,
                cwd=self.data,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        deadline = time.monotonic() + START_TIMEOUT
        while self._process.poll() is None and time.monotonic() < deadline:
            try:
                manifest = f"{self.url}/.well-known/omnigent.json"
                if httpx.get(manifest, trust_env=False).is_success:
                    return self
            except httpx.TransportError:
                pass  # Not listening yet.
            time.sleep(0.2)
        self.__exit__()
        raise RuntimeError(f"The central server didn't start:\n{self.log()[-5000:]}")

    def __exit__(self, *exc_info: object) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()

    def log(self) -> str:
        return (self.data / "server.log").read_text(encoding="utf-8", errors="replace")
