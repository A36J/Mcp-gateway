"""Run a real Keycloak for a test, with the clients and people that the product needs."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import httpx

from trial.real_gateway import _free_port as free_port

REALM = "trial"
GATEWAY_CLIENT = "gateway"
SERVER_CLIENT = "central-server"
DESKTOP_CLIENT = "gateway-desktop"
START_TIMEOUT = 120


class Keycloak:
    """Serve Keycloak on 127.0.0.1 for the duration of a ``with`` block.

    ``home`` is an unpacked Keycloak; it is copied to ``data``, never changed.
    ``people`` maps email addresses to passwords.
    """

    def __init__(
        self, home: Path, data: Path, people: dict[str, str], server_url: str
    ) -> None:
        self.server_secret = secrets.token_urlsafe(24)
        self._port = free_port()
        self.issuer = f"http://127.0.0.1:{self._port}/realms/{REALM}"
        self._home = home
        self._data = data
        self._people = people
        self._server_url = server_url
        self._process: subprocess.Popen | None = None

    def __enter__(self) -> Keycloak:
        folder = self._data / "keycloak"
        shutil.copytree(self._home, folder)
        imports = folder / "data" / "import"
        imports.mkdir(parents=True, exist_ok=True)
        (imports / "realm.json").write_text(json.dumps(self._realm()), encoding="utf-8")
        command = [folder / "bin" / "kc.sh", "start-dev", "--import-realm"]
        command += ["--http-host=127.0.0.1", f"--http-port={self._port}"]
        # The health port is fixed otherwise, and a second Keycloak couldn't start.
        command += [f"--http-management-port={free_port()}"]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("KC_", "KEYCLOAK_"))}
        with (self._data / "keycloak.log").open("wb") as log:
            self._process = subprocess.Popen(
                command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log
            )
        deadline = time.monotonic() + START_TIMEOUT
        while self._process.poll() is None and time.monotonic() < deadline:
            try:
                found = httpx.get(
                    f"{self.issuer}/.well-known/openid-configuration", trust_env=False
                )
                if found.is_success:
                    return self
            except httpx.TransportError:
                pass  # Not listening yet.
            time.sleep(0.5)
        self.__exit__()
        text = (self._data / "keycloak.log").read_text(encoding="utf-8", errors="replace")
        raise RuntimeError(f"Keycloak didn't start:\n{text[-5000:]}")

    def __exit__(self, *exc_info: object) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()

    def _realm(self) -> dict:
        audience = {
            "name": "gateway audience",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {
                "included.custom.audience": GATEWAY_CLIENT,
                "access.token.claim": "true",
                "id.token.claim": "false",
            },
        }
        return {
            "realm": REALM,
            "enabled": True,
            "sslRequired": "none",  # 127.0.0.1 only.
            "clients": [
                {
                    "clientId": SERVER_CLIENT,
                    "secret": self.server_secret,
                    "redirectUris": [f"{self._server_url}/auth/callback"],
                    "standardFlowEnabled": True,
                },
                {
                    "clientId": DESKTOP_CLIENT,
                    "publicClient": True,
                    "standardFlowEnabled": True,
                    "directAccessGrantsEnabled": False,
                    # Keycloak lets a loopback address have any port.
                    "redirectUris": ["http://127.0.0.1/callback"],
                    "attributes": {"pkce.code.challenge.method": "S256"},
                    "protocolMappers": [audience],
                    "defaultClientScopes": ["basic", "email", "profile", "roles", "acr"],
                    "optionalClientScopes": ["offline_access"],
                },
            ],
            "users": [
                {
                    "username": email,
                    "email": email,
                    "emailVerified": True,
                    "firstName": email.split("@")[0].title(),
                    "lastName": "Trial",
                    "enabled": True,
                    "credentials": [{"type": "password", "value": password}],
                    "realmRoles": [f"default-roles-{REALM}", "offline_access"],
                }
                for email, password in self._people.items()
            ],
        }
