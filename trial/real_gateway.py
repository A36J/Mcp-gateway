"""Run the real gateway for a test, with one person set up the way the product does it.

The gateway keeps a temporary data folder and has ``MockGateway`` as its model
provider and MCP server. The person signs in at a stand-in identity provider,
holds an access profile, and uses an app key that the gateway issued to them.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx

from trial.identity_provider import CLIENT_ID, IdentityProvider
from trial.mock_gateway import MODEL, MockGateway

ADMIN_EMAIL = "admin@trial.test"
PERSON_EMAIL = "person@trial.test"
MCP_SERVER = "tools"  # The gateway puts it before each tool's name: tools-echo.
BLOCKED = "SECRET-123"
# By name, not "*": that means every model in the gateway's catalogue, which is
# empty here. Claude Code asks for several models, whichever one is picked.
ALLOWED_MODELS = [
    MODEL,
    "claude-fable-5-2",
    "claude-opus-5-6",
    "claude-sonnet-5-6",
    "claude-haiku-5-5",
]
START_TIMEOUT = 60
# All the gateway gets from the shell: what a program needs to run. It sets up
# every provider whose key it finds there, and would send real keys out.
INHERITED = frozenset(
    "PATH PATHEXT HOME USERPROFILE APPDATA LOCALAPPDATA PROGRAMDATA "
    "TEMP TMP TMPDIR SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC".split()
)


def gateway_environment(environ: Mapping[str, str], password: str) -> dict[str, str]:
    """The environment the gateway under test runs with."""
    env = {name: value for name, value in environ.items() if name.upper() in INHERITED}
    return env | {"GATEWAY_ADMIN_EMAIL": ADMIN_EMAIL, "GATEWAY_ADMIN_PASSWORD": password}


class RealGateway:
    """Serve the gateway on 127.0.0.1 for the duration of a ``with`` block.

    ``upstream`` must be serving already. ``data`` is an empty folder. With
    ``anthropic=True`` models are answered by Anthropic itself instead of
    ``upstream``, paid with ``provider_key``; an empty one leaves only a person's
    own subscription to pay.

    ``sign_in_at`` is the issuer and client ID of a real identity provider, where
    ``people`` have accounts. They then get no key here: each one's connector asks for it.
    """

    def __init__(
        self,
        binary: Path,
        data: Path,
        upstream: MockGateway,
        port: int = 0,
        anthropic: bool = False,
        provider_key: str = "sk-upstream-test",
        sign_in_at: tuple[str, str] | None = None,
        people: tuple[str, ...] = (PERSON_EMAIL,),
    ) -> None:
        self.url = f"http://127.0.0.1:{port or _free_port()}"
        self.key = ""  # Set once the person is set up.
        self._sign_in_at = sign_in_at
        self._people = people
        self._anthropic = anthropic
        self._provider_key = provider_key
        self._token = ""  # The person's sign-in.
        self._binary = binary
        self._data = data
        self._upstream = upstream
        self._password = secrets.token_urlsafe(24)
        self._identity_provider = IdentityProvider()
        self._process: subprocess.Popen | None = None
        # trust_env: never through a proxy. Origin: the gateway asks for it on writes.
        # No kept connections: the gateway would wait for them when it stops.
        self._admin = httpx.Client(
            base_url=self.url,
            headers={"Origin": self.url},
            timeout=30,
            trust_env=False,
            limits=httpx.Limits(max_keepalive_connections=0),
        )

    def __enter__(self) -> RealGateway:
        self._identity_provider.start()
        try:
            self._start_process()
            self._wait_until_healthy()
            self._set_up()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._admin.close()
        if self._process is not None:  # None when the program couldn't be run.
            self._stop_process(patience=20)
        self._identity_provider.stop()

    def go_offline(self) -> None:
        """Stop the gateway program. Its data stays, and with it the keys."""
        # It would wait much longer for an open Pi, which keeps a connection for its tools.
        self._stop_process(patience=3)

    def go_online(self) -> None:
        """Start the gateway program again after ``go_offline``."""
        self._start_process()
        self._wait_until_healthy()

    def log_entries(self) -> list[dict]:
        """The gateway's log of model requests and MCP tool calls, oldest first.

        The gateway writes an entry about 5 seconds after the request.
        """
        models = self._call("GET", "/api/logs?limit=100")["logs"]
        tools = self._call("GET", "/api/mcp-logs?limit=100")["logs"]
        return sorted(models + tools, key=lambda entry: entry["timestamp"])

    async def identity_token(self) -> str:
        """The person's sign-in, as the desktop app passes it to ``StoredKey``."""
        return self._token

    def create_key(self, kind: str) -> str:
        """A new key of the person's own: ``gateway``, or ``subscription`` to use
        beside their own Claude login."""
        answer = httpx.post(
            f"{self.url}/api/governance/users/me/client-keys",
            headers={"Authorization": f"Bearer {self._token}"},
            json={"name": f"Trial computer, {kind}", "kind": kind},
            trust_env=False,
        )
        return _checked(answer)["client_key"]["value"]

    def block(self, name: str, pattern: str, reason: str, apply_to: str) -> None:
        """Add a rule that blocks ``pattern`` in requests (``input``) or answers (``output``)."""
        patterns = [{"pattern": pattern, "description": reason, "action": "block"}]
        profile = {"name": name, "enabled": True, "config": {"patterns": patterns}}
        profile_id = self._call("POST", "/api/guardrails/regex", profile)["id"]
        rule = {
            "name": name,
            "enabled": True,
            "target": "llm",
            "applyTo": apply_to,
            "celExpression": "true",
            "selectedGuardrailProfiles": [f"regex:{profile_id}"],
        }
        self._call("POST", "/api/guardrails/rules", rule)

    def _start_process(self) -> None:
        # By default the gateway downloads model prices. The trial needs none.
        prices = self._data / "prices.json"
        prices.write_text("{}", encoding="utf-8")
        pricing = {
            "pricing_url": prices.as_uri(),
            "model_parameters_url": prices.as_uri(),
            "mcp_library_sync_interval": 0,
        }
        config = {"framework": {"pricing": pricing}}
        (self._data / "config.json").write_text(json.dumps(config), encoding="utf-8")

        env = gateway_environment(os.environ, self._password)
        address = httpx.URL(self.url)
        command = [self._binary, "-host", address.host, "-port", str(address.port)]
        command += ["-app-dir", self._data]
        with (self._data / "gateway.log").open("ab") as log:
            self._process = subprocess.Popen(
                command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log
            )

    def _stop_process(self, patience: float) -> None:
        self._process.terminate()
        try:
            self._process.wait(timeout=patience)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()

    def _wait_until_healthy(self) -> None:
        deadline = time.monotonic() + START_TIMEOUT
        while self._process.poll() is None and time.monotonic() < deadline:
            try:
                if self._admin.get("/health").is_success:
                    return
            except httpx.TransportError:
                pass  # Not listening yet.
            time.sleep(0.2)
        log = (self._data / "gateway.log").read_text(encoding="utf-8", errors="replace")
        raise RuntimeError(f"The gateway didn't start:\n{log[-5000:]}")

    def _set_up(self) -> None:
        login = {"username": ADMIN_EMAIL, "password": self._password}
        self._call("POST", "/api/session/login", login)
        self._add_upstream()
        self.block("trial", BLOCKED, "Trial secret", "input")
        self._add_person()

    def _add_upstream(self) -> None:
        provider: dict = {"provider": "anthropic"}
        if not self._anthropic:
            provider["network_config"] = {"base_url": f"{self._upstream.url}/anthropic"}
        self._call("POST", "/api/providers", provider)
        if self._provider_key:
            key = {"name": "provider key", "value": self._provider_key}
            key |= {"models": ["*"], "weight": 1}
            self._call("POST", "/api/providers/anthropic/keys", key)
        server = {
            "name": MCP_SERVER,
            "connection_type": "http",
            "connection_string": f"{self._upstream.url}/mcp",
            "auth_type": "none",
            "tools_to_execute": ["*"],
        }
        self._call("POST", "/api/mcp/client", server)

    def _add_person(self) -> None:
        issuer, client_id = self._sign_in_at or (self._identity_provider.url, CLIENT_ID)
        provider = {
            "name": "trial",
            "type": "generic",
            "issuer_url": issuer,
            "client_id": client_id,
            "enabled": True,
        }
        provider_id = self._call("POST", "/api/gw/identity-providers", provider)["id"]
        profile = {
            "name": "trial",
            "provider_configs": [{"provider_name": "anthropic", "allowed_models": ALLOWED_MODELS}],
            "mcp_configs": [{"mcp_client_id": MCP_SERVER, "tools_to_execute": ["echo"]}],
        }
        self._call("POST", "/api/governance/access-profiles", profile)
        # Signing in gives the person a role and the access profile.
        rules = [
            {"attribute": "email", "operator": "equals", "value": person} | gives
            for person in self._people
            for gives in (
                {"kind": "role", "target": "Viewer"},
                {"kind": "access_profile", "target": "trial"},
            )
        ]
        self._call("PUT", f"/api/gw/identity-providers/{provider_id}/rules", {"rules": rules})

        if self._sign_in_at:
            return
        # From here on the person acts, as the desktop app does for them.
        self._token = self._identity_provider.sign_in(PERSON_EMAIL)
        self.key = self.create_key("gateway")

    def _call(self, method: str, path: str, body: dict | None = None) -> Any:
        return _checked(self._admin.request(method, path, json=body))


def _checked(answer: httpx.Response) -> Any:
    if not answer.is_success:
        request = answer.request
        raise RuntimeError(f"{request.method} {request.url}: {answer.status_code} {answer.text}")
    return answer.json()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
