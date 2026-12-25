"""One person at their own computer: a browser, the three sign-ins, a connector and a host."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import httpx

from chain.central import CentralServer
from chain.keycloak import DESKTOP_CLIENT, Keycloak
from connector.keys import StoredKey
from connector.server import Connector
from connector.tests.test_keys import MemoryStore
from trial.runner import _descendants, _kill, environment, find_program, write_provider_config

CALLBACK = "http://127.0.0.1:1/callback"  # Nothing listens: the browser below stops there.
TURN_TIMEOUT = 90


class Browser:
    """The person's browser. It keeps cookies and knows their password."""

    def __init__(self, email: str, password: str) -> None:
        self.forms_filled = 0
        self._login = {"username": email, "password": password}
        self._client = httpx.Client(trust_env=False, timeout=30)
        self._client.event_hooks["request"] = [self._add_secure_cookies]

    def _add_secure_cookies(self, request: httpx.Request) -> None:
        # Browsers treat 127.0.0.1 as safe and send it "Secure" cookies without TLS.
        for cookie in self._client.cookies.jar:
            cookie.secure = False
        request.headers.pop("cookie", None)
        self._client.cookies.set_cookie_header(request)

    def sign_in(self, url: str) -> dict[str, str]:
        """Open ``url`` and go on until the callback address. Returns its parameters."""
        answer = self._client.get(url)
        for _ in range(20):
            if answer.is_redirect:
                target = urljoin(str(answer.url), answer.headers["location"])
                if target.startswith(CALLBACK):
                    return {k: v[0] for k, v in parse_qs(urlsplit(target).query).items()}
                answer = self._client.get(target)
                continue
            form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', answer.text)
            if form is None:
                raise RuntimeError(f"Unexpected page {answer.status_code}: {answer.text[:2000]}")
            self.forms_filled += 1
            answer = self._client.post(unescape(form[1]), data=self._login)
        raise RuntimeError("Too many redirects")


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).decode().rstrip("=")


def sign_in_to_keycloak(browser: Browser, keycloak: Keycloak) -> dict:
    """The tokens for the gateway, with an offline token to renew them."""
    verifier, challenge = pkce()
    state = secrets.token_urlsafe(16)
    query = {
        "client_id": DESKTOP_CLIENT,
        "response_type": "code",
        "redirect_uri": CALLBACK,
        "scope": "openid email offline_access",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    back = browser.sign_in(f"{keycloak.issuer}/protocol/openid-connect/auth?{urlencode(query)}")
    assert back.get("state") == state and "code" in back, back
    answer = httpx.post(
        f"{keycloak.issuer}/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "client_id": DESKTOP_CLIENT,
            "code": back["code"],
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
        },
        trust_env=False,
    )
    answer.raise_for_status()
    return answer.json()


def sign_in_to_server(browser: Browser, server_url: str) -> dict:
    """A session at the central server, with its own grant to renew it."""
    verifier, challenge = pkce()
    state = secrets.token_urlsafe(32)
    query = {
        "native_redirect_uri": CALLBACK,
        "native_state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    back = browser.sign_in(f"{server_url}/auth/login?{urlencode(query)}")
    assert back.get("state") == state and "code" in back, back
    answer = httpx.post(
        f"{server_url}/auth/native-token",
        data={"code": back["code"], "code_verifier": verifier, "redirect_uri": CALLBACK},
        trust_env=False,
    )
    answer.raise_for_status()
    return answer.json()


class Person:
    def __init__(
        self,
        email: str,
        password: str,
        home: Path,
        central: CentralServer,
        gateway_url: str,
        keycloak: Keycloak,
    ) -> None:
        self.email = email
        self.home = home
        self.project = home / "project"
        self.project.mkdir(parents=True)
        self.browser = Browser(email, password)
        self.store = MemoryStore()
        self._central = central
        self._gateway_url = gateway_url
        self._keycloak = keycloak

    def __enter__(self) -> Person:
        # Keycloak's own sign-in comes last. A sign-in for offline access ends the browser's
        # session when it started that session, and the next one asks for the password again.
        self.window = sign_in_to_server(self.browser, self._central.url)
        self.host_sign_in = sign_in_to_server(self.browser, self._central.url)
        self.tokens = sign_in_to_keycloak(self.browser, self._keycloak)
        self.client = httpx.Client(
            base_url=self._central.url,
            headers={"Authorization": f"Bearer {self.window['token']}"},
            trust_env=False,
            timeout=60,
        )

        async def identity_token() -> str:
            return self.tokens["access_token"]

        claims = self.tokens["access_token"].split(".")[1]
        identity = json.loads(base64.urlsafe_b64decode(claims + "=="))
        keys = StoredKey(
            self._gateway_url,
            identity_token,
            person=f"{identity['iss']} {identity['sub']}",
            name="Test computer",
            store=self.store,
        )
        self.connector = Connector(self._gateway_url, keys)
        self.connector.__enter__()
        try:
            self._start_host()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *exc_info: object) -> None:
        import psutil

        process = getattr(self, "_host", None)
        if process is not None and process.poll() is None:
            root = psutil.Process(process.pid)
            tree = {root, *_descendants(root)}
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            _kill(tree)
            process.wait()
        self.connector.__exit__(None, None, None)
        self.client.close()

    def _start_host(self) -> None:
        data = self.home / "data"
        data.mkdir()
        # What `omnigent login` would write.
        entry = {
            "token": self.host_sign_in["token"],
            "user_id": self.host_sign_in["user_id"],
            "expires_at": time.time() + self.host_sign_in["expires_in"],
            "refresh_token": self.host_sign_in["refresh_token"],
        }
        tokens = data / "auth_tokens.json"
        tokens.touch(mode=0o600)
        tokens.write_text(json.dumps({self._central.url: entry}), encoding="utf-8")

        config = self.home / "config"
        config.mkdir()
        write_provider_config(config / "config.yaml", self.connector.url)
        env = environment(self.home, TURN_TIMEOUT)
        env.update(
            OMNIGENT_CONFIG_HOME=str(config),
            OMNIGENT_DATA_DIR=str(data),
            GATEWAY_URL=self.connector.url,
            GATEWAY_TOKEN=self.connector.token,
        )
        env["OMNIGENT_RUNNER_ENV_PASSTHROUGH"] += ",GATEWAY_URL,GATEWAY_TOKEN"
        command = [find_program("omnigent", Path(sys.executable).parent), "host"]
        command += ["--server", self._central.url, "--non-interactive", "--no-open"]
        with (self.home / "host.log").open("wb") as log:
            self._host = subprocess.Popen(
                command,
                cwd=self.home,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
        self.host_id = wait_for(self._online_host, 60, self.logs)

    def _online_host(self) -> str | None:
        if self._host.poll() is not None:
            raise RuntimeError(f"The host ended:\n{self.logs()}")
        hosts = self._get("/v1/hosts")["hosts"]
        return next((host["host_id"] for host in hosts if host["status"] == "online"), None)

    def logs(self) -> str:
        parts = [(self.home / "host.log").read_text(encoding="utf-8", errors="replace")[-6000:]]
        for path in sorted((self.home / "data").rglob("*.log")):
            parts.append(f"--- {path.name}\n{path.read_text(errors='replace')[-4000:]}")
        return "\n".join(parts)

    def start_session(self, host_id: str | None = None, workspace: Path | None = None):
        agents = self._get("/v1/agents")["data"]
        body = {
            "agent_id": agents[0]["id"],
            "host_id": host_id or self.host_id,
            "workspace": str(workspace or self.project),
        }
        return self.client.post("/v1/sessions", json=body)

    def new_chat(self) -> str:
        answer = self.start_session()
        assert answer.is_success, answer.text
        return answer.json()["id"]

    def say(self, session: str, prompt: str) -> None:
        content = [{"type": "input_text", "text": prompt}]
        event = {"type": "message", "data": {"role": "user", "content": content}}
        answer = self.client.post(f"/v1/sessions/{session}/events", json=event)
        assert answer.is_success, answer.text

    def wait_for_text(self, session: str, text: str) -> str:
        def found() -> str | None:
            shown = json.dumps(self._get(f"/v1/sessions/{session}/items")["data"])
            return shown if text in shown else None

        return wait_for(
            found, TURN_TIMEOUT, lambda: json.dumps(self._get(f"/v1/sessions/{session}/items"))
        )

    def wait_for_question(self, session: str) -> dict:
        def asked() -> dict | None:
            waiting = self._get(f"/v1/sessions/{session}")["pending_elicitations"]
            return waiting[0] if waiting else None

        return wait_for(asked, TURN_TIMEOUT, self.logs)

    def wait_until_idle(self, session: str) -> None:
        wait_for(
            lambda: self._get(f"/v1/sessions/{session}")["status"] == "idle",
            TURN_TIMEOUT,
            self.logs,
        )

    def answer(self, session: str, question: dict, action: str) -> None:
        path = f"/v1/sessions/{session}/elicitations/{question['elicitation_id']}/resolve"
        answer = self.client.post(path, json={"action": action})
        assert answer.is_success, answer.text

    def _get(self, path: str) -> dict:
        answer = self.client.get(path)
        assert answer.is_success, f"{path}: {answer.status_code} {answer.text}"
        return answer.json()


def wait_for[T](check: Callable[[], T | None], seconds: float, details: Callable[[], str]) -> T:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := check():
            return found
        time.sleep(0.3)
    raise AssertionError(f"Nothing after {seconds} seconds:\n{details()}")
