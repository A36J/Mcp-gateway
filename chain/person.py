"""One person at their own computer: a browser, the three sign-ins, a connector and a host."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from collections.abc import Callable
from html import unescape
from pathlib import Path
from urllib.parse import urljoin

import httpx

from chain.central import CentralServer
from chain.keycloak import DESKTOP_CLIENT, Keycloak
from connector.keys import StoredKey
from connector.server import Connector
from connector.tests.test_keys import MemoryStore
from trial.runner import (
    REPO,
    _descendants,
    _kill,
    environment,
    find_program,
    write_provider_config,
)

SIGN_IN = REPO / "desktop" / "test" / "real_sign_in.js"
TURN_TIMEOUT = 90


class Browser:
    """The person's browser. It keeps cookies and knows their password."""

    def __init__(self, email: str, password: str) -> None:
        self.forms_filled = 0
        self.change_person(email, password)
        self._client = httpx.Client(trust_env=False, timeout=30)
        self._client.event_hooks["request"] = [self._add_secure_cookies]

    def change_person(self, email: str, password: str) -> None:
        self._login = {"username": email, "password": password}

    def _add_secure_cookies(self, request: httpx.Request) -> None:
        # Browsers treat 127.0.0.1 as safe and send it "Secure" cookies without TLS.
        for cookie in self._client.cookies.jar:
            cookie.secure = False
        request.headers.pop("cookie", None)
        self._client.cookies.set_cookie_header(request)

    def visit(self, url: str) -> str:
        """Open ``url`` and go on, signing in or out where asked. Returns the last page."""
        answer = self._client.get(url)
        for _ in range(30):
            if answer.is_redirect:
                answer = self._client.get(urljoin(str(answer.url), answer.headers["location"]))
            elif form := re.search(r'id="kc-form-login"[^>]*action="([^"]+)"', answer.text):
                self.forms_filled += 1
                answer = self._client.post(unescape(form[1]), data=self._login)
            elif form := re.search(r'action="([^"]+logout-confirm[^"]+)"', answer.text):
                code = re.search(r'name="session_code" value="([^"]+)"', answer.text)
                answer = self._client.post(
                    urljoin(str(answer.url), unescape(form[1])),
                    data={"session_code": code[1], "confirmLogout": "Logout"},
                )
            else:
                return answer.text
        raise RuntimeError("Too many redirects")


def sign_in(
    browser: Browser, server_url: str, keycloak: Keycloak, data: Path, *options: str
) -> dict:
    """Sign in with the app's own code. It saves the host's sign-in in ``data``."""
    app = subprocess.Popen(
        ["node", SIGN_IN, server_url, keycloak.issuer, DESKTOP_CLIENT, data, *options],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    with app:
        page = browser.visit(app.stdout.readline().strip())
        result = json.loads(app.stdout.readline())
    assert "signed in" in page, page
    return result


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
        data = self.home / "data"
        self.signed_in = sign_in(self.browser, self._central.url, self._keycloak, data)
        self.client = httpx.Client(
            base_url=self._central.url,
            headers={"Authorization": f"Bearer {self.signed_in['window']['token']}"},
            trust_env=False,
            timeout=60,
        )

        async def identity_token() -> str:
            return self.signed_in["access_token"]

        keys = StoredKey(
            self._gateway_url,
            identity_token,
            person=self.signed_in["person"],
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
        config = self.home / "config"
        config.mkdir()
        write_provider_config(config / "config.yaml", self.connector.url)
        env = environment(self.home, TURN_TIMEOUT)
        env.update(
            OMNIGENT_CONFIG_HOME=str(config),
            OMNIGENT_DATA_DIR=str(self.home / "data"),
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
        parts = [
            (self.home / "host.log").read_text(encoding="utf-8", errors="replace")[-6000:]
        ]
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


def wait_for[T](
    check: Callable[[], T | None], seconds: float, details: Callable[[], str]
) -> T:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := check():
            return found
        time.sleep(0.3)
    raise AssertionError(f"Nothing after {seconds} seconds:\n{details()}")
