"""Pi turns through the real gateway, for a person with an access profile.

Skipped unless ``GATEWAY_BIN`` is the path of a gateway program.
"""

import asyncio
import os
import re
import socket
import threading
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer

import httpx
import pytest

from connector import keys as keys_module
from connector.keys import StoredKey
from connector.server import Connector, FixedKey
from connector.tests.test_keys import KEYS, MemoryStore
from trial.by_hand import describe
from trial.mock_gateway import MODEL, MockGateway
from trial.real_gateway import BLOCKED, PERSON_EMAIL, RealGateway
from trial.runner import run_turn
from trial.tests.test_blocked_prompt import (
    ANSWER_NOTE,
    PROMPT_NOTE,
    TOOL_NOTE,
    PiSession,
    said,
)

pytestmark = pytest.mark.skipif(
    "GATEWAY_BIN" not in os.environ, reason="GATEWAY_BIN is not set"
)


@pytest.fixture
def upstream():
    """The model provider and MCP server behind the real gateway."""
    with MockGateway() as mock:
        yield mock


@pytest.fixture
def gateway(upstream, tmp_path):
    data = tmp_path / "gateway"
    data.mkdir()
    # It starts in about a second, so each test has its own, with an empty log.
    with RealGateway(Path(os.environ["GATEWAY_BIN"]), data, upstream) as real:
        yield real


def test_request_logged_for_person(gateway, home):
    result = run_turn("hello", gateway_url=gateway.url, key=gateway.key, home=home)

    assert result.exit_code == 0, result.output
    entries = wait_for_log(gateway, 1)
    assert {entry["user_email"] for entry in entries} == {PERSON_EMAIL}


def test_session_grouped(gateway, home):
    with Relay(gateway.url) as relay:
        result = run_turn("USE_ECHO", gateway_url=relay.url, key=gateway.key, home=home)

    assert "ECHO-OK" in result.output
    header = re.compile(rb"(?im)^x-bf-session-id: *(\S+)\r$")
    sent = {value.decode() for data in relay.sent for value in header.findall(data)}
    assert len(sent) == 1, sent
    # The model asks for the tool, the tool runs, the model reads its result.
    entries = wait_for_log(gateway, 3)
    assert [entry.get("tool_name") for entry in entries] == [None, "echo", None]
    assert {entry["session_id"] for entry in entries} == sent


def test_guardrail_blocks_pi(gateway, upstream, home):
    prompt = f"Please repeat {BLOCKED}"

    result = run_turn(prompt, gateway_url=gateway.url, key=gateway.key, home=home)

    assert result.exit_code == 0, result.output  # The gateway's reason is a normal answer.
    assert "Blocked by guardrail" in result.output
    assert "Trial secret" in result.output  # This rule's own reason.
    assert not [request for request in upstream.requests if BLOCKED in str(request.body)]


@pytest.fixture
def turn(gateway, home):
    """Send a prompt in the test's one Omnigent session."""
    session = home / "session"
    return partial(run_turn, gateway_url=gateway.url, key=gateway.key, home=home, session=session)


def test_conversation_goes_on_after_the_gateway_was_offline(gateway, turn):
    assert "DONE" in turn("hello").output

    gateway.go_offline()
    offline = turn("hello")
    gateway.go_online()
    online = turn("hello")

    assert "Can't reach the gateway at" in offline.output
    assert offline.seconds < 60
    assert online.exit_code == 0, online.output  # With the same key.
    assert "DONE" in online.output


def last_conversation(upstream) -> str:
    requests = [r for r in upstream.requests if r.path == "/anthropic/v1/messages"]
    return str(requests[-1].body["messages"])


@pytest.mark.parametrize("where", ["prompt", "tool result"])
def test_conversation_goes_on_after_a_block(upstream, home, turn, where):
    (home / "notes.txt").write_text(BLOCKED, encoding="utf-8")
    assert turn("My name is Zoë").exit_code == 0

    blocked = turn(f"Repeat {BLOCKED}" if where == "prompt" else "USE_READ notes.txt")
    assert "Trial secret" in blocked.output
    assert (PROMPT_NOTE if where == "prompt" else TOOL_NOTE) in blocked.output

    result = turn("hello")
    assert result.exit_code == 0, result.output
    assert "My name is Zoë" in last_conversation(upstream)
    assert ("Left out: " in last_conversation(upstream)) == (where == "prompt")
    assert not [request for request in upstream.requests if BLOCKED in str(request.body)]


def test_conversation_goes_on_after_blocked_text_in_an_answer(upstream, turn):
    assert turn("My name is Zoë").exit_code == 0
    assert BLOCKED in turn("SAY SECRET{+}-123").output  # No rule checks answers.

    assert PROMPT_NOTE in turn("hello").output
    assert ANSWER_NOTE in turn("hello").output
    assert "DONE" in turn("hello").output
    assert "My name is Zoë" in last_conversation(upstream)
    assert not [request for request in upstream.requests if BLOCKED in str(request.body)]


def test_conversation_goes_on_after_blocked_text_in_a_tool_call(gateway, upstream, tmp_path):
    with (
        Connector(gateway.url, FixedKey(gateway.key)) as connector,
        PiSession(connector, tmp_path / "pi") as pi,
    ):
        assert said(pi.prompt("USE_READ SECRET{+}-123.txt")).endswith(TOOL_NOTE)
        assert said(pi.prompt("hello")).endswith(ANSWER_NOTE)
        assert said(pi.prompt("hello")).startswith("DONE")
    assert not [request for request in upstream.requests if BLOCKED in str(request.body)]


def test_blocked_answer_keeps_the_prompt(gateway, upstream, turn):
    gateway.block("answers", "ECHO-OK", "Trial answer", "output")

    blocked = turn("USE_ECHO")  # The model's answer repeats what the tool returned.
    assert blocked.exit_code != 0
    assert "Trial answer" in blocked.output
    assert "The model's answer was blocked, not your message." in blocked.output

    result = turn("hello")
    assert result.exit_code == 0, result.output
    assert "USE_ECHO" in last_conversation(upstream)


def test_only_allowed_mcp_tools(gateway, upstream, home):
    result = run_turn("hello", gateway_url=gateway.url, key=gateway.key, home=home)

    assert result.exit_code == 0, result.output
    model_requests = [r for r in upstream.requests if r.path == "/anthropic/v1/messages"]
    assert model_requests, result.output
    for request in model_requests:
        names = [tool["name"] for tool in request.body["tools"]]
        # gateway__ is Omnigent's prefix: this is the tool as Pi was offered it.
        assert "gateway__tools-echo" in names
        assert not [name for name in names if "reverse" in name]


def test_each_mcp_tool_offered_once(gateway, upstream, home):
    """The gateway would add its MCP tools too, under names Pi can't run."""
    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=gateway.key, home=home)

    assert "ECHO-OK" in result.output
    model_requests = [r for r in upstream.requests if r.path == "/anthropic/v1/messages"]
    assert len(model_requests) >= 2, result.output  # Before and after the tool ran.
    for request in model_requests:
        names = [tool["name"] for tool in request.body["tools"]]
        assert [name for name in names if "echo" in name] == ["gateway__tools-echo"]


def key_in(store: MemoryStore, gateway: RealGateway) -> StoredKey:
    return StoredKey(
        gateway.url,
        gateway.identity_token,
        person=PERSON_EMAIL,
        name="Trial laptop",
        store=store,
    )


@pytest.fixture
def store(monkeypatch, tmp_path):
    monkeypatch.setattr(keys_module, "LOCK_FILE", tmp_path / "key.lock")
    return MemoryStore()


@pytest.fixture
def stored_key(gateway, store):
    return key_in(store, gateway)


def full_name() -> str:
    """The name of ``key_in``'s key at the gateway. Tests differ, as ``store`` is per test."""
    return f"Trial laptop ({keys_module.installation_id()})"


def client_keys(gateway: RealGateway, method: str = "GET", path: str = "") -> httpx.Response:
    headers = {"Authorization": f"Bearer {asyncio.run(gateway.identity_token())}"}
    answer = httpx.request(method, gateway.url + KEYS + path, headers=headers, trust_env=False)
    return answer.raise_for_status()


def test_dead_key_is_renewed_during_a_turn(gateway, store, home):
    first = asyncio.run(key_in(store, gateway).current())
    # As after a restart: a key that this one had just got wouldn't be renewed again.
    stored_key = key_in(store, gateway)
    [listed] = [
        key for key in client_keys(gateway).json()["client_keys"] if key["name"] == full_name()
    ]
    client_keys(gateway, "POST", f"/{listed['id']}/renew")  # Ends the value that is stored.

    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=stored_key, home=home)

    assert result.exit_code == 0, result.output
    assert "ECHO-OK" in result.output
    assert asyncio.run(stored_key.current()) != first

    assert asyncio.run(stored_key.sign_out()) is None
    names = [key["name"] for key in client_keys(gateway).json()["client_keys"]]
    assert full_name() not in names


def test_model_providers_refusal_leaves_the_key_alone(gateway, upstream, stored_key):
    first = asyncio.run(stored_key.current())
    upstream._server.refuse_key = True
    body = {"model": MODEL, "max_tokens": 9, "messages": [{"role": "user", "content": "hello"}]}
    with Connector(gateway.url, stored_key) as connector:
        for stream in (False, True):
            answer = httpx.post(
                f"{connector.url}/anthropic/v1/messages",
                headers={"Authorization": f"Bearer {connector.token}"},
                json=body | {"stream": stream},
                trust_env=False,
            )
            assert answer.status_code == 401
            assert "key refused by gateway" in answer.text  # The stand-in provider's words.
    assert asyncio.run(stored_key.current()) == first


def test_lost_key_is_renewed_instead_of_adding_another(gateway, store):
    for _ in range(2):
        asyncio.run(key_in(store, gateway).current())
        store.records.clear()
    names = [key["name"] for key in client_keys(gateway).json()["client_keys"]]
    assert names.count(full_name()) == 1


@pytest.mark.parametrize("path", ["/anthropic/v1/messages", "/mcp"])
def test_gateways_refusal_of_an_expired_key_is_recognised(gateway, path):
    """With an ordinary key: this gateway goes on accepting a person's own expired key."""
    soon = (datetime.now(UTC) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"name": "short", "allow_all_providers": True, "expires_at": soon}
    expired = gateway._call("POST", "/api/governance/virtual-keys", body)["virtual_key"]["value"]

    class Keys(FixedKey):
        async def renewed(self, rejected):
            return gateway.key

    time.sleep(3)
    question = {"model": MODEL, "max_tokens": 9, "stream": True}
    question["messages"] = [{"role": "user", "content": "hello"}]
    if path == "/mcp":
        question = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    for keys, status in ((FixedKey(expired), 403), (Keys(expired), 200)):
        with Connector(gateway.url, keys) as connector:
            headers = {"Authorization": f"Bearer {connector.token}"}
            headers["Accept"] = "application/json, text/event-stream"
            url = connector.url + path
            answer = httpx.post(url, headers=headers, json=question, trust_env=False)
        assert answer.status_code == status, answer.text


def test_subscription_key_uses_only_own_login(gateway, upstream):
    """The two requests as Claude Code sends them, signed in and not signed in."""
    headers = {
        "User-Agent": "claude-cli/2.1.358 (external, cli)",
        "anthropic-version": "2023-06-01",
        "x-bf-vk": gateway.create_key("subscription"),
    }
    login = {"Authorization": "Bearer sk-ant-oat01-fake"}

    def ask(text: str, **more: str) -> httpx.Response:
        body = {"model": MODEL, "max_tokens": 9, "stream": True}
        body["messages"] = [{"role": "user", "content": text}]
        url = f"{gateway.url}/anthropic/v1/messages"
        return httpx.post(url, headers=headers | more, json=body, trust_env=False)

    assert "only works together with your own" in ask("hello").text
    assert "Blocked by guardrail" in ask(BLOCKED, **login).text
    assert ask("hello", **login).status_code == 200

    # Only the last one reached the provider, with the login and no key of the gateway's.
    [request] = [r for r in upstream.requests if r.path == "/anthropic/v1/messages"]
    assert request.headers["authorization"] == login["Authorization"]
    assert "x-api-key" not in request.headers
    lines = [describe(entry) for entry in wait_for_log(gateway, 3)]
    assert lines[0].endswith("error: the app shows the reason")
    assert lines[1].endswith("BLOCKED before it reached the provider")
    assert lines[2].endswith("paid with the person's own login")


def wait_for_log(gateway: RealGateway, count: int) -> list[dict]:
    """The log once it has ``count`` entries, or whatever it has after 30 seconds."""
    deadline = time.monotonic() + 30
    while len(entries := gateway.log_entries()) < count and time.monotonic() < deadline:
        time.sleep(0.5)
    assert len(entries) >= count, entries
    return entries


class Relay:
    """Pass connections on to ``url`` unchanged, and keep what the client sent on each."""

    def __init__(self, url: str) -> None:
        self.sent: list[bytearray] = []
        host, port = url.removeprefix("http://").split(":")
        self._server = ThreadingTCPServer(("127.0.0.1", 0), _RelayHandler)
        self._server.daemon_threads = True
        self._server.target = (host, int(port))
        self._server.sent = self.sent
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> "Relay":
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._server.shutdown()
        self._server.server_close()


class _RelayHandler(BaseRequestHandler):
    def handle(self) -> None:
        sent = bytearray()
        self.server.sent.append(sent)
        with socket.create_connection(self.server.target) as gateway:
            answers = threading.Thread(target=_copy, args=(gateway, self.request), daemon=True)
            answers.start()
            _copy(self.request, gateway, sent)


def _copy(source: socket.socket, target: socket.socket, kept: bytearray | None = None) -> None:
    with suppress(OSError):  # One side is gone, so the connection is over.
        while data := source.recv(65536):
            if kept is not None:
                kept.extend(data)
            target.sendall(data)
