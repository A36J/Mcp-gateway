"""A conversation goes on after a guardrail has blocked something in it.

Two ways to hold one conversation over several prompts:

- ``run_turn`` with ``session``: Omnigent's own sessions. Each prompt starts Omnigent and
  Pi again, and Omnigent gives the new Pi the conversation as one text.
- ``PiSession``: one Pi that keeps running, in the RPC mode that Omnigent uses.
"""

import json
import subprocess
import sys
import threading
from functools import partial
from pathlib import Path

import pytest

from connector.server import Connector, FixedKey
from trial.runner import AGENT_DIR, MODEL, environment, find_program, run_turn
from trial.tests.conftest import KEY

EXTENSION = AGENT_DIR / ".pi" / "extensions" / "blocked-prompt.js"
REASON = "blocked by profile test"
LEFT_OUT = "[Left out: the gateway blocked this message.]"


class PiSession:
    """Pi with the extension, for the duration of a ``with`` block."""

    def __init__(self, connector: Connector, folder: Path, *options: str) -> None:
        folder.mkdir(exist_ok=True)
        provider = {
            "baseUrl": f"{connector.url}/anthropic",
            "api": "anthropic-messages",
            "apiKey": connector.token,
            "authHeader": True,
            "models": [{"id": MODEL}],
        }
        models = {"providers": {"gateway": provider}}
        (folder / "models.json").write_text(json.dumps(models), encoding="utf-8")
        # Otherwise a short conversation is never summarised.
        settings = {"compaction": {"keepRecentTokens": 1}, "retry": {"enabled": False}}
        (folder / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        self._command = [
            find_program("gateway-pi", Path(sys.executable).parent),
            *("--mode", "rpc", "--model", f"gateway/{MODEL}"),
            *("--extension", str(EXTENSION), "--session-dir", str(folder / "sessions")),
            *options,
        ]
        self._folder = folder

    def __enter__(self) -> "PiSession":
        env = environment(self._folder, 60)
        env |= {"PI_CODING_AGENT_DIR": str(self._folder), "PI_OFFLINE": "1"}
        self._process = subprocess.Popen(
            self._command,
            cwd=self._folder,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        )
        self._limit = threading.Timer(60, self._process.kill)
        self._limit.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._limit.cancel()
        self._process.stdin.close()  # Ends Pi.
        self._process.wait(timeout=20)
        self._process.stdout.close()

    def prompt(self, text: str) -> dict:
        """Pi's last message in answer to ``text``."""
        answer = {}
        for event in self._events({"type": "prompt", "message": text}):
            if event["type"] == "message_end" and event["message"]["role"] == "assistant":
                answer = event["message"]
            if event["type"] == "agent_settled":
                return answer
        raise AssertionError("Pi ended")

    def compact(self) -> dict:
        for event in self._events({"type": "compact"}):
            if event["type"] == "response":
                return event
        raise AssertionError("Pi ended")

    def _events(self, command: dict):
        self._process.stdin.write(json.dumps(command) + "\n")
        self._process.stdin.flush()
        for line in self._process.stdout:
            yield json.loads(line)


@pytest.fixture
def connector(gateway):
    with Connector(gateway.url, FixedKey(KEY)) as running:
        yield running


@pytest.fixture
def turn(gateway, home):
    """Send a prompt in the test's one Omnigent session."""
    session = home / "session"
    return partial(run_turn, gateway_url=gateway.url, key=KEY, home=home, session=session)


def conversations(gateway) -> list[list[dict]]:
    """The messages of each model request."""
    return [
        request.body["messages"]
        for request in gateway.requests
        if request.path.startswith("/anthropic/v1/messages")
    ]


def texts(messages: list[dict]) -> list[tuple[str, str]]:
    """Each block's role and text, with ``tool_use`` for a tool call."""
    found = []
    for message in messages:
        for block in message["content"]:
            text = block.get("text") or block.get("content") or block["type"]
            if isinstance(text, list):
                text = text[0]["text"]
            found.append((message["role"], text))
    return found


def said(answer: dict) -> str:
    return "".join(block.get("text", "") for block in answer["content"])


# Through Omnigent, which starts Pi again for each prompt.


def test_prompt_after_a_blocked_one_works(gateway, turn):
    assert turn("My name is Zoë").exit_code == 0

    blocked = turn("BLOCKME please\nand its second line")
    assert REASON in blocked.output
    assert "Your message was left out of the conversation, so you can go on." in blocked.output

    for prompt in ("hello", "hello again"):
        result = turn(prompt)
        assert result.exit_code == 0, result.output
        sent = json.dumps(conversations(gateway)[-1], ensure_ascii=False)
        assert "BLOCKME" not in sent
        assert "second line" not in sent
        assert "My name is Zoë" in sent
        assert LEFT_OUT in sent
        assert prompt in sent


def test_prompt_after_a_blocked_tool_result_works(gateway, home, turn):
    (home / "notes.txt").write_text("BLOCKME", encoding="utf-8")

    blocked = turn("USE_READ notes.txt")
    assert "BLOCKME" in json.dumps(conversations(gateway)[-1])  # The file was read.
    assert REASON in blocked.output
    assert "A tool's result was left out of the conversation, so you can go on." in blocked.output

    result = turn("hello")
    assert result.exit_code == 0, result.output
    sent = json.dumps(conversations(gateway)[-1])
    assert "BLOCKME" not in sent
    assert "USE_READ notes.txt" in sent  # This wasn't blocked.


def test_another_error_leaves_the_conversation(gateway, turn):
    refused = turn("REFUSE this")
    assert refused.exit_code != 0
    assert "refused for another reason" in refused.output
    assert "left out" not in refused.output

    assert turn("hello").exit_code == 0
    assert "REFUSE this" in json.dumps(conversations(gateway)[-1])


def test_blocked_answer_keeps_the_prompt(gateway, turn):
    blocked = turn("BLOCK_ANSWER")
    assert blocked.exit_code != 0
    assert "blocked answer" in blocked.output
    assert "The model's answer was blocked, not your message." in blocked.output

    result = turn("hello")
    assert result.exit_code == 0, result.output
    assert "BLOCK_ANSWER" in json.dumps(conversations(gateway)[-1])


# In one Pi that keeps running.


def test_only_the_blocked_messages_are_left_out(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        pi.prompt("first")
        blocked = pi.prompt("BLOCKME")
        pi.prompt("second")
        pi.prompt("BLOCKME again")
        assert said(pi.prompt("third")).startswith("DONE")

    assert REASON in said(blocked)
    assert texts(conversations(gateway)[-1]) == [
        ("user", "first"),
        ("assistant", "DONE []"),
        ("user", LEFT_OUT),
        ("user", "second"),
        ("assistant", "DONE []"),
        ("user", LEFT_OUT),
        ("user", "third"),
    ]


def test_tool_call_keeps_a_result(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        (tmp_path / "pi" / "notes.txt").write_text("BLOCKME", encoding="utf-8")
        assert REASON in said(pi.prompt("USE_READ notes.txt"))
        assert said(pi.prompt("hello")).startswith("DONE")

    messages = conversations(gateway)[-1]
    assert texts(messages) == [
        ("user", "USE_READ notes.txt"),
        ("assistant", "tool_use"),
        ("user", LEFT_OUT),
        ("user", "hello"),
    ]
    [call] = messages[1]["content"]
    result = messages[2]["content"][0]
    assert (result["type"], result["tool_use_id"]) == ("tool_result", call["id"])


def test_other_errors_and_blocked_answers_change_nothing(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        assert pi.prompt("REFUSE this")["stopReason"] == "error"
        assert pi.prompt("BLOCK_ANSWER")["stopReason"] == "error"
        pi.prompt("hello")

    assert texts(conversations(gateway)[-1]) == [
        ("user", "REFUSE this"),
        ("user", "BLOCK_ANSWER"),
        ("user", "hello"),
    ]


def test_blocked_text_stays_out_after_pi_restarts(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        pi.prompt("first")
        pi.prompt("BLOCKME")
    with PiSession(connector, tmp_path / "pi", "--continue") as pi:
        assert said(pi.prompt("hello")).startswith("DONE")

    assert texts(conversations(gateway)[-1]) == [
        ("user", "first"),
        ("assistant", "DONE []"),
        ("user", LEFT_OUT),
        ("user", "hello"),
    ]


def test_block_right_after_a_restart_keeps_the_conversation(gateway, connector, tmp_path):
    """The conversation and the blocked prompt arrive as one text, as Omnigent sends it."""
    replay = (
        "Conversation so far:\nuser: first\nassistant: DONE []\nuser: BLOCKME\n\n"
        "Respond to the latest user message, using the conversation above as context."
    )
    with PiSession(connector, tmp_path / "pi") as pi:
        assert REASON in said(pi.prompt(replay))
        assert said(pi.prompt("hello")).startswith("DONE")

    kept = replay.replace("BLOCKME", LEFT_OUT)
    assert texts(conversations(gateway)[-1]) == [("user", kept), ("user", "hello")]


def test_summary_is_made_without_the_blocked_text(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        for prompt in ("first", "BLOCKME", "second"):
            pi.prompt(prompt)
        before = len(conversations(gateway))
        compacted = pi.compact()
        assert compacted["success"], compacted
        # Pi summarises a long last turn on its own, so this can be two requests.
        summarised = json.dumps(conversations(gateway)[before:])
        assert said(pi.prompt("hello")).startswith("DONE")

    assert "first" in summarised
    assert LEFT_OUT in summarised
    assert "BLOCKME" not in summarised
    assert "BLOCKME" not in json.dumps(conversations(gateway)[-1])
