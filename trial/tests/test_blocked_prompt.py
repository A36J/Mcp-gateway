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
# The ends of the notes that the person sees, below the gateway's reason.
PROMPT_NOTE = "Your message was left out of the conversation. You can send another one."
TOOL_NOTE = "A tool's result was left out of the conversation. You can send another message."
ANSWER_NOTE = (
    "Your message was left out, and now the model's last answer too, in case that was the "
    "cause. If your message was harmless, send it again."
)
NEW_NOTE = (
    "Your message was left out, but something earlier may still be blocked. "
    "Start over with /new."
)
# One black pixel.
PNG = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGNg"
    "AAAAAgABSK+kcQAAAABJRU5ErkJggg=="
)
IMAGE = {"type": "image", "data": PNG, "mimeType": "image/png"}


class PiSession:
    """Pi with the extension, for the duration of a ``with`` block."""

    def __init__(self, connector: Connector, folder: Path, *options: str) -> None:
        folder.mkdir(exist_ok=True)
        provider = {
            "baseUrl": f"{connector.url}/anthropic",
            "api": "anthropic-messages",
            "apiKey": connector.token,
            "authHeader": True,
            "models": [{"id": MODEL, "input": ["text", "image"]}],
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

    def prompt(self, text: str, *images: dict) -> dict:
        """Pi's last message in answer to ``text``."""
        answer = {}
        for event in self._events({"type": "prompt", "message": text, "images": images}):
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


def replayed(*lines: str) -> str:
    """A conversation as Omnigent sends it to a Pi that it has started again."""
    end = "Respond to the latest user message, using the conversation above as context."
    return "\n".join(["Conversation so far:", *lines, "", end])


def said(answer: dict) -> str:
    return "".join(block.get("text", "") for block in answer["content"])


# Through Omnigent, which starts Pi again for each prompt.


def test_prompt_after_a_blocked_one_works(gateway, turn):
    assert turn("My name is Zoë").exit_code == 0

    blocked = turn("BLOCKME please\nand its second line")
    assert REASON in blocked.output
    assert PROMPT_NOTE in blocked.output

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
    assert TOOL_NOTE in blocked.output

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


def test_blocked_text_in_an_answer_is_left_out_after_a_second_block(gateway, turn):
    assert turn("My name is Zoë").exit_code == 0
    assert "BLOCKME" in turn("SAY BLOCK{+}ME").output
    assert PROMPT_NOTE in turn("hello").output
    assert ANSWER_NOTE in turn("hello again").output

    result = turn("hello again")
    assert "DONE" in result.output
    sent = json.dumps(conversations(gateway)[-1], ensure_ascii=False)
    assert "BLOCKME" not in sent
    assert "My name is Zoë" in sent
    assert "DONE []" in sent  # The answer before it.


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
    replay = replayed("user: first", "assistant: DONE []", "user: BLOCKME")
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


def test_blocked_text_in_an_answer(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        pi.prompt("first")
        assert said(pi.prompt("SAY BLOCK{+}ME")) == "BLOCKME"
        assert said(pi.prompt("second")).endswith(PROMPT_NOTE)
        assert said(pi.prompt("third")).endswith(ANSWER_NOTE)
        assert said(pi.prompt("third")).startswith("DONE")
        # A block after a good answer is a first one again.
        assert said(pi.prompt("BLOCKME")).endswith(PROMPT_NOTE)
        assert said(pi.prompt("fourth")).startswith("DONE")

    assert texts(conversations(gateway)[-1]) == [
        ("user", "first"),
        ("assistant", "DONE []"),
        ("user", "SAY BLOCK{+}ME"),
        ("assistant", LEFT_OUT),
        ("user", LEFT_OUT),
        ("user", LEFT_OUT),
        ("user", "third"),
        ("assistant", "DONE []"),
        ("user", LEFT_OUT),
        ("user", "fourth"),
    ]


def test_blocked_text_in_a_tool_call(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        assert said(pi.prompt("USE_READ BLOCK{+}ME.txt")).endswith(TOOL_NOTE)
        assert said(pi.prompt("hello")).endswith(ANSWER_NOTE)
        assert said(pi.prompt("hello")).startswith("DONE")

    messages = conversations(gateway)[-1]
    assert texts(messages) == [
        ("user", "USE_READ BLOCK{+}ME.txt"),
        ("assistant", LEFT_OUT),
        ("assistant", "tool_use"),
        ("user", LEFT_OUT),
        ("user", LEFT_OUT),
        ("user", "hello"),
    ]
    call = messages[1]["content"][1]
    assert (call["name"], call["input"]) == ("read", {})
    assert messages[2]["content"][0]["tool_use_id"] == call["id"]


def test_blocked_text_in_an_answer_before_a_restart(gateway, connector, tmp_path):
    """As Omnigent sends it. The second block comes only after the restart."""
    replay = replayed("user: first", "assistant: BLOCKME", "user: second")
    with PiSession(connector, tmp_path / "pi") as pi:
        assert said(pi.prompt(replay)).endswith(PROMPT_NOTE)
        assert said(pi.prompt("third")).endswith(ANSWER_NOTE)
        assert said(pi.prompt("third")).startswith("DONE")

    kept = replayed("user: first", f"assistant: {LEFT_OUT}", f"user: {LEFT_OUT}")
    assert texts(conversations(gateway)[-1]) == [
        ("user", kept),
        ("user", LEFT_OUT),
        ("user", "third"),
    ]


def test_note_says_to_start_over_when_nothing_helps(gateway, connector, tmp_path):
    # The blocked text isn't in the last answer.
    replay = replayed("user: BLOCKME", "assistant: one", "user: two", "assistant: three", "user: 4")
    with PiSession(connector, tmp_path / "pi") as pi:
        notes = [said(pi.prompt(text)) for text in (replay, "hello", "hello", "hello")]

    assert [note.split("\n\n") for note in notes] == [
        [f'Blocked by guardrail "test": {REASON}', end]
        for end in (PROMPT_NOTE, ANSWER_NOTE, NEW_NOTE, NEW_NOTE)
    ]


def test_no_answer_is_named_when_there_is_none(connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        assert said(pi.prompt("BLOCKME")).endswith(PROMPT_NOTE)
        assert said(pi.prompt("BLOCKME")).endswith(PROMPT_NOTE)
        assert said(pi.prompt("hello")).startswith("DONE")


def test_message_sent_during_an_answer_stays_out_after_a_restart(gateway, connector, tmp_path):
    """Omnigent stores it before that answer, and the note as the answer's end (seen by hand)."""
    note = f'Blocked by guardrail "test": {REASON}\n\n{PROMPT_NOTE}'
    replay = replayed(
        "user: first",
        "assistant: one",
        "user: second",
        "user: BLOCKME",
        f"assistant: two{note}",
        "user: hello",
    )
    with PiSession(connector, tmp_path / "pi") as pi:
        assert said(pi.prompt(replay)).startswith("DONE")

    kept = replayed(
        "user: first",
        "assistant: one",
        f"user: {LEFT_OUT}",  # Nothing tells which of the two was blocked.
        f"user: {LEFT_OUT}",
        "assistant: two",
        "user: hello",
    )
    assert texts(conversations(gateway)[-1]) == [("user", kept)]


def test_providers_own_error_leaves_the_prompt(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        assert pi.prompt("PROVIDER_REFUSE")["stopReason"] == "error"
        assert said(pi.prompt("hello")).startswith("DONE")

    assert texts(conversations(gateway)[-1]) == [("user", "PROVIDER_REFUSE"), ("user", "hello")]


def test_blocked_prompts_image_is_left_out(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        pi.prompt("first", IMAGE)
        pi.prompt("BLOCKME", IMAGE)
        pi.prompt("hello")

    assert texts(conversations(gateway)[-1]) == [
        ("user", "first"),
        ("user", "image"),
        ("assistant", "DONE []"),
        ("user", LEFT_OUT),
        ("user", "hello"),
    ]


def test_block_after_several_tool_calls_keeps_the_earlier_ones(gateway, connector, tmp_path):
    with PiSession(connector, tmp_path / "pi") as pi:
        (tmp_path / "pi" / "one.txt").write_text("USE_READ two.txt ", encoding="utf-8")
        (tmp_path / "pi" / "two.txt").write_text("BLOCKME", encoding="utf-8")
        assert said(pi.prompt("USE_READ one.txt")).endswith(TOOL_NOTE)
        assert said(pi.prompt("hello")).startswith("DONE")

    assert texts(conversations(gateway)[-1]) == [
        ("user", "USE_READ one.txt"),
        ("assistant", "tool_use"),
        ("user", "USE_READ two.txt "),
        ("assistant", "tool_use"),
        ("user", LEFT_OUT),
        ("user", "hello"),
    ]


def test_blocked_summary_stays_an_error(connector, tmp_path):
    """Also after a prompt that was stopped before it was sent: a note isn't a summary."""
    stop = tmp_path / "stop.js"
    stop.write_text(
        """export default (pi) => pi.on("context", ({ messages }, { abort }) => {
          if (JSON.stringify(messages.at(-1)).includes("STOP")) abort();
        });""",
        encoding="utf-8",
    )
    with PiSession(connector, tmp_path / "pi", "--extension", str(stop)) as pi:
        pi.prompt("first")
        pi.prompt("SAY BLOCK{+}ME")
        assert pi.prompt("STOP")["stopReason"] == "aborted"
        assert not pi.compact()["success"]
