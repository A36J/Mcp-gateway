"""One Pi turn through Omnigent, against the stand-in gateway."""

import shutil
import threading
from pathlib import Path

import psutil
import yaml

from trial.runner import AGENT_DIR, run_turn
from trial.tests.conftest import KEY


def test_model_request_uses_person_key(gateway, home):
    result = run_turn("hello", gateway_url=gateway.url, key=KEY, home=home)

    assert result.exit_code == 0, result.output
    model_requests = [
        request
        for request in gateway.requests
        if request.method == "POST" and request.path.startswith("/anthropic/v1/messages")
    ]
    assert model_requests, result.output
    for request in model_requests:
        assert request.headers.get("authorization") == f"Bearer {KEY}"


def test_mcp_tool_call(gateway, home):
    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home)

    calls = [
        request
        for request in gateway.requests
        if request.path == "/mcp" and request.body.get("method") == "tools/call"
    ]
    assert len(calls) == 1, result.output
    assert calls[0].headers.get("authorization") == f"Bearer {KEY}"
    assert "ECHO-OK" in result.output


def shell_prompt(marker: Path) -> str:
    # Valid in bash and cmd alike.
    return f'USE_SHELL echo ran > "{marker.as_posix()}"'


def test_shell_rule_blocks(gateway, home, tmp_path):
    marker = tmp_path / "marker"

    result = run_turn(shell_prompt(marker), gateway_url=gateway.url, key=KEY, home=home)

    assert "SHELL-BLOCKED" in result.output
    assert not marker.exists()


def agent_without_shell_rule(tmp_path: Path) -> Path:
    agent = tmp_path / "agent"
    shutil.copytree(AGENT_DIR, agent)
    config = yaml.safe_load((agent / "config.yaml").read_text(encoding="utf-8"))
    del config["guardrails"]["policies"]["block_shell"]
    (agent / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    return agent


def test_shell_runs_without_rule(gateway, home, tmp_path):
    marker = tmp_path / "marker"
    agent = agent_without_shell_rule(tmp_path)

    result = run_turn(
        shell_prompt(marker), gateway_url=gateway.url, key=KEY, home=home, agent=agent
    )

    assert marker.exists(), result.output


def test_agent_never_holds_the_key(gateway, home, tmp_path, monkeypatch):
    # As in the shell of a person who has followed the checklist.
    monkeypatch.setenv("GATEWAY_KEY", KEY)
    printed = home / "environment.txt"
    agent = agent_without_shell_rule(tmp_path)

    with ProcessWatch(home) as watch:
        # "set" prints the environment in bash and cmd alike.
        result = run_turn(
            f'USE_SHELL set > "{printed.as_posix()}"',
            gateway_url=gateway.url,
            key=KEY,
            home=home,
            agent=agent,
        )

    assert result.exit_code == 0, result.output
    # Without these the checks for the key would prove nothing.
    assert "PATH=" in printed.read_text(encoding="utf-8", errors="replace").upper()
    assert any("gateway-pi" in seen or "cli.js" in seen for seen in watch.seen), watch.seen
    assert all(r.headers["authorization"] == f"Bearer {KEY}" for r in gateway.requests)

    assert not [seen for seen in watch.seen if KEY in seen]
    for path in home.rglob("*"):  # The printed environment, Omnigent's files and its logs.
        assert not path.is_file() or KEY.encode() not in path.read_bytes(), path


class ProcessWatch:
    """The arguments and environment of every process that has ``home`` as its home folder.

    That covers the turn's whole tree, also what has left it. ``run_turn`` itself holds
    the key, but in a process with another home folder.
    """

    def __init__(self, home: Path) -> None:
        self.seen: set[str] = set()
        self._home = str(home)
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def __enter__(self) -> "ProcessWatch":
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._done.set()
        self._thread.join()

    def _watch(self) -> None:
        while not self._done.wait(0.05):
            for process in psutil.process_iter():
                try:
                    environ = process.environ()
                    if environ.get("HOME") == self._home:
                        self.seen.add(f"{process.cmdline()} {environ}")
                except (psutil.Error, OSError):
                    pass  # Gone, or another user's.


def test_guardrail_refusal(gateway, home):
    result = run_turn("BLOCKME", gateway_url=gateway.url, key=KEY, home=home)

    # A normal answer to Omnigent, so that it keeps the note: see blocked-prompt.js.
    assert result.exit_code == 0, result.output
    assert "blocked by profile test" in result.output


def test_file_edit(gateway, home):
    notes = home / "notes.txt"  # The turn's workspace is the home folder.
    notes.write_text("before", encoding="utf-8")

    result = run_turn("USE_EDIT notes.txt", gateway_url=gateway.url, key=KEY, home=home)

    assert notes.read_text(encoding="utf-8") == "after", result.output


def test_only_model_requests_turn_off_the_gateways_own_tools(gateway, home):
    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home)

    assert "ECHO-OK" in result.output
    header = "x-bf-mcp-include-clients"
    model_requests = [r for r in gateway.requests if r.path.startswith("/anthropic/v1/messages")]
    mcp_requests = [r for r in gateway.requests if r.path == "/mcp"]
    assert len(model_requests) >= 2, result.output
    assert {request.headers.get(header) for request in model_requests} == {"none"}
    # There it would empty the tool list.
    assert mcp_requests, result.output
    assert not [request for request in mcp_requests if header in request.headers]
