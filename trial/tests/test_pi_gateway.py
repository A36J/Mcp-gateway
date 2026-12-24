"""One Pi turn through Omnigent, against the stand-in gateway."""

import shutil
from pathlib import Path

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


def test_shell_runs_without_rule(gateway, home, tmp_path):
    marker = tmp_path / "marker"
    agent = tmp_path / "agent"
    shutil.copytree(AGENT_DIR, agent)
    config = yaml.safe_load((agent / "config.yaml").read_text(encoding="utf-8"))
    del config["guardrails"]["policies"]["block_shell"]
    (agent / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")

    result = run_turn(
        shell_prompt(marker), gateway_url=gateway.url, key=KEY, home=home, agent=agent
    )

    assert marker.exists(), result.output


def test_guardrail_refusal(gateway, home):
    result = run_turn("BLOCKME", gateway_url=gateway.url, key=KEY, home=home)

    assert result.exit_code != 0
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
