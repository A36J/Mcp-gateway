"""The likely failures: odd home folders, an unreachable or refusing gateway, a bad tool."""

import json
import os
import socket
from pathlib import Path

import pytest

from trial.mock_gateway import MockGateway
from trial.runner import REPO, run_turn
from trial.tests.conftest import KEY


def model_requests(gateway):
    return [
        request
        for request in gateway.requests
        if request.method == "POST" and request.path.startswith("/anthropic/v1/messages")
    ]


def test_home_with_space_and_accent(gateway, tmp_path):
    home = tmp_path / "Zoë Test"
    # As on Windows, the temp folder is inside the home folder, so Pi's own
    # configuration gets the awkward path too.
    temp = home / "AppData" / "Local" / "Temp"
    temp.mkdir(parents=True)
    env = {name: str(temp) for name in ("TMPDIR", "TMP", "TEMP")}

    result = run_turn("hello", gateway_url=gateway.url, key=KEY, home=home, env=env)

    assert result.exit_code == 0, result.output
    assert model_requests(gateway), result.output


def test_gateway_offline(home):
    # Bound but never listening: the port refuses, and nothing else can take it.
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{unused.getsockname()[1]}"

        # Killed at the limit under test: waiting longer would only cost CI minutes.
        result = run_turn("hello", gateway_url=f"http://{address}", key=KEY, home=home, timeout=60)

    assert result.exit_code != 0, result.output
    assert result.seconds < 60, result.output
    assert f"Can't reach the gateway at {address}" in result.output


def test_proxy_settings_do_not_catch_the_local_address(gateway, home, monkeypatch):
    # The way to the gateway starts at a local address, which no proxy can reach.
    for name in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)

    result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home)

    assert result.exit_code == 0, result.output
    assert "ECHO-OK" in result.output


def test_refused_key_has_no_fallback(home):
    with MockGateway(refuse_key=True) as gateway:
        result = run_turn(
            "hello",
            gateway_url=gateway.url,
            key=KEY,
            home=home,
            env={"ANTHROPIC_API_KEY": "sk-other"},
        )

    assert result.exit_code != 0, result.output
    assert "key refused by gateway" in result.output
    assert model_requests(gateway), result.output
    for request in gateway.requests:
        assert not any("sk-other" in value for value in request.headers.values()), request


def test_mcp_error_keeps_session(home):
    with MockGateway(tool_error=True) as gateway:
        result = run_turn("USE_ECHO", gateway_url=gateway.url, key=KEY, home=home)

    assert result.exit_code == 0, result.output
    requests = model_requests(gateway)
    assert len(requests) >= 2, result.output
    assert "ECHO-FAILED" in json.dumps(requests[1].body["messages"][-1])


def path_without_shells() -> str:
    """This ``PATH`` as on a Windows computer without Git Bash.

    Pi also finds Git Bash through ``git.exe``, so those folders go too. Folders
    under ``SystemRoot`` stay: the turn needs ``cmd.exe`` and ``where.exe``, and
    System32's ``bash.exe`` (the WSL launcher) is on such a computer anyway.
    """
    system_root = Path(os.environ["SystemRoot"])
    programs = ("sh.exe", "bash.exe", "git.exe")
    kept = [
        folder
        for folder in os.environ["PATH"].split(os.pathsep)
        if folder
        and (
            Path(folder).is_relative_to(system_root)
            or not any((Path(folder) / program).exists() for program in programs)
        )
    ]
    return os.pathsep.join([str(REPO / "node_modules" / ".bin"), *kept])


@pytest.mark.skipif(os.name != "nt", reason="Only Windows lacks sh")
def test_without_sh_on_path(gateway, home, tmp_path):
    # Pi also looks for Git Bash under these two folders.
    nowhere = str(tmp_path / "no-programs")
    env = {"PATH": path_without_shells(), "PROGRAMFILES": nowhere, "PROGRAMFILES(X86)": nowhere}

    result = run_turn("hello", gateway_url=gateway.url, key=KEY, home=home, env=env)

    assert result.exit_code == 0, result.output
    assert model_requests(gateway), result.output
