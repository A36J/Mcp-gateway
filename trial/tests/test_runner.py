"""The runner's own promises: an overdue turn leaves no process, and a failed one leaves a trace."""

import os
import subprocess
import sys

import psutil
import pytest

from trial.runner import FILES_SHOWN, TAIL_BYTES, diagnostics, run_turn
from trial.tests.conftest import KEY


def processes_using(home):
    """Processes started with ``home`` as their home folder, however reparented."""
    found = []
    for process in psutil.process_iter():
        try:
            if process.environ().get("HOME") == str(home):
                found.append(process.cmdline())
        except (psutil.Error, OSError):
            pass  # Gone, or another user's.
    return found


def test_overdue_turn_is_killed_with_its_tree(gateway, home):
    # The check below proves nothing unless it can see a process that is there.
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        env={**os.environ, "HOME": str(home)},
    )
    try:
        assert processes_using(home), "cannot read process environments"
    finally:
        child.kill()
        child.wait()

    with pytest.raises(subprocess.TimeoutExpired) as overdue:
        run_turn("HANG", gateway_url=gateway.url, key=KEY, home=home, timeout=60)

    assert any(
        request.method == "POST" and request.path.startswith("/anthropic/v1/messages")
        for request in gateway.requests
    ), "the turn ended before Pi reached the model"
    assert processes_using(home) == []
    # pytest prints an exception's notes, so a failed CI run shows them.
    [note] = overdue.value.__notes__
    assert "output.txt" in note
    assert "pi gateway routing" in note  # From Omnigent's runner log.


def test_failed_turn_prints_its_logs(gateway, home, tmp_path, capsys):
    result = run_turn(
        "hello", gateway_url=gateway.url, key=KEY, home=home, agent=tmp_path / "no-agent"
    )

    assert result.exit_code != 0
    printed = capsys.readouterr().out
    assert "output.txt" in printed
    assert "Agent path not found" in printed


def test_diagnostics_are_bounded(tmp_path):
    logs = tmp_path / "data" / "logs"
    logs.mkdir(parents=True)
    (tmp_path / "output.txt").write_text("the output", encoding="utf-8")
    for number in range(FILES_SHOWN + 5):
        text = "old " + "é" * TAIL_BYTES + f" end of log {number}"
        (logs / f"{number}.log").write_text(text, encoding="utf-8")

    text = diagnostics(tmp_path)

    assert "the output" in text
    assert "end of log" in text
    assert "old" not in text
    assert text.count("end of log") == FILES_SHOWN
    assert len(text) < (FILES_SHOWN + 1) * (TAIL_BYTES + 200)
