"""The runner's own promise: an overdue turn leaves no process behind."""

import os
import subprocess
import sys

import psutil
import pytest

from trial.runner import run_turn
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

    with pytest.raises(subprocess.TimeoutExpired):
        run_turn("HANG", gateway_url=gateway.url, key=KEY, home=home, timeout=60)

    assert any(
        request.method == "POST" and request.path.startswith("/anthropic/v1/messages")
        for request in gateway.requests
    ), "the turn ended before Pi reached the model"
    assert processes_using(home) == []
