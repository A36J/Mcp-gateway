"""The runner's own promise: an overdue turn leaves no process behind."""

import subprocess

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
        except psutil.Error:
            pass  # Gone, or another user's.
    return found


def test_overdue_turn_is_killed_with_its_tree(gateway, home):
    with pytest.raises(subprocess.TimeoutExpired):
        run_turn("HANG", gateway_url=gateway.url, key=KEY, home=home, timeout=30)

    assert gateway.requests, "the turn ended before Pi reached the model"
    assert processes_using(home) == []
