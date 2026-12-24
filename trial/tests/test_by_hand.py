"""What ``by_hand`` does around the gateway. Needs no gateway program."""

import os
import signal
import subprocess
import sys

import httpx
import pytest

from trial import by_hand

# run_gateway with a stand-in that keeps the provider key on disk, as the gateway does,
# and whose clean-up takes long enough for a second signal to arrive during it.
GATEWAY_WITH_KEY = """
import time
from pathlib import Path
from trial import by_hand

class Gateway:
    key = "key"
    def __init__(self, program, data, *rest):
        (data / "config.db").write_text("sk-secret")
    def __enter__(self):
        return self
    def __exit__(self, *exc_info):
        print("stopping", flush=True)
        time.sleep(1)
    def create_key(self, kind):
        return "key"
    def log_entries(self):
        print("running", flush=True)
        return []

by_hand.RealGateway = Gateway
by_hand.run_gateway(Path("unused"), anthropic=False)
"""


@pytest.mark.skipif(os.name == "nt", reason="Windows can't send these signals")
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
def test_signal_removes_the_provider_key(name, tmp_path):
    process = subprocess.Popen(
        [sys.executable, "-c", GATEWAY_WITH_KEY],
        env=os.environ | {"TMPDIR": str(tmp_path)},
        stdout=subprocess.PIPE,
        text=True,
    )
    with process:
        try:
            wait_for_line(process, "running")
            assert list(tmp_path.glob("gateway-*/config.db"))
            process.send_signal(getattr(signal, name))
            wait_for_line(process, "stopping")
            # A closing terminal sends SIGHUP itself, and its shell sends another.
            process.send_signal(signal.SIGHUP)
            assert process.wait(timeout=20) == 0
        finally:
            process.kill()

    assert list(tmp_path.iterdir()) == []


def wait_for_line(process, text):
    for line in process.stdout:
        if line.strip() == text:
            return
    raise AssertionError(f"ended without printing {text!r}")


def test_failed_log_request_does_not_end_the_session(monkeypatch, capsys):
    entry = {
        "id": "1",
        "timestamp": "2026-12-24T12:00:00Z",
        "status": "success",
        "model": "m",
        "selected_key_name": "provider key",
    }
    answers = [httpx.ReadTimeout("too slow"), RuntimeError("GET /api/logs: 500"), [entry]]

    class Gateway:
        def log_entries(self):
            if not answers:
                raise KeyboardInterrupt
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

    monkeypatch.setattr(by_hand.time, "sleep", lambda seconds: None)
    with pytest.raises(KeyboardInterrupt):
        by_hand.print_log(Gateway(), practice=True)

    failure, request = capsys.readouterr().out.splitlines()
    assert "too slow" in failure
    assert request.endswith("success, practice model")
