"""What ``by_hand`` does around the gateway and Pi. Needs neither program."""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import httpx
import psutil
import pytest
from omnigent.host import local_server

from trial import by_hand, clean_up
from trial.runner import REPO
from trial.tests.conftest import KEY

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
    def go_offline(self):
        print("offline", flush=True)
    def go_online(self):
        print("online", flush=True)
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


@pytest.mark.skipif(os.name == "nt", reason="Windows can't send these signals")
def test_enter_takes_the_gateway_offline_and_back(tmp_path):
    process = subprocess.Popen(
        [sys.executable, "-c", GATEWAY_WITH_KEY],
        env=os.environ | {"TMPDIR": str(tmp_path)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    with process:
        try:
            for shown in ("offline", "online", "offline"):
                process.stdin.write("\n")
                process.stdin.flush()
                wait_for_line(process, shown)
                wait_for_text(process, "OFFLINE" if shown == "offline" else "running again")
            # Ctrl+C while it is offline, with a thread still waiting for Enter.
            process.send_signal(signal.SIGINT)
            wait_for_line(process, "stopping")
            assert process.wait(timeout=20) == 0
        finally:
            process.kill()

    assert list(tmp_path.iterdir()) == []


def wait_for_text(process, text):
    assert any(text in line for line in process.stdout), f"ended without printing {text!r}"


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
        by_hand.print_log(Gateway(), practice=True, enter=threading.Event())

    failure, request = capsys.readouterr().out.splitlines()
    assert "too slow" in failure
    assert request.endswith("success, practice model")


# ``run_pi`` with Python in place of Omnigent: ``omnigent run`` runs the file "run" in the
# person's folder, and ``omnigent stop`` the file "stop".
PI = """
import sys
from pathlib import Path
from trial import by_hand

by_hand.GATEWAY_URL = sys.argv[1]
by_hand.find_program = lambda name, folder: sys.executable
by_hand.run_pi(Path(sys.argv[2]))
"""
# It leaves a program in the background, and stopping doesn't end that.
OMNIGENT_RUN = """
import json, os, subprocess, sys, time, urllib.request
from pathlib import Path

request = urllib.request.Request(
    os.environ["GATEWAY_URL"] + "/health",
    headers={"Authorization": "Bearer " + os.environ["GATEWAY_TOKEN"]},
)
with urllib.request.urlopen(request) as answer:
    status = answer.status
apart = {"creationflags": 0x200} if os.name == "nt" else {"start_new_session": True}
left = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"], **apart)
config = Path(os.environ["OMNIGENT_CONFIG_HOME"], "config.yaml").read_text()
seen = {"env": dict(os.environ), "config": config, "status": status}
seen["pids"] = [os.getpid(), left.pid]
logs = Path(os.environ["OMNIGENT_DATA_DIR"], "logs", "server")
logs.mkdir(parents=True)
(logs / "server.log").write_text("what went wrong")
(logs.parent.parent / "chat.db").touch()
Path("seen.tmp").write_text(json.dumps(seen))
os.replace("seen.tmp", "seen.json")
while not Path("quit").exists():
    time.sleep(0.05)
sys.exit(Path("quit").read_text() or 0)
"""


class OpenPi:
    def __init__(self, gateway, folder, name="work"):
        self.folder = folder / name
        self.folder.mkdir()
        (self.folder / "run").write_text(OMNIGENT_RUN)
        (self.folder / "stop").write_text("print('omnigent stop')")
        temporary = folder / "temporary"  # All sessions of a person have the same one.
        temporary.mkdir(exist_ok=True)
        self.sessions = temporary / "gateway-trial-omnigent"
        names = ("TMPDIR", "TEMP", "TMP")
        self.process = subprocess.Popen(
            [sys.executable, "-c", PI, gateway.url, str(self.folder)],
            cwd=REPO,
            env=os.environ | dict.fromkeys(names, str(temporary)) | {"GATEWAY_KEY": KEY},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        seen = self.folder / "seen.json"
        wait_until(lambda: seen.exists() or self.process.poll() is not None)
        assert seen.exists(), self.process.communicate()[0]
        self.seen = json.loads(seen.read_text())
        self.started = [psutil.Process(pid) for pid in self.seen["pids"]]
        # The helper too.
        self.started += psutil.Process(self.process.pid).children(recursive=True)

    def quit(self, error=""):
        # Renamed, so that it is never seen half written.
        (self.folder / "quit.tmp").write_text(error)
        os.replace(self.folder / "quit.tmp", self.folder / "quit")

    def only_logs_are_left(self):
        """Whether only the logs of its one session are left. Its settings and chats aren't."""
        [session] = self.sessions.iterdir()
        files = [path for path in session.rglob("*") if path.is_file()]
        return files == [session / "data" / "logs" / "server" / "server.log"]

    def nothing_is_left(self):
        return not any(map(is_alive, self.started))

    def is_working(self):
        """Whether all its programs run, and its connector still reaches the gateway."""
        env = self.seen["env"]
        headers = {"Authorization": f"Bearer {env['GATEWAY_TOKEN']}"}
        answer = httpx.get(f"{env['GATEWAY_URL']}/health", headers=headers, trust_env=False)
        return answer.status_code == 200 and all(map(is_alive, self.started))

    def clean_up(self):
        for process in self.started:
            if is_alive(process):
                process.kill()
        self.process.kill()
        self.process.communicate()


def is_alive(process):
    try:
        return process.status() != psutil.STATUS_ZOMBIE  # That one has ended.
    except psutil.NoSuchProcess:
        return False


def wait_until(condition, seconds=30):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "it didn't happen in time"
        time.sleep(0.05)


@pytest.fixture
def pi(gateway, tmp_path):
    opened = OpenPi(gateway, tmp_path)
    try:
        yield opened
    finally:
        opened.clean_up()


@pytest.fixture
def second_pi(pi, gateway, tmp_path):
    opened = OpenPi(gateway, tmp_path, "second")
    try:
        yield opened
    finally:
        opened.clean_up()


def test_pi_gets_the_connector_and_not_the_key(pi, gateway):
    pi.quit()
    output, _ = pi.process.communicate(timeout=30)

    assert pi.process.returncode == 0, output
    assert pi.seen["status"] == 200
    assert gateway.requests[-1].headers["authorization"] == f"Bearer {KEY}"
    assert KEY not in json.dumps(pi.seen)
    assert pi.seen["env"]["GATEWAY_URL"] != gateway.url
    assert f"{pi.seen['env']['GATEWAY_URL']}/anthropic" in pi.seen["config"]
    assert KEY not in output
    assert "Warning" not in output
    # At once: the person looks for what is left right after leaving.
    assert pi.nothing_is_left()
    assert list(pi.sessions.iterdir()) == []


def test_killing_the_program_leaves_nothing_running(pi):
    # On Windows, closing the window ends it like this.
    pi.process.kill()

    wait_until(pi.nothing_is_left)
    assert pi.only_logs_are_left()


def test_an_error_keeps_the_logs_and_says_where(pi):
    pi.quit(error="Omnigent crashed")
    output, _ = pi.process.communicate(timeout=30)

    assert "Omnigent crashed" in output
    [session] = pi.sessions.iterdir()
    assert str(session / "data" / "logs") in output
    assert pi.only_logs_are_left()
    assert KEY not in output
    assert pi.nothing_is_left()


def test_clean_up_tries_again_while_a_file_is_in_use(tmp_path, monkeypatch):
    session = tmp_path / "session"
    (session / "data").mkdir(parents=True)
    delete = clean_up.shutil.rmtree
    attempts = []

    def in_use_at_first(folder, **options):
        attempts.append(folder)
        if len(attempts) > 2:
            delete(folder, **options)

    monkeypatch.setattr(clean_up.shutil, "rmtree", in_use_at_first)
    clean_up.delete(session, keep_logs=False)

    assert not session.exists()


def test_clean_up_gives_up_on_a_file_that_stays_in_use(tmp_path, monkeypatch):
    monkeypatch.setattr(clean_up.shutil, "rmtree", lambda folder, **options: None)
    monkeypatch.setattr(clean_up, "SECONDS", 0.5)

    clean_up.delete(tmp_path, keep_logs=False)

    assert tmp_path.exists()


@pytest.fixture
def omnigent_port(monkeypatch):
    """A port that something listens on, in place of Omnigent's own."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        monkeypatch.setattr(local_server, "_DEFAULT_LOCAL_PORT", port)
        yield server


def test_windows_refuses_a_second_omnigent(omnigent_port, tmp_path, monkeypatch):
    monkeypatch.setattr(by_hand, "WINDOWS", True)
    monkeypatch.setenv("GATEWAY_KEY", KEY)

    with pytest.raises(SystemExit, match="^Close the other Pi or Omnigent window first, then try"):
        by_hand.run_pi(tmp_path / "work")

    assert not (tmp_path / "work").exists()  # It ended before it did anything.

    omnigent_port.close()
    by_hand.refuse_a_second_omnigent()  # The other one was closed.


def test_other_systems_allow_a_second_omnigent(omnigent_port, monkeypatch):
    monkeypatch.setattr(by_hand, "WINDOWS", False)

    by_hand.refuse_a_second_omnigent()


@pytest.mark.parametrize("closed", ["first", "second"])
def test_closing_one_session_leaves_the_other_working(pi, second_pi, closed):
    assert pi.is_working()  # Opening the second one didn't end it.
    leaving, staying = (pi, second_pi) if closed == "first" else (second_pi, pi)

    leaving.quit()
    output, _ = leaving.process.communicate(timeout=30)

    assert leaving.process.returncode == 0, output
    assert leaving.nothing_is_left()
    assert staying.is_working()
    [folder] = staying.sessions.iterdir()
    assert staying.seen["env"]["OMNIGENT_DATA_DIR"] == str(folder / "data")
    assert (folder / "config" / "config.yaml").exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows can't send these signals")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_a_signal_leaves_nothing_running(pi, name):
    pi.process.send_signal(getattr(signal, name))
    output, _ = pi.process.communicate(timeout=30)

    assert pi.process.returncode == 0, output
    assert "omnigent stop" in output
    assert "Traceback" not in output
    assert pi.nothing_is_left()


def test_error_leaves_nothing_running(gateway, tmp_path, monkeypatch):
    left = []

    def run(command, env, **kwargs):
        program = [sys.executable, "-c", "import time; time.sleep(300)"]
        left.append(subprocess.Popen(program, env=env))
        raise OSError("Omnigent can't be run")

    monkeypatch.setattr(by_hand.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(by_hand, "exit_on_signals", lambda: None)
    monkeypatch.setattr(by_hand.subprocess, "run", run)
    monkeypatch.setenv("GATEWAY_KEY", KEY)

    with pytest.raises(OSError, match="can't be run"):
        by_hand.run_pi(tmp_path / "work")

    assert left
    assert all(process.wait(timeout=10) is not None for process in left)


def test_connectors_warnings_are_shown_at_the_end(capsys):
    with by_hand.warnings_at_the_end():
        by_hand.logging.getLogger("connector.keys").warning("The key couldn't be %s", "saved")
        by_hand.logging.getLogger("uvicorn.error").error("An answer was cut off")
        try:
            raise ValueError
        except ValueError:
            by_hand.logging.getLogger("uvicorn.error").exception("It crashed\n")
        assert capsys.readouterr().err == ""

    assert capsys.readouterr().err.splitlines() == [
        "Warning from the connector: The key couldn't be saved",
        "Warning from the connector: It crashed",
    ]
