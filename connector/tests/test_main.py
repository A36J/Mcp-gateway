"""The connector as a program, talked to as the desktop app does."""

import json
import os
import queue
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from connector.tests.test_keys import TOKEN, KeyGateway
from connector.tests.test_server import unused_port

REPO = Path(__file__).parents[2]
# As ``python -m connector``, but the "credential store" is a file the test can read.
PROGRAM = """
import json, sys
from pathlib import Path
from connector.__main__ import main

class FileStore:
    path = Path(sys.argv[1])
    def load(self, name):
        return json.loads(self.path.read_text()) if self.path.exists() else None
    def save(self, name, record):
        self.path.write_text(json.dumps(record))
    def delete(self, name):
        self.path.unlink(missing_ok=True)

sys.exit(main(FileStore()))
"""


class App:
    """The desktop app's side of the conversation."""

    def __init__(self, process):
        self.process = process
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, **message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def event(self, name):
        line = self.lines.get(timeout=20)
        assert line, self.process.stderr.read()
        message = json.loads(line)
        assert message.pop("event") == name, message
        return message

    def give_token(self, token=TOKEN):
        self.send(id=self.event("identity_token")["id"], token=token)


@contextmanager
def started(tmp_path, url, **options):
    env = os.environ | {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    process = subprocess.Popen(
        [sys.executable, "-c", PROGRAM, str(tmp_path / "store.json")],
        cwd=REPO,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    app = App(process)
    try:
        app.send(gateway_url=url, person="https://login.test alice", name="Laptop", **options)
        yield app
    finally:
        process.kill()
        process.wait()
        for pipe in (process.stdin, process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass  # The program has gone and input was left.


@pytest.fixture
def gateway():
    with KeyGateway() as fake:
        # The program has the real clock.
        fake.expires_at = fake.expires_at.replace(year=2099)
        yield fake


def ask(ready, path="/anthropic/v1/models"):
    headers = {"Authorization": f"Bearer {ready['token']}"}
    return httpx.get(ready["url"] + path, headers=headers, trust_env=False, timeout=20)


def end(app):
    """Close standard input. Returns the exit code and standard error."""
    app.process.stdin.close()
    code = app.process.wait(timeout=5)
    return code, app.process.stderr.read().decode()


def test_forwards_with_the_apps_identity_token(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        ready = app.event("ready")
        app.send(command="check")
        app.give_token()
        assert app.event("checked") == {"message": None, "offline": False}

        assert ask(ready).status_code == 200

        assert gateway.used() == ["sk-bf-1"]
        code, errors = end(app)
    assert code == 0
    for secret in (TOKEN, "sk-bf-1", ready["token"]):
        assert secret not in errors


def test_restart_with_the_same_address(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        first = app.event("ready")
        app.send(command="check")
        app.give_token()
        app.event("checked")
        end(app)
    port = int(first["url"].rsplit(":", 1)[1])

    with started(tmp_path, gateway.url, port=port, token=first["token"]) as app:
        assert app.event("ready") == first
        assert ask(first).status_code == 200


def test_check_gives_the_gateways_reason(gateway, tmp_path):
    gateway.problem = (403, "no_access_profile")
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.give_token()

        checked = app.event("checked")
        assert "no access profile" in checked["message"]
        assert checked["offline"] is False


def test_check_with_the_gateway_offline(tmp_path):
    with started(tmp_path, f"http://127.0.0.1:{unused_port()}") as app:
        app.event("ready")
        app.send(command="check")
        while (message := json.loads(app.lines.get(timeout=20)))["event"] == "identity_token":
            app.send(id=message["id"], token=TOKEN)  # Once for each try.

        assert "Can't reach the gateway" in message["message"]
        assert message["offline"] is True


def test_ended_sign_in(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.send(id=app.event("identity_token")["id"], sign_in_needed=True)

        assert app.event("checked")["message"] == "Your sign-in has ended. Sign in again."


def test_sign_in_service_offline(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        while (message := json.loads(app.lines.get(timeout=20)))["event"] == "identity_token":
            app.send(id=message["id"], unreachable=True)  # Once for each try.

        assert "Can't reach the sign-in service" in message["message"]
        assert message["offline"] is True


def test_app_without_an_identity_token_for_now(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.send(id=app.event("identity_token")["id"])

        assert app.event("checked")["message"]
        app.send(command="check")  # And it can be tried again.
        app.give_token()
        assert app.event("checked") == {"message": None, "offline": False}


def test_sign_out_deletes_the_key_and_ends(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.give_token()
        app.event("checked")

        app.send(command="sign_out")
        app.give_token()

        assert app.event("signed_out") == {"warning": None}
        assert app.process.wait(timeout=5) == 0
    assert gateway.keys == {}
    assert not (tmp_path / "store.json").exists()


def test_sign_out_warns_about_a_key_that_is_left(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.give_token()
        app.event("checked")

        app.send(command="sign_out")
        app.send(id=app.event("identity_token")["id"], sign_in_needed=True)

        assert "may still work" in app.event("signed_out")["warning"]


def test_ends_with_the_app_while_a_question_is_open(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.send(command="check")
        app.event("identity_token")

        assert end(app)[0] == 0


def test_taken_port(gateway, tmp_path):
    taken = int(gateway.url.rsplit(":", 1)[1])
    with started(tmp_path, gateway.url, port=taken) as app:
        assert app.event("failed")["message"]
        assert app.process.wait(timeout=5) == 1


def test_unknown_input_is_ignored(gateway, tmp_path):
    with started(tmp_path, gateway.url) as app:
        app.event("ready")
        app.process.stdin.write(b"not json\n[]\n")
        app.send(command="unknown")
        app.send(id=99, token="late")
        app.send(command="check")
        app.give_token()

        assert app.event("checked") == {"message": None, "offline": False}
