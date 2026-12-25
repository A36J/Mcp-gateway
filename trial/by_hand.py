"""Try the gateway by hand, as ``docs/windows-checklist.md`` describes.

    python -m trial.by_hand gateway <program> [--anthropic]
    python -m trial.by_hand pi <folder>

``gateway`` runs the gateway on port 8080 with one person set up, prints their keys,
and then prints a line for every request it logs. Enter stops it and starts it again.
``pi`` opens Pi in a folder. A connector holds the key, so Pi never gets it.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import logging
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import httpx

from connector.server import Connector, FixedKey
from trial.mock_gateway import MockGateway
from trial.real_gateway import RealGateway
from trial.runner import (
    AGENT_DIR,
    REPO,
    environment,
    find_program,
    stop_session,
    write_provider_config,
)

PORT = 8080
GATEWAY_URL = f"http://localhost:{PORT}"


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m trial.by_hand")
    commands = parser.add_subparsers(dest="command", required=True)
    gateway = commands.add_parser("gateway", help="run the gateway")
    gateway.add_argument("program", type=Path, help="the gateway program")
    gateway.add_argument(
        "--anthropic", action="store_true", help="real answers instead of practice ones"
    )
    pi = commands.add_parser("pi", help="open Pi in a folder")
    pi.add_argument("folder", type=Path)
    arguments = parser.parse_args()
    if arguments.command == "gateway":
        run_gateway(arguments.program.expanduser(), arguments.anthropic)
    else:
        run_pi(arguments.folder.expanduser())


def run_gateway(program: Path, anthropic: bool) -> None:
    provider_key = "sk-practice"
    if anthropic:
        print("Anthropic API key for Pi (paid). Press Enter for none: Claude Code needs none.")
        provider_key = getpass.getpass("Key: ").strip()
    # The folder, with the provider key in the gateway's database, goes away at the end,
    # also when the window is closed.
    exit_on_signals()
    with (
        tempfile.TemporaryDirectory(prefix="gateway-") as data,
        MockGateway() as mock,
        RealGateway(program, Path(data), mock, PORT, anthropic, provider_key) as gateway,
    ):
        print(f"The gateway is running at {GATEWAY_URL}")
        print(f"Key for Pi:          {gateway.key}")
        print(f"Key for Claude Code: {gateway.create_key('subscription')}")
        print("Each request appears below about 5 seconds after it ends. Ctrl+C stops the gateway.")
        print("Enter takes it offline for a while, to see what Pi does then.")
        try:
            print_log(gateway, practice=not anthropic, enter=enter_pressed())
        except KeyboardInterrupt:
            print("\nStopping the gateway.")


def exit_on_signals() -> None:
    """Make a closed window or a plain ``kill`` a normal exit, so that ``with`` cleans up."""
    # Windows has no SIGHUP.
    signals = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP") if hasattr(signal, name)]

    def leave(*_: object) -> None:
        # A closed window can send more than one; the next must not stop the clean-up.
        for number in signals:
            signal.signal(number, signal.SIG_IGN)
        sys.exit()

    for number in signals:
        signal.signal(number, leave)


def enter_pressed() -> threading.Event:
    """An event that is set each time the person presses Enter."""
    pressed = threading.Event()

    def read() -> None:
        # Not sys.stdin: Python can't end cleanly while a thread waits for that.
        while os.read(0, 1024):
            pressed.set()

    threading.Thread(target=read, name="Enter key", daemon=True).start()
    return pressed


def stay_offline(gateway: RealGateway, enter: threading.Event) -> None:
    """Take the gateway offline until Enter is pressed."""
    print("Stopping the gateway for a while.", flush=True)
    gateway.go_offline()
    enter.clear()  # Also what was pressed until now, for example twice.
    print("The gateway is OFFLINE. Its keys stay valid. Enter starts it again.", flush=True)
    while not enter.wait(1):  # Without a limit, Ctrl+C would do nothing on Windows.
        pass
    gateway.go_online()
    enter.clear()
    print("The gateway is running again.", flush=True)


def print_log(gateway: RealGateway, practice: bool, enter: threading.Event) -> None:
    printed = set()
    failing = False
    while True:
        if enter.is_set():
            stay_offline(gateway, enter)
        try:
            entries = gateway.log_entries()
        except (httpx.HTTPError, RuntimeError) as error:
            if not failing:  # One line, not one every 2 seconds.
                print(f"The gateway's log can't be read, still trying: {error}", flush=True)
            failing = True
        else:
            failing = False
            for entry in entries:
                if entry["id"] not in printed and entry["status"] != "processing":
                    printed.add(entry["id"])
                    print(describe(entry, practice), flush=True)
        time.sleep(2)


def describe(entry: dict, practice: bool = False) -> str:
    """One line: time, person, app, what was asked for, how it ended and who paid."""
    at = datetime.fromisoformat(entry["timestamp"]).astimezone().strftime("%H:%M:%S")
    who = entry.get("user_email") or "unknown person"
    if "tool_name" in entry:
        return f"{at}  {who}  tool {entry['tool_name']}  {entry['status']}"
    checks = (entry.get("guardrail_debug") or {}).get("interventions") or []
    if any(check["phase"] == "input" for check in checks):
        end = "BLOCKED before it reached the provider"
    elif entry["status"] != "success":
        error = (entry.get("error_details") or {}).get("error") or {}
        end = f"{entry['status']}: {error.get('message', 'the app shows the reason')}"
    elif practice:
        end = "success, practice model"
    elif entry["selected_key_name"]:
        end = "success, paid with the gateway's provider key"
    else:
        end = "success, paid with the person's own login"
    return f"{at}  {who}  {entry.get('app') or 'other app'}  {entry['model']}  {end}"


def run_pi(folder: Path) -> None:
    # Taken out, so that no program started from here gets it.
    key = os.environ.pop("GATEWAY_KEY", None)
    if not key:
        sys.exit("Set GATEWAY_KEY to the key for Pi first.")
    folder.mkdir(parents=True, exist_ok=True)
    # The person's own home folder, as in the product. Only Omnigent's settings
    # and sessions are kept apart, from those of an Omnigent they already use.
    state = Path(tempfile.gettempdir()) / "gateway-trial-omnigent"
    (state / "config").mkdir(parents=True, exist_ok=True)
    data = str(state / "data")
    omnigent = find_program("omnigent", Path(sys.executable).parent)
    exit_on_signals()
    with (
        warnings_at_the_end(),
        nothing_left_running(data),
        Connector(GATEWAY_URL, FixedKey(key)) as connector,
    ):
        write_provider_config(state / "config" / "config.yaml", connector.url)
        env = environment(Path.home(), timeout=120) | {
            "OMNIGENT_CONFIG_HOME": str(state / "config"),
            "OMNIGENT_DATA_DIR": data,
            "GATEWAY_URL": connector.url,
            "GATEWAY_TOKEN": connector.token,
        }
        # After the session, stop what Omnigent keeps running in the background.
        try:
            subprocess.run([omnigent, "run", str(AGENT_DIR)], cwd=folder, env=env)
        except KeyboardInterrupt:
            pass
        finally:
            subprocess.run([omnigent, "stop"], cwd=folder, env=env)


@contextlib.contextmanager
def nothing_left_running(data: str) -> Iterator[None]:
    """Stop what still runs with this Omnigent data folder, however this program ends."""
    # An older background server would go on with the address and token of its own connector.
    stop_session(data)
    # A closed window must not end this helper too: Windows gives it a console of its own.
    apart = (
        {"creationflags": subprocess.CREATE_NO_WINDOW}
        if os.name == "nt"
        else {"start_new_session": True}
    )
    helper = subprocess.Popen(
        [sys.executable, "-m", "trial.clean_up", data],
        cwd=REPO,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **apart,
    )
    with helper:  # Its end closes the helper's input and waits for it.
        try:
            yield
        finally:
            stop_session(data)


@contextlib.contextmanager
def warnings_at_the_end() -> Iterator[None]:
    """Print what the connector warned about once Pi has closed: Pi draws over the screen."""
    records: list[logging.LogRecord] = []
    handler = logging.Handler(logging.WARNING)
    handler.emit = records.append
    logging.getLogger().addHandler(handler)
    try:
        yield
    finally:
        logging.getLogger().removeHandler(handler)
        for record in records:
            # The web server also reports each answer that the gateway cut off, which is
            # normal when it goes offline. Of its reports, only a crash matters.
            if not record.name.startswith("connector") and not record.exc_info:
                continue
            print(f"Warning from the connector: {record.getMessage().strip()}", file=sys.stderr)


if __name__ == "__main__":
    main()
