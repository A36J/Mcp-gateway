"""Try the gateway by hand, as ``docs/windows-checklist.md`` describes.

    python -m trial.by_hand gateway <program> [--anthropic]
    python -m trial.by_hand pi <folder>

``gateway`` runs the gateway on port 8080 with one person set up, prints their keys,
and then prints a line for every request it logs. ``pi`` opens Pi in a folder.
"""

from __future__ import annotations

import argparse
import getpass
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

import httpx

from trial.mock_gateway import MockGateway
from trial.real_gateway import RealGateway
from trial.runner import AGENT_DIR, environment, find_program, write_provider_config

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
        try:
            print_log(gateway, practice=not anthropic)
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


def print_log(gateway: RealGateway, practice: bool) -> None:
    printed = set()
    failing = False
    while True:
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
    key = os.environ.get("GATEWAY_KEY")
    if not key:
        sys.exit("Set GATEWAY_KEY to the key for Pi first.")
    folder.mkdir(parents=True, exist_ok=True)
    # The person's own home folder, as in the product. Only Omnigent's settings
    # and sessions are kept apart, from those of an Omnigent they already use.
    state = Path(tempfile.gettempdir()) / "gateway-trial-omnigent"
    (state / "config").mkdir(parents=True, exist_ok=True)
    write_provider_config(state / "config" / "config.yaml", GATEWAY_URL)
    env = environment(Path.home(), timeout=120) | {
        "OMNIGENT_CONFIG_HOME": str(state / "config"),
        "OMNIGENT_DATA_DIR": str(state / "data"),
        "GATEWAY_URL": GATEWAY_URL,
        "GATEWAY_TOKEN": key,
    }
    omnigent = find_program("omnigent", Path(sys.executable).parent)
    # After the session, stop what Omnigent keeps running in the background.
    try:
        subprocess.run([omnigent, "run", str(AGENT_DIR)], cwd=folder, env=env)
    finally:
        subprocess.run([omnigent, "stop"], cwd=folder, env=env)


if __name__ == "__main__":
    main()
