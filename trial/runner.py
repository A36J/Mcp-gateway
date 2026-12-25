"""Run one prompt through stock Omnigent and Pi, pointed only at a given gateway."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import warnings
from dataclasses import dataclass
from pathlib import Path

import psutil
import yaml

from connector.server import Connector, FixedKey, KeySource

REPO = Path(__file__).resolve().parent.parent
AGENT_DIR = REPO / "trial" / "agent"
PI_ENTRY = REPO / "node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js"
MODEL = "claude-sonnet-4-6"
# Limits of diagnostics(): the newest log files, and the end of each.
FILES_SHOWN = 8
TAIL_BYTES = 8000


@dataclass
class TurnResult:
    exit_code: int
    output: str  # stdout and stderr together
    seconds: float


def run_turn(
    prompt: str,
    *,
    gateway_url: str,
    key: str | KeySource,
    home: Path,
    env: dict[str, str] | None = None,
    timeout: float = 120,
    agent: Path = AGENT_DIR,
    session: Path | None = None,
) -> TurnResult:
    """Run ``omnigent run <agent> -p <prompt>`` with ``home`` as the home folder.

    Turns given the same ``session`` folder are one conversation. Omnigent and Pi
    still start anew for each, as after a restart. The first turn creates the folder.

    Omnigent gets the address and token of a ``Connector``, never ``key`` itself.
    ``env`` entries are applied last. A turn over ``timeout`` seconds is killed
    with its whole process tree and raises ``subprocess.TimeoutExpired``, with the
    end of its logs as a note. A turn that fails prints the same.
    """
    keys = FixedKey(key) if isinstance(key, str) else key
    with Connector(gateway_url, keys) as connector:
        return _run(prompt, connector, home, env or {}, timeout, agent, session)


def _run(
    prompt: str,
    connector: Connector,
    home: Path,
    env: dict[str, str],
    timeout: float,
    agent: Path,
    session: Path | None,
) -> TurnResult:
    if session is None:
        # The turn gets its own Omnigent folders, so nothing carries over.
        turn_dir = Path(tempfile.mkdtemp(prefix="turn-", dir=home))
        conversation = ["--no-session"]
    else:
        turn_dir = session
        conversation = ["--continue"] if session.exists() else []
    data_dir = str(turn_dir / "data")  # of this turn or session only
    child_env = set_up_omnigent(turn_dir, connector, home, timeout) | env

    command = [
        find_program("omnigent", Path(sys.executable).parent),
        "run",
        str(agent),
        *conversation,
        "-p",
        prompt,
    ]
    # Output goes to a file, not a pipe: a background process that inherited a
    # pipe would keep it open and stall the read after the turn had ended.
    log = turn_dir / "output.txt"
    started = time.monotonic()
    with log.open("wb") as output:
        process = subprocess.Popen(
            command,
            cwd=home,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            exit_code = _wait_and_clean_up(process, timeout, data_dir)
        except subprocess.TimeoutExpired as error:
            error.add_note(diagnostics(turn_dir))
            raise

    if exit_code != 0:
        print(diagnostics(turn_dir))
    return TurnResult(
        exit_code=exit_code,
        output=log.read_text(encoding="utf-8", errors="replace"),
        seconds=time.monotonic() - started,
    )


def diagnostics(turn_dir: Path) -> str:
    """The end of a turn's output and of its newest log files."""
    logs = sorted((turn_dir / "data").rglob("*.log"), key=lambda path: path.stat().st_mtime)
    parts = []
    for path in [turn_dir / "output.txt", *logs[-FILES_SHOWN:]]:
        try:
            text = path.read_bytes()[-TAIL_BYTES:].decode("utf-8", errors="replace")
        except OSError as error:  # It must not hide what went wrong with the turn.
            text = str(error)
        parts.append(f"--- {path.relative_to(turn_dir)} (end) ---\n{text}")
    return "\n".join(parts)


def set_up_omnigent(
    folder: Path, connector: Connector, home: Path, timeout: float
) -> dict[str, str]:
    """Write Omnigent's settings to ``folder``/config. Returns the environment that makes it
    use them and ``connector``, and keep its data in ``folder``/data."""
    config = folder / "config"
    config.mkdir(parents=True, exist_ok=True)
    write_provider_config(config / "config.yaml", connector.url)
    return environment(home, timeout) | {
        "OMNIGENT_CONFIG_HOME": str(config),
        "OMNIGENT_DATA_DIR": str(folder / "data"),
        "GATEWAY_URL": connector.url,
        "GATEWAY_TOKEN": connector.token,
    }


def write_provider_config(path: Path, gateway_url: str) -> None:
    """Omnigent doesn't expand variables in ``base_url``, so write the real address."""
    provider = {
        "kind": "gateway",
        "default": ["anthropic", "pi"],
        "anthropic": {
            "base_url": f"{gateway_url}/anthropic",
            "api_key_ref": "env:GATEWAY_TOKEN",
            "models": {"default": MODEL},
        },
    }
    path.write_text(yaml.safe_dump({"providers": {"gateway": provider}}), encoding="utf-8")


def environment(home: Path, timeout: float) -> dict[str, str]:
    """This process's environment, without provider settings and with a private home."""
    # XDG_*_HOME would send files to the real home despite HOME. Inherited
    # OMNIGENT_* and PI_* settings would change which agent and gateway run.
    # GATEWAY_KEY may hold the person's key.
    dropped = ("ANTHROPIC_", "OPENAI_", "XDG_", "OMNIGENT_", "PI_", "GATEWAY_")
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.upper().startswith(dropped)
    }
    pi_dir = REPO / "node_modules" / ".bin"
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        PATH=os.pathsep.join([str(pi_dir), env.get("PATH", "")]),
        # gateway-pi instead of pi: on Windows npm's pi.cmd would lose all of
        # Omnigent's command line after the first newline.
        OMNIGENT_PI_PATH=find_program("gateway-pi", Path(sys.executable).parent),
        GATEWAY_PI_ENTRY=str(PI_ENTRY),
        # Omnigent filters Pi's environment; this list is how a name gets through.
        OMNIGENT_RUNNER_ENV_PASSTHROUGH="GATEWAY_PI_ENTRY",
        OMNIGENT_NO_UPDATE_CHECK="1",
        OMNIGENT_DISABLE_CATALOG_LOOKUP="1",  # A model list from github.com/mlflow.
        OMNIGENT_HEADLESS_TIMEOUT_S=str(timeout),
        DO_NOT_TRACK="1",
        PYTHONUTF8="1",  # Omnigent's output is decoded as UTF-8, on Windows too.
    )
    # A proxy can't reach the connector, which is on this computer.
    no_proxy = ",".join(filter(None, [env.get("no_proxy") or env.get("NO_PROXY"), "127.0.0.1"]))
    env["NO_PROXY"] = no_proxy
    if os.name != "nt":  # On Windows both names are the same variable.
        env["no_proxy"] = no_proxy
    else:
        env.update(
            APPDATA=str(home / "AppData" / "Roaming"),
            LOCALAPPDATA=str(home / "AppData" / "Local"),
        )
    return env


def find_program(name: str, folder: Path) -> str:
    """The full path of ``name`` in ``folder``; on Windows also ``.exe`` or ``.cmd``."""
    path = shutil.which(name, path=str(folder))
    if path is None:
        raise FileNotFoundError(f"{name} is not installed in {folder}")
    return path


def _wait_and_clean_up(process: subprocess.Popen, timeout: float, data_dir: str) -> int:
    """Wait for the turn to end, then kill whatever it started that is still running.

    A process group would not cover the turn: Omnigent starts its server and
    runner in their own sessions, and its tmux server detaches altogether. So
    two things identify the turn's processes:

    - the process tree, sampled while the turn runs, which finds Pi (Omnigent
      gives it a filtered environment);
    - this turn's ``OMNIGENT_DATA_DIR`` in a process's environment, which finds
      those that have left the tree.
    """
    root = psutil.Process(process.pid)
    tree = {root}
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            tree.update(_descendants(root))
            if time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(process.args, timeout)
            time.sleep(0.1)
        return process.returncode
    finally:
        _kill(tree | _processes_with_data_dir(data_dir))
        process.wait()


def stop_session(data_dir: str) -> None:
    """Kill what is running with this ``OMNIGENT_DATA_DIR``, and what that has started."""
    found = _processes_with_data_dir(data_dir)
    _kill(found.union(*map(_descendants, found)))


def _descendants(process: psutil.Process) -> list[psutil.Process]:
    try:
        return process.children(recursive=True)
    except psutil.NoSuchProcess:
        return []


def _processes_with_data_dir(data_dir: str) -> set[psutil.Process]:
    found = set()
    for process in psutil.process_iter():
        try:
            if process.environ().get("OMNIGENT_DATA_DIR") == data_dir:
                found.add(process)
        except (psutil.Error, OSError):
            pass  # Already gone, or not ours to read.
    return found


def _kill(processes: set[psutil.Process]) -> None:
    # psutil checks each process's start time, so a reused pid is left alone.
    for process in processes:
        try:
            process.kill()
        except psutil.Error:
            pass  # Gone, or not ours to kill; the survivors are reported below.
    _, alive = psutil.wait_procs(processes, timeout=10)
    if alive:
        pids = sorted(process.pid for process in alive)
        warnings.warn(f"processes still running after the turn: {pids}", stacklevel=2)
