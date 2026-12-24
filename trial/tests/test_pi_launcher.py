"""``gateway-pi``, which starts Pi with node and no shell in between."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psutil
from gateway_pi import find_node_exe

LAUNCHER = shutil.which("gateway-pi", path=str(Path(sys.executable).parent))

ECHO_SCRIPT = """
const chunks = [];
process.stdin.on("data", (chunk) => chunks.push(chunk));
process.stdin.on("end", () => {
  const stdin = Buffer.concat(chunks).toString("utf8");
  process.stdout.write(JSON.stringify({ args: process.argv.slice(2), stdin }));
  process.stderr.write("to stderr");
  process.exitCode = 7;
});
"""

# Saves its process id in the file named by its argument, whole or not at all.
SLEEP_SCRIPT = """
const fs = require("fs");
fs.writeFileSync(process.argv[2] + ".part", String(process.pid));
fs.renameSync(process.argv[2] + ".part", process.argv[2]);
setTimeout(() => {}, 60000);
"""


def entry_environment(folder: Path, script: str) -> dict[str, str]:
    """The environment that makes ``gateway-pi`` run ``script``, saved in ``folder``."""
    folder.mkdir()
    entry = folder / "entry.js"
    entry.write_text(script, encoding="utf-8")
    return {**os.environ, "GATEWAY_PI_ENTRY": str(entry)}


def test_launcher_passes_arguments_unchanged(tmp_path):
    assert LAUNCHER, "gateway-pi is not installed"
    arguments = ["first\n\nsecond line", 'quote"inside', "100%PATH%", "", "Zoë"]
    text = "Zoë says: grüße, 漢字\nsecond line\n"

    result = subprocess.run(
        [LAUNCHER, *arguments],
        env=entry_environment(tmp_path / "Zoë Test", ECHO_SCRIPT),
        input=text.encode(),
        capture_output=True,
        timeout=30,
    )

    assert result.returncode == 7, result.stderr
    assert json.loads(result.stdout) == {"args": arguments, "stdin": text}
    assert result.stderr == b"to stderr"


def test_missing_entry_is_reported():
    assert LAUNCHER, "gateway-pi is not installed"
    environment = {k: v for k, v in os.environ.items() if k != "GATEWAY_PI_ENTRY"}

    result = subprocess.run(
        [LAUNCHER], env=environment, capture_output=True, timeout=30
    )

    assert result.returncode == 1
    assert result.stderr.strip() == b"gateway-pi: GATEWAY_PI_ENTRY is not set"


def node_exe_in(folder: Path) -> str:
    folder.mkdir(exist_ok=True)
    node = folder / "node.exe"
    node.touch()
    return str(node)


def test_windows_node_is_never_taken_from_the_current_folder(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    node_exe_in(workspace)
    node_exe_in(workspace / "relative")
    (tmp_path / "folder" / "node.exe").mkdir(parents=True)
    installed = node_exe_in(tmp_path / "Program Files")
    node_exe_in(tmp_path / "later")
    monkeypatch.chdir(workspace)
    skipped = ["", ".", "relative", '""', str(tmp_path / "folder")]
    entries = [f'"{tmp_path / "Program Files"}"', str(tmp_path / "later")]

    assert find_node_exe(os.pathsep.join(skipped + entries)) == installed
    assert find_node_exe(os.pathsep.join(skipped)) is None
    assert find_node_exe("") is None


def test_killing_launcher_ends_node(tmp_path):
    assert LAUNCHER, "gateway-pi is not installed"
    pid_file = tmp_path / "node.pid"
    launcher = subprocess.Popen(
        [LAUNCHER, str(pid_file)],
        env=entry_environment(tmp_path / "entry", SLEEP_SCRIPT),
    )
    node = None
    try:
        deadline = time.monotonic() + 30
        while not pid_file.exists():
            assert launcher.poll() is None, "gateway-pi ended early"
            assert time.monotonic() < deadline, "node did not start"
            time.sleep(0.05)
        node = psutil.Process(int(pid_file.read_text()))
        launcher.kill()
        launcher.wait()

        _, alive = psutil.wait_procs([node], timeout=10)
        assert not alive, "node outlived gateway-pi"
    finally:
        launcher.kill()
        launcher.wait()
        if node and node.is_running():
            node.kill()
