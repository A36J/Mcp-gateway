"""``gateway-pi``, which starts Pi with node and no shell in between."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import psutil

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

SLEEP_SCRIPT = """
console.log(process.pid);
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


def test_killing_launcher_ends_node(tmp_path):
    assert LAUNCHER, "gateway-pi is not installed"
    launcher = subprocess.Popen(
        [LAUNCHER],
        env=entry_environment(tmp_path / "entry", SLEEP_SCRIPT),
        stdout=subprocess.PIPE,
    )
    node = None
    try:
        node = psutil.Process(int(launcher.stdout.readline()))
        launcher.kill()
        launcher.wait()

        _, alive = psutil.wait_procs([node], timeout=10)
        assert not alive, "node outlived gateway-pi"
    finally:
        launcher.kill()
        launcher.wait()
        launcher.stdout.close()
        if node and node.is_running():
            node.kill()
