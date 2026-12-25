"""Turn Omnigent's desktop app into ours.

    python desktop/build.py <folder>

The folder gets Omnigent's source at the release we use, with our changes. Run it again
with the same folder after changing something in ``desktop/``.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = "https://github.com/omnigent-ai/omnigent.git"
RELEASE = "v0.27.0"


def build(folder: Path, source: str = SOURCE) -> Path:
    """Returns the folder of the Electron app."""
    if not folder.exists():
        clone = ["git", "clone", "--quiet", "--depth", "1", "--branch", RELEASE]
        subprocess.run([*clone, source, str(folder)], check=True)
    git = ["git", "-C", str(folder)]
    # Only what we change goes back to the release: installed packages stay.
    subprocess.run([*git, "checkout", "--quiet", RELEASE, "--", "web/electron"], check=True)
    for patch in sorted((HERE / "patches").glob("*.patch")):
        subprocess.run([*git, "apply", "--index", str(patch.resolve())], check=True)

    app = folder / "web" / "electron"
    shutil.rmtree(app / "src" / "gateway", ignore_errors=True)
    shutil.copytree(HERE / "src", app / "src" / "gateway")
    shutil.copy(HERE / "screens" / "sign-in.html", app / "setup" / "index.html")
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--source", default=SOURCE, help="Omnigent's repository")
    options = parser.parse_args()
    print(build(options.folder, options.source))
