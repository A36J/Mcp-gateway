"""Stop what a Pi session opened by hand left running, and delete the session's folder.

    python -m trial.clean_up <the session's folder>

``by_hand`` holds the other end of this program's input. The system closes it however
``by_hand`` ends, also when it is killed or, on Windows, when its window is closed.
Unless ``by_hand`` wrote ``ENDED_WELL`` first, Omnigent's logs are kept.
"""

import shutil
import sys
import time
from pathlib import Path

from trial.runner import stop_session

ENDED_WELL = b"ended well"
SECONDS = 5  # How long to try. On Windows a file can still be in use for a moment.


def logs_of(session: Path) -> Path:
    return session / "data" / "logs"


def delete(session: Path, keep_logs: bool) -> None:
    """Delete the session's folder, or all of it but Omnigent's logs."""
    deadline = time.monotonic() + SECONDS
    while paths := to_delete(session, keep_logs):
        for path in paths:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass  # In use. The next round tries again.
        if time.monotonic() > deadline:
            break  # The checklist's clean-up removes what is left.
        time.sleep(0.1)


def to_delete(session: Path, keep_logs: bool) -> list[Path]:
    logs = logs_of(session)
    if keep_logs and logs.exists():
        inside = [*session.iterdir(), *logs.parent.iterdir()]
        return [path for path in inside if path not in (logs, logs.parent)]
    return [session] if session.exists() else []


if __name__ == "__main__":
    ended_well = sys.stdin.buffer.read() == ENDED_WELL
    folder = Path(sys.argv[1])
    stop_session(str(folder / "data"))
    delete(folder, keep_logs=not ended_well)
