"""Stop what a Pi session opened by hand left running, and delete the session's folder.

    python -m trial.clean_up <the session's folder>

``by_hand`` holds the other end of this program's input. The system closes it however
``by_hand`` ends, also when it is killed or, on Windows, when its window is closed.
"""

import shutil
import sys
from pathlib import Path

from trial.runner import stop_session

if __name__ == "__main__":
    sys.stdin.read()
    session = Path(sys.argv[1])
    stop_session(str(session / "data"))
    # On Windows a file can still be in use. The checklist's clean-up removes what is left.
    shutil.rmtree(session, ignore_errors=True)
