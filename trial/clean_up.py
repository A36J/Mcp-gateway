"""Stop what a Pi session opened by hand left running, once ``by_hand`` has ended.

    python -m trial.clean_up <Omnigent's data folder>

``by_hand`` holds the other end of this program's input. The system closes it however
``by_hand`` ends, also when it is killed or, on Windows, when its window is closed.
"""

import sys

from trial.runner import stop_session

if __name__ == "__main__":
    sys.stdin.read()
    stop_session(sys.argv[1])
