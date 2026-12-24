"""Run ``node <Pi's entry file> <arguments>``, without a shell.

The entry file is named by ``GATEWAY_PI_ENTRY``; ``node`` is found on ``PATH``.
Standard input, output and error, the arguments and the exit code pass through.
"""

import os
import shutil
import signal
import subprocess
import sys


def main() -> None:
    if os.name == "nt":
        node = find_node_exe(os.environ.get("PATH", ""))
    else:
        node = shutil.which("node")
    if node is None:
        sys.exit("gateway-pi: node is not on PATH")
    entry = os.environ.get("GATEWAY_PI_ENTRY")
    if not entry:
        sys.exit("gateway-pi: GATEWAY_PI_ENTRY is not set")
    command = [node, entry, *sys.argv[1:]]
    if os.name != "nt":
        os.execv(node, command)  # node takes over this process.
    sys.exit(_run_on_windows(command))


def find_node_exe(path: str) -> str | None:
    """The ``node.exe`` in the first absolute folder of ``path`` that has one.

    ``shutil.which`` looks in the current folder first on Windows, even when given
    a path, and Pi's current folder is the person's workspace. Only ``node.exe``
    will do: a ``node.cmd`` would bring cmd.exe back.
    """
    for entry in path.split(os.pathsep):
        folder = entry.strip('"')
        node = os.path.join(folder, "node.exe")
        if os.path.isabs(folder) and os.path.isfile(node):
            return node
    return None


def _run_on_windows(command: list[str]) -> int:
    """Run ``command`` as a child that ends when this process ends.

    Windows has no real exec: ``os.execv`` would start a second process and end
    this one at once, so the caller would stop waiting.
    """
    # Ctrl+C reaches node too; node decides what it means, and this waits.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    job = _kill_on_close_job()
    # Naming the handles makes the child inherit them, pipes included.
    child = subprocess.Popen(command, stdin=0, stdout=1, stderr=2)
    _add_to_job(job, child)
    return child.wait()


def _kill_on_close_job() -> int:
    """A job whose processes Windows kills when this process ends, however it ends.

    pip's ``.exe`` wrapper ties python to itself this way, but lets python's own
    children break away, so node needs a job of its own. node's children break
    away from this one in turn, as they would outlive a plain ``node`` process.
    """
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", ctypes.c_ulonglong * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]

    limits = ExtendedLimits()
    # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
    limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x1000
    # The handle is never closed here: Windows closes it when this process ends.
    job = kernel32.CreateJobObjectW(None, None)
    # 9 is JobObjectExtendedLimitInformation.
    if not job or not kernel32.SetInformationJobObject(
        job, 9, ctypes.byref(limits), ctypes.sizeof(limits)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return job


def _add_to_job(job: int, child: subprocess.Popen) -> None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    if not kernel32.AssignProcessToJobObject(job, int(child._handle)):
        error = ctypes.WinError(ctypes.get_last_error())
        if child.poll() is None:  # A child that has already ended needs no job.
            child.kill()
            raise error
