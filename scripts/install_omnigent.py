"""Install the pinned Omnigent and apply every patch in ``patches/`` to it.

Run it with the Python of the virtual environment to install into. It needs no
``git`` or ``patch`` program, which Windows lacks, and running it again is safe.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from contextlib import suppress
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

REQUIREMENT = "omnigent==0.27.0"
PATCHES = Path(__file__).resolve().parent.parent / "patches"
HUNK_HEADER = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class PatchError(Exception):
    """A patch can't be read, or doesn't fit the installed files exactly."""


@dataclass
class Hunk:
    old_start: int
    old: list[str]
    new_start: int
    new: list[str]

    def reversed(self) -> Hunk:
        return Hunk(self.new_start, self.new, self.old_start, self.old)


def main() -> None:
    subprocess.run([sys.executable, "-m", "pip", "install", REQUIREMENT], check=True)
    root = Path(metadata.distribution("omnigent").locate_file(""))
    patches = sorted(PATCHES.glob("*.patch"))
    if not patches:
        sys.exit(f"No patches found in {PATCHES}")
    try:
        applied = apply_patches(patches, root)
    except PatchError as error:
        sys.exit(
            f"{error}\nFor a clean copy, run this in the virtual environment, "
            "then this script again:\n"
            f"  python -m pip install --force-reinstall --no-deps {REQUIREMENT}"
        )
    for patch in patches:
        print(f"{patch.name}: {'applied' if patch in applied else 'was already applied'}")


def apply_patches(patches: list[Path], root: Path) -> list[Path]:
    """Apply ``patches`` in order to the files under ``root``.

    Returns the patches that weren't applied yet. Context must match exactly, at
    the exact line. If anything doesn't match or can't be written, no file is changed.
    """
    changes = [read_patch(patch) for patch in patches]
    original = {name: read_lines(root / name) for change in changes for name in change}

    # The first patches may be in place already: find the longest run of them
    # that can be taken off again.
    for done in range(len(changes), 0, -1):
        try:
            files = original
            for change in reversed(changes[:done]):
                files = patched(files, change, reverse=True)
            break
        except PatchError:
            continue
    else:
        done = 0

    files = original
    for patch, change in zip(patches[done:], changes[done:], strict=True):
        try:
            files = patched(files, change)
        except PatchError as error:
            raise PatchError(f"{patch.name} doesn't apply: {error}") from None

    write_files(
        {root / name: lines for name, lines in files.items() if lines != original[name]}
    )
    return patches[done:]


def patched(
    files: dict[str, list[str]], change: dict[str, list[Hunk]], reverse: bool = False
) -> dict[str, list[str]]:
    """A copy of ``files`` with one patch applied, or taken off."""
    files = dict(files)
    for name, hunks in change.items():
        lines = list(files[name])
        # From the end, so that earlier line numbers stay right.
        for hunk in reversed(hunks):
            if reverse:
                hunk = hunk.reversed()
            start = hunk.old_start - 1
            end = start + len(hunk.old)
            if lines[start:end] != hunk.old:
                raise PatchError(f"{name} differs from what is expected at line {hunk.old_start}")
            lines[start:end] = hunk.new
        files[name] = lines
    return files


def read_patch(path: Path) -> dict[str, list[Hunk]]:
    """The hunks of a unified diff by file. It may change files, not add or delete them."""
    # read_text also turns the CRLF of a Windows checkout into LF.
    lines = path.read_text(encoding="utf-8").split("\n")
    change: dict[str, list[Hunk]] = {}
    hunks: list[Hunk] | None = None
    at = 0
    while at < len(lines):
        line = lines[at]
        at += 1
        if line.startswith("--- a/") and lines[at].startswith("+++ b/"):
            hunks = change.setdefault(lines[at].removeprefix("+++ b/"), [])
            at += 1
        elif line.startswith(("--- /dev/null", "+++ /dev/null", "\\")):
            raise PatchError(f"{path.name}, line {at}: not supported: {line}")
        elif line.startswith("@@"):
            header = HUNK_HEADER.match(line)
            if header is None or hunks is None:
                raise PatchError(f"{path.name}, line {at}: unexpected hunk: {line}")
            old_start, old_count, new_start, new_count = (int(n or 1) for n in header.groups())
            old: list[str] = []
            new: list[str] = []
            while len(old) < old_count or len(new) < new_count:
                if at == len(lines) or lines[at][:1] not in (" ", "-", "+"):
                    raise PatchError(f"{path.name}, line {at + 1}: hunk is damaged")
                mark, text = lines[at][:1], lines[at][1:]
                if mark != "+":
                    old.append(text)
                if mark != "-":
                    new.append(text)
                at += 1
            if not old or not new:  # Line numbers mean something else then.
                raise PatchError(f"{path.name}, line {at}: hunk has no context lines")
            hunks.append(Hunk(old_start, old, new_start, new))
    if not change or not all(change.values()):
        raise PatchError(f"{path.name} has no changes for some file, or none at all")
    return change


def read_lines(path: Path) -> list[str]:
    if not path.is_file():
        raise PatchError(f"{path} is missing")
    return path.read_bytes().decode("utf-8").split("\n")


def write_files(files: dict[Path, list[str]]) -> None:
    """Replace every file, or none of them."""
    # New files instead of writes in place: the installed ones may be hard links
    # into an installer's cache. Only renames follow once all are written.
    replacements = {path: path.with_name(path.name + ".patching") for path in files}
    originals = {path: path.with_name(path.name + ".unpatched") for path in files}
    moved: list[Path] = []
    try:
        for path, lines in files.items():
            replacements[path].write_bytes("\n".join(lines).encode("utf-8"))
            shutil.copymode(path, replacements[path])
        for path in files:
            os.replace(path, originals[path])
            moved.append(path)
            os.replace(replacements[path], path)
            # Python normally notices a changed source file, but not for every
            # kind of cached bytecode.
            for cached in (path.parent / "__pycache__").glob(f"{path.stem}.*.pyc"):
                cached.unlink()
    except OSError as error:
        failed = []
        for path in moved:
            try:
                os.replace(originals[path], path)
            except OSError:  # Restore the others even so.
                failed.append(path)
        for replacement in replacements.values():
            with suppress(OSError):
                replacement.unlink(missing_ok=True)
        message = f"The patched files can't be written: {error}"
        message += "".join(f"\nNot restored: {path}" for path in failed)
        raise PatchError(message) from error
    for original in originals.values():
        with suppress(OSError):  # A leftover copy does no harm.
            original.unlink()


if __name__ == "__main__":
    main()
