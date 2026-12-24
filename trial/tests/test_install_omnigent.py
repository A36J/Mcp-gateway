"""The patches go onto an installed package completely or not at all."""

import os
import py_compile
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import install_omnigent

BEFORE = "".join(f"line {number}\n" for number in range(1, 10))
AFTER = BEFORE.replace("line 2\n", "line 2 é\n").replace("line 8\n", "line 8\nadded\n")
FIRST = """\
Why this patch exists.
--- a/pkg/one.py
+++ b/pkg/one.py
@@ -1,3 +1,3 @@
 line 1
-line 2
+line 2 é
 line 3
@@ -7,3 +7,4 @@
 line 7
 line 8
+added
 line 9
--- a/pkg/two.py
+++ b/pkg/two.py
@@ -1 +1 @@
-value = "old"
+value = "new"
"""
# On top of FIRST, and it moves FIRST's lines.
SECOND = """\
--- a/pkg/one.py
+++ b/pkg/one.py
@@ -1,2 +1,3 @@
+zero
 line 1
 line 2 é
"""


def write(path, text):
    path.write_bytes(text.encode())


@pytest.fixture
def root(tmp_path):
    package = tmp_path / "site-packages" / "pkg"
    package.mkdir(parents=True)
    write(package / "one.py", BEFORE)
    write(package / "two.py", 'value = "old"\n')
    return package.parent


@pytest.fixture
def patches(tmp_path):
    paths = [tmp_path / "0001.patch", tmp_path / "0002.patch"]
    write(paths[0], FIRST)
    write(paths[1], SECOND)
    return paths


def contents(root):
    return {path.name: path.read_bytes().decode() for path in root.glob("pkg/*.py")}


PATCHED = {"one.py": "zero\n" + AFTER, "two.py": 'value = "new"\n'}


def test_applies_once_and_only_once(root, patches):
    assert install_omnigent.apply_patches(patches, root) == patches
    assert contents(root) == PATCHED

    assert install_omnigent.apply_patches(patches, root) == []
    assert contents(root) == PATCHED


def test_adds_only_the_missing_patch(root, patches):
    install_omnigent.apply_patches(patches[:1], root)

    assert install_omnigent.apply_patches(patches, root) == patches[1:]
    assert contents(root) == PATCHED


def test_accepts_a_patch_checked_out_with_crlf(root, patches):
    write(patches[0], FIRST.replace("\n", "\r\n"))

    install_omnigent.apply_patches(patches[:1], root)

    assert contents(root) == {"one.py": AFTER, "two.py": 'value = "new"\n'}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("one.py", AFTER),
        ("one.py", BEFORE.replace("line 2\n", "line 2 é\n")),
        ("two.py", 'value = "else"\n'),
    ],
    ids=["one-file-of-two", "one-hunk-of-two", "different-text"],
)
def test_refuses_a_partial_or_different_file(root, patches, name, text):
    write(root / "pkg" / name, text)
    before = contents(root)

    with pytest.raises(install_omnigent.PatchError, match=name):
        install_omnigent.apply_patches(patches, root)

    assert contents(root) == before


def fail_on_call(monkeypatch, owner, name, call):
    """Make the given call of ``owner.name``, counted from 1, fail as a full disk does."""
    original = getattr(owner, name)
    calls = []

    def wrapper(*args, **kwargs):
        calls.append(args)
        if len(calls) == call:
            raise OSError("No space left on device")
        return original(*args, **kwargs)

    monkeypatch.setattr(owner, name, wrapper)


# Each of the two files takes one write and two renames.
@pytest.mark.parametrize(
    ("owner", "name", "call"),
    [
        (Path, "write_bytes", 1),
        (Path, "write_bytes", 2),
        (os, "replace", 1),
        (os, "replace", 2),
        (os, "replace", 3),
        (os, "replace", 4),
    ],
)
def test_failed_write_leaves_the_package_as_it_was(root, patches, monkeypatch, owner, name, call):
    before = contents(root)
    fail_on_call(monkeypatch, owner, name, call)

    with pytest.raises(install_omnigent.PatchError, match="No space left"):
        install_omnigent.apply_patches(patches, root)

    assert contents(root) == before
    assert sorted(path.name for path in (root / "pkg").iterdir()) == ["one.py", "two.py"]


def test_failed_restore_names_the_files(root, patches, monkeypatch):
    original = os.replace
    calls = []

    def replace(source, target):
        calls.append(target)
        # 4 puts the second new file in place, 5 restores the first file.
        if len(calls) in (4, 5):
            raise OSError("No space left on device")
        original(source, target)

    monkeypatch.setattr(os, "replace", replace)

    with pytest.raises(install_omnigent.PatchError) as raised:
        install_omnigent.apply_patches(patches, root)

    message = str(raised.value)
    assert "No space left" in message
    assert f"Not restored: {root / 'pkg' / 'one.py'}" in message
    assert "two.py" not in message
    assert contents(root)["two.py"] == 'value = "old"\n'


def test_leaves_no_extra_files(root, patches):
    install_omnigent.apply_patches(patches, root)

    assert sorted(path.name for path in (root / "pkg").iterdir()) == ["one.py", "two.py"]


def test_failure_prints_a_reinstall_command_for_any_shell(root, patches, monkeypatch):
    monkeypatch.setattr(sys, "executable", "/a folder/python")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)
    installed = SimpleNamespace(locate_file=lambda _: root)
    monkeypatch.setattr(install_omnigent.metadata, "distribution", lambda _: installed)
    monkeypatch.setattr(install_omnigent, "PATCHES", patches[0].parent)
    fail_on_call(monkeypatch, os, "replace", 1)

    with pytest.raises(SystemExit) as stopped:
        install_omnigent.main()

    message = str(stopped.value)
    assert "No space left" in message
    assert "in the virtual environment" in message
    assert "\n  python -m pip install --force-reinstall --no-deps omnigent==0.27.0" in message
    assert "/a folder/" not in message.split("clean copy")[1]


def test_stale_bytecode_does_not_hide_a_patch(root, patches):
    # Python never compares this kind of cached file with its source.
    py_compile.compile(
        str(root / "pkg" / "two.py"),
        invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
    )

    install_omnigent.apply_patches(patches, root)

    command = [sys.executable, "-c", "import pkg.two; print(pkg.two.value)"]
    output = subprocess.check_output(command, cwd=root, text=True)
    assert output.strip() == "new"
