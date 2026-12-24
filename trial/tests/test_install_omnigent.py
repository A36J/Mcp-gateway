"""The patches go onto an installed package completely or not at all."""

import py_compile
import subprocess
import sys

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
