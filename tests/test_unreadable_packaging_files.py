"""The packaging files as the disk gives them, each read on its own.

One that cannot be opened, reached or decoded may declare any entry point: it counts as
unreadable. One that is not there declares none. What is wrong with a file says nothing
of the others, which are read all the same.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from coretrace_python.interprocedural import declared_entry_points
from coretrace_python.semantic.symbols import SymbolId

# What each file holds when nothing is wrong with it. A ``hatch.toml`` lists no entry point.
VALID = {
    "pyproject.toml": "[project.scripts]\napp = 'app:main'\n",
    "hatch.toml": "[envs.default]\n",
    "setup.cfg": "[options.entry_points]\nconsole_scripts =\n    app = app:run\n",
}
DECLARED = {"pyproject.toml": SymbolId("python.app.main"), "setup.cfg": SymbolId("python.app.run")}
needs_permissions = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a file its owner cannot read"
)


@needs_permissions
@pytest.mark.parametrize("name", VALID)
def test_a_file_that_cannot_be_opened_is_unreadable(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    path.write_text(VALID[name], encoding="utf-8")
    path.chmod(0)
    try:
        assert declared_entry_points(tmp_path) == ((), (name,))
    finally:
        path.chmod(0o600)


@pytest.mark.parametrize("name", VALID)
def test_a_file_in_another_encoding_is_unreadable(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text(VALID[name] + "# élan\n", encoding="latin-1")

    assert declared_entry_points(tmp_path) == ((), (name,))


# uv skips the mark in a ``pyproject.toml``; the other tools refuse the file.
@pytest.mark.parametrize("name", VALID)
def test_a_file_that_starts_with_a_byte_order_mark_is_read(tmp_path: Path, name: str) -> None:
    for each, text in VALID.items():
        (tmp_path / each).write_text(text, encoding="utf-8-sig" if each == name else "utf-8")

    assert declared_entry_points(tmp_path) == (tuple(DECLARED.values()), ())


@needs_permissions
@pytest.mark.parametrize("name", VALID)
def test_a_link_that_cannot_be_followed_is_unreadable(tmp_path: Path, name: str) -> None:
    root, locked = tmp_path / "project", tmp_path / "locked"
    root.mkdir()
    locked.mkdir()
    (locked / name).write_text(VALID[name], encoding="utf-8")
    (root / name).symlink_to(locked / name)
    locked.chmod(0)
    try:
        assert declared_entry_points(root) == ((), (name,))
    finally:
        locked.chmod(0o700)


@pytest.mark.parametrize("name", VALID)
def test_a_link_to_itself_is_unreadable(tmp_path: Path, name: str) -> None:
    (tmp_path / name).symlink_to(tmp_path / name)

    assert declared_entry_points(tmp_path) == ((), (name,))


@pytest.mark.parametrize("name", VALID)
def test_a_link_to_nothing_declares_nothing(tmp_path: Path, name: str) -> None:
    (tmp_path / name).symlink_to(tmp_path / "missing")

    assert declared_entry_points(tmp_path) == ((), ())


@pytest.mark.parametrize("name", VALID)
def test_a_directory_is_no_packaging_file(tmp_path: Path, name: str) -> None:
    (tmp_path / name).mkdir()

    assert declared_entry_points(tmp_path) == ((), ())


@pytest.mark.parametrize("name", VALID)
def test_a_file_that_is_not_read_does_not_hide_the_others(tmp_path: Path, name: str) -> None:
    for each, text in VALID.items():
        (tmp_path / each).write_text("[" if each == name else text, encoding="utf-8")

    declared, unreadable = declared_entry_points(tmp_path)

    assert set(declared) == {symbol for each, symbol in DECLARED.items() if each != name}
    assert unreadable == (name,)


def test_every_file_that_is_not_read_is_named(tmp_path: Path) -> None:
    for name in VALID:
        (tmp_path / name).write_text("[", encoding="utf-8")

    assert declared_entry_points(tmp_path) == ((), ("pyproject.toml", "hatch.toml", "setup.cfg"))


def test_the_entry_points_come_in_the_order_of_their_names(tmp_path: Path) -> None:
    names = [f"run{n}" for n in range(8)]
    scripts = "".join(f"{name} = 'app:{name}'\n" for name in reversed(names))
    (tmp_path / "pyproject.toml").write_text(f"[project.scripts]\n{scripts}", encoding="utf-8")

    assert declared_entry_points(tmp_path) == (tuple(SymbolId(f"python.app.{name}") for name in names), ())
