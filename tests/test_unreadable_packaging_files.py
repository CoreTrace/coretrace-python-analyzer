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

# What each file holds when nothing is wrong with it. A ``hatch.toml`` lists no entry point.
VALID = {
    "pyproject.toml": "[project.scripts]\napp = 'app:main'\n",
    "hatch.toml": "[envs.default]\n",
    "setup.cfg": "[options.entry_points]\nconsole_scripts =\n    app = app:run\n",
}
needs_permissions = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a directory its owner cannot search"
)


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
def test_a_link_to_nothing_declares_nothing(tmp_path: Path, name: str) -> None:
    (tmp_path / name).symlink_to(tmp_path / "missing")

    assert declared_entry_points(tmp_path) == ((), ())
