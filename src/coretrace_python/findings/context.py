"""Where the code of a finding lives, by its path in the project, as two separate facts:
its context, test code a project runs to check itself and does not ship (#244), and its
origin, vendored code, someone else's kept in the project (#243). A vendored project's
tests are both. Both are shown in the finding's metadata; what they change, if
anything, is the rule's decision, or a refiner plugin's."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from coretrace_python.source import resolved

TEST = "test"
VENDORED = "vendored"

_VENDORED_DIRECTORIES = frozenset({"third_party", "third-party", "vendor", "vendored"})

_TEST_DIRECTORIES = frozenset({"test", "tests", "testing", "fixtures", "__tests__"})
_TEST_FILE = re.compile(r"^(test_.*|.*_test|conftest)\.py$")


def is_test_code(path: str) -> bool:
    """Whether ``path`` is test code or a fixture: under a test directory, or named like
    a test module."""

    parts = PurePosixPath(path).parts
    return bool(parts) and (
        any(part in _TEST_DIRECTORIES for part in parts[:-1]) or _TEST_FILE.match(parts[-1]) is not None
    )


def code_context(path: str) -> str | None:
    """The context a finding at ``path`` carries: ``"test"`` for test code, ``None`` for
    anything else. ``path`` is relative to the project root, so where the project sits
    does not count."""

    return TEST if is_test_code(path) else None


def code_origin(path: str) -> str | None:
    """The origin a finding at ``path`` carries: ``"vendored"`` under a ``third_party``,
    ``third-party``, ``vendor`` or ``vendored`` directory of the project, ``None`` for the
    project's own code."""

    return VENDORED if any(part in _VENDORED_DIRECTORIES for part in PurePosixPath(path).parts[:-1]) else None


def path_in_project(source_id: object, root: Path | None) -> str | None:
    """The path of the file ``source_id`` names from ``root``, the root of the analysis,
    as the classifications above read it; ``None`` for a file outside ``root``. Without a
    root, the source is taken as named: a source that is no file has no other path."""

    if root is None:
        return Path(str(source_id)).as_posix()
    try:
        return resolved(str(source_id)).relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
