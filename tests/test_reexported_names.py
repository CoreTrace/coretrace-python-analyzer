"""A package that re-exports a name its module is called after: ``from .unpack import unpack``.

In ``app/__init__.py``, the import binds ``app.unpack``, the name of the module too, to
``app.unpack.unpack``, which lies below it. Replaced again and again, the name grew and
the check never ended, in either world, as soon as anything of the project named it: a
call from another module, an entry point. Each binding is followed once.
"""

from __future__ import annotations

import os
import signal
from collections.abc import Iterator
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, ParameterFacts
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.source import SourceManager, SourceSpan

pytestmark = pytest.mark.skipif(os.name != "posix", reason="needs a signal that interrupts a check that does not end")

OPEN = "open world: code outside the project may call it"
UNPACK = "def unpack(path, name):\n    return path, name\n"
APP = {"app/__init__.py": "from .unpack import unpack\n", "app/unpack.py": UNPACK}
CONSTANT = "def install(path):\n    return {}(path, 'project')\n"
UNKNOWN = "def install(path, name):\n    return {}(path, name)\n"
IMPORTS = {
    "the package's name": ("from app import unpack\n", "unpack"),
    "the module's name": ("from app.unpack import unpack\n", "unpack"),
    "an attribute of the package": ("import app\n", "app.unpack"),
}


@pytest.fixture(autouse=True)
def bounded() -> Iterator[None]:
    """A check that does not end fails its test instead of holding the suite."""

    def stop(*_: object) -> None:
        raise TimeoutError("the check does not end")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.alarm(30)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


def both_worlds(root: Path, files: dict[str, str]) -> tuple[ParameterFacts, ParameterFacts]:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    opened, closed = (engine.analyze_project(root, [], world=world).parameter_facts for world in (AnalysisWorld.OPEN, AnalysisWorld.CLOSED))
    return opened, closed


def unpack(root: Path, relative: str = "app/unpack.py") -> SourceSpan:
    path = (root / relative).resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(module) if f.name == "unpack"]
    return function.span


@pytest.mark.parametrize(("imported", "name"), IMPORTS.values(), ids=IMPORTS)
def test_the_calls_of_a_name_its_module_is_called_after_are_known_in_a_closed_world(tmp_path: Path, imported: str, name: str) -> None:
    opened, closed = both_worlds(tmp_path, {**APP, "main.py": imported + CONSTANT.format(name)})

    assert opened.reason(unpack(tmp_path)) == OPEN
    assert closed.reason(unpack(tmp_path)) is None
    fact = closed.fact(unpack(tmp_path), 1)
    assert fact is not None and fact.values == {"'project'"}


@pytest.mark.parametrize(("imported", "name"), IMPORTS.values(), ids=IMPORTS)
def test_an_unknown_call_of_a_name_its_module_is_called_after_leaves_no_fact(tmp_path: Path, imported: str, name: str) -> None:
    opened, closed = both_worlds(tmp_path, {**APP, "main.py": imported + CONSTANT.format(name), "other.py": imported + UNKNOWN.format(name)})

    assert opened.fact(unpack(tmp_path), 1) is None
    assert closed.fact(unpack(tmp_path), 1) is None


@pytest.mark.parametrize("reference", ["app:unpack", "app.unpack:unpack"])
def test_an_entry_point_named_like_its_module_makes_its_calls_unknown(tmp_path: Path, reference: str) -> None:
    opened, closed = both_worlds(
        tmp_path,
        {
            **APP,
            "main.py": "from app import unpack\n" + CONSTANT.format("unpack"),
            "pyproject.toml": f"[project.scripts]\nunpack = '{reference}'\n",
        },
    )

    assert opened.reason(unpack(tmp_path)) == OPEN
    assert closed.reason(unpack(tmp_path)) == "named by an entry point of the package"
    assert closed.fact(unpack(tmp_path), 1) is None


def test_two_packages_that_import_a_name_from_each_other_are_both_followed(tmp_path: Path) -> None:
    opened, closed = both_worlds(
        tmp_path,
        {
            "first/__init__.py": "from second.unpack import unpack\n",
            "first/unpack.py": UNPACK,
            "second/__init__.py": "from first.unpack import unpack\n",
            "second/unpack.py": "from first.unpack import unpack\n",
            "main.py": "from first import unpack\n" + CONSTANT.format("unpack"),
        },
    )

    assert opened.reason(unpack(tmp_path, "first/unpack.py")) == OPEN
    fact = closed.fact(unpack(tmp_path, "first/unpack.py"), 1)
    assert fact is not None and fact.values == {"'project'"}


def test_a_value_named_like_its_module_leaves_the_facts_of_the_others(tmp_path: Path) -> None:
    """As ``requests`` does for its version, which others print."""

    _, closed = both_worlds(
        tmp_path,
        {
            "app/__init__.py": "from .version import version\nfrom .unpack import unpack\n",
            "app/version.py": "version = '1.0'\n",
            "app/unpack.py": UNPACK,
            "main.py": "import app\nprint(app.version)\n" + CONSTANT.format("app.unpack"),
        },
    )

    assert closed.fact(unpack(tmp_path), 1) is not None
