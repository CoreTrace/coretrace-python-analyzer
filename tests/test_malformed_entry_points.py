"""Entry points a ``pyproject.toml`` declares in a shape packaging does not accept.

The TOML is valid, but a table of entry points is an array or a scalar, or an entry is
not a name. Packaging refuses such a file, or reads nothing there, so what it was meant to
declare is unknown: like a ``pyproject.toml`` that cannot be read, it may declare anything.
The check goes on, and in a closed world no module-level function keeps a fact.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, declared_entry_points
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager, SourceSpan

APP = "def main(argv=None):\n    return argv\n\n\ndef run():\n    return main(None)\n"
MALFORMED = {
    "entry-point groups as an array": "[project]\nname = 'app'\nentry-points = []\n",
    "Poetry plugins as an array": "[tool.poetry]\nplugins = []\n",
    "scripts as an array": "[project]\nname = 'app'\nscripts = []\n",
    "Poetry scripts as an array": "[tool.poetry]\nscripts = []\n",
    "a script that is a number": "[project.scripts]\napp = 1\n",
    "an entry-point group that is a number": "[project.entry-points]\nexample = 1\n",
    "a Poetry callable that is a number": "[tool.poetry.scripts]\napp = { callable = 1 }\n",
    "a script beside one that is a number": "[project.scripts]\napp = 'app:main'\nbroken = 1\n",
}


def project(root: Path, pyproject: str) -> Path:
    (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (root / "app.py").write_text(APP, encoding="utf-8")
    return root


def main_span(root: Path) -> SourceSpan:
    path = (root / "app.py").resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (main,) = [f for f in analyzable_functions(module) if f.name == "main"]
    return main.span


@pytest.mark.parametrize("pyproject", MALFORMED.values(), ids=MALFORMED.keys())
def test_a_malformed_entry_point_declaration_makes_pyproject_unreadable(tmp_path: Path, pyproject: str) -> None:
    assert declared_entry_points(project(tmp_path, pyproject)) == ((), ("pyproject.toml",))


@pytest.mark.parametrize("pyproject", MALFORMED.values(), ids=MALFORMED.keys())
def test_the_check_goes_on_and_a_closed_world_keeps_no_module_fact(tmp_path: Path, pyproject: str) -> None:
    root = project(tmp_path, pyproject)

    opened = engine.analyze_project(root, [])
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED)

    assert [c.status for c in opened.coverage.details] == [c.status for c in closed.coverage.details] == ["analysed"]
    assert opened.parameter_facts.reason(main_span(root)) == "open world: code outside the project may call it"
    assert closed.parameter_facts.reason(main_span(root)) == "pyproject.toml could not be analysed"
    assert closed.parameter_facts.fact(main_span(root), 0) is None


@pytest.mark.parametrize("pyproject", ["tool = 'x'\n", "project = 'x'\n"])
def test_a_tool_or_project_that_is_not_a_table_makes_pyproject_unreadable(tmp_path: Path, pyproject: str) -> None:
    assert declared_entry_points(project(tmp_path, pyproject)) == ((), ("pyproject.toml",))


def test_well_formed_declarations_are_still_read(tmp_path: Path) -> None:
    pyproject = (
        "[project]\nname = 'app'\n\n[project.scripts]\napp = 'app:main'\n\n"
        "[project.entry-points.'app.plugins']\nrun = 'app:run'\n\n"
        "[tool.poetry.scripts]\nother = { callable = 'app:main' }\n"
    )

    assert declared_entry_points(project(tmp_path, pyproject)) == (
        (SymbolId("python.app.main"), SymbolId("python.app.run")),
        (),
    )
