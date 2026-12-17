"""Functions the packaging of a project calls from outside its code.

A console script, a GUI script or a plugin entry point that ``pyproject.toml`` or
``setup.cfg`` declares is called by the interpreter or by the host application, not by
the project: in a closed world, its parameters have no fact even when the project's own
calls all pass constants. A packaging file the engine cannot read may declare anything.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, ParameterFacts
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.source import SourceManager, SourceSpan

CLI = "def main(argv=None):\n    return argv\n\ndef helper(name):\n    return name\n"
CALLER = "from app.cli import main, helper\ndef run():\n    main(None)\n    helper('a')\n"


def project(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def analyse(root: Path, files: dict[str, str]) -> ParameterFacts:
    sources = {"app/__init__.py": "", "app/cli.py": CLI, "app/caller.py": CALLER, **files}
    return engine.analyze_project(project(root, sources), [], world=AnalysisWorld.CLOSED).parameter_facts


def span(root: Path, name: str) -> SourceSpan:
    path = (root / "app" / "cli.py").resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(module) if f.name == name]
    return function.span


@pytest.mark.parametrize(
    ("relative", "text"),
    [
        ("pyproject.toml", '[project]\nname = "app"\n\n[project.scripts]\napp = "app.cli:main"\n'),
        ("pyproject.toml", '[project]\nname = "app"\n\n[project.gui-scripts]\napp = "app.cli:main"\n'),
        ("pyproject.toml", '[project]\nname = "app"\n\n[project.entry-points."app.plugins"]\nzip = "app.cli:main"\n'),
        ("pyproject.toml", '[tool.poetry.scripts]\napp = "app.cli:main"\n'),
        ("pyproject.toml", '[tool.poetry.scripts]\napp = { callable = "app.cli:main" }\n'),
        ("setup.cfg", "[options.entry_points]\nconsole_scripts =\n    app = app.cli:main\n"),
    ],
)
def test_a_declared_entry_point_has_callers_outside_the_project(tmp_path: Path, relative: str, text: str) -> None:
    facts = analyse(tmp_path, {relative: text})

    assert facts.reason(span(tmp_path, "main")) == "named by an entry point of the package"
    assert facts.fact(span(tmp_path, "main"), 0) is None
    assert facts.fact(span(tmp_path, "helper"), 0) is not None


def test_without_packaging_the_project_calls_are_all_the_calls(tmp_path: Path) -> None:
    facts = analyse(tmp_path, {})

    assert facts.fact(span(tmp_path, "main"), 0) is not None


@pytest.mark.parametrize(("relative", "text"), [("pyproject.toml", "[project\n"), ("setup.cfg", "[options\n")])
def test_a_packaging_file_that_cannot_be_read_may_declare_anything(tmp_path: Path, relative: str, text: str) -> None:
    facts = analyse(tmp_path, {relative: text})

    assert facts.reason(span(tmp_path, "helper")) == f"{relative} could not be analysed"
