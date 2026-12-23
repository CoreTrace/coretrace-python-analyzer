"""Entry points a ``pyproject.toml`` says the package has, without listing them.

``dynamic`` leaves a field to the build backend, which takes it from another file or
from code, and may add to the entries listed. A script file is run as it is, whatever it
calls. The engine follows none of these, so what may call the project is unknown: the
file counts as unreadable, the entries it does list included.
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
SCRIPTS = "\n[project.scripts]\nvalid = 'app:run'\n"

ELSEWHERE = {
    "scripts left to the backend": "[project]\nname = 'app'\ndynamic = ['scripts']\n",
    "GUI scripts left to the backend": "[project]\nname = 'app'\ndynamic = ['version', 'gui-scripts']\n",
    "entry points left to the backend": "[project]\nname = 'app'\ndynamic = ['entry-points']\n",
    "scripts listed that the backend may add to": "[project]\nname = 'app'\ndynamic = ['scripts']\n" + SCRIPTS,
    "a dynamic that is a string": "[project]\nname = 'app'\ndynamic = 'readme'\n" + SCRIPTS,
    "a dynamic that is a number": "[project]\nname = 'app'\ndynamic = 1\n" + SCRIPTS,
    "script files of setuptools": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.setuptools]\nscript-files = ['bin/tool']\n",
    "script files of hatchling": "[project]\nname = 'app'\n"
    + SCRIPTS
    + "\n[tool.hatch.build.targets.wheel.shared-scripts]\n'bin/tool' = 'tool'\n",
    "script files of pdm": "[project]\nname = 'app'\n"
    + SCRIPTS
    + "\n[tool.pdm.build.wheel-data]\nscripts = ['bin/tool']\n",
    "script files of uv": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.uv.build-backend]\ndata = { scripts = 'bin' }\n",
    # The empty path is the project's own directory.
    "every file as a script of uv": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.uv.build-backend]\ndata = { scripts = '' }\n",
}
LISTED = {
    "another field left to the backend": "[project]\nname = 'app'\ndynamic = ['version', 'dependencies']\n" + SCRIPTS,
    "no script file": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.setuptools]\npackages = ['app']\nscript-files = []\n",
    "no script file of hatchling": "[project]\nname = 'app'\n"
    + SCRIPTS
    + "\n[tool.hatch.build.targets.wheel.shared-scripts]\n",
    "data files of hatchling": "[project]\nname = 'app'\n"
    + SCRIPTS
    + "\n[tool.hatch.build.targets.wheel.shared-data]\n'app.1' = 'share/man/man1/app.1'\n",
    "data files of pdm": "[project]\nname = 'app'\n"
    + SCRIPTS
    + "\n[tool.pdm.build.wheel-data]\ndata = ['app.1']\n",
    # An older pdm took a build script here; a current one has a table there.
    "a build script of pdm": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.pdm]\nbuild = 'build.py'\n",
    "the module of flit": "[project]\nname = 'app'\n" + SCRIPTS + "\n[tool.flit.module]\nname = 'app'\n",
    "the metadata of flit before its version 4": "[tool.flit.metadata]\nmodule = 'app'\n\n[tool.flit.scripts]\nvalid = 'app:run'\n",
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


@pytest.mark.parametrize("pyproject", ELSEWHERE.values(), ids=ELSEWHERE.keys())
def test_entry_points_declared_elsewhere_leave_every_call_unknown_in_both_worlds(tmp_path: Path, pyproject: str) -> None:
    root = project(tmp_path, pyproject)

    opened = engine.analyze_project(root, []).parameter_facts
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((), ("pyproject.toml",))
    assert opened.reason(main_span(root)) == "open world: code outside the project may call it"
    assert closed.reason(main_span(root)) == "pyproject.toml could not be analysed"


@pytest.mark.parametrize("pyproject", LISTED.values(), ids=LISTED.keys())
def test_a_file_that_lists_its_entry_points_is_read(tmp_path: Path, pyproject: str) -> None:
    root = project(tmp_path, pyproject)

    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app.run"),), ())
    assert closed.fact(main_span(root), 0) is not None


def test_a_hatch_toml_that_names_script_files_leaves_every_call_unknown_in_both_worlds(tmp_path: Path) -> None:
    root = project(tmp_path, "[project]\nname = 'app'\n" + SCRIPTS)
    (root / "hatch.toml").write_text("[build.targets.wheel.shared-scripts]\n'bin/tool' = 'tool'\n", encoding="utf-8")

    opened = engine.analyze_project(root, []).parameter_facts
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app.run"),), ("hatch.toml",))
    assert opened.reason(main_span(root)) == "open world: code outside the project may call it"
    assert closed.reason(main_span(root)) == "hatch.toml could not be analysed"


def test_a_hatch_toml_without_script_files_declares_nothing(tmp_path: Path) -> None:
    root = project(tmp_path, "[project]\nname = 'app'\n" + SCRIPTS)
    (root / "hatch.toml").write_text("[envs.default]\ndependencies = ['pytest']\n", encoding="utf-8")

    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app.run"),), ())
    assert closed.fact(main_span(root), 0) is not None
