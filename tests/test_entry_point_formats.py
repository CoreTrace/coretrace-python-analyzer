"""The format each section of ``pyproject.toml`` gives an entry point, and no other.

``[project]`` names an object by a string, and so do the groups of plugins; a Poetry
script may also be a table. What one section allows, another refuses. A file is read in
full or not at all: an entry in another shape makes the whole file unreadable, the valid
entries beside it included, so in a closed world no module-level function keeps a fact.
Nothing is skipped in silence. What a section allows is what setuptools, hatchling,
flit, pdm-backend and Poetry read an object from.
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

# ``run`` calls ``main`` and ``unpack`` with constants alone, so in a closed world both
# keep a fact unless the packaging says more.
APP = """\
import os, tempfile, zipfile


def main(argv=None):
    return argv


def unpack(path, name):
    destination = tempfile.mkdtemp()
    target = os.path.join(destination, name)
    zipfile.ZipFile(path).extractall(destination)
    return target


def run():
    main(None)
    return unpack("a.zip", "project")
"""
EXTRACTION = ("unsafe-archive-extraction", 11)

SCRIPTS = "[project.scripts]"
STRING_SECTIONS = (
    SCRIPTS,
    "[project.gui-scripts]",
    "[project.entry-points.'app.plugins']",
    "[tool.poetry.plugins.'app.plugins']",
    # flit has these scripts, and the groups below, before its version 4.
    "[tool.flit.scripts]",
)
POETRY_SCRIPTS = "[tool.poetry.scripts]"
SECTIONS = (*STRING_SECTIONS, POETRY_SCRIPTS)

POETRY_TABLES = (
    "{ callable = 'app:main' }",
    "{ callable = 'app:main', extras = ['x'] }",
    "{ reference = 'app:main', type = 'console' }",
    "{ reference = 'app:main', type = 'console', extras = ['x'] }",
)
# Shapes no section allows. Poetry accepts the first two and installs nothing for them:
# an entry that names nothing is not read, so it does not pass for one that is.
NO_FORMAT = (
    "{}",
    "{ extras = ['x'] }",
    "{ callable = 1 }",
    "{ callable = 'app:main', type = 'console' }",
    "{ callable = 'app:main', extras = 1 }",
    "{ callable = 'app:main', extras = 'x' }",
    "{ callable = 'app:main', extras = { x = 1 } }",
    "{ callable = 'app:main', extras = [1] }",
    "{ callable = 'app:main', extras = ['x', 1] }",
    # The metadata would hold a second line, ``other = app:unpack [y]``.
    '{ callable = "app:main", extras = ["x]\\nother = app:unpack [y"] }',
    "{ reference = 'app:main' }",
    "{ reference = 'app:main', type = 'gui' }",
    "{ reference = 'app:main', type = 'console', other = 1 }",
    "{ reference = 1, type = 'console' }",
    "{ type = 'console' }",
    "['app:main']",
    "1",
    "true",
)

READ = ((SymbolId("python.app.main"), SymbolId("python.app.run")), ())
UNREADABLE = ((), ("pyproject.toml",))


def project(root: Path, pyproject: str) -> Path:
    (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (root / "app.py").write_text(APP, encoding="utf-8")
    return root


def beside_a_valid_entry(section: str, entry: str) -> str:
    return f'{section}\nvalid = "app:run"\nother = {entry}\n'


def span(root: Path, name: str) -> SourceSpan:
    path = (root / "app.py").resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(module) if f.name == name]
    return function.span


@pytest.mark.parametrize("section", SECTIONS)
def test_every_section_names_an_object_by_a_string(tmp_path: Path, section: str) -> None:
    assert declared_entry_points(project(tmp_path, beside_a_valid_entry(section, "'app:main'"))) == READ


@pytest.mark.parametrize("entry", POETRY_TABLES)
def test_a_poetry_script_may_be_a_table(tmp_path: Path, entry: str) -> None:
    assert declared_entry_points(project(tmp_path, beside_a_valid_entry(POETRY_SCRIPTS, entry))) == READ


@pytest.mark.parametrize("entry", POETRY_TABLES)
@pytest.mark.parametrize("section", STRING_SECTIONS)
def test_no_other_section_allows_the_tables_of_poetry(tmp_path: Path, section: str, entry: str) -> None:
    assert declared_entry_points(project(tmp_path, beside_a_valid_entry(section, entry))) == UNREADABLE


@pytest.mark.parametrize("entry", NO_FORMAT)
@pytest.mark.parametrize("section", SECTIONS)
def test_an_entry_in_no_format_makes_the_whole_file_unreadable(tmp_path: Path, section: str, entry: str) -> None:
    assert declared_entry_points(project(tmp_path, beside_a_valid_entry(section, entry))) == UNREADABLE


# The metadata holds a line ``name = object`` an entry, below a line ``[group]``: a name that
# holds an equals sign declares another entry than the one listed.
@pytest.mark.parametrize("name", ['"other = app:main\\nvalid"', '"other = app:main\\u2028valid"', "'other = app:main ['", "'a=b'"])
@pytest.mark.parametrize("section", SECTIONS)
def test_a_name_that_declares_another_entry_makes_the_file_unreadable(tmp_path: Path, section: str, name: str) -> None:
    assert declared_entry_points(project(tmp_path, f'{section}\n{name} = "app:run"\n')) == UNREADABLE


@pytest.mark.parametrize("groups", ["project.entry-points", "tool.poetry.plugins", "tool.flit.entrypoints"])
def test_a_group_that_declares_another_entry_makes_the_file_unreadable(tmp_path: Path, groups: str) -> None:
    pyproject = f'[{groups}."a]\\nother = app:main\\n[b"]\nvalid = "app:run"\n'

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


# To flit, a table within a group is a group below it: the dots of a name, left unquoted.
@pytest.mark.parametrize("group", ["'app.plugins'", "app.plugins", "app"])
def test_flit_names_a_plugin_by_a_string_in_a_group_of_any_depth(tmp_path: Path, group: str) -> None:
    pyproject = beside_a_valid_entry(f"[tool.flit.entrypoints.{group}]", "'app:main'")

    assert declared_entry_points(project(tmp_path, pyproject)) == READ


def test_a_group_of_flit_may_hold_entries_beside_a_group(tmp_path: Path) -> None:
    pyproject = "[tool.flit.entrypoints.app]\nvalid = 'app:run'\nplugins.other = 'app:main'\n"

    assert declared_entry_points(project(tmp_path, pyproject)) == READ


@pytest.mark.parametrize("other", ["other = 1", "other = ['app:main']", "plugins.other = 1", "plugins.'a=b' = 'app:main'"])
def test_a_group_of_flit_that_holds_anything_else_makes_the_file_unreadable(tmp_path: Path, other: str) -> None:
    pyproject = f"[tool.flit.entrypoints.app]\nvalid = 'app:run'\n{other}\n"

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


def test_a_plugin_of_flit_outside_a_group_makes_the_file_unreadable(tmp_path: Path) -> None:
    assert declared_entry_points(project(tmp_path, "[tool.flit.entrypoints]\nvalid = 'app:run'\n")) == UNREADABLE


def test_a_poetry_script_file_is_not_read_so_neither_is_what_it_calls(tmp_path: Path) -> None:
    pyproject = beside_a_valid_entry(POETRY_SCRIPTS, "{ reference = 'bin/tool', type = 'file' }")

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


# With a ``backend-path``, the project builds itself: pip calls the hooks of its backend.
def test_a_build_backend_of_the_project_makes_its_hooks_unknown_in_both_worlds(tmp_path: Path) -> None:
    root = project(tmp_path, "[build-system]\nrequires = []\nbuild-backend = 'app'\nbackend-path = ['.']\n")

    opened = engine.analyze_project(root, []).parameter_facts
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app"),), ())
    for name in ("main", "unpack"):
        assert opened.reason(span(root, name)) == "open world: code outside the project may call it"
        assert closed.reason(span(root, name)) == "its module is handed on in the packaging"


# pip takes an empty path for none.
@pytest.mark.parametrize("path", ["", "backend-path = []\n"])
def test_a_build_backend_the_project_requires_names_none_of_its_functions(tmp_path: Path, path: str) -> None:
    root = project(tmp_path, f"[build-system]\nrequires = ['app']\nbuild-backend = 'app'\n{path}\n{SCRIPTS}\nvalid = 'app:run'\n")

    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app.run"),), ())
    assert closed.fact(span(root, "unpack"), 1) is not None


def test_a_build_system_that_is_no_table_makes_the_file_unreadable(tmp_path: Path) -> None:
    pyproject = f"build-system = 'app'\n\n{SCRIPTS}\nvalid = 'app:run'\n"

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


@pytest.mark.parametrize("backend", ["", "build-backend = 1\n", "build-backend = 'my-app'\n"])
def test_a_build_backend_of_the_project_that_names_no_module_makes_the_file_unreadable(tmp_path: Path, backend: str) -> None:
    pyproject = f"[build-system]\nrequires = []\nbackend-path = ['.']\n{backend}\n{SCRIPTS}\nvalid = 'app:run'\n"

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


@pytest.mark.parametrize("entry", ["{}", "{ callable = 'app:main' }"])
def test_an_invalid_script_leaves_every_call_unknown_in_both_worlds(tmp_path: Path, entry: str) -> None:
    root = project(tmp_path, beside_a_valid_entry(SCRIPTS, entry))

    opened = engine.analyze_project(root, [])
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED)

    assert [c.status for c in opened.coverage.details] == [c.status for c in closed.coverage.details] == ["analysed"]
    for name in ("main", "unpack", "run"):
        assert opened.parameter_facts.reason(span(root, name)) == "open world: code outside the project may call it"
        assert closed.parameter_facts.reason(span(root, name)) == "pyproject.toml could not be analysed"
    assert closed.parameter_facts.fact(span(root, "unpack"), 1) is None


@pytest.mark.parametrize("value", ["[" * 2000 + "]" * 2000, "1" * 5000], ids=["nested too deep", "too many digits"])
def test_a_file_the_toml_parser_gives_up_on_is_unreadable(tmp_path: Path, value: str) -> None:
    pyproject = f'{SCRIPTS}\nvalid = "app:run"\n\n[tool.other]\nvalue = {value}\n'

    assert declared_entry_points(project(tmp_path, pyproject)) == UNREADABLE


@pytest.mark.parametrize("entry", ["'app:main'", *POETRY_TABLES])
def test_a_valid_poetry_script_is_the_only_function_it_makes_unknown(tmp_path: Path, entry: str) -> None:
    root = project(tmp_path, beside_a_valid_entry(POETRY_SCRIPTS, entry))

    opened = engine.analyze_project(root, [])
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED)

    assert opened.parameter_facts.reason(span(root, "main")) == "open world: code outside the project may call it"
    assert closed.parameter_facts.reason(span(root, "main")) == "named by an entry point of the package"
    assert closed.parameter_facts.fact(span(root, "main"), 0) is None
    assert closed.parameter_facts.reason(span(root, "unpack")) is None
    assert closed.parameter_facts.fact(span(root, "unpack"), 1) is not None


@pytest.mark.parametrize(
    ("section", "entry", "withdrawn"),
    [
        (SCRIPTS, "'app:main'", True),
        (POETRY_SCRIPTS, "{ callable = 'app:main' }", True),
        (POETRY_SCRIPTS, "{ reference = 'app:main', type = 'console' }", True),
        (SCRIPTS, "{}", False),
        (SCRIPTS, "{ callable = 'app:main' }", False),
        (SCRIPTS, "'app:unpack'", False),
        # Another name of the same function, as far as the engine can tell.
        (SCRIPTS, "'package.app:unpack'", False),
    ],
)
def test_a_closed_world_withdraws_a_finding_only_when_the_file_is_read(
    tmp_path: Path, section: str, entry: str, withdrawn: bool
) -> None:
    root = project(tmp_path, beside_a_valid_entry(section, entry))

    opened = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])
    closed = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)

    assert [(f.rule_id, f.span.start_line) for f in opened.findings] == [EXTRACTION]
    assert opened.withdrawn == ()
    assert [(f.rule_id, f.span.start_line) for f in closed.findings] == ([] if withdrawn else [EXTRACTION])
    assert [(f.rule_id, f.span.start_line) for f in closed.withdrawn] == ([EXTRACTION] if withdrawn else [])
