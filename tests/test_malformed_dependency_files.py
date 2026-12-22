"""Dependency files that are valid TOML and hold what the tool that reads them refuses.

The build backends refuse the malformed ``[project]`` tables below (flit alone reads a name
that is none), Poetry its malformed tables and ``poetry.lock``, uv the malformed ``uv.lock``.
Such a value used to stop the check, to be left out without a word, or to be read as other
packages, a string letter by letter. The file is reported, as one that is not valid TOML is,
by a ``syntax-error`` note that names one such value, and what is well declared beside it is
still read: a vulnerable requirement stays reported.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import DependencyGraph, parse_dependencies
from coretrace_python.source import SourceManager

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
EXTRA = "\n[project.optional-dependencies]\nextra = ['good']\n"
POETRY = "[tool.poetry]\nname = 'app'\nversion = '1'\n"
CONSTRAINTS = "\n[tool.poetry.dependencies]\ngood = '*'\n"

# What each file holds in place of what its tools read, beside the package ``good``; how
# the note names it; the packages read.
PYPROJECT = {
    "a project that is a string": ("project = 'app'\n" + POETRY + CONSTRAINTS, "project must be a table", ["good"]),
    "a project that is an array of tables": ("[[project]]\nname = 'app'\n" + POETRY + CONSTRAINTS, "project must be a table", ["good"]),
    "a tool that is a string": ("tool = 'x'\n" + PROJECT + EXTRA, "tool must be a table", ["good"]),
    "dependencies that are a string": (PROJECT + "dependencies = 'foo'\n" + EXTRA, "project.dependencies must be an array", ["good"]),
    "dependencies that are an empty string": (PROJECT + "dependencies = ''\n" + EXTRA, "project.dependencies must be an array", ["good"]),
    "dependencies that are a number": (PROJECT + "dependencies = 1\n" + EXTRA, "project.dependencies must be an array", ["good"]),
    "dependencies that are false": (PROJECT + "dependencies = false\n" + EXTRA, "project.dependencies must be an array", ["good"]),
    "dependencies that are a table": (PROJECT + "dependencies = {foo = '>=1'}\n" + EXTRA, "project.dependencies must be an array", ["good"]),
    "a dependency that is a number": (PROJECT + "dependencies = [1, 'good']\n", "project.dependencies[0] must be a string", ["good"]),
    "a dependency that is a table": (PROJECT + "dependencies = ['good', {name = 'foo'}]\n", "project.dependencies[1] must be a string", ["good"]),
    "a dependency that names no package": (PROJECT + "dependencies = ['@@', 'good']\n", "project.dependencies[0] names no package", ["good"]),
    "optional dependencies that are an array": (PROJECT + "optional-dependencies = ['foo']\ndependencies = ['good']\n", "project.optional-dependencies must be a table", ["good"]),
    "a group that is a string": (PROJECT + EXTRA + "x = 'foo'\n", "project.optional-dependencies.x must be an array", ["good"]),
    "a group that is zero": (PROJECT + EXTRA + "x = 0\n", "project.optional-dependencies.x must be an array", ["good"]),
    "an optional dependency that is a number": (PROJECT + EXTRA + "x = [1, 'foo']\n", "project.optional-dependencies.x[0] must be a string", ["foo", "good"]),
    "a Poetry that is a string": ("[tool]\npoetry = 'x'\n" + PROJECT + EXTRA, "tool.poetry must be a table", ["good"]),
    "Poetry dependencies that are an array": (POETRY + "dependencies = ['foo']\ndev-dependencies = {good = '*'}\n", "tool.poetry.dependencies must be a table", ["good"]),
    "Poetry development dependencies that are an array": (POETRY + "dev-dependencies = ['foo']\n" + CONSTRAINTS, "tool.poetry.dev-dependencies must be a table", ["good"]),
    # The versions of ``foo`` are not known, so it may be of any.
    "a constraint that is a number": (POETRY + CONSTRAINTS + "foo = 1\n", "tool.poetry.dependencies.foo must be a string", ["foo", "good"]),
    "a constraint that is true": (POETRY + CONSTRAINTS + "foo = true\n", "tool.poetry.dependencies.foo must be a string", ["foo", "good"]),
    "a version that is a number": (POETRY + CONSTRAINTS + "foo = {version = 1}\n", "tool.poetry.dependencies.foo.version must be a string", ["foo", "good"]),
    "a constraint that is a number in an array": (POETRY + CONSTRAINTS + "foo = ['^1.0', 1]\n", "tool.poetry.dependencies.foo[1] must be a string", ["foo", "good"]),
    "a version that is a number in an array": (POETRY + CONSTRAINTS + "foo = [{version = 1}]\n", "tool.poetry.dependencies.foo[0].version must be a string", ["foo", "good"]),
}


def read(name: str, text: str) -> DependencyGraph:
    return parse_dependencies(SourceManager().add_source(name, text))


@pytest.mark.parametrize(("text", "reason", "names"), PYPROJECT.values(), ids=PYPROJECT.keys())
def test_a_declaration_packaging_refuses_is_reported_and_the_others_are_read(text: str, reason: str, names: list[str]) -> None:
    graph = read("pyproject.toml", text)

    assert graph.errors == (f"pyproject.toml: {reason}",)
    assert [(r.name, r.specifier) for r in graph.requirements] == [(name, "") for name in names]


def test_the_note_of_a_file_names_one_of_the_declarations_packaging_refuses() -> None:
    graph = read("pyproject.toml", PROJECT + "dependencies = ['good', 1, 2]\n\n[tool.poetry]\ndependencies = 3\n")

    assert (graph.names, graph.errors) == (("good",), ("pyproject.toml: project.dependencies[1] must be a string",))


@pytest.mark.parametrize("name, text, reason", [("pyproject.toml", *PYPROJECT[label][:2]) for label in PYPROJECT], ids=PYPROJECT.keys())
def test_the_check_reports_the_file_and_its_vulnerable_requirements(tmp_path: Path, name: str, text: str, reason: str) -> None:
    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    (tmp_path / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [advisory]}), encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "app.py").write_text("import subprocess\n\n\ndef run():\n    subprocess.run(input(), shell=True)\n", encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert sorted((f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings) == [
        ("command-injection", "app.py"),
        ("syntax-error", name),
        ("vulnerable-dependency", name),
    ]
    assert analysis.findings[0].message.endswith(f"{name}: {reason}")
    assert [c.status for c in analysis.coverage.details] == ["analysed"]


def test_the_declarations_packaging_accepts_are_read() -> None:
    graph = read(
        "pyproject.toml",
        PROJECT
        + "dependencies = ['a', 'b>=1']\n\n[project.optional-dependencies]\nx = ['c']\ny = []\n\n"
        + "[tool.poetry.dependencies]\npython = '^3.11'\nd = '^1.0'\ne = {version = '^2.0', optional = true}\nf = {git = 'https://example.org/f.git'}\n"
        + "g = [{version = '^1.0', python = '<3.8'}, {version = '*', python = '>=3.8'}]\nh = ['^1.0', '*']\ni = {}\n\n"
        + "[tool.poetry.dev-dependencies]\nj = '*'\n",
    )

    assert graph.errors == ()
    assert [(r.name, r.specifier) for r in graph.requirements] == [
        *(("a", ""), ("b", ">=1"), ("c", ""), ("d", "^1.0"), ("e", "^2.0")),
        *(("f", ""), ("g", ""), ("h", ""), ("i", ""), ("j", "")),
    ]
    assert [r.name for r in graph.requirements if r.optional] == ["c", "j"]


@pytest.mark.parametrize("text", ["", "[tool.other]\nx = 1\n", "[project]\nname = 'app'\n", "[tool.poetry]\n", "[build-system]\nrequires = []\n"])
def test_a_pyproject_without_dependencies_declares_none(text: str) -> None:
    graph = read("pyproject.toml", text)

    assert (graph.names, graph.errors) == ((), ())
