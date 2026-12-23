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
from coretrace_python.dependency import DependencyGraph, parse_dependencies, render_sbom
from coretrace_python.source import SourceId, SourceManager
from coretrace_python.source.positions import file_location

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

GOOD = "[[package]]\nname = 'good'\nversion = '1.0'\n"
REGISTRY = "source = {registry = 'https://pypi.org/simple'}\n"
UV_GOOD = GOOD + REGISTRY
# A lock file by what it holds in place of what its tool reads; the packages read, each in
# the version it is locked at, None where that is not known.
LOCKS = {
    "packages that are a string": ("package = 'good'\n", "package must be an array", {}),
    "packages that are a table": ("[package]\nname = 'good'\n", "package must be an array", {}),
    "a package that is a string": ("package = ['foo', {name = 'good', version = '1.0', source = {registry = 'x'}}]\n", "package[0] must be a table", {"good": "1.0"}),
    "a package without a name": ("[[package]]\nversion = '1.0'\n" + REGISTRY + UV_GOOD, "package[0].name must be a string", {"good": "1.0"}),
    "a name that is a number": ("[[package]]\nname = 1\n" + REGISTRY + UV_GOOD, "package[0].name must be a string", {"good": "1.0"}),
    "a package without a version": ("[[package]]\nname = 'foo'\n" + REGISTRY + UV_GOOD, "package[0].version must be a version", {"foo": None, "good": "1.0"}),
    "a version that is a number": ("[[package]]\nname = 'foo'\nversion = 1\n" + REGISTRY + UV_GOOD, "package[0].version must be a version", {"foo": None, "good": "1.0"}),
    "a source that is a string": (GOOD + "source = '.'\n", "package[0].source must be a table", {"good": "1.0"}),
}
POETRY_LOCKS = {
    **LOCKS,
    "dependencies that are a string": (GOOD + "dependencies = 'foo'\n", "package[0].dependencies must be a table", {"good": "1.0"}),
    "the dependencies of uv": (GOOD + "dependencies = [{name = 'foo'}]\n", "package[0].dependencies must be a table", {"good": "1.0"}),
    "a package from git without a version": ("[[package]]\nname = 'foo'\nsource = {type = 'git'}\n" + GOOD, "package[0].version must be a version", {"foo": None, "good": "1.0"}),
}
UV_LOCKS = {
    **LOCKS,
    "a package without a source": (GOOD, "package[0].source must be a table", {"good": "1.0"}),
    "a package without a source or a version": ("[[package]]\nname = 'foo'\n" + UV_GOOD, "package[0].source must be a table", {"foo": None, "good": "1.0"}),
    "dependencies that are a string": (UV_GOOD + "dependencies = 'foo'\n", "package[0].dependencies must be an array", {"good": "1.0"}),
    "the dependencies of Poetry": (UV_GOOD + "dependencies = {foo = '>=1'}\n", "package[0].dependencies must be an array", {"good": "1.0"}),
    "dependencies that are an array of strings": (UV_GOOD + "dependencies = ['foo']\n", "package[0].dependencies[0] must be a table", {"good": "1.0"}),
    "a dependency without a name": (UV_GOOD + "dependencies = [{marker = 'x'}]\n", "package[0].dependencies[0].name must be a string", {"good": "1.0"}),
    "a dependency whose name is a number": (UV_GOOD + "dependencies = [{name = 1}]\n", "package[0].dependencies[0].name must be a string", {"good": "1.0"}),
    "optional dependencies that are an array": (UV_GOOD + "optional-dependencies = []\n", "package[0].optional-dependencies must be a table", {"good": "1.0"}),
    "an extra that is a string": (UV_GOOD + "optional-dependencies = {x = 'foo'}\n", "package[0].optional-dependencies.x must be an array", {"good": "1.0"}),
    "development dependencies that are an array": (UV_GOOD + "dev-dependencies = []\n", "package[0].dev-dependencies must be a table", {"good": "1.0"}),
    "a path that is a number": (GOOD + "source = {editable = 1}\n", "package[0].source.editable must be a string", {"good": "1.0"}),
}
MALFORMED_LOCKS = [("poetry.lock", *case) for case in POETRY_LOCKS.values()] + [("uv.lock", *case) for case in UV_LOCKS.values()]
MALFORMED_LOCK_IDS = [*(f"poetry.lock: {label}" for label in POETRY_LOCKS), *(f"uv.lock: {label}" for label in UV_LOCKS)]


def read(name: str, text: str) -> DependencyGraph:
    return parse_dependencies(SourceManager().add_source(name, text))


@pytest.mark.parametrize(("text", "reason", "names"), PYPROJECT.values(), ids=PYPROJECT.keys())
def test_a_declaration_packaging_refuses_is_reported_and_the_others_are_read(text: str, reason: str, names: list[str]) -> None:
    graph = read("pyproject.toml", text)

    assert graph.errors == (f"pyproject.toml: {reason}",)
    assert [(r.name, r.specifier) for r in graph.requirements] == [(name, "") for name in names]


@pytest.mark.parametrize(("name", "text", "reason", "locked"), MALFORMED_LOCKS, ids=MALFORMED_LOCK_IDS)
def test_a_package_its_tool_refuses_is_reported_and_the_others_are_read(
    name: str, text: str, reason: str, locked: dict[str, str | None]
) -> None:
    graph = read(name, text)

    assert graph.errors == (f"{name}: {reason}",)
    assert {r.name: r.locked for r in graph.requirements} == locked


def test_what_a_package_requires_is_read_beside_what_uv_refuses() -> None:
    dependencies = "dependencies = [1, {name = 'good'}]\noptional-dependencies = {x = 1, y = [{name = 'extra'}]}\n"

    graph = read("uv.lock", "[[package]]\nname = 'foo'\nversion = '1.0'\nsource = {virtual = 1}\n" + dependencies + "\n" + UV_GOOD)

    assert graph.errors == ("uv.lock: package[0].source.virtual must be a string",)
    assert [graph.required_by(package) for package in ("foo", "good", "extra")] == [frozenset(), {"foo"}, {"foo"}]


@pytest.mark.parametrize("name", ["poetry.lock", "uv.lock"])
@pytest.mark.parametrize("version", ["1.0", " 1.0 ", "V1.0", "1!1.0", "1.0a1", "1.0-Beta.2", "1.0pre", "1.0RC1", "1.0_c.1", "1.0-1", "1.0r2", "1.0-rev3", "1.0.post1.dev2", "1.0+local.1"])
def test_a_package_is_locked_at_any_version_pep_440_defines(name: str, version: str) -> None:
    graph = read(name, f"[[package]]\nname = 'good'\nversion = '{version}'\n{REGISTRY}")

    assert (graph.errors, [r.locked for r in graph.requirements]) == ((), [version])


@pytest.mark.parametrize("name", ["poetry.lock", "uv.lock"])
@pytest.mark.parametrize("version", ["", " ", "one", "1.0 beta", "1..2", "1.0.*", "==1.0", "1.0+", "1.0-", "\u0661.0"])
def test_a_package_locked_at_another_is_reported_and_may_be_at_any(name: str, version: str) -> None:
    graph = read(name, f"[[package]]\nname = 'good'\nversion = '{version}'\n{REGISTRY}")

    assert graph.errors == (f"{name}: package[0].version must be a version",)
    assert [(r.name, r.specifier, r.pinned, r.locked) for r in graph.requirements] == [("good", "", None, None)]


@pytest.mark.parametrize("name", ["", " ", "@@", "foo-", "foo bar", "fo\u00f6", "\u0661"])
def test_a_name_uv_refuses_is_reported(name: str) -> None:
    package = read("uv.lock", f"[[package]]\nname = '{name}'\nversion = '1.0'\n{REGISTRY}\n{UV_GOOD}")
    dependency = read("uv.lock", UV_GOOD + f"dependencies = [{{name = '{name}'}}]\n")

    assert (package.names, package.errors) == (("good",), ("uv.lock: package[0].name must be a package name",))
    assert (dependency.names, dependency.errors) == (("good",), ("uv.lock: package[0].dependencies[0].name must be a package name",))


@pytest.mark.parametrize("name", ["a", "7z", "A.b_c--d", "foo.bar"])
def test_a_name_uv_reads_is_not_reported(name: str) -> None:
    graph = read("uv.lock", f"[[package]]\nname = '{name}'\nversion = '1.0'\n{REGISTRY}dependencies = [{{name = '{name}'}}]\n")

    assert ([r.locked for r in graph.requirements], graph.errors) == (["1.0"], ())


@pytest.mark.parametrize("name", ["", "@@"])
def test_a_name_poetry_reads_is_not_reported(name: str) -> None:
    graph = read("poetry.lock", f"[[package]]\nname = '{name}'\nversion = '1.0'\n\n{GOOD}")

    assert ("good" in graph.names, graph.errors) == (True, ())


# Poetry reads neither key, whatever it holds.
@pytest.mark.parametrize("key", ["optional-dependencies = []", "optional-dependencies = {x = 'foo'}", "dev-dependencies = []", "source = {editable = 1}"])
def test_what_only_uv_reads_of_a_package_does_not_make_a_lock_of_poetry_malformed(key: str) -> None:
    graph = read("poetry.lock", f"{GOOD}{key}\n")

    assert (graph.names, graph.errors, graph.required_by("foo")) == (("good",), (), None)


def test_the_note_of_a_file_names_one_of_the_declarations_packaging_refuses() -> None:
    graph = read("pyproject.toml", PROJECT + "dependencies = ['good', 1, 2]\n\n[tool.poetry]\ndependencies = 3\n")

    assert (graph.names, graph.errors) == (("good",), ("pyproject.toml: project.dependencies[1] must be a string",))


@pytest.mark.parametrize(
    ("name", "text", "reason", "names"),
    [("pyproject.toml", *case) for case in PYPROJECT.values()] + MALFORMED_LOCKS,
    ids=[*PYPROJECT, *MALFORMED_LOCK_IDS],
)
def test_the_check_reports_the_file_and_its_vulnerable_requirements(
    tmp_path: Path, name: str, text: str, reason: str, names: list[str] | dict[str, str | None]
) -> None:
    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    (tmp_path / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [advisory]}), encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "app.py").write_text("import subprocess\n\n\ndef run():\n    subprocess.run(input(), shell=True)\n", encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert sorted((f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings) == [
        ("command-injection", "app.py"),
        ("syntax-error", name),
        *[("vulnerable-dependency", name)] * ("good" in names),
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


@pytest.mark.parametrize(
    ("text", "specifier"),
    [
        (PROJECT + 'dependencies = ["""good>=1,\n    <3"""]\n', ">=1,<3"),
        (POETRY + '\n[tool.poetry.dependencies]\ngood = """\n^1.0 ||\n^3.0\n"""\n', "^1.0 || ^3.0"),
        (PROJECT + 'dependencies = ["""good' + " " * 2000 + '>=1,\n<3"""]\n', ">=1,<3"),
    ],
    ids=["for uv", "for Poetry", "far apart"],
)
def test_a_requirement_may_take_several_lines(text: str, specifier: str) -> None:
    graph = read("pyproject.toml", text)

    assert (graph.errors, [(r.name, r.specifier) for r in graph.requirements]) == ((), [("good", specifier)])


# The digest 0.25.0 gives it, which a baseline may hold.
def test_an_array_of_constraints_without_a_line_is_told_apart_by_what_it_holds() -> None:
    constraints = [{"version": "<=1.9", "python": "<3.10"}, {"version": "^1.5", "python": ">=3.10"}]
    lines = "".join(f"    {{version = '{c['version']}', python = '{c['python']}'}},\n" for c in constraints)

    (requirement,) = read("pyproject.toml", f"{POETRY}\n[tool.poetry.dependencies]\ngood = [\n{lines}]\n").requirements

    assert requirement.span == file_location(SourceId("pyproject.toml"), ("tool", "poetry", "dependencies", "good"), f"good{constraints}")


@pytest.mark.parametrize("text", ["", "[tool.other]\nx = 1\n", "[project]\nname = 'app'\n", "[tool.poetry]\n", "[build-system]\nrequires = []\n"])
def test_a_pyproject_without_dependencies_declares_none(text: str) -> None:
    graph = read("pyproject.toml", text)

    assert (graph.names, graph.errors) == ((), ())


@pytest.mark.parametrize("source", ["git", "url", "path", "directory", "editable", "virtual"])
def test_a_lock_of_uv_may_leave_out_the_version_of_a_package_no_index_gives(source: str) -> None:
    graph = read("uv.lock", f"[[package]]\nname = 'foo'\nsource = {{{source} = 'x'}}\n\n" + UV_GOOD)

    assert (graph.names, graph.errors) == (("good",), ())


def test_a_lock_of_uv_may_leave_out_the_version_of_the_project() -> None:
    graph = read(
        "uv.lock",
        "[[package]]\nname = 'app'\nsource = { editable = '.' }\ndependencies = [{ name = 'good' }]\n\n"
        "[package.optional-dependencies]\nx = [{ name = 'foo' }]\n\n[package.dev-dependencies]\ndev = [{ name = 'bar' }]\n\n" + UV_GOOD,
    )

    assert (graph.names, graph.errors) == (("good",), ())
    assert [graph.required_by(name) for name in ("app", "good", "foo", "bar")] == [frozenset()] * 4


@pytest.mark.parametrize("dependencies", ["foo = '>=1'", "foo = {version = '*', optional = true}", "foo = [{version = '^1.0'}, {version = '^2.0'}]"])
def test_a_lock_of_poetry_names_dependencies_by_its_keys(dependencies: str) -> None:
    graph = read("poetry.lock", GOOD + f"\n[package.dependencies]\n{dependencies}\n")

    assert (graph.names, graph.errors) == (("good",), ())
    assert graph.required_by("foo") == frozenset({"good"})


@pytest.mark.parametrize("name", ["poetry.lock", "uv.lock"])
@pytest.mark.parametrize("text", ["", "package = []\n", "version = 1\n"])
def test_a_lock_file_without_a_package_pins_none(name: str, text: str) -> None:
    graph = read(name, text)

    assert (graph.names, graph.errors) == ((), ())


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")


def vulnerable(root: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    """The file and the message of each vulnerable requirement of a project of ``files``."""

    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    write(root, {"advisories.json": json.dumps({"schema": 1, "advisories": [advisory]}), **files})
    findings = engine.analyze_project(root, [engine.BUNDLED_PLUGINS]).findings
    return [(Path(str(f.span.source_id)).name, f.message) for f in findings if f.rule_id != "syntax-error"]


MALFORMED = "\n[[package]]\nname = 1\n"
SAFE, UV_SAFE = GOOD.replace("1.0", "2.0"), UV_GOOD.replace("1.0", "2.0")


@pytest.mark.parametrize(
    ("files", "affected"),
    [
        ({"pyproject.toml": PROJECT + "dependencies = ['good>=1']\n"}, True),
        ({"pyproject.toml": PROJECT + "dependencies = ['good>=1']\n", "uv.lock": UV_SAFE}, False),
        ({"pyproject.toml": PROJECT + "dependencies = ['good>=1']\n", "uv.lock": UV_SAFE + MALFORMED}, True),
        ({"pyproject.toml": PROJECT + "dependencies = ['good']\n", "poetry.lock": SAFE + MALFORMED}, True),
        ({"requirements.txt": "good\n", "pyproject.toml": PROJECT + "dependencies = ['good==2.0']\n"}, False),
        ({"requirements.txt": "good\n", "pyproject.toml": PROJECT + "dependencies = ['good==2.0', 1]\n"}, True),
        ({"poetry.lock": SAFE + MALFORMED, "uv.lock": UV_GOOD}, True),
        ({"poetry.lock": GOOD, "uv.lock": UV_SAFE + MALFORMED}, True),
    ],
    ids=[
        *("a declared range", "a lock file", "a lock file its tools refuse", "a declared package beside such a lock file"),
        *("a requirements file", "a requirements file beside a pyproject.toml packaging refuses"),
        *("a lock file read after such a one", "a lock file read before such a one"),
    ],
)
def test_a_file_its_tools_refuse_narrows_nothing_another_file_requires(
    tmp_path: Path, files: dict[str, str], affected: bool
) -> None:
    assert len(vulnerable(tmp_path, files)) == affected


@pytest.mark.parametrize(
    ("files", "place", "versions"),
    [
        ({"requirements.txt": "good>=2\n", "uv.lock": UV_GOOD + MALFORMED}, "requirements.txt", ">=2 || ==1.0"),
        ({"requirements.txt": "good==2.0\n", "poetry.lock": GOOD + MALFORMED}, "requirements.txt", "==2.0 || ==1.0"),
        ({"pyproject.toml": PROJECT + "dependencies = ['good==2.0', 1]\n", "uv.lock": UV_GOOD + MALFORMED}, "pyproject.toml", "==2.0 || ==1.0"),
        ({"requirements.txt": "good==2.0\n", "pyproject.toml": PROJECT + "dependencies = ['good==1.0', 1]\n"}, "requirements.txt", "==2.0 || ==1.0"),
        ({"poetry.lock": SAFE, "uv.lock": UV_GOOD + MALFORMED}, "uv.lock", "==2.0 || ==1.0"),
        ({"requirements.txt": "good==2.0\n", "poetry.lock": GOOD.replace("1.0", "1.5") + MALFORMED, "uv.lock": UV_GOOD + MALFORMED}, "requirements.txt", "==2.0 || ==1.5 || ==1.0"),
    ],
    ids=["a range", "a version", "a file refused too", "a refused pyproject.toml", "a lock file", "two refused lock files"],
)
def test_the_version_a_refused_file_pins_stays_beside_what_the_others_require(
    tmp_path: Path, files: dict[str, str], place: str, versions: str
) -> None:
    found = vulnerable(tmp_path, files)

    assert found == [(place, f"X-1: good <2 is allowed by good{versions}: A flaw.")]


@pytest.mark.parametrize(
    "files",
    [
        {"requirements.txt": "good==2.0\n", "uv.lock": UV_SAFE + MALFORMED},
        {"requirements.txt": "good>=2\n", "uv.lock": UV_SAFE + MALFORMED},
    ],
    ids=["the same version", "a version of the range"],
)
def test_the_version_a_refused_file_pins_adds_nothing_the_others_exclude(tmp_path: Path, files: dict[str, str]) -> None:
    assert vulnerable(tmp_path, files) == []


@pytest.mark.parametrize("name", ["poetry.lock", "uv.lock"])
@pytest.mark.parametrize("version", ["", "version = 2\n", "version = 'two'\n"], ids=["none", "a number", "a word"])
def test_a_package_locked_at_no_known_version_may_be_at_a_vulnerable_one(tmp_path: Path, name: str, version: str) -> None:
    found = vulnerable(tmp_path, {name: f"[[package]]\nname = 'good'\n{version}{REGISTRY}"})

    assert found == [(name, "X-1: good <2 is allowed by good: A flaw.")]


def test_a_bill_of_materials_gives_no_version_to_a_package_two_files_pin_apart(tmp_path: Path) -> None:
    write(tmp_path, {"requirements.txt": "good==2.0\n", "uv.lock": UV_GOOD + MALFORMED})

    (component,) = json.loads(render_sbom(engine.resolve_dependencies(tmp_path, SourceManager()), [], "tool", "1"))["components"]

    assert (component["purl"], component.get("version")) == ("pkg:pypi/good", None)
    assert component["properties"] == [{"name": "coretrace:specifier", "value": "==2.0 || ==1.0"}]


@pytest.mark.parametrize("value", ["{}", "{{ version = '1.0', extras = {} }}"], ids=["constraints", "extras"])
def test_a_value_nested_to_any_depth_stops_no_check(tmp_path: Path, value: str) -> None:
    """Python's parser reads up to some depth, and what reads the file again a few calls lower
    stopped there."""

    for depth in range(300, 520):
        write(tmp_path, {"pyproject.toml": CONSTRAINTS + "foo = " + value.format("[" * depth + "]" * depth) + "\n"})

        assert engine.resolve_dependencies(tmp_path, SourceManager()).errors or "extras" in value


def test_an_array_of_constraints_that_holds_another_is_reported() -> None:
    graph = read("pyproject.toml", CONSTRAINTS + "foo = ['1.0', ['2.0']]\n")

    assert graph.errors == ("pyproject.toml: tool.poetry.dependencies.foo[1] must be a string",)
