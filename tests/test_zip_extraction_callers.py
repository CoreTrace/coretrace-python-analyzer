"""``unsafe-archive-extraction`` and the callers of the function that extracts.

A ZIP extraction into a directory the function has just created is left out when
nothing may have reached the directory before, which holds when every path built there
joins values of a built-in type: an object passed instead may receive the path in one
of its methods and make a link there. A parameter is such a value when every call of the
function passes one. The calls of a function nested in another are all in that
function; those of a module-level function may come from any module, of the project or
not, so its parameters are unknown unless the project says it is the whole program:
the rule then names them, and the engine withdraws the extraction in a closed world when
every call passes each of them a constant.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.findings import Finding
from coretrace_python.interprocedural import AnalysisWorld

RULE = "unsafe-archive-extraction"

EXTRACT = """\
destination = tempfile.mkdtemp()
    target = os.path.join(destination, name)
    zipfile.ZipFile(path).extractall(destination)
    return target
"""

# The reproduction of point 3: one caller each, passing the constant ``"project"``.
CALLER = 'from app.helpers import unpack\n\n\ndef install(path):\n    return unpack(path, "project")\n'
HELPERS = f"import os, tempfile, zipfile\n\n\ndef unpack(path, name):\n    {EXTRACT}"
ONE_MODULE = (
    "import os, tempfile, zipfile\n\n\n"
    f"def _unpack(path, name):\n    {EXTRACT}\n\n"
    'def install(path):\n    return _unpack(path, "project")\n\n\n'
    "def install_nested(path):\n"
    f"    def unpack(name):\n        {EXTRACT.replace(chr(10) + '    ', chr(10) + '        ')}\n"
    '    return unpack("project")\n'
)
POINT3 = {
    "app/__init__.py": "",
    "app/caller.py": CALLER,
    "app/helpers.py": HELPERS,
    "app/one_module.py": ONE_MODULE,
}


def project(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def extractions(analysis: engine.ProjectAnalysis) -> list[tuple[str, int]]:
    return sorted(
        (Path(str(f.span.source_id)).name, f.span.start_line) for f in analysis.findings if f.rule_id == RULE
    )


def test_the_reproduction_is_written_as_point_3() -> None:
    assert ONE_MODULE.splitlines()[6] == "    zipfile.ZipFile(path).extractall(destination)"
    assert ONE_MODULE.splitlines()[18] == "        zipfile.ZipFile(path).extractall(destination)"
    assert HELPERS.splitlines()[6] == "    zipfile.ZipFile(path).extractall(destination)"


def test_parameters_of_module_functions_are_reported_whatever_their_callers_pass(tmp_path: Path) -> None:
    analysis = engine.analyze_project(project(tmp_path, POINT3), [engine.BUNDLED_PLUGINS])

    assert extractions(analysis) == [("helpers.py", 7), ("one_module.py", 7)]


def test_a_closed_world_withdraws_extractions_every_caller_makes_safe(tmp_path: Path) -> None:
    analysis = engine.analyze_project(project(tmp_path, POINT3), [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)

    assert extractions(analysis) == []
    assert sorted((Path(str(f.span.source_id)).name, f.span.start_line) for f in analysis.withdrawn) == [
        ("helpers.py", 7),
        ("one_module.py", 7),
    ]


def test_an_open_world_keeps_them_with_the_parameter_that_would_withdraw_them(tmp_path: Path) -> None:
    analysis = engine.analyze_project(project(tmp_path, POINT3), [engine.BUNDLED_PLUGINS])

    assert extractions(analysis) == [("helpers.py", 7), ("one_module.py", 7)]
    assert analysis.withdrawn == ()
    assert [
        [(c.function.start_line, c.index) for c in f.unless] for f in analysis.findings if f.rule_id == RULE
    ] == [[(4, 1)], [(4, 1)]]


@pytest.mark.parametrize(
    ("caller", "reason"),
    [
        ('from app.helpers import unpack\n\n\ndef install(path, name):\n    return unpack(path, name)\n', "a caller's own parameter"),
        ('from app.helpers import unpack\n\n\ndef install(path):\n    return unpack(path, path.stem)\n', "an unknown value"),
        ("from app import helpers\nHANDLERS = [helpers.unpack]\n", "the function handed on"),
    ],
)
def test_a_closed_world_keeps_an_extraction_some_caller_may_reach(tmp_path: Path, caller: str, reason: str) -> None:
    files = {**POINT3, "app/other.py": caller}
    analysis = engine.analyze_project(project(tmp_path, files), [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)

    assert extractions(analysis) == [("helpers.py", 7)], reason


def with_mode(mode: str) -> dict[str, str]:
    """The reproduction, ``helpers.unpack`` changing the permissions of its fresh
    directory to ``mode`` before the extraction."""

    line = f"    os.chmod(destination, {mode})\n    zipfile.ZipFile(path)"
    return {**POINT3, "app/helpers.py": HELPERS.replace("    zipfile.ZipFile(path)", line)}


def located(findings: tuple[Finding, ...]) -> list[tuple[str, int]]:
    return sorted((Path(str(f.span.source_id)).name, f.span.start_line) for f in findings)


def test_an_extraction_reached_otherwise_stays_whatever_the_callers(tmp_path: Path) -> None:
    """``0o755`` lets other users search the fresh directory and reach the directories
    the extraction creates below it, which the process umask may leave writable by them:
    the extraction stays reported whatever its parameters hold, and names none."""

    analysis = engine.analyze_project(
        project(tmp_path, with_mode("0o755")), [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED
    )

    assert extractions(analysis) == [("helpers.py", 8)]
    assert located(analysis.withdrawn) == [("one_module.py", 7)]
    assert [f.unless for f in analysis.findings if f.rule_id == RULE] == [()]


def test_a_mode_keeping_the_directory_private_leaves_the_extraction_to_its_callers(tmp_path: Path) -> None:
    """``0o700`` keeps the fresh directory to its owner: only the joined parameter keeps
    the extraction reported, so a closed world withdraws it and an open one names it."""

    root = project(tmp_path, with_mode("0o700"))
    closed = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)
    opened = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])

    assert extractions(closed) == []
    assert located(closed.withdrawn) == [("helpers.py", 8), ("one_module.py", 7)]
    assert extractions(opened) == [("helpers.py", 8), ("one_module.py", 7)]
    assert opened.withdrawn == ()
    assert [
        [(c.function.start_line, c.index) for c in f.unless] for f in opened.findings if f.rule_id == RULE
    ] == [[(4, 1)], [(4, 1)]]


def test_a_directory_others_may_write_and_search_keeps_the_extraction_whatever_the_callers(tmp_path: Path) -> None:
    analysis = engine.analyze_project(
        project(tmp_path, with_mode("0o777")), [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED
    )

    assert extractions(analysis) == [("helpers.py", 8)]
    assert located(analysis.withdrawn) == [("one_module.py", 7)]
    assert [f.unless for f in analysis.findings if f.rule_id == RULE] == [()]


def test_a_directory_others_may_read_but_not_search_leaves_the_extraction_to_its_callers(tmp_path: Path) -> None:
    root = project(tmp_path, with_mode("0o744"))
    closed = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)
    opened = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])

    assert extractions(closed) == []
    assert located(closed.withdrawn) == [("helpers.py", 8), ("one_module.py", 7)]
    assert extractions(opened) == [("helpers.py", 8), ("one_module.py", 7)]
    assert [
        [(c.function.start_line, c.index) for c in f.unless] for f in opened.findings if f.rule_id == RULE
    ] == [[(4, 1)], [(4, 1)]]
