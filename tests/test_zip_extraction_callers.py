"""``unsafe-archive-extraction`` and the callers of the function that extracts.

A ZIP extraction into a directory the function has just created is left out when
nothing may have reached the directory before, which holds when every path built there
joins values of a built-in type: an object passed instead may receive the path in one
of its methods and make a link there. A parameter is such a value when every call of the
function passes one. The calls of a function nested in another are all in that
function; those of a module-level function may come from any module, of the project or
not, so its parameters are unknown unless the project says it is the whole program.
"""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine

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
