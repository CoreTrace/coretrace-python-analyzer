"""Absolute imports beside directories whose name is not a Python identifier, such as
``pkg/my-sub`` (issue #295): an import resolves by what it spells only. ``pkg.my_sub``
is ``pkg/my_sub`` or nothing, never ``pkg/my-sub``, as CPython has it, and an import
of ``my_script`` is not ``my-script.py``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from coretrace_python import engine

PLUGINS = [engine.BUNDLED_PLUGINS]
TIMEOUT = 60

RUN = "import os\ndef run(command):\n    os.system(command)\n"
HARMLESS = "def run(command):\n    return command\n"
ABSOLUTE = "from pkg.my_sub.helper import run\ndef view():\n    run(input())\n"


def project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def located(analysis: engine.ProjectAnalysis, root: Path) -> list[tuple[str, str, int]]:
    return sorted(
        (f.rule_id, Path(str(f.span.source_id)).relative_to(root.resolve()).as_posix(), f.span.start_line)
        for f in analysis.findings
    )


def cpython_imports(root: Path, name: str) -> str:
    """What CPython imports for ``name`` with ``root`` on the path: the file's path from
    ``root``, or the name of the exception it raises."""

    check = (
        "import importlib, pathlib, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "try:\n"
        "    module = importlib.import_module(sys.argv[2])\n"
        "except Exception as error:\n"
        "    print(type(error).__name__)\n"
        "else:\n"
        "    print(pathlib.Path(module.__file__).resolve().relative_to(pathlib.Path(sys.argv[1]).resolve()).as_posix())\n"
    )
    completed = subprocess.run(
        [sys.executable, "-I", "-c", check, str(root), name], capture_output=True, text=True, timeout=TIMEOUT, check=True
    )
    return completed.stdout.strip()


def test_an_absolute_import_spelling_underscores_does_not_reach_a_directory_with_a_dash(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {"app.py": ABSOLUTE, "pkg/__init__.py": "", "pkg/my-sub/__init__.py": "", "pkg/my-sub/helper.py": RUN},
    )

    analysis = engine.analyze_project(root, PLUGINS)

    assert cpython_imports(root, "pkg.my_sub.helper") == "ModuleNotFoundError"
    assert analysis.graph.imports("app") == {"pkg"}
    assert located(analysis, root) == []


def test_an_absolute_import_reaches_only_the_directory_it_spells_beside_one_with_a_dash(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {
            "app.py": ABSOLUTE,
            "pkg/__init__.py": "",
            "pkg/my-sub/__init__.py": "",
            "pkg/my-sub/helper.py": HARMLESS,
            "pkg/my_sub/__init__.py": "",
            "pkg/my_sub/helper.py": RUN,
        },
    )

    analysis = engine.analyze_project(root, PLUGINS)

    assert cpython_imports(root, "pkg.my_sub.helper") == "pkg/my_sub/helper.py"
    assert analysis.graph.imports("app") == {"pkg.my_sub.helper"}
    assert located(analysis, root) == [("command-injection", "app.py", 3)]


def test_an_absolute_import_of_a_directory_with_underscores_keeps_its_finding(tmp_path: Path) -> None:
    root = project(tmp_path, {"app.py": ABSOLUTE, "pkg/__init__.py": "", "pkg/my_sub/__init__.py": "", "pkg/my_sub/helper.py": RUN})

    analysis = engine.analyze_project(root, PLUGINS)

    assert cpython_imports(root, "pkg.my_sub.helper") == "pkg/my_sub/helper.py"
    assert located(analysis, root) == [("command-injection", "app.py", 3)]


def test_an_import_spelling_a_file_name_with_underscores_does_not_reach_it(tmp_path: Path) -> None:
    root = project(tmp_path, {"my-script.py": RUN, "app.py": "import my_script\n\n\ndef view():\n    my_script.run(input())\n"})

    analysis = engine.analyze_project(root, PLUGINS)

    assert analysis.graph.imports("app") == frozenset()
