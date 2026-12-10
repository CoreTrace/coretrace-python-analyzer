"""Imports through directories whose name is not a Python identifier, such as
``tests/test-extensions`` or ``pkg/my-sub`` (issue #295).

Such a module keeps its name, ``pkg.my-sub.helper``, which ``importlib`` imports even
though no import statement can spell it. A relative import from it resolves against
that name and reaches the module beside it; the symbol it binds names the object as
the module's project symbols do, escaped so that ``my-sub`` and ``my_sub`` stay two
modules. An absolute import resolves by what it spells only: ``pkg.my_sub`` is
``pkg/my_sub`` or nothing, never ``pkg/my-sub``, as CPython has it. Nor is a file name
spelled with underscores.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.semantic.identity import SymbolId
from coretrace_python.semantic.imports import analyze_imports
from coretrace_python.semantic.scopes import analyze_scopes
from coretrace_python.source import SourceManager

PLUGINS = [engine.BUNDLED_PLUGINS]
TIMEOUT = 60

RUN = "import os\ndef run(command):\n    os.system(command)\n"
HARMLESS = "def run(command):\n    return command\n"
VIEW = "from .helper import run\ndef view():\n    run(input())\n"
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


def test_a_relative_import_binds_the_project_symbol_and_keeps_the_path_it_resolves() -> None:
    module = build_hir(SourceManager().add_source("view.py", VIEW, module_name="pkg.my-sub.view"))
    scopes = analyze_scopes(module)

    table = analyze_imports(module, scopes)

    assert table.bindings(scopes.module_scope.id) == {"run": SymbolId("python.pkg.__esc_my_2d_sub.helper.run")}
    assert table.targets() == ("pkg.my-sub.helper.run",)


def test_a_relative_import_inside_a_directory_whose_name_is_not_an_identifier_resolves(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {"pkg/__init__.py": "", "pkg/my-sub/__init__.py": "", "pkg/my-sub/helper.py": RUN, "pkg/my-sub/view.py": VIEW},
    )

    analysis = engine.analyze_project(root, PLUGINS)

    assert analysis.graph.imports("pkg.my-sub.view") == {"pkg.my-sub.helper"}
    assert located(analysis, root) == [("command-injection", "pkg/my-sub/view.py", 3)]
    (finding,) = analysis.findings
    assert any("pkg.my-sub.helper.run" in related.message for related in finding.related)


def test_a_module_reaching_both_a_dash_and_an_underscore_directory_keeps_their_functions_apart(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/my-sub/__init__.py": "",
            "pkg/my-sub/helper.py": HARMLESS,
            "pkg/my-sub/view.py": (
                "from .helper import run\n"
                "from pkg.my_sub.helper import run as other\n"
                "def view():\n"
                "    run(input())\n"
                "    marker = 0\n"
                "    other(input())\n"
            ),
            "pkg/my_sub/__init__.py": "",
            "pkg/my_sub/helper.py": RUN,
        },
    )

    analysis = engine.analyze_project(root, PLUGINS)

    assert analysis.graph.imports("pkg.my-sub.view") == {"pkg.my-sub.helper", "pkg.my_sub.helper"}
    assert located(analysis, root) == [("command-injection", "pkg/my-sub/view.py", 6)]


def test_a_relative_import_below_a_namespace_directory_whose_name_is_not_an_identifier_resolves(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {
            "tests/__init__.py": "",
            "tests/test-extensions/plugin/pkg/__init__.py": VIEW,
            "tests/test-extensions/plugin/pkg/helper.py": RUN,
            "app.py": "import subprocess\ndef run():\n    subprocess.run(input(), shell=True)\n",
        },
    )

    analysis = engine.analyze_project(root, PLUGINS)

    assert analysis.graph.imports("tests.test-extensions.plugin.pkg") == {"tests.test-extensions.plugin.pkg.helper"}
    assert located(analysis, root) == [
        ("command-injection", "app.py", 3),
        ("command-injection", "tests/test-extensions/plugin/pkg/__init__.py", 3),
    ]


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


def test_python_imports_every_module_by_its_name_from_its_root(tmp_path: Path) -> None:
    root = project(
        tmp_path,
        {
            "tests/__init__.py": "",
            "tests/test-extensions/plugin/pkg/__init__.py": "from .helper import VALUE\n",
            "tests/test-extensions/plugin/pkg/helper.py": "VALUE = 1\n",
            "tests/test-extensions/plugin/pkg/sub/deep.py": "from ..helper import VALUE\n",
        },
    )
    graph = engine.analyze_project(root, PLUGINS).graph

    for name in graph.modules:
        imported = graph.source(name).import_names[0]
        expected = Path(str(graph.source(name).source_id)).relative_to(imported.root.resolve()).as_posix()
        assert cpython_imports(imported.root, imported.name) == expected
