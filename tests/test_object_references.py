"""What an entry point names: ``module`` or ``module:attribute``, then optional extras.

Each part is made of letters, digits and underscores, as what reads the metadata takes
it: a module that starts with a digit is one, which a host application imports by its
name. A string written otherwise names nothing the engine can read, so what the file
declares is unknown and the whole file is unreadable: it used to be skipped, the entries
beside it being read. A module alone is a reference too, as a pytest plugin writes it:
the host application may call any function of that module.

An entry point that names nothing of the project, by the names the engine gives its
modules, may still be one of its functions, by the name the packaging gives them.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, ParameterFacts, declared_entry_points
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager, SourceSpan

# ``run`` calls the two others with constants alone: both keep a fact in a closed world
# unless the packaging says more.
APP = "def main(argv=None):\n    return argv\n\n\ndef helper(name):\n    return name\n\n\ndef run():\n    main(None)\n    return helper('app')\n"
OPEN = "open world: code outside the project may call it"

SECTIONS = ("[project.scripts]", "[project.entry-points.pytest11]", "[tool.poetry.scripts]", "[tool.poetry.plugins.pytest11]")
REFERENCES = {
    "app:main": "python.app.main",
    " app : main ": "python.app.main",
    "app:main[x]": "python.app.main",
    "app:main [x, y]": "python.app.main",
    "app:main [x] [y]": "python.app.main",
    "app:main [x] ": "python.app.main",
    "app:main []": "python.app.main",
    "app:App.main": "python.app.App.main",
    "app:main\\n": "python.app.main",
    "app": "python.app",
    "app [x]": "python.app",
    "app.plugin": "python.app.plugin",
    "app.sub.cli:main": "python.app.sub.cli.main",
    "app.2x:main": "python.app.__esc_2x.main",
    "app:1main": "python.app.__esc_1main",
    "app:élan": "python.app.élan",
    "élan.cli:main": "python.élan.cli.main",
    "app.élan:main": "python.app.élan.main",
    # A project package named ``python``, whose symbols keep the name.
    "python.cli:main": "python.python.cli.main",
    "python.cli": "python.python.cli",
}
NOT_REFERENCES = (
    "",
    "  ",
    "app:",
    ":main",
    "app:main()",
    "app main",
    "x = app:main",
    "my-app:main",
    "app:main:x",
    "app..cli:main",
    ".app:main",
    "app:main.",
    "app:main [x",
    "app:main [x] y",
    # Python reads the names of a script in normal form (NFKC), so it would call
    # ``\u03bcmain`` and ``main``, which the file does not name.
    "app:\\u00b5main",
    "app:\\uff4dain",
    # pip cuts a name at the middle dot, so the script would call ``col``.
    "app:col·lecció",
    # As the metadata would write them, the end of one entry and another.
    "app:run [x\\nother = app:main\\n]",
    "app\\n:main",
    "app:main\\u2028[x]",
    "\\napp:main",
)


def project(root: Path, pyproject: str, module: str = "app.py") -> Path:
    (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    path = root / module
    path.parent.mkdir(exist_ok=True)
    path.write_text(APP, encoding="utf-8")
    return root


def closed_world(root: Path) -> ParameterFacts:
    return engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts


def span(root: Path, name: str, module: str = "app.py") -> SourceSpan:
    path = (root / module).resolve()
    tree = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(tree) if f.name == name]
    return function.span


@pytest.mark.parametrize("reference", REFERENCES)
@pytest.mark.parametrize("section", SECTIONS)
def test_an_object_reference_is_read(tmp_path: Path, section: str, reference: str) -> None:
    root = project(tmp_path, f'{section}\nother = "{reference}"\n')

    assert declared_entry_points(root) == ((SymbolId(REFERENCES[reference]),), ())


@pytest.mark.parametrize("reference", NOT_REFERENCES)
@pytest.mark.parametrize("section", SECTIONS)
def test_any_other_string_makes_the_whole_file_unreadable(tmp_path: Path, section: str, reference: str) -> None:
    root = project(tmp_path, f'{section}\nvalid = "app:run"\nother = "{reference}"\n')

    assert declared_entry_points(root) == ((), ("pyproject.toml",))


def test_a_string_that_names_nothing_leaves_every_call_unknown_in_both_worlds(tmp_path: Path) -> None:
    root = project(tmp_path, '[project.scripts]\nvalid = "app:run"\nother = "my-app:main"\n')

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    for name in ("main", "helper"):
        assert opened.reason(span(root, name)) == OPEN
        assert closed.reason(span(root, name)) == "pyproject.toml could not be analysed"


@pytest.mark.parametrize("section", ["[project.entry-points.pytest11]", "[tool.poetry.plugins.pytest11]"])
def test_a_plugin_that_is_a_module_makes_its_functions_unknown_in_both_worlds(tmp_path: Path, section: str) -> None:
    root = project(tmp_path, f'{section}\napp = "app"\n')

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    for name in ("main", "helper"):
        assert opened.reason(span(root, name)) == OPEN
        assert closed.reason(span(root, name)) == "its module is handed on in the packaging"
        assert closed.fact(span(root, name), 0) is None


def test_a_plugin_that_is_a_module_of_a_package_named_python_makes_its_functions_unknown(tmp_path: Path) -> None:
    root = project(tmp_path, '[project.entry-points.pytest11]\napp = "python.cli"\n', "python/cli.py")
    (root / "python" / "__init__.py").write_text("", encoding="utf-8")

    closed = closed_world(root)

    for name in ("main", "helper"):
        assert closed.reason(span(root, name, "python/cli.py")) == "its module is handed on in the packaging"


# The package may be installed under another name than its directory's.
@pytest.mark.parametrize("reference", ["installed.cli:main", "installed.cli", "elsewhere:main"])
def test_an_entry_point_that_names_nothing_known_leaves_every_call_unknown_in_both_worlds(tmp_path: Path, reference: str) -> None:
    root = project(tmp_path, f'[project.scripts]\nvalid = "cli:run"\nother = "{reference}"\n', "app/cli.py")

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    (lost,) = set(declared_entry_points(root)[0]) - {SymbolId("python.cli.run")}
    for name in ("main", "helper"):
        assert opened.reason(span(root, name, "app/cli.py")) == OPEN
        assert closed.reason(span(root, name, "app/cli.py")) == f"the entry point {lost} names nothing known"
        assert closed.fact(span(root, name, "app/cli.py"), 0) is None


# Whoever may call the functions of the module cannot call the one nested in ``call``.
@pytest.mark.parametrize("entry", ['"elsewhere:main"', "{}"])
def test_an_entry_point_that_is_not_known_leaves_a_nested_function_its_facts(tmp_path: Path, entry: str) -> None:
    root = project(tmp_path, f"[project.scripts]\nother = {entry}\n")
    nested = "\n\ndef call():\n    def nested(name):\n        return name\n\n    return nested('app')\n"
    (root / "app.py").write_text(APP + nested, encoding="utf-8")

    closed = closed_world(root)

    assert closed.fact(span(root, "helper"), 0) is None
    assert closed.fact(span(root, "nested"), 0) is not None


# The engine knows ``app``, and reads none of the modules named below it: one of a
# directory the analysis skips, a compiled one.
@pytest.mark.parametrize(
    ("package", "reference", "lost"),
    [
        ("", "app.build.cli:main", "app.build.cli.main"),
        ("", "app.compiled:main", "app.compiled.main"),
        ("", "app.compiled", "app.compiled"),
        ("from app.compiled import main\n", "app:main", "app.main"),
        ("import app.core as main\n", "app:main.cli", "app.main.cli"),
        ("from app import main\n", "app:main", "app.main"),
    ],
)
def test_an_entry_point_a_known_package_does_not_hold_leaves_every_call_unknown_in_both_worlds(
    tmp_path: Path, package: str, reference: str, lost: str
) -> None:
    root = project(tmp_path, f'[project.scripts]\nother = "{reference}"\n', "app/core.py")
    (root / "app" / "__init__.py").write_text(package, encoding="utf-8")

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    for name in ("main", "helper"):
        assert opened.reason(span(root, name, "app/core.py")) == OPEN
        assert closed.reason(span(root, name, "app/core.py")) == f"the entry point python.{lost} names nothing known"


# Which of the two the packaging installs is not known.
def test_an_entry_point_only_one_of_two_modules_of_its_name_holds_leaves_every_call_unknown(tmp_path: Path) -> None:
    root = project(tmp_path, '[project.scripts]\nother = "app:App.main"\n', "lib/app.py")
    (root / "lib" / "app.py").write_text(APP + "class App:\n    pass\n", encoding="utf-8")
    (root / "tools").mkdir()
    (root / "tools" / "app.py").write_text("", encoding="utf-8")

    closed = closed_world(root)

    assert closed.reason(span(root, "helper", "lib/app.py")) == "the entry point python.app.App.main names nothing known"


@pytest.mark.parametrize("bound", ["class App:\n    pass\n", "App = object()\n"])
def test_an_entry_point_within_what_a_module_binds_leaves_the_other_functions_their_facts(tmp_path: Path, bound: str) -> None:
    root = project(tmp_path, '[project.scripts]\nother = "app.core:App.main"\n', "app/core.py")
    (root / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "app" / "core.py").write_text(APP + bound, encoding="utf-8")

    closed = closed_world(root)

    assert closed.fact(span(root, "main", "app/core.py"), 0) is None
    assert closed.fact(span(root, "helper", "app/core.py"), 0) is not None


def test_an_entry_point_that_is_an_attribute_of_a_function_names_the_function_in_both_worlds(tmp_path: Path) -> None:
    root = project(tmp_path, '[project.scripts]\nother = "app:main.__call__"\n')

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    assert opened.reason(span(root, "main")) == OPEN
    assert closed.reason(span(root, "main")) == "named by an entry point of the package"
    assert closed.fact(span(root, "helper"), 0) is not None


@pytest.mark.parametrize(
    ("pyproject", "importer"),
    [
        ('[project.entry-points.pytest11]\nother = "plugin"\n', "plugin"),
        ('[project.entry-points.pytest11]\nother = "package"\n', "package.hooks"),
        ('[build-system]\nrequires = []\nbuild-backend = "plugin"\nbackend-path = ["."]\n', "plugin"),
    ],
    ids=["a plugin", "a package of plugins", "a build backend"],
)
def test_a_module_named_alone_makes_the_functions_it_imports_unknown_in_both_worlds(
    tmp_path: Path, pyproject: str, importer: str
) -> None:
    root = project(tmp_path, pyproject)
    (root / "package").mkdir()
    (root / "package" / "__init__.py").write_text("", encoding="utf-8")
    (root / f"{importer.replace('.', '/')}.py").write_text("from app import main\n", encoding="utf-8")

    opened = engine.analyze_project(root, []).parameter_facts
    closed = closed_world(root)

    assert opened.reason(span(root, "main")) == OPEN
    assert closed.reason(span(root, "main")) == f"imported by {importer}, which is handed on in the packaging"
    assert closed.fact(span(root, "helper"), 0) is not None


def test_an_entry_point_of_a_package_named_python_names_its_function(tmp_path: Path) -> None:
    root = project(tmp_path, '[project.scripts]\napp = "python.cli:main"\n', "python/cli.py")
    (root / "python" / "__init__.py").write_text("", encoding="utf-8")

    closed = closed_world(root)

    assert closed.reason(span(root, "main", "python/cli.py")) == "named by an entry point of the package"
    assert closed.fact(span(root, "helper", "python/cli.py"), 0) is not None
