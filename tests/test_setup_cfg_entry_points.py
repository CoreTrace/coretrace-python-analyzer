"""The entry points a ``setup.cfg`` declares, read as setuptools and pbr read them.

A group holds a ``name = object`` entry a line or, for setuptools and not for pbr, entries
separated by commas on a single line. A name may hold spaces, signs and colons. The file
is read in full or not at all: an entry without an equals sign or without an object, a
percent sign, an option that takes the entries from elsewhere or a script file makes it
unreadable, the valid entries beside included.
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

# ``run`` calls the two others with constants alone: both keep a fact in a closed world
# unless the packaging says more.
APP = "def main(argv=None):\n    return argv\n\n\ndef helper(name):\n    return name\n\n\ndef run():\n    main(None)\n    return helper('app')\n"

OPTIONS = "[metadata]\nname = app\n\n[options]\npackages = find:\n"
GROUPS = OPTIONS + "\n[options.entry_points]\n"
SCRIPTS = GROUPS + "console_scripts =\n    valid = app:run\n"
PBR = "[metadata]\nname = app\n\n[files]\npackages = app\n\n[entry_points]\n"

# Each declares ``app:main``, and never ``app:helper``.
MAIN = {
    "a line": GROUPS + "console_scripts =\n    other = app:main\n",
    "a single line": GROUPS + "console_scripts = other = app:main\n",
    "lines that end with a carriage return": (GROUPS + "console_scripts =\n    other = app:main\n").replace("\n", "\r"),
    "a colon after the group": GROUPS + "console_scripts:\n    other = app:main\n",
    "no space around the equals sign": GROUPS + "console_scripts =\n    other=app:main\n",
    "spaces around the colon": GROUPS + "console_scripts =\n    other = app : main\n",
    "extras": GROUPS + "console_scripts =\n    other = app:main [a, b]\n",
    "a comment between the lines": GROUPS + "console_scripts =\n    # The command.\n    other = app:main\n",
    "a comment after the equals sign": GROUPS + "console_scripts = # The command line.\n    other = app:main\n",
    "a comment after a comma": GROUPS + "console_scripts = other = app:main, # The command line.\n",
    "a comment alone in a group": GROUPS + "gui_scripts = # None yet.\nconsole_scripts =\n    other = app:main\n",
    "an entry after a comment and a form feed": GROUPS + "console_scripts = # The command line.\f other = app:main\n",
    "a name with a space": GROUPS + "console_scripts =\n    the other = app:main\n",
    "a name with a plus sign": GROUPS + "console_scripts =\n    c++other = app:main\n",
    "a name with a colon": GROUPS + "app.plugins =\n    a:b = app:main\n",
    "an interpolation in another section": SCRIPTS.replace("app:run", "app:main") + "\n[tool:pytest]\nname = app\naddopts = --cov=%(name)s\n",
    "a global option of another kind": GROUPS + "console_scripts =\n    other = app:main\n\n[global]\nverbose = 1\n",
    "a group by default": "[DEFAULT]\napp.plugins = other = app:main\n\n" + SCRIPTS,
    "a group beside an empty one": GROUPS + "gui_scripts =\nconsole_scripts =\n    other = app:main\n",
    # setuptools tells groups and extras apart by case.
    "groups whose names differ by case": GROUPS + "App.plugins =\n    valid = app:run\napp.plugins =\n    other = app:main\n",
    "a default group whose name differs by case": "[DEFAULT]\nApp.plugins = other = app:main\n\n" + GROUPS + "app.plugins = valid = app:run\n",
    "extras whose names differ by case": OPTIONS
    + "\n[options.extras_require]\nPDF = reportlab\npdf = reportlab\n\n[options.entry_points]\nconsole_scripts =\n    other = app:main\n",
    "options left empty": OPTIONS + "scripts =\nentry_points =\n" + GROUPS.removeprefix(OPTIONS) + "console_scripts =\n    other = app:main\n",
    "the section of pbr": PBR + "console_scripts =\n    other = app:main\n",
    "a comma within extras on a single line, with pbr": PBR + "console_scripts = other = app:main [a, b]\n",
}
UNREADABLE = {
    "a name alone": SCRIPTS + "    other\n",
    "an object alone": SCRIPTS + "    app:main\n",
    "a name without its object": SCRIPTS + "    other =\n",
    "a call": SCRIPTS + "    other = app:main()\n",
    "a module that is not an identifier": SCRIPTS + "    other = my-app:main\n",
    "a comment after the object": SCRIPTS + "    other = app:main  # The command.\n",
    "a semicolon after the equals sign": GROUPS + "console_scripts = ; The command line.\n    other = app:main\n",
    "a comma within extras on a single line": GROUPS + "console_scripts = other = app:main [a, b]\n",
    "entries separated by commas, with pbr": PBR + "console_scripts = valid = app:run, other = app:main\n",
    "a percent sign": SCRIPTS + "    100% = app:main\n",
    "a group given twice": GROUPS + "console_scripts = other = app:main\nconsole_scripts = valid = app:run\n",
    "a group without a value": SCRIPTS + "gui_scripts\n",
    # Interpolations nested in one another take exponential time: none is expanded.
    "an interpolated group": GROUPS + "app.plugins = other = app:main\nconsole_scripts = %(app.plugins)s\n",
    "entries in another file": OPTIONS + "entry_points = file: entry_points.txt\n",
    "entries in another file, with a dash": OPTIONS + "entry-points = file: entry_points.txt\n",
    "entries as a text": OPTIONS + "entry_points =\n    [console_scripts]\n    other = app:main\n",
    # Sections setuptools takes for ``[options]`` and ``[options.entry_points]``.
    "a section with two dots": OPTIONS + "\n[options..entry_points]\nconsole_scripts =\n    other = app:main\n",
    "a section without its dot": OPTIONS + "\n[optionsentry_points]\nconsole_scripts =\n    other = app:main\n",
    "script files in a section with a dot after it": SCRIPTS + "\n[options.]\nscripts = bin/tool\n",
    # Older versions of setuptools read these two, and current ones refuse them.
    "entries in a section with a dot after it": OPTIONS + "\n[options.entry_points.]\nconsole_scripts =\n    other = app:main\n",
    "entries in a section that says options twice": OPTIONS + "\n[options.optionsentry_points]\nconsole_scripts =\n    other = app:main\n",
    # Every option of ``[global]`` is an attribute of the distribution.
    "entries as a global option": SCRIPTS + "\n[global]\nentry_points =\n    [console_scripts]\n    other = app:main\n",
    "entries as a global option, with a dash": SCRIPTS + "\n[global]\nentry-points =\n    [console_scripts]\n    other = app:main\n",
    "script files as a global option": SCRIPTS + "\n[global]\nscripts = t\n",
    "script files": SCRIPTS.replace("packages = find:", "packages = find:\nscripts = bin/tool"),
    "entries in another file, in capitals": OPTIONS + "Entry_Points = file: entry_points.txt\n",
    "script files, in capitals": OPTIONS + "Scripts = bin/tool\n",
    "script files of pbr, in capitals": "[files]\npackages = app\nScripts =\n    bin/tool\n",
    "script files by default, under an empty option that differs by case": "[DEFAULT]\nScripts = bin/tool\n\n" + OPTIONS + "scripts =\n",
    "script files of pbr": "[files]\npackages = app\nscripts =\n    bin/tool\n",
}


def project(root: Path, setup_cfg: str) -> Path:
    (root / "setup.cfg").write_text(setup_cfg, encoding="utf-8")
    (root / "app.py").write_text(APP, encoding="utf-8")
    return root


def span(root: Path, name: str) -> SourceSpan:
    path = (root / "app.py").resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(module) if f.name == name]
    return function.span


@pytest.mark.parametrize("setup_cfg", MAIN.values(), ids=MAIN.keys())
def test_an_entry_is_read_as_setuptools_reads_it(tmp_path: Path, setup_cfg: str) -> None:
    root = project(tmp_path, setup_cfg)

    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert SymbolId("python.app.main") in declared_entry_points(root)[0]
    assert declared_entry_points(root)[1] == ()
    assert closed.reason(span(root, "main")) == "named by an entry point of the package"
    assert closed.fact(span(root, "helper"), 0) is not None


@pytest.mark.parametrize("comma", [", ", ",", ", , "])
def test_entries_separated_by_commas_on_a_single_line_are_all_read(tmp_path: Path, comma: str) -> None:
    root = project(tmp_path, GROUPS + f"console_scripts = valid = app:run{comma}other = app:main\n")

    assert declared_entry_points(root) == ((SymbolId("python.app.main"), SymbolId("python.app.run")), ())


def test_the_sections_of_setuptools_and_of_pbr_are_both_read(tmp_path: Path) -> None:
    root = project(tmp_path, SCRIPTS + "\n[entry_points]\nconsole_scripts =\n    other = app:main\n")

    assert declared_entry_points(root) == ((SymbolId("python.app.main"), SymbolId("python.app.run")), ())


def test_a_module_alone_makes_its_functions_unknown_in_a_closed_world(tmp_path: Path) -> None:
    root = project(tmp_path, GROUPS + "pytest11 =\n    app = app\n")

    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((SymbolId("python.app"),), ())
    assert closed.reason(span(root, "helper")) == "its module is handed on in the packaging"


@pytest.mark.parametrize("setup_cfg", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_a_file_not_read_in_full_leaves_every_call_unknown_in_both_worlds(tmp_path: Path, setup_cfg: str) -> None:
    root = project(tmp_path, setup_cfg)

    opened = engine.analyze_project(root, []).parameter_facts
    closed = engine.analyze_project(root, [], world=AnalysisWorld.CLOSED).parameter_facts

    assert declared_entry_points(root) == ((), ("setup.cfg",))
    for name in ("main", "helper"):
        assert opened.reason(span(root, name)) == "open world: code outside the project may call it"
        assert closed.reason(span(root, name)) == "setup.cfg could not be analysed"


def test_each_packaging_file_is_read_on_its_own(tmp_path: Path) -> None:
    root = project(tmp_path, SCRIPTS + "    other\n")
    (root / "pyproject.toml").write_text('[project.scripts]\napp = "app:main"\n', encoding="utf-8")

    assert declared_entry_points(root) == ((SymbolId("python.app.main"),), ("setup.cfg",))
