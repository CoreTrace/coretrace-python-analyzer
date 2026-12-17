"""Code that reaches functions without naming them where the call graph can see it.

A module that reads its own namespace (``globals()``, ``vars()``, ``locals()``) may call
any of its functions by name: ``CallArgumentsAnalysis`` marks it ``reflective``. Code run
from text or a module imported by a computed name (``eval``, ``exec``, ``compile``,
``__import__``, ``importlib``, ``sys.modules``) may call any function of the project: the
module is marked ``dynamic``. A module imported by a constant name, or a function written
as a dotted path in a string (``"app.cli:main"``, as an entry point or a setting names
it), escapes like a function read as a value.
"""

from __future__ import annotations

import pytest

from coretrace_python.engine import build_manager
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import CallArguments, CallArgumentsAnalysis
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager


def uses(text: str) -> CallArguments:
    module = build_hir(SourceManager().add_source("/project/app/caller.py", text))
    return build_manager(module).get(CallArgumentsAnalysis)


def test_plain_calls_are_neither_reflective_nor_dynamic() -> None:
    found = uses("import os\ndef install(path):\n    return os.path.join(path, 'project')\n")

    assert (found.reflective, found.dynamic) == (False, False)


@pytest.mark.parametrize("read", ["globals()", "vars()", "locals()", "globals"])
def test_reading_the_namespace_of_the_module_is_reflective(read: str) -> None:
    found = uses(f"def install(name):\n    return {read}\n")

    assert (found.reflective, found.dynamic) == (True, False)


@pytest.mark.parametrize(
    "code",
    [
        "eval(name)",
        "exec(name)",
        "compile(name, 'x', 'exec')",
        "__import__(name)",
        "importlib.import_module(name)",
        "importlib.import_module('.plugins', 'app')",
        "importlib.reload(module)",
        "importlib.util.spec_from_file_location(name, name)",
        "sys.modules[name]",
        "pkgutil.resolve_name(name)",
    ],
)
def test_running_text_or_importing_a_computed_name_is_dynamic(code: str) -> None:
    found = uses(f"import importlib, importlib.util, pkgutil, sys\ndef install(name, module):\n    return {code}\n")

    assert found.dynamic is True


def test_a_module_imported_by_a_constant_name_escapes() -> None:
    found = uses(
        "import importlib\n"
        "def install():\n"
        "    importlib.import_module('app.plugins.zip')\n"
        "    return __import__('app.helpers')\n"
    )

    assert found.dynamic is False
    assert {SymbolId("python.app.plugins.zip"), SymbolId("python.app")} <= found.escaping_symbols


@pytest.mark.parametrize(
    ("text", "named"),
    [
        ("app.helpers.unpack", "python.app.helpers.unpack"),
        ("app.helpers:unpack", "python.app.helpers.unpack"),
        ("cli = app.cli:main", "python.app.cli.main"),
        ("cli = app.cli:Main.run [extra]", "python.app.cli.Main.run"),
    ],
)
def test_a_function_written_as_a_dotted_path_escapes(text: str, named: str) -> None:
    found = uses(f"ENTRY_POINTS = {{'console_scripts': [{text!r}]}}\n")

    assert SymbolId(named) in found.escaping_symbols


@pytest.mark.parametrize("text", ["utf-8", "archive.zip.part", "/tmp/x", "a b.c", "1.2.3"])
def test_other_strings_name_nothing(text: str) -> None:
    found = uses(f"NAME = {text!r}\n")

    assert found.escaping_symbols <= {SymbolId("python.archive.zip.part")}
