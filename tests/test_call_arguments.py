"""What each call of a module passes, as the parameter facts of a project read it.

``CallArgumentsAnalysis`` records, for every call the call graph resolves to a function
of the module or to a symbol, what each argument is: a constant of a built-in type, a
parameter of the caller, or a value the module does not establish. It reads the module
alone, so the cache keeps it under the module's own key, and a call that unpacks
``*args`` or ``**mapping`` is not recorded, since its arguments are not known by
position or keyword.
"""

from __future__ import annotations

from coretrace_python.engine import build_manager
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import (
    CallArgumentsAnalysis,
    ConstantArgument,
    ParameterArgument,
    PassedArguments,
    UnknownArgument,
)
from coretrace_python.source import SourceManager

UNKNOWN = UnknownArgument()


def calls(text: str) -> dict[tuple[str, int], PassedArguments]:
    module = build_hir(SourceManager().add_source("/project/app/caller.py", text))
    recorded = build_manager(module).get(CallArgumentsAnalysis).calls
    return {(call.caller, call.location.start_line): call for call in recorded}


def test_constants_parameters_and_other_values_are_told_apart() -> None:
    found = calls(
        "import helpers\n"
        "NAME = 'project'\n"
        "def install(path, name, *rest):\n"
        "    helpers.unpack(path, 'project', 3, None, b'x', NAME)\n"
        "    helpers.unpack(name, path.lower(), rest)\n"
    )

    assert found[("install", 4)].positional == (
        ParameterArgument(0),
        ConstantArgument("'project'"),
        ConstantArgument("3"),
        ConstantArgument("None"),
        ConstantArgument("b'x'"),
        ConstantArgument("'project'"),
    )
    assert found[("install", 5)].positional == (ParameterArgument(1), UNKNOWN, ParameterArgument(2))


def test_keywords_are_recorded_by_name() -> None:
    found = calls("import helpers\ndef install(path):\n    helpers.unpack(name='project', path=path)\n")

    assert found[("install", 3)].positional == ()
    assert found[("install", 3)].keywords == (("name", ConstantArgument("'project'")), ("path", ParameterArgument(0)))


def test_a_constant_too_long_to_record_is_still_a_constant() -> None:
    found = calls(f"import helpers\ndef install():\n    helpers.unpack('{'x' * 80}')\n")

    assert found[("install", 3)].positional == (ConstantArgument(None),)


def test_a_parameter_rebound_or_captured_is_not_the_callers_parameter() -> None:
    found = calls(
        "import helpers\n"
        "def install(path, name):\n"
        "    name = name.strip()\n"
        "    helpers.unpack(path, name)\n"
        "    def inner(other):\n"
        "        helpers.unpack(other, path)\n"
        "    return inner\n"
    )

    assert found[("install", 4)].positional == (ParameterArgument(0), UNKNOWN)
    assert found[("install.inner", 6)].positional == (ParameterArgument(0), UNKNOWN)


def test_module_string_rebound_is_not_a_constant() -> None:
    found = calls("import helpers\nNAME = 'a'\nNAME = 'b'\ndef install():\n    helpers.unpack(NAME)\n")

    assert found[("install", 5)].positional == (UNKNOWN,)


def test_calls_of_module_functions_are_recorded_and_unresolved_calls_are_not() -> None:
    found = calls(
        "def unpack(path, name):\n"
        "    return path, name\n"
        "def install(path, handler):\n"
        "    unpack(path, 'project')\n"
        "    handler(path)\n"
        "    path.lower()\n"
    )

    assert set(found) == {("install", 4)}
    assert found[("install", 4)].positional == (ParameterArgument(0), ConstantArgument("'project'"))


def test_calls_that_unpack_arguments_are_not_recorded() -> None:
    found = calls(
        "import helpers\n"
        "def install(args, options):\n"
        "    helpers.unpack(*args)\n"
        "    helpers.unpack(**options)\n"
        "    helpers.unpack('a', **{'name': 'b'})\n"
        "    helpers.unpack('a')\n"
    )

    assert set(found) == {("install", 6)}
