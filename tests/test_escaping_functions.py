"""The functions a module hands on, whose calls the project can then no longer list.

``CallArgumentsAnalysis`` reads every name and attribute chain of the module, in the
scope it is evaluated in, decorators and default values included. A function read
otherwise than as the callee of a call that the call graph resolves to it escapes: it
may be called anywhere, with anything. A module's own functions are named as its call
graph names them; any other function, or a module, by its symbol, apart from the
symbols whose attributes are only read, as a module's are.
"""

from __future__ import annotations

from coretrace_python.engine import build_manager
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import CallArguments, CallArgumentsAnalysis
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager


def uses(text: str) -> CallArguments:
    module = build_hir(SourceManager().add_source("/project/app/caller.py", text))
    return build_manager(module).get(CallArgumentsAnalysis)


def symbols(*names: str) -> frozenset[SymbolId]:
    return frozenset(SymbolId(f"python.{name}") for name in names)


def test_functions_only_called_through_resolved_calls_do_not_escape() -> None:
    found = uses(
        "from app import helpers\n"
        "from app.helpers import unpack\n"
        "def local(path):\n"
        "    return path\n"
        "def install(path):\n"
        "    local(path)\n"
        "    unpack(path, 'a')\n"
        "    helpers.unpack(path, 'b')\n"
        "    def inner(name):\n"
        "        return name\n"
        "    return inner('c')\n"
        "if __name__ == '__main__':\n"
        "    install('archive')\n"
    )

    assert found.escaping == frozenset()
    assert found.escaping_symbols == frozenset()
    assert found.inspected_symbols == symbols("app.helpers")


def test_a_function_returned_stored_or_passed_escapes() -> None:
    found = uses(
        "import threading\n"
        "from app.helpers import unpack\n"
        "def local(path):\n"
        "    return path\n"
        "HANDLERS = [local]\n"
        "def install(path):\n"
        "    threading.Thread(target=unpack, args=(path,))\n"
        "    return local if path else None\n"
    )

    assert found.escaping == frozenset({"local"})
    assert symbols("app.helpers.unpack") <= found.escaping_symbols


def test_decorators_defaults_and_class_attributes_hand_functions_on() -> None:
    found = uses(
        "from app.helpers import unpack, register, hook\n"
        "def local(path):\n"
        "    return path\n"
        "@register(local)\n"
        "def decorated(path, handler=unpack):\n"
        "    return handler(path)\n"
        "class Plugin:\n"
        "    run = hook\n"
    )

    assert found.escaping == frozenset({"local"})
    assert symbols("app.helpers.unpack", "app.helpers.hook", "app.helpers.register") <= found.escaping_symbols


def test_a_call_the_call_graph_does_not_resolve_hands_the_function_on() -> None:
    found = uses(
        "def local(path):\n"
        "    return path\n"
        "def install(path):\n"
        "    def inner(name):\n"
        "        return name\n"
        "    def closure():\n"
        "        return inner(path)\n"
        "    return closure()\n"
        "def default(value=local('x')):\n"
        "    return value\n"
    )

    assert found.escaping == frozenset({"install.inner", "local"})


def test_reading_an_attribute_of_a_function_or_the_namespace_of_a_module_hands_it_on() -> None:
    found = uses(
        "from app import helpers\n"
        "def local(path):\n"
        "    return path\n"
        "def install():\n"
        "    helpers.unpack.cache_clear()\n"
        "    return local.__name__, helpers.__dict__\n"
    )

    assert found.escaping == frozenset({"local"})
    assert found.inspected_symbols == symbols("app.helpers", "app.helpers.unpack")
    assert found.escaping_symbols == symbols("app.helpers", "app.helpers.__dict__")


def test_a_name_resolves_in_the_scope_it_is_evaluated_in() -> None:
    found = uses(
        "def local(path):\n"
        "    return path\n"
        "def shadowed(local=local):\n"
        "    return local('x')\n"
        "def parameter(local):\n"
        "    return local\n"
        "class Holder:\n"
        "    local = 1\n"
        "    def method(self):\n"
        "        return local('y')\n"
    )

    assert found.escaping == frozenset({"local"})
