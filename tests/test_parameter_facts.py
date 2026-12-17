"""What every call of a project function passes to each of its parameters.

Once every module is analysed, the engine resolves each call to the project's functions
by the names its modules are imported by, as it resolves summaries, and establishes for
each parameter the constants every call passes, following a caller's own parameters to
what its callers pass, recursion included. A fact holds only when every call of the
function is known: in an open world, the default, code outside the project may call any
module-level function, so only functions nested in another and called there directly
have facts; in a closed world, declared with ``world=AnalysisWorld.CLOSED``, the project
is the whole program.
"""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, ParameterFact, ParameterFacts
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.source import SourceManager, SourceSpan

HELPERS = "def unpack(path, name):\n    return path, name\n"


def project(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def analyse(root: Path, files: dict[str, str], world: AnalysisWorld = AnalysisWorld.CLOSED) -> ParameterFacts:
    return engine.analyze_project(project(root, files), [], world=world).parameter_facts


def span(root: Path, relative: str, name: str) -> SourceSpan:
    path = (root / relative).resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    (function,) = [f for f in analyzable_functions(module) if f.name == name]
    return function.span


def values(facts: ParameterFacts, function: SourceSpan, index: int) -> frozenset[str] | None | str:
    """The constants a fact gives, ``None`` when it records none, ``"unknown"`` without one."""

    fact = facts.fact(function, index)
    return "unknown" if fact is None else fact.values


def test_the_world_is_open_unless_declared_closed(tmp_path: Path) -> None:
    assert engine.analyze_project(project(tmp_path, {"app.py": ""}), []).parameter_facts.world is AnalysisWorld.OPEN


def test_every_call_of_a_module_function_passing_constants_gives_its_parameter_those(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/helpers.py": HELPERS,
            "app/caller.py": (
                "from app.helpers import unpack\n"
                "def install(path):\n"
                "    unpack(path, 'project')\n"
                "def update(path):\n"
                "    unpack(path, name='other')\n"
            ),
        },
    )
    unpack = span(tmp_path, "app/helpers.py", "unpack")

    assert facts.fact(unpack, 1) == ParameterFact(frozenset({"'project'", "'other'"}))
    assert values(facts, unpack, 0) == "unknown"
    assert facts.reason(unpack) is None


def test_one_call_passing_an_unknown_value_leaves_the_parameter_unknown(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "helpers.py": HELPERS,
            "caller.py": (
                "import helpers\n"
                "def install(path):\n"
                "    helpers.unpack(path, 'project')\n"
                "    helpers.unpack(path, path.name)\n"
            ),
        },
    )

    assert values(facts, span(tmp_path, "helpers.py", "unpack"), 1) == "unknown"


def test_defaults_keywords_and_module_strings_are_what_a_call_passes(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app.py": (
                "NAME = 'named'\n"
                "def unpack(path, name='default', *rest, mode=None, **options):\n"
                "    return path, name, rest, mode, options\n"
                "def computed(path, name=str(1)):\n"
                "    return path, name\n"
                "def install(path):\n"
                "    unpack(path)\n"
                "    unpack(path, NAME, mode='r')\n"
                "    unpack(path, name='keyword')\n"
                "    computed(path)\n"
            ),
        },
    )
    unpack = span(tmp_path, "app.py", "unpack")

    assert values(facts, unpack, 1) == frozenset({"'default'", "'named'", "'keyword'"})
    assert values(facts, unpack, 2) == "unknown"
    assert values(facts, unpack, 3) == frozenset({"None", "'r'"})
    assert values(facts, unpack, 4) == "unknown"
    assert values(facts, span(tmp_path, "app.py", "computed"), 1) == "unknown"


def test_a_call_unpacking_arguments_leaves_every_parameter_unknown(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {"app.py": HELPERS + "def install(args):\n    unpack('a', 'b')\n    unpack(*args)\n"},
    )

    assert values(facts, span(tmp_path, "app.py", "unpack"), 1) == "unknown"


def test_a_constant_too_long_to_record_is_a_fact_without_values(tmp_path: Path) -> None:
    long = "x" * 80
    facts = analyse(tmp_path, {"app.py": HELPERS + f"def install():\n    unpack('a', '{long}')\n"})

    assert facts.fact(span(tmp_path, "app.py", "unpack"), 1) == ParameterFact(None)


def test_a_parameter_passed_on_holds_what_the_callers_of_its_function_pass(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app.py": HELPERS
            + "def install(path, name):\n"
            "    return unpack(path, name)\n"
            "def main():\n"
            "    install('archive.zip', 'project')\n"
            "    install('other.zip', name='other')\n",
        },
    )

    assert values(facts, span(tmp_path, "app.py", "unpack"), 1) == frozenset({"'project'", "'other'"})
    assert values(facts, span(tmp_path, "app.py", "unpack"), 0) == frozenset({"'archive.zip'", "'other.zip'"})


def test_recursion_passes_on_only_what_the_other_calls_bring(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app.py": (
                "def walk(path, depth):\n"
                "    return walk(path, depth) if path else ping(path, depth)\n"
                "def ping(path, depth):\n"
                "    return pong(path, depth)\n"
                "def pong(path, depth):\n"
                "    return ping(path, depth)\n"
                "def main():\n"
                "    walk('a', 1)\n"
            ),
        },
    )

    assert values(facts, span(tmp_path, "app.py", "walk"), 1) == frozenset({"1"})
    assert values(facts, span(tmp_path, "app.py", "ping"), 1) == frozenset({"1"})
    assert values(facts, span(tmp_path, "app.py", "pong"), 1) == frozenset({"1"})


def test_calls_through_package_names_and_reexports_count(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app/__init__.py": "from app.helpers import unpack as extract\n",
            "app/helpers.py": HELPERS,
            "app/first.py": "from . import helpers\ndef run(path):\n    helpers.unpack(path, 'first')\n",
            "app/second.py": "import app.helpers as h\ndef run(path):\n    h.unpack(path, 'second')\n",
            "app/third.py": "from app import extract\ndef run(path):\n    extract(path, 'third')\n",
        },
    )

    assert values(facts, span(tmp_path, "app/helpers.py", "unpack"), 1) == frozenset(
        {"'first'", "'second'", "'third'"}
    )


def test_an_open_world_knows_the_calls_of_nested_functions_only(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app.py": HELPERS
            + "def install(path):\n"
            "    unpack(path, 'project')\n"
            "    def inner(name):\n"
            "        return name\n"
            "    return inner('nested')\n",
        },
        AnalysisWorld.OPEN,
    )

    assert facts.world is AnalysisWorld.OPEN
    assert values(facts, span(tmp_path, "app.py", "unpack"), 1) == "unknown"
    assert facts.reason(span(tmp_path, "app.py", "unpack")) == "open world: code outside the project may call it"
    assert values(facts, span(tmp_path, "app.py", "inner"), 0) == frozenset({"'nested'"})
