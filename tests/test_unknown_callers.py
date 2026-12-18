"""Functions whose calls the project cannot list, even in a closed world.

What is unknown never proves anything: a parameter has a fact only when every call of
its function is known. Each function the engine cannot vouch for carries the reason,
and its parameters have no fact, whatever the calls the project does make pass.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

import pytest

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld, ParameterFacts
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.plugins import ModelPlugin
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager, SourceSpan
from coretrace_python.taint import EntryPoint, Model

HELPERS = "def unpack(path, name):\n    return path, name\n"
CALLS = "import helpers\ndef install(path):\n    return helpers.unpack(path, 'project')\n"


def project(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def analyse(root: Path, files: dict[str, str], **options: object) -> ParameterFacts:
    analysis = engine.analyze_project(project(root, files), [], world=AnalysisWorld.CLOSED, **options)  # type: ignore[arg-type]
    return analysis.parameter_facts


def span(root: Path, relative: str, name: str, line: int | None = None) -> SourceSpan:
    path = (root / relative).resolve()
    module = build_hir(SourceManager().add_source(str(path), path.read_text(encoding="utf-8")))
    found = [f for f in analyzable_functions(module) if f.name == name and line in (None, f.span.start_line)]
    (function,) = found
    return function.span


def unknown(facts: ParameterFacts, function: SourceSpan) -> str | None:
    """The reason the function's calls are not known; its parameters must have no fact."""

    assert facts.fact(function, 1) is None
    return facts.reason(function)


def test_the_constant_calls_alone_give_a_fact(tmp_path: Path) -> None:
    facts = analyse(tmp_path, {"helpers.py": HELPERS, "caller.py": CALLS})

    assert facts.reason(span(tmp_path, "helpers.py", "unpack")) is None
    assert facts.fact(span(tmp_path, "helpers.py", "unpack"), 1) is not None


@pytest.mark.parametrize(
    ("helpers", "reason"),
    [
        ("import functools\n@functools.cache\n" + HELPERS, "decorated: the decorator may register or replace it"),
        (HELPERS + "def other():\n    return [unpack]\n", "handed on in helpers"),
        (HELPERS + "def other():\n    return globals()['unpack']\n", "helpers reads its own namespace"),
        (HELPERS + "SETTINGS = {'extract': 'helpers.unpack'}\n", "handed on in helpers"),
    ],
)
def test_a_function_the_project_hands_on_or_replaces_has_no_fact(tmp_path: Path, helpers: str, reason: str) -> None:
    facts = analyse(tmp_path, {"helpers.py": helpers, "caller.py": CALLS})

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack")) == reason


def test_a_redefined_function_has_no_fact(tmp_path: Path) -> None:
    """The call graph gives every call of the name to the first definition, which the
    second replaces: the first gathers more calls than it gets, the second none."""

    facts = analyse(tmp_path, {"helpers.py": HELPERS + "def unpack(path, name):\n    return name\n", "caller.py": CALLS})

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack", 3)) == "not bound to its name by def"


@pytest.mark.parametrize(
    ("other", "reason"),
    [
        ("import helpers\ndef run(name):\n    return getattr(helpers, name)\n", "its module is handed on in other"),
        ("import importlib\ndef run(name):\n    return importlib.import_module(name)\n", "dynamic code in other"),
        ("from helpers import *\n", "star-imported in other"),
        ("import helpers\ndef run(path):\n    return helpers.registry.unpack(path, 1)\n", "an unresolved reference in other may name it"),
        ("import threading, helpers\ndef run():\n    threading.Thread(target=helpers.unpack)\n", "handed on in other"),
    ],
)
def test_a_function_another_module_may_reach_unseen_has_no_fact(tmp_path: Path, other: str, reason: str) -> None:
    facts = analyse(tmp_path, {"helpers.py": HELPERS, "caller.py": CALLS, "other.py": other})

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack")) == reason


def test_a_function_never_called_may_be_an_entry_point(tmp_path: Path) -> None:
    facts = analyse(tmp_path, {"helpers.py": HELPERS})

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack")) == "never called in the project"


def test_methods_and_lambdas_have_no_fact(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {
            "app.py": (
                "class Archive:\n"
                "    def unpack(self, name):\n"
                "        return name\n"
                "extract = lambda path, name: name\n"
                "def install():\n"
                "    Archive().unpack('project')\n"
                "    extract('a.zip', 'project')\n"
            ),
        },
    )
    (lambda_,) = [
        f for f in analyzable_functions(build_hir(SourceManager().load_file((tmp_path / "app.py").resolve())))
        if f.name.startswith("lambda_")
    ]

    assert unknown(facts, span(tmp_path, "app.py", "unpack")) == "method: any object of its class or of a subclass may call it"
    assert unknown(facts, lambda_.span) == "not bound to its name by def"


def test_a_file_the_engine_cannot_analyse_may_call_anything(tmp_path: Path) -> None:
    facts = analyse(tmp_path, {"helpers.py": HELPERS, "caller.py": CALLS, "broken.py": "def run(:\n"})

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack")) == "broken.py could not be analysed"


class _Declared(ModelPlugin):
    name: ClassVar[str] = "declared-handlers"
    models: ClassVar[tuple[Model, ...]] = (EntryPoint(SymbolId("python.helpers.unpack"), "event"),)


def test_an_entry_point_a_model_declares_is_called_from_outside(tmp_path: Path) -> None:
    facts = analyse(tmp_path, {"helpers.py": HELPERS, "caller.py": CALLS}, plugins=(_Declared(),))

    assert unknown(facts, span(tmp_path, "helpers.py", "unpack")) == "entry point: event"


def test_a_caller_whose_own_calls_are_unknown_passes_unknown_values(tmp_path: Path) -> None:
    facts = analyse(
        tmp_path,
        {"helpers.py": HELPERS, "caller.py": "import helpers\ndef install(path, name):\n    return helpers.unpack(path, name)\n"},
    )

    assert facts.reason(span(tmp_path, "helpers.py", "unpack")) is None
    assert facts.fact(span(tmp_path, "helpers.py", "unpack"), 1) is None
    assert facts.reason(span(tmp_path, "caller.py", "install")) == "never called in the project"
