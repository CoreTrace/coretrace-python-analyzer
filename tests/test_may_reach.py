"""``may_reach``: whether one point of a function may run after another in one execution,
loops and exception edges included, unless a redefinition runs in between."""

from __future__ import annotations

from coretrace_python import engine
from coretrace_python.analysis import AnalysisManager
from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.ir.defuse import Definition, DefUseAnalysis, Use, may_reach
from coretrace_python.ir.model import Call, FunctionIR, Global
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.source import SourceManager


def function(body: str) -> tuple[FunctionIR, AnalysisManager, nodes.Function]:
    module = build_hir(SourceManager().add_source("flow.py", "def f(c, xs):\n" + body))
    manager = AnalysisManager(module)
    manager.register(*engine.ALL_ANALYSES)
    (found,) = (s for s in module.body if isinstance(s, nodes.Function))
    return manager.get(SSAAnalysis, found), manager, found


def calls(ssa: FunctionIR, name: str) -> list[Call]:
    defs = {i.result: i for b in ssa.blocks for i in b.instructions if i.result is not None}
    return [
        i
        for b in ssa.blocks
        for i in b.instructions
        if isinstance(i, Call) and isinstance(defs.get(i.callee), Global) and defs[i.callee].name == name
    ]


def point(body: str, start: str, end: str) -> tuple[FunctionIR, Use, Use, AnalysisManager, nodes.Function]:
    ssa, manager, found = function(body)
    uses = manager.get(DefUseAnalysis, found)
    (first,), (second,) = calls(ssa, start), calls(ssa, end)
    at: list[Use] = []
    for call in (first, second):
        definition = uses.definition(call.result)
        assert definition.block is not None
        at.append(Use(definition.block, definition.index))
    return ssa, at[0], at[1], manager, found


def test_a_later_point_of_the_block_is_reached_and_an_earlier_one_is_not() -> None:
    ssa, first, second, _, _ = point("    first()\n    second()\n", "first", "second")

    assert may_reach(ssa, first, second)
    assert not may_reach(ssa, second, first)


def test_a_loop_reaches_an_earlier_point_of_its_body_on_the_next_turn() -> None:
    ssa, first, second, _, _ = point("    for x in xs:\n        second()\n        first()\n", "first", "second")

    assert may_reach(ssa, first, second)


def test_a_redefinition_on_every_path_cuts_the_way_back() -> None:
    body = "    for x in xs:\n        d = make()\n        second(d)\n        first(d)\n"
    ssa, first, second, manager, found = point(body, "first", "second")
    (made,) = calls(ssa, "make")
    definition: Definition = manager.get(DefUseAnalysis, found).definition(made.result)

    assert may_reach(ssa, first, second)
    assert not may_reach(ssa, first, second, avoiding=definition)


def test_an_exception_edge_reaches_the_handler() -> None:
    ssa, first, second, _, _ = point("    try:\n        first()\n    except ValueError:\n        second()\n", "first", "second")

    assert may_reach(ssa, first, second)


def test_a_return_reaches_nothing_after_it() -> None:
    ssa, first, second, _, _ = point("    if c:\n        first()\n        return\n    second()\n", "first", "second")

    assert not may_reach(ssa, first, second)
