"""Integer literals at the edge of the float range (issue #294)."""

from __future__ import annotations

import sys

from coretrace_python import engine
from coretrace_python.abstract import Interval, RangeAnalysis
from coretrace_python.analysis import AnalysisManager
from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.ir.model import Call, Symbol
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceManager
from coretrace_python.taint import (
    SecurityModelAnalysis,
    SecurityModelRegistry,
    Sink,
    Source,
    TaintKind,
)

FLOAT_MAX = sys.float_info.max

OS_SYSTEM = Sink(SymbolId("python.os.system"), TaintKind.COMMAND)
STDIN = Source(SymbolId("python.builtins.input"), "stdin")


def manager_for(body: str) -> AnalysisManager:
    module = build_hir(SourceManager().add_source("primes.py", "import os\n\n" + body))
    manager = AnalysisManager(module)
    manager.register(*engine.ALL_ANALYSES)
    registry = SecurityModelRegistry()
    registry.register(STDIN, OS_SYSTEM)
    manager.provide(SecurityModelAnalysis, registry.freeze())
    return manager


def first_function(manager: AnalysisManager) -> nodes.Function:
    return next(s for s in manager.module.body if isinstance(s, nodes.Function))


def ranges_at_sink(body: str) -> list[Interval | None]:
    manager = manager_for(body)
    function = first_function(manager)
    ssa = manager.get(SSAAnalysis, function)
    facts = manager.get(RangeAnalysis, function)
    defs = {i.result: i for block in ssa.blocks for i in block.instructions if i.result}
    for block in ssa.blocks:
        for instruction in block.instructions:
            callee = defs.get(instruction.callee) if isinstance(instruction, Call) else None
            if isinstance(callee, Symbol) and callee.symbol_id == OS_SYSTEM.symbol:
                return [facts.at(block.id).get(argument) for argument in instruction.arguments]
    raise AssertionError("no call to os.system")


def test_a_literal_at_the_edge_of_the_float_range_keeps_its_exact_interval() -> None:
    (edge,) = ranges_at_sink(f"def f():\n    os.system({int(FLOAT_MAX)})\n")

    assert edge == Interval(FLOAT_MAX, FLOAT_MAX)
