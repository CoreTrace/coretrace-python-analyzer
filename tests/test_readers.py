"""``readers``: where a function reads a value, with the instruction that reads it, or
the terminator of its block."""

from __future__ import annotations

from coretrace_python import engine
from coretrace_python.analysis import AnalysisManager
from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.ir.defuse import DefUseAnalysis, readers
from coretrace_python.ir.model import Call, GetAttr, Return
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.source import SourceManager


def test_readers_gives_each_instruction_and_terminator_that_reads_a_value() -> None:
    module = build_hir(SourceManager().add_source("f.py", "def f(x):\n    size = x.size\n    g(x)\n    return x\n"))
    manager = AnalysisManager(module)
    manager.register(*engine.ALL_ANALYSES)
    (function,) = (s for s in module.body if isinstance(s, nodes.Function))
    ssa = manager.get(SSAAnalysis, function)
    (size,) = (i for b in ssa.blocks for i in b.instructions if isinstance(i, GetAttr))

    found = readers(ssa, manager.get(DefUseAnalysis, function), size.object)

    assert sorted(type(reader).__name__ for _, reader in found) == ["Call", "GetAttr", "Return"]
    assert all(
        (use.index is None) == isinstance(reader, Return)
        and (not isinstance(reader, Call) or size.object in reader.arguments)
        for use, reader in found
    )
