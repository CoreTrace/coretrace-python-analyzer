"""Integer literals at and beyond the edge of the float range, such as the Diffie-Hellman
primes of cryptographic code (issue #294): the analysis goes on, and they stay numeric."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from coretrace_python import engine
from coretrace_python.abstract import Interval, RangeAnalysis
from coretrace_python.analysis import AnalysisManager
from coretrace_python.cli import main
from coretrace_python.findings.refutation import RefutationAnalysis, Status, Verdicts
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

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"
BEYOND_FLOATS = 2**1024
FLOAT_MAX = sys.float_info.max
INF = float("inf")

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


def test_a_project_with_literals_beyond_the_float_range_is_still_analysed(tmp_path: Path, capsys) -> None:
    (tmp_path / "primes.py").write_text(
        f"P = {BEYOND_FLOATS}\n\n\ndef generator():\n    return {2**1100 + 1}\n", encoding="utf-8"
    )
    (tmp_path / "app.py").write_text(
        "import subprocess\n\n\ndef run():\n    subprocess.run(input(), shell=True)\n", encoding="utf-8"
    )

    exit_code = main(["--check", str(tmp_path), "--plugins", str(PLUGINS), "--format", "json"])
    document = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert [(f["rule_id"], f["location"]["path"]) for f in document["findings"]] == [("command-injection", "app.py")]


def test_a_literal_beyond_the_float_range_saturates_to_an_unbounded_side() -> None:
    positive, negative = ranges_at_sink(f"def f():\n    os.system({BEYOND_FLOATS}, -{BEYOND_FLOATS})\n")

    assert positive == Interval(FLOAT_MAX, INF)
    assert negative == Interval(-INF, -FLOAT_MAX)


def test_a_value_computed_from_such_a_literal_cannot_inject() -> None:
    manager = manager_for(f"def f():\n    n = int(input()) * {BEYOND_FLOATS}\n    os.system('sleep ' + str(n))\n")

    verdicts: Verdicts = manager.get(RefutationAnalysis, first_function(manager))
    (found,) = verdicts.all()

    assert found.status is Status.REFUTED
