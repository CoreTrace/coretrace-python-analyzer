"""What Python computes from numbers beyond the float range may be no number: ``1e999 % 2.0``
is NaN, which equals nothing, itself included. Held for a constant, it was another value at
each turn of a loop, and the constant propagation never ended."""

from __future__ import annotations

import os
import signal
from collections.abc import Iterator
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.abstract import AbstractValue, ConstantPropagation
from coretrace_python.analysis import AnalysisManager
from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.ir.model import Return
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.source import SourceManager

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"


@pytest.fixture
def bounded() -> Iterator[None]:
    """An analysis that does not end fails its test instead of holding the suite."""

    if os.name != "posix":
        pytest.skip("needs a signal that interrupts an analysis that does not end")

    def stop(*_: object) -> None:
        raise TimeoutError("the analysis does not end")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.alarm(30)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


def returned(expression: str) -> AbstractValue:
    module = build_hir(SourceManager().add_source("m.py", f"def f():\n    return {expression}\n"))
    manager = AnalysisManager(module)
    manager.register(*engine.ALL_ANALYSES)
    function = next(s for s in module.body if isinstance(s, nodes.Function))
    values = [block.terminator.value for block in manager.get(SSAAnalysis, function).blocks if isinstance(block.terminator, Return)]
    assert len(values) == 1 and values[0] is not None
    return manager.get(ConstantPropagation, function).value(values[0])


@pytest.mark.parametrize("expression", ["1e999 - 1e999", "1e999 % 2.0", "1e999 // 1e999", "1e999 / 1e999", "0 * 1e999"])
def test_a_result_that_is_no_number_is_a_float_and_no_constant(expression: str) -> None:
    assert returned(expression) == AbstractValue.unknown(frozenset({"float"}))


@pytest.mark.parametrize("expression", ["1e999 * 2.0", "1e999 + 1"])
def test_infinity_stays_a_constant(expression: str) -> None:
    assert returned(expression) == AbstractValue.of(float("inf"))


@pytest.mark.usefixtures("bounded")
@pytest.mark.parametrize("expression", ["1e999 % 2.0", "1e999 * 2.0"])
def test_a_loop_that_computes_it_does_not_hold_the_check(tmp_path: Path, expression: str) -> None:
    loop = f"def phase(values):\n    for value in values:\n        last = {expression}\n    return last\n"
    (tmp_path / "phase.py").write_text(loop, encoding="utf-8")
    (tmp_path / "ping.py").write_text("import os\n\ndef ping():\n    os.system(input())\n", encoding="utf-8")

    findings = engine.analyze_project(tmp_path, [PLUGINS]).findings

    assert [finding.rule_id for finding in findings] == ["command-injection"]
