"""Integer literals at and beyond the edge of the float range, such as the Diffie-Hellman
primes of cryptographic code (issue #294), and those of more digits than Python writes: the
analysis goes on, and they stay numeric constants."""

from __future__ import annotations

import json
import math
import sys
from functools import partial
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.abstract import Interval, RangeAnalysis
from coretrace_python.analysis import AnalysisManager
from coretrace_python.cli import main
from coretrace_python.findings.refutation import RefutationAnalysis, Status, Verdicts
from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import (
    AnalysisWorld,
    CallArgumentsAnalysis,
    ConstantArgument,
    ParameterFact,
)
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
# repr() refuses an integer of more than sys.get_int_max_str_digits() digits, 4300 unless
# configured, and so does the parser: only a literal in another base than ten is that long.
UNWRITABLE = hex(10**5000)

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


@pytest.mark.parametrize(
    "value",
    [2**53 + 1, 2**53 + 3, 10**23, int(FLOAT_MAX) + 1, 2**1024 - 1],
    ids=["2**53+1", "2**53+3", "10**23", "max+1", "2**1024-1"],
)
def test_the_interval_of_a_literal_that_is_no_float_runs_between_the_floats_around_it(value: int) -> None:
    positive, negative = ranges_at_sink(f"def f():\n    os.system({value}, -{value})\n")

    assert positive is not None
    assert positive.low < value < positive.high
    assert math.nextafter(positive.low, INF) == positive.high
    assert negative == Interval(-positive.high, -positive.low)


@pytest.mark.parametrize(
    "expression",
    [
        f"{2**53} + 1",
        f"-{2**53} - 1",
        "94906267 * 94906267",
        "94906267 * -94906267",
        f"{int(FLOAT_MAX)} + 1",
        f"-{int(FLOAT_MAX)} - 1",
        "0.1 + 0.2",
        "1e-200 * 1e-200",
        "1e200 * 1e200",
    ],
    ids=["sum", "difference", "square", "negative", "max+1", "-max-1", "decimals", "underflow", "overflow"],
)
def test_the_interval_of_a_result_that_floats_round_holds_it(expression: str) -> None:
    (found,) = ranges_at_sink(f"def f():\n    os.system({expression})\n")

    assert found is not None
    assert found.low <= eval(expression) <= found.high
    assert math.nextafter(found.low, INF) == found.high


@pytest.mark.parametrize("expression", ["0.5 + 0.25", f"{2**53} * 4", f"{int(FLOAT_MAX)} - {int(FLOAT_MAX)}"])
def test_the_interval_of_a_result_that_is_a_float_is_a_point(expression: str) -> None:
    (found,) = ranges_at_sink(f"def f():\n    os.system({expression})\n")

    assert found == Interval(eval(expression), eval(expression))


@pytest.mark.parametrize("expression", ["1e999 + int(x)", "int(x) - 1e999"])
def test_an_infinite_literal_and_an_unbounded_number_give_an_unbounded_number(expression: str) -> None:
    assert ranges_at_sink(f"def f(x):\n    os.system({expression})\n") == [Interval(-INF, INF)]


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("len(x) - 3", Interval(-3, INF)),
        ("3 - len(x)", Interval(-INF, 3)),
        ("0 * int(x)", Interval(0, 0)),
        (f"-{int(FLOAT_MAX)} - {int(FLOAT_MAX)}", Interval(-INF, -FLOAT_MAX)),
    ],
    ids=["minus-a-number", "minus-a-length", "times-zero", "below-the-floats"],
)
def test_a_difference_and_a_product_are_unbounded_on_the_right_side(expression: str, expected: Interval) -> None:
    assert ranges_at_sink(f"def f(x):\n    os.system({expression})\n") == [expected]


def test_a_value_computed_from_such_a_literal_cannot_inject() -> None:
    manager = manager_for(f"def f():\n    n = int(input()) * {BEYOND_FLOATS}\n    os.system('sleep ' + str(n))\n")

    verdicts: Verdicts = manager.get(RefutationAnalysis, first_function(manager))
    (found,) = verdicts.all()

    assert found.status is Status.REFUTED


@pytest.mark.parametrize("world", AnalysisWorld)
@pytest.mark.parametrize(
    "text",
    [
        f"def f(x):\n    return x\n\n\ndef g():\n    return f({UNWRITABLE})\n",
        f"def f(x):\n    return x\n\n\ndef g():\n    return f(x={UNWRITABLE})\n",
        f"def f(x={UNWRITABLE}):\n    return x\n\n\ndef g():\n    return f()\n",
    ],
    ids=["positional", "keyword", "default"],
)
def test_a_project_passing_an_integer_python_does_not_write_is_still_analysed(
    tmp_path: Path, text: str, world: AnalysisWorld
) -> None:
    primes = tmp_path.resolve() / "primes.py"
    primes.write_text(text, encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "import subprocess\n\n\ndef run():\n    subprocess.run(input(), shell=True)\n", encoding="utf-8"
    )

    analysis = engine.analyze_project(tmp_path, [PLUGINS], world=world)

    assert [finding.rule_id for finding in analysis.findings] == ["command-injection"]
    f = next(s for s in build_hir(SourceManager().add_source(str(primes), text)).body if isinstance(s, nodes.Function))
    assert analysis.parameter_facts.fact(f.span, 0) == (None if world is AnalysisWorld.OPEN else ParameterFact(None))


def test_an_integer_python_does_not_write_is_recorded_as_a_constant_too_long_to_record() -> None:
    manager = manager_for(f"def f():\n    os.system({UNWRITABLE}, mode={UNWRITABLE})\n")

    (call,) = manager.get(CallArgumentsAnalysis).calls

    assert call.positional == (ConstantArgument(None),)
    assert call.keywords == (("mode", ConstantArgument(None)),)


def test_a_random_value_stored_under_an_integer_python_does_not_write_is_not_named_by_it(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import random\n\n\ndef fill(table):\n"
        f"    table[{UNWRITABLE}] = random.random()\n"
        "    table['session_token'] = random.random()\n",
        encoding="utf-8",
    )

    findings = engine.analyze_project(tmp_path, [PLUGINS]).findings

    assert [(finding.rule_id, finding.span.start_line) for finding in findings] == [("weak-random", 6)]


def test_the_ir_writes_in_hexadecimal_an_integer_python_does_not_write_in_decimal(
    tmp_path: Path, capsys, request: pytest.FixtureRequest
) -> None:
    # The limit may be raised or lifted for the interpreter that runs the tests.
    request.addfinalizer(partial(sys.set_int_max_str_digits, sys.get_int_max_str_digits()))
    sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
    primes = tmp_path / "primes.py"
    primes.write_text(f"def f():\n    return {UNWRITABLE}, 0xFF\n", encoding="utf-8")

    exit_code = main(["--emit-ir", str(primes)])
    printed = capsys.readouterr().out

    assert exit_code == 0
    assert f"= const {UNWRITABLE}\n" in printed
    assert "= const 255\n" in printed
