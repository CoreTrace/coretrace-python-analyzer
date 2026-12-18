"""A call detector names the parameters whose facts withdraw its finding.

``SymbolCallDetector.unless`` gives, for a call the detector reports, the parameters of
the function it is in that must only ever receive constants for the call to be safe.
The finding carries them, and the engine withdraws it once the project establishes them
all. A detector that names none reports as before.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from coretrace_python import engine
from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import ConstantParameter, Severity
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import AnalysisWorld, CallGraphAnalysis
from coretrace_python.ir.model import Call
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import PluginContext, SymbolCallDetector
from coretrace_python.semantic.symbols import SymbolId

HELPERS = "import os\ndef run(command):\n    os.system(command)\n"
CALLER = "import helpers\ndef install():\n    helpers.run('ls')\n"


class _System(SymbolCallDetector):
    name: ClassVar[str] = "system"
    rule_id: ClassVar[str] = "system"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis, CallGraphAnalysis})
    symbols: ClassVar[frozenset[SymbolId]] = frozenset({SymbolId("python.os.system")})
    severity: ClassVar[Severity] = Severity.HIGH
    message_template: ClassVar[str] = "call to {symbol}"


class _Conditional(_System):
    name: ClassVar[str] = "conditional-system"

    def unless(
        self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId
    ) -> tuple[ConstantParameter, ...]:
        parameters = ctx.get(SSAAnalysis, function).parameters
        return tuple(ConstantParameter(function.span, parameters.index(v)) for v in call.arguments if v in parameters)


def reported(root: Path, detector: SymbolCallDetector, world: AnalysisWorld) -> tuple[list[int], list[int]]:
    (root / "helpers.py").write_text(HELPERS, encoding="utf-8")
    (root / "caller.py").write_text(CALLER, encoding="utf-8")
    analysis = engine.analyze_project(root, [], plugins=(detector,), world=world)
    return (
        [f.span.start_line for f in analysis.findings if f.rule_id == "system"],
        [f.span.start_line for f in analysis.withdrawn if f.rule_id == "system"],
    )


def test_a_detector_naming_parameters_has_its_finding_withdrawn_in_a_closed_world(tmp_path: Path) -> None:
    assert reported(tmp_path, _Conditional(), AnalysisWorld.CLOSED) == ([], [3])


def test_the_same_finding_stays_in_an_open_world(tmp_path: Path) -> None:
    assert reported(tmp_path, _Conditional(), AnalysisWorld.OPEN) == ([3], [])


def test_a_detector_naming_no_parameter_reports_as_before(tmp_path: Path) -> None:
    assert reported(tmp_path, _System(), AnalysisWorld.CLOSED) == ([3], [])
