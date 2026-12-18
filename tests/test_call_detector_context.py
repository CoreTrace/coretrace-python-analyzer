"""``SymbolCallDetector.accepts_in``: a detector judges each call with the function it is
in, from the analyses it requires, here what reads the call's result (``readers``)."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from coretrace_python import engine
from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import Severity
from coretrace_python.hir import nodes
from coretrace_python.ir.defuse import DefUseAnalysis, readers
from coretrace_python.ir.model import Call, Return
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import PluginContext, SymbolCallDetector
from coretrace_python.semantic.symbols import SymbolId

TEXT = "import os\ndef f():\n    return os.getcwd()\ndef g():\n    return os.getcwd().upper()\ndef h():\n    os.getcwd()\n"


class _Returned(SymbolCallDetector):
    name: ClassVar[str] = "returned-cwd"
    rule_id: ClassVar[str] = "returned-cwd"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis, DefUseAnalysis})
    symbols: ClassVar[frozenset[SymbolId]] = frozenset({SymbolId("python.os.getcwd")})
    severity: ClassVar[Severity] = Severity.LOW
    message_template: ClassVar[str] = "call to {symbol}"
    seen: ClassVar[list[tuple[str, tuple[str, ...]]]] = []

    def accepts_in(self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId) -> bool:
        found = readers(ctx.get(SSAAnalysis, function), ctx.get(DefUseAnalysis, function), call.result)
        self.seen.append((function.name, tuple(sorted(type(reader).__name__ for _, reader in found))))
        return any(isinstance(reader, Return) for _, reader in found)


class _Every(SymbolCallDetector):
    name: ClassVar[str] = "every-cwd"
    rule_id: ClassVar[str] = "every-cwd"
    symbols: ClassVar[frozenset[SymbolId]] = frozenset({SymbolId("python.os.getcwd")})
    severity: ClassVar[Severity] = Severity.LOW
    message_template: ClassVar[str] = "call to {symbol}"


def run(tmp_path: Path, plugin: SymbolCallDetector) -> list[int]:
    (tmp_path / "app.py").write_text(TEXT, encoding="utf-8")
    findings = engine.analyze_project(tmp_path, plugins=[plugin]).findings
    return sorted(f.span.start_line for f in findings if f.rule_id == plugin.rule_id)


def test_a_detector_judges_each_call_with_its_function(tmp_path: Path) -> None:
    _Returned.seen.clear()

    assert run(tmp_path, _Returned()) == [3]
    assert sorted(_Returned.seen) == [("f", ("Return",)), ("g", ("GetAttr",)), ("h", ())]


def test_a_detector_that_does_not_judge_reports_every_call(tmp_path: Path) -> None:
    assert run(tmp_path, _Every()) == [3, 5, 7]
