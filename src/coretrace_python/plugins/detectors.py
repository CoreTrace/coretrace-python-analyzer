"""Reusable detector bases (architecture §15).

``TaintDetector`` turns the flows of one taint kind into findings; every security
detector is a few class attributes on top of it, and a rule that knows more about its
sinks refines the verdict (``judge``) or the severity too (``assess``). ``SymbolCallDetector`` reports calls
whose callee resolves to a canonical symbol, through imports and local aliases alike,
by reading the SSA form; a rule that tells its calls apart words each finding itself
(``describe``), and one that judges a call safe only if some parameters of the function
it is in only ever receive constants names them (``unless``), so that the engine
withdraws the finding once the project establishes them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import ClassVar

from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import (
    Confidence,
    ConstantParameter,
    Finding,
    RelatedLocation,
    Severity,
)
from coretrace_python.findings.refutation import RefutationAnalysis, Status, Verdict
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import CallGraphAnalysis
from coretrace_python.ir.model import Call, Instruction, Symbol, Value
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins.api import Plugin, PluginContext
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.taint import TaintAnalysis, TaintFlow, TaintKind


@dataclass(frozen=True)
class Assessment:
    """A rule's verdict on one flow and the severity it reports the flow at; a ``title``
    for the finding's message instead of the rule's, and ``metadata`` the finding carries
    besides the flow's, when the rule tells cases of its sinks apart."""

    verdict: Verdict
    severity: Severity
    title: str | None = None
    metadata: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CallReport:
    """What a ``SymbolCallDetector`` reports of one call: its message and confidence."""

    message: str
    confidence: Confidence


class TaintDetector(Plugin):
    """Report every taint flow carrying ``kind`` into a sink."""

    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({TaintAnalysis, RefutationAnalysis})
    rule_id: ClassVar[str]
    kind: ClassVar[TaintKind]
    severity: ClassVar[Severity]
    title: ClassVar[str]
    confidence: ClassVar[Confidence] = Confidence.HIGH

    def analyze(self, ctx: PluginContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        for function in ctx.functions():
            verdicts = ctx.get(RefutationAnalysis, function)
            for flow in ctx.get(TaintAnalysis, function).flows:
                if not flow.kinds & self.kind:
                    continue
                verdict = verdicts.verdict(flow)
                if verdict.status is Status.REFUTED:
                    continue
                assessment = self.assess(ctx, function, flow, verdict)
                verdict = assessment.verdict
                if verdict.status is Status.REFUTED:
                    continue
                title = assessment.title or self.title
                message = f"{title}: {flow.source.label} input reaches {flow.sink.symbol}"
                metadata = {
                    "source": str(flow.source.symbol),
                    "source_label": flow.source.label,
                    "sink": str(flow.sink.symbol),
                    "verdict": verdict.status.value,
                    "evidence": verdict.evidence,
                    **assessment.metadata,
                }
                related: tuple[RelatedLocation, ...] = ()
                if flow.through is not None and flow.sink_location is not None:
                    message += f" through {flow.through}"
                    metadata["through"] = flow.through
                    metadata["sink_line"] = str(flow.sink_location.start_line)
                    related = (
                        RelatedLocation(flow.sink_location, f"sink {flow.sink.symbol}, reached via {flow.through}"),
                    )
                confidence = (
                    self.confidence if verdict.status is Status.VULNERABILITY else _lower(self.confidence)
                )
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        message=message,
                        severity=assessment.severity,
                        confidence=confidence,
                        span=flow.location,
                        function=function.name,
                        metadata=metadata,
                        related=related,
                    )
                )
        return findings

    def judge(self, ctx: PluginContext, function: nodes.Function, flow: TaintFlow, verdict: Verdict) -> Verdict:
        """This rule's verdict on ``flow``, given the refutation's: the same, unless the rule
        knows more about its own sinks. The refutation's verdict, which other consumers
        of the flow read, does not change."""

        return verdict

    def assess(
        self, ctx: PluginContext, function: nodes.Function, flow: TaintFlow, verdict: Verdict
    ) -> Assessment:
        """This rule's verdict on ``flow`` (``judge``'s) and its severity: the rule's own,
        unless the rule tells cases of its sinks apart. A ``hotspot`` verdict lowers the
        confidence of the finding, never its severity, which is set here."""

        return Assessment(self.judge(ctx, function, flow, verdict), self.severity)


def _lower(confidence: Confidence) -> Confidence:
    return {Confidence.HIGH: Confidence.MEDIUM}.get(confidence, Confidence.LOW)


class SymbolCallDetector(Plugin):
    """Report calls whose callee is one of ``symbols``, whatever name the file uses.
    A subclass that also requires ``CallGraphAnalysis`` sees derived call-chain symbols
    too (``tarfile.open(p).extractall`` is ``tarfile.open.extractall``); ``accepts``
    lets it keep only some calls, such as those with a given keyword, and ``accepts_in``
    judges a call with the function it is in, from the analyses the detector requires."""

    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis})
    rule_id: ClassVar[str]
    symbols: ClassVar[frozenset[SymbolId]]
    severity: ClassVar[Severity]
    message_template: ClassVar[str]
    confidence: ClassVar[Confidence] = Confidence.HIGH

    def accepts(self, call: Call, symbol: SymbolId, defs: Mapping[Value, Instruction]) -> bool:
        return True

    def accepts_in(self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId) -> bool:
        """Whether to report ``call``, judged with ``function``, the function it is in: a
        detector that needs more than the call, such as what reads its result
        (``DefUseAnalysis``), requires those analyses and asks ``ctx`` for them."""

        return True

    def describe(
        self, ctx: PluginContext, call: Call, symbol: SymbolId, defs: Mapping[Value, Instruction]
    ) -> CallReport:
        """The message and confidence of the finding for ``call``: the rule's own, unless
        the rule tells its calls apart."""

        return CallReport(self.message_template.format(symbol=symbol), self.confidence)

    def unless(
        self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId
    ) -> tuple[ConstantParameter, ...]:
        """The parameters that withdraw the finding for ``call``, in ``function``, once
        the project establishes that every call passes each of them a constant: none,
        unless the rule judged the call safe on that condition. Asked only of calls the
        detector reports."""

        return ()

    def analyze(self, ctx: PluginContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        graph = ctx.get(CallGraphAnalysis) if CallGraphAnalysis in self.requires else None
        for function in ctx.functions():
            ssa = ctx.get(SSAAnalysis, function)
            defs: dict[Value, Instruction] = {
                i.result: i for block in ssa.blocks for i in block.instructions if i.result is not None
            }
            symbols: Mapping[Value, SymbolId]
            if graph is not None:
                symbols = graph.symbols(graph.name_of(function))
            else:
                symbols = {v: i.symbol_id for v, i in defs.items() if isinstance(i, Symbol)}
            for block in ssa.blocks:
                for instruction in block.instructions:
                    if not isinstance(instruction, Call):
                        continue
                    symbol = symbols.get(instruction.callee)
                    if symbol is None or symbol not in self.symbols:
                        continue
                    if not self.accepts(instruction, symbol, defs) or not self.accepts_in(ctx, function, instruction, symbol):
                        continue
                    described = self.describe(ctx, instruction, symbol, defs)
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            message=described.message,
                            severity=self.severity,
                            confidence=described.confidence,
                            span=instruction.location,
                            function=function.name,
                            metadata={"symbol": str(symbol)},
                            unless=self.unless(ctx, function, instruction, symbol),
                        )
                    )
        return findings
