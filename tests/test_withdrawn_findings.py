"""The engine withdraws a finding once the project establishes all its conditions.

A finding reported ``unless`` some parameters only ever receive constants is withdrawn
when the parameter facts of the run establish every one of them, and kept otherwise:
in an open world, under a condition on a parameter whose calls are not all known, or
on one that some call fills with another value. A withdrawn finding is listed apart,
never reported, suppressed or baselined.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar

from coretrace_python import engine
from coretrace_python.findings import Confidence, ConstantParameter, Finding, Severity
from coretrace_python.interprocedural import AnalysisWorld
from coretrace_python.plugins import Plugin, PluginContext
from coretrace_python.source import SourceId, SourceSpan

HELPERS = "def unpack(path, name):\n    return path, name\n"
CALLER = "import helpers\ndef install(path):\n    return helpers.unpack(path, 'project')\n"
ELSEWHERE = SourceSpan(SourceId("/elsewhere.py"), 1, 1, 2, 1)


class _Conditional(Plugin):
    """One finding in ``unpack`` per set of conditions, named by its message."""

    name: ClassVar[str] = "conditional"

    def analyze(self, ctx: PluginContext) -> Sequence[Finding]:
        found: list[Finding] = []
        for function in ctx.functions():
            if function.name != "unpack":
                continue
            conditions = {
                "name": (ConstantParameter(function.span, 1),),
                "path": (ConstantParameter(function.span, 0),),
                "both": (ConstantParameter(function.span, 1), ConstantParameter(function.span, 0)),
                "elsewhere": (ConstantParameter(ELSEWHERE, 0),),
                "none": (),
            }
            for message, unless in conditions.items():
                found.append(
                    Finding("conditional", message, Severity.LOW, Confidence.HIGH, function.span, "unpack", unless=unless)
                )
        return found


def analyse(root: Path, world: AnalysisWorld) -> engine.ProjectAnalysis:
    (root / "helpers.py").write_text(HELPERS, encoding="utf-8")
    (root / "caller.py").write_text(CALLER, encoding="utf-8")
    return engine.analyze_project(root, [], plugins=(_Conditional(),), world=world)


def messages(findings: Sequence[Finding]) -> list[str]:
    return sorted(f.message for f in findings if f.rule_id == "conditional")


def test_a_finding_whose_conditions_all_hold_is_withdrawn(tmp_path: Path) -> None:
    analysis = analyse(tmp_path, AnalysisWorld.CLOSED)

    assert messages(analysis.findings) == ["both", "elsewhere", "none", "path"]
    assert messages(analysis.withdrawn) == ["name"]


def test_nothing_is_withdrawn_in_an_open_world(tmp_path: Path) -> None:
    analysis = analyse(tmp_path, AnalysisWorld.OPEN)

    assert messages(analysis.findings) == ["both", "elsewhere", "name", "none", "path"]
    assert analysis.withdrawn == ()

