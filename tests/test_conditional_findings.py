"""Findings a rule reports unless the project establishes what calls pass.

A rule that judges a call safe only if a parameter of the function it is in holds a
constant reports the finding with ``unless``: the parameters, each named by the span of
its function and its index, that every call must pass a constant to. The condition is
evidence for the engine, never part of what a report or a baseline says of the finding.
"""

from __future__ import annotations

import json
from pathlib import Path

from coretrace_python.findings import Confidence, ConstantParameter, Finding, Severity
from coretrace_python.findings.baseline import fingerprint
from coretrace_python.reporters import FORMATS, Report
from coretrace_python.source import SourceId, SourceSpan

FUNCTION = SourceSpan(SourceId("/project/app/helpers.py"), 4, 1, 8, 18)


def finding(*unless: ConstantParameter) -> Finding:
    return Finding(
        "unsafe-archive-extraction",
        "call to python.zipfile.ZipFile.extractall extracts into a directory that may already hold a link",
        Severity.MEDIUM,
        Confidence.HIGH,
        SourceSpan(SourceId("/project/app/helpers.py"), 7, 5, 7, 50),
        "unpack",
        {"symbol": "python.zipfile.ZipFile.extractall"},
        unless=unless,
    )


def report(*findings: Finding) -> Report:
    return Report(findings, "coretrace-python-analyzer", "0.0.0")


def test_a_finding_holds_no_condition_unless_its_rule_gives_one() -> None:
    plain = Finding("rule", "message", Severity.LOW, Confidence.LOW, FUNCTION)

    assert plain.unless == ()
    assert finding(ConstantParameter(FUNCTION, 1)).unless == (ConstantParameter(FUNCTION, 1),)


def test_reports_say_the_same_of_a_finding_with_or_without_conditions(tmp_path: Path) -> None:
    conditional = finding(ConstantParameter(FUNCTION, 1), ConstantParameter(FUNCTION, 0))

    for name, render in FORMATS.items():
        assert render(report(conditional)) == render(report(finding())), name
    assert "unless" not in json.dumps(json.loads(FORMATS["json"](report(conditional))))


def test_a_baseline_fingerprints_a_finding_without_its_conditions(tmp_path: Path) -> None:
    source = tmp_path / "app" / "helpers.py"
    source.parent.mkdir()
    source.write_text("\n" * 6 + "    zipfile.ZipFile(path).extractall(destination)\n", encoding="utf-8")
    span = SourceSpan(SourceId(str(source)), 7, 5, 7, 50)
    without = Finding("rule", "message", Severity.LOW, Confidence.LOW, span)
    conditional = Finding("rule", "message", Severity.LOW, Confidence.LOW, span, unless=(ConstantParameter(FUNCTION, 1),))

    assert fingerprint(conditional, tmp_path) == fingerprint(without, tmp_path)
