"""The order in which two lock files are read hides no vulnerable version.

``poetry.lock`` is read before ``uv.lock``. When they pin two versions of a package, nothing
tells which one is installed, whichever is vulnerable and whichever its tool refuses: the
alert, the bill of materials and the OpenVEX document must all hold both.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import render_sbom, render_vex

MALFORMED = "[[package]]\nname = 1\n"
VULNERABLE, FIXED = "1.0", "2.0"


def locked(version: str) -> str:
    return f"[[package]]\nname = 'good'\nversion = '{version}'\nsource = {{ registry = 'https://pypi.org/simple' }}\n"


def documents(root: Path, poetry: str, uv: str) -> tuple[list[str], dict[str, object], list[str]]:
    """The alerts of a project of two lock files, its component and the status of its flaws."""

    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    files = {"poetry.lock": poetry, "uv.lock": uv, "app.py": "import good\n"}
    for name, text in {**files, "advisories.json": json.dumps({"schema": 1, "advisories": [advisory]})}.items():
        (root / name).write_text(text, encoding="utf-8")
    analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])
    (component,) = json.loads(render_sbom(analysis.dependencies, [], "tool", "1"))["components"]
    vex = render_vex(
        analysis.dependencies, analysis.advisories, analysis.findings, analysis.coverage, root, "tool", "1", datetime(2026, 12, 30, tzinfo=UTC)
    )
    alerts = [finding.message for finding in analysis.findings if finding.rule_id == "vulnerable-dependency"]
    return alerts, component, [statement["status"] for statement in json.loads(vex)["statements"]]


@pytest.mark.parametrize("refused", [(), ("poetry",), ("uv",), ("poetry", "uv")], ids=["none", "poetry", "uv", "both"])
@pytest.mark.parametrize(("poetry", "uv"), [(VULNERABLE, FIXED), (FIXED, VULNERABLE)], ids=["vulnerable first", "vulnerable last"])
def test_two_lock_files_hide_no_vulnerable_version_in_either_order(tmp_path: Path, poetry: str, uv: str, refused: tuple[str, ...]) -> None:
    alerts, component, statuses = documents(
        tmp_path, locked(poetry) + MALFORMED * ("poetry" in refused), locked(uv) + MALFORMED * ("uv" in refused)
    )

    versions = f"=={poetry} || =={uv}"
    assert alerts == [f"X-1: good <2 is allowed by good{versions}: A flaw."]
    assert (component["purl"], component.get("version")) == ("pkg:pypi/good", None)
    assert component["properties"] == [{"name": "coretrace:specifier", "value": versions}]
    assert statuses == ["under_investigation"]


@pytest.mark.parametrize("refused", ["poetry", "uv"])
def test_two_lock_files_that_pin_the_fixed_version_raise_no_alert(tmp_path: Path, refused: str) -> None:
    alerts, component, statuses = documents(
        tmp_path, locked(FIXED) + MALFORMED * (refused == "poetry"), locked(FIXED) + MALFORMED * (refused == "uv")
    )

    assert (alerts, statuses) == ([], [])
    assert (component["purl"], component["version"]) == ("pkg:pypi/good@2.0", "2.0")
