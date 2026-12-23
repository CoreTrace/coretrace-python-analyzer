"""A bill of materials is made for others: it gives versions, and nothing else of a requirement.

A requirement may hold the password of a URL, and a requirements file may be a link to a file
that is none, whose lines are then read as requirements.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import (
    Advisory,
    DependencyGraph,
    dump_advisories,
    parse_dependencies,
    render_sbom,
)
from coretrace_python.findings import Severity
from coretrace_python.source import SourceManager


def graph(text: str, name: str = "requirements.txt") -> DependencyGraph:
    return parse_dependencies(SourceManager().add_source(name, text))


def specifiers(document: str) -> list[str | None]:
    """The versions each component is given, in the order of their names."""

    found = [{p["name"]: p["value"] for p in c.get("properties", ())} for c in json.loads(document)["components"]]
    return [each.get("coretrace:specifier") for each in found]


@pytest.mark.parametrize(
    "text",
    [
        "foo @ https://bob:hunter2@example.org/foo.zip\n",
        "foo @ git+https://hunter2@example.org/foo.git@main\n",
        "foo @ https://bob:p@ss:hunter2@example.org/foo.zip\n",
        "foo @ https://example.org/foo.zip?token=hunter2\n",
        "machine example.org login bob password hunter2\n",
        "foo==hunter2 \n",
    ],
    ids=["a password", "a token", "a password with an at sign", "a parameter", "a file of passwords", "no version"],
)
def test_what_is_no_version_stays_out_of_the_document(text: str) -> None:
    document = render_sbom(graph(text), [], "tool", "1")

    assert "hunter2" not in document
    assert specifiers(document) == [None]


def test_the_versions_are_in_the_document() -> None:
    text = "a==1.0\nb>=1,<2 ; python_version > '3'\nc~=1.4.2 --hash=sha256:00\nd!=1.*\ne\n"

    assert specifiers(render_sbom(graph(text), [], "tool", "1")) == ["==1.0", ">=1,<2", "~=1.4.2", "!=1.*", None]
    poetry = graph("[tool.poetry.dependencies]\nfoo = '^1.0 || ~2.1'\n", "pyproject.toml")
    assert specifiers(render_sbom(poetry, [], "tool", "1")) == ["^1.0 || ~2.1"]


@pytest.mark.parametrize("name", ["requirements.txt", "pyproject.toml"])
def test_an_alert_does_not_give_the_password_of_a_url(tmp_path: Path, name: str) -> None:
    requirement = "foo @ https://bob:hunter2@example.org/foo.zip"
    (tmp_path / name).write_text(requirement if name.endswith("txt") else f"[project]\ndependencies = ['{requirement}']\n", encoding="utf-8")
    advisory = Advisory("CVE-2099-0403", "foo", "<2", "A flaw.", Severity.HIGH)
    (tmp_path / "advisories.json").write_text(dump_advisories([advisory]), encoding="utf-8")

    findings = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS]).findings
    (finding,) = (f for f in findings if f.rule_id == "vulnerable-dependency")

    assert finding.message == "CVE-2099-0403: foo <2 is allowed by foo@ https://example.org/foo.zip: A flaw."
    assert "hunter2" not in str(finding.metadata)
