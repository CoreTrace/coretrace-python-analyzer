"""A vulnerable version that one file asks for, beside a locked version that is none.

A lock file whose version is empty or a word is refused by its tool. Read as version 0, it
gave an alert by accident on a package that another file asks for at a vulnerable version.
The alert must rest on that file: found with it, and gone when it asks for a fixed version.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import render_sbom, render_vex

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
UNKNOWN = "[[package]]\nname = 'good'\nversion = '{}'\nsource = {{ registry = 'https://pypi.org/simple' }}\n"


def documents(root: Path, files: dict[str, str]) -> tuple[list[tuple[str, int, str]], dict[str, object], list[str]]:
    """The place and the text of the alerts of a project, its component and the status of its flaws."""

    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    advisories = json.dumps({"schema": 1, "advisories": [advisory]})
    for name, text in {**files, "app.py": "import good\n", "advisories.json": advisories}.items():
        (root / name).write_text(text, encoding="utf-8")
    analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])
    (component,) = json.loads(render_sbom(analysis.dependencies, [], "tool", "1"))["components"]
    vex = render_vex(
        analysis.dependencies, analysis.advisories, analysis.findings, analysis.coverage, root, "tool", "1", datetime(2026, 12, 31, tzinfo=UTC)
    )
    alerts = [
        (Path(str(finding.span.source_id)).name, finding.span.start_line, finding.message)
        for finding in analysis.findings
        if finding.rule_id == "vulnerable-dependency"
    ]
    return alerts, component, [statement["status"] for statement in json.loads(vex)["statements"]]


def under_poetry(version: str) -> dict[str, str]:
    """``[project]`` pins the version, and Poetry's table gives none."""

    tables = f"dependencies = ['good==={version}']\n[tool.poetry.dependencies]\ngood = {{ version = '*' }}\n"
    return {"requirements.txt": "good>2.0.1\n", "pyproject.toml": PROJECT + tables, "uv.lock": UNKNOWN.format("")}


def in_the_project(specifier: str) -> dict[str, str]:
    """Poetry's lock file pins a fixed version, and is refused as uv's is."""

    refused = UNKNOWN.format("2.0") + "[[package]]\nname = 1\n"
    project = PROJECT + f"dependencies = ['good{specifier}']\n"
    return {"requirements.txt": "good^2.0\n", "pyproject.toml": project, "poetry.lock": refused, "uv.lock": UNKNOWN.format("")}


def in_the_requirements(version: str) -> dict[str, str]:
    project = PROJECT + "dependencies = ['good==3']\n"
    return {"requirements.txt": f"good=={version}\n", "pyproject.toml": project, "poetry.lock": UNKNOWN.format("abc")}


@pytest.mark.parametrize(
    ("files", "versions"),
    [
        (under_poetry("1.0"), ">2.0.1 || ==1.0"),
        (in_the_project("<=1.0"), "^2.0 || <=1.0"),
        (in_the_requirements("1.0"), "==1.0 || ==3"),
    ],
    ids=["a pin of the project beside Poetry's table", "a range of the project", "a pin of the requirements"],
)
def test_the_vulnerable_version_that_another_file_asks_for_is_reported(tmp_path: Path, files: dict[str, str], versions: str) -> None:
    alerts, component, statuses = documents(tmp_path, files)

    assert alerts == [("requirements.txt", 1, f"X-1: good <2 is allowed by good{versions}: A flaw.")]
    assert (component["purl"], component.get("version")) == ("pkg:pypi/good", None)
    assert component["properties"] == [{"name": "coretrace:specifier", "value": versions}]
    assert statuses == ["under_investigation"]


@pytest.mark.parametrize(
    "files",
    [under_poetry("2.0"), in_the_project(">=2"), in_the_requirements("2.0")],
    ids=["a pin of the project beside Poetry's table", "a range of the project", "a pin of the requirements"],
)
def test_a_locked_version_that_is_none_makes_no_package_vulnerable(tmp_path: Path, files: dict[str, str]) -> None:
    alerts, _, statuses = documents(tmp_path, files)

    assert (alerts, statuses) == ([], [])
