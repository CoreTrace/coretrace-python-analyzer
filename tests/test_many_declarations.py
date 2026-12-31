"""A package declared many times, for as many environments, extras or files.

However many they are, each counts for the versions it gives and for no other: the alert
follows them, and the time they take to compare grows as their number does.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import render_sbom, render_vex
from coretrace_python.engine import resolve_dependencies
from coretrace_python.source import SourceManager

THOUSANDS = 5_000
PROJECT = "[project]\nname = 'app'\nversion = '1'\n"


def listed(requirements: list[str]) -> str:
    return "[" + ", ".join(repr(each) for each in requirements) + "]\n"


def environments(first: int, count: int) -> str:
    """The package at another version for each environment."""

    each = [f"good>={first}.{number},<{first}.{number}.5 ; python_version == '3.{number}'" for number in range(count)]
    return PROJECT + "dependencies = " + listed(each)


def extras(first: int, count: int) -> str:
    """The package in any version, and pinned at another one by each extra."""

    pinned = "".join(f"x{number} = ['good=={first}.{number}']\n" for number in range(count))
    return PROJECT + f"dependencies = ['good>={first}']\n[project.optional-dependencies]\n{pinned}"


def constraints(first: int, count: int) -> str:
    each = ", ".join(f"{{ version = '{first}.{number}', python = '3.{number}' }}" for number in range(count))
    return f"[tool.poetry.dependencies]\ngood = [{each}]\n"


@pytest.mark.parametrize("count", [51, THOUSANDS])
@pytest.mark.parametrize("declared", [environments, extras, constraints])
@pytest.mark.parametrize("beside", [{}, {"requirements.txt": "good==2.0\n"}], ids=["alone", "beside a pin"])
@pytest.mark.parametrize(("first", "affected"), [(3, False), (1, True)])
def test_each_declaration_of_a_package_counts_for_its_versions_alone(
    tmp_path: Path, declared: object, beside: dict[str, str], count: int, first: int, affected: bool
) -> None:
    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    assert callable(declared)
    files = {"pyproject.toml": declared(first, count), **beside, "app.py": "import good\n"}
    for name, text in {**files, "advisories.json": json.dumps({"schema": 1, "advisories": [advisory]})}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    started = time.process_time()

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert time.process_time() - started < 20
    known = (analysis.dependencies, analysis.advisories)
    sbom = json.loads(render_sbom(*known, "tool", "1"))
    now = datetime(2026, 12, 31, tzinfo=UTC)
    vex = json.loads(render_vex(*known, analysis.findings, analysis.coverage, tmp_path, "tool", "1", now))
    assert [f.rule_id for f in analysis.findings] == ["vulnerable-dependency"] * affected
    assert [flaw["id"] for flaw in sbom["vulnerabilities"]] == ["X-1"] * affected
    assert [each["status"] for each in vex["statements"]] == ["under_investigation"] * affected


@pytest.mark.parametrize(("third", "versions"), [("good!=1.1.0", ">1.1.0,<1.1.1 || >=1"), ("good!=1.1.0.3", ">=1")])
def test_a_release_has_as_many_numbers_as_the_longest_version_the_files_name(
    tmp_path: Path, third: str, versions: str
) -> None:
    """Nothing comes between 1.1.0 and 1.1.1, unless releases have a fourth number."""

    for name, text in {"": "good>1.1.0,<1.1.1", "-dev": "good>=1", "-old": third}.items():
        (tmp_path / f"requirements{name}.txt").write_text(f"{text}\n", encoding="utf-8")

    requirement = resolve_dependencies(tmp_path, SourceManager()).requirement("good")

    assert requirement is not None
    assert sorted(requirement.versions.split(" || ")) == sorted(versions.split(" || "))


@pytest.mark.parametrize("pins", ["1.0 2.0 3.0", "3.0 2.0 1.0", "2.0 3.0 1.0"])
@pytest.mark.parametrize(("declared", "adds"), [("good>=2.5", False), ("good>=1.5,<2.5", False), ("good>=1.5,<1.9", True)])
def test_a_range_adds_no_version_when_it_suits_one_of_the_pins(
    tmp_path: Path, pins: str, declared: str, adds: bool
) -> None:
    for number, version in enumerate(pins.split()):
        (tmp_path / f"requirements-{number}.txt").write_text(f"good=={version}\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(f"{declared}\n", encoding="utf-8")

    requirement = resolve_dependencies(tmp_path, SourceManager()).requirement("good")

    assert requirement is not None
    versions = [*(f"=={version}" for version in pins.split()), *[declared.removeprefix("good")] * adds]
    assert requirement.versions == " || ".join(versions)


@pytest.mark.parametrize(("extra", "versions"), [("good==1.5", "==1.2 || >=3 || ==1.5"), ("good==3.5", "==1.2 || >=3")])
def test_an_extra_adds_to_whichever_environment_it_suits(tmp_path: Path, extra: str, versions: str) -> None:
    environments = ["good>=1,<2 ; python_version < '3.10'", "good>=3 ; python_version >= '3.10'"]
    declared = f"dependencies = {listed(environments)}optional-dependencies.fast = ['{extra}']\n"
    (tmp_path / "pyproject.toml").write_text(PROJECT + declared, encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("good==1.2\n", encoding="utf-8")

    requirement = resolve_dependencies(tmp_path, SourceManager()).requirement("good")

    assert requirement is not None
    assert requirement.versions == versions
