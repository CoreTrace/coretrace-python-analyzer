"""The versions a requirement allows, compared as ranges with those a flaw affects.

A project that excludes each broken release of a package has a long requirement: how long it
is changes neither the alert, nor what the SBOM and the VEX say, and the time grows as its
length does.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from itertools import product
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import Requirement, Version, render_sbom, render_vex
from coretrace_python.source import SourceId

ADVISORY = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
THOUSANDS = 5_000


def excluding(count: int, major: int = 3) -> str:
    return "".join(f",!={major}.{number}" for number in range(count))


def requirement(specifier: str) -> Requirement:
    parsed = Requirement.parse(f"good{specifier}", SourceId("requirements.txt"), 1)
    assert parsed is not None
    return parsed


@pytest.mark.parametrize(
    ("version", "series", "within"),
    [
        ("2", "==2.0.*", True),
        ("2", "==2.0.0.*", True),
        ("2.0", "==2.*", True),
        ("0", "==0.0.*", True),
        ("2", "==2.1.*", False),
        ("2.1", "==2.0.*", False),
        ("2.0.1", "==2.0.0.*", False),
    ],
)
def test_a_version_is_in_its_series_whatever_zeros_end_it(version: str, series: str, within: bool) -> None:
    assert Version.parse(version).satisfies(series) is within
    assert requirement(f"=={version}").may_match(series) is within


RELEASES = ("0", "0.1", "0.1.1", "0.2", "1", "1.0.1", "1.1", "1.1.1", "1.2", "2")


@pytest.mark.parametrize(
    ("specifier", "releases"),
    [
        ("<1.1,<2,<3", "0 0.1 0.1.1 0.2 1 1.0.1"),
        (">=1.1,>=1,>0", "1.1 1.1.1 1.2 2"),
        ("<=1,>0.1", "0.1.1 0.2 1"),
        ("==1.1.*", "1.1 1.1.1"),
        ("~=1.1.0", "1.1 1.1.1"),
        ("~=1.1", "1.1 1.1.1 1.2"),
        ("^1.1", "1.1 1.1.1 1.2"),
        ("^0.1", "0.1 0.1.1"),
        # What an alternative excludes, in any order, inside its bounds or outside.
        ("!=1.1,!=0.1", "0 0.1.1 0.2 1 1.0.1 1.1.1 1.2 2"),
        ("<1,!=1.1", "0 0.1 0.1.1 0.2"),
        (">=1.1,!=0.1,!=2", "1.1 1.1.1 1.2"),
        (">=1,<=1.1,!=1,!=1.1", "1.0.1"),
        (">=1,<=1,!=1", ""),
        # Alternatives, in any order, apart or one within the other.
        (">1.2 || <0.1", "0 2"),
        (">=0.1,<2 || ==1", "0.1 0.1.1 0.2 1 1.0.1 1.1 1.1.1 1.2"),
        (">=1,!=1.1 || ==1.1.*", "1 1.0.1 1.1 1.1.1 1.2 2"),
        (">2,<1 || ==0", "0"),
    ],
)
def test_bounds_exclusions_and_alternatives_allow_these_releases(specifier: str, releases: str) -> None:
    assert " ".join(each for each in RELEASES if Version.parse(each).satisfies(specifier)) == releases
    assert [requirement(f"=={each}").may_match(specifier) for each in RELEASES] == [each in releases.split() for each in RELEASES]


@pytest.mark.parametrize("vulnerable", ["", "*"])
def test_a_flaw_of_every_version_affects_a_requirement_of_any(vulnerable: str) -> None:
    assert requirement("").may_match(vulnerable)


@pytest.mark.parametrize("count", [49, 50, 51, THOUSANDS])
@pytest.mark.parametrize(("bound", "affected"), [(">=2", False), (">=1", True)])
def test_the_exclusions_of_a_requirement_change_no_document(
    tmp_path: Path, bound: str, affected: bool, count: int
) -> None:
    specifier = bound + excluding(count)
    (tmp_path / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [ADVISORY]}), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(f"good{specifier}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import good\n", encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])
    known = (analysis.dependencies, analysis.advisories)
    sbom = json.loads(render_sbom(*known, "tool", "1"))
    now = datetime(2026, 12, 31, tzinfo=UTC)
    vex = json.loads(render_vex(*known, analysis.findings, analysis.coverage, tmp_path, "tool", "1", now))

    found = [(f.rule_id, Path(str(f.span.source_id)).name, f.span.start_line) for f in analysis.findings]
    assert found == [("vulnerable-dependency", "requirements.txt", 1)] * affected
    (component,) = sbom["components"]
    assert component["properties"] == [{"name": "coretrace:specifier", "value": specifier}]
    assert [flaw["id"] for flaw in sbom["vulnerabilities"]] == ["X-1"] * affected
    assert [each["status"] for each in vex["statements"]] == ["under_investigation"] * affected


@pytest.mark.parametrize(
    ("specifier", "vulnerable", "affected"),
    [
        (">=2" + excluding(THOUSANDS), "<2", False),
        (">=1" + excluding(THOUSANDS), "<2", True),
        # Every release up to the flaw is excluded but one.
        (">=1" + excluding(THOUSANDS, 1).replace(",!=1.4000", ""), f">=1,<1.{THOUSANDS - 1}.1,!=1.0.1", True),
        (",".join(f">={number}" for number in range(3, 3 + THOUSANDS)), "<2", False),
        (",".join(f">={number}" for number in range(3, 3 + THOUSANDS)), f">{THOUSANDS}", True),
        (" || ".join(f">={number},<={number}" for number in range(3, 3 + THOUSANDS)), "<2 || ==2.5", False),
        (" || ".join(f">={number},<={number}" for number in range(3, 3 + THOUSANDS)), f"=={THOUSANDS}", True),
        (" || ".join(f">={n},<{n}.1" for n in range(THOUSANDS)), " || ".join(f">={n}.1,<{n + 1}" for n in range(THOUSANDS)), False),
        (" || ".join(f">={n},<{n}.1" for n in range(THOUSANDS)), " || ".join(f">={n}.0.9,<{n + 1}" for n in range(THOUSANDS)), True),
        # Each version named has as many numbers as there are clauses.
        (">=2" + excluding(1_000) + ",!=" + ".".join(["9"] * 50_000), "<2", False),
    ],
    ids=[
        "exclusions, fixed", "exclusions, vulnerable", "all but one", "bounds, fixed", "bounds, vulnerable",
        "alternatives, fixed", "alternatives, vulnerable", "ranges on both sides, fixed",
        "ranges on both sides, vulnerable", "a version of many numbers",
    ],
)  # fmt: skip
def test_thousands_of_clauses_are_compared_at_once(specifier: str, vulnerable: str, affected: bool) -> None:
    """One by one, against every version named, they took a minute for each advisory."""

    started = time.process_time()

    assert requirement(specifier).may_match(vulnerable) is affected
    assert time.process_time() - started < 5


def test_two_ranges_meet_when_a_release_is_in_both() -> None:
    operators = ("==", "!=", "<", "<=", ">", ">=", "~=", "^")
    specifiers = [f"{operator}{version}" for operator in operators for version in ("1", "1.0.1", "1.1")]
    specifiers += [f"{one},{other}" for one, other in zip(specifiers, reversed(specifiers), strict=True)]
    specifiers += [f"{one} || {other}" for one, other in zip(specifiers[:24], specifiers[5:29], strict=True)]
    releases = [Version(numbers) for numbers in product(range(4), repeat=3)]
    allowed = {each: {release for release in releases if release.satisfies(each)} for each in specifiers}

    for wanted, vulnerable in product(specifiers, repeat=2):
        assert requirement(f">=0,{wanted}").may_match(vulnerable) is bool(allowed[wanted] & allowed[vulnerable]), (
            wanted,
            vulnerable,
        )
