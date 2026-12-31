"""The versions a requirement allows, compared as ranges with those a flaw affects."""

from __future__ import annotations

import pytest

from coretrace_python.dependency import Requirement, Version
from coretrace_python.source import SourceId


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
