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
