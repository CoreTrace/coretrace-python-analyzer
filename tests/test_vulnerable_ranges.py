"""Whether a requirement allows a vulnerable version, when neither names it.

The version a lock file pins used to answer for the requirement beside it. A lock file that
its tool refuses no longer does: what the requirement allows must then be found from its own
bounds, or the alert on the version that is installed would be lost.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import Requirement
from coretrace_python.source import SourceId

LOCKED = "[[package]]\nname = 'foo'\nversion = '2.0'\nsource = { registry = 'https://pypi.org/simple' }\n"
REFUSED = LOCKED + "[[package]]\nname = 1\n"


def requirement(specifier: str) -> Requirement:
    parsed = Requirement.parse(f"foo{specifier}", SourceId("requirements.txt"), 1)
    assert parsed is not None
    return parsed


@pytest.mark.parametrize("lock", ["poetry.lock", "uv.lock"])
@pytest.mark.parametrize("text", [LOCKED, REFUSED], ids=["a lock file", "a lock file its tool refuses"])
@pytest.mark.parametrize(
    ("specifier", "vulnerable", "affected"),
    [
        (">1.5", ">=1.5,<3", True),
        (">=1.5,!=1.5", ">=1.5,<3", True),
        (">1", "<3", True),
        ("", ">1,<3", True),
        (">1.5", "<1.5", False),
        (">1.5", "<=1.5", False),
    ],
)
def test_a_lock_file_hides_no_vulnerable_version_beside_it(
    tmp_path: Path, lock: str, text: str, specifier: str, vulnerable: str, affected: bool
) -> None:
    advisory = {"id": "X-1", "package": "foo", "vulnerable": vulnerable, "summary": "A flaw.", "severity": "high"}
    (tmp_path / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [advisory]}), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(f"foo{specifier}\n", encoding="utf-8")
    (tmp_path / lock).write_text(text, encoding="utf-8")

    findings = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS]).findings

    assert [f.rule_id for f in findings if f.rule_id != "syntax-error"] == ["vulnerable-dependency"] * affected


@pytest.mark.parametrize(
    ("specifier", "vulnerable"),
    [
        # Neither bound is itself in both ranges: a version above one of them is.
        (">1.0", "<2.0"),
        (">1", "<2"),
        (">1.0,<2.0", ">=0.5,<1.5"),
        ("<2.0", ">1.0,<1.5"),
        ("~=1.4.2", ">1.4.2,<1.4.5"),
        (">1.0", ">1.0,<=3.0"),
        (">=1.0,!=1.0", "<1.5"),
        (">1.4", "<1.4.5"),
        (">1.4.2.1", "<1.4.2.5"),
        ("!=0", "<0.5"),
        # A bound both ranges hold.
        (">=1.0", "<2.0"),
        ("<=1.0", ">=1.0"),
        ("<2.0", "<1.5"),
        ("", "<2.0"),
    ],
)
def test_a_vulnerable_version_the_requirement_allows_is_found(specifier: str, vulnerable: str) -> None:
    assert requirement(specifier).may_match(vulnerable)


@pytest.mark.parametrize(
    ("specifier", "vulnerable"),
    [
        (">1.0", "<1.0"),
        (">1.0", "<=1.0"),
        (">=1.0", "<1.0"),
        ("<1.0", ">=1.0"),
        ("<1.5", ">1.5,<2.0"),
        # The release after 1.4.2 is the one that fixes it.
        (">1.4.2", "<1.4.3"),
        (">=1.4.2,!=1.4.2", "<1.4.3"),
        ("~=1.4.2", ">=1.5,<1.6"),
    ],
)
def test_a_requirement_that_allows_no_vulnerable_version_is_not_reported(specifier: str, vulnerable: str) -> None:
    assert not requirement(specifier).may_match(vulnerable)


@pytest.mark.parametrize(("clauses", "may"), [(50, False), (51, True)])
def test_a_requirement_of_more_clauses_than_any_real_one_may_allow_any_version(clauses: int, may: bool) -> None:
    """To compare thousands of them with each advisory would take minutes."""

    assert requirement(",".join(f">={number}" for number in range(3, 3 + clauses))).may_match("<2") is may
