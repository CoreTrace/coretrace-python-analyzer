"""Declarations of a package that apply together, in one array of a ``pyproject.toml``.

``["good<5", "good>=2"]`` asks for the versions between both, as ``good>=2,<5`` does: a tool
installs none that either leaves out. Only declarations for different environments, or of
different extras, are alternatives.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
OLD, NEW = "python_version < '3.10'", "python_version >= '3.10'"


def alerts(root: Path, vulnerable: str, tables: str, **files: str) -> list[str]:
    """What is said of the project of ``tables`` when versions of ``good`` are ``vulnerable``."""

    advisory = {"id": "X-1", "package": "good", "vulnerable": vulnerable, "summary": "A flaw.", "severity": "high"}
    (root / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [advisory]}), encoding="utf-8")
    (root / "pyproject.toml").write_text(PROJECT + tables, encoding="utf-8")
    for name, text in files.items():
        (root / f"{name}.txt").write_text(text, encoding="utf-8")
    return [finding.message for finding in engine.analyze_project(root, [engine.BUNDLED_PLUGINS]).findings]


def array(*requirements: str) -> str:
    return "dependencies = [" + ", ".join(json.dumps(each) for each in requirements) + "]\n"


@pytest.mark.parametrize("reverse", [False, True], ids=["as written", "reversed"])
@pytest.mark.parametrize(
    "requirements",
    [
        ("good<5", "good>=2"),
        ("good", "good>=2,<5"),
        ("good>=1,<5", "good>=2"),
        ("good>=2,<5", "good>=2,<5"),
        (f"good<5 ; {OLD}", f"good>=2 ; {OLD}"),
        ("good>=2,<5", f"good>=1 ; {OLD}"),
        ("good>=2,<5", f"good==3.0 ; {OLD}"),
        # Nothing is installed where the marker holds: both would have to be.
        ("good>=2,<5", f"good==1.0 ; {OLD}"),
    ],
)
def test_no_version_that_one_of_them_leaves_out_is_reported(tmp_path: Path, requirements: tuple[str, ...], reverse: bool) -> None:
    tables = array(*(reversed(requirements) if reverse else requirements))

    assert alerts(tmp_path, "<2 || >=5", tables) == []
    (alert,) = alerts(tmp_path, "<3", tables)
    assert alert.startswith("X-1: good <3 is allowed by good")


@pytest.mark.parametrize("reverse", [False, True], ids=["as written", "reversed"])
@pytest.mark.parametrize(
    "tables",
    [
        array(f"good<5 ; {OLD}", f"good>=2 ; {NEW}"),
        "optional-dependencies = {{ {}, {} }}\n",
    ],
    ids=["two environments", "two extras"],
)
def test_the_versions_of_alternatives_are_all_reported(tmp_path: Path, tables: str, reverse: bool) -> None:
    extras = ["a = ['good<5']", "b = ['good>=2']"]

    text = tables.format(*(reversed(extras) if reverse else extras)) if "optional" in tables else tables

    assert len(alerts(tmp_path, "<2", text)) == 1


def test_the_versions_of_an_environment_that_another_file_leaves_out_are_those_of_both(tmp_path: Path) -> None:
    tables = array("good>=2", f"good<3 ; {OLD}")

    assert alerts(tmp_path, "<2", tables, requirements="good>=4\n") == []
    assert alerts(tmp_path, "<3", tables, requirements="good>=4\n") == ["X-1: good <3 is allowed by good>=4 || >=2,<3: A flaw."]


def test_the_message_gives_every_clause_once(tmp_path: Path) -> None:
    assert alerts(tmp_path, "<3", array("good>=2", "good!=2.5,>=2", "good<5")) == [
        "X-1: good <3 is allowed by good>=2,!=2.5,<5: A flaw."
    ]


def test_declarations_that_no_version_suits_all_count(tmp_path: Path) -> None:
    """No tool installs both, so that nothing tells which one is wrong."""

    assert len(alerts(tmp_path, "<2", array("good<2", "good>=3"))) == 1
    assert len(alerts(tmp_path, ">=3", array("good<2", "good>=3"))) == 1


WINDOWS, OTHERS = "sys_platform == 'win32'", "sys_platform != 'win32'"


@pytest.mark.parametrize(
    "requirements",
    [
        # A range beside the pin of an environment leaves this pin as it is.
        (f"good==1.5 ; {WINDOWS}", f"good>=1,<2 ; {WINDOWS}", f"good==2.5 ; {OTHERS}", f"good>=1 ; {OTHERS}"),
        (f"good>=1,<2 ; {WINDOWS}", f"good==1.5 ; {WINDOWS}", f"good==2.5 ; {OTHERS}"),
        ("good>=1", f"good==1.5 ; {WINDOWS}", f"good==2.5 ; {OTHERS}"),
    ],
)
@pytest.mark.parametrize("reverse", [False, True], ids=["as written", "reversed"])
def test_the_version_that_a_range_and_a_pin_give_an_environment_stands_for_no_other(
    tmp_path: Path, requirements: tuple[str, ...], reverse: bool
) -> None:
    tables = array(*(reversed(requirements) if reverse else requirements))

    assert len(alerts(tmp_path, "==1.5", tables)) == 1
    assert len(alerts(tmp_path, "==2.5", tables)) == 1


def test_the_last_line_decides_between_pins_whatever_its_environment_has_before(tmp_path: Path) -> None:
    tables = array(f"good==1.5 ; {WINDOWS}", f"good==2.5 ; {OTHERS}", f"good==1.5 ; {WINDOWS}")

    assert alerts(tmp_path, "<2", tables) == ["X-1: good <2 is required by good==1.5: A flaw."]
