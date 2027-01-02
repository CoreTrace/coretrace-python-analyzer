"""What a ``pyproject.toml`` declares several times, beside what other files require.

The version of an extra, of one environment or of Poetry's table is installed by those who
follow it. When another file asks for versions that leave it out, neither is known to be the
one that is followed: both count, or the alert on the one that is installed would be lost.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import Requirement
from coretrace_python.source import SourceManager

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
POETRY = "[tool.poetry.dependencies]\n"


def together(root: Path, requirements: str, tables: str) -> Requirement:
    (root / "requirements.txt").write_text(requirements, encoding="utf-8")
    (root / "pyproject.toml").write_text(PROJECT + tables, encoding="utf-8")
    graph = engine.resolve_dependencies(root, SourceManager())
    assert (graph.names, graph.errors) == (("good",), ())
    return graph.requirements[0]


@pytest.mark.parametrize(
    ("requirements", "tables", "versions"),
    [
        ("good>=2.0.1\n", "dependencies = ['good']\noptional-dependencies.old = ['good==1.0']\n", ">=2.0.1 || ==1.0"),
        ("good==2.0\n", "dependencies = ['good!=3']\noptional-dependencies.old = ['good<2']\n", "==2.0 || <2"),
        ("good>=2\n", "dependencies = ['good ; python_version > \"3.9\"', 'good==1.0 ; python_version <= \"3.9\"']\n", ">=2 || ==1.0"),
        ("good>=2\n", "dependencies = ['good']\n" + POETRY + "good = '1.0'\n", ">=2 || ==1.0"),
        ("good>=2\n", POETRY + "good = '*'\n[tool.poetry.dev-dependencies]\ngood = '1.0'\n", ">=2 || ==1.0"),
    ],
    ids=["an extra", "the range of an extra", "an environment", "Poetry", "a development group"],
)
def test_a_version_that_another_file_leaves_out_still_counts(tmp_path: Path, requirements: str, tables: str, versions: str) -> None:
    requirement = together(tmp_path, requirements, tables)

    assert (requirement.specifier, requirement.pinned) == (versions, None)


@pytest.mark.parametrize(
    ("requirements", "tables", "versions"),
    [
        ("good==2.6\n", "dependencies = ['good>=2.5']\noptional-dependencies.fast = ['good[fast]']\n", "==2.6"),
        ("good==2.6\n", "dependencies = ['good>=2.5']\noptional-dependencies.fast = ['good[fast]>=1']\n", "==2.6"),
        ("good==2.6\n", "dependencies = ['good>=1 ; python_version < \"3.9\"', 'good>=2 ; python_version >= \"3.9\"']\n", "==2.6"),
        ("good\n", "dependencies = ['good>=1 ; python_version < \"3.9\"', 'good==2.0 ; python_version >= \"3.9\"']\n", ">=1 || ==2.0"),
        ("good\n", "dependencies = ['good==2.0', 'good==2.0']\n", "==2.0"),
        # No tool installs an extra or an entry of Poetry that excludes what ``[project]`` asks for.
        ("good==3.0\n", "dependencies = ['good==3.0']\noptional-dependencies.old = ['good==1.0']\n", "==3.0"),
        ("good==3.0\n", "dependencies = ['good>=3']\n" + POETRY + "good = '^1.0'\n", "==3.0"),
    ],
    ids=["no version", "a wider range", "two environments", "no version elsewhere", "twice the same", "an extra refused", "an entry of Poetry refused"],
)
def test_a_version_that_suits_every_file_is_the_only_one(tmp_path: Path, requirements: str, tables: str, versions: str) -> None:
    assert together(tmp_path, requirements, tables).versions == versions


@pytest.mark.parametrize("specifiers", [("", "==1.0,>2"), ("==1.0,>2", "")], ids=["read last", "read first"])
def test_a_requirement_that_allows_no_version_hides_none(tmp_path: Path, specifiers: tuple[str, str]) -> None:
    requirement = together(tmp_path, f"good{specifiers[0]}\n", f"dependencies = ['good{specifiers[1]}']\n")

    assert (requirement.specifier, requirement.pinned) == ("", None)


@pytest.mark.parametrize("count", [50, 51])
def test_a_package_of_many_versions_is_at_each_of_them_and_no_other(tmp_path: Path, count: int) -> None:
    texts = [f"'good>=2,!=2.{index}'" for index in range(count)]
    alike = ["'good>=2,!=2.0'"] * 100

    requirement = together(tmp_path, "good\n", f"dependencies = [{', '.join(texts + alike)}]\n")

    assert requirement.specifier == ",".join([">=2", *(f"!=2.{index}" for index in range(count))])
    assert requirement.may_match(">=2")
    assert not requirement.may_match("<2")
    assert not any(requirement.may_match(f"==2.{index}") for index in range(count))


def test_what_an_extra_pins_narrows_no_other_file(tmp_path: Path) -> None:
    (tmp_path / "requirements-old.txt").write_text("good<1\n", encoding="utf-8")

    requirement = together(tmp_path, "good>=2\n", "dependencies = ['good']\noptional-dependencies.fast = ['good==2.5']\n")

    assert requirement.versions == "<1 || >=2"


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("pyproject.toml", PROJECT + "dependencies = ['good==1.0 ; python_version < \"3.9\"', 'good==2.0 ; python_version >= \"3.9\"']\n"),
        ("uv.lock", "".join(f"[[package]]\nname = 'good'\nversion = '{version}'\nsource = {{ registry = 'x' }}\n" for version in ("1.0", "2.0"))),
    ],
)
def test_a_package_that_one_file_pins_for_each_environment_stays_pinned(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / "requirements.txt").write_text("good\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")

    (requirement,) = engine.resolve_dependencies(tmp_path, SourceManager()).requirements

    assert requirement.versions == "==2.0"
