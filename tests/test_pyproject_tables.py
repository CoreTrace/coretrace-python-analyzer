"""A package that several tables of one ``pyproject.toml`` declare.

``[project]`` gives the versions a built package requires, and so those pip installs. The entry
of ``[tool.poetry.dependencies]`` for the same package only adds to it when Poetry locks, a
source most often, and Poetry refuses two that share no version. An extra or a development
group adds to a package that is installed without it. So the first of these tables decides:
one that gives no version must not make a package vulnerable at any.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
POETRY = "[tool.poetry.dependencies]\n"


def alerts(root: Path, text: str) -> list[str]:
    advisory = {"id": "X-1", "package": "good", "vulnerable": "<2", "summary": "A flaw.", "severity": "high"}
    (root / "advisories.json").write_text(json.dumps({"schema": 1, "advisories": [advisory]}), encoding="utf-8")
    (root / "pyproject.toml").write_text(text, encoding="utf-8")
    return [finding.message for finding in engine.analyze_project(root, [engine.BUNDLED_PLUGINS]).findings]


@pytest.mark.parametrize("specifier", [">=2.5", "==2.5"])
@pytest.mark.parametrize(
    "tables",
    [
        "dependencies = ['good{}']\n" + POETRY + "good = {{ source = 'private' }}\n",
        "dependencies = ['Good{}']\n" + POETRY + "good = '*'\n",
        "dependencies = ['good{}']\n[tool.poetry.dev-dependencies]\ngood = '*'\n",
        "dependencies = ['good{}']\noptional-dependencies.fast = ['good[fast]']\n",
        "optional-dependencies.fast = ['good{}']\n" + POETRY + "good = {{ source = 'private', optional = true }}\n",
        POETRY + "good = '{}'\n[tool.poetry.dev-dependencies]\ngood = {{ version = '*', extras = ['dev'] }}\n",
    ],
    ids=["a source", "any version", "a development group", "an extra", "a source for an extra", "a development group of Poetry"],
)
def test_a_table_that_adds_to_a_package_does_not_free_its_version(tmp_path: Path, tables: str, specifier: str) -> None:
    assert alerts(tmp_path, PROJECT + tables.format(specifier)) == []


@pytest.mark.parametrize(
    ("tables", "message"),
    [
        ("dependencies = ['good==1.5']\n" + POETRY + "good = { source = 'private' }\n", "good <2 is required by good==1.5"),
        ("dependencies = ['good>=1']\n" + POETRY + "good = '^2.5'\n", "good <2 is allowed by good>=1"),
        ("dependencies = ['good==1.5']\n" + POETRY + "good = '2.5'\n", "good <2 is required by good==1.5"),
        ("dependencies = ['good>=1']\noptional-dependencies.fast = ['good[fast]>=2.5']\n", "good <2 is allowed by good>=1"),
        ("dependencies = ['other']\n" + POETRY + "good = '^1.5'\n", "good <2 is allowed by good^1.5"),
        ("optional-dependencies.a = ['other']\noptional-dependencies.b = ['good>=1']\n", "good <2 is allowed by good>=1"),
    ],
    ids=["a source", "a narrower range", "another version", "a narrower extra", "a package of Poetry alone", "a package of an extra alone"],
)
def test_a_vulnerable_version_that_the_first_table_allows_is_reported(tmp_path: Path, tables: str, message: str) -> None:
    assert alerts(tmp_path, PROJECT + tables) == [f"X-1: {message}: A flaw."]


def test_an_entry_that_only_adds_to_a_package_is_still_checked(tmp_path: Path) -> None:
    (note,) = alerts(tmp_path, PROJECT + "dependencies = ['good>=2.5']\n" + POETRY + "good = { version = 3 }\n")

    assert note.endswith("pyproject.toml: tool.poetry.dependencies.good.version must be a string")
