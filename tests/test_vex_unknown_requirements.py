"""An OpenVEX document claims no more than the dependency files show.

A package is ``not_affected`` when, among other things, no other package requires it. A
lock file shows it for the packages it lists. What a dependency file that could not be
read declares is not known, nor what a package that no lock file lists requires: either
may require the vulnerable package, so the statement stays ``under_investigation``.
"""

from __future__ import annotations

import errno
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import Advisory, AdvisoryEntryPoint, dump_advisories, render_vex
from coretrace_python.findings import Severity
from coretrace_python.semantic.symbols import SymbolId

ENTRY_POINT = AdvisoryEntryPoint(SymbolId("python.vulnlib.parse"), "parse runs code from the document (commit abc1234)")
ADVISORY = Advisory(
    "CVE-2099-0401", "vulnlib", "<1.1", "parse runs code", Severity.HIGH, entry_points=(ENTRY_POINT,), modules=("vulnlib",)
)
LOCK = '[[package]]\nname = "vulnlib"\nversion = "1.0"\n'
UV_LOCK = LOCK + 'source = { registry = "https://pypi.org/simple" }\n'
PROJECT = "[project]\nname = 'app'\nversion = '1'\n"


def status(root: Path, files: dict[str, str]) -> tuple[str, str]:
    """The status of the vulnerable package in the project ``files`` make, and why."""

    for name, text in {"app.py": "import vulnlib\n", "uv.lock": UV_LOCK, **files}.items():
        (root / name).write_text(text, encoding="utf-8")
    (root / "advisories.json").write_text(dump_advisories([ADVISORY]), encoding="utf-8")
    analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])
    document = render_vex(
        analysis.dependencies, analysis.advisories, analysis.findings, analysis.coverage, root, "coretrace", "0", datetime(2026, 12, 23, tzinfo=UTC)
    )
    (statement,) = json.loads(document)["statements"]
    return statement["status"], statement.get("status_notes") or statement["impact_statement"]


@pytest.mark.parametrize(
    ("name", "text", "reason"),
    [
        ("poetry.lock", "package = 'vulnlib'\n", "package must be an array"),
        ("poetry.lock", "x = " + "[" * 3000 + "]" * 3000, "nested too deeply for Python's parser"),
        ("pyproject.toml", PROJECT + "dependencies = 'framework'\n", "project.dependencies must be an array"),
    ],
    ids=["a lock file of another shape", "a lock file nested too deeply", "a pyproject.toml of another shape"],
)
def test_a_dependency_file_that_could_not_be_read_may_require_the_package(tmp_path: Path, name: str, text: str, reason: str) -> None:
    found, notes = status(tmp_path, {name: text})

    assert found == "under_investigation"
    assert notes == (
        "No code of the project reaches the entry points of CVE-2099-0401 (python.vulnlib.parse), but other "
        f"installed packages may require vulnlib, as not every dependency file could be read in full ({name}: {reason})."
    )


def test_the_statement_names_a_file_the_system_cannot_read_from_the_project(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").symlink_to("x" * 300)

    found, notes = status(tmp_path, {})

    assert found == "under_investigation"
    assert notes.endswith(f"(requirements.txt: [Errno {errno.ENAMETOOLONG}] File name too long: 'requirements.txt').")


@pytest.mark.parametrize(
    "files",
    [{}, {"pyproject.toml": PROJECT + "dependencies = ['vulnlib']\n"}, {"poetry.lock": LOCK}],
    ids=["the lock file alone", "with its pyproject.toml", "with another lock file"],
)
def test_the_package_is_not_affected_when_every_dependency_file_is_read(tmp_path: Path, files: dict[str, str]) -> None:
    assert status(tmp_path, files)[0] == "not_affected"
