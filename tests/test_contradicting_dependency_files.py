"""What several dependency files allow together of one package.

A version that one file pins is the one of every file it suits. Where no version suits two
files, nothing tells which one is followed, ``pip install -r requirements.txt`` or ``uv
sync``: the versions of both count, or the alert on the one that is installed would be lost.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.dependency import DependencyGraph, render_sbom
from coretrace_python.source import SourceManager

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"
NAMES = {"dev": "requirements-dev.txt", "txt": "requirements.txt", "toml": "pyproject.toml", "poetry": "poetry.lock", "uv": "uv.lock"}


def locked(version: str, refused: bool = False) -> str:
    """A lock file that pins ``foo``, with a package Poetry and uv refuse, or not."""

    source = "source = { registry = 'https://pypi.org/simple' }"
    return f"[[package]]\nname = 'foo'\nversion = '{version}'\n{source}\n" + ("[[package]]\nname = 1\n" if refused else "")


def together(root: Path, files: dict[str, str]) -> DependencyGraph:
    for name, text in files.items():
        (root / NAMES[name]).write_text(PROJECT + f"dependencies = [{text}]\n" if name == "toml" else text, encoding="utf-8")
    return engine.resolve_dependencies(root, SourceManager())


@pytest.mark.parametrize(
    ("files", "place", "versions"),
    [
        ({"txt": "foo==1.0\n", "toml": "'foo==2.0'"}, "requirements.txt", "==1.0 || ==2.0"),
        ({"txt": "foo==2.0\n", "toml": "'foo==1.0'"}, "requirements.txt", "==2.0 || ==1.0"),
        ({"dev": "foo>=2\n", "txt": "foo==1.0\n"}, "requirements-dev.txt", ">=2 || ==1.0"),
        ({"txt": "foo==1.0\n", "uv": locked("2.0")}, "requirements.txt", "==1.0 || ==2.0"),
        ({"poetry": locked("1.0"), "uv": locked("2.0")}, "uv.lock", "==1.0 || ==2.0"),
        ({"txt": "foo==1.0\n", "toml": "'foo==2.0'", "uv": locked("2.0")}, "requirements.txt", "==1.0 || ==2.0"),
        ({"txt": "foo>=1\n", "toml": "'foo<2'", "uv": locked("2.0")}, "pyproject.toml", "<2 || ==2.0"),
        ({"poetry": locked("1.0", refused=True), "uv": locked("2.0")}, "uv.lock", "==1.0 || ==2.0"),
        ({"toml": "'foo>=1', 1", "uv": locked("2.0", refused=True)}, "pyproject.toml", ">=1"),
    ],
    ids=[
        *("a pyproject.toml", "the other way", "a range", "a lock file", "two lock files", "a third that agrees with one"),
        *("a third that suits one of two", "a lock file its tool refuses, read first", "two files their tools refuse"),
    ],
)
def test_the_versions_of_files_that_contradict_each_other_all_count(
    tmp_path: Path, files: dict[str, str], place: str, versions: str
) -> None:
    requirement = together(tmp_path, files).requirement("foo")

    assert requirement is not None
    assert (Path(str(requirement.span.source_id)).name, requirement.specifier, requirement.pinned) == (place, versions, None)
    assert requirement.may_match("<2")


@pytest.mark.parametrize(
    "files",
    [
        {"txt": "foo>=1\n", "uv": locked("2.0")},
        {"txt": "foo\n", "toml": "'foo==2.0'"},
        {"txt": "foo==2.0\n", "toml": "'foo>=1'"},
        {"dev": "foo==2.0\n", "txt": "foo==3.0\n", "toml": "'foo'"},
        {"dev": "foo~=2.0\n", "txt": "foo!=2.0\n"},
    ],
    ids=["a lock file", "a version", "a range", "two versions", "two ranges"],
)
def test_a_version_that_suits_another_file_narrows_it(tmp_path: Path, files: dict[str, str]) -> None:
    requirement = together(tmp_path, files).requirement("foo")

    assert requirement is not None
    assert not requirement.may_match("<2")


def test_a_bill_of_materials_gives_no_version_to_a_package_two_files_pin_apart(tmp_path: Path) -> None:
    graph = together(tmp_path, {"txt": "foo==1.0\n", "uv": locked("2.0")})

    (component,) = json.loads(render_sbom(graph, [], "tool", "1"))["components"]

    assert (component["purl"], component.get("version")) == ("pkg:pypi/foo", None)
    assert component["properties"] == [{"name": "coretrace:specifier", "value": "==1.0 || ==2.0"}]
