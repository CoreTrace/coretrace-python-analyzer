"""A package that one table of a ``pyproject.toml`` declares several times.

``[project]`` declares it once for each environment, such as a version of Python, and each
extra may declare it again. Any of them may be the one installed: the versions of all count,
in whatever order they are written.
"""

from __future__ import annotations

from itertools import permutations

import pytest

from coretrace_python.dependency import Requirement, parse_dependencies
from coretrace_python.source import SourceManager

PROJECT = "[project]\nname = 'app'\nversion = '1'\n"


def declared(text: str) -> Requirement:
    graph = parse_dependencies(SourceManager().add_source("pyproject.toml", PROJECT + text))
    assert (graph.names, graph.errors) == (("good",), ())
    return graph.requirements[0]


@pytest.mark.parametrize("order", list(permutations(range(3))))
@pytest.mark.parametrize("table", ["dependencies = [{}, {}, {}]\n", "optional-dependencies = {{ a = [{}], b = [{}, {}] }}\n"], ids=["dependencies", "extras"])
def test_the_versions_of_each_environment_count_in_any_order(table: str, order: tuple[int, ...]) -> None:
    texts = ["'good>=2.11,<3; python_version < \"3.14\"'", "'good>=2.12,<3; python_version == \"3.14\"'", "'good==3.5; python_version > \"3.14\"'"]

    requirement = declared(table.format(*(texts[index] for index in order)))

    allowed = {version: requirement.may_match(f"=={version}") for version in ("2.10", "2.11", "2.12", "3.0", "3.5", "4.0")}
    assert allowed == {"2.10": False, "2.11": True, "2.12": True, "3.0": False, "3.5": True, "4.0": False}
    assert requirement.pinned is None


@pytest.mark.parametrize("texts", ["'good{0}', 'good>=2{1}'", "'good>=2{1}', 'good{0}'"])
@pytest.mark.parametrize(
    ("markers", "specifier"), [(("", ""), ">=2"), ((' ; os_name == "nt"', ' ; os_name == "posix"'), "")], ids=["together", "two environments"]
)
def test_a_declaration_without_a_version_allows_any_in_its_own_environment(texts: str, markers: tuple[str, str], specifier: str) -> None:
    requirement = declared(f"dependencies = [{texts.format(*markers)}]\n")

    assert (requirement.specifier, requirement.pinned) == (specifier, None)


@pytest.mark.parametrize("specifier", [">=2", "==2.0", ""])
def test_a_package_declared_twice_alike_is_as_declared_once(specifier: str) -> None:
    once, twice = declared(f"dependencies = ['good{specifier}']\n"), declared(f"dependencies = ['good{specifier}', 'good{specifier}']\n")

    assert (twice.specifier, twice.pinned, twice.optional) == (once.specifier, once.pinned, once.optional)


def test_a_package_pinned_in_every_environment_is_pinned() -> None:
    texts = "'good==1.0; python_version < \"3.9\"', 'good==2.0; python_version >= \"3.9\"'"

    assert declared(f"dependencies = [{texts}]\n").pinned is not None
