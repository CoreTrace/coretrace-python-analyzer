"""The versions each declaration of a dependency allows, as the tool that reads it says.

A package read under another name, or allowed fewer versions than its tool allows it, hides
a vulnerable one; one allowed more is reported for versions that are never installed.
"""

from __future__ import annotations

import json

import pytest

from coretrace_python.dependency import Requirement, parse_dependencies, render_sbom
from coretrace_python.source import SourceId, SourceManager, SourceSpan
from coretrace_python.source.positions import file_location


def declared(name: str, text: str) -> Requirement:
    """The only package ``text`` declares, which must be ``foo``."""

    graph = parse_dependencies(SourceManager().add_source(name, text))
    assert (graph.names, graph.errors) == (("foo",), ())
    return graph.requirements[0]


def allowed(requirement: Requirement, versions: str) -> str:
    """Those of ``versions`` the requirement allows."""

    return " ".join(version for version in versions.split() if requirement.may_match(f"=={version}"))


# --------------------------------------------------------------------------- Poetry

VERSIONS = "0.9 1.0 1.1.9 1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9 2.0 3.0 3.5 4.0"


def poetry(constraint: str) -> Requirement:
    return declared("pyproject.toml", f"[tool.poetry.dependencies]\nfoo = {constraint}\n")


@pytest.mark.parametrize(
    ("constraint", "versions"),
    [
        ("'1.2.3'", "1.2.3"),
        ("' 1.2.3 '", "1.2.3"),
        ("'=1.2.3'", "1.2.3"),
        ("'= 1.2.3'", "1.2.3"),
        ("'1.2.*'", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"),
        ("'=1.2.*'", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"),
        ("{ version = '1.2.3', optional = true }", "1.2.3"),
        # What was read as Poetry reads it.
        ("'==1.2.3'", "1.2.3"),
        ("'== 1.2.3'", "1.2.3"),
        ("'!=1.2.3'", "0.9 1.0 1.1.9 1.2 1.2.2 1.2.4 1.2.9 1.3 1.9 2.0 3.0 3.5 4.0"),
        ("'^1.2.3'", "1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("'~=1.2.3'", "1.2.3 1.2.4 1.2.9"),
        ("'>=1.2.3'", "1.2.3 1.2.4 1.2.9 1.3 1.9 2.0 3.0 3.5 4.0"),
        ("'>=1.2.3,<1.3'", "1.2.3 1.2.4 1.2.9"),
        ("'*'", VERSIONS),
        ("{ git = 'https://example.org/foo.git' }", VERSIONS),
    ],
)
def test_a_constraint_of_one_version_or_of_an_operator_is_read_as_poetry_reads_it(constraint: str, versions: str) -> None:
    assert allowed(poetry(constraint), VERSIONS) == versions


@pytest.mark.parametrize(
    ("constraint", "versions"),
    [
        ("~1", "1.0 1.1.9 1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("~1.2", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"),
        ("~1.2.3", "1.2.3 1.2.4 1.2.9"),
        ("~ 1.2.3", "1.2.3 1.2.4 1.2.9"),
        ("~1.2.3.1", "1.2.4 1.2.9"),
        # An operator of its own, which leaves the last number free.
        ("~=1.2", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
    ],
)
def test_a_tilde_allows_the_later_versions_of_the_same_minor_release(constraint: str, versions: str) -> None:
    assert allowed(poetry(f"'{constraint}'"), VERSIONS) == versions


def test_a_vulnerable_range_a_tilde_excludes_is_not_allowed() -> None:
    requirement = poetry("'~1.2.3'")

    assert not requirement.may_match(">=1.3,<1.4")
    assert not requirement.may_match("<1.2.3")
    assert requirement.may_match("<1.2.5")
    assert requirement.may_match(">=1.2,<2.0")


@pytest.mark.parametrize(
    ("constraint", "versions"),
    [
        # A space separates clauses as a comma does.
        (">=1.2 <2.0", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        (">= 1.2  < 2.0", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("^1.2 !=1.3", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.9"),
        (">= 1.2 , < 2.0,", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        # One bar or two separate alternatives.
        ("1.2 || 3.0", "1.2 3.0"),
        ("1.2|3.0", "1.2 3.0"),
        ("==1.2 || ==3.0", "1.2 3.0"),
        ("^1.2 | ^3.0", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9 3.0 3.5"),
        (">=1.0 <1.2 || >=3.5", "1.0 1.1.9 3.5 4.0"),
        # An older Poetry takes an x for a star.
        ("1.2.x || 3.X", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 3.0 3.5"),
        # The development version of a package, which Poetry takes for its version zero.
        ("^1.2 || dev", VERSIONS),
        # A star beside a clause adds nothing to it, and as an alternative allows any version.
        ("*,<1.2", "0.9 1.0 1.1.9"),
        ("* || 1.2", VERSIONS),
        ("1.2 || x", VERSIONS),
        # Poetry refuses this one, which says nothing of the version installed.
        ("1.0 - 2.0", VERSIONS),
    ],
)
def test_clauses_and_alternatives_are_separated_as_poetry_separates_them(constraint: str, versions: str) -> None:
    assert allowed(poetry(f"'{constraint}'"), VERSIONS) == versions


@pytest.mark.parametrize(
    ("constraint", "pinned"), [("1.2.3", True), ("==1.2.3", True), ("1.2.*", False), ("1.2 || 3.0", False), ("==1.2 || ==3.0", False)]
)
def test_only_a_constraint_that_allows_one_version_pins_it(constraint: str, pinned: bool) -> None:
    assert (poetry(f"'{constraint}'").pinned is not None) is pinned


@pytest.mark.parametrize(
    ("constraints", "versions"),
    [
        ("[{ version = '1.2.3', python = '<3.8' }, { version = '^3.0', python = '>=3.8' }]", "1.2.3 3.0 3.5"),
        ("['1.2.3', '>=2,<3']", "1.2.3 2.0"),
        ("[{ version = '1.2 || 3.0', python = '<3.8' }, { version = '~2.0', python = '>=3.8' }]", "1.2 2.0 3.0"),
        # Without a version, or with one that is no constraint, one of them allows any.
        ("[{ version = '1.2.3', python = '<3.8' }, { git = 'https://example.org/foo.git', python = '>=3.8' }]", VERSIONS),
        ("[{ version = '1.2.3', python = '<3.8' }, { version = '*', python = '>=3.8' }]", VERSIONS),
        ("[{ version = '1.2.3', python = '<3.8' }, { version = '1.0 - 2.0', python = '>=3.8' }]", VERSIONS),
        ("[]", VERSIONS),
    ],
)
def test_an_array_allows_what_each_of_its_constraints_allows(constraints: str, versions: str) -> None:
    assert allowed(poetry(constraints), VERSIONS) == versions


@pytest.mark.parametrize("constraint", ["1.2.3", ">=1.0 <2.0", "^1.0||^2.0", "~1.2", "=1.*", "^1.0"])
def test_a_constraint_without_a_line_is_told_apart_as_0_25_0_tells_it(constraint: str) -> None:
    """A baseline holds the digest of such a place: another one would report again what
    the baseline accepts."""

    requirement = declared("pyproject.toml", f"[tool.poetry.dependencies.foo]\nversion = '{constraint}'\n")

    path = ("tool", "poetry", "dependencies", "foo")
    assert requirement.span == file_location(SourceId("pyproject.toml"), path, f"foo{constraint}")


def test_any_version_without_a_line_is_told_apart_as_0_25_0_tells_it() -> None:
    requirement = declared("pyproject.toml", "[tool.poetry.dependencies.foo]\nversion = '*'\n")

    assert requirement.span == file_location(SourceId("pyproject.toml"), ("tool", "poetry", "dependencies", "foo"), "foo")


@pytest.mark.parametrize("constraint", ["", " ", "latest", "^one", "1.0 beta", ">=1.0 foo", ">=", "||", "^1.0 || ", "(==2.0)", "(>=1.2,<1.3 || >=3.5)"])
@pytest.mark.parametrize(
    ("form", "where"),
    [("'{}'", ""), ("{{ version = '{}', optional = true }}", ".version"), ("['^2.0', '{}']", "[1]")],
    ids=["alone", "in a table", "in an array"],
)
def test_a_constraint_poetry_refuses_is_reported_and_allows_any_version(constraint: str, form: str, where: str) -> None:
    text = f"[tool.poetry.dependencies]\nbar = '1.0'\nfoo = {form.format(constraint)}\n"

    graph = parse_dependencies(SourceManager().add_source("pyproject.toml", text))

    assert graph.errors == (f"pyproject.toml: tool.poetry.dependencies.foo{where} must be a constraint",)
    assert [(r.name, r.specifier, r.pinned is None) for r in graph.requirements] == [("bar", "==1.0", False), ("foo", "", True)]


# --------------------------------------------------------------------------- PEP 508

# ``poetry add`` writes the versions of a ``[project]`` dependency in parentheses.
@pytest.mark.parametrize(
    ("text", "versions"),
    [
        ("foo (>=1.2,<2.0)", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo(>=1.2,<2.0)", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo[bar] ( >=1.2 , <2.0 ) ; python_version > '3.8'", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo (==1.2.3)", "1.2.3"),
        ("foo ()", VERSIONS),
        ("foo>=1.2,<2.0", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo @ https://example.org/foo-1.2.3.whl", VERSIONS),
    ],
)
def test_versions_in_parentheses_are_read_as_those_without(text: str, versions: str) -> None:
    listed = declared("requirements.txt", text + "\n")
    published = declared("pyproject.toml", f'[project]\ndependencies = ["{text}"]\n')

    assert allowed(listed, VERSIONS) == allowed(published, VERSIONS) == versions
    assert (listed.pinned is not None) is (published.pinned is not None) is (versions == "1.2.3")


@pytest.mark.parametrize("specifier", ["^1.0", "~1.0", "=1.0", " 1.0", "==3.0 beta", ">=1 <2", " bar", "[", ">=", "<>1.0", "==1.0 || ==2.0"])
def test_a_requirement_in_no_format_is_reported_and_allows_any_version(specifier: str) -> None:
    text = f"[project]\ndependencies = ['bar==1.0', 'foo{specifier}']\n"

    graph = parse_dependencies(SourceManager().add_source("pyproject.toml", text))

    assert graph.errors == ("pyproject.toml: project.dependencies[1] must be a requirement",)
    assert [(r.name, r.specifier, r.pinned is None) for r in graph.requirements] == [("bar", "==1.0", False), ("foo", "", True)]


@pytest.mark.parametrize(
    "specifier",
    ["", "[a,b]", ">=1", " >= 1 , < 2 ", "(>=1)", " (>=1,<2) ", ">=1,", "~=1.4", "===any", "==1.*", "!=1.2.*", "==1!1.0+local.1", " @ https://example.org/foo,1.0.zip", "@git+https://example.org/foo.git@main", ">=1.0rc1.dev2; python_version < '3.9'"],
)
def test_a_requirement_packaging_reads_is_not_reported(specifier: str) -> None:
    declared("pyproject.toml", f"[project]\ndependencies = [\"foo{specifier}\"]\n")


# --------------------------------------------------------------------------- requirements.txt

HASHES = " \\\n    --hash=sha256:00 \\\n    --hash=sha256:11\n"


@pytest.mark.parametrize(
    ("text", "versions"),
    [
        ("foo>=1.2,\\\n    <2.0\n", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo>=1.\\\n2,<2.0\n", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo \\\n  >=1.2 \\\n  ,<2.0" + HASHES, "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo>=1.2,<2.0 --hash=sha256:00\n", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo>=1.2,<2.0 -C key=value\n", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("foo==1.2.3" + HASHES, "1.2.3"),
        ("foo==1.2.3 ; python_version > '3.8'" + HASHES, "1.2.3"),
        ("foo==1.2.3 \\", "1.2.3"),
        ("foo==1.2.3  # why\n", "1.2.3"),
    ],
)
def test_a_requirement_goes_on_after_a_backslash_and_ends_at_its_options(text: str, versions: str) -> None:
    requirement = declared("requirements.txt", "# The only one.\n\n" + text)

    assert allowed(requirement, VERSIONS) == versions
    assert (requirement.pinned is not None) is (versions == "1.2.3")
    assert requirement.span == SourceSpan(SourceId("requirements.txt"), 3, 1)


def test_a_comment_is_not_continued() -> None:
    """As pip joins lines: the backslash of a comment is part of it, and a comment ends the
    line before it."""

    text = "# not this one \\\nfoo==1.2.3\nbar==1.0 \\\n# nor this one \\\nbaz==2.0\n"

    graph = parse_dependencies(SourceManager().add_source("requirements.txt", text))

    assert [(r.name, r.specifier, r.span.start_line) for r in graph.requirements] == [("bar", "==1.0", 3), ("baz", "==2.0", 5), ("foo", "==1.2.3", 2)]


ARCHIVE = "https://example.org/foo/archive/0123.zip"


@pytest.mark.parametrize(
    ("line", "versions"),
    [
        (f"{ARCHIVE}#egg=foo==1.2.3+git", "1.2.3"),
        (f"{ARCHIVE}#egg=foo==1.2.3+git&subdirectory=foo ; python_version < '3.9'" + HASHES, "1.2.3"),
        (f"{ARCHIVE}#subdirectory=foo&egg=foo", VERSIONS),
        ("git+https://example.org/foo.git@main#egg=foo", VERSIONS),
        ("git+ssh://git@example.org/foo.git#egg=foo[extra]  # why", VERSIONS),
        ("./vendor/foo#egg=foo", VERSIONS),
        # These name their package first.
        (f"foo @ {ARCHIVE}", VERSIONS),
        (f"foo@{ARCHIVE}", VERSIONS),
        (f"foo[extra]@{ARCHIVE}#egg=bar", VERSIONS),
        ("foo==1.2.3#why/not", "1.2.3"),
    ],
)
def test_a_url_or_a_path_names_the_package_after_egg(line: str, versions: str) -> None:
    assert allowed(declared("requirements.txt", line + "\n"), VERSIONS) == versions


@pytest.mark.parametrize(
    "line",
    [
        *(ARCHIVE, "git+https://example.org/foo.git", "git+ssh://git@example.org/foo.git@main", "file:///srv/foo", "file:foo"),
        *("./foo", "../foo", "..", ".", "/srv/foo", "vendor/foo", "C:\\foo", "vendor\\foo", "dist/foo-1.2.3.tar.gz"),
        *("foo-1.2.3.tar.gz", "foo-1.2.3.zip ; python_version > '3.8'"),
    ],
)
def test_a_url_or_a_path_is_not_the_name_of_a_package(line: str) -> None:
    graph = parse_dependencies(SourceManager().add_source("requirements.txt", f"bar\n{line}\n"))

    assert (graph.names, graph.errors) == (("bar",), ())


WHEEL = "foo-1.2.3-py3-none-any.whl"


@pytest.mark.parametrize(
    ("line", "versions"),
    [
        (WHEEL, "1.2.3"),
        (f"./dist/{WHEEL}[extra] ; python_version > '3.8'", "1.2.3"),
        (f"file:///srv/{WHEEL}" + HASHES, "1.2.3"),
        ("https://example.org/foo-1.2.3%2Bcu118-1-cp312-cp312-linux_x86_64.whl", "1.2.3"),
        (f"foo @ https://example.org/{WHEEL}", "1.2.3"),
        (f"https://example.org/{WHEEL}#egg=foo", VERSIONS),
        ("-e git+https://example.org/foo.git@0123#egg=foo", VERSIONS),
        ("--editable=./vendor/foo#egg=foo", VERSIONS),
        ("--pre --index-url https://example.org/simple -e git+https://example.org/foo.git#egg=foo  # -e ./bar#egg=bar", VERSIONS),
    ],
)
def test_a_wheel_and_an_editable_install_name_their_package_as_pip_does(line: str, versions: str) -> None:
    requirement = declared("requirements.txt", line + "\n")

    assert allowed(requirement, VERSIONS) == versions
    assert (requirement.pinned is not None) is (versions == "1.2.3")


@pytest.mark.parametrize("line", ["foo-1.2.3.whl", "foo-1.2.3-any.whl", "https://example.org/simple/", "-e ./vendor/foo", "-e .", "# -e ./vendor/foo#egg=foo", "--index-url https://example.org/-e#egg=foo"])
def test_what_names_no_wheel_names_no_package(line: str) -> None:
    graph = parse_dependencies(SourceManager().add_source("requirements.txt", f"bar\n{line}\n"))

    assert (graph.names, graph.errors) == (("bar",), ())


# --------------------------------------------------------------------------- versions


@pytest.mark.parametrize(
    ("specifier", "versions"),
    [
        ("!=1.2.*", "0.9 1.0 1.1.9 1.3 1.9 2.0 3.0 3.5 4.0"),
        (">=1.0,!=1.2.*,<2", "1.0 1.1.9 1.3 1.9"),
        ("!=1.*", "0.9 2.0 3.0 3.5 4.0"),
        ("==1.2.*", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"),
        ("==1.*", "1.0 1.1.9 1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("~=1", "1.0 1.1.9 1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9"),
        ("!=1.2", "0.9 1.0 1.1.9 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9 2.0 3.0 3.5 4.0"),
    ],
)
def test_a_star_leaves_free_what_follows_whether_the_series_is_asked_for_or_left_out(specifier: str, versions: str) -> None:
    assert allowed(declared("requirements.txt", f"foo{specifier}\n"), VERSIONS) == versions


def test_a_series_left_out_is_not_vulnerable() -> None:
    requirement = declared("requirements.txt", "foo>=1.0,!=1.2.*\n")

    assert not requirement.may_match(">=1.2,<1.3")
    assert requirement.may_match(">=1.2,<1.3.1")


@pytest.mark.parametrize(
    ("specifier", "versions"),
    [
        ("==v1.2.3", "1.2.3"),
        ("== V1.2.3", "1.2.3"),
        (">=v3.0", "3.0 3.5 4.0"),
        ("<v1.2,!=v1.0", "0.9 1.1.9"),
        ("==v1.2.*", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"),
    ],
)
def test_a_version_may_start_with_a_v(specifier: str, versions: str) -> None:
    assert allowed(declared("requirements.txt", f"foo{specifier}\n"), VERSIONS) == versions


@pytest.mark.parametrize(
    ("constraint", "versions"),
    [("v1.2.3", "1.2.3"), ("=v1.2.3", "1.2.3"), ("^v1.2.3", "1.2.3 1.2.4 1.2.9 1.3 1.9"), ("~v1.2", "1.2 1.2.2 1.2.3 1.2.4 1.2.9"), ("v1.2.*", "1.2 1.2.2 1.2.3 1.2.4 1.2.9")],
)
def test_a_version_of_poetry_may_start_with_a_v(constraint: str, versions: str) -> None:
    assert allowed(poetry(f"'{constraint}'"), VERSIONS) == versions


@pytest.mark.parametrize(
    ("specifier", "allowed_versions"),
    [
        ("==1!2.0", "1!2.0"),
        (">=1!2.0", "1!2.0 1!2.5 1!3.0 2!1.0"),
        ("<1!2.0", "0.9 2.0 3.0 1!1.0"),
        ("~=1!2.0", "1!2.0 1!2.5"),
        ("==1!2.*", "1!2.0 1!2.5"),
        ("==0!2.0", "2.0"),
        ("==2.0", "2.0"),
        (">2.0", "3.0 1!1.0 1!2.0 1!2.5 1!3.0 2!1.0"),
    ],
)
def test_an_epoch_comes_before_every_number_of_a_version(specifier: str, allowed_versions: str) -> None:
    requirement = declared("requirements.txt", f"foo{specifier}\n")

    assert allowed(requirement, "0.9 2.0 3.0 1!1.0 1!2.0 1!2.5 1!3.0 2!1.0") == allowed_versions


def test_a_bill_of_materials_gives_the_epoch() -> None:
    graph = parse_dependencies(SourceManager().add_source("requirements.txt", "foo==1!2.0\n"))

    (component,) = json.loads(render_sbom(graph, [], "tool", "1"))["components"]

    assert (component["purl"], component["version"]) == ("pkg:pypi/foo@1!2.0", "1!2.0")


def test_the_vulnerable_versions_after_an_epoch_are_found() -> None:
    requirement = declared("requirements.txt", "foo>1!2.0\n")

    assert requirement.may_match("<1!2.1")
    assert not requirement.may_match("<3.0")
    assert not declared("requirements.txt", "foo==1!2.0\n").may_match("<3.0")


@pytest.mark.parametrize("specifier", ["==${FOO_VERSION}", "==%(foo)s", "==", "===one"])
def test_a_pin_to_no_version_allows_any(specifier: str) -> None:
    """pip puts the value of an environment variable in its place."""

    requirement = declared("requirements.txt", f"foo{specifier}\n")

    assert requirement.pinned is None
    assert allowed(requirement, VERSIONS) == VERSIONS


@pytest.mark.parametrize(
    ("specifier", "versions"), [(">=2.0_rc1", "2.0 3.0 3.5 4.0"), ("<1.2_beta.1", "0.9 1.0 1.1.9"), ("==1.2_post1", "1.2"), ("~=1.2_dev0", "1.2 1.2.2 1.2.3 1.2.4 1.2.9 1.3 1.9")]
)
def test_an_underscore_may_separate_the_parts_of_a_version(specifier: str, versions: str) -> None:
    assert allowed(declared("requirements.txt", f"foo{specifier}\n"), VERSIONS) == versions


@pytest.mark.parametrize(
    ("constraint", "versions"),
    [
        *(("^0.0.0.1", "0.0.0.1 0.0.0.2"), ("^0.0.1.2", "0.0.1.2 0.0.1.9"), ("^0.0.1", "0.0.1 0.0.1.2 0.0.1.9")),
        *(("^0.0", "0.0.0.1 0.0.0.2 0.0.1 0.0.1.2 0.0.1.9 0.0.2"), ("^0.2.3", "0.2.3 0.2.9"), ("^0.2", "0.2 0.2.3 0.2.9")),
    ],
)
def test_a_caret_looks_at_the_first_three_numbers(constraint: str, versions: str) -> None:
    assert allowed(poetry(f"'{constraint}'"), "0.0.0.1 0.0.0.2 0.0.1 0.0.1.2 0.0.1.9 0.0.2 0.1 0.2 0.2.3 0.2.9 0.3") == versions
