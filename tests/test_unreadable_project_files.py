"""A project file the engine cannot read does not stop the check.

The analysed project is not trusted, and any file of it may be written to stop the
analyzer: nested deeper than Python parses, or holding a number of more digits than
Python converts. The check leaves such a file out and goes on.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.cli import EXIT_ERROR, main
from coretrace_python.findings import Finding
from coretrace_python.source import manager
from coretrace_python.source.manager import module_name_for

needs_permissions = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a directory the user may not enter"
)
APPLICATION = "import subprocess\n\n\ndef run():\n    subprocess.run(input(), shell=True)\n"
TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
DIGITS = "9" * 5000  # more than Python converts to an integer
DEEP_JSON = {
    "arrays": "[" * 300_000 + "]" * 300_000,
    # Python 3.12 parses this one, and the engine does not read it to the end.
    "objects": '{"a": ' * 3000 + f'"{TOKEN}"' + "}" * 3000,
}
DEEP_TOML = {
    "arrays": "x = " + "[" * 3000 + "]" * 3000 + "\n",
    "inline tables": "x = " + "{a = " * 3000 + "1" + "}" * 3000 + "\n",
    # Some versions of Python refuse a key of more than a thousand parts.
    "a header": "[" + ".".join(["a"] * 3000) + "]\nb = 1\n",
    "a dotted key": ".".join(["a"] * 3000) + " = 1\n",
}


@pytest.fixture(autouse=True)
def default_digit_limit() -> Iterator[None]:
    """The limit may be raised or lifted for the interpreter that runs the tests."""

    configured = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
    yield
    sys.set_int_max_str_digits(configured)


def check(root: Path, files: dict[str, str]) -> list[Finding]:
    """What a check of ``files`` finds in them. The application beside them must be
    analysed whatever they hold."""

    for name, text in {"app.py": APPLICATION, **files}.items():
        (root / name).write_text(text, encoding="utf-8")
    analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])
    assert [c.status for c in analysis.coverage.details] == ["analysed"]
    assert [f.rule_id for f in analysis.findings if Path(str(f.span.source_id)).name == "app.py"] == ["command-injection"]
    return [f for f in analysis.findings if Path(str(f.span.source_id)).name != "app.py"]


# --------------------------------------------------------------------------- configuration


@pytest.mark.parametrize(
    ("name", "text"),
    [
        *(("config.json", text) for text in DEEP_JSON.values()),
        *(("package-lock.json", text) for text in DEEP_JSON.values()),
        *(("settings.toml", text) for text in DEEP_TOML.values()),
        ("settings.toml", f"x = {DIGITS}\n"),
    ],
)
def test_a_configuration_file_python_cannot_read_is_left_out(tmp_path: Path, name: str, text: str) -> None:
    (secret,) = check(tmp_path, {name: text, "other.json": f'{{"token": "{TOKEN}"}}'})

    assert (secret.rule_id, Path(str(secret.span.source_id)).name) == ("hardcoded-secret", "other.json")


def test_a_secret_is_found_in_a_nested_configuration_file(tmp_path: Path) -> None:
    (secret,) = check(tmp_path, {"config.json": '{"a": ' * 100 + f'"{TOKEN}"' + "}" * 100})

    assert (secret.rule_id, Path(str(secret.span.source_id)).name) == ("hardcoded-secret", "config.json")


@pytest.mark.skipif(sys.version_info < (3, 12), reason="Python 3.11 does not parse the file")
def test_the_secrets_beside_a_value_nested_too_deeply_are_found(tmp_path: Path) -> None:
    deep = DEEP_JSON["objects"].replace(TOKEN, "x")

    found = check(tmp_path, {"config.json": f'{{"token": "{TOKEN}", "deep": {deep}, "api": "{TOKEN}"}}'})

    assert [(f.rule_id, f.span.pointer) for f in found] == [("hardcoded-secret", "/token"), ("hardcoded-secret", "/api")]


# --------------------------------------------------------------------------- dependency files


@pytest.mark.parametrize("name", ["pyproject.toml", "poetry.lock", "uv.lock"])
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (DEEP_TOML["arrays"], "nested too deeply for Python's parser"),
        (DEEP_TOML["inline tables"], "nested too deeply for Python's parser"),
        (f"x = {DIGITS}\n", "Exceeds the limit (4300 digits)"),
    ],
    ids=["arrays", "inline tables", "a number"],
)
def test_a_dependency_file_python_cannot_parse_is_reported(tmp_path: Path, name: str, text: str, reason: str) -> None:
    (note,) = check(tmp_path, {name: text})

    assert (note.rule_id, Path(str(note.span.source_id)).name) == ("syntax-error", name)
    assert f"{name}: {reason}" in note.message


# --------------------------------------------------------------------------- versions


def advisory(vulnerable: str) -> str:
    entry = {"id": "FOO-1", "package": "foo", "vulnerable": vulnerable, "summary": "A flaw.", "severity": "high"}
    return json.dumps({"schema": 1, "advisories": [entry]})


@pytest.mark.parametrize(
    ("name", "text", "vulnerable", "affected"),
    [
        ("requirements.txt", f"foo=={DIGITS}\n", "<2", False),
        ("requirements.txt", f"foo>={DIGITS}\n", "<2", False),
        ("requirements.txt", f"foo<{DIGITS}\n", "<2", True),
        ("requirements.txt", f"foo==1.{DIGITS}\n", "<2", True),
        ("requirements.txt", f"foo=={'0' * 5000}1\n", ">=1,<2", True),
        ("requirements.txt", "foo==3\n", f"<{DIGITS}", True),
        ("pyproject.toml", f"[project]\nname = 'app'\nversion = '1'\ndependencies = ['foo>={DIGITS}']\n", "<2", False),
        ("poetry.lock", f"[[package]]\nname = 'foo'\nversion = '{DIGITS}'\n", "<2", False),
        ("uv.lock", f"[[package]]\nname = 'foo'\nversion = '{DIGITS}'\nsource = {{registry = 'x'}}\n", f">={DIGITS}", True),
    ],
)
def test_a_version_of_any_number_of_digits_is_compared(
    tmp_path: Path, name: str, text: str, vulnerable: str, affected: bool
) -> None:
    found = check(tmp_path, {name: text, "advisories.json": advisory(vulnerable)})

    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in found] == [("vulnerable-dependency", name)] * affected


# --------------------------------------------------------------------------- the place of a note


@pytest.mark.parametrize("directory", ["a:b", "a: b"])
@pytest.mark.parametrize("content", [b"[project\n", b"x = '\xff'\n"], ids=["not TOML", "not UTF-8"])
def test_the_note_of_a_dependency_file_is_placed_on_it_whatever_its_path(
    tmp_path: Path, directory: str, content: bytes
) -> None:
    root = tmp_path / directory
    root.mkdir()
    (root / "pyproject.toml").write_bytes(content)

    (note,) = check(root, {})

    assert str(note.span.source_id) == str(root.resolve() / "pyproject.toml")


# --------------------------------------------------------------------------- links


@pytest.fixture(
    params=["too long a name", "itself", pytest.param("a directory the user may not enter", marks=needs_permissions)]
)
def link(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Callable[[Path], None]]:
    """Makes a link the system cannot follow, to what the parameter says."""

    closed = tmp_path_factory.mktemp("closed")

    def make(path: Path) -> None:
        path.parent.mkdir(exist_ok=True)
        targets = {"too long a name": "x" * 300, "itself": path.name}
        path.symlink_to(targets.get(request.param, closed / path.name))

    closed.chmod(0)
    yield make
    closed.chmod(0o700)


Link = Callable[[Path], None]
DEPENDENCIES = ["requirements.txt", "pyproject.toml", "uv.lock", "advisories.json", "coretrace-policy.toml"]
CONFIGURATION = [".env", "config.json", "settings.toml", "templates/page.html"]


@pytest.mark.parametrize("name", CONFIGURATION)
def test_a_link_that_cannot_be_followed_does_not_stop_the_check(tmp_path: Path, name: str, link: Link) -> None:
    link(tmp_path / name)

    assert check(tmp_path, {}) == []


@pytest.mark.parametrize("name", DEPENDENCIES)
def test_a_file_of_the_project_that_is_such_a_link_is_reported(tmp_path: Path, name: str, link: Link) -> None:
    link(tmp_path / name)

    (note,) = check(tmp_path, {})

    assert (note.rule_id, Path(str(note.span.source_id)).name) == ("syntax-error", name)


@pytest.mark.parametrize("target", ["missing", "a file/missing"])
@pytest.mark.parametrize("name", [*CONFIGURATION, *DEPENDENCIES, "linked.py"])
def test_a_link_that_leads_nowhere_is_no_file(tmp_path: Path, name: str, target: str) -> None:
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).symlink_to(tmp_path / target)

    assert check(tmp_path, {"a file": ""}) == []


def test_a_module_that_is_such_a_link_is_not_covered(tmp_path: Path, link: Link) -> None:
    link(tmp_path / "linked.py")
    (tmp_path / "app.py").write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert {Path(c.path).name: c.status for c in analysis.coverage.details} == {"app.py": "analysed", "linked.py": "unreadable"}
    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings] == [
        ("syntax-error", "linked.py"),
        ("command-injection", "app.py"),
    ]


@pytest.mark.parametrize("name", ["pyvenv.cfg", "__init__.py"])
def test_the_modules_beside_such_a_link_are_analysed(tmp_path: Path, name: str, link: Link) -> None:
    link(tmp_path / "package" / name)
    (tmp_path / "package" / "app.py").write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert ("command-injection", "app.py") in [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings]


def test_the_modules_of_a_project_below_such_a_link_are_analysed(tmp_path: Path, link: Link) -> None:
    link(tmp_path / "outer" / "__init__.py")
    root = tmp_path / "outer" / "package"
    root.mkdir()
    (root / "__init__.py").touch()
    (root / "app.py").write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS])

    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings] == [("command-injection", "app.py")]


def test_a_module_is_named_after_a_package_whose_init_file_is_such_a_link(tmp_path: Path, link: Link) -> None:
    link(tmp_path / "package" / "__init__.py")

    assert module_name_for(tmp_path / "package" / "helper.py") == "package.helper"
    assert module_name_for(tmp_path / "package" / "portion" / "helper.py", tmp_path) == "package.portion.helper"


def test_a_call_into_a_package_whose_init_file_is_such_a_link_is_followed(tmp_path: Path, link: Link) -> None:
    link(tmp_path / "package" / "__init__.py")
    helper = "import subprocess\n\n\ndef execute(command):\n    subprocess.run(command, shell=True)\n"
    (tmp_path / "package" / "helper.py").write_text(helper, encoding="utf-8")
    caller = "from package.helper import execute\n\n\ndef run():\n    execute(input())\n"
    (tmp_path / "app.py").write_text(caller, encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings] == [
        ("syntax-error", "__init__.py"),
        ("command-injection", "app.py"),
    ]


@pytest.mark.parametrize("root", [None, Path("/"), Path("/a")])
def test_the_search_for_a_package_ends_at_the_root_of_the_file_system(monkeypatch: pytest.MonkeyPatch, root: Path | None) -> None:
    """An ``__init__.py`` may be there too, as in a container whose project is at ``/``."""

    asked = iter(range(10))
    monkeypatch.setattr(manager, "holds_file", lambda path: next(asked) is not None)

    assert module_name_for(Path("/a/b.py"), root) == "a.b"


@pytest.mark.parametrize("option", ["--check", "--emit-ir"])
def test_such_a_link_given_to_the_command_is_an_error(
    tmp_path: Path, option: str, link: Link, capsys: pytest.CaptureFixture[str]
) -> None:
    link(tmp_path / "linked.py")

    assert main([str(tmp_path / "linked.py"), option]) == EXIT_ERROR
    assert capsys.readouterr().err.startswith("error: ")


# --------------------------------------------------------------------------- policy and advisories


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("coretrace-policy.toml", DEEP_TOML["arrays"].encode(), "nested too deeply for Python's parser"),
        ("coretrace-policy.toml", f"x = {DIGITS}\n".encode(), "4300 digits"),
        ("coretrace-policy.toml", "# réglages\n".encode("latin-1"), "'utf-8' codec can't decode"),
        ("advisories.json", DEEP_JSON["arrays"].encode(), "nested too deeply for Python's parser"),
        ("advisories.json", f'{{"schema": {DIGITS}}}'.encode(), "4300 digits"),
    ],
    ids=["a policy nested too deeply", "a number in a policy", "a policy in Latin-1", "advisories nested too deeply", "a number in advisories"],
)
def test_a_policy_or_an_advisory_file_python_cannot_read_is_reported(
    tmp_path: Path, name: str, content: bytes, reason: str
) -> None:
    (tmp_path / name).write_bytes(content)

    (note,) = check(tmp_path, {})

    assert (note.rule_id, Path(str(note.span.source_id)).name) == ("syntax-error", name)
    assert reason in note.message


@pytest.mark.parametrize("name", ["missing.toml", "."])
def test_a_policy_given_that_is_not_there_is_reported(tmp_path: Path, name: str) -> None:
    """Without the note, a check that applies none of its rules would look clean."""

    (tmp_path / "app.py").write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS], policy_file=tmp_path / name)

    (note,) = [f for f in analysis.findings if f.rule_id != "command-injection"]
    assert (note.rule_id, Path(str(note.span.source_id))) == ("syntax-error", tmp_path / name)


@pytest.mark.parametrize("option", ["policy_file", "advisory_files"])
def test_a_link_that_cannot_be_followed_given_as_a_policy_or_as_advisories_is_reported(
    tmp_path: Path, option: str, link: Link
) -> None:
    (tmp_path / "app.py").write_text(APPLICATION, encoding="utf-8")
    link(tmp_path / "given")

    given = tmp_path / "given" if option == "policy_file" else [tmp_path / "given"]
    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS], **{option: given})

    assert [f.rule_id for f in analysis.findings] == ["syntax-error", "command-injection"]


@pytest.mark.parametrize("option", ["policy_file", "advisory_files"])
def test_a_dependency_file_given_as_a_policy_or_as_advisories_is_reported_as_both(tmp_path: Path, option: str) -> None:
    given = tmp_path / "pyproject.toml"
    given.write_text("x = \n", encoding="utf-8")
    (tmp_path / "app.py").write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(
        tmp_path, [engine.BUNDLED_PLUGINS], **{option: given if option == "policy_file" else [given]}
    )

    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings] == [
        ("syntax-error", "pyproject.toml"),
        ("syntax-error", "pyproject.toml"),
        ("command-injection", "app.py"),
    ]


@pytest.mark.parametrize("option", ["policy_file", "advisory_files"])
def test_a_module_given_as_a_policy_or_as_advisories_is_reported_and_analysed(tmp_path: Path, option: str) -> None:
    given = tmp_path / "app.py"
    given.write_text(APPLICATION, encoding="utf-8")

    analysis = engine.analyze_project(
        tmp_path, [engine.BUNDLED_PLUGINS], **{option: given if option == "policy_file" else [given]}
    )

    assert [(f.rule_id, Path(str(f.span.source_id)).name) for f in analysis.findings] == [
        ("syntax-error", "app.py"),
        ("command-injection", "app.py"),
    ]
