"""The secrets of a configuration file are found at any depth Python parses.

``json`` and ``tomllib`` say which files are read; the search for secrets adds no limit of
its own, for a secret it left out would be lost in silence. The place of a value, its name
and its turn in the file do not change with its depth.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.findings import Finding
from coretrace_python.plugins.secrets import config_literals
from coretrace_python.source import FileLocation, SourceId, SourceSpan
from coretrace_python.source.positions import file_location

TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def objects(depth: int, value: str = f'"{TOKEN}"') -> str:
    return '{"a": ' * depth + value + "}" * depth


def arrays(depth: int) -> str:
    return '{"a": ' + "[" * (depth - 1) + f'"{TOKEN}"' + "]" * (depth - 1) + "}"


def dotted_key(depth: int) -> str:
    return ".".join(["a"] * depth) + f' = "{TOKEN}"\n'


def header(depth: int) -> str:
    return "[" + ".".join(["a"] * (depth - 1)) + f']\na = "{TOKEN}"\n'


def inline_tables(depth: int) -> str:
    return "a = " + "{a = " * (depth - 1) + f'"{TOKEN}"' + "}" * (depth - 1) + "\n"


def toml_arrays(depth: int) -> str:
    return "a = " + "[" * (depth - 1) + f'"{TOKEN}"' + "]" * (depth - 1) + "\n"


def check(root: Path, files: dict[str, str]) -> list[Finding]:
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return list(engine.analyze_project(root, [engine.BUNDLED_PLUGINS]).findings)


@pytest.mark.parametrize("depth", [200, 201, 250])
@pytest.mark.parametrize(
    ("name", "nested"),
    [
        *(("config.json", nested) for nested in (objects, arrays)),
        *(("settings.toml", nested) for nested in (dotted_key, header, inline_tables, toml_arrays)),
    ],
)
def test_a_secret_nested_in_a_file_is_found(tmp_path: Path, name: str, nested: Callable[[int], str], depth: int) -> None:
    (secret,) = check(tmp_path, {name: nested(depth)})

    assert (secret.rule_id, Path(str(secret.span.source_id)).name) == ("hardcoded-secret", name)


@pytest.mark.parametrize("depth", [800, 3000])
def test_a_secret_nested_deeper_than_the_stack_holds_is_found(tmp_path: Path, depth: int) -> None:
    if depth > 1000 and sys.version_info < (3, 12):
        pytest.skip("Python 3.11 does not parse the file")

    (secret,) = check(tmp_path, {"config.json": objects(depth)})

    assert secret.rule_id == "hardcoded-secret"
    assert secret.span == file_location(SourceId(str(tmp_path / "config.json")), ("a",) * depth, TOKEN)


@pytest.mark.parametrize("depth", [201, 250])
def test_a_value_that_is_no_secret_is_none_at_any_depth(tmp_path: Path, depth: int) -> None:
    settings = objects(depth, '{"token": "changeme", "color": "blue", "password_url": "https://example.org"}')
    lock = objects(depth, '{"requires": {"js-tokens": "^4.0.0 || ^5.1.2", "api_token": [["^4.0.0 || ^5.1.2"]]}}')

    assert check(tmp_path, {"config.json": settings, "package-lock.json": lock}) == []


def test_the_name_a_deep_value_is_bound_to_is_kept(tmp_path: Path) -> None:
    names = '{"password": [["Tr0ub4dor&3x"]], "requires": {"api_token": "Zx81kQ07"}, "api_token": "Pq72mW45"}'

    found = check(tmp_path, {"package-lock.json": objects(250, names)})

    assert [f.rule_id for f in found] == ["hardcoded-credential"] * 2
    assert ["password" in f.message for f in found] == [True, False]


def test_a_deep_value_is_on_its_own_line(tmp_path: Path) -> None:
    text = '{"a":\n' * 250 + f'{{"b": "x",\n  "token": "{TOKEN}"}}' + "}" * 249 + f',\n"token": "{TOKEN}"}}'

    found = check(tmp_path, {"config.json": text})

    source = SourceId(str(tmp_path / "config.json"))
    assert [secret.span for secret in found] == [SourceSpan(source, 252, 12), SourceSpan(source, 253, 10)]


def test_the_values_come_in_the_order_of_the_file(tmp_path: Path) -> None:
    text = '"in"'
    for level in range(250, 0, -1):
        text = f'{{"b": "before {level}", "a": [["{level}"], {text}], "~/": "after {level}"}}'
    (tmp_path / "config.json").write_text(text, encoding="utf-8")

    found = [(value, name) for value, name, _, _ in config_literals(tmp_path)]

    before = [each for level in range(1, 251) for each in ((f"before {level}", "b"), (str(level), "a"))]
    assert found == [*before, ("in", "a"), *((f"after {level}", "~/") for level in range(250, 0, -1))]


def test_a_value_without_a_line_is_told_by_its_whole_path(tmp_path: Path) -> None:
    (tmp_path / "settings.toml").write_text(
        'a = {b = [{"c/~" = "one"}, "two"], d = "three"}\ne.f = "four"\n', encoding="utf-8"
    )

    found = {value: location for value, _, location, _ in config_literals(tmp_path)}

    paths = {"one": ("a", "b", 0, "c/~"), "two": ("a", "b", 1), "three": ("a", "d"), "four": ("e", "f")}
    source = SourceId(str(tmp_path / "settings.toml"))
    assert found == {value: file_location(source, path, value) for value, path in paths.items()}
    assert [str(location.pointer) for location in found.values() if isinstance(location, FileLocation)] == [
        *("/a/b/0/c~1~0", "/a/b/1", "/a/d", "/e/f"),
    ]


def test_the_work_a_value_takes_does_not_grow_with_its_depth(tmp_path: Path) -> None:
    """A file of 8 MB may hold a million values below thousands of keys."""

    depth, values = 800, 200
    text = objects(depth, "[" + ", ".join(['"x"'] * values) + "]")
    (tmp_path / "config.json").write_text(text, encoding="utf-8")
    calls = 0

    def count(frame: object, event: str, argument: object) -> None:
        nonlocal calls
        calls += event == "call"

    literals = config_literals(tmp_path)
    next(literals)  # the file is read
    sys.setprofile(count)
    try:
        rest = list(literals)
    finally:
        sys.setprofile(None)

    assert len(rest) == values - 1
    assert calls < depth * values / 4
