"""Names and values of a project that hold what a terminal obeys or no encoding writes.

One invalid character stopped the report of the whole project, and a line break in a key could
write a report of its own: the alerts of the other files must be printed, and nothing else.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coretrace_python.cache import fingerprint
from coretrace_python.cli import main

INJECTION = "import os\nos.system(input())\n"


def printed(root: Path, files: dict[str, str], capsys: pytest.CaptureFixture[str], *options: str) -> str:
    for name, text in {"app.py": INJECTION, **files}.items():
        (root / name).write_text(text, encoding="utf-8")
    assert main(["--check", str(root), *options]) == 1
    return capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "text"),
    [("settings.json", '{"password": "\\ud800hunter22"}'), ("settings.py", 'password = "\\ud800hunter22"\n')],
    ids=["a configuration file", "a module"],
)
def test_a_character_that_no_encoding_writes_hides_no_alert(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, text: str) -> None:
    out = printed(tmp_path, {name: text}, capsys)

    out.encode("utf-8")
    assert "app.py:2:1: high command-injection" in out and f"{name}:1:" in out


def test_a_key_of_a_file_writes_no_line_of_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key = json.dumps("foo\nno findings\ncoverage: 1/1 files, 1/1 functions\n\x1b[8m")
    files = {"pyproject.toml": f"[tool.poetry.dependencies]\n{key} = 1\n"}

    out = printed(tmp_path, files, capsys)

    assert [line for line in out.splitlines() if line.startswith(("no findings", "coverage"))] == ["coverage: 1/1 files, 1/1 functions"]
    assert "\x1b" not in out
    assert r"foo\nno findings\ncoverage: 1/1 files, 1/1 functions\n\x1b[8m must be a string" in out


def test_a_name_of_any_language_is_printed_as_it_is(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert "données/été.py" not in printed(tmp_path, {}, capsys)
    (tmp_path / "données").mkdir()
    (tmp_path / "données" / "été.py").write_text(INJECTION, encoding="utf-8")

    assert "données/été.py:2:1" in printed(tmp_path, {}, capsys)


def test_a_file_name_in_no_encoding_has_a_fingerprint() -> None:
    """Linux gives such a name with lone surrogates: ``b"\\xe9t\\xe9.py"``."""

    assert fingerprint("\udce9t\udce9.py") != fingerprint("ete.py")
