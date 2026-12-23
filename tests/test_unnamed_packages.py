"""Lines of a requirements file that install a package without its name: a URL, a path."""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.source import SourceSpan


def unpinned(root: Path, lines: str) -> list[tuple[int, str]]:
    """What a policy that asks for pins reports of a requirements file: where, and why."""

    (root / "requirements.txt").write_text(lines, encoding="utf-8")
    (root / "coretrace-policy.toml").write_text("[dependencies]\nrequire_pinned = true\n", encoding="utf-8")
    findings = engine.analyze_project(root, [engine.BUNDLED_PLUGINS]).findings
    assert {f.rule_id for f in findings} <= {"unpinned-dependency"}
    return sorted((f.span.start_line, f.message) for f in findings if isinstance(f.span, SourceSpan))


@pytest.mark.parametrize(
    "line",
    [
        *("https://user:secret@example.org/foo.zip", "git+https://example.org/foo.git@main  # why", "file:///srv/foo-1.2.tar.gz"),
        *("-e git+https://example.org/foo.git", "--editable=hg+https://example.org/foo"),
    ],
)
def test_a_package_from_a_url_that_does_not_name_it_is_not_pinned(tmp_path: Path, line: str) -> None:
    """What the URL leads to may change. The message leaves it out: it may hold a password."""

    message = "a package installed from a URL that does not name it is not pinned to one version"
    assert unpinned(tmp_path, f"bar==1.0\n{line}\nbaz==2.0\n") == [(2, message)]


@pytest.mark.parametrize(
    "line",
    ["./vendor/foo", "vendor/foo-1.2.tar.gz", "C:\\vendor\\foo", "-e .", "-r other.txt", "--index-url https://example.org/simple", "https://example.org/foo-1.2-py3-none-any.whl"],
)
def test_a_directory_a_file_and_a_wheel_are_not_reported(tmp_path: Path, line: str) -> None:
    assert unpinned(tmp_path, f"bar==1.0\n{line}\n") == []


def test_a_package_a_url_names_is_reported_by_its_name(tmp_path: Path) -> None:
    lines = "git+https://example.org/foo.git#egg=foo\nbar @ https://example.org/bar.zip\n"

    assert unpinned(tmp_path, lines) == [
        (1, "foo is not pinned to one version"),
        (2, "bar@ https://example.org/bar.zip is not pinned to one version"),
    ]
