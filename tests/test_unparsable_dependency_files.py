"""A dependency file the analyzer cannot parse is reported, and the check goes on.

``pyproject.toml`` is read for the requirements it declares. When it is not valid TOML,
the check reports a ``syntax-error`` note on it, as it does for a source file it cannot
parse, and still analyses the project's modules.
"""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine


def test_an_unparsable_pyproject_is_reported_and_the_modules_still_analysed(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import os\n\ndef run(command):\n    os.system(command)\n", encoding="utf-8")

    analysis = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS])

    notes = [f for f in analysis.findings if f.rule_id == "syntax-error"]
    assert [(Path(str(f.span.source_id)).name, f.span.start_line) for f in notes] == [("pyproject.toml", 1)]
    assert [c.status for c in analysis.coverage.details] == ["analysed"]
