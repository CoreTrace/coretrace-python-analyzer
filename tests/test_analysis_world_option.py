"""``--analysis-world`` declares who may call the functions of the checked project.

``open``, the default, suits a library: code outside the project may call any of its
module-level functions. ``closed`` says the project is the whole program, so the
findings a rule reports unless some parameters only ever receive constants are withdrawn
when the project's own calls establish it. The option applies to a directory check.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.cli import EXIT_ERROR, main
from coretrace_python.interprocedural import AnalysisWorld


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("def run(name):\n    return name\n", encoding="utf-8")
    return root


def recorded_worlds(monkeypatch: pytest.MonkeyPatch) -> list[AnalysisWorld]:
    used: list[AnalysisWorld] = []
    analyze = engine.analyze_project

    def recording(*args: object, world: AnalysisWorld = AnalysisWorld.OPEN, **kwargs: object) -> engine.ProjectAnalysis:
        used.append(world)
        return analyze(*args, world=world, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(engine, "analyze_project", recording)
    return used


def test_the_world_is_open_unless_the_option_says_closed(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    used = recorded_worlds(monkeypatch)

    main(["--check", str(project)])
    main(["--check", "--analysis-world", "open", str(project)])
    main(["--check", "--analysis-world", "closed", str(project)])

    assert used == [AnalysisWorld.OPEN, AnalysisWorld.OPEN, AnalysisWorld.CLOSED]


def test_only_open_and_closed_are_worlds(project: Path) -> None:
    with pytest.raises(SystemExit) as raised:
        main(["--check", "--analysis-world", "half", str(project)])

    assert raised.value.code == 2


def test_the_option_applies_to_a_directory_check_only(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--check", "--analysis-world", "closed", str(project / "app.py")]) == EXIT_ERROR
    assert "--analysis-world only applies to --check on a directory" in capsys.readouterr().err
    assert main(["--emit-ir", "--analysis-world", "closed", str(project / "app.py")]) == EXIT_ERROR
