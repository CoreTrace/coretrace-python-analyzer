"""The parameter facts, and the findings they withdraw, do not depend on how a run goes.

What each module's calls pass is kept under the module's own key, and the facts are
established again on every run from all modules, analysed or served from the cache. So
the result is the same with a cold or a warm cache, after a change to a caller alone,
after a change of world, with one process or several, whatever order the files are
found in and whatever the hash seed of the interpreter.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.cache import ProjectCache
from coretrace_python.findings import Finding
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.source import SourceManager

REPO = Path(__file__).resolve().parent.parent

EXTRACT = (
    "    destination = tempfile.mkdtemp()\n"
    "    target = os.path.join(destination, name)\n"
    "    zipfile.ZipFile(path).extractall(destination)\n"
    "    return target\n"
)
FILES = {
    "app/__init__.py": "",
    "app/helpers.py": "import os, tempfile, zipfile\n\n\ndef unpack(path, name):\n" + EXTRACT,
    "app/one_module.py": (
        "import os, tempfile, zipfile\n\n\ndef _unpack(path, name):\n" + EXTRACT + "\n\n"
        "def install(path):\n    return _unpack(path, 'project')\n"
    ),
    "app/caller.py": "from app.helpers import unpack\n\n\ndef install(path):\n    return unpack(path, 'project')\n",
    "app/other.py": "from app import helpers\n\n\ndef update(path):\n    return helpers.unpack(path, 'other')\n",
}
UNKNOWN_CALLER = "from app.helpers import unpack\n\n\ndef install(path):\n    return unpack(path, path.stem)\n"


def write(root: Path, files: dict[str, str]) -> Path:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def outcome(analysis: engine.ProjectAnalysis, root: Path) -> dict[str, object]:
    """Everything the run concluded: findings, withdrawn findings and every fact and
    reason of every function of the project."""

    def located(findings: tuple[Finding, ...]) -> list[list[object]]:
        return sorted(
            [Path(str(f.span.source_id)).relative_to(root).as_posix(), f.span.start_line, f.rule_id, f.message]
            for f in findings
        )

    facts = analysis.parameter_facts
    known: list[list[object]] = []
    for path in sorted(root.rglob("*.py")):
        source = SourceManager().add_source(str(path), path.read_text(encoding="utf-8"))
        for function in analyzable_functions(build_hir(source)):
            fact = [facts.fact(function.span, index) for index in range(len(function.parameters))]
            known.append(
                [
                    path.relative_to(root).as_posix(),
                    function.name,
                    facts.reason(function.span),
                    [None if f is None else sorted(f.values or ["<unrecorded>"]) for f in fact],
                ]
            )
    return {
        "world": facts.world.value,
        "findings": located(analysis.findings),
        "withdrawn": located(analysis.withdrawn),
        "facts": known,
    }


def run(root: Path, **options: object) -> dict[str, object]:
    return outcome(engine.analyze_project(root, [engine.BUNDLED_PLUGINS], **options), root)  # type: ignore[arg-type]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write(tmp_path / "project", FILES).resolve()


@pytest.fixture
def cold(root: Path) -> dict[str, object]:
    found = run(root, world=AnalysisWorld.CLOSED)
    assert found["withdrawn"] and not [f for f in found["findings"] if f[2] == "unsafe-archive-extraction"]  # type: ignore[union-attr]
    return found


def test_a_warm_cache_gives_what_a_cold_one_gives(root: Path, cold: dict[str, object], tmp_path: Path) -> None:
    cache = ProjectCache(tmp_path / "cache")
    first = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)
    second = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)

    assert first.reused == ()
    assert set(second.reused) == set(first.keys)
    assert outcome(first, root) == outcome(second, root) == cold


def test_changing_a_caller_alone_analyses_it_alone_and_settles_the_facts_again(
    root: Path, cold: dict[str, object], tmp_path: Path
) -> None:
    cache = ProjectCache(tmp_path / "cache")
    engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)
    write(root, {"app/caller.py": UNKNOWN_CALLER})

    changed = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)
    rerun = run(root, world=AnalysisWorld.CLOSED)
    write(root, {"app/caller.py": FILES["app/caller.py"]})
    restored = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)

    assert sorted(set(changed.keys) - set(changed.reused)) == ["app.caller"]
    assert outcome(changed, root) == rerun
    assert ["app/helpers.py", 7] in [f[:2] for f in rerun["findings"]]  # type: ignore[union-attr]
    assert set(restored.reused) == set(restored.keys)
    assert outcome(restored, root) == cold


def test_changing_the_world_reuses_the_cache_and_gives_what_a_cold_run_gives(
    root: Path, cold: dict[str, object], tmp_path: Path
) -> None:
    cache = ProjectCache(tmp_path / "cache")
    opened = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache)
    closed = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, world=AnalysisWorld.CLOSED)
    reopened = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache)

    assert set(closed.reused) == set(closed.keys) and set(reopened.reused) == set(reopened.keys)
    assert outcome(closed, root) == cold
    assert outcome(opened, root) == outcome(reopened, root) == run(root)
    assert outcome(opened, root)["withdrawn"] == []


def test_several_processes_give_what_one_gives(root: Path, cold: dict[str, object], tmp_path: Path) -> None:
    assert run(root, world=AnalysisWorld.CLOSED, jobs=2) == cold
    cache = ProjectCache(tmp_path / "cache")
    engine.analyze_project(root, [engine.BUNDLED_PLUGINS], cache=cache, jobs=2, world=AnalysisWorld.CLOSED)
    assert run(root, world=AnalysisWorld.CLOSED, cache=cache) == cold


def test_the_order_files_are_found_in_changes_nothing(
    root: Path, cold: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    found = engine.discover_sources

    def reversed_order(*args: object, **kwargs: object) -> tuple[object, ...]:
        return tuple(reversed(found(*args, **kwargs)))  # type: ignore[arg-type]

    monkeypatch.setattr(engine, "discover_sources", reversed_order)

    assert run(root, world=AnalysisWorld.CLOSED) == cold


SCRIPT = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
import test_parameter_facts_stability as stability
from coretrace_python import engine
from coretrace_python.interprocedural import AnalysisWorld
root = Path(sys.argv[1])
analysis = engine.analyze_project(root, [engine.BUNDLED_PLUGINS], world=AnalysisWorld.CLOSED)
print(json.dumps(stability.outcome(analysis, root)))
"""


def seeded(root: Path) -> Iterator[dict[str, object]]:
    for seed in ("1", "2"):
        environment = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO / "src")}
        done = subprocess.run(
            [sys.executable, "-c", SCRIPT, str(root), str(REPO / "tests")],
            env=environment,
            capture_output=True,
            text=True,
            check=True,
        )
        yield json.loads(done.stdout)


def test_the_hash_seed_changes_nothing(root: Path, cold: dict[str, object]) -> None:
    expected = json.loads(json.dumps(cold))

    assert list(seeded(root)) == [expected, expected]
