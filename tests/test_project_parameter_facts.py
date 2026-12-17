"""Project plugins read the parameter facts of the run.

``ProjectContext.parameter_facts`` holds what every call of each project function passes
to its parameters, in the world the run was declared in, so a project rule can tell a
parameter that only ever holds constants from one any caller may fill. A context built
without facts, as a plugin's own tests may build one, knows none, in an open world.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar

from coretrace_python import engine
from coretrace_python.findings import Finding
from coretrace_python.interprocedural import AnalysisWorld, ModuleGraph, ParameterFact
from coretrace_python.plugins import ProjectContext, ProjectPlugin

HELPERS = "def unpack(path, name):\n    return path, name\n"
CALLER = "import helpers\ndef install(path):\n    return helpers.unpack(path, 'project')\n"


class _Reader(ProjectPlugin):
    name: ClassVar[str] = "parameter-reader"
    seen: ClassVar[list[tuple[AnalysisWorld, ParameterFact | None]]] = []

    def analyze_project(self, ctx: ProjectContext) -> Sequence[Finding]:
        for function in ctx.functions("helpers"):
            if function.name == "unpack":
                _Reader.seen.append((ctx.parameter_facts.world, ctx.parameter_facts.fact(function.span, 1)))
        return ()


def test_a_project_plugin_reads_what_every_call_passes(tmp_path: Path) -> None:
    (tmp_path / "helpers.py").write_text(HELPERS, encoding="utf-8")
    (tmp_path / "caller.py").write_text(CALLER, encoding="utf-8")
    _Reader.seen.clear()

    engine.analyze_project(tmp_path, [], plugins=(_Reader(),), world=AnalysisWorld.CLOSED)
    engine.analyze_project(tmp_path, [], plugins=(_Reader(),))

    assert _Reader.seen == [
        (AnalysisWorld.CLOSED, ParameterFact(frozenset({"'project'"}))),
        (AnalysisWorld.OPEN, None),
    ]


def test_a_context_built_without_facts_knows_none() -> None:
    from coretrace_python.dependency import DependencyGraph

    context = ProjectContext(ModuleGraph({}, {}), DependencyGraph(), (), {})

    assert context.parameter_facts.world is AnalysisWorld.OPEN
