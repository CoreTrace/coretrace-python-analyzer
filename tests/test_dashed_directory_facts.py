"""Parameter facts across a relative import below a directory that is not an identifier.

A module below ``pkg/my-sub`` is named after that directory, and its symbols escape the
component (``__esc_my_2d_sub``). Its calls resolve only if the symbols of the modules the
parameter facts compare are escaped as those of their functions are: otherwise the call
is an unresolved reference, and the function called keeps no fact."""

from pathlib import Path

from coretrace_python import engine
from coretrace_python.frontend import build_hir
from coretrace_python.interprocedural import AnalysisWorld
from coretrace_python.ir.lowering import analyzable_functions
from coretrace_python.source import SourceManager


def test_a_call_through_a_relative_import_in_a_dashed_directory_gives_a_fact(tmp_path: Path) -> None:
    files = {
        "pkg/__init__.py": "",
        "pkg/my-sub/__init__.py": "",
        "pkg/my-sub/helpers.py": "def unpack(path, name):\n    return path, name\n",
        "pkg/my-sub/caller.py": "from .helpers import unpack\n\n\ndef install(path):\n    return unpack(path, 'project')\n",
    }
    for relative, text in files.items():
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text(text, encoding="utf-8")
    facts = engine.analyze_project(tmp_path, [], world=AnalysisWorld.CLOSED).parameter_facts
    path = (tmp_path / "pkg/my-sub/helpers.py").resolve()
    (unpack,) = analyzable_functions(build_hir(SourceManager().add_source(str(path), path.read_text())))

    assert facts.reason(unpack.span) is None
    assert facts.fact(unpack.span, 1) is not None
