"""What the cache keeps for the parameter facts of a project.

A module's entry holds what its calls pass and the functions it hands on, from the
module alone, and the conditions of its findings, so that a module served from the cache
contributes to the facts of the project as a module analysed again does. Entries written
before these were kept are refused, so every module is analysed once more.
"""

from __future__ import annotations

import json
from pathlib import Path

from coretrace_python.cache import CACHE_FORMAT, CachedModule, ProjectCache, decode, encode
from coretrace_python.findings import Confidence, ConstantParameter, Finding, Severity
from coretrace_python.interprocedural import (
    CallArguments,
    ConstantArgument,
    ParameterArgument,
    PassedArguments,
    UnknownArgument,
)
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceId, SourceSpan

SOURCE = SourceId("/project/app/caller.py")


def span(line: int) -> SourceSpan:
    return SourceSpan(SOURCE, line, 5, line, 40)


def entry() -> CachedModule:
    arguments = CallArguments(
        (
            PassedArguments(
                "install",
                span(5),
                (ParameterArgument(0), ConstantArgument("'project'"), ConstantArgument(None), UnknownArgument()),
                (("name", ConstantArgument("3")), ("path", UnknownArgument())),
            ),
        ),
        frozenset({"local", "outer.inner"}),
        frozenset({SymbolId("python.app.helpers.unpack")}),
        frozenset({SymbolId("python.app.helpers")}),
        reflective=True,
        dynamic=False,
    )
    finding = Finding(
        "unsafe-archive-extraction",
        "message",
        Severity.MEDIUM,
        Confidence.HIGH,
        span(7),
        "unpack",
        unless=(ConstantParameter(span(4), 1), ConstantParameter(span(4), 0)),
    )
    return CachedModule((), {}, (), (finding,), (), arguments)


def test_call_arguments_and_finding_conditions_round_trip_through_json() -> None:
    restored = decode(json.loads(json.dumps(encode(entry()))))

    assert restored == entry()


def test_a_module_entry_holds_no_arguments_unless_given() -> None:
    assert CachedModule((), {}, (), ()).arguments == CallArguments()


def test_an_entry_written_before_call_arguments_were_kept_is_refused(tmp_path: Path) -> None:
    cache = ProjectCache(tmp_path)
    cache.store("key", entry())
    written = json.loads((tmp_path / "key.json").read_text(encoding="utf-8"))
    written["format"] = 19
    (tmp_path / "key.json").write_text(json.dumps(written), encoding="utf-8")

    assert CACHE_FORMAT == 21
    assert cache.load("key") is None


def test_an_entry_written_before_project_symbols_were_escaped_is_refused(tmp_path: Path) -> None:
    """Format 20 kept call arguments, but named a module below ``pkg/my-sub`` as
    ``pkg.my_sub``, which merges it with ``pkg/my_sub`` (#295)."""

    cache = ProjectCache(tmp_path)
    cache.store("key", entry())
    written = json.loads((tmp_path / "key.json").read_text(encoding="utf-8"))
    written["format"] = 20
    (tmp_path / "key.json").write_text(json.dumps(written), encoding="utf-8")

    assert cache.load("key") is None
