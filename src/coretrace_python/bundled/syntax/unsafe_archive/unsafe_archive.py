"""Archive extraction without member checks: a crafted archive with ``../`` members,
absolute paths or links writes outside the target directory. ``tarfile`` accepts a
``filter``.

``zipfile`` drops ``..`` components and absolute prefixes from member names and writes
a link member as a plain file, but follows a link the destination already holds: a
member ``link/x`` lands wherever ``link`` points. Its extractions are reported with
that link."""

from __future__ import annotations

from collections.abc import Mapping
from typing import ClassVar

from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import RuleDescription, Severity
from coretrace_python.interprocedural import CallGraphAnalysis
from coretrace_python.ir.model import Call, Instruction, Value
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import CallReport, PluginContext, SymbolCallDetector
from coretrace_python.semantic.symbols import SymbolId

_OPENERS = ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open", "zipfile.ZipFile", "zipfile.Path")
_EXTRACTORS = tuple(f"{opener}.{method}" for opener in _OPENERS for method in ("extractall", "extract"))
_ZIP_EXTRACTORS = frozenset(
    SymbolId(f"python.{opener}.{method}")
    for opener in ("zipfile.ZipFile", "zipfile.Path")
    for method in ("extractall", "extract")
)


class UnsafeArchivePlugin(SymbolCallDetector):
    name: ClassVar[str] = "unsafe-archive-extraction"
    rules: ClassVar[Mapping[str, RuleDescription]] = {
        "unsafe-archive-extraction": RuleDescription(
            "Unsafe archive extraction",
            "A tarfile or zipfile extraction, or shutil.unpack_archive, without a member filter: a member can be written outside the destination.",
        ),
    }
    rule_id: ClassVar[str] = "unsafe-archive-extraction"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis, CallGraphAnalysis})
    symbols: ClassVar[frozenset[SymbolId]] = frozenset(
        SymbolId(f"python.{p}") for p in (*_EXTRACTORS, "shutil.unpack_archive")
    )
    severity: ClassVar[Severity] = Severity.MEDIUM
    message_template: ClassVar[str] = (
        "call to {symbol} extracts an archive without checking its member paths; a "
        "crafted archive writes outside the target directory"
    )
    zip_message: ClassVar[str] = (
        "call to {symbol} extracts into a directory that may already hold a link; a "
        "member written through it lands outside the target directory"
    )

    def accepts(self, call: Call, symbol: SymbolId, defs: Mapping[Value, Instruction]) -> bool:
        # ``extractall(path, filter="data")`` rejects unsafe members (Python 3.12).
        return not any(name == "filter" for name, _ in call.keywords)

    def describe(
        self, ctx: PluginContext, call: Call, symbol: SymbolId, defs: Mapping[Value, Instruction]
    ) -> CallReport:
        template = self.zip_message if symbol in _ZIP_EXTRACTORS else self.message_template
        return CallReport(template.format(symbol=symbol), self.confidence)
