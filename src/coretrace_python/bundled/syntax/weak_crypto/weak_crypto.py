"""Report uses of broken hash algorithms."""

from __future__ import annotations

from collections.abc import Mapping
from typing import ClassVar

from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import RuleDescription, Severity
from coretrace_python.hir import nodes
from coretrace_python.ir.defuse import DefUseAnalysis, readers
from coretrace_python.ir.model import Call, GetAttr
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import PluginContext, SymbolCallDetector
from coretrace_python.semantic.symbols import SymbolId

# Properties of the algorithm, not of anything hashed: ``sha1().digest_size`` is 20.
_ALGORITHM_PROPERTIES = frozenset({"digest_size", "block_size", "name"})


class WeakCryptoPlugin(SymbolCallDetector):
    name: ClassVar[str] = "weak-crypto"
    rules: ClassVar[Mapping[str, RuleDescription]] = {
        "weak-crypto": RuleDescription(
            "Weak cryptographic algorithm",
            "A broken algorithm such as hashlib.md5 or hashlib.sha1.",
        ),
    }
    rule_id: ClassVar[str] = "weak-crypto"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis, DefUseAnalysis})
    symbols: ClassVar[frozenset[SymbolId]] = frozenset(
        {SymbolId("python.hashlib.md5"), SymbolId("python.hashlib.sha1")}
    )
    severity: ClassVar[Severity] = Severity.MEDIUM
    message_template: ClassVar[str] = "call to {symbol} uses a broken hash algorithm"

    def accepts_in(self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId) -> bool:
        # An empty hash whose only use is to read a property of its algorithm, such as
        # the length of a salt (``os.urandom(sha1().digest_size)``), hashes nothing. Any
        # other read (update, digest, a call, a return, a store) still counts.
        if call.arguments or call.keywords or call.starred:
            return True
        found = readers(ctx.get(SSAAnalysis, function), ctx.get(DefUseAnalysis, function), call.result)
        return not found or not all(
            isinstance(reader, GetAttr) and reader.object == call.result and reader.attribute in _ALGORITHM_PROPERTIES
            for _, reader in found
        )
