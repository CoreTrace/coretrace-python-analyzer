"""What every call of a project function passes to each of its parameters (§21).

Stage 1 reads one module alone, so the cache keeps it under the module's own key:
``CallArgumentsAnalysis`` records, for each call the call graph resolves, whether each
argument is a constant of a built-in type, a parameter of the caller, or a value the
module does not establish.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from coretrace_python.abstract.strings import ModuleStringsAnalysis
from coretrace_python.analysis import Analysis, AnalysisContext, AnyAnalysis
from coretrace_python.interprocedural.callgraph import (
    MAX_CONSTANT_LENGTH,
    CallGraphAnalysis,
    UnknownTarget,
)
from coretrace_python.ir.model import Call, Constant, FunctionIR, Global, Instruction, Value
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.source import SourceSpan


@dataclass(frozen=True)
class ConstantArgument:
    """A constant of a built-in type, written as Python writes it when it is at most
    ``MAX_CONSTANT_LENGTH`` long, so that a call site stays small in the cache, else
    ``None``."""

    text: str | None


@dataclass(frozen=True)
class ParameterArgument:
    """A parameter of the caller, by its position among the parameters it defines."""

    index: int


@dataclass(frozen=True)
class UnknownArgument:
    """A value the module does not establish."""


Passed = ConstantArgument | ParameterArgument | UnknownArgument

_UNKNOWN = UnknownArgument()


@dataclass(frozen=True)
class PassedArguments:
    """What the call at ``location`` in ``caller`` passes, by position and by keyword."""

    caller: str
    location: SourceSpan
    positional: tuple[Passed, ...]
    keywords: tuple[tuple[str, Passed], ...] = ()


@dataclass(frozen=True)
class CallArguments:
    """What one module's calls pass: every call the call graph resolves to a function of
    the module or to a symbol, unless it unpacks ``*args`` or ``**mapping``, which gives
    its arguments neither positions nor names."""

    calls: tuple[PassedArguments, ...] = ()


def _passed(
    value: Value, defs: Mapping[Value, Instruction], parameters: tuple[Value, ...], strings: Mapping[str, str]
) -> Passed:
    made = defs.get(value)
    if isinstance(made, Constant):
        written = repr(made.value)
        return ConstantArgument(written if len(written) <= MAX_CONSTANT_LENGTH else None)
    if isinstance(made, Global) and made.name in strings:
        written = repr(strings[made.name])
        return ConstantArgument(written if len(written) <= MAX_CONSTANT_LENGTH else None)
    if made is None and value in parameters:
        return ParameterArgument(parameters.index(value))
    return _UNKNOWN


def _calls(
    name: str, ssa: FunctionIR, explicit: int, resolved: Mapping[SourceSpan, bool], strings: Mapping[str, str]
) -> list[PassedArguments]:
    defs = {i.result: i for block in ssa.blocks for i in block.instructions if i.result is not None}
    # Captured variables follow the explicit parameters: they are not the caller's to pass.
    parameters = ssa.parameters[:explicit]
    found: list[PassedArguments] = []
    for block in ssa.blocks:
        for instruction in block.instructions:
            if not isinstance(instruction, Call) or not resolved.get(instruction.location, False):
                continue
            if instruction.starred or any(keyword is None for keyword, _ in instruction.keywords):
                continue
            found.append(
                PassedArguments(
                    name,
                    instruction.location,
                    tuple(_passed(v, defs, parameters, strings) for v in instruction.arguments),
                    tuple(
                        (keyword, _passed(v, defs, parameters, strings))
                        for keyword, v in instruction.keywords
                        if keyword is not None
                    ),
                )
            )
    return found


class CallArgumentsAnalysis(Analysis[CallArguments]):
    name: ClassVar[str] = "interprocedural.call_arguments"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({CallGraphAnalysis, SSAAnalysis, ModuleStringsAnalysis})

    @classmethod
    def compute(cls, ctx: AnalysisContext) -> CallArguments:
        graph = ctx.get(CallGraphAnalysis)
        strings = ctx.get(ModuleStringsAnalysis)
        found: list[PassedArguments] = []
        for name, function in graph.definitions.items():
            if name in graph.unsupported:
                continue
            resolved = {site.location: not isinstance(site.target, UnknownTarget) for site in graph.sites(name)}
            found.extend(_calls(name, ctx.get(SSAAnalysis, function), len(function.parameters), resolved, strings))
        return CallArguments(tuple(found))
