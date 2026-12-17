"""What every call of a project function passes to each of its parameters (§21).

Stage 1 reads one module alone, so the cache keeps it under the module's own key:
``CallArgumentsAnalysis`` records, for each call the call graph resolves, whether each
argument is a constant of a built-in type, a parameter of the caller, or a value the
module does not establish, and which functions the module hands on. It reads every name
and attribute chain of the module in the scope Python evaluates it in, decorators and
default values included, which the IR does not lower: a function read otherwise than as
the callee of a call the call graph resolves to it escapes, since it may then be called
anywhere with anything.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from coretrace_python.abstract.strings import ModuleStringsAnalysis
from coretrace_python.analysis import Analysis, AnalysisContext, AnyAnalysis
from coretrace_python.hir import nodes
from coretrace_python.hir.visitors import children
from coretrace_python.interprocedural.callgraph import (
    MAX_CONSTANT_LENGTH,
    CallGraph,
    CallGraphAnalysis,
    ExternalSymbol,
    KnownFunction,
    Target,
    UnknownTarget,
)
from coretrace_python.ir.model import Call, Constant, FunctionIR, Global, Instruction, Value
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.semantic.scopes import BindingKind, ScopeAnalysis, ScopeId, ScopeTable
from coretrace_python.semantic.symbols import SymbolAnalysis, SymbolId, SymbolTable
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
    its arguments neither positions nor names. ``escaping`` names, as the call graph
    does, the module's functions it reads otherwise; ``escaping_symbols`` are the
    symbols it reads as values, functions or modules alike, and ``inspected_symbols``
    those whose attributes it reads, which hands a function on but not a module."""

    calls: tuple[PassedArguments, ...] = ()
    escaping: frozenset[str] = frozenset()
    escaping_symbols: frozenset[SymbolId] = frozenset()
    inspected_symbols: frozenset[SymbolId] = frozenset()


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


@dataclass(frozen=True)
class _Local:
    """A function of the module, by its call graph name."""

    name: str


_Reference = _Local | SymbolId


class _References:
    """Every name and attribute chain of one module, each resolved in the scope Python
    evaluates it in, sorted into the functions and symbols the module hands on."""

    def __init__(self, scopes: ScopeTable, table: SymbolTable, graph: CallGraph) -> None:
        self.scopes = scopes
        self.table = table
        self.names = {function.span: name for name, function in graph.definitions.items()}
        self.targets: dict[SourceSpan, set[Target]] = {}
        for caller in graph.functions:
            for site in graph.sites(caller):
                self.targets.setdefault(site.location, set()).add(site.target)
        self.escaping: set[str] = set()
        self.escaping_symbols: set[SymbolId] = set()
        self.inspected_symbols: set[SymbolId] = set()

    def visit(self, node: object, scope: ScopeId) -> None:
        if isinstance(node, nodes.Function):
            for decorator in node.decorators:
                self.visit(decorator, scope)
            self.parameters(node.parameters, scope)
            inner = self.scopes.scope_for(node).id
            for statement in node.body:
                self.visit(statement, inner)
        elif isinstance(node, nodes.Lambda):
            self.parameters(node.parameters, scope)
            self.visit(node.body, self.scopes.scope_for(node).id)
        elif isinstance(node, nodes.Class):
            for expression in (*node.decorators, *node.bases, *(keyword.value for keyword in node.keywords)):
                self.visit(expression, scope)
            inner = self.scopes.scope_for(node).id
            for statement in node.body:
                self.visit(statement, inner)
        elif isinstance(node, nodes.Comprehension):
            # The first iterable is evaluated in the enclosing scope, the rest inside.
            self.visit(node.generators[0].iterable, scope)
            inner = self.scopes.scope_for(node).id
            for index, generator in enumerate(node.generators):
                if index:
                    self.visit(generator.iterable, inner)
                self.visit(generator.target, inner)
                for condition in generator.conditions:
                    self.visit(condition, inner)
            if node.key is not None:
                self.visit(node.key, inner)
            self.visit(node.element, inner)
        elif isinstance(node, nodes.Call):
            if isinstance(node.callee, nodes.Name | nodes.Attribute) and _links(node.callee) is not None:
                self.chain(node.callee, scope, node.span)
            else:
                self.visit(node.callee, scope)
            for argument in node.arguments:
                self.visit(argument, scope)
            for keyword in node.keywords:
                self.visit(keyword.value, scope)
        elif isinstance(node, nodes.Name | nodes.Attribute) and _links(node) is not None:
            self.chain(node, scope, None)
        else:
            for child in children(node):  # type: ignore[arg-type]
                self.visit(child, scope)

    def parameters(self, parameters: tuple[nodes.Parameter, ...], scope: ScopeId) -> None:
        # Defaults and annotations are evaluated where the function is defined.
        for parameter in parameters:
            for expression in (parameter.default, parameter.annotation):
                if expression is not None:
                    self.visit(expression, scope)

    def chain(self, node: nodes.Name | nodes.Attribute, scope: ScopeId, called_at: SourceSpan | None) -> None:
        """One name or attribute chain: the callee of the call at ``called_at``, if any,
        else a value. A function or module whose attribute the chain reads is inspected,
        handed on when the attribute is a special one (``__dict__``, ``__wrapped__``)."""

        links = _links(node)
        assert links is not None
        reference: _Reference | None = None
        for index, link in enumerate(links):
            if isinstance(link, nodes.Name):
                reference = self.resolve(link.identifier, scope)
            elif isinstance(reference, SymbolId):
                reference = self.table.attribute(reference, link.name)
            else:
                reference = None
            if reference is None:
                continue
            if index + 1 < len(links):
                following = links[index + 1]
                assert isinstance(following, nodes.Attribute)
                special = following.name.startswith("__") and following.name.endswith("__")
                self.read(reference, inspected=not special)
            elif called_at is None or not self.resolved(reference, called_at):
                self.read(reference, inspected=False)

    def resolve(self, identifier: str, scope: ScopeId) -> _Reference | None:
        resolution = self.scopes.resolve(scope, identifier)
        if resolution.scope is not None:
            binding = self.scopes.scope(resolution.scope).bindings.get(identifier)
            if binding is not None and binding.kind is BindingKind.FUNCTION:
                name = self.names.get(binding.span)
                return None if name is None else _Local(name)
        return self.table.resolve(scope, identifier)

    def resolved(self, reference: _Reference, location: SourceSpan) -> bool:
        """Whether the call graph resolves the call at ``location`` to ``reference``."""

        target: Target = KnownFunction(reference.name) if isinstance(reference, _Local) else ExternalSymbol(reference)
        return target in self.targets.get(location, ())

    def read(self, reference: _Reference, *, inspected: bool) -> None:
        if isinstance(reference, _Local):
            self.escaping.add(reference.name)
        elif inspected:
            self.inspected_symbols.add(reference)
        else:
            self.escaping_symbols.add(reference)


def _links(node: object) -> list[nodes.Name | nodes.Attribute] | None:
    """The links of a name or attribute chain, its name first; None for anything else."""

    if isinstance(node, nodes.Name):
        return [node]
    if isinstance(node, nodes.Attribute):
        base = _links(node.value)
        return None if base is None else [*base, node]
    return None


class CallArgumentsAnalysis(Analysis[CallArguments]):
    name: ClassVar[str] = "interprocedural.call_arguments"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset(
        {CallGraphAnalysis, SSAAnalysis, ModuleStringsAnalysis, ScopeAnalysis, SymbolAnalysis}
    )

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
        scopes = ctx.get(ScopeAnalysis)
        references = _References(scopes, ctx.get(SymbolAnalysis), graph)
        for statement in ctx.module.body:
            references.visit(statement, scopes.module_scope.id)
        return CallArguments(
            tuple(found),
            frozenset(references.escaping),
            frozenset(references.escaping_symbols),
            frozenset(references.inspected_symbols),
        )
