"""What every call of a project function passes to each of its parameters (§21).

Stage 1 reads one module alone, so the cache keeps it under the module's own key:
``CallArgumentsAnalysis`` records, for each call the call graph resolves, whether each
argument is a constant of a built-in type, a parameter of the caller, or a value the
module does not establish, and which functions the module hands on. It reads every name
and attribute chain of the module in the scope Python evaluates it in, decorators and
default values included, which the IR does not lower: a function read otherwise than as
the callee of a call the call graph resolves to it escapes, since it may then be called
anywhere with anything. So does a function named by a dotted path in a string, as an
entry point or a setting names it (``"app.cli:main"``). A module reading its own
namespace is reflective; one running text or importing a computed name is dynamic.

Stage 2 reads every module's stage 1 once all are analysed, cached or not, so it needs
no key of its own (``parameter_facts``). It resolves each call to the project's
functions by the names its modules are imported by, as the summaries are, and through
the module-level imports that bind a function to another name; then it computes, as a
least fixpoint, the constants every call passes to each parameter, a caller's own
parameter standing for what its callers pass. A parameter has a fact only when every
call of its function is known: none for a function the project hands on, reaches by
reflection or dynamic code, or that something outside its code may call. In an open
world, any module-level function is such a function; in a closed world, the project is
the whole program, its entry points aside.
"""

from __future__ import annotations

import configparser
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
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
    ModuleFunction,
    Target,
    UnknownTarget,
)
from coretrace_python.interprocedural.modulegraph import module_symbol, project_symbol
from coretrace_python.ir.lowering import analyzable_functions, is_body_function
from coretrace_python.ir.model import Call, Constant, FunctionIR, Global, Instruction, Value
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.semantic.imports import ImportTable
from coretrace_python.semantic.scopes import (
    BindingKind,
    ScopeAnalysis,
    ScopeId,
    ScopeKind,
    ScopeTable,
)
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
    # Whether the module reads its own namespace, which may call any of its functions.
    reflective: bool = False
    # Whether it runs text or imports a computed name, which may call any function.
    dynamic: bool = False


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


# What reads a module's namespace by name.
_NAMESPACES = frozenset(SymbolId(f"python.builtins.{name}") for name in ("globals", "vars", "locals"))
# What runs text or reaches a module or a function by a name computed at run time.
_DYNAMIC = frozenset(
    SymbolId(f"python.{name}")
    for name in (
        "builtins.eval",
        "builtins.exec",
        "builtins.compile",
        "importlib.reload",
        "pkgutil.resolve_name",
        "sys.modules",
    )
)
_DYNAMIC_MODULES = ("python.importlib.util.", "python.importlib.machinery.", "python.runpy.")
# The importers a constant module name may be given to: ``import_module`` returns the
# module named, ``__import__`` the top-level package it lies in.
_IMPORT_MODULE = SymbolId("python.importlib.import_module")
_IMPORTERS = frozenset({_IMPORT_MODULE, SymbolId("python.builtins.__import__"), SymbolId("python.importlib.__import__")})
# A dotted path to an object, as entry points (``name = module:attribute [extra]``) and
# settings write it: at least two components, or a module and an attribute.
_IDENTIFIER = r"[A-Za-z_]\w*"
_DOTTED = rf"{_IDENTIFIER}(?:\.{_IDENTIFIER})*"
_PATH = re.compile(
    rf"\s*(?:[\w.-]+\s*=\s*)?(?P<module>{_DOTTED})\s*(?::\s*(?P<attribute>{_DOTTED}))?\s*(?:\[[^\]]*\])?\s*"
)


def _named(text: str) -> SymbolId | None:
    """The symbol a string names when it is written as a dotted path."""

    match = _PATH.fullmatch(text)
    if match is None:
        return None
    module, attribute = match.group("module"), match.group("attribute")
    if attribute is None and "." not in module:
        return None
    return SymbolId.from_python_path(module if attribute is None else f"{module}.{attribute}")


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
        self.reflective = False
        self.dynamic = False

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
                if self.table.resolve_expression(scope, node.callee) in _IMPORTERS:
                    self.imported(node, scope)
                self.chain(node.callee, scope, node.span)
            else:
                self.visit(node.callee, scope)
            for argument in node.arguments:
                self.visit(argument, scope)
            for keyword in node.keywords:
                self.visit(keyword.value, scope)
        elif isinstance(node, nodes.Name | nodes.Attribute) and _links(node) is not None:
            self.chain(node, scope, None)
        elif isinstance(node, nodes.Constant) and isinstance(node.value, str):
            named = _named(node.value)
            if named is not None:
                self.escaping_symbols.add(named)
        else:
            for child in children(node):  # type: ignore[arg-type]
                self.visit(child, scope)

    def imported(self, call: nodes.Call, scope: ScopeId) -> None:
        """An import by name: the module a constant absolute name gives escapes, a computed
        or relative name may give any module."""

        name = call.arguments[0] if call.arguments else None
        if not isinstance(name, nodes.Constant) or not isinstance(name.value, str) or not _named(name.value + ".x"):
            self.dynamic = True
            return
        module = name.value
        if self.table.resolve_expression(scope, call.callee) != _IMPORT_MODULE:
            module = module.partition(".")[0]
        self.escaping_symbols.add(SymbolId.from_python_path(module))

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
            if isinstance(reference, SymbolId):
                self.reached(reference, imported=called_at is not None and index + 1 == len(links))
            if index + 1 < len(links):
                following = links[index + 1]
                assert isinstance(following, nodes.Attribute)
                special = following.name.startswith("__") and following.name.endswith("__")
                self.read(reference, inspected=not special)
            elif called_at is None or not self.resolved(reference, called_at):
                self.read(reference, inspected=False)

    def reached(self, symbol: SymbolId, *, imported: bool) -> None:
        """Mark what reading ``symbol`` reaches: the module's namespace, or anything.
        ``imported`` says the symbol is called, so an importer was judged by its name."""

        if symbol in _NAMESPACES:
            self.reflective = True
        dynamic = symbol in _DYNAMIC or symbol.canonical_name.startswith(_DYNAMIC_MODULES)
        if dynamic or (symbol in _IMPORTERS and not imported):
            self.dynamic = True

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
            references.reflective,
            references.dynamic,
        )


# --------------------------------------------------------------------------- stage 2


class AnalysisWorld(Enum):
    """Who may call the functions of a project. ``OPEN``, the default, suits a library:
    code outside the project may import any module-level function and call it with
    anything. ``CLOSED`` says the project is the whole program: its functions are
    called by its own code, and from outside only through the entry points the engine
    finds (framework handlers, packaging entry points, functions named in strings)."""

    OPEN = "open"
    CLOSED = "closed"


@dataclass(frozen=True)
class ParameterFact:
    """That every call of a function passes a constant of a built-in type to one of its
    parameters: ``values`` are those constants as Python writes them, ``None`` when one
    is too long to record or there are too many to list."""

    values: frozenset[str] | None


class ParameterFacts:
    """The facts of a project's parameters, read-only: each function by the span of its
    definition, each parameter by its index in the definition."""

    def __init__(
        self,
        world: AnalysisWorld = AnalysisWorld.OPEN,
        facts: Mapping[tuple[SourceSpan, int], ParameterFact] | None = None,
        reasons: Mapping[SourceSpan, str] | None = None,
    ) -> None:
        self.world = world
        self._facts = dict(facts or {})
        self._reasons = dict(reasons or {})

    def fact(self, function: SourceSpan, index: int) -> ParameterFact | None:
        """What every call of the function defined at ``function`` passes as its
        parameter ``index``; ``None`` unless it is a constant at every call known, every
        call of the function being known."""

        return self._facts.get((function, index))

    def reason(self, function: SourceSpan) -> str | None:
        """Why the calls of the function defined at ``function`` are not all known, or
        ``None`` when they are."""

        return self._reasons.get(function)


@dataclass(frozen=True)
class ModuleCalls:
    """What stage 2 reads of one analysed module: the names it is imported by, its tree,
    scopes and imports, which the engine keeps for every module, and its functions,
    call sites and call arguments, which the cache keeps."""

    names: tuple[str, ...]
    module: nodes.Module
    scopes: ScopeTable
    imports: ImportTable
    functions: tuple[ModuleFunction, ...]
    graph: CallGraph
    arguments: CallArguments


class _UnreadDeclaration(ValueError):
    """Entry points the engine cannot read in full: in a shape their section does not
    allow, or declared elsewhere."""


def _table(value: object) -> Mapping[str, object]:
    """``value``, a table of the packaging metadata."""

    if not isinstance(value, dict):
        raise _UnreadDeclaration(f"expected a table, got {type(value).__name__}")
    return value


# An object reference, as the packaging writes one: ``module[:attribute] [extras]``, of
# which every part is an identifier.
_PARTS = r"[^\W\d]\w*(?:\.[^\W\d]\w*)*"
_OBJECT_REFERENCE = re.compile(rf"\s*({_PARTS})\s*(?::\s*({_PARTS})\s*)?(?:\[[^\[\]]*\]\s*)?")


def _object(reference: object) -> SymbolId:
    """The object, or the module alone, that an entry names by an object reference."""

    match = _OBJECT_REFERENCE.fullmatch(reference) if isinstance(reference, str) else None
    if match is None:
        raise _UnreadDeclaration(f"not an object reference: {reference!r}")
    module, attribute = match.groups()
    return module_symbol(module) if attribute is None else project_symbol(module, attribute)


def _poetry_script(value: object) -> object:
    """What names the object of a Poetry script: ``value`` itself or, in a table, its
    ``callable``, or its ``reference`` when the type is ``console``. No other table does:
    one of type ``file`` installs a script the engine does not read."""

    if not isinstance(value, dict):
        return value
    extras = value.get("extras", [])
    if isinstance(extras, list) and all(isinstance(extra, str) for extra in extras):
        named_by = value.keys() - {"extras"}
        if named_by == {"callable"}:
            return value["callable"]
        if named_by == {"reference", "type"} and value["type"] == "console":
            return value["reference"]
    raise _UnreadDeclaration("a Poetry script that names no object")


# Where a ``pyproject.toml`` gives its package entry points or script files the engine does
# not read: the tables of flit before its version 4, which also read ``entry_points.txt``,
# and the script files of setuptools, hatchling and pdm.
_PYPROJECT_ELSEWHERE = (
    ("tool", "flit", "metadata"),
    ("tool", "flit", "scripts"),
    ("tool", "flit", "entrypoints"),
    ("tool", "setuptools", "script-files"),
    ("tool", "hatch", "build", "targets", "wheel", "shared-scripts"),
    ("tool", "pdm", "build", "wheel-data", "scripts"),
)
# The fields of ``[project]`` that declare entry points. A ``dynamic`` one is left to the
# build backend, which may add to the entries listed.
_ENTRY_POINT_FIELDS = ("scripts", "gui-scripts", "entry-points")


def _at(table: object, *keys: str) -> object:
    """What ``table`` holds at the path ``keys``; an empty table where there is nothing."""

    for key in keys:
        table = _table(table).get(key, {})
    return table


def _pyproject_objects(text: str) -> list[SymbolId]:
    """The objects a ``pyproject.toml`` names as entry points, every one of them."""

    data = tomllib.loads(text)
    dynamic = _table(_at(data, "project")).get("dynamic", [])
    if (
        not isinstance(dynamic, list)
        or any(field in dynamic for field in _ENTRY_POINT_FIELDS)
        or any(_at(data, *keys) for keys in _PYPROJECT_ELSEWHERE)
    ):
        raise _UnreadDeclaration("entry points the file does not list")
    tables = [_at(data, "project", "scripts"), _at(data, "project", "gui-scripts")]
    for groups in (_at(data, "project", "entry-points"), _at(data, "tool", "poetry", "plugins")):
        tables.extend(_table(groups).values())
    entries = [entry for table in tables for entry in _table(table).values()]
    # Poetry's own scripts alone may be tables.
    entries.extend(_poetry_script(entry) for entry in _table(_at(data, "tool", "poetry", "scripts")).values())
    return [_object(entry) for entry in entries]


# The options of a ``setup.cfg`` that hold entry points as text or name the file that
# does, and those that list script files.
_SETUP_CFG_ELSEWHERE = (
    ("options", "entry_points"),
    ("options", "entry-points"),
    ("options", "scripts"),
    ("files", "scripts"),
)


def _setup_cfg_objects(text: str) -> list[SymbolId]:
    """The objects a ``setup.cfg`` names as entry points, every one of them. A group of
    setuptools or pbr holds a ``name = object`` entry a line, or entries separated by
    commas on a single line."""

    parser = configparser.ConfigParser()
    parser.read_string(text)
    if any(parser.get(section, option, fallback="").strip() for section, option in _SETUP_CFG_ELSEWHERE):
        raise _UnreadDeclaration("entry points the file does not list")
    sections = [parser[name] for name in ("options.entry_points", "entry_points") if parser.has_section(name)]
    groups = [group for section in sections for group in section.values()]
    entries = [entry for group in groups for entry in (group.splitlines() if "\n" in group else group.split(","))]
    return [_object(entry.partition("=")[2]) for entry in entries if entry.strip()]


def declared_entry_points(root: Path) -> tuple[tuple[SymbolId, ...], tuple[str, ...]]:
    """The objects the packaging at ``root`` declares as entry points, which the
    interpreter or a host application calls (``pyproject.toml``: ``[project.scripts]``,
    ``[project.gui-scripts]``, ``[project.entry-points]``, Poetry's ``scripts`` and
    ``plugins``; ``setup.cfg``: ``[options.entry_points]``, pbr's ``[entry_points]``), and
    the packaging files that could not be read in full, which may declare any. A file is
    read in full or not at all: what packaging refuses, or takes from elsewhere, says
    nothing of what may call the project, the entries beside it included."""

    declared: set[SymbolId] = set()
    unreadable: list[str] = []
    for name, objects in (("pyproject.toml", _pyproject_objects), ("setup.cfg", _setup_cfg_objects)):
        path = root / name
        if path.is_file():
            try:
                declared.update(objects(path.read_text(encoding="utf-8")))
            # A ``ValueError`` is text that is not UTF-8, not TOML or in no format above, or
            # an integer of too many digits; tables nested too deep exhaust the stack.
            except (OSError, ValueError, RecursionError, configparser.Error):
                unreadable.append(name)
    return tuple(sorted(declared, key=str)), tuple(unreadable)


# More constants than this make a parameter a constant of unrecorded value.
MAX_PARAMETER_VALUES = 16

_Key = tuple[str, str]
_Values = frozenset[str | None]


def _join(values: _Values, more: _Values) -> _Values:
    """Both sets of constants; ``{None}`` once one is unrecorded or they are too many."""

    joined = values | more
    return frozenset({None}) if None in joined or len(joined) > MAX_PARAMETER_VALUES else joined


@dataclass(frozen=True)
class _Function:
    module: str
    node: nodes.Function


class _Project:
    """The functions of a project and the names they can be reached by."""

    def __init__(self, modules: Mapping[str, ModuleCalls]) -> None:
        self.modules = modules
        self.functions: dict[_Key, _Function] = {}
        self.by_name: dict[str, list[_Key]] = {}
        for module in sorted(modules):
            calls = modules[module]
            defined = {f.span: f for f in analyzable_functions(calls.module)}
            for function in calls.functions:
                node = defined.get(function.span)
                if node is not None and not is_body_function(node):
                    self.functions[(module, function.name)] = _Function(module, node)
                    # Keyed as the last component of a symbol naming it, which is what a
                    # reference that resolves to nothing gives.
                    last = project_symbol(module, function.name).canonical_name.rpartition(".")[2]
                    self.by_name.setdefault(last, []).append((module, function.name))
        self.symbols: dict[SymbolId, set[_Key]] = {}
        self.module_symbols: dict[SymbolId, set[str]] = {}
        for module in sorted(modules):
            for name in modules[module].names:
                self.module_symbols.setdefault(module_symbol(name), set()).add(module)
                for function in modules[module].functions:
                    if (module, function.name) in self.functions:
                        self.symbols.setdefault(project_symbol(name, function.name), set()).add((module, function.name))
        # A module-level import binds what it imports to a name of the importer, which
        # other modules may import in turn.
        self.aliases: dict[str, str] = {}
        for module in sorted(modules):
            calls = modules[module]
            for local, symbol in sorted(calls.imports.bindings(calls.scopes.module_scope.id).items()):
                for name in calls.names:
                    bound = module_symbol(name).attribute(local).canonical_name
                    self.aliases.setdefault(bound, symbol.canonical_name)

    def spellings(self, symbol: SymbolId) -> list[SymbolId]:
        """``symbol``, then what it names once each prefix a module-level import binds is
        replaced by what it imports, as long as that leads to another such prefix. A
        name may be both imported and defined in its module, so every spelling counts."""

        found = [symbol]
        name = symbol.canonical_name
        while True:
            parts = name.split(".")
            for end in range(len(parts), 1, -1):
                target = self.aliases.get(".".join(parts[:end]))
                if target is not None:
                    name = ".".join([target, *parts[end:]])
                    break
            else:
                return found
            if SymbolId(name) in found:
                return found
            found.append(SymbolId(name))

    def resolve(self, symbol: SymbolId) -> tuple[frozenset[_Key], frozenset[str], bool]:
        """The functions and the modules ``symbol`` may name, and whether it lies in the
        project while naming neither, so that it may name any function of its name."""

        functions: set[_Key] = set()
        modules: set[str] = set()
        for spelling in self.spellings(symbol):
            functions |= self.symbols.get(spelling, set())
            modules |= self.module_symbols.get(spelling, set())
        if functions or modules:
            return frozenset(functions), frozenset(modules), False
        parts = self.spellings(symbol)[-1].canonical_name.split(".")
        inside = any(SymbolId(".".join(parts[:end])) in self.module_symbols for end in range(2, len(parts)))
        return frozenset(), frozenset(), inside

    def submodules(self, modules: Iterable[str]) -> set[str]:
        """``modules`` and every module below one of them, by the names they are known by."""

        prefixes = {
            module_symbol(name).canonical_name for module in modules for name in self.modules[module].names
        }
        return {
            module
            for module, calls in self.modules.items()
            if any(
                module_symbol(name).canonical_name == prefix
                or module_symbol(name).canonical_name.startswith(prefix + ".")
                for name in calls.names
                for prefix in prefixes
            )
        }


def _bound(arguments: PassedArguments | None, parameter: nodes.Parameter, index: int) -> tuple[Passed, ...]:
    """What a call passes to ``parameter``, the ``index``-th of its function: by keyword
    and by position, both kept should a call give it twice, else its default when it is
    a constant. A call whose arguments are not recorded may pass anything."""

    if arguments is None or parameter.kind in ("var_positional", "var_keyword"):
        return (_UNKNOWN,)
    passed = [value for name, value in arguments.keywords if name == parameter.name]
    if parameter.kind == "positional" and index < len(arguments.positional):
        passed.append(arguments.positional[index])
    if passed:
        return tuple(passed)
    default = parameter.default
    if not isinstance(default, nodes.Constant):
        return (_UNKNOWN,)
    written = repr(default.value)
    return (ConstantArgument(written if len(written) <= MAX_CONSTANT_LENGTH else None),)


def parameter_facts(
    world: AnalysisWorld,
    modules: Mapping[str, ModuleCalls],
    unanalysed: Sequence[str] = (),
    entry_points: Iterable[SymbolId] = (),
) -> ParameterFacts:
    """The facts of the parameters of every function of ``modules``, the analysed
    modules of a project by their engine names. ``unanalysed`` are the project files the
    engine could not analyse, which may call anything; ``entry_points`` the functions
    and modules the packaging of the project names."""

    project = _Project(modules)
    reasons: dict[_Key, str] = {}

    def unknown(keys: Iterable[_Key], reason: str) -> None:
        for key in keys:
            reasons.setdefault(key, reason)

    for key, function in project.functions.items():
        calls = modules[function.module]
        scope = calls.scopes.scope_for(function.node)
        parent = None if scope.parent is None else calls.scopes.scope(scope.parent)
        binding = None if parent is None else parent.bindings.get(function.node.name)
        if parent is None or binding is None or binding.kind is not BindingKind.FUNCTION or binding.span != function.node.span:
            unknown([key], "not bound to its name by def")
        elif parent.kind is ScopeKind.CLASS:
            unknown([key], "method: any object of its class or of a subclass may call it")
        elif function.node.decorators:
            unknown([key], "decorated: the decorator may register or replace it")
        elif parent.kind is ScopeKind.MODULE and world is AnalysisWorld.OPEN:
            unknown([key], "open world: code outside the project may call it")
        elif parent.kind is ScopeKind.MODULE and unanalysed:
            unknown([key], f"{unanalysed[0]} could not be analysed")
    for module in sorted(modules):
        calls = modules[module]
        if calls.arguments.dynamic:
            unknown(sorted(project.functions), f"dynamic code in {module}")
        if calls.arguments.reflective:
            unknown([key for key in sorted(project.functions) if key[0] == module], f"{module} reads its own namespace")
        for defined in calls.functions:
            if defined.entry_point is not None:
                unknown([(module, defined.name)], f"entry point: {defined.entry_point}")

    def referenced(symbol: SymbolId, module: str, *, inspected: bool, label: str) -> None:
        functions, named, inside = project.resolve(symbol)
        unknown(sorted(functions), label)
        if named and not inspected:
            reached = project.submodules(named)
            unknown(sorted(key for key in project.functions if key[0] in reached), f"its module is handed on in {module}")
        if inside:
            last = symbol.canonical_name.rpartition(".")[2]
            unknown(sorted(project.by_name.get(last, ())), f"an unresolved reference in {module} may name it")

    for symbol in sorted(entry_points, key=str):
        referenced(symbol, "the packaging", inspected=False, label="named by an entry point of the package")
    for module in sorted(modules):
        calls = modules[module]
        unknown(sorted((module, name) for name in calls.arguments.escaping), f"handed on in {module}")
        for symbol in sorted(calls.arguments.escaping_symbols, key=str):
            referenced(symbol, module, inspected=False, label=f"handed on in {module}")
        for symbol in sorted(calls.arguments.inspected_symbols, key=str):
            referenced(symbol, module, inspected=True, label=f"handed on in {module}")
        for symbol in calls.imports.wildcards(calls.scopes.module_scope.id):
            _, named, _ = project.resolve(symbol)
            unknown(sorted(key for key in project.functions if key[0] in named), f"star-imported in {module}")

    # Every call of a function of the project, with what it passes.
    called: dict[_Key, list[tuple[_Key, PassedArguments | None]]] = {}
    for module in sorted(modules):
        calls = modules[module]
        recorded = {(c.caller, c.location): c for c in calls.arguments.calls}
        for name in calls.graph.functions:
            for site in calls.graph.sites(name):
                if isinstance(site.target, KnownFunction):
                    local = (module, site.target.name)
                    callees = frozenset({local}) if local in project.functions else frozenset()
                elif isinstance(site.target, ExternalSymbol):
                    callees, _, inside = project.resolve(site.target.symbol)
                    if inside:
                        last = site.target.symbol.canonical_name.rpartition(".")[2]
                        unknown(sorted(project.by_name.get(last, ())), f"an unresolved reference in {module} may name it")
                else:
                    continue
                for callee in sorted(callees):
                    called.setdefault(callee, []).append(((module, name), recorded.get((name, site.location))))
    unknown(sorted(key for key in project.functions if key not in called), "never called in the project")

    # The least fixpoint: each parameter of a function whose calls are all known starts
    # with no constant and gathers those its calls pass.
    facts: dict[tuple[_Key, int], _Values] = {
        (key, index): frozenset()
        for key, function in project.functions.items()
        if key not in reasons
        for index, parameter in enumerate(function.node.parameters)
        if parameter.kind in ("positional", "keyword")
    }
    changed = True
    while changed:
        changed = False
        for (key, index), known in list(facts.items()):
            parameter = project.functions[key].node.parameters[index]
            gathered: _Values | None = known
            for caller, arguments in called[key]:
                for passed in _bound(arguments, parameter, index):
                    more: _Values | None = None
                    if isinstance(passed, ConstantArgument):
                        more = frozenset({passed.text})
                    elif isinstance(passed, ParameterArgument):
                        more = facts.get((caller, passed.index))
                    if more is None or gathered is None:
                        gathered = None
                        break
                    gathered = _join(gathered, more)
                if gathered is None:
                    break
            if gathered is None:
                del facts[(key, index)]
                changed = True
            elif gathered != known:
                facts[(key, index)] = gathered
                changed = True
    return ParameterFacts(
        world,
        {
            (project.functions[key].node.span, index): ParameterFact(
                None if None in found else frozenset(v for v in found if v is not None)
            )
            for (key, index), found in facts.items()
            if found
        },
        {project.functions[key].node.span: reason for key, reason in reasons.items()},
    )
