"""The global taint engine (architecture §17).

One forward data-flow problem over the SSA form of a function. Values defined by a
source symbol carry the source's taint kinds; arithmetic, attribute and item access,
iteration, phis and calls propagate the union of their operands' taint; sanitizer
calls clear their kinds; comparisons and literals carry nothing. Every tainted
argument reaching a sink whose kinds it still carries is reported as a ``TaintFlow``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from functools import cached_property
from types import MappingProxyType
from typing import ClassVar

from coretrace_python.abstract import (
    ATTRIBUTES,
    ELEMENTS,
    KEYS,
    HeapAnalysis,
    HeapFacts,
    HeapLocation,
    mutated_by,
)
from coretrace_python.analysis import Analysis, AnalysisContext, AnyAnalysis, FunctionAnalysis
from coretrace_python.cfg import CFG, BlockId, CFGAnalysis
from coretrace_python.dataflow import DataflowProblem, Direction, solve
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import (
    FILTER_ARGUMENTS,
    Arguments,
    CallGraph,
    CallGraphAnalysis,
    Cleared,
    Clearing,
    ExternalSymbol,
    FunctionSummary,
    KnownFunction,
    ModuleFunction,
    ProjectSummaries,
    SummaryAnalysis,
    SummaryIndex,
    SummaryTable,
    TemplateCalls,
    TemplateCallsAnalysis,
    cleared_by,
    project_symbol,
)
from coretrace_python.ir.defuse import DefUse, def_use, invocations
from coretrace_python.ir.lowering import analyzable_functions, is_body_function
from coretrace_python.ir.model import (
    BasicBlock,
    Branch,
    BuildDict,
    BuildList,
    BuildSet,
    BuildTuple,
    Call,
    Compare,
    ForNext,
    FunctionIR,
    GetAttr,
    GetItem,
    GetIter,
    Global,
    Instruction,
    Jump,
    MakeFunction,
    NonlocalResult,
    Phi,
    SetAttr,
    SetItem,
    Symbol,
    Value,
)
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.semantic.identity import python_written, written_path
from coretrace_python.semantic.scopes import ScopeAnalysis, ScopeId, ScopeTable
from coretrace_python.semantic.symbols import SymbolAnalysis, SymbolId, SymbolTable
from coretrace_python.source import SourceSpan
from coretrace_python.taint.models import (
    TEXT_KINDS,
    BasePattern,
    EntryPoint,
    ModelTable,
    SecurityModelAnalysis,
    Sink,
    Source,
    TaintKind,
)
from coretrace_python.taint.routes import RegisteredRoutes, Routes
from coretrace_python.taint.templates import EscapedTemplates

# What only a structure carries, and text does not.
_STRUCTURED = TaintKind.ALL & ~TEXT_KINDS


@dataclass(frozen=True)
class Taint:
    kinds: TaintKind
    sources: frozenset[Source]

    @classmethod
    def none(cls) -> Taint:
        return cls(TaintKind.NONE, frozenset())

    def __bool__(self) -> bool:
        return self.kinds is not TaintKind.NONE and bool(self.kinds)

    def join(self, other: Taint) -> Taint:
        return Taint(self.kinds | other.kinds, self.sources | other.sources)

    def without(self, kinds: TaintKind) -> Taint:
        remaining = self.kinds & ~kinds
        return Taint(remaining, self.sources if remaining else frozenset())


@dataclass(frozen=True)
class TaintFlow:
    """``location`` is the call in the analysed function; when the sink is reached
    inside a known callee, ``through`` names it and ``sink_location`` points at the sink.
    A sink kind that requires its call's result to be called (``getattr``'s name) gives one
    flow per invocation: ``invoked_at`` is that invocation, ``sink_location`` the call that
    selected what it runs, and ``location`` the invocation itself in the analysed function,
    so that the checks made before it are judged (#240)."""

    source: Source
    sink: Sink
    kinds: TaintKind
    argument: Value
    location: SourceSpan
    through: str | None = None
    sink_location: SourceSpan | None = None
    # What the arguments of the sink call denote, to decide the conditions on them.
    sink_arguments: Arguments | None = None
    # How the tainted value is passed to the sink call: at a position, by a keyword, or
    # (None, None) unpacked with ``*`` or ``**``; ``f(x, key=x)`` passes it twice. The
    # keyword ``KEYWORD_NAMES`` says the value's keys are the keyword names of the call.
    passed_as: frozenset[tuple[int | None, str | None]] = frozenset()
    invoked_at: SourceSpan | None = None


Key = Value | HeapLocation

# The ``keyword`` of a ``passed_as`` way whose value's keys become the keyword names of
# the call: ``f(**m)`` passes the keys of ``m`` as ``(None, KEYWORD_NAMES)``.
KEYWORD_NAMES = "**"
_DICT = SymbolId("python.builtins.dict")


class TaintFacts:
    def __init__(self, taints: Mapping[Key, Taint], flows: tuple[TaintFlow, ...]) -> None:
        self._taints = MappingProxyType(dict(taints))
        self.flows = flows

    def taint(self, value: Value) -> Taint:
        return self._taints.get(value, Taint.none())

    def heap(self, location: HeapLocation) -> Taint:
        """The taint stored in one field of one abstract object (§22)."""

        return self._taints.get(location, Taint.none())


State = Mapping[Key, Taint]


class _TaintProblem(DataflowProblem[State]):
    direction: ClassVar[Direction] = Direction.FORWARD

    def __init__(
        self,
        name: str,
        function: FunctionIR,
        models: ModelTable,
        graph: CallGraph,
        summaries: SummaryTable,
        parameters: Mapping[int, Source] | None = None,
        project: SummaryIndex | None = None,
        heap: HeapFacts | None = None,
        seeds: Mapping[HeapLocation, Taint] | None = None,
        module: str = "",
        clearing: Clearing | None = None,
        templates: TemplateCalls | None = None,
    ) -> None:
        self.name = name
        self.module = module
        self.clearing = clearing or Clearing()
        self.templates = templates or TemplateCalls()
        self.function = function
        self.models = models
        self.graph = graph
        self.summaries = summaries
        self.parameters = parameters or {}
        self.project = project or SummaryIndex()
        self.heap = heap or HeapFacts({})
        self.seeds = dict(seeds or {})
        self.blocks = {block.id: block for block in function.blocks}
        self.defs: dict[Value, Instruction] = {
            i.result: i for block in function.blocks for i in block.instructions if i.result
        }
        self.symbols = graph.symbols(name)

    # ------------------------------------------------------------------ heap

    def deep(self, value: Value, state: Mapping[Key, Taint]) -> Taint:
        """The taint of a value and of the contents of the objects it points to."""

        taint = state.get(value, Taint.none())
        for field in (ELEMENTS, ATTRIBUTES):
            for location in self.heap.locations(value, field):
                taint = taint.join(state.get(location, Taint.none()))
        return taint

    def store(self, state: dict[Key, Taint], receiver: Value, field: str, taint: Taint) -> None:
        for location in self.heap.locations(receiver, field):
            state[location] = state.get(location, Taint.none()).join(taint)

    def loaded(self, instruction: GetAttr | GetItem | GetIter, state: Mapping[Key, Taint]) -> Taint:
        if isinstance(instruction, GetAttr):
            receiver, field = instruction.object, ATTRIBUTES
        elif isinstance(instruction, GetItem):
            receiver, field = instruction.object, ELEMENTS
        else:
            receiver, field = instruction.iterable, ELEMENTS
        taint = Taint.none()
        for location in self.heap.locations(receiver, field):
            taint = taint.join(state.get(location, Taint.none()))
        return taint

    def looked_up(self, instruction: Call | GetItem, state: Mapping[Key, Taint]) -> Taint | None:
        """What a lookup in a dict display gives, ``d[key]``, ``d.get(key)`` or
        ``d.get(key, default)``: one of its values, of the mappings it unpacks, of whatever
        was stored in it since, or the default; never a key, its own or the one looked up,
        which only select (#239). ``None`` for anything else."""

        if isinstance(instruction, GetItem):
            mapping, default = instruction.object, None
        else:
            method = self.defs.get(instruction.callee)
            if not isinstance(method, GetAttr) or method.attribute != "get":
                return None
            if instruction.keywords or instruction.starred or not 1 <= len(instruction.arguments) <= 2:
                return None
            mapping = method.object
            default = instruction.arguments[1] if len(instruction.arguments) == 2 else None
        display = self.defs.get(mapping)
        if not isinstance(display, BuildDict):
            return None
        taint = Taint.none()
        for _, value in display.items:
            taint = taint.join(state.get(value, Taint.none()))
        for unpacked in display.unpacked:
            taint = taint.join(self.deep(unpacked, state))
        for location in self.heap.locations(mapping, ELEMENTS):
            taint = taint.join(state.get(location, Taint.none()))
        return taint if default is None else taint.join(self.deep(default, state))

    def keyed(self, value: Value, state: Mapping[Key, Taint]) -> Taint:
        """The taint of the keys of the mappings ``value`` points to."""

        taint = Taint.none()
        for location in self.heap.locations(value, KEYS):
            taint = taint.join(state.get(location, Taint.none()))
        return taint

    def initial(self) -> State:
        state: dict[Key, Taint] = {
            self.function.parameters[index]: Taint(source.kinds, frozenset({source}))
            for index, source in self.parameters.items()
            if index < len(self.function.parameters)
        }
        for location, taint in self.seeds.items():
            state[location] = taint
        return MappingProxyType(state)

    def join(self, a: State, b: State) -> State:
        merged = dict(a)
        for value, taint in b.items():
            merged[value] = merged[value].join(taint) if value in merged else taint
        return MappingProxyType(merged)

    def evaluate(
        self, block: BasicBlock, incoming: Mapping[BlockId, State]
    ) -> tuple[State, list[TaintFlow]]:
        states = list(incoming.values())
        state: dict[Key, Taint] = dict(states[0]) if states else {}
        for other in states[1:]:
            state = dict(self.join(state, other))
        flows: list[TaintFlow] = []
        for instruction in block.instructions:
            if isinstance(instruction, SetAttr):
                self.store(state, instruction.object, ATTRIBUTES, state.get(instruction.value, Taint.none()))
            elif isinstance(instruction, SetItem):
                self.store(state, instruction.object, ELEMENTS, state.get(instruction.value, Taint.none()))
                key = state.get(instruction.key, Taint.none())
                if key:
                    self.store(state, instruction.object, KEYS, key)
            elif isinstance(instruction, BuildDict):
                keys = Taint.none()
                for item_key, _ in instruction.items:
                    keys = keys.join(state.get(item_key, Taint.none()))
                for unpacked in instruction.unpacked:  # ``{**d}`` copies d's keys
                    keys = keys.join(self.keyed(unpacked, state))
                if keys:
                    self.store(state, instruction.result, KEYS, keys)
            if instruction.result is None:
                continue
            if isinstance(instruction, Phi):
                taint = Taint.none()
                for value, predecessor in instruction.incoming:
                    if predecessor in incoming:
                        taint = taint.join(incoming[predecessor].get(value, Taint.none()))
            elif isinstance(instruction, Call):
                taint = self.call(instruction, state, flows)
                looked_up = self.looked_up(instruction, state)
                if looked_up is not None:
                    taint = looked_up
            elif isinstance(instruction, NonlocalResult):
                taint = self.nonlocal_result(instruction, state)
            else:
                looked_up = self.looked_up(instruction, state) if isinstance(instruction, GetItem) else None
                if looked_up is not None:
                    taint = looked_up
                else:
                    taint = self.instruction(instruction, state)
                    if isinstance(instruction, GetAttr | GetItem | GetIter):
                        taint = taint.join(self.loaded(instruction, state))
            state[instruction.result] = taint
        terminator = block.terminator
        if isinstance(terminator, ForNext) and terminator.result is not None:
            state[terminator.result] = self.deep(terminator.iterator, state)
        return MappingProxyType(state), flows

    def flow(self, cfg: CFG, block_id: BlockId, incoming: Mapping[BlockId, State]) -> Mapping[BlockId, State]:
        block = self.blocks[block_id]
        state, _ = self.evaluate(block, incoming)
        exits = {target: state for target in block.exception_targets}
        terminator = block.terminator
        if isinstance(terminator, Branch):
            return {**exits, terminator.then_block: state, terminator.else_block: state}
        if isinstance(terminator, Jump):
            return {**exits, terminator.target: state}
        if isinstance(terminator, ForNext):
            return {**exits, terminator.body: state, terminator.exit: state}
        return exits

    # ------------------------------------------------------------------ transfer

    def instruction(self, instruction: Instruction, state: Mapping[Key, Taint]) -> Taint:
        taint = Taint.none()
        symbol = self.symbols.get(instruction.result) if instruction.result else None
        if symbol is not None:
            taint = self.covered(symbol)
        if isinstance(instruction, Symbol | Compare):
            return taint
        for operand in instruction.operands():
            operand_taint = state.get(operand, Taint.none())
            if isinstance(instruction, GetAttr):
                operand_taint = self.attribute(operand_taint, instruction.attribute)
            taint = taint.join(operand_taint)
        if isinstance(instruction, BuildList | BuildTuple | BuildDict | BuildSet):
            # ``[*xs]`` and ``{**d}`` copy the contents of what they unpack.
            for unpacked in instruction.unpacked:
                taint = taint.join(self.deep(unpacked, state))
        return taint

    def covered(self, symbol: SymbolId) -> Taint:
        """The taint of the source covering ``symbol``, if any. Below a request source, as
        ``self.request.GET`` is, it is the taint of the request attribute read."""

        source = self.models.source_covering(symbol)
        if source is None:
            return Taint.none()
        taint = Taint(source.kinds, frozenset({source}))
        if symbol == source.symbol:
            return taint
        read = symbol.canonical_name.removeprefix(f"{source.symbol.canonical_name}.").split(".")[0]
        return self.attribute(taint, python_written(read))

    def attribute(self, taint: Taint, name: str) -> Taint:
        """What attribute ``name`` of a value carrying ``taint`` carries: text when every
        source of the value is a request object listing ``name`` among its text attributes."""

        return taint.without(_STRUCTURED) if self.requests_text(taint, name) else taint

    def requests_text(self, taint: Taint, name: str) -> bool:
        """Whether every source of a value carrying ``taint`` is a request object listing
        ``name`` among its text attributes."""

        requests = [self.models.request_object(source.symbol) for source in taint.sources]
        return bool(taint) and all(request is not None and name in request.text for request in requests)

    def call(self, call: Call, state: dict[Key, Taint], flows: list[TaintFlow]) -> Taint:
        arguments = tuple(self.deep(a, state) for a in call.arguments)
        keywords = Taint.none()
        for value in (*call.starred, *(v for _, v in call.keywords)):
            keywords = keywords.join(self.deep(value, state))
        everything = keywords
        for taint in arguments:
            everything = everything.join(taint)
        receiver = mutated_by(call, self.defs)
        if receiver is not None:
            self.store(state, receiver, ELEMENTS, everything)

        target = self.graph.target_at(self.name, call.location)
        if isinstance(target, ExternalSymbol):
            project = self.project.summary(target.symbol)
            if project is None:
                # ``App(x)`` with ``App`` defined in another file: its ``__init__``.
                project = self.project.summary(target.symbol.attribute("__init__"))
            if project is not None:
                through = written_path(target.symbol.canonical_name.removeprefix("python."))
                bound = () if project.static else self.receiver(call, project.name)
                arguments = (*(self.deep(r, state) for r in bound), *arguments)
                result = self.known(
                    project, through, arguments, keywords, everything, call, flows, state, (), bound
                )
                return self.declared_clean(target.symbol, result)
            if target.symbol == _DICT:
                keys = self.constructed_keys(call, state)
                if keys:
                    self.store(state, call.result, KEYS, keys)
            symbol = target.symbol
            if not self.modelled(symbol):
                # ``get_conn().execute`` derived ``app.database.get_conn.execute``; what
                # the project function returns says what ``execute`` really is.
                symbol = self.returned_symbol(call) or symbol
            return self.external(symbol, everything, call, state, flows)
        if isinstance(target, KnownFunction):
            summary = self.summaries.summary(target.name)
            captured = self.captured(call)
            bound = () if summary.static else self.receiver(call, target.name)
            arguments = (
                *(self.deep(r, state) for r in bound),
                *arguments,
                *(self.deep(value, state) for value in captured),
            )
            result = self.known(
                summary, target.name, arguments, keywords, everything, call, flows, state, captured, bound
            )
            return self.declared_clean(project_symbol(self.module, target.name), result)
        returned = self.returned_symbol(call)
        if returned is not None:
            return self.external(returned, everything, call, state, flows)
        return everything.join(state.get(call.callee, Taint.none()))

    def constructed_keys(self, call: Call, state: Mapping[Key, Taint]) -> Taint:
        """What the keys of ``dict(...)`` carry: the keys of the mapping it copies
        (``dict(m)``, ``dict(**m)``) and the first element of each pair of a sequence
        literal (``dict([(k, v)])``); a keyword is a constant key, and an iterable built
        elsewhere (``zip(...)``, a parameter) gives keys the engine cannot establish."""

        taint = Taint.none()
        for value in (*call.arguments[:1], *(v for name, v in call.keywords if name is None)):
            taint = taint.join(self.keyed(value, state))
            made = self.defs.get(value)
            if isinstance(made, BuildList | BuildTuple | BuildSet) and not made.unpacked:
                for element in made.elements:
                    pair = self.defs.get(element)
                    if isinstance(pair, BuildTuple | BuildList) and pair.elements:
                        taint = taint.join(state.get(pair.elements[0], Taint.none()))
        return taint

    def nonlocal_result(self, instruction: NonlocalResult, state: dict[Key, Taint]) -> Taint:
        """The taint a nested callee left in its nonlocal ``name``, in the caller's terms:
        what it may write, and the value before the call wherever it may leave the name
        unwritten (``NonlocalWrite.kept``), or when what it does is not known."""

        previous = self.deep(instruction.previous, state)
        call = self.defs.get(instruction.call)
        if not isinstance(call, Call):
            return previous
        target = self.graph.target_at(self.name, call.location)
        if not isinstance(target, KnownFunction):
            return previous
        summary = self.summaries.summary(target.name)
        arguments = (
            *(self.deep(r, state) for r in (() if summary.static else self.receiver(call, target.name))),
            *(self.deep(a, state) for a in call.arguments),
            *(self.deep(v, state) for v in self.captured(call)),
        )
        keywords = Taint.none()
        for value in (*call.starred, *(v for _, v in call.keywords)):
            keywords = keywords.join(self.deep(value, state))
        written = [write for write in summary.nonlocal_writes if write.name == instruction.name]
        result = previous if not written or any(write.kept for write in written) else Taint.none()
        for write in written:
            for index in sorted(write.dependencies):
                result = result.join(arguments[index] if index < len(arguments) else keywords)
            for symbol in sorted(write.externals, key=str):
                source = self.models.source(symbol)
                if source is not None:
                    result = result.join(Taint(source.kinds, frozenset({source})))
        return result

    def receiver(self, call: Call, name: str) -> tuple[Value, ...]:
        """The object a method call runs on, its implicit first parameter: the receiver
        of ``obj.method(...)``, or the new object of ``Class(...)``."""

        if "." not in name:
            return ()
        callee = self.defs.get(call.callee)
        if isinstance(callee, GetAttr):
            return (callee.object,)
        if name.endswith(".__init__") and isinstance(callee, Global | Symbol):
            return (call.result,)
        return ()

    def captured(self, call: Call) -> tuple[Value, ...]:
        """The values a nested callee captured, its implicit trailing parameters."""

        made = self.defs.get(call.callee)
        return made.captured if isinstance(made, MakeFunction) else ()

    def declared_clean(self, symbol: SymbolId, result: Taint) -> Taint:
        """A ``Sanitizer`` declared on a project function is the project's own knowledge
        of what its result carries; it wins over what the summary derived from the body."""

        sanitizer = self.models.sanitizer(symbol)
        return result if sanitizer is None else result.without(sanitizer.kinds)

    def modelled(self, symbol: SymbolId) -> bool:
        return (
            self.models.sink(symbol) is not None
            or self.models.sanitizer(symbol) is not None
            or self.models.source_covering(symbol) is not None
        )

    def external(
        self, symbol: SymbolId, everything: Taint, call: Call, state: Mapping[Key, Taint], flows: list[TaintFlow]
    ) -> Taint:
        """Sinks, sanitizers and sources of a call to an external symbol."""

        given = self.graph.arguments_at(self.name, call.location)
        sink = self.guarded(self.models.sink(symbol), given)
        if sink is not None:
            # The unconditional kinds at the call; those that require its result to be
            # called at each invocation of it, where the flow is anchored (#240).
            selection = sink.applying(invoked=False)
            if selection is not None:
                self.report_arguments(flows, selection, call, call, None, None, state, given)
            invoked = sink.applying(invoked=True)
            if invoked is not None and call.result is not None:
                for invocation in invocations(self.function, self.uses, call.result):
                    self.report_arguments(
                        flows, invoked, call, invocation, call.location, invocation.location, state, given
                    )
        self.template_filters(symbol, call, given, state, flows)
        cleared = self.clearing.clears(symbol, given)
        if cleared:
            return everything.without(TaintKind(cleared))
        # A method on a tainted object returns tainted data (``request.args.get``).
        return everything.join(state.get(call.callee, Taint.none())).join(self.covered(symbol))

    @cached_property
    def uses(self) -> DefUse:
        return def_use(self.function)

    def report_arguments(
        self,
        flows: list[TaintFlow],
        sink: Sink,
        call: Call,
        anchor: Call,
        sink_location: SourceSpan | None,
        invoked_at: SourceSpan | None,
        state: Mapping[Key, Taint],
        given: Arguments,
    ) -> None:
        """The flows of ``call``'s arguments into ``sink``, anchored at ``anchor``: the call
        itself, or an invocation of its result."""

        for position, argument in enumerate(call.arguments):
            self.report(
                flows, sink, self.rendered(argument, state), argument, anchor, None, sink_location, position, given,
                invoked_at=invoked_at,
            )
        for argument in call.starred:
            self.report(
                flows, sink, self.rendered(argument, state), argument, anchor, None, sink_location, None, given,
                invoked_at=invoked_at,
            )
        for name, argument in call.keywords:
            self.report(
                flows, sink, self.rendered(argument, state), argument, anchor, None, sink_location, None, given,
                keyword=name, invoked_at=invoked_at,
            )
            if name is None:
                # The keys of a ``**mapping`` are keyword names of the call: only an
                # advisory asks who chooses a name, no other sink reads one.
                keys = self.keyed(argument, state).without(~TaintKind.ADVISORY)
                self.report(
                    flows, sink, keys, argument, anchor, None, sink_location, None, given,
                    keyword=KEYWORD_NAMES, invoked_at=invoked_at,
                )

    def template_filters(
        self, symbol: SymbolId, call: Call, given: Arguments, state: Mapping[Key, Taint], flows: list[TaintFlow]
    ) -> None:
        """Flows into the filters a render call makes, through the context entries each
        filter's value and argument read, and the text attributes of the request the
        request context processor adds, placed at the render call and naming the
        template the filter is in."""

        rendering = self.templates.rendering(symbol, call, given, self.defs, self.uses)
        if rendering is None:
            return
        for template_filter in rendering.filters:
            sink = self.models.sink(template_filter.symbol)
            if sink is None:
                continue
            for position, names in enumerate((template_filter.value, template_filter.argument)):
                taint, witness = Taint.none(), None
                for value, attribute in rendering.values(names):
                    carried = self.deep(value, state)
                    if attribute is not None:
                        # The request the request context processor adds: only the text
                        # the user controls.
                        carried = carried.without(_STRUCTURED) if self.requests_text(carried, attribute) else Taint.none()
                    witness = value if witness is None and carried else witness
                    taint = taint.join(carried)
                if witness is not None:
                    self.report(
                        flows,
                        sink,
                        taint,
                        witness,
                        call,
                        template_filter.template,
                        template_filter.location,
                        position,
                        FILTER_ARGUMENTS,
                    )

    def guarded(self, sink: Sink | None, arguments: Arguments) -> Sink | None:
        """The sink as this call makes it: an argument declared safe (``yaml.load`` with
        ``Loader=SafeLoader``) takes off the kinds it covers, and no kind left, no sink."""

        if sink is None:
            return None
        safe = self.models.safe_argument(sink.symbol)
        given = arguments.given(safe.argument, safe.position) if safe is not None else None
        if safe is None or given is None or not given[0] or given[1] not in safe.values:
            return sink
        kinds = sink.kinds & ~safe.kinds
        return replace(sink, kinds=kinds) if kinds else None

    def rendered(self, argument: Value, state: Mapping[Key, Taint]) -> Taint:
        """The taint an argument brings to a sink. A container literal is serialised by
        every framework (``self.write({...})`` answers JSON), never rendered as markup, so
        it carries no ``HTML``."""

        taint = self.deep(argument, state)
        if isinstance(self.defs.get(argument), BuildDict | BuildList | BuildSet | BuildTuple):
            return taint.without(TaintKind.HTML)
        return taint

    def returned_symbol(self, call: Call) -> SymbolId | None:
        """``get_db().execute(...)``: the method of what a known function returns, when
        its summary says the return value is one external symbol."""

        callee = self.defs.get(call.callee)
        if not isinstance(callee, GetAttr):
            return None
        origin = self.defs.get(callee.object)
        if not isinstance(origin, Call):
            return None
        target = self.graph.target_at(self.name, origin.location)
        summary: FunctionSummary | None = None
        if isinstance(target, KnownFunction):
            summary = self.summaries.summary(target.name)
        elif isinstance(target, ExternalSymbol):
            summary = self.project.summary(target.symbol)
        if summary is None:
            return None
        # ``getattr(g, "_database", None) or sqlite3.connect(...)``: among the symbols the
        # function may return, the one the models know about is the one that matters.
        for returned in sorted(summary.return_externals, key=str):
            candidate = returned.attribute(callee.attribute)
            if self.modelled(candidate):
                return candidate
        return None

    def known(
        self,
        summary: FunctionSummary,
        through: str,
        arguments: tuple[Taint, ...],
        keywords: Taint,
        everything: Taint,
        call: Call,
        flows: list[TaintFlow],
        state: dict[Key, Taint],
        captured: tuple[Value, ...] = (),
        receiver: tuple[Value, ...] = (),
    ) -> Taint:
        """Flows and result taint of a call to a function whose summary is known."""

        if summary.unsupported:
            return everything

        spread = (*call.starred, *(value for _, value in call.keywords))
        values = (*receiver, *call.arguments, *captured)

        def mapped(deps: frozenset[int], cleared: Cleared = ()) -> tuple[Taint, Value | None]:
            taint, witness = Taint.none(), None
            for index in sorted(deps):
                positional = index < len(arguments)
                part = (arguments[index] if positional else keywords).without(TaintKind(cleared_by(cleared, index)))
                if part and witness is None and (positional or spread):
                    witness = values[index] if positional else spread[0]
                taint = taint.join(part)
            return taint, witness

        for reached in summary.external_calls:
            sink = self.guarded(self.models.sink(reached.symbol), reached.arguments)
            # A record of an invocation carries the kinds that require it, the record of
            # the call itself the others (#240).
            sink = None if sink is None else sink.applying(invoked=reached.invoked_at is not None)
            if sink is None:
                continue
            for position, (deps, cleared) in enumerate(reached.positional()):
                taint, witness = mapped(deps, cleared)
                if witness is not None:
                    self.report(
                        flows, sink, taint, witness, call, through, reached.location, position, reached.arguments,
                        invoked_at=reached.invoked_at,
                    )
            for name, deps, cleared in reached.named():
                taint, witness = mapped(deps, cleared)
                if witness is not None:
                    self.report(
                        flows, sink, taint, witness, call, through, reached.location, None, reached.arguments,
                        keyword=name, invoked_at=reached.invoked_at,
                    )
        for mutation in summary.mutations:
            if mutation.parameter < len(values):
                stored = mapped(mutation.dependencies)[0]
                for symbol in sorted(mutation.externals, key=str):
                    stored_source = self.models.source(symbol)
                    if stored_source is not None:
                        stored = stored.join(Taint(stored_source.kinds, frozenset({stored_source})))
                self.store(state, values[mutation.parameter], mutation.field, stored)
        result = mapped(summary.return_dependencies, summary.return_cleared)[0]
        for symbol in sorted(summary.return_externals, key=str):
            returned_source = self.models.source(symbol)
            if returned_source is not None:
                result = result.join(Taint(returned_source.kinds, frozenset({returned_source})))
        return result

    @staticmethod
    def report(
        flows: list[TaintFlow],
        sink: Sink,
        taint: Taint,
        argument: Value,
        call: Call,
        through: str | None,
        sink_location: SourceSpan | None,
        position: int | None = None,
        arguments: Arguments | None = None,
        keyword: str | None = None,
        invoked_at: SourceSpan | None = None,
    ) -> None:
        reaching = taint.kinds & sink.kinds_at(position, keyword)
        if not reaching:
            return
        # One flow per origin: the parameters of one entry point share its source, with
        # the kinds each can carry (a scalar one no NOSQL); the flow's kinds are the taint's.
        origins: dict[tuple[SymbolId, str], Source] = {}
        for source in sorted(taint.sources, key=lambda s: (str(s.symbol), s.label, s.kinds.value)):
            origins.setdefault((source.symbol, source.label), source)
        for source in origins.values():
            flows.append(
                TaintFlow(
                    source,
                    sink,
                    reaching,
                    argument,
                    call.location,
                    through,
                    call.location if sink_location is None else sink_location,
                    arguments,
                    frozenset({(position, keyword)}),
                    invoked_at,
                )
            )


Instances = Mapping[str, tuple[SymbolId, ...]]


def factory_instances(
    module: nodes.Module,
    scopes: ScopeTable,
    symbols: SymbolTable,
    summaries: SummaryTable,
    project: SummaryIndex,
) -> Instances:
    """Module-level names bound to the result of a project function whose summary
    returns known symbols: ``app = create_app()`` is a ``flask.Flask`` like
    ``app = Flask(__name__)``, so its decorators resolve."""

    found: dict[str, tuple[SymbolId, ...]] = {}
    module_scope = scopes.module_scope.id
    for statement in module.body:
        if isinstance(statement, nodes.Function) and statement.decorators:
            # ``@click.group() def cli``: the function is what its decorator returns, so
            # ``@cli.command()`` resolves to ``click.group.command``.
            decorated = tuple(
                s
                for d in statement.decorators
                if (s := symbols.resolve_expression(module_scope, d)) is not None
            )
            if decorated:
                found[statement.name] = decorated
            continue
        if not (
            isinstance(statement, nodes.Assign)
            and isinstance(statement.target, nodes.Name)
            and isinstance(statement.value, nodes.Call)
        ):
            continue
        callee = statement.value.callee
        externals: frozenset[SymbolId] = frozenset()
        if isinstance(callee, nodes.Name) and callee.identifier in summaries.names:
            externals = summaries.summary(callee.identifier).return_externals
        else:
            symbol = symbols.resolve_expression(module_scope, callee)
            summary = project.summary(symbol) if symbol is not None else None
            if summary is not None:
                externals = summary.return_externals
        if externals:
            found[statement.target.identifier] = tuple(sorted(externals, key=str))
    return found


def local_instances(function: nodes.Function, scopes: ScopeTable, symbols: SymbolTable) -> Instances:
    """Locals of ``function`` bound to the result of calling a resolvable symbol."""

    scope = scopes.scope_for(function).id
    found: dict[str, tuple[SymbolId, ...]] = {}
    for statement in function.body:
        if (
            isinstance(statement, nodes.Assign)
            and isinstance(statement.target, nodes.Name)
            and isinstance(statement.value, nodes.Call)
        ):
            symbol = symbols.resolve_expression(scope, statement.value.callee)
            if symbol is not None:
                found[statement.target.identifier] = (symbol,)
    return found


def _enclosing(module: nodes.Module, function: nodes.Function) -> nodes.Function | None:
    """The function whose body defines ``function``, if it is nested. A module or class
    body is nested in nothing, and encloses nothing: a lambda at module level reads
    globals, not the locals of a function."""

    if is_body_function(function):
        return None

    def search(
        body: tuple[nodes.Statement, ...], parent: nodes.Function | None
    ) -> tuple[bool, nodes.Function | None]:
        for statement in body:
            if isinstance(statement, nodes.Function):
                if statement.span == function.span:
                    return True, parent
                found = search(statement.body, statement)
                if found[0]:
                    return found
            elif isinstance(statement, nodes.Class):
                found = search(statement.body, None)
                if found[0]:
                    return found
        return False, None

    defined, parent = search(module.body, None)
    if defined:
        return parent
    # Lambdas are synthesized functions: their enclosing function is the innermost
    # analysable function whose span contains theirs.
    innermost: nodes.Function | None = None
    for candidate in analyzable_functions(module):
        if is_body_function(candidate):
            continue
        if candidate.span != function.span and _contains(candidate.span, function.span):
            innermost = candidate
    return innermost


def _contains(outer: SourceSpan, inner: SourceSpan) -> bool:
    if outer.source_id != inner.source_id or outer.end_line is None or inner.end_line is None:
        return False
    return (outer.start_line, outer.start_column) <= (inner.start_line, inner.start_column) and (
        inner.end_line,
        inner.end_column,
    ) <= (outer.end_line, outer.end_column)


def _instance_symbols(expression: nodes.Expression, instances: Instances) -> tuple[SymbolId, ...]:
    """The symbols an expression rooted at a factory instance may denote."""

    if isinstance(expression, nodes.Name):
        return instances.get(expression.identifier, ())
    if isinstance(expression, nodes.Attribute):
        return tuple(s.attribute(expression.name) for s in _instance_symbols(expression.value, instances))
    if isinstance(expression, nodes.Call):
        return _instance_symbols(expression.callee, instances)
    return ()


def entry_point_of(
    function: nodes.Function,
    models: ModelTable,
    scopes: ScopeTable,
    symbols: SymbolTable,
    owner: nodes.Class | None = None,
    instances: Instances | None = None,
    project: SummaryIndex | None = None,
) -> EntryPoint | None:
    """The entry-point model matching one of the function's decorators or, for a
    method, one of the bases of ``owner``, if any: by symbol, or by a base pattern when
    the method is one the pattern covers (``project`` says what the base defines)."""

    scope = scopes.scope_for(function)
    enclosing = scope.parent if scope.parent is not None else scope.id
    candidates = list(function.decorators)
    if owner is not None:
        class_scope = scopes.scope_for(owner)
        outside = class_scope.parent if class_scope.parent is not None else class_scope.id
        candidates.extend(owner.bases)
        enclosing_of = {id(base): outside for base in owner.bases}
    else:
        enclosing_of = {}
    for expression in candidates:
        symbol = symbols.resolve_expression(enclosing_of.get(id(expression), enclosing), expression)
        # ``app = create_app()`` resolves to the factory's symbol; the instance symbols
        # say what the factory returns.
        found = (*((symbol,) if symbol is not None else ()), *_instance_symbols(expression, instances or {}))
        for candidate in found:
            entry = models.entry_point(candidate)
            if entry is not None:
                return entry
            pattern = models.base_pattern(candidate) if id(expression) in enclosing_of else None
            if pattern is not None and _covered(function, candidate, pattern, project):
                return EntryPoint(candidate, pattern.label, pattern.kinds)
    return None


def _covered(function: nodes.Function, base: SymbolId, pattern: BasePattern, project: SummaryIndex | None) -> bool:
    """Whether a method of a class deriving from ``base`` is one ``pattern`` covers: it
    takes the parameters the pattern lists and, when the project holds the base, the
    base defines it; a utility method of the class is no entry point."""

    if len(function.parameters) - 1 != len(pattern.parameters):
        return False
    if project is None or not project.defines(base):
        return True
    return project.summary(base.attribute(function.name)) is not None


def function_entry_point(
    function: nodes.Function,
    module: nodes.Module,
    models: ModelTable,
    scopes: ScopeTable,
    symbols: SymbolTable,
    instances: Instances | None = None,
    routes: Routes | None = None,
    project: SummaryIndex | None = None,
) -> EntryPoint | None:
    """The entry point ``function`` is: one of its decorators or, for a method, one of its
    class's bases matching an entry-point model, a registration elsewhere (``routes``), or
    a model naming the function, or its class, by its own project symbol or by a
    module-level alias of it (``main = actual`` names ``actual`` as ``main``). A model
    naming the method wins over one naming its class, whichever name it uses."""

    owner = _owner(module, function)
    enclosing_function = _enclosing(module, function)
    if enclosing_function is not None:
        # ``app = Flask(__name__)`` inside ``create_app``: routes defined there resolve.
        instances = {**(instances or {}), **local_instances(enclosing_function, scopes, symbols)}
    entry = entry_point_of(function, models, scopes, symbols, owner, instances, project)
    if entry is not None:
        return entry
    defined = function if owner is None else owner
    names = (defined.name, *_aliases(module, defined.name))
    qualified = names if owner is None else (*(f"{name}.{function.name}" for name in names), *names)
    for name in qualified:
        entry = _declared(project_symbol(module.name, name), models, routes)
        if entry is not None:
            return entry
    return None


def _declared(symbol: SymbolId, models: ModelTable, routes: Routes | None) -> EntryPoint | None:
    """The entry point a project ``symbol`` is: registered as a handler, or named by a
    model."""

    registered = routes.get(symbol) if routes else None
    return registered if registered is not None else models.entry_point(symbol)


def _aliases(module: nodes.Module, name: str) -> Iterable[str]:
    """The module-level names bound to ``name`` by assigning one name to another,
    transitively and in source order: ``handler = actual`` then ``main = handler`` make
    both aliases of ``actual``. A name bound inside a function or class, or to anything
    but a name (a call, an import), is no alias."""

    aliases: dict[str, list[str]] = {}
    for statement in _module_level(module.body):
        if isinstance(statement, nodes.Assign) and isinstance(statement.target, nodes.Name) and isinstance(statement.value, nodes.Name):
            aliases.setdefault(statement.value.identifier, []).append(statement.target.identifier)
    found = {name}
    pending = [name]
    while pending:
        for alias in aliases.get(pending.pop(0), ()):
            if alias not in found:
                found.add(alias)
                pending.append(alias)
                yield alias


def _module_level(body: Iterable[nodes.Statement]) -> Iterable[nodes.Statement]:
    """The statements executed at module level: the body and what its compound
    statements hold, not what a function or class defines."""

    for statement in body:
        if isinstance(statement, nodes.Function | nodes.Class):
            continue
        yield statement
        for attribute in ("body", "orelse", "finalbody"):
            nested = getattr(statement, attribute, None)
            if isinstance(nested, tuple):
                yield from _module_level(nested)
        if isinstance(statement, nodes.Try):
            for handler in statement.handlers:
                yield from _module_level(handler.body)


def _owner(module: nodes.Module, function: nodes.Function) -> nodes.Class | None:
    """The top-level class ``function`` is a method of, if any."""

    return next(
        (s for s in module.body if isinstance(s, nodes.Class) and any(f is function for f in s.body)),
        None,
    )


def parameter_sources(
    function: nodes.Function,
    module: nodes.Module,
    models: ModelTable,
    scopes: ScopeTable,
    symbols: SymbolTable,
    instances: Instances | None = None,
    routes: Routes | None = None,
    project: SummaryIndex | None = None,
) -> Mapping[int, Source]:
    """The attacker-controlled parameters of ``function``, by index: every parameter of an
    entry point (``self`` excepted for a method), including one registered elsewhere
    (``routes``), and every parameter annotated with a typed-parameter symbol. An entry
    point's parameter annotated with scalars is text: FastAPI validates it before the
    handler runs, and a scalar cannot hold a query operator. So are the URL parameters
    a view receives after a request object. A parameter a base pattern types with a
    class is not input: the sources on that class say what it gives."""

    owner = _owner(module, function)
    sources: dict[int, Source] = {}
    scope = scopes.scope_for(function)
    enclosing = scope.parent if scope.parent is not None else scope.id
    entry = function_entry_point(function, module, models, scopes, symbols, instances, routes, project)
    if entry is not None:
        first = 1 if owner is not None else 0
        request = models.request_object(entry.symbol)
        pattern = models.base_pattern(entry.symbol) if models.entry_point(entry.symbol) is None else None
        roles = pattern.parameters if pattern is not None else ()
        for index in range(first, len(function.parameters)):
            if index - first < len(roles) and roles[index - first] is not None:
                continue
            if entry.inputs is not None and index - first not in entry.inputs:
                continue
            annotation = function.parameters[index].annotation
            text = (request is not None and index > first) or (
                annotation is not None and _scalar(annotation, symbols, enclosing)
            )
            kinds = entry.kinds & ~_STRUCTURED if text else entry.kinds
            sources[index] = Source(entry.symbol, entry.label, kinds)
    for index, parameter in enumerate(function.parameters):
        if parameter.annotation is None:
            continue
        symbol = symbols.resolve_expression(enclosing, parameter.annotation)
        typed = models.typed_parameter(symbol) if symbol is not None else None
        if typed is not None:
            sources[index] = Source(typed.symbol, typed.label, typed.kinds)
    for index, parameter in enumerate(function.parameters):
        if index in sources:
            continue
        for named in models.named_parameters:
            if named.matches(parameter.name):
                sources[index] = Source(
                    SymbolId("python.parameter").attribute(parameter.name), named.label, named.kinds
                )
                break
    return sources


def _typing(*names: str) -> frozenset[SymbolId]:
    return frozenset(SymbolId(f"python.{module}.{name}") for module in ("typing", "typing_extensions") for name in names)


_SCALARS = frozenset(
    SymbolId(f"python.{name}")
    for name in (
        "builtins.str",
        "builtins.int",
        "builtins.float",
        "builtins.bool",
        "builtins.bytes",
        "uuid.UUID",
        "datetime.date",
        "datetime.datetime",
        "datetime.time",
        "datetime.timedelta",
        "decimal.Decimal",
    )
)
_CONTAINERS = frozenset(
    SymbolId(f"python.builtins.{name}") for name in ("list", "set", "frozenset", "tuple")
) | _typing("List", "Set", "FrozenSet", "Tuple", "Sequence")
_UNIONS = _typing("Optional", "Union")
_LITERAL = _typing("Literal")
_ANNOTATED = _typing("Annotated")


def _scalar(annotation: nodes.Expression, symbols: SymbolTable, scope: ScopeId) -> bool:
    """Whether a value annotated with ``annotation`` holds scalars only: a scalar class,
    a literal, a container of scalars, a union of them with ``None``, or one of them
    ``Annotated`` with metadata. Anything unknown may hold a structure."""

    if isinstance(annotation, nodes.Constant):
        return annotation.value is None or annotation.value is Ellipsis
    if isinstance(annotation, nodes.BinaryOp):
        return annotation.operator == "bit_or" and all(
            _scalar(side, symbols, scope) for side in (annotation.left, annotation.right)
        )
    if isinstance(annotation, nodes.Subscript):
        origin = symbols.resolve_expression(scope, annotation.value)
        key = annotation.key
        arguments = key.elements if isinstance(key, nodes.Tuple) else (key,)
        if origin in _LITERAL:
            return True
        if origin in _ANNOTATED:
            return _scalar(arguments[0], symbols, scope)
        return (origin in _UNIONS or origin in _CONTAINERS) and all(
            _scalar(argument, symbols, scope) for argument in arguments
        )
    return symbols.resolve_expression(scope, annotation) in _SCALARS


def propagate_taint(
    name: str,
    function: FunctionIR,
    cfg: CFG,
    models: ModelTable,
    graph: CallGraph,
    summaries: SummaryTable,
    parameters: Mapping[int, Source] | None = None,
    project: SummaryIndex | None = None,
    heap: HeapFacts | None = None,
    seeds: Mapping[HeapLocation, Taint] | None = None,
    module: str = "",
    clearing: Clearing | None = None,
    templates: TemplateCalls | None = None,
) -> TaintFacts:
    problem = _TaintProblem(
        name, function, models, graph, summaries, parameters, project, heap, seeds, module, clearing, templates
    )
    solution = solve(problem, cfg)
    taints: dict[Key, Taint] = {}
    flows: list[TaintFlow] = []
    for block in function.blocks:
        if solution.reached(block.id):
            state, found = problem.evaluate(block, solution.incoming(block.id))
            taints.update(state)
            flows.extend(found)
    return TaintFacts(taints, _merged(flows))


def _merged(flows: Iterable[TaintFlow]) -> tuple[TaintFlow, ...]:
    """One flow per source, sink, kinds and tainted value, however many arguments of the
    sink call it is passed as."""

    passed: dict[TaintFlow, frozenset[tuple[int | None, str | None]]] = {}
    for flow in flows:
        key = replace(flow, passed_as=frozenset())
        passed[key] = passed.get(key, frozenset()) | flow.passed_as
    return tuple(replace(flow, passed_as=ways) for flow, ways in passed.items())


class TaintAnalysis(FunctionAnalysis[TaintFacts]):
    """Shared taint result every detector consumes."""

    name: ClassVar[str] = "taint.flows"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset(
        {
            SSAAnalysis,
            CFGAnalysis,
            SecurityModelAnalysis,
            CallGraphAnalysis,
            SummaryAnalysis,
            ScopeAnalysis,
            SymbolAnalysis,
            ProjectSummaries,
            HeapAnalysis,
            RegisteredRoutes,
            EscapedTemplates,
            TemplateCallsAnalysis,
        }
    )

    @classmethod
    def compute(cls, ctx: AnalysisContext, function: nodes.Function) -> TaintFacts:
        graph = ctx.get(CallGraphAnalysis)
        models = ctx.get(SecurityModelAnalysis)
        scopes, symbols = ctx.get(ScopeAnalysis), ctx.get(SymbolAnalysis)
        project = ctx.get(ProjectSummaries)
        instances = factory_instances(ctx.module, scopes, symbols, ctx.get(SummaryAnalysis), project)
        routes = ctx.get(RegisteredRoutes)

        def sources_of(member: nodes.Function) -> Mapping[int, Source]:
            return parameter_sources(member, ctx.module, models, scopes, symbols, instances, routes, project)

        ssa = ctx.get(SSAAnalysis, function)
        heap = ctx.get(HeapAnalysis, function)
        sources = sources_of(function)
        # Only a method the framework calls, an entry point, starts with what its
        # siblings stored; a method the project calls gets its ``self`` from the caller.
        seeds = (
            self_seeds(function, ctx.module, ssa, heap, models, graph, ctx.get(SummaryAnalysis), sources_of)
            if sources
            else {}
        )
        return propagate_taint(
            graph.name_of(function),
            ssa,
            ctx.get(CFGAnalysis, function),
            models,
            graph,
            ctx.get(SummaryAnalysis),
            sources,
            ctx.get(ProjectSummaries),
            heap,
            seeds,
            ctx.module.name,
            models.clearing(ctx.get(EscapedTemplates)),
            ctx.get(TemplateCallsAnalysis),
        )


class EntryPointAnalysis(Analysis[tuple[ModuleFunction, ...]]):
    """The module's functions as the call graph names them, each with its span and the
    label of the entry point it is, decided as the taint engine decides which parameters
    are attacker-controlled. What a project plugin sees of a module, cached with it."""

    name: ClassVar[str] = "taint.entry_points"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset(
        {
            CallGraphAnalysis,
            SecurityModelAnalysis,
            ScopeAnalysis,
            SymbolAnalysis,
            SummaryAnalysis,
            ProjectSummaries,
            RegisteredRoutes,
        }
    )

    @classmethod
    def compute(cls, ctx: AnalysisContext) -> tuple[ModuleFunction, ...]:
        graph = ctx.get(CallGraphAnalysis)
        models = ctx.get(SecurityModelAnalysis)
        scopes, symbols = ctx.get(ScopeAnalysis), ctx.get(SymbolAnalysis)
        instances = factory_instances(ctx.module, scopes, symbols, ctx.get(SummaryAnalysis), ctx.get(ProjectSummaries))
        routes = ctx.get(RegisteredRoutes)
        project = ctx.get(ProjectSummaries)
        functions: list[ModuleFunction] = []
        for name, function in graph.definitions.items():
            entry = function_entry_point(function, ctx.module, models, scopes, symbols, instances, routes, project)
            label = entry.label if entry is not None else None
            # A dotted name, a method's or a nested function's, is bound by no assignment.
            functions.append(ModuleFunction(name, function.span, label, tuple(_aliases(ctx.module, name))))
        return tuple(functions)


def self_seeds(
    function: nodes.Function,
    module: nodes.Module,
    ssa: FunctionIR,
    heap: HeapFacts,
    models: ModelTable,
    graph: CallGraph,
    summaries: SummaryTable,
    sources_of: Callable[[nodes.Function], Mapping[int, Source]],
) -> dict[HeapLocation, Taint]:
    """What the sibling methods of a method store into ``self`` from their own inputs:
    the attributes ``self`` starts with when the framework, not the project, calls the
    methods (``self.cmd = request.POST[...]`` in ``post``, read by ``get``)."""

    owner = next(
        (s for s in module.body if isinstance(s, nodes.Class) and any(m is function for m in s.body)),
        None,
    )
    if owner is None or not ssa.parameters:
        return {}
    seeds: dict[HeapLocation, Taint] = {}
    for sibling in owner.body:
        if not isinstance(sibling, nodes.Function) or sibling is function:
            continue
        try:
            summary = summaries.summary(graph.name_of(sibling))
        except KeyError:
            continue
        sources = sources_of(sibling)
        for mutation in summary.mutations:
            if mutation.parameter != 0:
                continue
            taint = Taint.none()
            for index in mutation.dependencies:
                source = sources.get(index)
                if source is not None:
                    taint = taint.join(Taint(source.kinds, frozenset({source})))
            for symbol in mutation.externals:
                external = models.source(symbol)
                if external is not None:
                    taint = taint.join(Taint(external.kinds, frozenset({external})))
            if not taint:
                continue
            for location in heap.locations(ssa.parameters[0], mutation.field):
                seeds[location] = seeds.get(location, Taint.none()).join(taint)
    return seeds
