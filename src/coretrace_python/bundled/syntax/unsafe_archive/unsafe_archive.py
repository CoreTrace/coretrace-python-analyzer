"""Archive extraction without member checks: a crafted archive with ``../`` members,
absolute paths or links writes outside the target directory. ``tarfile`` accepts a
``filter``.

``zipfile`` drops ``..`` components and absolute prefixes from member names and writes
a link member as a plain file, but follows a link the destination already holds: a
member ``link/x`` lands wherever ``link`` points. Its extraction is not reported when
the destination is a directory the function has just created, ``tempfile.mkdtemp()``
or a ``tempfile.TemporaryDirectory()`` given plain arguments only, or a new path below
one, and nothing may have made a link there before the extraction. Such a directory is
private to its owner, so only the program can: through a use of the directory, or of a
value derived from it, that ``_Flow.derived`` does not follow. It follows building
paths with plain values only, the operations of ``_FUNCTIONS`` and ``_METHODS``, which
make no link and keep the directory private, and ZIP extractions, which make no link
either. A value is plain when it is of a built-in type, items included: an operator, a
join, ``mkdtemp`` or an argument an operation hands the path to would otherwise run
code of the program with the path. Any other extraction is reported.
``shutil.unpack_archive`` is reported, since it may unpack a tar archive.

A parameter is plain when every call of its function passes a plain value. The calls of
a function nested in another are in this module; those of any other function may come
from elsewhere, so an extraction safe only if such parameters are plain is reported
``unless`` every call passes each of them a constant, which the engine checks once the
whole project is analysed (``Finding.unless``)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import ClassVar

from coretrace_python.abstract.strings import ModuleStringsAnalysis
from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import ConstantParameter, RuleDescription, Severity
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import CallGraph, CallGraphAnalysis
from coretrace_python.ir.defuse import DefUse, DefUseAnalysis, Use, may_reach, readers
from coretrace_python.ir.lowering import captured_names
from coretrace_python.ir.model import (
    BinaryOp,
    BuildSlice,
    BuildString,
    Call,
    Constant,
    ForNext,
    FunctionIR,
    GetAttr,
    GetItem,
    GetIter,
    Global,
    Instruction,
    MakeFunction,
    Phi,
    Terminator,
    UnaryOp,
    Value,
    WithEnter,
    WithExit,
)
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import CallReport, PluginContext, SymbolCallDetector
from coretrace_python.semantic.scopes import (
    BindingKind,
    ScopeAnalysis,
    ScopeId,
    ScopeKind,
    ScopeTable,
)
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import SourceSpan

_OPENERS = ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open", "zipfile.ZipFile", "zipfile.Path")
_EXTRACTORS = tuple(f"{opener}.{method}" for opener in _OPENERS for method in ("extractall", "extract"))
# The position of the destination among the arguments: ``extractall(path)``,
# ``extract(member, path)``; it is also the ``path`` keyword.
_ZIP_DESTINATIONS = {
    SymbolId(f"python.{opener}.{method}"): position
    for opener in ("zipfile.ZipFile", "zipfile.Path")
    for method, position in (("extractall", 0), ("extract", 1))
}
_ZIPFILE = SymbolId("python.zipfile.ZipFile")
_NAMELIST = SymbolId("python.zipfile.ZipFile.namelist")
_LEN = SymbolId("python.builtins.len")
_MKDTEMP = SymbolId("python.tempfile.mkdtemp")
_TEMPORARY_DIRECTORY = SymbolId("python.tempfile.TemporaryDirectory")
_JOINS = frozenset(SymbolId(f"python.{module}.join") for module in ("os.path", "posixpath", "ntpath"))
_PATH_CLASSES = frozenset(
    SymbolId(f"python.pathlib.{name}")
    for name in ("Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath")
)
_SAME_PATH = frozenset({SymbolId("python.os.fspath"), SymbolId("python.builtins.str")})
# Calls that build a path from their arguments. ``os.path.join``, to which pathlib
# defers from Python 3.12, appends each argument to the path so far: a ``str``
# subclass among them receives it in ``__radd__``.
_BUILDERS = _JOINS | _PATH_CLASSES | _SAME_PATH
_PURE_ATTRIBUTES = frozenset({"name", "parent", "joinpath"})


class _Kind(Enum):
    """What a value derived from the directory is."""

    PATH = auto()  # the directory, or a path that may be it
    BELOW = auto()  # a path that is not the directory itself
    FILE = auto()  # a file object open on a path there
    ARCHIVE = auto()  # a ``zipfile.ZipFile`` open on a path there


_PATHS = frozenset({_Kind.PATH, _Kind.BELOW})
# The search bits of the group and of others on a directory (``S_IXGRP | S_IXOTH``).
_SEARCH_BY_OTHERS = 0o011
# An argument of a call, by keyword and by position.
_Argument = tuple[str | None, int | None]


@dataclass(frozen=True)
class _Operation:
    """What an operation does with a path there, or with a file or an archive opened
    there, when it makes no link there and keeps the directory private. ``returns`` is
    the kind of its result, None for data that names nothing there; ``handed`` are the
    arguments it hands the path to, which must be plain; ``mode`` is the permissions
    it sets, which must keep the directory itself private; ``follows`` is the keyword
    that, false, makes it copy a link as a link."""

    returns: _Kind | None = None
    handed: tuple[_Argument, ...] = ()
    mode: _Argument | None = None
    follows: str | None = None


@dataclass(frozen=True)
class _Bound:
    """A method read from a value of kind ``receiver``, not called yet."""

    operation: _Operation
    receiver: _Kind


_DATA = _Operation()
# Functions, with the position of the path among their arguments and what they do.
_FUNCTIONS: Mapping[SymbolId, tuple[int, _Operation]] = {
    # ``open`` creates, writes or reads a regular file, and hands the path to ``opener``.
    **{
        SymbolId(f"python.{name}"): (0, _Operation(_Kind.FILE, handed=(("opener", 7),)))
        for name in ("builtins.open", "io.open")
    },
    _ZIPFILE: (0, _Operation(_Kind.ARCHIVE)),
    # They create a directory, or test what is there.
    **{
        SymbolId(f"python.{name}"): (0, _DATA)
        for name in ("os.makedirs", "os.mkdir", "os.path.exists", "os.path.isdir", "os.path.isfile")
    },
    # It sets the given permissions.
    SymbolId("python.os.chmod"): (0, _Operation(mode=("mode", 1))),
    # It copies the content of ``src`` and its permissions to a regular file at the path,
    # or below it when it is a directory, appending ``os.path.basename(src)`` to it.
    SymbolId("python.shutil.copy"): (1, _Operation(handed=(("src", 0),), follows="follow_symlinks")),
}
# Methods of a pathlib path that create a directory or a regular file there, write or
# read one, or test what is there; ``open`` returns a file object.
_PATH_METHODS: Mapping[str, _Operation] = {
    **dict.fromkeys(
        ("mkdir", "touch", "write_bytes", "write_text", "read_bytes", "read_text", "exists", "is_dir", "is_file"),
        _DATA,
    ),
    "open": _Operation(_Kind.FILE),
}
# Methods of a value of each kind, and what they do. Those of a file read, write or
# close the regular file ``open`` opened, which is never a directory; ``fileno``
# numbers that file. Those of an archive read it or extract it, which makes no link.
# None hands its object or a path there to the code of its arguments.
_METHODS: Mapping[_Kind, Mapping[str, _Operation]] = {
    _Kind.PATH: _PATH_METHODS,
    _Kind.BELOW: _PATH_METHODS,
    _Kind.FILE: dict.fromkeys(
        ("read", "readline", "readlines", "write", "writelines", "flush", "seek", "tell", "close", "fileno"), _DATA
    ),
    _Kind.ARCHIVE: dict.fromkeys(("namelist", "infolist", "getinfo", "read", "testzip", "extractall", "close"), _DATA),
}


class _Role(Enum):
    """What a value derived from a ``zipfile.ZipFile`` is, for ``_Flow.names_read``."""

    ARCHIVE = auto()  # the archive
    MEMBERS = auto()  # the list of its member objects, ``infolist()``
    ITERATOR = auto()  # an iterator over that list
    MEMBER = auto()  # one of its member objects, a ``ZipInfo``


@dataclass(frozen=True)
class _Consulting:
    """A method read from a value of the archive, not called yet, whose result has the
    role ``returns``, or is data."""

    returns: _Role | None


# Methods of an archive that write no member, with the role of what they return:
# ``namelist`` returns a new list of the names.
_ARCHIVE_CONSULTED: Mapping[str, _Role | None] = {
    **dict.fromkeys(("namelist", "read", "testzip", "extract", "extractall", "close")),
    "infolist": _Role.MEMBERS,
    "getinfo": _Role.MEMBER,
}
# The attributes of a ``ZipInfo``: values of built-in, immutable types.
_MEMBER_DATA = frozenset(
    {
        "filename",
        "orig_filename",
        "date_time",
        "compress_type",
        "comment",
        "extra",
        "create_system",
        "create_version",
        "extract_version",
        "reserved",
        "flag_bits",
        "volume",
        "internal_attr",
        "external_attr",
        "header_offset",
        "CRC",
        "compress_size",
        "file_size",
    }
)
# Methods of an archive that read a member object they are given and change nothing.
_MEMBER_READERS = frozenset(SymbolId(f"python.zipfile.ZipFile.{name}") for name in ("read", "extract"))


class UnsafeArchivePlugin(SymbolCallDetector):
    name: ClassVar[str] = "unsafe-archive-extraction"
    rules: ClassVar[Mapping[str, RuleDescription]] = {
        "unsafe-archive-extraction": RuleDescription(
            "Unsafe archive extraction",
            "A tarfile extraction without a member filter, shutil.unpack_archive, or a zipfile extraction into a directory that may hold links: a member can be written outside the destination.",
        ),
    }
    rule_id: ClassVar[str] = "unsafe-archive-extraction"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset(
        {SSAAnalysis, CallGraphAnalysis, DefUseAnalysis, ModuleStringsAnalysis, ScopeAnalysis}
    )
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

    def accepts_in(self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId) -> bool:
        position = _ZIP_DESTINATIONS.get(symbol)
        if position is None:
            return True
        module = _Module(ctx, ctx.get(CallGraphAnalysis), ctx.get(ScopeAnalysis), ctx.get(ModuleStringsAnalysis))
        flow = module.flow(module.graph.name_of(function))
        root = flow.fresh_root(_destination(call, position))
        return root is None or flow.reached_before(call, root)

    def unless(
        self, ctx: PluginContext, function: nodes.Function, call: Call, symbol: SymbolId
    ) -> tuple[ConstantParameter, ...]:
        """The parameters whose calls this module cannot see and which the extraction is
        safe only if they are plain: judged again assuming they are, the call is left out."""

        position = _ZIP_DESTINATIONS.get(symbol)
        if position is None:
            return ()
        assumed: dict[ConstantParameter, None] = {}
        module = _Module(
            ctx, ctx.get(CallGraphAnalysis), ctx.get(ScopeAnalysis), ctx.get(ModuleStringsAnalysis), assumed=assumed
        )
        flow = module.flow(module.graph.name_of(function))
        root = flow.fresh_root(_destination(call, position))
        if root is None or flow.reached_before(call, root):
            return ()
        return tuple(assumed)

    def describe(
        self, ctx: PluginContext, call: Call, symbol: SymbolId, defs: Mapping[Value, Instruction]
    ) -> CallReport:
        template = self.zip_message if symbol in _ZIP_DESTINATIONS else self.message_template
        return CallReport(template.format(symbol=symbol), self.confidence)


def _destination(call: Call, position: int) -> Value | None:
    for name, value in call.keywords:
        if name == "path":
            return value
    return call.arguments[position] if len(call.arguments) > position else None


def _operands(call: Call) -> tuple[Value, ...]:
    return (*call.arguments, *call.starred, *(value for _, value in call.keywords))


def _arguments(call: Call, argument: _Argument) -> tuple[Value, ...]:
    """The values ``call`` may pass as ``argument``: at its position, by its keyword, or
    in a ``**mapping``."""

    keyword, position = argument
    at = call.arguments[position : position + 1] if position is not None else ()
    return (*at, *(value for name, value in call.keywords if name is None or name == keyword))


def _result(call: Call, operation: _Operation) -> tuple[tuple[Value, _Kind | _Bound], ...]:
    return () if operation.returns is None else ((call.result, operation.returns),)


def _specified(build: BuildString, value: Value) -> tuple[Value, ...]:
    """The parts of ``build`` whose format specification holds ``value``, directly or
    within a nested one."""

    specified: list[Value] = []
    for index, part in enumerate(build.parts):
        spec_of = build.spec_of[index] if part == value and build.spec_of else None
        while spec_of is not None:
            specified.append(build.parts[spec_of])
            spec_of = build.spec_of[spec_of]
    return tuple(specified)


def _relative(definition: Instruction | None) -> bool:
    """Whether ``definition`` is a constant path below the directory it is joined to:
    neither absolute, which replaces it, nor going up with ``..``."""

    if not isinstance(definition, Constant) or not isinstance(definition.value, str):
        return False
    part = definition.value
    if part.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", part):
        return False
    return ".." not in re.split(r"[/\\]", part)


def _descends(definition: Instruction | None) -> bool:
    """Whether ``definition`` is a constant relative path that names something below the
    directory it is joined to, not the directory itself."""

    if not isinstance(definition, Constant) or not _relative(definition):
        return False
    return any(part not in ("", ".") for part in re.split(r"[/\\]", str(definition.value)))


@dataclass
class _Module:
    """The functions of the module being checked, from the analyses the rule requires,
    each with its flow, built when first needed."""

    ctx: PluginContext
    graph: CallGraph
    scopes: ScopeTable
    strings: Mapping[str, str]
    flows: dict[str, _Flow] = field(default_factory=dict)
    # The parameters whose plainness is being decided, which recursion meets again.
    deciding: set[tuple[str, int]] = field(default_factory=set)
    # When given, the parameters whose calls are not all in this module count as plain,
    # and are gathered here, in the order they are met.
    assumed: dict[ConstantParameter, None] | None = None

    def flow(self, name: str) -> _Flow:
        found = self.flows.get(name)
        if found is None:
            function = self.graph.definitions[name]
            ssa = self.ctx.get(SSAAnalysis, function)
            found = self.flows[name] = _Flow(
                ssa,
                self.ctx.get(DefUseAnalysis, function),
                {i.result: i for block in ssa.blocks for i in block.instructions if i.result is not None},
                self.graph.symbols(name),
                self.strings,
                self,
                name,
            )
        return found

    def parameter_plain(self, name: str, index: int) -> bool:
        """Whether every call of the function ``name`` passes a plain value as its
        parameter ``index``. A parameter already being decided counts as plain:
        recursion passes on only the values the other calls bring. With ``assumed``
        given, so does a parameter whose calls this module cannot see, gathered there."""

        key = (name, index)
        if key in self.deciding:
            return True
        function = self.graph.definitions[name]
        if index >= len(function.parameters):
            return False
        calls = self.calls(function)
        if calls is None:
            if self.assumed is None or function.parameters[index].kind not in ("positional", "keyword"):
                return False
            self.assumed[ConstantParameter(function.span, index)] = None
            return True
        self.deciding.add(key)
        try:
            return all(flow.passes_plain(call, function.parameters, index) for flow, call in calls)
        finally:
            self.deciding.discard(key)

    def calls(self, function: nodes.Function) -> list[tuple[_Flow, Call]] | None:
        """Every call of ``function``, or None when some call may not be in this module.
        Only a function defined with ``def`` in another function, bound to its name
        there and not decorated, which the IR does not apply, has its calls known, as
        long as neither that function nor a closure that captures its name hands it on."""

        if function.decorators:
            return None
        scope = self.scopes.scope_for(function)
        parent = None if scope.parent is None else self.scopes.scope(scope.parent)
        if parent is None or parent.kind is not ScopeKind.FUNCTION:
            return None
        binding = parent.bindings.get(function.name)
        enclosing = self.by_scope().get(parent.id)
        if binding is None or binding.kind is not BindingKind.FUNCTION or enclosing is None:
            return None
        made = tuple(
            i.result
            for i in self.flow(enclosing).instructions()
            if isinstance(i, MakeFunction) and i.location == function.span
        )
        return self.calls_through(enclosing, made, function.name) if made else None

    def calls_through(self, holder: str, held: tuple[Value, ...], target: str) -> list[tuple[_Flow, Call]] | None:
        """The calls the function ``holder`` makes through ``held``, values of the
        function named ``target``, and those the closures it defines make through that
        name, followed into their own closures; None when one of them may hand it on.
        Closures are found by the names they capture, since a closure defined before
        the function captures its name before the IR gives it a value."""

        flow = self.flow(holder)
        found: list[tuple[_Flow, Call]] = []
        for value in held:
            calls = flow.direct_calls(value, target)
            if calls is None:
                return None
            found += [(flow, call) for call in calls]
        for made in flow.instructions():
            if not isinstance(made, MakeFunction):
                continue
            closure = self.by_span().get(made.location)
            if closure is None:
                return None
            node = self.graph.definitions[closure]
            names = captured_names(node, self.scopes)
            if target in names:
                parameter = self.flow(closure).function.parameters[len(node.parameters) + names.index(target)]
                inner = self.calls_through(closure, (parameter,), target)
                if inner is None:
                    return None
                found += inner
        return found

    def captures_as(self, made: MakeFunction, value: Value, target: str) -> bool:
        """Whether every capture of ``value`` by the closure ``made`` is under ``target``."""

        closure = self.by_span().get(made.location)
        if closure is None:
            return False
        names = captured_names(self.graph.definitions[closure], self.scopes)
        return all(names[k] == target for k, captured in enumerate(made.captured) if captured == value)

    def by_scope(self) -> Mapping[ScopeId, str]:
        return {self.scopes.scope_for(f).id: name for name, f in self.graph.definitions.items()}

    def by_span(self) -> Mapping[SourceSpan, str]:
        return {f.span: name for name, f in self.graph.definitions.items()}


@dataclass(frozen=True)
class _Flow:
    """The values of one function and where they are read."""

    function: FunctionIR
    uses: DefUse
    defs: Mapping[Value, Instruction]
    symbols: Mapping[Value, SymbolId]
    strings: Mapping[str, str]
    module: _Module
    name: str

    def fresh_root(self, value: Value | None) -> Value | None:
        """The value of the directory just created that ``value`` is, or lies below
        through constant relative components: ``tempfile.mkdtemp()``, or the
        ``tempfile.TemporaryDirectory()`` whose name ``value`` is, given plain
        arguments only, since they build the new path from them. None for anything
        else, such as no destination, which is the working directory."""

        definition = self.defs.get(value) if value is not None else None
        if isinstance(definition, Call):
            callee = self.symbols.get(definition.callee)
            if callee == _MKDTEMP:
                return value if self.plain_operands(definition) else None
            if definition.keywords or definition.starred:
                return None
            method = self.defs.get(definition.callee)
            if isinstance(method, GetAttr) and method.attribute == "joinpath":
                base, below = method.object, definition.arguments
            elif definition.arguments and (callee in _JOINS or callee in _PATH_CLASSES):
                base, below = definition.arguments[0], definition.arguments[1:]
            elif len(definition.arguments) == 1 and callee in _SAME_PATH:
                base, below = definition.arguments[0], ()
            else:
                return None
            return self.fresh_root(base) if all(_relative(self.defs.get(part)) for part in below) else None
        if isinstance(definition, BinaryOp) and definition.operator == "div" and _relative(self.defs.get(definition.right)):
            return self.fresh_root(definition.left)
        if isinstance(definition, WithEnter) and self.created(definition.context):
            return definition.context
        if isinstance(definition, GetAttr) and definition.attribute == "name" and self.created(definition.object):
            return definition.object
        return None

    def created(self, value: Value) -> bool:
        definition = self.defs.get(value)
        return (
            isinstance(definition, Call)
            and self.symbols.get(definition.callee) == _TEMPORARY_DIRECTORY
            and self.plain_operands(definition)
        )

    def reached_before(self, call: Call, root: Value) -> bool:
        """Whether anything may reach the directory ``root`` names before ``call``
        extracts into it: a use of ``root``, or of a value derived from it, that may
        run before ``call`` on the same directory and that ``derived`` does not follow.
        A call that receives one, a closure that captures it, a store or anything else
        counts, since it may create a link there."""

        at = self.uses.definition(call.result)
        assert at.block is not None, "a call is an instruction of a block"
        end = Use(at.block, at.index)
        created = self.uses.definition(root)
        pending: list[tuple[Value, _Kind | _Bound]] = [(root, _Kind.PATH)]
        seen = set(pending)
        while pending:
            value, kind = pending.pop()
            for use, reader in readers(self.function, self.uses, value):
                if reader is call:
                    continue
                derived = self.derived(reader, value, kind)
                if derived is None:
                    if may_reach(self.function, use, end, avoiding=created):
                        return True
                    continue
                for item in derived:
                    if item not in seen:
                        seen.add(item)
                        pending.append(item)
        return False

    def derived(
        self, reader: Instruction | Terminator, value: Value, kind: _Kind | _Bound
    ) -> tuple[tuple[Value, _Kind | _Bound], ...] | None:
        """What ``reader`` derives from ``value``, of kind ``kind``, that may still name
        the directory, each with its kind; None when ``reader`` may reach the directory
        itself. A path may be built on, extracted into, and handed to the functions of
        ``_FUNCTIONS``; a path, a file or an archive may have its methods of
        ``_METHODS`` read, then called; a file or an archive may be entered and exited,
        and a file read line by line, since ``__enter__`` and ``__iter__`` return it."""

        if isinstance(reader, Phi):
            return ((reader.result, kind),)
        if isinstance(kind, _Bound):
            if isinstance(reader, Call) and reader.callee == value and self.allows(kind.operation, reader, kind.receiver):
                return _result(reader, kind.operation)
            return None
        if isinstance(reader, GetAttr):
            operation = _METHODS[kind].get(reader.attribute)
            if operation is not None:
                return ((reader.result, _Bound(operation, kind)),)
        if kind in _PATHS:
            return self.from_path(reader, value, kind)
        if isinstance(reader, WithEnter) or (kind is _Kind.FILE and isinstance(reader, GetIter)):
            return ((reader.result, kind),)
        if isinstance(reader, WithExit) or (kind is _Kind.FILE and isinstance(reader, ForNext)):
            return ()
        return None

    def from_path(
        self, reader: Instruction | Terminator, value: Value, kind: _Kind
    ) -> tuple[tuple[Value, _Kind | _Bound], ...] | None:
        built = self.built(reader, value, kind)
        if built is not None:
            return (built,)
        if isinstance(reader, Call):
            if self.extracts_zip_into(reader, value):
                # ``extract`` returns the path it wrote: below the directory, or itself.
                return ((reader.result, _Kind.PATH),)
            symbol = self.symbols.get(reader.callee)
            entry = None if symbol is None else _FUNCTIONS.get(symbol)
            if (
                entry is not None
                and reader.arguments[entry[0] : entry[0] + 1] == (value,)
                and self.allows(entry[1], reader, kind)
            ):
                return _result(reader, entry[1])
        return None

    def allows(self, operation: _Operation, call: Call, kind: _Kind) -> bool:
        """Whether ``call`` runs ``operation`` on a value of kind ``kind`` handing the
        path to no code of the program, making no link and keeping the directory
        private. Below a directory private to its owner, no other user reaches anything,
        whatever its permissions. The directory itself stays private when its mode lets
        neither the group nor others search it: without that bit they make nothing
        there and reach nothing below, whether they may read or write it. With it, they
        reach the directories below, which the extraction creates under the process
        umask, unknown here: group or world writable under ``0o002`` or ``0``."""

        if call.starred:  # after ``*args``, which argument is which is unknown
            return False
        if not all(self.plain(value) for argument in operation.handed for value in _arguments(call, argument)):
            return False
        if operation.follows is not None and not all(
            self.constant(value) is True for value in _arguments(call, (operation.follows, None))
        ):
            return False
        if operation.mode is None or kind is _Kind.BELOW:
            return True
        modes = _arguments(call, operation.mode)
        return bool(modes) and all(
            type(mode := self.constant(value)) is int and mode & _SEARCH_BY_OTHERS == 0 for value in modes
        )

    def built(self, reader: Instruction | Terminator, value: Value, kind: _Kind) -> tuple[Value, _Kind] | None:
        """The path ``reader`` builds from ``value``, handing it to no code of the
        program, with its kind, or None. A join, ``+`` and ``/`` hand ``value`` to the
        methods of their other operands (``__radd__``, ``__rtruediv__``,
        ``__truediv__``), an f-string to ``__format__`` of the parts it is the
        specification of: they build a path only when those are plain. A ``with``
        statement and reading a path's ``name`` or ``parent`` run only code of
        ``value``'s own type. A path whose last part is a constant naming something
        below is not the directory itself, whose name is random."""

        last: Value | None = None
        if isinstance(reader, Call):
            method = self.defs.get(reader.callee)
            joinpath = reader.callee == value and isinstance(method, GetAttr) and method.attribute == "joinpath"
            if not joinpath and (value not in reader.arguments or self.symbols.get(reader.callee) not in _BUILDERS):
                return None
            operands = _operands(reader)
            if reader.arguments and not reader.starred and not reader.keywords:
                last = reader.arguments[-1]
        elif isinstance(reader, BinaryOp) and reader.operator in ("div", "add"):
            operands = (reader.left, reader.right)
            last = reader.right if reader.operator == "div" else None
        elif isinstance(reader, BuildString):
            operands = _specified(reader, value)
        elif isinstance(reader, WithEnter) or (
            isinstance(reader, GetAttr) and reader.attribute in _PURE_ATTRIBUTES
        ):
            joinpath = isinstance(reader, GetAttr) and reader.attribute == "joinpath"
            return (reader.result, kind if joinpath else _Kind.PATH)
        else:
            return None
        if not all(v == value or self.plain(v) for v in operands):
            return None
        if last == value:
            return (reader.result, kind)
        below = last is not None and _descends(self.defs.get(last))
        return (reader.result, _Kind.BELOW if below else _Kind.PATH)

    def extracts_zip_into(self, reader: Call, value: Value) -> bool:
        symbol = self.symbols.get(reader.callee)
        position = None if symbol is None else _ZIP_DESTINATIONS.get(symbol)
        return position is not None and _destination(reader, position) == value

    def instructions(self) -> tuple[Instruction, ...]:
        return tuple(i for block in self.function.blocks for i in block.instructions)

    def direct_calls(self, value: Value, target: str) -> list[Call] | None:
        """The calls of ``value``, a function, through phis; None when the function reads
        it otherwise, as an argument, a return or a store, which may hand it on. A
        closure may capture it under the name ``target``, as its calls are followed."""

        calls: list[Call] = []
        pending, seen = [value], {value}
        while pending:
            current = pending.pop()
            for _, reader in readers(self.function, self.uses, current):
                if isinstance(reader, Phi):
                    if reader.result not in seen:
                        seen.add(reader.result)
                        pending.append(reader.result)
                elif isinstance(reader, Call) and reader.callee == current and current not in _operands(reader):
                    calls.append(reader)
                elif not (isinstance(reader, MakeFunction) and self.module.captures_as(reader, current, target)):
                    return None
        return calls

    def passes_plain(self, call: Call, parameters: tuple[nodes.Parameter, ...], index: int) -> bool:
        """Whether ``call`` passes a plain value as the parameter ``index`` of
        ``parameters``: by position, by keyword, or as its default when it is a
        constant. Unpacked arguments may hold anything."""

        parameter = parameters[index]
        if call.starred or any(name is None for name, _ in call.keywords):
            return False
        if parameter.kind in ("var_positional", "var_keyword"):
            return False
        passed = [value for name, value in call.keywords if name == parameter.name]
        if parameter.kind == "positional" and index < len(call.arguments):
            passed.append(call.arguments[index])
        if passed:
            return all(self.plain(value) for value in passed)
        return isinstance(parameter.default, nodes.Constant)

    def constant(self, value: Value) -> object:
        """The value of the constant ``value`` is, or ``self`` when it is none."""

        definition = self.defs.get(value)
        return definition.value if isinstance(definition, Constant) else self

    def plain_operands(self, call: Call) -> bool:
        return all(self.plain(value) for value in _operands(call))

    def plain(self, value: Value) -> bool:
        """Whether ``value`` is of a built-in type, items included, so that handing it a
        path runs no code of the program: a constant, a module-level name bound once to
        a string, an f-string, an operation on plain values, the names of an archive
        that ``names_read`` keeps as ``zipfile`` decoded them, as long as nothing but
        subscripts reads that new list, which could add other items, or a parameter
        every call passes a plain value to, as ``_Module.parameter_plain`` decides."""

        definition = self.defs.get(value)
        if definition is None and value in self.function.parameters:
            return self.module.parameter_plain(self.name, self.function.parameters.index(value))
        if isinstance(definition, Constant | BuildString):
            return True
        if isinstance(definition, Global):
            return definition.name in self.strings
        if isinstance(definition, UnaryOp):
            return self.plain(definition.operand)
        if isinstance(definition, BinaryOp):
            return self.plain(definition.left) and self.plain(definition.right)
        if isinstance(definition, GetItem):
            return self.plain(definition.object) and self.plain(definition.key)
        if isinstance(definition, BuildSlice):
            return all(part is None or self.plain(part) for part in (definition.lower, definition.upper, definition.step))
        if isinstance(definition, Call) and self.symbols.get(definition.callee) == _NAMELIST:
            method = self.defs.get(definition.callee)
            return (
                isinstance(method, GetAttr)
                and self.names_read(method.object)
                and all(
                    isinstance(reader, GetItem) and reader.object == value
                    for _, reader in readers(self.function, self.uses, value)
                )
            )
        return False

    def names_read(self, archive: Value) -> bool:
        """Whether ``archive``, a ``zipfile.ZipFile`` entered by a ``with`` statement or
        not, lists only the names it decoded from the file: the program writes no member
        to it and only consults its member objects, whose ``filename`` it could set
        otherwise. ``consulted`` follows what it does with them."""

        definition = self.defs.get(archive)
        if isinstance(definition, WithEnter):
            archive = definition.context
            definition = self.defs.get(archive)
        if not isinstance(definition, Call) or self.symbols.get(definition.callee) != _ZIPFILE:
            return False
        pending: list[tuple[Value, _Role | _Consulting]] = [(archive, _Role.ARCHIVE)]
        for value, role in pending:
            for _, reader in readers(self.function, self.uses, value):
                consulted = self.consulted(reader, value, role)
                if consulted is None:
                    return False
                pending.extend(item for item in consulted if item not in pending)
        return True

    def consulted(
        self, reader: Instruction | Terminator, value: Value, role: _Role | _Consulting
    ) -> tuple[tuple[Value, _Role | _Consulting], ...] | None:
        """What ``reader`` derives from ``value``, of role ``role``, when it only
        consults the archive, or None. The archive may be entered and exited and its
        methods of ``_ARCHIVE_CONSULTED`` called; its list of members indexed, iterated
        and counted; a member's attributes read, ``is_dir`` asked and the member handed
        to the archive's ``read`` and ``extract``."""

        if isinstance(reader, Phi):
            return ((reader.result, role),)
        if isinstance(role, _Consulting):
            if not isinstance(reader, Call) or reader.callee != value:
                return None
            return () if role.returns is None else ((reader.result, role.returns),)
        if role is _Role.ARCHIVE:
            if isinstance(reader, WithEnter):
                return ((reader.result, role),)
            if isinstance(reader, WithExit):
                return ()
            if isinstance(reader, GetAttr) and reader.attribute in _ARCHIVE_CONSULTED:
                return ((reader.result, _Consulting(_ARCHIVE_CONSULTED[reader.attribute])),)
            return None
        if role is _Role.MEMBERS:
            if isinstance(reader, GetItem) and reader.object == value:
                return ((reader.result, _Role.MEMBER),)
            if isinstance(reader, GetIter):
                return ((reader.result, _Role.ITERATOR),)
            if isinstance(reader, Call) and self.symbols.get(reader.callee) == _LEN and reader.arguments == (value,):
                return ()
            return None
        if role is _Role.ITERATOR:
            if isinstance(reader, ForNext) and reader.result is not None:
                return ((reader.result, _Role.MEMBER),)
            return None
        if isinstance(reader, GetAttr):
            if reader.attribute in _MEMBER_DATA:
                return ()
            return ((reader.result, _Consulting(None)),) if reader.attribute == "is_dir" else None
        if isinstance(reader, Call) and reader.callee != value and self.symbols.get(reader.callee) in _MEMBER_READERS:
            return ()
        return None
