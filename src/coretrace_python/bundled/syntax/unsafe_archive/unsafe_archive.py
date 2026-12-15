"""Archive extraction without member checks: a crafted archive with ``../`` members,
absolute paths or links writes outside the target directory. ``tarfile`` accepts a
``filter``.

``zipfile`` drops ``..`` components and absolute prefixes from member names and writes
a link member as a plain file, but follows a link the destination already holds: a
member ``link/x`` lands wherever ``link`` points. Its extraction is not reported when
the destination is a directory the function has just created, ``tempfile.mkdtemp()``
or a ``tempfile.TemporaryDirectory()`` given plain arguments only, or a new path below
one, and nothing may have reached that directory before the extraction: no use of it,
or of a value derived from it, other than building paths with plain values only,
creating directories and regular files there, reading, writing and closing a file or a
ZIP archive opened there, and extracting ZIP archives, which create no link. A value is plain when it is of a built-in type, items
included: an operator, a join, ``mkdtemp`` or ``open``'s ``opener`` hand the path to
the methods of the other values involved, which may make a link there. Any other
extraction is reported. ``shutil.unpack_archive`` is reported, since it may unpack a
tar archive."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum, auto
from typing import ClassVar

from coretrace_python.analysis import AnyAnalysis
from coretrace_python.findings import RuleDescription, Severity
from coretrace_python.hir import nodes
from coretrace_python.interprocedural import CallGraphAnalysis
from coretrace_python.ir.defuse import DefUse, DefUseAnalysis, Use, may_reach, readers
from coretrace_python.ir.model import (
    BinaryOp,
    BuildSlice,
    BuildString,
    Call,
    Constant,
    FunctionIR,
    GetAttr,
    GetItem,
    Instruction,
    Phi,
    Terminator,
    UnaryOp,
    Value,
    WithEnter,
    WithExit,
)
from coretrace_python.ir.ssa import SSAAnalysis
from coretrace_python.plugins import CallReport, PluginContext, SymbolCallDetector
from coretrace_python.semantic.symbols import SymbolId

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
# Methods of a ``zipfile.ZipFile`` that write no member and return no member object:
# ``namelist`` returns a new list of the names.
_NAMES_KEPT = frozenset({"namelist", "read", "testzip", "extract", "extractall", "close"})


class _Kind(Enum):
    """What a value derived from the directory is."""

    PATH = auto()  # the directory, or a path below it
    FILE = auto()  # a file object open on such a path
    ARCHIVE = auto()  # a ``zipfile.ZipFile`` open on such a path
    METHOD = auto()  # a method from ``_METHODS`` or ``_PATH_METHODS``
    OPEN = auto()  # the ``open`` method of a path


# Calls that open the path given as their first argument: what they return, and the
# argument, by keyword then position, they hand that path to: ``open``'s ``opener``.
_OPENS: Mapping[SymbolId, tuple[_Kind, tuple[str, int] | None]] = {
    SymbolId("python.builtins.open"): (_Kind.FILE, ("opener", 7)),
    SymbolId("python.io.open"): (_Kind.FILE, ("opener", 7)),
    _ZIPFILE: (_Kind.ARCHIVE, None),
}
# Functions that take a path first and create a directory there or test what is there:
# they make no link, return no path and hand the path to none of their other arguments.
_PATH_FUNCTIONS = frozenset(
    SymbolId(f"python.{name}")
    for name in ("os.makedirs", "os.mkdir", "os.path.exists", "os.path.isdir", "os.path.isfile")
)
# Methods of a pathlib path that do the same, or create, write or read a regular file
# there, and return data; ``open`` returns a file object.
_PATH_METHODS = frozenset(
    {"mkdir", "touch", "write_bytes", "write_text", "read_bytes", "read_text", "exists", "is_dir", "is_file"}
)
# Methods that read, write or close a file or an archive, or extract the archive,
# which creates no link: they return data, never their object or a path below it,
# and hand neither to the code of their arguments.
_METHODS: Mapping[_Kind, frozenset[str]] = {
    _Kind.FILE: frozenset(
        {"read", "readline", "readlines", "write", "writelines", "flush", "seek", "tell", "close"}
    ),
    _Kind.ARCHIVE: frozenset(
        {"namelist", "infolist", "getinfo", "read", "testzip", "extractall", "close"}
    ),
}


class UnsafeArchivePlugin(SymbolCallDetector):
    name: ClassVar[str] = "unsafe-archive-extraction"
    rules: ClassVar[Mapping[str, RuleDescription]] = {
        "unsafe-archive-extraction": RuleDescription(
            "Unsafe archive extraction",
            "A tarfile extraction without a member filter, shutil.unpack_archive, or a zipfile extraction into a directory that may hold links: a member can be written outside the destination.",
        ),
    }
    rule_id: ClassVar[str] = "unsafe-archive-extraction"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis, CallGraphAnalysis, DefUseAnalysis})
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
        ssa = ctx.get(SSAAnalysis, function)
        graph = ctx.get(CallGraphAnalysis)
        flow = _Flow(
            ssa,
            ctx.get(DefUseAnalysis, function),
            {i.result: i for block in ssa.blocks for i in block.instructions if i.result is not None},
            graph.symbols(graph.name_of(function)),
        )
        root = flow.fresh_root(_destination(call, position))
        return root is None or flow.reached_before(call, root)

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


@dataclass(frozen=True)
class _Flow:
    """The values of one function and where they are read."""

    function: FunctionIR
    uses: DefUse
    defs: Mapping[Value, Instruction]
    symbols: Mapping[Value, SymbolId]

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
        pending = [(root, _Kind.PATH)]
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
        self, reader: Instruction | Terminator, value: Value, kind: _Kind
    ) -> tuple[tuple[Value, _Kind], ...] | None:
        """What ``reader`` derives from ``value``, of kind ``kind``, that may still name
        the directory, each with its kind; None when ``reader`` may reach the directory
        itself. A path may be built on, opened, extracted into, and given to the
        functions and methods that create a directory or a regular file there, write or
        read one, or test what is there; a file or an archive opened there may be
        entered, closed and have its methods read; those methods may be called."""

        if isinstance(reader, Phi):
            return ((reader.result, kind),)
        if kind in (_Kind.METHOD, _Kind.OPEN):
            if not isinstance(reader, Call) or reader.callee != value:
                return None
            return ((reader.result, _Kind.FILE),) if kind is _Kind.OPEN else ()
        if kind is not _Kind.PATH:
            if isinstance(reader, WithEnter):
                return ((reader.result, kind),)
            if isinstance(reader, WithExit):
                return ()
            if isinstance(reader, GetAttr) and reader.attribute in _METHODS[kind]:
                return ((reader.result, _Kind.METHOD),)
            return None
        built = self.built(reader, value)
        if built is not None:
            return ((built, _Kind.PATH),)
        if isinstance(reader, GetAttr) and reader.attribute in _PATH_METHODS:
            return ((reader.result, _Kind.METHOD),)
        if isinstance(reader, GetAttr) and reader.attribute == "open":
            return ((reader.result, _Kind.OPEN),)
        if (
            isinstance(reader, Call)
            and not reader.starred
            and reader.arguments[:1] == (value,)
            and self.symbols.get(reader.callee) in _PATH_FUNCTIONS
        ):
            return ()
        if not isinstance(reader, Call):
            return None
        if self.extracts_zip_into(reader, value):
            # ``extract`` returns the path it wrote, below the directory.
            return ((reader.result, _Kind.PATH),)
        opened = self.opened(reader, value)
        return None if opened is None else ((reader.result, opened),)

    def opened(self, reader: Call, value: Value) -> _Kind | None:
        """What ``reader`` opens the path ``value`` as, a file or a ZIP archive, when it
        hands that path to no code of the program."""

        if reader.starred or reader.arguments[:1] != (value,):
            return None
        symbol = self.symbols.get(reader.callee)
        opening = None if symbol is None else _OPENS.get(symbol)
        if opening is None:
            return None
        kind, receiver = opening
        if receiver is not None:
            keyword, position = receiver
            handed = (
                *reader.arguments[position : position + 1],
                *(v for name, v in reader.keywords if name in (keyword, None)),
            )
            if not all(self.plain(v) for v in handed):
                return None
        return kind

    def built(self, reader: Instruction | Terminator, value: Value) -> Value | None:
        """The path ``reader`` builds from ``value``, handing it to no code of the
        program, or None. A join, ``+`` and ``/`` hand ``value`` to the methods of
        their other operands (``__radd__``, ``__rtruediv__``, ``__truediv__``), an
        f-string to ``__format__`` of the parts it is the specification of: they build
        a path only when those are plain. A ``with`` statement and reading a path's
        ``name`` or ``parent`` run only code of ``value``'s own type."""

        if isinstance(reader, Call):
            method = self.defs.get(reader.callee)
            joinpath = reader.callee == value and isinstance(method, GetAttr) and method.attribute == "joinpath"
            if not joinpath and (value not in reader.arguments or self.symbols.get(reader.callee) not in _BUILDERS):
                return None
            operands = _operands(reader)
        elif isinstance(reader, BinaryOp) and reader.operator in ("div", "add"):
            operands = (reader.left, reader.right)
        elif isinstance(reader, BuildString):
            operands = _specified(reader, value)
        elif isinstance(reader, WithEnter) or (
            isinstance(reader, GetAttr) and reader.attribute in _PURE_ATTRIBUTES
        ):
            return reader.result
        else:
            return None
        return reader.result if all(v == value or self.plain(v) for v in operands) else None

    def extracts_zip_into(self, reader: Call, value: Value) -> bool:
        symbol = self.symbols.get(reader.callee)
        position = None if symbol is None else _ZIP_DESTINATIONS.get(symbol)
        return position is not None and _destination(reader, position) == value

    def plain_operands(self, call: Call) -> bool:
        return all(self.plain(value) for value in _operands(call))

    def plain(self, value: Value) -> bool:
        """Whether ``value`` is of a built-in type, items included, so that handing it a
        path runs no code of the program: a constant, an f-string, an operation on
        plain values, or the names of an archive that ``names_read`` keeps as ``zipfile``
        decoded them, as long as nothing but subscripts reads that new list, which could
        add other items."""

        definition = self.defs.get(value)
        if isinstance(definition, Constant | BuildString):
            return True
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
        to it and reaches none of its member objects, whose name it could set, since it
        only calls the methods of ``_NAMES_KEPT`` on it."""

        definition = self.defs.get(archive)
        if isinstance(definition, WithEnter):
            archive = definition.context
            definition = self.defs.get(archive)
        if not isinstance(definition, Call) or self.symbols.get(definition.callee) != _ZIPFILE:
            return False
        opened = [archive]
        for value in opened:
            for _, reader in readers(self.function, self.uses, value):
                if isinstance(reader, WithEnter):
                    opened.append(reader.result)
                elif isinstance(reader, GetAttr) and reader.attribute in _NAMES_KEPT:
                    method = reader.result
                    if not all(
                        isinstance(call, Call) and call.callee == method
                        for _, call in readers(self.function, self.uses, method)
                    ):
                        return False
                elif not isinstance(reader, WithExit):
                    return False
        return True
