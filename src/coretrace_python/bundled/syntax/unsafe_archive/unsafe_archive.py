"""Archive extraction without member checks: a crafted archive with ``../`` members,
absolute paths or links writes outside the target directory. ``tarfile`` accepts a
``filter``.

``zipfile`` drops ``..`` components and absolute prefixes from member names and writes
a link member as a plain file, but follows a link the destination already holds: a
member ``link/x`` lands wherever ``link`` points. Its extraction is not reported when
the destination is a directory the function has just created, ``tempfile.mkdtemp()``
or a ``tempfile.TemporaryDirectory()`` given plain arguments only, or a new path below
one, and nothing may have reached that directory before the extraction: no use of it,
or of a path built from it, other than building paths with plain values only and
extracting ZIP archives, which create no link. A value is plain when it is of a
built-in type, items included: an operator, a join or ``mkdtemp`` hands the path to
the methods of their other operands, which may make a link there. Any other extraction
is reported. ``shutil.unpack_archive`` is reported, since it may unpack a tar
archive."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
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
        extracts into it: a use of ``root``, or of a path built from it, that may run
        before ``call`` on the same directory and that neither builds a path (whose
        uses count in turn) nor extracts a ZIP archive into it. A call that receives
        it, a closure that captures it, a store or anything else counts, since it may
        create a link there."""

        at = self.uses.definition(call.result)
        assert at.block is not None, "a call is an instruction of a block"
        end = Use(at.block, at.index)
        created = self.uses.definition(root)
        pending, seen = [root], {root}
        while pending:
            value = pending.pop()
            for use, reader in readers(self.function, self.uses, value):
                if reader is call:
                    continue
                derived = self.built(reader, value)
                if derived is None and isinstance(reader, Call) and self.extracts_zip_into(reader, value):
                    # ``extract`` returns the path it wrote, below the directory.
                    derived = reader.result
                if derived is None:
                    if may_reach(self.function, use, end, avoiding=created):
                        return True
                elif derived not in seen:
                    seen.add(derived)
                    pending.append(derived)
        return False

    def built(self, reader: Instruction | Terminator, value: Value) -> Value | None:
        """The path ``reader`` builds from ``value``, handing it to no code of the
        program, or None. A join, ``+`` and ``/`` hand ``value`` to the methods of
        their other operands (``__radd__``, ``__rtruediv__``, ``__truediv__``), an
        f-string to ``__format__`` of the parts it is the specification of: they build
        a path only when those are plain. A phi, a ``with`` statement and reading a
        path's ``name`` or ``parent`` run only code of ``value``'s own type."""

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
        elif isinstance(reader, Phi | WithEnter) or (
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
