"""Dependency resolution (architecture §26).

Requirements declared in ``requirements.txt``, ``pyproject.toml`` (PEP 621 and Poetry)
and pinned in ``poetry.lock`` or ``uv.lock`` become a ``DependencyGraph``; a lock file
also tells which other packages require each package. Versions are
compared with a small PEP 440 subset (``==``, ``!=``, ``<``, ``<=``, ``>``, ``>=``,
``~=`` and Poetry's ``^`` and ``~``), enough to decide whether a requirement may allow a
version an advisory marks as vulnerable. Nothing is downloaded.
"""

from __future__ import annotations

import math
import re
import tomllib
from bisect import bisect_left, insort
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
from operator import itemgetter
from pathlib import PurePath, PurePosixPath
from types import MappingProxyType
from typing import Any, ClassVar, NamedTuple, TypeVar
from urllib.parse import unquote

from coretrace_python.analysis import Analysis, AnalysisContext
from coretrace_python.findings import Severity
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import Location, SourceFile, SourceId, SourceSpan, lines_of
from coretrace_python.source.positions import Pointer, TomlPositions, file_location

# A name, its extras and its versions, in parentheses or not.
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*\(?(.*?)\)?$", re.DOTALL)
# What a line of a requirements file installs without naming a package first: a URL, or the
# path of a directory or of an archive.
_LOCATION = re.compile(r"\s*([A-Za-z][A-Za-z0-9+.-]*:|[^\s@#=<>!~;,(]*[/\\]|[^\s@]+\.(whl|zip|tar\.\w+|tgz)(\s|$))")
# The file name of a wheel: a name, a version, a build number or not, and three tags.
_WHEEL = re.compile(r"([^-]+)-([^-]+)(-\d[^-]*)?(-[^-]+){3}\.whl")
_EDITABLE = re.compile(r"(?:^|\s)(?:-e|--editable)[\s=]*(\S+)")
_COMMENT = re.compile(r"(^|\s)#.*")
_CLAUSE = re.compile(r"^(===|==|!=|<=|>=|~=|<|>|\^|~)\s*([vV]?[0-9][0-9A-Za-z.*+!_-]*)$")
_CREDENTIALS = re.compile(r"(?<=://)[^/\s]*@")
_NAME = re.compile(r"[a-z\d]([a-z\d._-]*[a-z\d])?", re.ASCII | re.IGNORECASE)
# A version as PEP 440 defines it (appendix B): Poetry and uv read no other in a lock file.
_PEP_440 = re.compile(
    r"\s*v?(\d+!)?\d+(\.\d+)*([-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?\d*)?"
    r"(-\d+|[-_.]?(post|rev|r)[-_.]?\d*)?([-_.]?dev[-_.]?\d*)?(\+[a-z\d]+([-_.][a-z\d]+)*)?\s*",
    re.ASCII | re.IGNORECASE,
)
# What follows a name in a requirement (PEP 508): a URL, or such clauses, whose versions the
# tools have not always checked.
_COMPARED = r"([=!<>~]=|[<>]|===)\s*[^\s,=!<>~][^\s,]*"
_PEP_508 = re.compile(rf"(@.*|{_COMPARED}(,{_COMPARED})*)?")
# The number a part of a version starts with: its first 640 digits, which Python converts
# whatever limit it is given, are enough to order it among the versions a package has.
_NUMBER = re.compile(r"0*(\d{1,640})")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True, order=True)
class Version:
    # Compared first: any version of an epoch comes after those of the one before.
    epoch: int = field(default=0, kw_only=True)
    parts: tuple[int, ...]

    @classmethod
    def parse(cls, text: str) -> Version:
        parts: list[int] = []
        epoch, _, release = text.strip().lstrip("vV").rpartition("!")
        number = _NUMBER.match(epoch)
        for piece in release.split("."):
            digits = _NUMBER.match(piece)
            if digits is None:
                break
            parts.append(int(digits.group(1)))
            if digits.end() != len(piece):
                break
        return cls(tuple(parts) or (0,), epoch=int(number.group(1)) if number else 0)

    def __str__(self) -> str:
        return f"{self.epoch}!" * bool(self.epoch) + ".".join(map(str, self.parts))

    def satisfies(self, specifier: str) -> bool:
        """Whether this version is in ``specifier``: comma-separated clauses all hold, and
        ``||`` separates alternatives, as an advisory over several release series needs
        (``>=4.2,<4.2.28 || >=5.2,<5.2.11``)."""

        return _meet(*_ranges_of(f"=={self}", specifier))


# A place in the order of the versions: right before the one these numbers give, its epoch
# first and without the zeros that end it, or right after it. A range goes from one place to
# another.
_Place = tuple[tuple[float, ...], bool]
_Range = tuple[_Place, _Place]
_FIRST: _Place = ((), False)
_LAST: _Place = ((math.inf,), False)
# An operator, the version it compares with, and whether a star ends it.
_Clause = tuple[str, Version, bool]


def _after(version: Version) -> _Place:
    numbers = (version.epoch, *version.parts)
    end = len(numbers)
    while end and numbers[end - 1] == 0:
        end -= 1
    return numbers[:end], True


def _before(version: Version, length: int) -> _Place:
    """A release has ``length`` numbers: nothing comes between 1.4.2 and 1.4.3, so that the
    place before the one is the place after the other."""

    *fixed, last = version.parts
    if len(version.parts) == length and last > 0:
        return _after(replace(version, parts=(*fixed, last - 1)))
    return _after(version)[0], False


def _clauses(specifier: str) -> list[list[_Clause]]:
    """The clauses of each alternative of ``specifier``, but those that give no version."""

    alternatives = [a for a in specifier.split("||") if a.strip()] or [""]
    matches = [[_CLAUSE.match(clause.strip()) for clause in a.split(",")] for a in alternatives]
    return [[(m[1], Version.parse(m[2]), m[2].endswith(".*")) for m in found if m is not None] for found in matches]


def _range(clause: _Clause, length: int) -> _Range:
    """The versions ``clause`` allows or, when its operator is ``!=``, excludes."""

    operator, version, star = clause
    parts = version.parts
    start, stop = _before(version, length), _after(version)
    if operator == "<":
        return _FIRST, start
    if operator == "<=":
        return _FIRST, stop
    if operator == ">":
        return stop, _LAST
    if operator == ">=":
        return start, _LAST
    # The versions up to the next one of a series: ``~=1.4.2`` stops at 1.5, as ``==1.4.*``.
    if operator in ("~=", "~"):
        # ``~=`` leaves the last number free, Poetry's ``~`` every one after the second.
        fixed = (parts[:-1] or parts) if operator == "~=" else parts[:2]
    elif operator == "^":
        fixed = parts[: next((index for index, part in enumerate(parts[:3], 1) if part), 3)]
    elif star:
        fixed = parts
    else:
        return start, stop
    return start, _before(replace(version, parts=(*fixed[:-1], fixed[-1] + 1)), length)


def _ranges(alternatives: list[list[_Clause]], length: int) -> list[_Range]:
    """The versions that one of the ``alternatives`` allows, in order and apart from each
    other. The bounds of an alternative make one range, which what it excludes cuts."""

    found: list[_Range] = []
    for clauses in alternatives:
        start, stop = _FIRST, _LAST
        excluded: list[_Range] = []
        for clause in clauses:
            first, last = _range(clause, length)
            if clause[0] == "!=":
                excluded.append((first, last))
            else:
                start, stop = max(start, first), min(stop, last)
        for first, last in sorted(excluded):
            found.append((start, min(stop, first)))
            start = max(start, last)
        found.append((start, stop))
    apart: list[_Range] = []
    for start, stop in sorted(each for each in found if each[0] < each[1]):
        if apart and start <= apart[-1][1]:
            start, stop = apart[-1][0], max(apart.pop()[1], stop)
        apart.append((start, stop))
    return apart


def _ranges_of(*specifiers: str) -> list[list[_Range]]:
    """The ranges each of the ``specifiers`` allows, to compare with one another. A release
    is taken to have as many numbers as the longest version they name, and three at least."""

    clauses = [_clauses(each) for each in specifiers]
    named = [version for alternatives in clauses for each in alternatives for _, version, _ in each]
    length = max([3, *(len(version.parts) for version in named)])
    return [_ranges(alternatives, length) for alternatives in clauses]


def _meet(ranges: list[_Range], others: list[_Range]) -> bool:
    """Whether a version is in one of the ``ranges`` and in one of the ``others``. These are
    in order and apart: of those that start before a range ends, the last goes furthest."""

    for start, stop in ranges:
        before = bisect_left(others, stop, key=itemgetter(0))
        if before and others[before - 1][1] > start:
            return True
    return False


@dataclass(frozen=True)
class Requirement:
    """``span`` is where the requirement is written: a verified line, or, for a locked
    package whose entry cannot be placed, a file location. ``locked`` is the version a
    lock file pins, as it writes it; None for a declared requirement."""

    name: str
    specifier: str
    span: Location
    pinned: Version | None = None
    optional: bool = False
    locked: str | None = None

    @classmethod
    def parse(cls, text: str, source_id: SourceId, line: int, optional: bool = False) -> Requirement | None:
        # Not what a URL gives before its host, which may be a password.
        cleaned = _CREDENTIALS.sub("", text.split("#", 1)[0].split(";", 1)[0].strip())
        match = _REQUIREMENT.match(cleaned)
        if match is None or not match.group(1):
            return None
        specifier = ",".join(" ".join(part.split()) for part in match.group(3).split(",") if part.strip())
        wheel = _wheel(specifier) if specifier.startswith("@") else None
        pinned = None if wheel is None else Version.parse(wheel.group(2))
        clauses = [c for c in specifier.split(",") if c]
        # A version may be given by a variable (``==${FOO_VERSION}``), or be one of two (``||``).
        if len(clauses) == 1 and clauses[0].startswith("==") and not clauses[0].endswith(".*") and _CLAUSE.match(clauses[0]):
            pinned = Version.parse(clauses[0].lstrip("="))
        return cls(normalize(match.group(1)), specifier, SourceSpan(source_id, line, 1), pinned, optional)

    def may_match(self, vulnerable: str) -> bool:
        """Whether some version this requirement allows is in the ``vulnerable`` range."""

        if self.pinned is not None:
            return self.pinned.satisfies(vulnerable)
        return _meet(*_ranges_of(vulnerable, self.specifier))

    @property
    def by_version(self) -> bool:
        """Whether the specifier gives versions, and nothing else, such as a URL."""

        clauses = re.split(r",|\|\|", self.specifier)
        return all(_CLAUSE.match(clause.strip()) is not None for clause in clauses)

    @property
    def versions(self) -> str:
        """The version pinned, or those the specifier allows, any when it is empty."""

        return self.specifier if self.pinned is None else f"=={self.pinned}"


@dataclass(frozen=True)
class Condition:
    """What must hold for an entry point to reach, or exploit, the affected code: the
    value of an argument, the loader or algorithm used, the format decoded, the kind of
    input, a configuration. ``kind`` says whether the engine can check it: an
    ``argument`` condition names the argument by keyword, and by ``position`` when it may
    be passed positionally, and lists the ``values`` that satisfy it — symbols
    (``python.yaml.FullLoader``) or constants as Python writes them (``True``);
    ``default`` says an absent argument means a vulnerable value; ``present`` says the
    argument being passed at all, whatever its value, is the condition, so it excludes
    ``values`` and ``default``. A ``host`` condition
    says the attacker must choose the host of the URL passed as ``argument`` (or at
    ``position``); the engine decides it from what the URL's constant text proves. A
    ``keyword_name`` condition says the attacker must choose a keyword name of the call,
    as an ORM alias expanded from a mapping; the engine decides it from the keys of what
    the call expands with ``**``. A ``sequence`` condition says the flaw needs a prior
    call on the same receiver: it names the ``method`` that call must be, by canonical
    name or ``.``-suffix, and, when ``argument`` is named, what it must pass, as an
    argument condition does. It is met when such a call dominates the entry call —
    surely executes before it — matches ``method`` and passes a value in ``values``
    (``default`` for an absent argument); contradicted when the receiver is fully
    followed and no such prior call can precede; pending otherwise. A ``semantic``
    condition cannot be checked and is reported as pending review."""

    kind: str
    text: str
    argument: str | None = None
    values: tuple[str, ...] = ()
    position: int | None = None
    default: bool = False
    present: bool = False
    method: str | None = None

    @property
    def checkable(self) -> bool:
        return self.kind == "argument"


@dataclass(frozen=True)
class AttackerArgument:
    """An argument of an entry point that must carry the attacker's input: passed by
    keyword ``argument``, or at ``position`` (from 0, a method's receiver excluded) when it
    may be passed positionally; a ``variadic`` one, such as ``*pathnames``, also takes every
    later position."""

    argument: str | None = None
    position: int | None = None
    variadic: bool = False

    def receives(self, position: int | None, keyword: str | None) -> bool:
        """Whether the argument passed at ``position`` or as ``keyword`` is this one. An
        argument unpacked with ``*`` or ``**`` has neither and may fill this one: like an
        argument condition it leaves undecided, it does not rule the call out, so it is."""

        if keyword is not None:
            return keyword == self.argument
        if position is None:
            return True
        if self.position is None:
            return False
        return position == self.position or (self.variadic and position > self.position)


@dataclass(frozen=True)
class AdvisoryEntryPoint:
    """A public API through which a project reaches an affected symbol, justified by the
    fixing commit or by a call path, with the conditions under which it is affected.

    An entry point is reached by a call, or — when ``read`` is set, for an attribute whose
    getter runs the affected code, such as a lazily parsed request body — by any read of
    it or of an attribute of it. When it names ``attacker_arguments``, attacker input
    exploits it only through one of them; otherwise through any argument.

    A suffix names the tail of a derived project symbol through which the entry point is
    reached when the engine cannot type the receiver: ``Item.objects.annotate`` derives
    ``python.app.models.Item.objects.annotate``, which ``objects.annotate`` matches.
    Suffixes match on dot boundaries, and only symbols of the project's own modules."""

    symbol: SymbolId
    justification: str
    conditions: tuple[Condition, ...] = ()
    read: bool = False
    attacker_arguments: tuple[AttackerArgument, ...] = ()
    suffixes: tuple[str, ...] = ()

    def exploitable_through(self, position: int | None, keyword: str | None) -> bool:
        """Whether attacker input in the argument at ``position`` or ``keyword`` can
        exploit the vulnerability."""

        return not self.attacker_arguments or any(a.receives(position, keyword) for a in self.attacker_arguments)


DIRECT = "affected symbol, changed by the fix"


@dataclass(frozen=True)
class Advisory:
    id: str
    package: str
    vulnerable: str
    summary: str
    severity: Severity
    affected_symbols: tuple[SymbolId, ...] = ()
    aliases: tuple[str, ...] = ()
    entry_points: tuple[AdvisoryEntryPoint, ...] = ()
    # Top-level modules the package installs, to tell an imported package from a merely
    # required one; defaults to the package name (``pyyaml`` installs ``yaml``: say so).
    modules: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.modules:
            object.__setattr__(self, "modules", (normalize(self.package).replace("-", "_"),))

    def affects(self, requirement: Requirement) -> bool:
        return requirement.name == normalize(self.package) and requirement.may_match(self.vulnerable)

    @property
    def reachable_symbols(self) -> tuple[SymbolId, ...]:
        """Every symbol a call to which reaches the vulnerability: the entry points and
        the affected symbols themselves."""

        return (*(e.symbol for e in self.entry_points), *self.affected_symbols)

    def entry_point(self, symbol: SymbolId) -> AdvisoryEntryPoint | None:
        return next((e for e in self.entry_points if e.symbol == symbol), None)

    def imported_by(self, symbols: Iterable[SymbolId]) -> bool:
        """Whether any of the ``symbols`` a project imports belongs to this package."""

        prefixes = tuple(f"python.{m}" for m in self.modules)
        return any(
            s.canonical_name == p or s.canonical_name.startswith(p + ".") for s in symbols for p in prefixes
        )


class Declared(NamedTuple):
    """What a file says of a package."""

    requirement: Requirement
    refused: bool = False  # the file, by its tools
    # For an environment, an extra or Poetry alone, beside what the file says for all.
    in_part: bool = False


def _followed(declared: tuple[Declared, ...]) -> list[Requirement]:
    """The requirements that decide which versions are installed: those that pin one, then
    those that no version already decided suits, for nothing tells which file is followed.
    What a refused file pins narrows none: it is not known to be installed. Nor does what a
    file says in part."""

    def rank(index: int) -> int:
        requirement, refused, in_part = declared[index]
        width = 0 if requirement.pinned is not None else 1 if requirement.specifier else 2
        return 6 if in_part else 5 - width if refused else width

    ranges = _ranges_of(*(each.requirement.versions for each in declared))
    decided: list[_Range] = []  # in order and apart: what is kept meets nothing decided before
    kept: list[int] = []
    for index in sorted(range(len(declared)), key=rank):
        if not _meet(ranges[index], decided):
            kept.append(index)
            for each in ranges[index]:
                insort(decided, each)
    return [declared[index].requirement for index in sorted(kept)]


def _versions_of_any(several: list[Requirement]) -> str:
    """The versions that one of ``several`` allows: any, when one of them gives none."""

    versions = dict.fromkeys(each.versions for each in several)
    return "" if "" in versions else " || ".join(versions)


def _merged(declared: tuple[Declared, ...]) -> Requirement:
    """The requirement the files make together, written where the first that counts gives
    versions, else where the last one names the package."""

    followed = _followed(declared)
    valid = [each.requirement for each in declared if not each.refused and not each.in_part] or followed
    sources = valid if len(followed) == 1 else followed
    written = next((each for each in sources if each.specifier), sources[-1])
    optional = all(each.optional for each in valid)
    if len(followed) > 1:
        return replace(written, specifier=_versions_of_any(followed), pinned=None, optional=optional, locked=None)
    pinned = next((each.pinned for each in reversed(valid) if each.pinned is not None), None)
    return replace(written, pinned=pinned, optional=optional)


@dataclass(frozen=True)
class UnnamedPackage:
    """A line of a requirements file that installs what is at ``location``, a URL or a path,
    and does not say which package that is."""

    span: SourceSpan
    location: str


class DependencyGraph:
    def __init__(
        self,
        requirements: Mapping[str, Requirement] | None = None,
        errors: tuple[str, ...] = (),
        dependents: Mapping[str, frozenset[str]] | None = None,
        declared: Mapping[str, tuple[Declared, ...]] | None = None,
        unnamed: tuple[UnnamedPackage, ...] = (),
    ) -> None:
        self.errors = errors
        self.unnamed = unnamed
        self._dependents = MappingProxyType(dict(dependents or {}))
        self._declared = declared or {name: (Declared(each, bool(errors)),) for name, each in (requirements or {}).items()}

    @cached_property
    def _requirements(self) -> Mapping[str, Requirement]:
        """What the files make together of each package, found once they are all merged."""

        return MappingProxyType({name: _merged(self._declared[name]) for name in sorted(self._declared)})

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._requirements)

    @property
    def requirements(self) -> tuple[Requirement, ...]:
        return tuple(self._requirements.values())

    def requirement(self, name: str) -> Requirement | None:
        return self._requirements.get(normalize(name))

    def required_by(self, name: str) -> frozenset[str] | None:
        """The other packages a lock file shows requiring ``name`` — an empty set when
        only the project does — or None when no lock file mentions it."""

        return self._dependents.get(normalize(name))

    def merge(self, other: DependencyGraph) -> DependencyGraph:
        """The requirements of both, a version that one file pins narrowing those it suits."""

        declared = dict(self._declared)
        for name, files in other._declared.items():
            declared[name] = declared.get(name, ()) + files
        dependents = dict(self._dependents)
        for name, found in other._dependents.items():
            dependents[name] = dependents.get(name, frozenset()) | found
        return DependencyGraph(None, self.errors + other.errors, dependents, declared, self.unnamed + other.unnamed)


def parse_dependencies(source: SourceFile) -> DependencyGraph:
    """The requirements declared or pinned by one dependency file; other files are empty."""

    name = source.path.name if source.path is not None else PurePath(str(source.source_id)).name
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements_txt(source)
    if name == "pyproject.toml":
        return _parse_toml(source, _pyproject_requirements)
    if name in ("poetry.lock", "uv.lock"):
        uv = name == "uv.lock"
        return _parse_toml(source, partial(_lock_requirements, uv=uv), partial(_lock_dependents, uv=uv))
    return DependencyGraph()


def _parse_requirements_txt(source: SourceFile) -> DependencyGraph:
    found: dict[str, Requirement] = {}
    unnamed: list[UnnamedPackage] = []
    for number, line in _joined_lines(source.text):
        # The options of a requirement, such as its hashes, follow it.
        text = f" {line}".split(" -", 1)[0]
        editable = _EDITABLE.search(_COMMENT.sub("", line))
        location = editable.group(1) if editable is not None else text.strip() if _LOCATION.match(text) else None
        requirement = Requirement.parse(text if location is None else _named_by(location), source.source_id, number)
        if requirement is not None:
            found[requirement.name] = requirement
        elif location is not None:
            unnamed.append(UnnamedPackage(SourceSpan(source.source_id, number, 1), location))
    return DependencyGraph(found, unnamed=tuple(unnamed))


def _named_by(location: str) -> str:
    """The requirement a URL or a path gives after ``#egg=``, or in the name of a wheel;
    nothing when it gives none."""

    parameters = location.partition("#")[2].split("&")
    wheel = _wheel(location)
    named = "" if wheel is None else f"{wheel.group(1)}=={wheel.group(2)}"
    return next((each.removeprefix("egg=") for each in parameters if each.startswith("egg=")), named)


def _wheel(location: str) -> re.Match[str] | None:
    """The name of the wheel that a URL or a path leads to, if it is one."""

    path = re.split(r"[\s#?\[]", location.lstrip("@ \t"), maxsplit=1)[0]
    return _WHEEL.fullmatch(re.split(r"[/\\]", unquote(path))[-1])


def _joined_lines(text: str) -> Iterator[tuple[int, str]]:
    """The lines of a requirements file as pip joins them, each with its number: one that
    ends with a backslash goes on with the next, unless it is a comment."""

    first, joined = 1, ""
    for number, line in enumerate(lines_of(text), start=1):
        first = first if joined else number
        if line.endswith("\\") and not line.lstrip().startswith("#"):
            joined += line.rstrip("\\")
            continue
        yield first, joined + line
        joined = ""
    yield first, joined


# What a ``RecursionError`` of a parser says: its own text changes with the version of Python.
TOO_DEEP = "nested too deeply for Python's parser"


def _parse_toml(source: SourceFile, extract: Any, dependents: Any = None) -> DependencyGraph:
    """The requirements ``extract`` finds in a TOML file: for each package, what the file says
    of it, then what it says in part. When its tools would refuse the file, the graph says
    why, and holds what is well declared all the same."""

    try:
        data = tomllib.loads(source.text)
    except ValueError as error:  # not TOML, or an integer of more digits than Python converts
        return DependencyGraph(errors=(f"{source.source_id}: {error}",))
    except RecursionError:
        return DependencyGraph(errors=(f"{source.source_id}: {TOO_DEEP}",))
    refused: list[str] = []
    found = extract(data, source, refused)
    required_by = None if dependents is None else dependents(data, refused)
    errors = tuple(f"{source.source_id}: {reason}" for reason in refused[:1])
    declared = {
        name: (Declared(each, bool(refused)), *(Declared(one, bool(refused), in_part=True) for one in parts))
        for name, (each, *parts) in found.items()
    }
    return DependencyGraph(None, errors, required_by, declared)


_Kind = TypeVar("_Kind", dict[str, Any], list[Any], str)
_KINDS = {dict: "a table", list: "an array", str: "a string"}


def _of(kind: type[_Kind], value: object, where: str, refused: list[str]) -> _Kind:
    """``value``, which ``where`` holds, or an empty one of the ``kind`` the packaging
    tools expect there: they refuse a file that holds another, as ``refused`` then says."""

    if isinstance(value, kind):
        return value
    refused.append(f"{where} must be {_KINDS[kind]}")
    return kind()


def _pyproject_requirements(
    data: Mapping[str, Any], source: SourceFile, refused: list[str]
) -> dict[str, list[Requirement]]:
    """The requirements ``pyproject.toml`` declares (PEP 621 and Poetry), each located at
    its own array element or key, which the position component checks, or given a file
    location when it cannot be placed. The first table that declares a package decides its
    versions: an extra adds to a package that is installed without it, and Poetry's entry
    to the one of ``[project]``, a source most often. What they add is said in part, unless
    it excludes what the first asks for, since no tool installs both."""

    positions = TomlPositions(source.text)
    found: dict[str, list[_Entry]] = {}
    added: dict[str, list[_Entry]] = {}
    decided: set[str] = set()  # the packages of the tables before the one that is read

    def declare(
        text: str, path: Pointer, where: str, value: object, optional: bool, written: str | None = None
    ) -> None:
        """``text`` is a requirement (PEP 508), or what a Poetry constraint that the file
        holds as ``written`` allows."""

        requirement = Requirement.parse(text, source.source_id, 1, optional)
        if requirement is None:
            refused.append(f"{where} names no package")
            return
        if written is None and _PEP_508.fullmatch(requirement.specifier) is None:
            refused.append(f"{where} must be a requirement")
            requirement = replace(requirement, specifier="", pinned=None)
        place = positions.locate(path, value)
        location: Location = (
            SourceSpan(source.source_id, *place)
            if place is not None
            else file_location(source.source_id, path, text if written is None else written)
        )
        several = added if requirement.name in decided else found
        environment = (path[:-1], text.partition(";")[2].strip()) if written is None else (path, "")
        several.setdefault(requirement.name, []).append((environment, replace(requirement, span=location)))

    project = _of(dict, data.get("project", {}), "project", refused)
    groups = _of(dict, project.get("optional-dependencies", {}), "project.optional-dependencies", refused)
    arrays: list[tuple[tuple[str, ...], object, bool]] = [
        (("project", "dependencies"), project.get("dependencies", []), False),
        *((("project", "optional-dependencies", group), texts, True) for group, texts in groups.items()),
    ]
    for path, texts, optional in arrays:
        for index, text in enumerate(_of(list, texts, ".".join(path), refused)):
            where = f"{'.'.join(path)}[{index}]"
            declare(_of(str, text, where, refused), (*path, index), where, text, optional)
        if not optional:  # no extra decides for another
            decided.update(found)
    tool = _of(dict, data.get("tool", {}), "tool", refused)
    poetry = _of(dict, tool.get("poetry", {}), "tool.poetry", refused)
    for section, optional in (("dependencies", False), ("dev-dependencies", True)):
        decided.update(found)
        for name, spec in _of(dict, poetry.get(section, {}), f"tool.poetry.{section}", refused).items():
            if normalize(name) == "python":
                continue
            where = f"tool.poetry.{section}.{name}"
            specifier = _poetry_specifier(spec, where, refused)
            versions = spec.get("version", "") if isinstance(spec, dict) else spec
            written = name if versions == "*" else f"{name}{versions}"
            declare(f"{name}{specifier}", ("tool", "poetry", section, name), where, spec, optional, written)
    return {name: _with_parts(first, added.get(name, [])) for name, first in found.items()}


# What declares a package: where it applies, by the array that holds it and its marker, empty
# for every environment, and what it asks for.
_Environment = tuple[Pointer, str]
_Entry = tuple[_Environment, Requirement]


def _with_parts(first: list[_Entry], added: list[_Entry]) -> list[Requirement]:
    """What the ``first`` table and those that add to it say of a package, then in part."""

    environment = _in_each(first)
    # What an array says for every environment allows what it says for one.
    widest = [each for (array, marker), each in environment.items() if not marker or (array, "") not in environment]
    whole = _in_any_environment(widest, pinned=all(each.pinned is not None for _, each in first))
    environments, others = ({each.versions: each for each in several.values()}.values() for several in (environment, _in_each(added)))
    asked, *ranges = _ranges_of(_versions_of_any(widest), *(each.versions for each in others))
    parts = [each for each, own in zip(others, ranges, strict=True) if _meet(own, asked)]
    return [whole, *(environments if whole.pinned is None else ()), *parts]


def _in_each(entries: list[_Entry]) -> dict[_Environment, Requirement]:
    """What the ``entries`` of an array ask for together in each environment, but those for
    which no version suits them all: no tool installs anything there. When none is left,
    nothing tells which entry is wrong, and each counts. The environment of the last entry
    comes last."""

    several: dict[_Environment, list[Requirement]] = {}
    for environment, requirement in entries:
        several[environment] = alike = several.pop(environment, [])
        alike.append(requirement)
    everywhere = {array: _together(each) for (array, marker), each in several.items() if not marker}
    found: dict[_Environment, Requirement] = {}
    for (array, marker), each in several.items():
        always = [everywhere[array]] if marker and array in everywhere else []
        together = _together([*always, *each])
        if together is not None:
            found[array, marker] = together
    return found or {((*array, index), marker): each for index, ((array, marker), each) in enumerate(entries)}


def _together(declared: Sequence[Requirement | None]) -> Requirement | None:
    """What the declarations that apply together ask for, or None when no version suits them
    all: the one that pins a version, else the last one, with the clauses of all."""

    several = [each for each in declared if each is not None]
    if len(several) < len(declared):
        return None
    if len({each.versions for each in several}) == 1:
        return several[-1]
    clauses = dict.fromkeys(clause for each in several for clause in each.specifier.split(",") if clause)
    pinned = next((each for each in several if each.pinned is not None), None)
    last = next(each for each in reversed(several) if each.specifier)
    joined = replace(last, specifier=",".join(clauses))
    if pinned is None:
        return joined if any(_ranges_of(joined.specifier)) else None
    return pinned if _meet(*_ranges_of(pinned.versions, joined.specifier)) else None


def _in_any_environment(declared: list[Requirement], pinned: bool) -> Requirement:
    """The last of several declarations of one package, each for an environment or an extra,
    with the versions of all: any may be the one that is followed. When each is a ``pinned``
    version, the package is still pinned, and the last version stands for all."""

    if pinned or len({each.versions for each in declared}) == 1:
        return declared[-1]
    return replace(declared[-1], specifier=_versions_of_any(declared), pinned=None)


def _poetry_specifier(spec: object, where: str, refused: list[str]) -> str:
    """The versions Poetry's ``spec`` allows. An array holds a constraint for each of several
    environments."""

    if isinstance(spec, list):
        return _any_of([_constraint(each, f"{where}[{index}]", refused) for index, each in enumerate(spec)])
    return _constraint(spec, where, refused)


def _constraint(spec: object, where: str, refused: list[str]) -> str:
    """The versions one constraint allows: a string, or the ``version`` of a table, any when
    it has none."""

    if isinstance(spec, dict):
        spec, where = spec.get("version", "*"), f"{where}.version"
    specifier = _translated(_of(str, spec, where, refused))
    if specifier is None:
        refused.append(f"{where} must be a constraint")
    return specifier or ""


def _translated(constraint: str) -> str | None:
    """Poetry's ``constraint`` as ``Requirement`` writes one, or None when a clause gives no
    version. Poetry takes a version alone, or after a single equals sign, for that version,
    a space for a comma, and one bar for two; an older one takes an ``x`` for a star. A
    clause in no format, as a star is, leaves any version."""

    if re.search(r"[()]", constraint):  # which Poetry, unlike PEP 508, does not read
        return None
    text = re.sub(r"([<>=!~^])\s+", r"\1", re.sub(r"\b[xX]\b", "*", constraint))
    alternatives: list[str] = []
    for alternative in re.split(r"\|\|?", text):
        # A space beside a hyphen separates nothing: ``1.0 - 2.0`` is no constraint.
        clauses = [clause for clause in re.split(r"(?<!-)[\s,]+(?!-)", alternative) if clause]
        if not clauses or not all(re.search(r"[\d*]|^\W*dev$", clause) for clause in clauses):
            return None
        versions = [re.sub(r"^=?(?=[vV]?\d)", "==", clause) for clause in clauses]
        alternatives.append(",".join(filter(_CLAUSE.match, versions)))
    return _any_of(alternatives)


def _any_of(specifiers: list[str]) -> str:
    """What allows the versions any of ``specifiers`` does; an empty one allows them all."""

    return " || ".join(specifiers) if all(specifiers) else ""


def _named(value: object, where: str, refused: list[str], uv: bool) -> Iterator[tuple[int, dict[str, Any], str]]:
    """Every table of the array ``where`` holds in a lock file: its index, itself and its
    name, which uv checks and Poetry does not."""

    for index, entry in enumerate(_of(list, value, where, refused)):
        table = _of(dict, entry, f"{where}[{index}]", refused)
        name = _of(str, table.get("name"), f"{where}[{index}].name", refused)
        if uv and _NAME.fullmatch(name) is None:
            refused.append(f"{where}[{index}].name must be a package name")
        elif name:
            yield index, table, name


def _lock_requirements(
    data: Mapping[str, Any], source: SourceFile, refused: list[str], uv: bool
) -> dict[str, list[Requirement]]:
    """The packages a lock file pins, each located at the ``name`` of its own
    ``[[package]]`` entry, which the position component checks. One whose version its tool
    refuses may be at any. Of several entries for a package, the last one counts."""

    found: dict[str, list[Requirement]] = {}
    positions = TomlPositions(source.text)
    for index, package, name in _named(data.get("package", []), "package", refused, uv):
        origin = _of(dict, package.get("source", None if uv else {}), f"package[{index}].source", refused)
        version = package.get("version")
        if uv and version is None and origin and "registry" not in origin:
            continue  # uv may leave out the version of a package that no index gives
        if not isinstance(version, str) or _PEP_440.fullmatch(version) is None:
            refused.append(f"package[{index}].version must be a version")
            version = None
        path = ("package", index, "name")
        place = positions.locate(path, name)
        location: Location = (
            SourceSpan(source.source_id, *place)
            if place is not None
            else file_location(source.source_id, path, name)
        )
        pinned = None if version is None else Version.parse(version)
        found[normalize(name)] = [Requirement(normalize(name), "", location, pinned, locked=version)]
    return found


def _lock_dependents(data: Mapping[str, Any], refused: list[str], uv: bool) -> dict[str, frozenset[str]]:
    """For every package a lock file lists or requires, the other locked packages that
    require it, optional extras and development groups included. The project's own
    packages — uv's editable or virtual sources inside the project — are not others."""

    dependents: dict[str, set[str]] = {}
    for index, package, name in _named(data.get("package", []), "package", refused, uv):
        where = f"package[{index}]"
        dependents.setdefault(normalize(name), set())
        own = uv and _is_project_package(package, f"{where}.source", refused)
        for dependency in (_uv_dependencies if uv else _poetry_dependencies)(package, where, refused):
            found = dependents.setdefault(normalize(dependency), set())
            if not own:
                found.add(normalize(name))
    return {name: frozenset(found) for name, found in dependents.items()}


def _poetry_dependencies(package: Mapping[str, Any], where: str, refused: list[str]) -> Iterator[str]:
    """What ``package`` requires, as ``name = specifier``, optional dependencies too."""

    yield from _of(dict, package.get("dependencies", {}), f"{where}.dependencies", refused)


def _uv_dependencies(package: Mapping[str, Any], where: str, refused: list[str]) -> Iterator[str]:
    arrays = {f"{where}.dependencies": package.get("dependencies", [])}
    for section in ("optional-dependencies", "dev-dependencies"):
        for group, entries in _of(dict, package.get(section, {}), f"{where}.{section}", refused).items():
            arrays[f"{where}.{section}.{group}"] = entries
    for array, entries in arrays.items():
        for _, _, name in _named(entries, array, refused, uv=True):
            yield name


def _is_project_package(package: Mapping[str, Any], where: str, refused: list[str]) -> bool:
    source = _of(dict, package.get("source", {}), where, refused)
    kind = "editable" if "editable" in source else "virtual"
    path = _of(str, source.get(kind, ""), f"{where}.{kind}", refused)
    location = PurePosixPath(path)
    return bool(path) and not location.is_absolute() and ".." not in location.parts


class DependencyAnalysis(Analysis[DependencyGraph]):
    """The project's dependency graph, provided by the engine; empty for a lone file."""

    name: ClassVar[str] = "dependency.graph"

    @classmethod
    def compute(cls, ctx: AnalysisContext) -> DependencyGraph:
        return DependencyGraph()


DEPENDENCY_FILES = ("pyproject.toml", "poetry.lock", "uv.lock")
