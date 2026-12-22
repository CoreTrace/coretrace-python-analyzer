"""The entry points a project's packaging declares, which something outside it calls.

``declared_entry_points`` reads ``pyproject.toml``, ``hatch.toml`` and ``setup.cfg`` as the
packaging tools do, each section in its own format, and each file in full or not at all.
"""

from __future__ import annotations

import configparser
import re
import stat
import tomllib
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import TypeGuard

from coretrace_python.interprocedural.modulegraph import module_symbol, project_symbol
from coretrace_python.semantic.symbols import SymbolId


class _UnreadDeclaration(ValueError):
    """Entry points the engine cannot read in full: in a shape their section does not
    allow, or declared elsewhere."""


def _table(value: object) -> Mapping[str, object]:
    """``value``, a table of the packaging metadata."""

    if not isinstance(value, dict):
        raise _UnreadDeclaration(f"expected a table, got {type(value).__name__}")
    return value


# An object reference, as the packaging writes one: ``module[:attribute] [extras]``. Every
# part is made of letters, digits and underscores: pip cuts a name at any other character,
# so the script it writes would call another function.
_PARTS = r"\w+(?:\.\w+)*"
_OBJECT_REFERENCE = re.compile(rf"\s*({_PARTS})\s*(?::\s*({_PARTS})\s*)?(?:\[[^\[\]]*\]\s*)*")


def _one_line(value: object) -> TypeGuard[str]:
    """Whether ``value`` is a string of one line. The metadata holds an entry a line: a
    text of several lines may declare others than the one it stands in."""

    return isinstance(value, str) and len(value.splitlines()) < 2


def _object(reference: object) -> SymbolId:
    """The object, or the module alone, that an entry names by an object reference."""

    match = _OBJECT_REFERENCE.fullmatch(reference) if _one_line(reference) else None
    # Python puts the names of a script in normal form, so it would call another function.
    if match is None or not unicodedata.is_normalized("NFKC", match[0]):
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
    if isinstance(extras, list) and all(map(_one_line, extras)):
        named_by = value.keys() - {"extras"}
        if named_by == {"callable"}:
            return value["callable"]
        if named_by == {"reference", "type"} and value["type"] == "console":
            return value["reference"]
    raise _UnreadDeclaration("a Poetry script that names no object")


# Where hatchling names script files, in its table of ``pyproject.toml`` or in ``hatch.toml``.
_HATCH_SCRIPTS = ("build", "targets", "wheel", "shared-scripts")
# Where a ``pyproject.toml`` gives its package script files, which the engine does not
# read: those of setuptools, hatchling, pdm and uv.
_PYPROJECT_ELSEWHERE = (
    ("tool", "setuptools", "script-files"),
    ("tool", "hatch", *_HATCH_SCRIPTS),
    ("tool", "pdm", "build", "wheel-data", "scripts"),
    ("tool", "uv", "build-backend", "data", "scripts"),
)
# The fields of ``[project]`` that declare entry points. A ``dynamic`` one is left to the
# build backend, which may add to the entries listed.
_ENTRY_POINT_FIELDS = ("scripts", "gui-scripts", "entry-points")


def _at(table: object, *keys: str) -> object:
    """What ``table`` holds at the path ``keys``; an empty table where there is nothing."""

    for key in keys:
        table = _table(table).get(key, {})
    return table


def _holds(table: object, *keys: str) -> bool:
    """Whether ``table`` holds anything at the path ``keys``, an empty string included: to
    uv, it is the project's own directory. A path through a value of another kind leads
    nowhere: an older pdm had a build script where a table now is."""

    for key in keys:
        table = table.get(key) if isinstance(table, dict) else None
    return table not in (None, [], {})


def _entries(table: object) -> list[object]:
    """What ``table`` holds under each name, an entry's or a group's. The metadata writes
    an entry ``name = object``: a name with an equals sign declares another entry."""

    entries = _table(table)
    if any("=" in name for name in entries):
        raise _UnreadDeclaration("a name that declares another entry")
    return list(entries.values())


def _flit_entries(group: object) -> list[object]:
    """What a group of flit holds: a table within it is a group below it."""

    entries: list[object] = []
    for entry in _entries(group):
        entries.extend(_flit_entries(entry) if isinstance(entry, dict) else [entry])
    return entries


def _pyproject_objects(text: str) -> list[SymbolId]:
    """The objects a ``pyproject.toml`` names as entry points, every one of them."""

    data = tomllib.loads(text)
    dynamic = _table(_at(data, "project")).get("dynamic", [])
    if (
        not isinstance(dynamic, list)
        or any(field in dynamic for field in _ENTRY_POINT_FIELDS)
        or any(_holds(data, *keys) for keys in _PYPROJECT_ELSEWHERE)
    ):
        raise _UnreadDeclaration("entry points the file does not list")
    tables = [_at(data, "project", "scripts"), _at(data, "project", "gui-scripts"), _at(data, "tool", "flit", "scripts")]
    for groups in (_at(data, "project", "entry-points"), _at(data, "tool", "poetry", "plugins")):
        tables.extend(_entries(groups))
    entries = [entry for table in tables for entry in _entries(table)]
    for group in _entries(_at(data, "tool", "flit", "entrypoints")):
        entries.extend(_flit_entries(group))
    build = _table(_at(data, "build-system"))
    # With a path, the backend is a module of the project, and pip calls its functions.
    if build.get("backend-path"):
        entries.append(build.get("build-backend"))
    # Poetry's own scripts alone may be tables.
    entries.extend(_poetry_script(entry) for entry in _entries(_at(data, "tool", "poetry", "scripts")))
    return [_object(entry) for entry in entries]


def _hatch_objects(text: str) -> list[SymbolId]:
    """The objects a ``hatch.toml`` names as entry points: none, as it stands for the
    ``[tool.hatch]`` of the ``pyproject.toml``, but it may name script files."""

    if _holds(tomllib.loads(text), *_HATCH_SCRIPTS):
        raise _UnreadDeclaration("script files")
    return []


# The options of a ``setup.cfg`` that hold entry points as text or name the file that
# does, and those that list script files. setuptools takes a dash for an underscore in
# ``[options]``, and older versions in ``[global]`` too.
_SETUP_CFG_ELSEWHERE = (
    ("options", "entry_points"),
    ("options", "scripts"),
    ("global", "entry_points"),
    ("global", "scripts"),
    ("files", "scripts"),
)


def _misspelt(section: str) -> bool:
    """Whether setuptools takes ``section`` for ``[options]`` or ``[options.entry_points]``,
    which it names otherwise. It reads what follows ``options`` without the dots before it;
    older versions drop those after it too, and the word itself wherever it stands."""

    return (
        section.startswith("options")
        and section not in ("options", "options.entry_points")
        and section.replace("options", "").strip(".") in ("", "entry_points")
    )


def _setup_cfg_objects(text: str) -> list[SymbolId]:
    """The objects a ``setup.cfg`` names as entry points, every one of them. A group
    holds a ``name = object`` entry a line or, for setuptools and not for pbr, entries
    separated by commas on a single line. The parser drops a comment that is a line of
    the file; one that follows the equals sign of the group or a comma is dropped here."""

    # Nested interpolations take exponential time, so a group that holds one is not read.
    parser = configparser.ConfigParser(interpolation=None)
    # setuptools tells groups and extras apart by case, and takes its own options in any,
    # as pbr does: every spelling counts.
    parser.optionxform = str  # type: ignore[assignment, method-assign]
    parser.read_string(text)
    if any(map(_misspelt, parser.sections())) or any(
        parser.get(section, option)
        for section, elsewhere in _SETUP_CFG_ELSEWHERE
        if parser.has_section(section)
        for option in parser.options(section)
        if option.lower().replace("-", "_") == elsewhere
    ):
        raise _UnreadDeclaration("entry points the file does not list")
    setuptools, pbr = (
        list(parser[section].values()) if parser.has_section(section) else []
        for section in ("options.entry_points", "entry_points")
    )
    if any("%" in group for group in setuptools + pbr):
        raise _UnreadDeclaration("an interpolated group")
    texts = pbr + [text for group in setuptools for text in ([group] if "\n" in group else group.split(","))]
    lines = [line.strip() for text in texts for line in text.splitlines()]
    return [_object(line.partition("=")[2]) for line in lines if line and not line.startswith("#")]


def declared_entry_points(root: Path) -> tuple[tuple[SymbolId, ...], tuple[str, ...]]:
    """The objects the packaging at ``root`` declares as entry points, which the
    interpreter or a host application calls (``pyproject.toml``: ``[project.scripts]``,
    ``[project.gui-scripts]``, ``[project.entry-points]``, Poetry's ``scripts`` and
    ``plugins``, flit's ``scripts`` and ``entrypoints``, a build backend of the project;
    ``setup.cfg``: ``[options.entry_points]``, pbr's ``[entry_points]``), and the
    packaging files that could not be read in full, which may declare any. A file is read
    in full or not at all: what packaging refuses, or takes from elsewhere, says nothing
    of what may call the project, the entries beside it included."""

    declared: set[SymbolId] = set()
    unreadable: list[str] = []
    readers = {"pyproject.toml": _pyproject_objects, "hatch.toml": _hatch_objects, "setup.cfg": _setup_cfg_objects}
    for name, objects in readers.items():
        path = root / name
        try:
            # ``is_file`` says no, or raises, for a link that leads where it cannot look.
            if stat.S_ISREG(path.stat().st_mode):
                declared.update(objects(path.read_text(encoding="utf-8-sig")))
        except FileNotFoundError:
            continue
        # A ``ValueError`` is text that is not UTF-8, not TOML or in no format above, or an
        # integer of too many digits; tables nested too deep exhaust the stack.
        except (OSError, ValueError, RecursionError, configparser.Error):
            unreadable.append(name)
    return tuple(sorted(declared, key=str)), tuple(unreadable)
