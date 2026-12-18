"""Canonical symbol identities (architecture §4.3).

A ``SymbolId`` names a Python object independently of how a file spells it: every way
of importing ``os.system`` yields ``python.os.system``. Framework models may live in
their own namespaces, such as ``flask.request.args``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class SymbolId:
    """A stable, import-style-independent, namespace-qualified dotted name.

    Its components are canonical ones (``python_component``): ``from_python_path`` and
    ``attribute`` build a symbol from names as the source writes them, escaping each
    once, so every way of naming one object gives one symbol. The constructor takes a
    canonical name as it is, as the models and the cache hold it."""

    canonical_name: str

    def __post_init__(self) -> None:
        components = self.canonical_name.split(".")
        if len(components) < 2:
            raise ValueError("a canonical symbol needs a namespace and a path")
        if not all(component.isidentifier() for component in components):
            raise ValueError(f"invalid canonical symbol: {self.canonical_name!r}")

    @classmethod
    def from_python_path(cls, path: str) -> SymbolId:
        normalized_path = path.removeprefix("python.")
        if not normalized_path or normalized_path.startswith("."):
            raise ValueError("a Python symbol path cannot be empty")
        return cls(f"python.{python_path(normalized_path)}")

    def attribute(self, name: str) -> SymbolId:
        """The symbol of attribute ``name``, as the source writes it, of this one."""

        if not name or "." in name:
            raise ValueError("an attribute name must be one non-empty component")
        return SymbolId(f"{self.canonical_name}.{python_component(name)}")

    def __str__(self) -> str:
        return self.canonical_name


# The prefix of an escaped component. Only an escaped component starts with it: an
# identifier that does is escaped too, so no escaped form equals an identifier kept.
_ESCAPE = "__esc_"


def python_component(part: str) -> str:
    """``part`` as one component of a canonical symbol, distinct for distinct parts. A
    project module's name need not be an identifier (``network-topologer``, ``2fa``),
    but its symbols must be valid ones, and ``my-sub`` and ``my_sub`` are two modules.

    An identifier is kept as it is, unless it starts with ``__esc_``. Any other part is
    escaped: ``__esc_`` then its characters, ASCII letters and digits as they are and
    every other one as ``_<hex code point>_``, so ``my-sub`` is ``__esc_my_2d_sub`` and
    ``2fa`` is ``__esc_2fa``. ``python_written`` reads an escaped part back."""

    if part.isidentifier() and not part.startswith(_ESCAPE):
        return part
    escaped = "".join(c if c.isascii() and c.isalnum() else f"_{ord(c):x}_" for c in part)
    return _ESCAPE + escaped


def python_written(component: str) -> str:
    """The part a canonical symbol component stands for, as ``python_component`` got
    it: an escaped component read back, any other as it is."""

    if not component.startswith(_ESCAPE):
        return component
    escaped, characters, index = component[len(_ESCAPE) :], [], 0
    while index < len(escaped):
        if escaped[index] == "_":
            end = escaped.index("_", index + 1)
            characters.append(chr(int(escaped[index + 1 : end], 16)))
            index = end + 1
        else:
            characters.append(escaped[index])
            index += 1
    return "".join(characters)


def python_path(dotted: str) -> str:
    """Each component of ``dotted`` as a canonical symbol component (``python_component``)."""

    return ".".join(python_component(part) for part in dotted.split("."))


def written_path(dotted: str) -> str:
    """Each component of a canonical path as the part it stands for (``python_written``),
    to show a project symbol as the project writes its module: ``pkg.my-sub.run``."""

    return ".".join(python_written(component) for component in dotted.split("."))
