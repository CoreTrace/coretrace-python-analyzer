"""Normalized findings (architecture §23).

A finding references lightweight data only: a rule, a message, a source span and the
name of the enclosing function. It never carries CFG or taint-path copies; those are
reconstructed at report time.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType

from coretrace_python.source import Location, SourceSpan

FINDING_SCHEMA_VERSION = 1


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Position in the order of severities, ``INFO`` lowest, ``CRITICAL`` highest."""

        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


class Confidence(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


def _no_metadata() -> Mapping[str, str]:
    return MappingProxyType({})


@dataclass(frozen=True)
class RelatedLocation:
    """Another place a finding involves, such as the sink a flow reaches inside a project
    function, with a short message saying what happens there."""

    span: SourceSpan
    message: str


@dataclass(frozen=True)
class ConstantParameter:
    """That every call of the function defined at ``function`` passes a constant of a
    built-in type as its parameter ``index``, counted in the order of its definition."""

    function: SourceSpan
    index: int


@dataclass(frozen=True)
class Finding:
    rule_id: str
    message: str
    severity: Severity
    confidence: Confidence
    # A verified range of lines, or a file location when the line is not established.
    span: Location
    function: str | None = None
    metadata: Mapping[str, str] = field(default_factory=_no_metadata)
    related: tuple[RelatedLocation, ...] = ()
    # What withdraws the finding once the project establishes all of it: the rule judged
    # the code safe if these parameters only ever receive constants. Evidence for the
    # engine, which reports and baselines leave out.
    unless: tuple[ConstantParameter, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))
