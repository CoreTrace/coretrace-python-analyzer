"""Persistent per-module cache (architecture §11, §38 Phase 10).

A module's results are stored under a key derived from everything they depend on: its
source text and identity, the engine, schema and plugin API versions, the plugins and
their code, the security models, the advisories, the dependency graph, and the keys of
the project modules it imports transitively. A module whose key is unchanged on a later
run is served from the cache: its summaries seed the project index, its call sites and
symbol reads serve the project plugins, what its calls pass and the functions it hands
on serve the parameter facts of the project, and its findings are reported as they were,
with the conditions that may withdraw them.
Entries are JSON, so a tampered or foreign file can never execute anything; an
unreadable entry is a miss.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from coretrace_python.findings import (
    Confidence,
    ConstantParameter,
    Finding,
    RelatedLocation,
    Severity,
)
from coretrace_python.interprocedural import (
    Arguments,
    CallArguments,
    CallSite,
    Cleared,
    ConstantArgument,
    ExternalCall,
    ExternalSymbol,
    FunctionSummary,
    KnownFunction,
    ModuleFunction,
    ModuleGraph,
    Mutation,
    NonlocalWrite,
    ParameterArgument,
    Passed,
    PassedArguments,
    PriorCall,
    SymbolRead,
    Target,
    UnknownArgument,
    UnknownTarget,
)
from coretrace_python.semantic.symbols import SymbolId
from coretrace_python.source import FileLocation, Location, SourceId, SourceSpan

# Cached summaries from earlier versions preserve unstable external-call
# insertion order. They must be recomputed with canonical ordering (#261).
# Findings carry their related locations from format 18 on (#271). A module's key holds
# the names it is imported by from format 19 on (#264). A module keeps what its calls pass
# and the functions it hands on, and findings their conditions, from format 20 on. The
# project symbols of a module whose name is not made of identifiers are escaped without
# collision from format 21 on (#295): an entry naming ``pkg.my-sub`` as ``pkg.my_sub``
# would merge it with that one.
CACHE_FORMAT = 21


@dataclass(frozen=True)
class CachedModule:
    """Everything a later run needs from one module without lowering it again."""

    functions: tuple[ModuleFunction, ...]
    summaries: Mapping[str, FunctionSummary]
    sites: tuple[CallSite, ...]
    findings: tuple[Finding, ...]
    reads: tuple[SymbolRead, ...] = ()
    arguments: CallArguments = field(default_factory=CallArguments)

    def __post_init__(self) -> None:
        object.__setattr__(self, "summaries", MappingProxyType(dict(self.summaries)))


# --------------------------------------------------------------------------- keys


def fingerprint(*parts: str) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8", "surrogatepass"))  # a file name may be in no encoding
        digest.update(b"\0")
    return digest.hexdigest()


def directory_fingerprint(directory: Path) -> str:
    """A digest of every file under ``directory``, so an edited plugin misses: its code,
    its manifest and the rule or advisory data it ships in any format. Bytecode and
    hidden files are not part of what the plugin does."""

    parts: list[str] = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if not path.is_file() or any(p == "__pycache__" or p.startswith(".") for p in relative.parts):
            continue
        parts.append(str(relative))
        parts.append(path.read_bytes().hex())
    return fingerprint(*parts)


def module_keys(graph: ModuleGraph, own: Mapping[str, str]) -> dict[str, str]:
    """The key of each module: its own key plus those of every module it imports,
    transitively, so a change anywhere below a module misses for that module too."""

    keys: dict[str, str] = {}
    for name in graph.modules:
        closure: set[str] = set()
        pending = [name]
        while pending:
            current = pending.pop()
            for imported in graph.imports(current):
                if imported in own and imported not in closure and imported != name:
                    closure.add(imported)
                    pending.append(imported)
        keys[name] = fingerprint(own[name], *(own[m] for m in sorted(closure)))
    return keys


# --------------------------------------------------------------------------- store


class ProjectCache:
    """A directory of JSON entries, one per module key."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def load(self, key: str) -> CachedModule | None:
        path = self.directory / f"{key}.json"
        try:
            with path.open(encoding="utf-8") as handle:
                return decode(json.load(handle))
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            return None

    def store(self, key: str, module: CachedModule) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{key}.json"
        temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temporary.write_text(json.dumps(encode(module)), encoding="utf-8")
        temporary.replace(path)


# --------------------------------------------------------------------------- codec


def encode(module: CachedModule) -> dict[str, Any]:
    return {
        "format": CACHE_FORMAT,
        "functions": [[f.name, _encode_span(f.span), f.entry_point, list(f.aliases)] for f in module.functions],
        "summaries": {name: _encode_summary(s) for name, s in module.summaries.items()},
        "sites": [_encode_site(site) for site in module.sites],
        "findings": [_encode_finding(finding) for finding in module.findings],
        "reads": [[r.function, _encode_span(r.location), str(r.symbol)] for r in module.reads],
        "arguments": _encode_call_arguments(module.arguments),
    }


def decode(data: Mapping[str, Any]) -> CachedModule:
    if data["format"] != CACHE_FORMAT:
        raise ValueError(f"unsupported cache format {data['format']!r}")
    return CachedModule(
        tuple(_decode_function(function) for function in data["functions"]),
        {_string(name): _decode_summary(s) for name, s in data["summaries"].items()},
        tuple(_decode_site(site) for site in data["sites"]),
        tuple(_decode_finding(finding) for finding in data["findings"]),
        tuple(_decode_read(read) for read in data["reads"]),
        _decode_call_arguments(data["arguments"]),
    )


def _string(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError(f"expected a string, got {value!r}")
    return value


def _integer(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"expected an integer, got {value!r}")
    return value


def _indices(values: Any) -> frozenset[int]:
    return frozenset(_integer(v) for v in values)


def _encode_span(span: SourceSpan) -> list[Any]:
    return [str(span.source_id), span.start_line, span.start_column, span.end_line, span.end_column]


def _encode_location(location: Location) -> Any:
    if isinstance(location, FileLocation):
        return {
            "file": str(location.source_id),
            "pointer": location.pointer,
            "digest": location.digest,
        }
    return _encode_span(location)


def _decode_location(data: Any) -> Location:
    if isinstance(data, Mapping):
        return FileLocation(
            SourceId(_string(data["file"])), _string(data["pointer"]), _string(data["digest"])
        )
    return _decode_span(data)


def _decode_span(data: Any) -> SourceSpan:
    file, line, column, end_line, end_column = data
    return SourceSpan(
        SourceId(_string(file)),
        _integer(line),
        _integer(column),
        None if end_line is None else _integer(end_line),
        None if end_column is None else _integer(end_column),
    )


def _decode_function(data: Any) -> ModuleFunction:
    name, span, entry_point, aliases = data
    return ModuleFunction(
        _string(name),
        _decode_span(span),
        None if entry_point is None else _string(entry_point),
        tuple(_string(alias) for alias in aliases),
    )


def _decode_read(data: Any) -> SymbolRead:
    function, span, symbol = data
    return SymbolRead(_string(function), _decode_span(span), SymbolId(_string(symbol)))


def _encode_finding(finding: Finding) -> dict[str, Any]:
    return {
        "rule": finding.rule_id,
        "message": finding.message,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "span": _encode_location(finding.span),
        "function": finding.function,
        "metadata": dict(finding.metadata),
        "related": [[_encode_span(r.span), r.message] for r in finding.related],
        "unless": [[_encode_span(c.function), c.index] for c in finding.unless],
    }


def _decode_finding(data: Mapping[str, Any]) -> Finding:
    function = data["function"]
    return Finding(
        _string(data["rule"]),
        _string(data["message"]),
        Severity(data["severity"]),
        Confidence(data["confidence"]),
        _decode_location(data["span"]),
        None if function is None else _string(function),
        {_string(k): _string(v) for k, v in data["metadata"].items()},
        tuple(RelatedLocation(_decode_span(span), _string(message)) for span, message in data["related"]),
        tuple(ConstantParameter(_decode_span(span), _integer(index)) for span, index in data["unless"]),
    )


def _encode_call(call: ExternalCall) -> dict[str, Any]:
    return {
        "symbol": str(call.symbol),
        "arguments": [sorted(deps) for deps in call.argument_dependencies],
        "keywords": [[name, sorted(deps)] for name, deps in call.keyword_dependencies],
        "location": _encode_span(call.location),
        "call_site": None if call.call_site is None else _encode_span(call.call_site),
        "given": _encode_arguments(call.arguments),
        "argument_cleared": [_encode_cleared(c) for c in call.argument_cleared],
        "keyword_cleared": [_encode_cleared(c) for c in call.keyword_cleared],
        "invoked_at": None if call.invoked_at is None else _encode_span(call.invoked_at),
    }


def _decode_call(data: Mapping[str, Any]) -> ExternalCall:
    site = data["call_site"]
    invoked_at = data["invoked_at"]
    return ExternalCall(
        SymbolId(_string(data["symbol"])),
        tuple(_indices(deps) for deps in data["arguments"]),
        tuple((None if name is None else _string(name), _indices(deps)) for name, deps in data["keywords"]),
        _decode_span(data["location"]),
        None if site is None else _decode_span(site),
        _decode_arguments(data["given"]),
        tuple(_decode_cleared(c) for c in data["argument_cleared"]),
        tuple(_decode_cleared(c) for c in data["keyword_cleared"]),
        None if invoked_at is None else _decode_span(invoked_at),
    )


def _encode_cleared(cleared: Cleared) -> list[list[int]]:
    return [[parameter, bits] for parameter, bits in cleared]


def _decode_cleared(data: Any) -> Cleared:
    return tuple((_integer(parameter), _integer(bits)) for parameter, bits in data)


def _encode_summary(summary: FunctionSummary) -> dict[str, Any]:
    return {
        "name": summary.name,
        "parameters": summary.parameters,
        "returns": sorted(summary.return_dependencies),
        "external_calls": [_encode_call(call) for call in summary.external_calls],
        "unsupported": summary.unsupported,
        "return_externals": sorted(str(s) for s in summary.return_externals),
        "mutations": [
            {
                "parameter": m.parameter,
                "field": m.field,
                "dependencies": sorted(m.dependencies),
                "externals": sorted(str(s) for s in m.externals),
            }
            for m in summary.mutations
        ],
        "side_effects": sorted(summary.side_effects),
        "nonlocal_writes": [
            {
                "name": w.name,
                "dependencies": sorted(w.dependencies),
                "externals": sorted(str(s) for s in w.externals),
                "kept": w.kept,
            }
            for w in summary.nonlocal_writes
        ],
        "static": summary.static,
        "return_cleared": _encode_cleared(summary.return_cleared),
    }


def _decode_summary(data: Mapping[str, Any]) -> FunctionSummary:
    return FunctionSummary(
        _string(data["name"]),
        _integer(data["parameters"]),
        _indices(data["returns"]),
        tuple(_decode_call(call) for call in data["external_calls"]),
        bool(data["unsupported"]),
        frozenset(SymbolId(_string(s)) for s in data["return_externals"]),
        tuple(
            Mutation(
                _integer(m["parameter"]),
                _string(m["field"]),
                _indices(m["dependencies"]),
                frozenset(SymbolId(_string(s)) for s in m["externals"]),
            )
            for m in data["mutations"]
        ),
        frozenset(_string(name) for name in data["side_effects"]),
        tuple(
            NonlocalWrite(
                _string(w["name"]),
                _indices(w["dependencies"]),
                frozenset(SymbolId(_string(s)) for s in w["externals"]),
                bool(w["kept"]),
            )
            for w in data["nonlocal_writes"]
        ),
        bool(data["static"]),
        _decode_cleared(data["return_cleared"]),
    )


def _encode_target(target: Target) -> dict[str, Any]:
    if isinstance(target, KnownFunction):
        return {"kind": "known", "name": target.name}
    if isinstance(target, ExternalSymbol):
        return {"kind": "external", "symbol": str(target.symbol)}
    return {"kind": "unknown"}


def _decode_target(data: Mapping[str, Any]) -> Target:
    kind = data["kind"]
    if kind == "known":
        return KnownFunction(_string(data["name"]))
    if kind == "external":
        return ExternalSymbol(SymbolId(_string(data["symbol"])))
    if kind == "unknown":
        return UnknownTarget()
    raise ValueError(f"unknown call target kind {kind!r}")


def _encode_site(site: CallSite) -> dict[str, Any]:
    return {
        "caller": site.caller,
        "location": _encode_span(site.location),
        "target": _encode_target(site.target),
        "arguments": _encode_arguments(site.arguments),
        "prior": None
        if site.prior_calls is None
        else [
            [str(p.symbol), _encode_span(p.location), _encode_arguments(p.arguments), p.dominates]
            for p in site.prior_calls
        ],
    }


def _decode_site(data: Mapping[str, Any]) -> CallSite:
    prior = data["prior"]
    return CallSite(
        _string(data["caller"]),
        _decode_span(data["location"]),
        _decode_target(data["target"]),
        _decode_arguments(data["arguments"]),
        None if prior is None else tuple(_decode_prior(entry) for entry in prior),
    )


def _decode_prior(data: Any) -> PriorCall:
    symbol, span, arguments, dominates = data
    if not isinstance(dominates, bool):
        raise TypeError(f"expected a boolean, got {dominates!r}")
    return PriorCall(SymbolId(_string(symbol)), _decode_span(span), _decode_arguments(arguments), dominates)


def _encode_arguments(arguments: Arguments) -> dict[str, Any]:
    return {
        "positional": list(arguments.positional),
        "keywords": [[name, value] for name, value in arguments.keywords],
        "unpacked": arguments.unpacked,
        "keyword_unpacked": arguments.keyword_unpacked,
    }


def _decode_arguments(data: Mapping[str, Any]) -> Arguments:
    def denoted(value: Any) -> str | None:
        return None if value is None else _string(value)

    unpacked, keyword_unpacked = data["unpacked"], data["keyword_unpacked"]
    if not isinstance(unpacked, bool) or not isinstance(keyword_unpacked, bool):
        raise TypeError(f"expected booleans, got {unpacked!r} and {keyword_unpacked!r}")
    return Arguments(
        tuple(denoted(value) for value in data["positional"]),
        tuple((_string(name), denoted(value)) for name, value in data["keywords"]),
        unpacked,
        keyword_unpacked,
    )


def _encode_passed(passed: Passed) -> Any:
    """``None`` for an unknown value, the index of a parameter, or a constant as a list
    holding its text, so a parameter and a constant never read alike."""

    if isinstance(passed, ParameterArgument):
        return passed.index
    if isinstance(passed, ConstantArgument):
        return [passed.text]
    return None


def _decode_passed(data: Any) -> Passed:
    if data is None:
        return UnknownArgument()
    if isinstance(data, list):
        (text,) = data
        return ConstantArgument(None if text is None else _string(text))
    return ParameterArgument(_integer(data))


def _encode_call_arguments(arguments: CallArguments) -> dict[str, Any]:
    return {
        "calls": [
            [
                call.caller,
                _encode_span(call.location),
                [_encode_passed(p) for p in call.positional],
                [[name, _encode_passed(p)] for name, p in call.keywords],
            ]
            for call in arguments.calls
        ],
        "escaping": sorted(arguments.escaping),
        "escaping_symbols": sorted(str(s) for s in arguments.escaping_symbols),
        "inspected_symbols": sorted(str(s) for s in arguments.inspected_symbols),
        "reflective": arguments.reflective,
        "dynamic": arguments.dynamic,
    }


def _decode_call_arguments(data: Mapping[str, Any]) -> CallArguments:
    reflective, dynamic = data["reflective"], data["dynamic"]
    if not isinstance(reflective, bool) or not isinstance(dynamic, bool):
        raise TypeError(f"expected booleans, got {reflective!r} and {dynamic!r}")
    return CallArguments(
        tuple(
            PassedArguments(
                _string(caller),
                _decode_span(location),
                tuple(_decode_passed(p) for p in positional),
                tuple((_string(name), _decode_passed(p)) for name, p in keywords),
            )
            for caller, location, positional, keywords in data["calls"]
        ),
        frozenset(_string(name) for name in data["escaping"]),
        frozenset(SymbolId(_string(s)) for s in data["escaping_symbols"]),
        frozenset(SymbolId(_string(s)) for s in data["inspected_symbols"]),
        reflective,
        dynamic,
    )
