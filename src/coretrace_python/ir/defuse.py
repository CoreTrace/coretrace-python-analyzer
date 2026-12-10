"""Def-use and use-def chains over SSA values (architecture §7)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar

from coretrace_python.analysis import AnalysisContext, AnyAnalysis, FunctionAnalysis
from coretrace_python.cfg import BlockId
from coretrace_python.hir import nodes
from coretrace_python.ir.model import Call, ForNext, FunctionIR, Instruction, Phi, Terminator, Value
from coretrace_python.ir.ssa import SSAAnalysis


@dataclass(frozen=True)
class Definition:
    """Where a value is defined: a parameter (no block), an instruction, or a terminator."""

    block: BlockId | None
    index: int | None


@dataclass(frozen=True)
class Use:
    """Where a value is used: an instruction index, or ``None`` for the terminator."""

    block: BlockId
    index: int | None


class DefUse:
    def __init__(
        self,
        definitions: Mapping[Value, Definition],
        uses: Mapping[Value, tuple[Use, ...]],
    ) -> None:
        self._definitions = MappingProxyType(dict(definitions))
        self._uses = MappingProxyType(dict(uses))

    def definition(self, value: Value) -> Definition:
        return self._definitions[value]

    def uses(self, value: Value) -> tuple[Use, ...]:
        return self._uses.get(value, ())


def def_use(function: FunctionIR) -> DefUse:
    definitions: dict[Value, Definition] = {}
    uses: dict[Value, list[Use]] = {}
    for parameter in function.parameters:
        definitions[parameter] = Definition(None, None)
    for block in function.blocks:
        for index, instruction in enumerate(block.instructions):
            if instruction.result is not None:
                definitions[instruction.result] = Definition(block.id, index)
            for operand in instruction.operands():
                uses.setdefault(operand, []).append(Use(block.id, index))
        terminator = block.terminator
        if isinstance(terminator, ForNext) and terminator.result is not None:
            definitions[terminator.result] = Definition(block.id, None)
        for operand in terminator.operands():
            uses.setdefault(operand, []).append(Use(block.id, None))
    return DefUse(definitions, {value: tuple(found) for value, found in uses.items()})


def invocations(function: FunctionIR, uses: DefUse, value: Value) -> tuple[Call, ...]:
    """The calls of ``function`` whose callee is ``value``, directly or through the phis
    that merge it on branches and loops, each once, in source order: where a callable
    value is invoked. A value stored, returned or passed on is not followed."""

    blocks = {block.id: block for block in function.blocks}
    found: dict[int, Call] = {}
    seen = {value}
    pending = [value]
    while pending:
        current = pending.pop()
        for use in uses.uses(current):
            if use.index is None:
                continue
            instruction = blocks[use.block].instructions[use.index]
            if isinstance(instruction, Phi) and instruction.result is not None and instruction.result not in seen:
                seen.add(instruction.result)
                pending.append(instruction.result)
            elif isinstance(instruction, Call) and instruction.callee == current:
                found[id(instruction)] = instruction
    return tuple(
        sorted(found.values(), key=lambda call: (call.location.start_line, call.location.start_column))
    )


def readers(function: FunctionIR, uses: DefUse, value: Value) -> tuple[tuple[Use, Instruction | Terminator], ...]:
    """Where ``function`` reads ``value``: each use with the instruction there, or the
    terminator of its block."""

    blocks = {block.id: block for block in function.blocks}
    return tuple(
        (use, blocks[use.block].terminator if use.index is None else blocks[use.block].instructions[use.index])
        for use in uses.uses(value)
    )


class DefUseAnalysis(FunctionAnalysis[DefUse]):
    name: ClassVar[str] = "ir.defuse"
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({SSAAnalysis})

    @classmethod
    def compute(cls, ctx: AnalysisContext, function: nodes.Function) -> DefUse:
        return def_use(ctx.get(SSAAnalysis, function))
