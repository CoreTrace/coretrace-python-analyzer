"""The parts of an f-string nested in a format specification stay parts, and each names
the part it specifies: ``format`` hands their text to that part's ``__format__``."""

from __future__ import annotations

from coretrace_python.frontend import build_hir
from coretrace_python.hir import nodes
from coretrace_python.ir.lowering import lower_module
from coretrace_python.ir.model import BuildString
from coretrace_python.source import SourceManager

TEXT = "def f(x, width, fill, n):\n    return f'{x:{fill}>{width}} and {n:3}'\n"


def test_each_part_of_an_f_string_names_the_part_whose_specification_holds_it() -> None:
    (function,) = build_hir(SourceManager().add_source("f.py", TEXT)).body
    assert isinstance(function, nodes.Function)
    (returned,) = function.body
    assert isinstance(returned, nodes.Return) and isinstance(returned.value, nodes.FormattedString)
    text = returned.value

    names = [p.identifier if isinstance(p, nodes.Name) else p.value for p in text.parts]  # type: ignore[union-attr]
    assert names == ["x", "fill", "width", " and ", "n"]
    assert text.spec_of == (None, 0, 0, None, None)


def test_build_string_keeps_the_specification_of_each_part() -> None:
    module = lower_module(build_hir(SourceManager().add_source("f.py", TEXT)))
    (built,) = (
        i
        for function in module.functions
        for block in function.blocks
        for i in block.instructions
        if isinstance(i, BuildString)
    )

    assert built.spec_of == (None, 0, 0, None, None)
