"""The components of project symbols (issue #295): distinct for distinct module names,
valid in a ``SymbolId``, ordinary identifiers kept, and readable back."""

from __future__ import annotations

import itertools
import random
from pathlib import Path

import pytest

from coretrace_python import engine
from coretrace_python.interprocedural import project_symbol
from coretrace_python.semantic.identity import (
    SymbolId,
    python_component,
    python_written,
    written_path,
)

TRICKY = (
    "my-sub",
    "my_sub",
    "my.sub",
    "2fa",
    "_2fa",
    "__esc_2fa",
    "__esc_my_2d_sub",
    "__esc_",
    "__esc",
    "_esc_my_2d_sub",
    "my_2d_sub",
    "a-b-c",
    "a_2d_b",
    "<module>",
    "_module_",
    "<body>",
    "café",
    "naïve-mode",
    "日本",
    "x y",
    "",
    "_",
    "__init__",
    "ABC-def",
)


def test_ordinary_identifiers_are_kept() -> None:
    for part in ("app", "views", "Ping", "get", "my_sub", "_2fa", "__init__", "café"):
        assert python_component(part) == part
    assert project_symbol("app.views", "Ping.get") == SymbolId("python.app.views.Ping.get")


def test_a_dash_and_an_underscore_name_two_modules() -> None:
    assert project_symbol("pkg.my-sub.helper", "run") != project_symbol("pkg.my_sub.helper", "run")


def test_a_leading_digit_and_a_leading_underscore_name_two_modules() -> None:
    assert python_component("2fa") != python_component("_2fa")


def test_a_name_that_looks_escaped_is_escaped_in_turn() -> None:
    escaped = python_component("my-sub")

    assert python_component(escaped) != escaped
    assert python_written(python_component(escaped)) == escaped


def test_every_component_is_valid_and_reads_back() -> None:
    for part in TRICKY:
        component = python_component(part)
        assert component.isidentifier(), part
        assert SymbolId(f"python.{component}.f").canonical_name.split(".")[1] == component
        assert python_written(component) == part


def test_no_two_names_share_a_component() -> None:
    generator = random.Random(295)
    alphabet = "-_.2de sc<>xé"
    names = set(TRICKY)
    names |= {"".join(generator.choice(alphabet) for _ in range(generator.randint(0, 8))) for _ in range(20000)}
    names |= {"".join(p) for p in itertools.product("-_2e", repeat=4)}
    names |= {f"__esc_{name}" for name in list(names)[:2000]}

    components = {python_component(name) for name in names}

    assert len(components) == len(names)


def test_a_project_path_reads_back_as_the_project_writes_it() -> None:
    assert written_path("pkg.__esc_my_2d_sub.helper.run") == "pkg.my-sub.helper.run"
    assert written_path("app.views.Ping.get") == "app.views.Ping.get"


def test_every_construction_names_one_object_with_one_symbol() -> None:
    target = project_symbol("helper", "__esc_run")

    assert SymbolId.from_python_path("helper").attribute("__esc_run") == target
    assert SymbolId.from_python_path("helper.__esc_run") == target
    assert target.canonical_name == f"python.helper.{python_component('__esc_run')}"
    assert SymbolId.from_python_path("pkg.my-sub.helper").attribute("run") == project_symbol("pkg.my-sub.helper", "run")
    assert SymbolId.from_python_path("helper").attribute("C").attribute("__esc_run__") == project_symbol("helper", "C.__esc_run__")


def test_a_canonical_symbol_is_taken_as_it_is() -> None:
    escaped = project_symbol("helper", "__esc_run")

    assert SymbolId(escaped.canonical_name) == escaped


RESERVED = "import os\ndef __esc_run(command):\n    os.system(command)\n"
CALLS = {
    "ordinary": ("import os\ndef run(command):\n    os.system(command)\n", "import helper\ndef view():\n    helper.run(input())\n", "helper.run"),
    "attribute": (RESERVED, "import helper\ndef view():\n    helper.__esc_run(input())\n", "helper.__esc_run"),
    "from import": (RESERVED, "from helper import __esc_run\ndef view():\n    __esc_run(input())\n", "helper.__esc_run"),
    "method": (
        "import os\nclass C:\n    @staticmethod\n    def __esc_run__(command):\n        os.system(command)\n",
        "from helper import C\ndef view():\n    C.__esc_run__(input())\n",
        "helper.C.__esc_run__",
    ),
}


@pytest.mark.parametrize("form", list(CALLS))
def test_a_call_reaches_its_function_however_it_is_named(tmp_path: Path, form: str) -> None:
    helper, app, through = CALLS[form]
    (tmp_path / "helper.py").write_text(helper, encoding="utf-8")
    (tmp_path / "app.py").write_text(app, encoding="utf-8")

    findings = engine.analyze_project(tmp_path, [engine.BUNDLED_PLUGINS]).findings

    assert [(f.rule_id, Path(str(f.span.source_id)).name, f.span.start_line) for f in findings] == [
        ("command-injection", "app.py", 3)
    ]
    assert f"through {through}" in findings[0].message
