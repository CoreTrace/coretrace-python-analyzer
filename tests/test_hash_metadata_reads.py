"""``weak-crypto`` reports a broken hash algorithm used to hash: ``hashlib.sha1(data)``,
or an empty one that is updated, digested or passed on."""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine
from coretrace_python.source import SourceManager

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"


def weak_crypto(text: str) -> list[int]:
    findings = engine.check(SourceManager().add_source("app/hashes.py", text), [PLUGINS])
    return [f.span.start_line for f in findings if f.rule_id == "weak-crypto"]


def test_a_hash_of_data_is_reported() -> None:
    assert weak_crypto("import hashlib\ndef f(data):\n    return hashlib.sha1(data).hexdigest()\n") == [3]
