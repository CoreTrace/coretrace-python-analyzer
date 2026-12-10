"""A private key is a secret when its PEM block holds key content."""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine
from coretrace_python.findings import Finding
from coretrace_python.source import SourceManager

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"

# A throwaway P-256 key generated for these tests only.
PLAIN_KEY = (
    '-----BEGIN EC PRIVATE KEY-----\n'
    'MHcCAQEEIFqJVLiE+flHqOOuDYWNwCkORR/INNKUZJvDzSwyHoedoAoGCCqGSM49\n'
    'AwEHoUQDQgAEscmb0yjmehVZeIpuPptuigdfSAAtHTGVGOtInkOLTgCbIcgt8wJI\n'
    'd41q54Wn8Rv6X+EqWnVErfCVNEV6KhghCw==\n'
    '-----END EC PRIVATE KEY-----\n'
)


def private_keys(text: str) -> list[tuple[str, int]]:
    findings: tuple[Finding, ...] = engine.check(SourceManager().add_source("app/keys.py", text), [PLUGINS])
    return [
        (f.rule_id, f.span.start_line)
        for f in findings
        if f.rule_id == "hardcoded-secret" and f.metadata.get("provider") == "private-key"
    ]


def test_a_private_key_with_its_content_is_reported() -> None:
    assert private_keys(f"KEY = {PLAIN_KEY!r}\n") == [("hardcoded-secret", 1)]
