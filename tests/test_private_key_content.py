"""A private key is a secret when its PEM block holds key content: a header alone, as
in ``line == "-----BEGIN RSA PRIVATE KEY-----"``, names a format and holds no key."""

from __future__ import annotations

from pathlib import Path

from coretrace_python import engine
from coretrace_python.findings import Finding
from coretrace_python.source import SourceManager

PLUGINS = Path(__file__).resolve().parent.parent / "src" / "coretrace_python" / "bundled"

# Throwaway P-256 keys generated for these tests only, the second encrypted with the
# legacy PEM headers (``Proc-Type``, ``DEK-Info``).
PLAIN_KEY = (
    '-----BEGIN EC PRIVATE KEY-----\n'
    'MHcCAQEEIFqJVLiE+flHqOOuDYWNwCkORR/INNKUZJvDzSwyHoedoAoGCCqGSM49\n'
    'AwEHoUQDQgAEscmb0yjmehVZeIpuPptuigdfSAAtHTGVGOtInkOLTgCbIcgt8wJI\n'
    'd41q54Wn8Rv6X+EqWnVErfCVNEV6KhghCw==\n'
    '-----END EC PRIVATE KEY-----\n'
)
LEGACY_ENCRYPTED_KEY = (
    '-----BEGIN EC PRIVATE KEY-----\n'
    'Proc-Type: 4,ENCRYPTED\n'
    'DEK-Info: AES-128-CBC,806734EAAA5D8FB93A1E4527E9B55BFD\n'
    '\n'
    'QZ8Aht3rHdhumIBnmRjUMxJlIxyOA5W6R7Ulj8S3w8aBEEP6CiU/TlUy3f+wHArz\n'
    'N9A31rZKAn5ntGg3feiGbHVPpRzdv9N0m0SRJ33KC7DkerWuJnYsjrgwTR6nO4mG\n'
    'F3WWEAXEUF+eRzyYE1mUdTwjS99b6sa33+pF4deOPCY=\n'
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


def test_an_encrypted_private_key_with_pem_headers_is_reported() -> None:
    assert private_keys(f"KEY = {LEGACY_ENCRYPTED_KEY!r}\n") == [("hardcoded-secret", 1)]


def test_a_private_key_written_with_escaped_newlines_is_reported() -> None:
    escaped = PLAIN_KEY.replace("\n", "\\n")

    assert private_keys(f"KEY = {escaped!r}\n") == [("hardcoded-secret", 1)]


def test_a_header_compared_with_a_line_read_is_not_a_key() -> None:
    text = 'def is_rsa(fh):\n    return fh.readline()[:-1] == "-----BEGIN RSA PRIVATE KEY-----"\n'

    assert private_keys(text) == []


def test_a_block_without_content_is_not_a_key() -> None:
    assert private_keys('KEY = "-----BEGIN PRIVATE KEY-----\\n-----END PRIVATE KEY-----\\n"\n') == []


def test_a_block_whose_content_is_a_placeholder_is_not_a_key() -> None:
    assert private_keys('KEY = "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n"\n') == []
