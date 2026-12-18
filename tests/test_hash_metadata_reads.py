"""``weak-crypto`` reports a broken hash algorithm used to hash: ``hashlib.sha1(data)``,
or an empty one that is updated, digested or passed on. ``hashlib.sha1().digest_size``
only reads a property of the algorithm, such as the length of a salt, and hashes
nothing."""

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


def test_an_empty_hash_updated_then_digested_is_reported() -> None:
    text = "import hashlib\ndef f(data):\n    h = hashlib.md5()\n    h.update(data)\n    return h.hexdigest()\n"

    assert weak_crypto(text) == [3]


def test_an_empty_hash_returned_is_reported() -> None:
    assert weak_crypto("import hashlib\ndef f():\n    return hashlib.sha1()\n") == [3]


def test_an_empty_hash_whose_size_is_read_and_which_is_then_updated_is_reported() -> None:
    text = "import hashlib\ndef f(data):\n    h = hashlib.sha1()\n    size = h.digest_size\n    h.update(data)\n    return size\n"

    assert weak_crypto(text) == [3]


def test_the_digest_size_of_an_empty_hash_is_not_reported() -> None:
    text = "import hashlib\nimport os\ndef salt():\n    return os.urandom(hashlib.sha1().digest_size)\n"

    assert weak_crypto(text) == []


def test_reading_the_block_size_or_the_name_of_an_empty_hash_is_not_reported() -> None:
    text = "from hashlib import md5, sha1\ndef sizes():\n    return md5().block_size, sha1().name\n"

    assert weak_crypto(text) == []


def test_a_salt_length_checked_against_the_digest_size_is_not_reported() -> None:
    text = "from hashlib import sha1\ndef check(salt):\n    assert len(salt) == sha1().digest_size\n"

    assert weak_crypto(text) == []
