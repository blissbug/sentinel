"""M1 acceptance tests for API-key generation and digest verification."""

import base64
import hashlib
import hmac

import pytest

from sentinel.identity.keys import digest_key, generate_key, verify_key


@pytest.mark.parametrize("kind", ["exec", "admin"])
def test_generated_key_has_expected_format_and_entropy(kind: str) -> None:
    key = generate_key(kind)
    marker, actual_kind, prefix, secret = key.split("_", 3)

    assert marker == "snl"
    assert actual_kind == kind
    assert len(prefix) == 12
    assert prefix.isascii() and prefix.isalnum()
    assert len(base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))) == 32


def test_generated_keys_are_distinct() -> None:
    assert generate_key("exec") != generate_key("exec")


def test_unrecognized_key_kind_is_rejected() -> None:
    with pytest.raises(ValueError):
        generate_key("other")


def test_FR_AUTH_01_digest_uses_hmac_sha256_over_the_complete_key() -> None:
    key = generate_key("exec")
    pepper = b"test-pepper"
    expected = hmac.digest(pepper, key.encode("utf-8"), hashlib.sha256)

    assert digest_key(key, pepper) == expected


def test_verify_rejects_tampering_and_wrong_pepper() -> None:
    key = generate_key("admin")
    pepper = b"test-pepper"
    digest = digest_key(key, pepper)

    assert verify_key(key, pepper, digest)
    assert not verify_key(key + "x", pepper, digest)
    assert not verify_key(key, b"different-pepper", digest)


def test_verify_uses_constant_time_comparison(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[bytes, bytes]] = []
    compare = hmac.compare_digest

    def record_comparison(left: bytes, right: bytes) -> bool:
        calls.append((left, right))
        return compare(left, right)

    monkeypatch.setattr(hmac, "compare_digest", record_comparison)
    key = generate_key("exec")
    digest = digest_key(key, b"test-pepper")
    assert verify_key(key, b"test-pepper", digest)
    assert calls == [(digest, digest)]
