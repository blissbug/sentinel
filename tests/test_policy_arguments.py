"""Strict JSON parsing and deterministic canonical form."""

import pytest

from sentinel.policy.arguments import (
    ArgumentsInvalid,
    canonicalize_arguments,
    parse_arguments,
)


def test_canonical_form_is_independent_of_key_order() -> None:
    first = parse_arguments(b'{"z":2,"a":1}')
    second = parse_arguments(b'{"a":1,"z":2}')
    assert canonicalize_arguments(first) == canonicalize_arguments(second) == b'{"a":1,"z":2}'


@pytest.mark.parametrize("raw", [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}', b'[]', b'\xff'])
def test_invalid_json_arguments_are_rejected(raw: bytes) -> None:
    with pytest.raises(ArgumentsInvalid):
        parse_arguments(raw)


def test_unicode_is_not_normalized() -> None:
    assert canonicalize_arguments({"x": "é"}) != canonicalize_arguments({"x": "e\u0301"})


def test_oversize_and_unsafe_integer_are_rejected() -> None:
    with pytest.raises(ArgumentsInvalid):
        parse_arguments(b'{"x":"' + b'a' * (256 * 1024) + b'"}')
    with pytest.raises(ArgumentsInvalid):
        canonicalize_arguments({"x": 2 ** 60})
