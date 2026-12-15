"""Strict parsing and canonicalization of tool argument objects."""

import json
from collections.abc import Mapping
from typing import Any, cast

import rfc8785

MAX_ARGUMENT_BYTES = 256 * 1024


class ArgumentsInvalid(ValueError):
    """Tool arguments cannot be parsed or represented safely."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ArgumentsInvalid("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ArgumentsInvalid("non-finite JSON number")


def parse_arguments(raw: bytes) -> dict[str, object]:
    """Parse one bounded UTF-8 JSON object, rejecting duplicates and non-finite numbers."""
    if len(raw) > MAX_ARGUMENT_BYTES:
        raise ArgumentsInvalid("arguments are too large")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        if not isinstance(value, dict):
            raise ArgumentsInvalid("arguments must be an object")
        canonicalize_arguments(value)
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ArgumentsInvalid("invalid JSON arguments") from exc


def canonicalize_arguments(arguments: Mapping[str, object]) -> bytes:
    """Return RFC 8785 canonical bytes without normalizing string values."""
    try:
        canonical = rfc8785.dumps(cast(Any, dict(arguments)))
        if len(canonical) > MAX_ARGUMENT_BYTES:
            raise ArgumentsInvalid("arguments are too large")
        return canonical
    except (rfc8785.CanonicalizationError, TypeError, ValueError, RecursionError) as exc:
        raise ArgumentsInvalid("arguments cannot be canonicalized") from exc
