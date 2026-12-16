"""Acceptance tests for the baseline structured log redactor."""

import pytest

from sentinel.dlp.redactor import CANARY, REDACTED, redact


def test_sensitive_keys_ignore_case_and_redact_entire_value() -> None:
    event = {"event": "login", "API_Key": "private", "password": 123, "Authorization": "Bearer private"}
    assert redact(event) == {"event": "login", "API_Key": REDACTED, "password": REDACTED,
                             "Authorization": REDACTED}


def test_nested_values_and_canary_strings_are_redacted_without_mutation() -> None:
    event = {"items": [{"token": "private"}, {"message": f"before {CANARY} after {CANARY}"}]}
    assert redact(event) == {"items": [{"token": REDACTED},
                                        {"message": f"before {REDACTED} after {REDACTED}"}]}
    assert event == {"items": [{"token": "private"}, {"message": f"before {CANARY} after {CANARY}"}]}


@pytest.mark.parametrize("kind", ["exec", "admin"])
def test_sentinel_keys_inside_messages_are_redacted(kind: str) -> None:
    key = f"snl_{kind}_{'a' * 12}_{'b' * 43}="
    assert redact({"message": f"failed credential {key}"}) == {"message": f"failed credential {REDACTED}"}


@pytest.mark.parametrize("value", [None, True, 0, 3.5, "ordinary text", [], {}])
def test_safe_json_values_are_preserved(value: object) -> None:
    assert redact(value) == value


@pytest.mark.parametrize("value", [{1: "value"}, {"nested": {2: "value"}}, ("tuple",), object()])
def test_unsupported_values_are_rejected(value: object) -> None:
    with pytest.raises(TypeError):
        redact(value)
