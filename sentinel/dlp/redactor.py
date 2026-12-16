"""Baseline redaction of structured values before they reach log sinks."""

import re

REDACTED = "[REDACTED]"
SENSITIVE_KEYS = frozenset({"password", "api_key", "authorization", "secret", "token"})
CANARY = "sentinel-canary-secret"
_SENTINEL_KEY = re.compile(r"snl_(?:exec|admin)_[A-Za-z0-9]{12}_[A-Za-z0-9_-]{43}=")


def redact(value: object) -> object:
    """Return a redacted copy of a JSON-like value without modifying the input.

    Replace the entire value of a sensitive dictionary key, ignoring case.
    Recursively process other dictionary values and list elements. Replace each
    occurrence of CANARY and Sentinel API keys inside strings with REDACTED. Preserve other JSON
    values. Raise TypeError for non-string dictionary keys or unsupported types.

    Structlog uses this helper; other output sinks still require integration.
    """
    if isinstance(value,dict):
        cleaned: dict[str, object] = {}
        for key,item in value.items():
            if isinstance(key,str):
                if key.lower() in SENSITIVE_KEYS:
                    cleaned[key] = REDACTED
                else:
                    cleaned[key] = redact(item)
            else:
                raise TypeError
        return cleaned
    elif isinstance(value,str):
        return _SENTINEL_KEY.sub(REDACTED, value.replace(CANARY, REDACTED))
    elif isinstance(value,list):
        cleaned_items = []
        for item in value:
            cleaned_items.append(redact(item))
        return cleaned_items
    elif isinstance(value, (int, float, bool)) or value is None:
        return value
    else:
        raise TypeError
