"""Construct Redis keys without exposing raw client addresses."""

import hashlib


def auth_failures(client_address: str) -> str:
    """Return the global pre-authentication throttle key for a client address."""
    return "sentinel:auth-fail:" + hashlib.sha256(client_address.encode("utf-8")).hexdigest()
