"""Key kinds and human roles must not be interchangeable."""

from uuid import UUID

import pytest
from fastapi import HTTPException

from sentinel.identity.auth import Principal, require_admin, require_exec


@pytest.mark.inv
@pytest.mark.r01
@pytest.mark.parametrize(
    ("kind", "roles", "admin_allowed", "exec_allowed"),
    [
        ("admin", ("admin",), True, False),
        ("admin", ("auditor",), False, False),
        ("admin", ("approver",), False, False),
        ("exec", (), False, True),
    ],
)
def test_FR_AUTH_03_INV_04_key_kinds_are_separated(
    kind: str, roles: tuple[str, ...], admin_allowed: bool, exec_allowed: bool
) -> None:
    principal = Principal(UUID(int=1), UUID(int=2), kind, UUID(int=3), UUID(int=4), roles)
    for check, allowed in ((require_admin, admin_allowed), (require_exec, exec_allowed)):
        if allowed:
            assert check(principal) == principal
        else:
            with pytest.raises(HTTPException) as error:
                check(principal)
            assert error.value.status_code == 403
