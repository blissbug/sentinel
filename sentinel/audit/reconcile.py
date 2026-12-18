"""Compare a stored audit event with an intended event before retry decisions."""

from collections.abc import Mapping

from sentinel.audit.batch import AuditEntry
from sentinel.dlp.redactor import redact
from sentinel.identity.auth import Principal
from sentinel.policy.arguments import ArgumentsInvalid, canonicalize_arguments


def same_audit_event(principal: Principal, expected: AuditEntry, stored: Mapping[str, object]) -> bool:
    """Check if a decoded stored row exactly matches one intended audit event.

    The stored mapping has id, tenant_id, event_type, argument_hash and payload;
    payload is already decoded as a JSON object. Compare the ID and tenant to
    expected.event_id and principal.tenant_id, and compare event type and hash.
    Compare canonical JSON bytes for stored payload and the redacted expected
    payload, using canonicalize_arguments and redact. Unsupported or invalid
    values must return False; never log row contents.

    This comparison alone does not implement an atomic or safe database retry.
    """
    keySet = {"id","tenant_id","event_type","argument_hash","payload"}
    if not keySet.issubset(set(stored.keys())):
        return False
        
    if stored["id"] != expected.event_id or stored["tenant_id"]!=principal.tenant_id:
        return False

    event_type = stored["event_type"]
    argument_hash = stored["argument_hash"]

    if not isinstance(event_type, str) or event_type not in ("policy_decision", "tool_call") or (argument_hash is not None and not isinstance(argument_hash, str)):
        return False

    if expected.event_type != event_type or expected.argument_hash != argument_hash:
        return False

    try:
        redacted_payload = redact(expected.payload)

        if not isinstance(redacted_payload,dict):
            return False
        canonicalized_expected = canonicalize_arguments(redacted_payload)

        if not isinstance(stored["payload"],dict):
            return False    
        canonicalized_stored = canonicalize_arguments(stored["payload"])

        if canonicalized_expected != canonicalized_stored:
            return False
        
    except(ArgumentsInvalid, TypeError,RecursionError):
        return False

    return True



    
        
