"""incident_to_fix.audit: append-only, hash-chained audit trail (Req 11)."""

from ..models import GENESIS_HASH, AuditEntry, AuditKind, ChainVerificationReport
from .canonical import (
    CanonicalJsonError,
    canonical_json,
    compute_entry_hash,
    entry_hash_fields,
    format_ts,
    normalise,
)
from .errors import AuditError, AuditMaskingError
from .trail import AUDIT_FILE, CREDENTIAL_FIELDS, REDACTED_ACTOR, AuditTrail
from .verify import verify_chain, verify_file

__all__ = [
    "AUDIT_FILE",
    "AuditEntry",
    "AuditError",
    "AuditKind",
    "AuditMaskingError",
    "AuditTrail",
    "CREDENTIAL_FIELDS",
    "CanonicalJsonError",
    "ChainVerificationReport",
    "GENESIS_HASH",
    "REDACTED_ACTOR",
    "canonical_json",
    "compute_entry_hash",
    "entry_hash_fields",
    "format_ts",
    "normalise",
    "verify_chain",
    "verify_file",
]
