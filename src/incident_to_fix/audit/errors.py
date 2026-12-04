"""Audit trail errors."""

from __future__ import annotations

from ..masking.errors import MaskingError
from ..models import AuditEntry

__all__ = ["AuditError", "AuditMaskingError"]


class AuditError(RuntimeError):
    """The audit trail cannot be read or written (I/O, corruption, bad run id)."""


class AuditMaskingError(MaskingError):
    """A payload could not be masked or failed the post-masking leak guard (Req 11.6).

    The trail still records the action, with the payload replaced by a redaction
    marker; that entry is available as :attr:`entry`. Because this is a
    :class:`MaskingError`, the run controller halts the run (Req 8.8).
    """

    def __init__(self, message: str, entry: AuditEntry | None = None) -> None:
        super().__init__(message)
        self.entry = entry
