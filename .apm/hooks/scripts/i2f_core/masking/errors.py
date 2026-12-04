"""Masking errors. Callers must never fall back to unmasked content (Req 8.7)."""

from __future__ import annotations

__all__ = ["MaskingError"]


class MaskingError(RuntimeError):
    """Raised on any masking failure: detector exception, timeout, invalid custom rule,
    or vault error. Messages never include the content being masked."""
