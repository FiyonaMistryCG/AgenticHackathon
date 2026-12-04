"""Incident_Run identifiers (Req 2.1).

Format: ``run_<UTC yyyymmddThhmmssZ>_<8 lowercase hex>``, for example
``run_20260115T101500Z_7f3a9b2c``. The 8 hex characters come from ``uuid4``.

Note on the design document: its sample RCA shows ``run_20260115T101500Z_7f3a``
(4 hex). That sample does not match the stated format; the stated format wins,
and it is also what ``rca.schema.json`` enforces
(``^run_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}$``). This module uses the same pattern.

Collision check: :func:`allocate_run_id` reserves the identifier by creating
``<runs_dir>/<run_id>/`` with ``exist_ok=False``. Creation is atomic on the file
system, so two processes can never be handed the same identifier, and an
identifier that already has a run directory is never reused.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

__all__ = [
    "RUN_ID_PATTERN",
    "RUN_ID_RE",
    "RunIdCollisionError",
    "allocate_run_id",
    "format_run_id",
    "is_valid_run_id",
    "parse_run_id_timestamp",
]

#: Same pattern as ``run_id`` in ``rca.schema.json``.
RUN_ID_PATTERN = r"^run_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}$"
RUN_ID_RE = re.compile(RUN_ID_PATTERN)

_TS_FORMAT = "%Y%m%dT%H%M%SZ"
_DEFAULT_ATTEMPTS = 16


class RunIdCollisionError(RuntimeError):
    """No unused run identifier could be reserved within the attempt budget."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _random_suffix() -> str:
    return uuid.uuid4().hex[:8]


def format_run_id(created_at: datetime, suffix: str) -> str:
    """Build a run ID from a timezone-aware timestamp and an 8-hex suffix."""
    if created_at.tzinfo is None or created_at.utcoffset() is None:
        raise ValueError("created_at must be timezone-aware")
    if not re.fullmatch(r"[0-9a-f]{8}", suffix):
        raise ValueError("suffix must be 8 lowercase hex characters")
    return f"run_{created_at.astimezone(UTC).strftime(_TS_FORMAT)}_{suffix}"


def is_valid_run_id(value: object) -> bool:
    """True when ``value`` matches the run ID format and has a real UTC timestamp."""
    if not isinstance(value, str) or not RUN_ID_RE.match(value):
        return False
    try:
        parse_run_id_timestamp(value)
    except ValueError:
        return False
    return True


def parse_run_id_timestamp(run_id: str) -> datetime:
    """Return the UTC creation timestamp encoded in ``run_id``."""
    if not RUN_ID_RE.match(run_id):
        raise ValueError("not a valid run id")
    return datetime.strptime(run_id[4:20], _TS_FORMAT).replace(tzinfo=UTC)


def allocate_run_id(
    runs_dir: str | Path = "runs",
    *,
    clock: Callable[[], datetime] = _utc_now,
    suffix_source: Callable[[], str] = _random_suffix,
    max_attempts: int = _DEFAULT_ATTEMPTS,
) -> str:
    """Generate a new run ID and reserve ``<runs_dir>/<run_id>/`` for it.

    Retries with a fresh suffix while the directory already exists. Raises
    :class:`RunIdCollisionError` when every attempt collides.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")
    root = Path(runs_dir)
    root.mkdir(parents=True, exist_ok=True)
    for _ in range(max_attempts):
        run_id = format_run_id(clock(), suffix_source())
        try:
            (root / run_id).mkdir(exist_ok=False)
        except FileExistsError:
            continue
        return run_id
    raise RunIdCollisionError(
        f"could not reserve a unique run id under {root} after {max_attempts} attempts"
    )
