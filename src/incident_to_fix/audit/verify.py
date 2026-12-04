"""Hash-chain verification (Req 11.3-11.5).

This module is the only producer of :class:`ChainVerificationReport` objects
(Req 11.4). The CLI ``i2f audit verify`` and the MCP tool ``verify_audit`` both call
:func:`verify_chain` or :func:`verify_file`.

Checks per entry, in order, at position ``i``:

1. ``seq == i`` (contiguous from 0; detects deletion, insertion and reordering);
2. ``run_id`` equals the run being verified;
3. ``prev_hash`` equals the previous entry's ``entry_hash`` (genesis: 64 zeros);
4. ``entry_hash`` equals the recomputed hash of the entry's content.

The first failing check names the broken entry. Removing entries from the end of the
file cannot be detected from the chain alone; compare ``entries_checked`` with an
expected count if that matters.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from pydantic import ValidationError

from ..models import GENESIS_HASH, AuditEntry, ChainVerificationReport
from .canonical import CanonicalJsonError, compute_entry_hash, entry_hash_fields

__all__ = ["verify_chain", "verify_file"]


def _entry_problem(entry: AuditEntry, index: int, run_id: str, prev_hash: str) -> str | None:
    if entry.seq != index:
        return f"sequence gap: expected seq {index}, found {entry.seq}"
    if entry.run_id != run_id:
        return f"entry belongs to run {entry.run_id!r}, expected {run_id!r}"
    if entry.prev_hash != prev_hash:
        return "prev_hash does not match the previous entry's hash"
    try:
        expected = compute_entry_hash(
            entry_hash_fields(
                seq=entry.seq,
                ts=entry.ts,
                run_id=entry.run_id,
                kind=entry.kind,
                actor=entry.actor,
                payload=entry.payload,
                prev_hash=entry.prev_hash,
            )
        )
    except CanonicalJsonError as exc:
        return f"entry content is not canonicalisable: {exc}"
    if entry.entry_hash != expected:
        return "entry_hash does not match entry content"
    return None


def _report(run_id: str, checked: int, broken: int | None, reason: str | None):
    return ChainVerificationReport(
        run_id=run_id,
        intact=broken is None,
        entries_checked=checked,
        first_broken_seq=broken,
        reason=reason,
    )


def verify_chain(
    entries: Iterable[AuditEntry], run_id: str | None = None
) -> ChainVerificationReport:
    """Verify an in-memory sequence of entries.

    ``run_id`` defaults to the first entry's run. An empty chain is intact.
    """
    prev_hash = GENESIS_HASH
    checked = 0
    for index, entry in enumerate(entries):
        if run_id is None:
            run_id = entry.run_id
        checked += 1
        problem = _entry_problem(entry, index, run_id, prev_hash)
        if problem is not None:
            return _report(run_id, checked, index, problem)
        prev_hash = entry.entry_hash
    return _report(run_id or "", checked, None, None)


def verify_file(path: str | Path, run_id: str) -> ChainVerificationReport:
    """Verify a JSON Lines audit file. Unparseable lines count as broken entries.

    A missing file is reported as an intact, empty chain only if it does not exist
    at all; use :meth:`AuditTrail.verify` to treat a missing trail as an error.
    """
    path = Path(path)
    prev_hash = GENESIS_HASH
    checked = 0
    if not path.exists():
        return _report(run_id, 0, None, None)
    with path.open("rb") as fh:
        for index, raw in enumerate(fh):
            checked += 1
            try:
                line = raw.decode("utf-8").rstrip("\r\n")
                entry = AuditEntry.model_validate(json.loads(line))
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, TypeError):
                return _report(run_id, checked, index, f"line {index + 1} is not a valid audit entry")
            problem = _entry_problem(entry, index, run_id, prev_hash)
            if problem is not None:
                return _report(run_id, checked, index, problem)
            prev_hash = entry.entry_hash
    return _report(run_id, checked, None, None)
