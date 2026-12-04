"""Canonical JSON and entry hashing for the audit trail (Req 11.2).

Canonical form (an RFC 8785 subset):

- UTF-8, no insignificant whitespace;
- object keys sorted by their UTF-16 code units (as RFC 8785 requires);
- only ``null``, booleans, integers, strings, arrays and objects with string keys.
  Floats are not allowed in canonical documents: :func:`normalise` turns them into
  decimal strings before hashing so number formatting can never change a hash.

``entry_hash = sha256(canonical(entry without entry_hash))``.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from datetime import UTC, date, datetime
from enum import Enum
from pathlib import PurePath
from typing import Any

from pydantic import BaseModel

__all__ = [
    "CanonicalJsonError",
    "canonical_json",
    "compute_entry_hash",
    "entry_hash_fields",
    "format_ts",
    "normalise",
]


class CanonicalJsonError(ValueError):
    """Raised when a value cannot be represented in canonical JSON."""


def format_ts(ts: datetime) -> str:
    """Fixed-width UTC timestamp, e.g. ``2026-01-15T10:15:00.000000Z``."""
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise CanonicalJsonError("timestamps must be timezone-aware")
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalise(value: Any) -> Any:
    """Convert a payload into JSON-native, canonicalisable values.

    datetimes become UTC strings, dates ISO strings, enums their value, tuples/sets
    lists, pydantic models their JSON dump, paths POSIX strings, and finite floats
    decimal strings (``repr``). NaN/infinity, bytes and other types are rejected.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalJsonError("non-finite numbers are not allowed in audit payloads")
        return repr(value)
    if isinstance(value, Enum):
        return normalise(value.value)
    if isinstance(value, datetime):
        return format_ts(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, PurePath):
        return value.as_posix()
    if isinstance(value, BaseModel):
        return normalise(value.model_dump(mode="json"))
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = k.value if isinstance(k, Enum) else k
            if not isinstance(key, str):
                raise CanonicalJsonError("audit payload keys must be strings")
            out[key] = normalise(v)
        return out
    if isinstance(value, (list, tuple)):
        return [normalise(v) for v in value]
    if isinstance(value, (set, frozenset)):
        items = [normalise(v) for v in value]
        return sorted(items, key=canonical_json)
    raise CanonicalJsonError(f"type {type(value).__name__} is not allowed in audit payloads")


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        out.append(str(int(value)))
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, float):
        raise CanonicalJsonError("floats are not allowed in canonical JSON; use decimal strings")
    elif isinstance(value, Mapping):
        keys = list(value.keys())
        if any(not isinstance(k, str) for k in keys):
            raise CanonicalJsonError("object keys must be strings")
        out.append("{")
        for i, k in enumerate(sorted(keys, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _encode(value[k], out)
        out.append("}")
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, v in enumerate(value):
            if i:
                out.append(",")
            _encode(v, out)
        out.append("]")
    else:
        raise CanonicalJsonError(f"type {type(value).__name__} is not canonical JSON")


def canonical_json(value: Any) -> str:
    """Serialise JSON-native ``value`` canonically. Raises :class:`CanonicalJsonError`."""
    out: list[str] = []
    _encode(value, out)
    text = "".join(out)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalJsonError("strings must be valid Unicode (no lone surrogates)") from None
    return text


def entry_hash_fields(
    *,
    seq: int,
    ts: datetime,
    run_id: str,
    kind: Any,
    actor: str,
    payload: Mapping[str, Any],
    prev_hash: str,
) -> dict[str, Any]:
    """The hashed view of an entry: every field except ``entry_hash``."""
    return {
        "seq": seq,
        "ts": format_ts(ts),
        "run_id": run_id,
        "kind": kind.value if isinstance(kind, Enum) else str(kind),
        "actor": actor,
        "payload": dict(payload),
        "prev_hash": prev_hash,
    }


def compute_entry_hash(fields: Mapping[str, Any]) -> str:
    """SHA-256 hex digest of the canonical JSON of ``fields`` (without entry_hash)."""
    if "entry_hash" in fields:
        fields = {k: v for k, v in fields.items() if k != "entry_hash"}
    return hashlib.sha256(canonical_json(fields).encode("utf-8")).hexdigest()
