"""Typed RCA_Report model and canonical JSON serialisation (Req 7.2, 7.6).

``to_json`` emits canonical JSON: UTF-8, sorted keys (UTF-16 code-unit order, as in
RFC 8785), no insignificant whitespace, ECMAScript-style number formatting. Unlike the
audit canonical form, finite floats are allowed here because ``confidence`` is a JSON
number in the published schema.

``from_json`` is strict: duplicate keys, ``NaN``/``Infinity``, unknown fields and
type coercions are rejected. For every valid report, ``to_json(from_json(to_json(r)))``
equals ``to_json(r)`` (Req 7.6).
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from incident_to_fix.audit.canonical import CanonicalJsonError

__all__ = [
    "AlternativeHypothesis",
    "RcaEvidence",
    "RcaParseError",
    "RcaReport",
    "RecommendedFix",
    "RootCause",
    "SuspectedCommit",
    "TimelineEvent",
    "canonical_rca_json",
    "from_json",
    "to_json",
]


class RcaParseError(ValueError):
    """Raised when an RCA JSON document cannot be parsed strictly."""


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class RootCause(_Strict):
    statement: str
    evidence_ids: list[str]


class TimelineEvent(_Strict):
    # Kept as the original string so serialisation is byte-stable (no tz re-formatting).
    ts: str
    event: str
    evidence_ids: list[str]

    @field_validator("ts")
    @classmethod
    def _date_time(cls, v: str) -> str:
        try:
            parsed = datetime.fromisoformat(v.replace("Z", "+00:00").replace("z", "+00:00"))
        except ValueError:
            raise ValueError("ts must be an RFC 3339 date-time") from None
        if parsed.tzinfo is None:
            raise ValueError("ts must include a timezone offset")
        return v


class RcaEvidence(_Strict):
    id: str
    source_type: Literal["log", "span", "dlq_message", "commit"]
    source_id: str
    excerpt: str


class AlternativeHypothesis(_Strict):
    hypothesis: str
    rejected_because: str


class SuspectedCommit(_Strict):
    commit_id: str
    rank: int
    rationale: str
    matched_terms: list[str]


class RecommendedFix(_Strict):
    description: str
    files: list[str]


class RcaReport(_Strict):
    """Structural, typed view of an RCA_Report. Semantic rules live in RcaValidator."""

    schema_version: Literal["1.0"]
    run_id: str
    incident_id: str
    ai_generated: Literal[True]
    model_id: str
    validity: Literal["valid", "invalid"]
    summary: str
    failure_category: str
    root_cause: RootCause
    affected_components: list[str]
    timeline: list[TimelineEvent]
    evidence: list[RcaEvidence]
    alternative_hypotheses: list[AlternativeHypothesis]
    confidence: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    suspected_commits: list[SuspectedCommit]
    recommended_fix: RecommendedFix
    unavailable_evidence_categories: list[Literal["telemetry", "dead_letter", "change"]]
    recommendation: Literal["draft_fix", "manual_investigation"]

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


# --------------------------------------------------------------------------- encoding


def _format_number(value: int | float) -> str:
    """ECMAScript Number::toString-style formatting (RFC 8785 section 3.2.2.3)."""
    if isinstance(value, bool):  # pragma: no cover - guarded by caller
        raise CanonicalJsonError("booleans are not numbers")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise CanonicalJsonError("non-finite numbers are not allowed in canonical JSON")
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    text = repr(value)  # shortest round-trip digits
    if "e" in text:
        mantissa, exp = text.split("e")
        sign = "-" if exp.startswith("-") else "+"
        digits = exp.lstrip("+-").lstrip("0") or "0"
        exponent = int(digits) * (-1 if sign == "-" else 1)
        if -7 < exponent < 21:
            # ES prints these in positional notation.
            return format(Decimal(text), "f")
        return f"{mantissa}e{sign}{digits}"
    return text


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, (int, float)):
        out.append(_format_number(value))
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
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


def canonical_rca_json(value: Any) -> str:
    """Canonical JSON for JSON-native ``value`` (finite floats allowed)."""
    out: list[str] = []
    _encode(value, out)
    text = "".join(out)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalJsonError("strings must be valid Unicode (no lone surrogates)") from None
    return text


def to_json(rca: RcaReport | Mapping[str, Any]) -> str:
    """Serialise an RCA_Report (model or plain document) to canonical JSON."""
    doc = rca.to_dict() if isinstance(rca, RcaReport) else rca
    return canonical_rca_json(doc)


# --------------------------------------------------------------------------- parsing


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise RcaParseError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise RcaParseError(f"non-finite number {name} is not allowed")


def from_json(text: str | bytes) -> RcaReport:
    """Strictly parse an RCA_Report JSON document."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise RcaParseError("RCA JSON must be UTF-8") from None
    try:
        json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise RcaParseError(f"invalid JSON: {exc.msg} at position {exc.pos}") from None
    try:
        return RcaReport.model_validate_json(text, strict=True)
    except ValidationError as exc:
        details = "; ".join(
            f"{'/'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        )
        raise RcaParseError(f"invalid RCA_Report: {details}") from None
