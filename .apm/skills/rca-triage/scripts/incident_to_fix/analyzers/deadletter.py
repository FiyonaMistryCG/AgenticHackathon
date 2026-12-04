"""Deterministic dead-letter analyzers used by the DLQ_Inspector.

Pure functions over :class:`~incident_to_fix.models.DlqMessage` (and
:class:`~incident_to_fix.models.Span` for trace correlation). Nothing here
talks to a broker or adapter, and no input is mutated, so inspection is
read-only by construction (Req 4.5). Callers (``i2f-tools``) are responsible
for masking results before they reach a model.

- :func:`group_dlq` groups by (dead-letter reason, error description) with the
  message count and ``[min, max]`` delivery count (Req 4.2).
- :func:`validate_message_contract` returns the JSON pointers of every field
  that violates the expected message contract (Req 4.4).
- :func:`correlate_dlq_traces` links messages to traces via the
  ``Diagnostic-Id`` / ``traceparent`` application properties, falling back to
  ``correlationId`` (Req 4.3).
- :func:`analyze_dead_letters` assembles a :class:`FindingSet`; with no
  messages it is empty with reason ``"no dead-lettered messages in scope"``
  (Req 4.6).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from incident_to_fix.models import (
    DlqMessage,
    EvidenceItem,
    Finding,
    FindingSet,
    InvestigationScope,
    Span,
)

__all__ = [
    "CORRELATION_ID_PROPERTY_KEYS",
    "CORRELATION_ID_SPAN_ATTRIBUTES",
    "DlqGroup",
    "DlqTraceLink",
    "NO_DLQ_REASON",
    "ORDER_PLACED_V1_SCHEMA",
    "ROOT_POINTER",
    "TRACE_CONTEXT_PROPERTY_KEYS",
    "analyze_dead_letters",
    "correlate_dlq_traces",
    "filter_to_scope",
    "group_dlq",
    "parse_traceparent",
    "trace_context_of",
    "validate_message_contract",
]

#: Exact empty-scope reason string (Req 4.6).
NO_DLQ_REASON = "no dead-lettered messages in scope"

#: JSON pointer reported when the body as a whole is invalid (e.g. not JSON).
ROOT_POINTER = ""

#: Application property names carrying W3C trace context, in priority order.
#: Matched case-insensitively (Service Bus uses ``Diagnostic-Id``).
TRACE_CONTEXT_PROPERTY_KEYS: tuple[str, ...] = ("diagnostic-id", "traceparent")

#: Application property names carrying a correlation identifier (fallback).
CORRELATION_ID_PROPERTY_KEYS: tuple[str, ...] = ("correlationid", "correlation-id", "correlation_id")

#: Span attributes that may carry the same correlation identifier.
CORRELATION_ID_SPAN_ATTRIBUTES: tuple[str, ...] = (
    "correlation_id",
    "correlationId",
    "messaging.message.conversation_id",
    "messaging.correlation_id",
)

_MAX_EVIDENCE_PER_FINDING = 10
_EXCERPT_LIMIT = 200

_TRACEPARENT_RE = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-(?P<span_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)

#: Expected contract for ``OrderPlaced`` messages (OrderService -> FulfilmentWorker).
ORDER_PLACED_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "OrderPlaced v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["orderId", "customerId", "items", "totalAmount", "currency", "placedAt"],
    "properties": {
        "orderId": {"type": "string", "minLength": 1},
        "customerId": {"type": "string", "minLength": 1},
        "items": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["sku", "quantity"],
                "properties": {
                    "sku": {"type": "string", "minLength": 1},
                    "quantity": {"type": "integer", "minimum": 1},
                },
            },
        },
        "couponCode": {"type": ["string", "null"]},
        "totalAmount": {"type": "number", "minimum": 0},
        "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
        "placedAt": {"type": "string", "format": "date-time"},
    },
}


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DlqGroup:
    """One (reason, error description) group of dead-lettered messages."""

    dead_letter_reason: str
    dead_letter_error_description: str | None
    count: int
    delivery_count_min: int
    delivery_count_max: int
    message_ids: tuple[str, ...]
    entities: tuple[str, ...]

    @property
    def delivery_count_range(self) -> tuple[int, int]:
        return (self.delivery_count_min, self.delivery_count_max)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dead_letter_reason": self.dead_letter_reason,
            "dead_letter_error_description": self.dead_letter_error_description,
            "count": self.count,
            "delivery_count_range": [self.delivery_count_min, self.delivery_count_max],
            "message_ids": list(self.message_ids),
            "entities": list(self.entities),
        }


@dataclass(frozen=True)
class DlqTraceLink:
    """A dead-lettered message linked to a trace (and the spans found in it)."""

    message_id: str
    trace_id: str
    method: str  # "trace_context" | "correlation_id"
    span_ids: tuple[str, ...] = field(default_factory=tuple)
    parent_span_id: str | None = None  # span ID carried in the trace context, if any

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "trace_id": self.trace_id,
            "method": self.method,
            "span_ids": list(self.span_ids),
            "parent_span_id": self.parent_span_id,
        }


# ---------------------------------------------------------------------------
# Scope filtering
# ---------------------------------------------------------------------------


def filter_to_scope(messages: Iterable[DlqMessage], scope: InvestigationScope) -> list[DlqMessage]:
    """Keep messages enqueued inside the scope window on a scoped entity.

    An entity matches a scoped queue when it equals it or is nested below it
    (``orders/subscriptions/fulfilment`` matches ``orders``). An empty
    ``scope.queues`` means every entity is in scope.
    """
    queues = [q.strip("/") for q in scope.queues if q.strip("/")]

    def entity_ok(entity: str) -> bool:
        if not queues:
            return True
        e = entity.strip("/")
        return any(e == q or e.startswith(q + "/") for q in queues)

    return [
        m
        for m in messages
        if scope.window_start <= m.enqueued_at <= scope.window_end and entity_ok(m.entity)
    ]


# ---------------------------------------------------------------------------
# Grouping (Req 4.2)
# ---------------------------------------------------------------------------


def group_dlq(messages: Iterable[DlqMessage]) -> list[DlqGroup]:
    """Group messages by (dead-letter reason, error description).

    The groups partition the input. Ordering is deterministic: count
    descending, then reason, then description (``None`` first).
    """
    buckets: dict[tuple[str, str | None], list[DlqMessage]] = {}
    for m in messages:
        buckets.setdefault((m.dead_letter_reason, m.dead_letter_error_description), []).append(m)

    groups = [
        DlqGroup(
            dead_letter_reason=reason,
            dead_letter_error_description=description,
            count=len(members),
            delivery_count_min=min(m.delivery_count for m in members),
            delivery_count_max=max(m.delivery_count for m in members),
            message_ids=tuple(sorted(m.message_id for m in members)),
            entities=tuple(sorted({m.entity for m in members})),
        )
        for (reason, description), members in buckets.items()
    ]
    groups.sort(
        key=lambda g: (
            -g.count,
            g.dead_letter_reason,
            g.dead_letter_error_description is not None,
            g.dead_letter_error_description or "",
        )
    )
    return groups


# ---------------------------------------------------------------------------
# Contract validation (Req 4.4)
# ---------------------------------------------------------------------------


def _escape_pointer_token(token: Any) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def _pointer(path: Iterable[Any]) -> str:
    return "".join("/" + _escape_pointer_token(p) for p in path)


def _error_pointers(error: ValidationError) -> list[str]:
    """JSON pointers of the fields a single validation error is about.

    ``required`` and ``additionalProperties`` errors point at the parent
    object in jsonschema; they are refined to the missing or unexpected
    property so the report names the actual field.
    """
    base = list(error.absolute_path)
    instance = error.instance

    if error.validator == "required" and isinstance(instance, Mapping):
        missing = [name for name in error.validator_value if name not in instance]
        if missing:
            return [_pointer([*base, name]) for name in missing]

    if error.validator == "additionalProperties" and isinstance(instance, Mapping):
        schema = error.schema if isinstance(error.schema, Mapping) else {}
        declared = schema.get("properties", {}) or {}
        patterns = list((schema.get("patternProperties", {}) or {}).keys())
        extras = [
            key
            for key in instance
            if key not in declared and not any(re.search(p, key) for p in patterns)
        ]
        if extras:
            return [_pointer([*base, key]) for key in extras]

    return [_pointer(base)]


def validate_message_contract(body: str | bytes | Mapping[str, Any] | Any, contract_schema: Mapping[str, Any]) -> list[str]:
    """Return the sorted, de-duplicated JSON pointers of fields violating the contract.

    ``body`` may be the raw message body (JSON text) or an already-parsed
    value. A body that is not valid JSON is reported as the root pointer
    ``""``. An empty list means the body conforms. Raises
    :class:`jsonschema.exceptions.SchemaError` if the contract itself is
    invalid.
    """
    Draft202012Validator.check_schema(contract_schema)

    if isinstance(body, (str, bytes, bytearray)):
        try:
            instance = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return [ROOT_POINTER]
    else:
        instance = body

    validator = Draft202012Validator(contract_schema)
    pointers: set[str] = set()
    for error in validator.iter_errors(instance):
        pointers.update(_error_pointers(error))
    return sorted(pointers)


# ---------------------------------------------------------------------------
# Trace correlation (Req 4.3)
# ---------------------------------------------------------------------------


def parse_traceparent(value: str) -> tuple[str, str] | None:
    """Parse a W3C ``traceparent`` into ``(trace_id, span_id)``; ``None`` if malformed."""
    match = _TRACEPARENT_RE.match(value.strip().lower())
    if not match or match["version"] == "ff":
        return None
    trace_id, span_id = match["trace_id"], match["span_id"]
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return trace_id, span_id


def _lookup(props: Mapping[str, str], keys: Sequence[str]) -> list[str]:
    lowered = {k.lower(): v for k, v in props.items()}
    return [lowered[k] for k in keys if k in lowered and lowered[k]]


def trace_context_of(message: DlqMessage) -> tuple[str, str] | None:
    """First valid trace context in the message's application properties."""
    for value in _lookup(message.application_properties, TRACE_CONTEXT_PROPERTY_KEYS):
        parsed = parse_traceparent(value)
        if parsed:
            return parsed
    return None


def correlate_dlq_traces(messages: Iterable[DlqMessage], spans: Iterable[Span]) -> list[DlqTraceLink]:
    """Link dead-lettered messages to traces present in ``spans``.

    For each message the trace context (``Diagnostic-Id`` then
    ``traceparent``) is tried first; the link is made when spans with that
    trace ID exist. Otherwise the ``correlationId`` property is matched
    against span correlation attributes, giving one link per matching trace.
    Messages with no match produce no link. Output is sorted by
    (message_id, trace_id).
    """
    span_list = list(spans)
    by_trace: dict[str, list[Span]] = {}
    for s in span_list:
        by_trace.setdefault(s.trace_id.lower(), []).append(s)

    by_correlation: dict[str, dict[str, list[Span]]] = {}
    for s in span_list:
        for attr in CORRELATION_ID_SPAN_ATTRIBUTES:
            value = s.attributes.get(attr)
            if value:
                by_correlation.setdefault(value, {}).setdefault(s.trace_id.lower(), []).append(s)

    links: list[DlqTraceLink] = []
    for m in messages:
        ctx = trace_context_of(m)
        if ctx and ctx[0] in by_trace:
            trace_id, parent_span = ctx
            links.append(
                DlqTraceLink(
                    message_id=m.message_id,
                    trace_id=trace_id,
                    method="trace_context",
                    span_ids=tuple(sorted({s.span_id for s in by_trace[trace_id]})),
                    parent_span_id=parent_span,
                )
            )
            continue

        seen: set[str] = set()
        for corr in _lookup(m.application_properties, CORRELATION_ID_PROPERTY_KEYS):
            for trace_id, members in by_correlation.get(corr, {}).items():
                if trace_id in seen:
                    continue
                seen.add(trace_id)
                links.append(
                    DlqTraceLink(
                        message_id=m.message_id,
                        trace_id=trace_id,
                        method="correlation_id",
                        span_ids=tuple(sorted({s.span_id for s in members})),
                    )
                )

    links.sort(key=lambda link: (link.message_id, link.trace_id))
    return links


# ---------------------------------------------------------------------------
# Finding assembly
# ---------------------------------------------------------------------------


def _truncate(text: str) -> str:
    return text if len(text) <= _EXCERPT_LIMIT else text[: _EXCERPT_LIMIT - 1] + "…"


def _dlq_excerpt(m: DlqMessage) -> str:
    # Deliberately excludes the body: excerpts cite the broker's diagnosis.
    desc = f": {m.dead_letter_error_description}" if m.dead_letter_error_description else ""
    return _truncate(f"[{m.entity}] {m.dead_letter_reason}{desc} (delivery count {m.delivery_count})")


def analyze_dead_letters(
    messages: Iterable[DlqMessage],
    spans: Iterable[Span] = (),
    contract_schema: Mapping[str, Any] | None = None,
) -> FindingSet:
    """Build the DLQ_Inspector's ``dead_letter`` FindingSet.

    Produces one finding per DLQ group, one per distinct set of contract
    violations (when ``contract_schema`` is given), and one for trace
    correlations (when any). Every finding cites at least one Evidence_Item;
    evidence IDs are ``E1``, ``E2``, ... across the set.
    """
    msgs = sorted(messages, key=lambda m: m.message_id)
    if not msgs:
        return FindingSet(category="dead_letter", findings=[], empty_reason=NO_DLQ_REASON)

    by_id = {m.message_id: m for m in msgs}
    counter = 0

    def evidence_for_message(m: DlqMessage) -> EvidenceItem:
        nonlocal counter
        counter += 1
        return EvidenceItem(id=f"E{counter}", source_type="dlq_message", source_id=m.message_id, excerpt=_dlq_excerpt(m))

    def evidence_for_span(s: Span) -> EvidenceItem:
        nonlocal counter
        counter += 1
        status = f": {s.status_description}" if s.status_description else ""
        return EvidenceItem(
            id=f"E{counter}",
            source_type="span",
            source_id=s.span_id,
            excerpt=_truncate(f"{s.service} {s.operation} {s.status}{status}"),
        )

    findings: list[Finding] = []

    for g in group_dlq(msgs):
        desc = f": {g.dead_letter_error_description}" if g.dead_letter_error_description else ""
        findings.append(
            Finding(
                category="dead_letter",
                summary=(
                    f"{g.count} message(s) dead-lettered with reason {g.dead_letter_reason}{desc} "
                    f"(delivery count {g.delivery_count_min}-{g.delivery_count_max})"
                ),
                evidence=[evidence_for_message(by_id[i]) for i in g.message_ids[:_MAX_EVIDENCE_PER_FINDING]],
                data={"kind": "dlq_group", **g.to_dict()},
            )
        )

    if contract_schema is not None:
        violations: dict[tuple[str, ...], list[str]] = {}
        for m in msgs:
            failing = validate_message_contract(m.body, contract_schema)
            if failing:
                violations.setdefault(tuple(failing), []).append(m.message_id)
        for failing, ids in sorted(violations.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            shown = ", ".join(p or "(root)" for p in failing)
            findings.append(
                Finding(
                    category="dead_letter",
                    summary=f"{len(ids)} message(s) failed contract validation on: {shown}",
                    evidence=[evidence_for_message(by_id[i]) for i in ids[:_MAX_EVIDENCE_PER_FINDING]],
                    data={
                        "kind": "contract_violation",
                        "contract": contract_schema.get("title"),
                        "failing_fields": list(failing),
                        "message_ids": ids,
                    },
                )
            )

    span_list = list(spans)
    links = correlate_dlq_traces(msgs, span_list)
    if links:
        span_by_key = {(s.trace_id.lower(), s.span_id): s for s in span_list}
        evidence: list[EvidenceItem] = []
        for link in links[:_MAX_EVIDENCE_PER_FINDING]:
            evidence.append(evidence_for_message(by_id[link.message_id]))
            error_spans = [
                span_by_key[(link.trace_id, sid)]
                for sid in link.span_ids
                if span_by_key[(link.trace_id, sid)].status == "ERROR"
            ]
            if error_spans:
                evidence.append(evidence_for_span(min(error_spans, key=lambda s: (s.start, s.span_id))))
        findings.append(
            Finding(
                category="dead_letter",
                summary=(
                    f"{len({link.message_id for link in links})} dead-lettered message(s) correlated to "
                    f"{len({link.trace_id for link in links})} trace(s)"
                ),
                evidence=evidence,
                data={"kind": "trace_correlation", "links": [link.to_dict() for link in links]},
            )
        )

    return FindingSet(category="dead_letter", findings=findings)
