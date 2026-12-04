"""Unit tests for incident_to_fix.analyzers.deadletter (task 6.6; Req 4.2-4.6)."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest
from jsonschema.exceptions import SchemaError

from incident_to_fix.analyzers.deadletter import (
    NO_DLQ_REASON,
    ORDER_PLACED_V1_SCHEMA,
    analyze_dead_letters,
    correlate_dlq_traces,
    filter_to_scope,
    group_dlq,
    parse_traceparent,
    validate_message_contract,
)
from incident_to_fix.models import DlqMessage, InvestigationScope, Span

T0 = datetime(2026, 1, 15, 9, 58, tzinfo=UTC)
TRACE_A = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN_A = "00f067aa0ba902b7"
TRACE_B = "a" * 32

VALID_BODY = {
    "orderId": "ord-1",
    "customerId": "cust-1",
    "items": [{"sku": "SKU-1", "quantity": 2}],
    "totalAmount": 10.5,
    "currency": "EUR",
    "placedAt": "2026-01-15T09:58:00Z",
}


def msg(mid: str, reason: str = "MaxDeliveryCountExceeded", desc: str | None = "boom", dc: int = 10,
        props: dict[str, str] | None = None, body: str | None = None, entity: str = "orders/subscriptions/fulfilment",
        at: datetime = T0) -> DlqMessage:
    return DlqMessage(
        message_id=mid, entity=entity, enqueued_at=at, delivery_count=dc,
        dead_letter_reason=reason, dead_letter_error_description=desc,
        application_properties=props or {}, body=body if body is not None else json.dumps(VALID_BODY),
    )


def span(trace_id: str, span_id: str, status: str = "OK", attrs: dict[str, str] | None = None) -> Span:
    return Span(trace_id=trace_id, span_id=span_id, service="FulfilmentWorker", operation="process OrderPlaced",
                start=T0, end=T0 + timedelta(seconds=1), status=status,
                status_description="deserialisation failed" if status == "ERROR" else None,
                attributes=attrs or {})


# --- grouping ---------------------------------------------------------------


def test_group_dlq_counts_and_delivery_range():
    messages = [
        msg("m1", dc=3), msg("m2", dc=10), msg("m3", dc=7),
        msg("m4", reason="SessionLockLost", desc=None, dc=1),
        msg("m5", desc="other"),
    ]
    groups = group_dlq(messages)
    assert [(g.dead_letter_reason, g.dead_letter_error_description, g.count) for g in groups] == [
        ("MaxDeliveryCountExceeded", "boom", 3),
        ("MaxDeliveryCountExceeded", "other", 1),
        ("SessionLockLost", None, 1),
    ]
    assert groups[0].delivery_count_range == (3, 10)
    assert groups[0].message_ids == ("m1", "m2", "m3")
    assert sum(g.count for g in groups) == len(messages)
    assert groups[0].to_dict()["delivery_count_range"] == [3, 10]


def test_group_dlq_empty():
    assert group_dlq([]) == []


# --- contract validation ----------------------------------------------------


def test_valid_body_has_no_violations():
    assert validate_message_contract(json.dumps(VALID_BODY), ORDER_PLACED_V1_SCHEMA) == []


def test_renamed_field_reports_missing_and_unexpected():
    body = dict(VALID_BODY)
    body["customerRef"] = body.pop("customerId")
    assert validate_message_contract(json.dumps(body), ORDER_PLACED_V1_SCHEMA) == ["/customerId", "/customerRef"]


def test_nested_and_type_violations():
    body = copy.deepcopy(VALID_BODY)
    body["items"][0]["quantity"] = 0
    body["currency"] = "euro"
    del body["items"][0]["sku"]
    assert validate_message_contract(body, ORDER_PLACED_V1_SCHEMA) == ["/currency", "/items/0/quantity", "/items/0/sku"]


def test_non_json_body_reports_root():
    assert validate_message_contract("not json {", ORDER_PLACED_V1_SCHEMA) == [""]


def test_pointer_escaping():
    schema = {"type": "object", "required": ["a/b", "c~d"]}
    assert validate_message_contract({}, schema) == ["/a~1b", "/c~0d"]


def test_invalid_schema_raises():
    with pytest.raises(SchemaError):
        validate_message_contract({}, {"type": "not-a-type"})


# --- trace correlation ------------------------------------------------------


def test_parse_traceparent():
    assert parse_traceparent(f"00-{TRACE_A}-{SPAN_A}-01") == (TRACE_A, SPAN_A)
    assert parse_traceparent(f"00-{TRACE_A.upper()}-{SPAN_A}-01") == (TRACE_A, SPAN_A)
    assert parse_traceparent("garbage") is None
    assert parse_traceparent(f"00-{'0' * 32}-{SPAN_A}-01") is None


def test_correlate_via_diagnostic_id_case_insensitive():
    m = msg("m1", props={"Diagnostic-Id": f"00-{TRACE_A}-{SPAN_A}-01"})
    spans = [span(TRACE_A, "1111111111111111", "ERROR"), span(TRACE_A, "2222222222222222"), span(TRACE_B, "3333333333333333")]
    [link] = correlate_dlq_traces([m], spans)
    assert (link.message_id, link.trace_id, link.method) == ("m1", TRACE_A, "trace_context")
    assert link.span_ids == ("1111111111111111", "2222222222222222")
    assert link.parent_span_id == SPAN_A


def test_correlate_falls_back_to_correlation_id():
    # traceparent points at a trace that is not present -> fall back
    m = msg("m1", props={"traceparent": f"00-{'c' * 32}-{SPAN_A}-01", "correlationId": "corr-42"})
    spans = [span(TRACE_B, "3333333333333333", attrs={"correlation_id": "corr-42"}), span(TRACE_A, "1111111111111111")]
    [link] = correlate_dlq_traces([m], spans)
    assert (link.trace_id, link.method, link.span_ids) == (TRACE_B, "correlation_id", ("3333333333333333",))


def test_uncorrelated_message_yields_no_link():
    assert correlate_dlq_traces([msg("m1", props={"correlationId": "nope"})], [span(TRACE_A, SPAN_A)]) == []


# --- scope filtering --------------------------------------------------------


def test_filter_to_scope_window_and_entity():
    scope = InvestigationScope(run_id="r", window_start=T0 - timedelta(minutes=5), window_end=T0 + timedelta(minutes=5),
                               services=["FulfilmentWorker"], queues=["orders"], correlation_ids=[])
    inside = msg("m1")
    other_entity = msg("m2", entity="payments")
    prefix_lookalike = msg("m3", entity="orders-archive")
    too_late = msg("m4", at=T0 + timedelta(hours=1))
    kept = filter_to_scope([inside, other_entity, prefix_lookalike, too_late], scope)
    assert [m.message_id for m in kept] == ["m1"]


# --- finding assembly -------------------------------------------------------


def test_empty_input_returns_exact_reason():
    fs = analyze_dead_letters([])
    assert fs.category == "dead_letter"
    assert fs.findings == []
    assert fs.empty_reason == NO_DLQ_REASON == "no dead-lettered messages in scope"


def test_analyze_builds_group_contract_and_correlation_findings():
    bad = dict(VALID_BODY)
    bad["customerRef"] = bad.pop("customerId")
    props = {"Diagnostic-Id": f"00-{TRACE_A}-{SPAN_A}-01"}
    messages = [msg("m2", body=json.dumps(bad), props=props), msg("m1", body=json.dumps(bad), props=props)]
    spans = [span(TRACE_A, "1111111111111111", "ERROR")]

    fs = analyze_dead_letters(messages, spans, ORDER_PLACED_V1_SCHEMA)

    kinds = [f.data["kind"] for f in fs.findings]
    assert kinds == ["dlq_group", "contract_violation", "trace_correlation"]
    assert all(f.category == "dead_letter" and f.evidence for f in fs.findings)
    contract = fs.findings[1]
    assert contract.data["failing_fields"] == ["/customerId", "/customerRef"]
    assert contract.data["message_ids"] == ["m1", "m2"]
    corr = fs.findings[2]
    assert {e.source_type for e in corr.evidence} == {"dlq_message", "span"}
    ids = [e.id for f in fs.findings for e in f.evidence]
    assert len(ids) == len(set(ids)) and ids[0] == "E1"
    # Excerpts never include the message body.
    assert all("customerRef" not in e.excerpt for f in fs.findings for e in f.evidence)
    # Data must be JSON-serialisable for canonical JSON / audit.
    json.dumps([f.data for f in fs.findings])


def test_analysis_is_read_only_and_deterministic():
    messages = [msg("m1", dc=2), msg("m2", reason="Other", dc=4)]
    before = [m.model_dump() for m in messages]
    first = analyze_dead_letters(messages, [], ORDER_PLACED_V1_SCHEMA)
    second = analyze_dead_letters(list(reversed(messages)), [], ORDER_PLACED_V1_SCHEMA)
    assert [m.model_dump() for m in messages] == before
    assert first == second
