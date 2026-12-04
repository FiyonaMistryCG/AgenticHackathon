"""Unit tests for incident_to_fix.analyzers.telemetry (task 6.1, Req 3.2–3.6)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from incident_to_fix.analyzers.telemetry import (
    NO_ERRORS_REASON,
    NO_TELEMETRY_REASON,
    analyze_telemetry,
    correlate_logs_traces,
    first_failing_span,
    first_failing_spans_by_trace,
    group_error_signatures,
    is_error_log,
    normalise_message,
)
from incident_to_fix.models import LogEntry, Span

T0 = datetime(2026, 1, 15, 9, 58, tzinfo=UTC)
TRACE_A = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACE_B = "0af7651916cd43dd8448eb211c80319c"


def log(
    id: str,
    *,
    level: str = "Error",
    message: str = "boom",
    exc: str | None = "System.NullReferenceException",
    component: str = "FulfilmentWorker/OrderConsumer",
    trace_id: str | None = None,
    span_id: str | None = None,
    offset_s: int = 0,
) -> LogEntry:
    return LogEntry(
        id=id,
        ts=T0 + timedelta(seconds=offset_s),
        service="FulfilmentWorker",
        component=component,
        level=level,
        message=message,
        exception_type=exc,
        trace_id=trace_id,
        span_id=span_id,
    )


def span(
    span_id: str,
    *,
    trace_id: str = TRACE_A,
    parent: str | None = None,
    status: str = "OK",
    start_ms: int = 0,
    op: str = "op",
    desc: str | None = None,
) -> Span:
    start = T0 + timedelta(milliseconds=start_ms)
    return Span(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent,
        service="FulfilmentWorker",
        operation=op,
        start=start,
        end=start + timedelta(milliseconds=10),
        status=status,
        status_description=desc,
    )


# --- normalise_message ------------------------------------------------------


def test_normalise_replaces_variable_parts():
    msg = (
        'Order 1234 for <EMAIL_1> failed id=3f2504e0-4f89-11d3-9a0c-0305e82c3301 '
        "sha 9c1e2b4a key 'abc' after 12.5ms"
    )
    assert normalise_message(msg) == (
        "Order <NUM> for <MASK> failed id=<GUID> sha <HEX> key <STR> after <NUM>ms"
    )


def test_normalise_keeps_identifiers_with_digits_inside_words():
    assert normalise_message("OrderV2 failed") == "OrderV2 failed"


def test_normalise_is_idempotent():
    msg = "Order 42 for <PERSON_NAME_3> 'x' 0xFF deadbeef12"
    once = normalise_message(msg)
    assert normalise_message(once) == once


# --- group_error_signatures -------------------------------------------------


def test_is_error_log():
    assert is_error_log(log("a", level="ERROR", exc=None))
    assert is_error_log(log("b", level="Information", exc="System.Exception"))
    assert not is_error_log(log("c", level="Information", exc=None))


def test_group_error_signatures_groups_by_normalised_key_and_counts():
    logs = [
        log("l1", message="Order 1 failed"),
        log("l2", message="Order 2 failed"),
        log("l3", message="Order 3 failed", component="OrderService/Api"),
        log("l4", message="Timeout", exc="System.TimeoutException"),
        log("l5", level="Information", exc=None, message="ok"),
    ]
    groups = group_error_signatures(logs)
    assert [g["count"] for g in groups] == [2, 1, 1]
    top = groups[0]
    assert top["signature"] == {
        "exception_type": "System.NullReferenceException",
        "message": "Order <NUM> failed",
        "component": "FulfilmentWorker/OrderConsumer",
    }
    assert top["evidence_refs"] == ["l1", "l2"]
    assert sum(g["count"] for g in groups) == 4  # info entry excluded


def test_group_error_signatures_empty():
    assert group_error_signatures([]) == []


# --- first_failing_span -----------------------------------------------------


def test_first_failing_span_none_without_errors():
    assert first_failing_span([span("a"), span("b", parent="a")]) is None


def test_first_failing_span_picks_earliest_error():
    spans = [
        span("root", status="ERROR", start_ms=0, desc="root failed"),
        span("child", parent="root", status="ERROR", start_ms=5, desc="child failed"),
    ]
    result = first_failing_span(spans)
    assert result is not None
    assert result["span_id"] == "root"
    assert {"service", "operation", "span_id", "status_description"} <= result.keys()


def test_first_failing_span_tie_breaks_by_depth_then_span_id():
    spans = [
        span("root", status="ERROR", start_ms=0),
        span("mid", parent="root", status="ERROR", start_ms=0),
        span("leafB", parent="mid", status="ERROR", start_ms=0),
        span("leafA", parent="mid", status="ERROR", start_ms=0),
    ]
    result = first_failing_span(spans)
    assert result is not None
    assert result["span_id"] == "leafA"
    assert result["depth"] == 2


def test_first_failing_span_survives_parent_cycle():
    spans = [span("a", parent="b", status="ERROR"), span("b", parent="a")]
    assert first_failing_span(spans)["span_id"] == "a"


def test_first_failing_spans_by_trace_one_per_trace():
    spans = [
        span("a1", status="ERROR"),
        span("b1", trace_id=TRACE_B, status="ERROR", start_ms=3),
        span("b2", trace_id=TRACE_B, status="OK"),
    ]
    results = first_failing_spans_by_trace(spans)
    assert [(r["trace_id"], r["span_id"]) for r in results] == [(TRACE_A, "a1"), (TRACE_B, "b1")]


# --- correlate_logs_traces --------------------------------------------------


def test_correlate_exact_and_fallback():
    spans = [span("s1"), span("s2", parent="s1")]
    logs = [
        log("exact", trace_id=TRACE_A, span_id="s2"),
        log("fallback", trace_id=TRACE_A, span_id="unknown"),
        log("other-trace", trace_id=TRACE_B, span_id="s1"),
        log("no-trace"),
    ]
    links = correlate_logs_traces(logs, spans)
    assert links == [
        {"log_id": "exact", "trace_id": TRACE_A, "span_id": "s2", "match": "span"},
        {"log_id": "fallback", "trace_id": TRACE_A, "span_id": None, "match": "trace"},
    ]


# --- analyze_telemetry ------------------------------------------------------


def test_analyze_no_telemetry_reason():
    result = analyze_telemetry([], [])
    assert result.findings == []
    assert result.empty_reason == NO_TELEMETRY_REASON == "no telemetry in scope"


def test_analyze_no_errors_reason():
    result = analyze_telemetry([log("i", level="Information", exc=None)], [span("s")])
    assert result.findings == []
    assert result.empty_reason == NO_ERRORS_REASON


def test_analyze_findings_cite_evidence():
    spans = [span("s1", status="ERROR", desc="NullReference", op="ProcessOrder")]
    logs = [
        log("l1", message="Order 1 failed", trace_id=TRACE_A, span_id="s1"),
        log("l2", message="Order 2 failed"),
    ]
    result = analyze_telemetry(logs, spans)
    assert result.empty_reason is None
    assert len(result.findings) == 2
    for f in result.findings:
        assert f.category == "telemetry"
        assert len(f.evidence) >= 1

    sig, fail = result.findings
    assert sig.data["kind"] == "error_signature"
    assert [e.source_id for e in sig.evidence] == ["l1", "l2"]
    assert all(e.source_type == "log" for e in sig.evidence)
    assert sig.data["trace_ids"] == [TRACE_A]

    assert fail.data["kind"] == "first_failing_span"
    assert fail.evidence[0].source_type == "span"
    assert fail.evidence[0].source_id == "s1"
    assert fail.data["correlated_log_ids"] == ["l1"]

    ids = [e.id for f in result.findings for e in f.evidence]
    assert ids == ["E1", "E2", "E3"]
