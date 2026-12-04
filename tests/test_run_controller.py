"""Unit tests for RunController (task 8.5).

Requirements 2.1, 2.4-2.9, 7.3-7.5, 8.7-8.9, 14.8-14.10.
"""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

import pytest

from incident_to_fix.adapters.base import AdapterError
from incident_to_fix.audit import AuditError, AuditKind, AuditTrail
from incident_to_fix.config import I2fConfig, ThresholdsConfig
from incident_to_fix.masking import Masker, MaskingError
from incident_to_fix.model import Message, ModelGateway, ModelParams, ModelResponse, ModelRunHalted
from incident_to_fix.models import (
    Commit,
    DlqMessage,
    EvidenceItem,
    Finding,
    FindingSet,
    LogEntry,
    RunState,
    Span,
    Unavailable,
)
from incident_to_fix.rca import ArtefactIndex, RcaValidator
from incident_to_fix.run import (
    IllegalTransition,
    IncidentValidationError,
    RunController,
    RunHalted,
)

T0 = datetime(2026, 1, 15, 9, 58, tzinfo=UTC)

LOG = LogEntry(
    id="log-0007", ts=T0, service="FulfilmentWorker", component="OrderConsumer",
    level="Error", message="deserialisation failed", exception_type="JsonException",
    trace_id="4bf92f3577b34da6a3ce929d0e0e4736", span_id="00f067aa0ba902b7",
)
SPAN = Span(
    trace_id="4bf92f3577b34da6a3ce929d0e0e4736", span_id="00f067aa0ba902b7",
    service="FulfilmentWorker", operation="OrderPlaced process", start=T0,
    end=T0 + timedelta(milliseconds=5), status="ERROR", status_description="boom",
)
DLQ = DlqMessage(
    message_id="msg-0042", entity="orders/$DeadLetterQueue", enqueued_at=T0,
    delivery_count=10, dead_letter_reason="MaxDeliveryCountExceeded", body="{}",
)
COMMIT = Commit(
    commit_id="9c1e2b4f00112233445566778899aabbccddeeff", author_alias="dev-a",
    timestamp=T0 - timedelta(days=1), message="rename field",
    changed_files=["src/Shared.Contracts/OrderPlaced.cs"],
)

INCIDENT = {
    "incident_id": "INC-002",
    "timestamp": "2026-01-15T09:58:02Z",
    "service": "FulfilmentWorker",
    "description": "Orders stuck in fulfilment",
    "correlation_ids": ["4bf92f3577b34da6a3ce929d0e0e4736"],
}


def make_rca(run_id: str, confidence: float = 0.82) -> dict:
    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "incident_id": "INC-002",
        "ai_generated": True,
        "model_id": "azure-openai/gpt-4o-2024-08-06",
        "validity": "valid",
        "summary": "Consumer fails to deserialise OrderPlaced after field rename.",
        "failure_category": "message_contract_mismatch",
        "root_cause": {"statement": "customerId renamed", "evidence_ids": ["E1", "E2"]},
        "affected_components": ["FulfilmentWorker/OrderConsumer"],
        "timeline": [{"ts": "2026-01-15T09:58:02Z", "event": "first DLQ", "evidence_ids": ["E1"]}],
        "evidence": [
            {"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042", "excerpt": "x"},
            {"id": "E2", "source_type": "log", "source_id": "log-0007", "excerpt": "y"},
        ],
        "alternative_hypotheses": [
            {"hypothesis": "broker outage", "rejected_because": "other queues healthy"}
        ],
        "confidence": confidence,
        "suspected_commits": [
            {"commit_id": "9c1e2b4", "rank": 1, "rationale": "renames field",
             "matched_terms": ["OrderPlaced.cs"]}
        ],
        "recommended_fix": {"description": "restore name",
                            "files": ["src/Shared.Contracts/OrderPlaced.cs"]},
        "unavailable_evidence_categories": [],
        "recommendation": "draft_fix",
    }


def _clock():
    ticks = count()
    return lambda: datetime(2026, 1, 15, 10, 15, tzinfo=UTC) + timedelta(seconds=next(ticks))


def _findings(category: str) -> FindingSet:
    return FindingSet(
        category=category,
        findings=[
            Finding(
                category=category, summary=f"{category} finding",
                evidence=[EvidenceItem(id="E1", source_type="log", source_id="log-0007", excerpt="x")],
            )
        ],
    )


def ok(category: str):
    return lambda scope, token: _findings(category)


ALL_OK = {c: ok(c) for c in ("telemetry", "dead_letter", "change")}


@pytest.fixture
def trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "runs", lambda _r: Masker(), clock=_clock(), env={})


def make_controller(trail: AuditTrail, **thresholds) -> RunController:
    index = ArtefactIndex(logs=[LOG], spans=[SPAN], dlq_messages=[DLQ], commits=[COMMIT])
    return RunController(
        trail,
        config=I2fConfig(thresholds=ThresholdsConfig(**thresholds)),
        validator=RcaValidator(index),
        clock=_clock(),
    )


def kinds(trail: AuditTrail, run_id: str) -> list[AuditKind]:
    return [e.kind for e in trail.entries(run_id)]


def to_synthesising(ctl: RunController, specialists=ALL_OK) -> str:
    run = ctl.start(INCIDENT)
    ctl.determine_scope(run.run_id)
    ctl.dispatch_specialists(run.run_id, specialists)
    return run.run_id


# --------------------------------------------------------------------------- intake / scope


def test_start_creates_unique_runs_and_audits_start(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    a, b = ctl.start(INCIDENT), ctl.start(INCIDENT)
    assert a.run_id != b.run_id
    assert a.state == RunState.SCOPING
    first = next(iter(trail.entries(a.run_id)))
    assert first.kind == AuditKind.RUN_STARTED and first.payload["incident_id"] == "INC-002"


def test_start_rejects_missing_fields_without_creating_run(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    with pytest.raises(IncidentValidationError) as exc:
        ctl.start({"incident_id": "INC-9", "service": "x"})
    assert set(exc.value.missing_fields) == {"timestamp", "description"}
    assert not (trail.runs_dir.exists() and any(trail.runs_dir.iterdir()))


def test_determine_scope_uses_incident(trail: AuditTrail) -> None:
    ctl = make_controller(trail, lookback_days=3)
    run = ctl.start(INCIDENT)
    scope = ctl.determine_scope(run.run_id)
    assert scope.services == ["FulfilmentWorker"]
    assert scope.correlation_ids == INCIDENT["correlation_ids"]
    assert scope.window_start < run.incident.timestamp < scope.window_end
    assert scope.lookback_days == 3
    assert ctl.get_run(run.run_id).state == RunState.INVESTIGATING


def test_illegal_transition_is_audited(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run = ctl.start(INCIDENT)
    with pytest.raises(IllegalTransition):
        ctl.dispatch_specialists(run.run_id, ALL_OK)  # still SCOPING
    assert AuditKind.TOOL_BLOCKED in kinds(trail, run.run_id)
    with pytest.raises(IllegalTransition):
        ctl.transition(run.run_id, "approve")


# --------------------------------------------------------------------------- specialists


def test_all_specialists_succeed(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run_id = to_synthesising(ctl)
    run = ctl.get_run(run_id)
    assert run.state == RunState.SYNTHESISING
    assert all(isinstance(v, FindingSet) for v in run.findings.values())
    assert ctl.failed_categories(run_id) == []


def test_failures_timeouts_and_adapter_errors_mark_unavailable(trail: AuditTrail) -> None:
    ctl = make_controller(trail, specialist_timeout_s=0.2)

    def boom(scope, token):
        raise ValueError("bad data")

    async def slow(scope, token):
        await asyncio.sleep(5)

    def adapter_down(scope, token):
        raise AdapterError(None, None)

    run_id = to_synthesising(ctl, {"telemetry": boom, "dead_letter": slow, "change": adapter_down})
    findings = ctl.get_run(run_id).findings
    assert ctl.failed_categories(run_id) == ["change", "dead_letter", "telemetry"]
    assert "timed out" in findings["dead_letter"].reason
    change = findings["change"]
    assert isinstance(change, Unavailable)
    assert change.adapter_name == "unknown adapter" and change.reason == "unknown reason"
    entries = list(trail.entries(run_id))
    assert sum(e.kind == AuditKind.SPECIALIST_FAILED for e in entries) == 3
    assert any(e.kind == AuditKind.ADAPTER_ERROR and e.payload["adapter_name"] == "unknown adapter"
               for e in entries)
    assert ctl.get_run(run_id).state == RunState.SYNTHESISING  # not halted


def test_sync_specialist_timeout_does_not_block(trail: AuditTrail) -> None:
    ctl = make_controller(trail, specialist_timeout_s=0.2)
    release = threading.Event()

    def stuck(scope, token):
        release.wait(5)
        return _findings("telemetry")

    t = time.monotonic()
    run_id = to_synthesising(ctl, {**ALL_OK, "telemetry": stuck})
    release.set()
    assert time.monotonic() - t < 3
    assert ctl.failed_categories(run_id) == ["telemetry"]


def test_missing_specialist_marked_unavailable(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run_id = to_synthesising(ctl, {"telemetry": ok("telemetry"), "change": ok("change")})
    assert ctl.failed_categories(run_id) == ["dead_letter"]


# --------------------------------------------------------------------------- masking halt


def test_masking_error_in_specialist_halts_run(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run = ctl.start(INCIDENT)
    ctl.determine_scope(run.run_id)

    def leak(scope, token):
        raise MaskingError("detector timeout")

    with pytest.raises(RunHalted):
        ctl.dispatch_specialists(run.run_id, {**ALL_OK, "telemetry": leak})
    assert ctl.get_run(run.run_id).state == RunState.HALTED
    assert ctl.token_for(run.run_id).cancelled
    assert AuditKind.RUN_HALTED in kinds(trail, run.run_id)
    with pytest.raises(RunHalted):
        ctl.submit_rca(run.run_id, make_rca(run.run_id))


def test_gateway_masking_failure_halts_and_blocks_further_model_calls(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run = ctl.start(INCIDENT)
    ctl.determine_scope(run.run_id)

    class _Broken(Masker):
        def mask_text(self, text):  # noqa: ANN001
            raise MaskingError("boom")

    calls: list[int] = []

    class _Provider:
        name = "spy"

        def complete(self, messages, params):  # noqa: ANN001
            calls.append(1)
            return ModelResponse(content="ok", model_id="m")

    gw = ModelGateway(
        _Provider(), ModelParams(model_id="m", temperature=0.1, max_tokens=10), trail,
        masker=_Broken(), halt=ctl.halt, is_halted=ctl.is_halted,
    )

    def analyst(scope, token):
        gw.invoke(scope.run_id, "i2f-log-trace-analyst", [Message(role="user", content="hi")])
        return _findings("telemetry")

    with pytest.raises(RunHalted):
        ctl.dispatch_specialists(run.run_id, {**ALL_OK, "telemetry": analyst})
    assert ctl.is_halted(run.run_id) and calls == []
    with pytest.raises(ModelRunHalted):
        gw.invoke(run.run_id, "x", [Message(role="user", content="again")])
    assert kinds(trail, run.run_id).count(AuditKind.RUN_HALTED) == 1


def test_guard_context_halts_on_masking_error(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run = ctl.start(INCIDENT)
    with pytest.raises(RunHalted), ctl.guard(run.run_id):
        raise MaskingError("invalid rule")
    assert ctl.get_run(run.run_id).state == RunState.HALTED
    with pytest.raises(RunHalted):
        ctl.determine_scope(run.run_id)


# --------------------------------------------------------------------------- RCA + routing


def test_valid_rca_accepted_and_unavailable_filled(trail: AuditTrail) -> None:
    ctl = make_controller(trail)

    def boom(scope, token):
        raise RuntimeError("x")

    run_id = to_synthesising(ctl, {**ALL_OK, "dead_letter": boom})
    sub = ctl.submit_rca(run_id, make_rca(run_id))
    assert sub.status == "accepted" and sub.attempt == 1
    assert ctl.get_run(run_id).rca["unavailable_evidence_categories"] == ["dead_letter"]


@pytest.mark.parametrize(
    ("confidence", "threshold", "route", "state"),
    [
        (0.6, 0.6, "draft_fix", RunState.DRAFTING_FIX),
        (0.82, 0.6, "draft_fix", RunState.DRAFTING_FIX),
        (0.59, 0.6, "manual_investigation", RunState.AWAITING_APPROVAL),
        (0.0, 0.0, "draft_fix", RunState.DRAFTING_FIX),
    ],
)
def test_confidence_routing(trail: AuditTrail, confidence, threshold, route, state) -> None:
    ctl = make_controller(trail, confidence=threshold)
    run_id = to_synthesising(ctl)
    assert ctl.submit_rca(run_id, make_rca(run_id, confidence)).status == "accepted"
    assert ctl.route_after_rca(run_id) == route
    run = ctl.get_run(run_id)
    assert run.state == state and run.rca["recommendation"] == route


def test_rca_regenerated_twice_then_presented_invalid(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run_id = to_synthesising(ctl)
    bad = make_rca(run_id)
    bad["alternative_hypotheses"] = []
    first, second = ctl.submit_rca(run_id, bad), ctl.submit_rca(run_id, bad)
    assert (first.status, first.attempts_remaining) == ("regenerate", 2)
    assert (second.status, second.attempts_remaining) == ("regenerate", 1)
    third = ctl.submit_rca(run_id, bad)
    assert third.status == "invalid" and third.audit_recorded is True
    assert AuditKind.RCA_VALIDATION_FAILED in kinds(trail, run_id)
    assert ctl.route_after_rca(run_id) == "manual_investigation"
    run = ctl.get_run(run_id)
    assert run.state == RunState.AWAITING_APPROVAL
    assert run.rca["validity"] == "invalid"
    with pytest.raises(IllegalTransition):
        ctl.submit_rca(run_id, make_rca(run_id))  # no fourth attempt


def test_invalid_rca_presented_even_when_audit_write_fails(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run_id = to_synthesising(ctl)
    original = trail.append

    def failing(run_id_, kind, actor, payload=None):  # noqa: ANN001
        if kind == AuditKind.RCA_VALIDATION_FAILED:
            raise AuditError("disk full")
        return original(run_id_, kind, actor, payload)

    trail.append = failing  # type: ignore[method-assign]
    for _ in range(3):
        sub = ctl.submit_rca(run_id, {"garbage": True})
    assert sub.status == "invalid" and sub.audit_recorded is False
    assert ctl.route_after_rca(run_id) == "manual_investigation"
    run = ctl.get_run(run_id)
    assert run.state == RunState.AWAITING_APPROVAL and run.rca["validity"] == "invalid"


def test_rca_for_another_run_is_rejected(trail: AuditTrail) -> None:
    ctl = make_controller(trail)
    run_id = to_synthesising(ctl)
    sub = ctl.submit_rca(run_id, make_rca("run_20260115T101500Z_00000000"))
    assert sub.status == "regenerate"
    assert any(e["rule"] == "run_identity" for e in sub.errors)
