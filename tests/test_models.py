"""Unit tests for incident_to_fix.models (task 1.4). Synthetic data only."""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from incident_to_fix.models import (
    GENESIS_HASH,
    ApprovalDecision,
    AuditEntry,
    AuditKind,
    ChainVerificationReport,
    CommandResult,
    Commit,
    DlqMessage,
    DraftFix,
    EvidenceItem,
    Finding,
    FindingSet,
    IncidentInput,
    InvestigationScope,
    LogEntry,
    Run,
    RunState,
    Span,
    Unavailable,
)

T0 = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


def _incident(**kw):
    data = dict(
        incident_id="INC-002",
        timestamp=T0,
        service="FulfilmentWorker",
        description="Orders stuck in DLQ",
        source_format="alert_json",
    )
    data.update(kw)
    return IncidentInput(**data)


def _evidence():
    return EvidenceItem(id="E1", source_type="dlq_message", source_id="msg-0042", excerpt="...")


def test_models_are_frozen_and_forbid_extra():
    inc = _incident()
    with pytest.raises(ValidationError):
        inc.service = "Other"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        _incident(unexpected="x")


def test_incident_rejects_naive_timestamp_and_bad_format():
    with pytest.raises(ValidationError):
        _incident(timestamp=datetime(2026, 1, 15, 10, 0))
    with pytest.raises(ValidationError):
        _incident(source_format="email")


def test_scope_window_order():
    with pytest.raises(ValidationError):
        InvestigationScope(
            run_id="run_x", window_start=T0, window_end=T0 - timedelta(minutes=1),
            services=[], queues=[], correlation_ids=[],
        )
    scope = InvestigationScope(
        run_id="run_x", window_start=T0 - timedelta(hours=1), window_end=T0,
        services=["OrderService"], queues=["orders"], correlation_ids=[],
    )
    assert scope.lookback_days == 7


def test_span_end_not_before_start():
    with pytest.raises(ValidationError):
        Span(trace_id="a" * 32, span_id="b" * 16, service="s", operation="op",
             start=T0, end=T0 - timedelta(seconds=1), status="ERROR")


def test_finding_requires_at_least_one_evidence_item():
    with pytest.raises(ValidationError):
        Finding(category="dead_letter", summary="s", evidence=[])
    f = Finding(category="dead_letter", summary="s", evidence=[_evidence()])
    assert len(f.evidence) == 1


def test_evidence_source_type_is_restricted():
    with pytest.raises(ValidationError):
        EvidenceItem(id="E1", source_type="email", source_id="x", excerpt="")


def test_empty_finding_set_requires_reason():
    with pytest.raises(ValidationError):
        FindingSet(category="telemetry", findings=[])
    fs = FindingSet(category="telemetry", findings=[], empty_reason="no telemetry in scope")
    assert fs.empty_reason == "no telemetry in scope"


def test_commit_projection_drops_author():
    c = Commit(commit_id="9c1e2b4", author_alias="dev-alpha", timestamp=T0, message="m",
               changed_files=["src/Shared.Contracts/OrderPlaced.cs"], changed_symbols=["OrderPlaced"])
    cs = c.to_change_set()
    assert "author_alias" not in cs.model_dump()
    assert cs.changed_files == c.changed_files and cs.commit_id == c.commit_id


def test_dlq_delivery_count_non_negative():
    with pytest.raises(ValidationError):
        DlqMessage(message_id="m1", entity="orders", enqueued_at=T0, delivery_count=-1,
                   dead_letter_reason="MaxDeliveryCountExceeded", body="{}")


@pytest.mark.parametrize("decision", ["approve", "reject", "request_changes"])
def test_approval_decision_accepts_valid(decision):
    assert ApprovalDecision(decision=decision, approver_id="approver-1").decision == decision


@pytest.mark.parametrize(
    "payload",
    [
        {"decision": "merge", "approver_id": "a"},
        {"decision": "approve", "approver_id": ""},
        {"decision": "approve", "approver_id": "   "},
        {"decision": "approve"},
    ],
)
def test_approval_decision_rejects_invalid(payload):
    with pytest.raises(ValidationError):
        ApprovalDecision(**payload)


def _entry(**kw):
    data = dict(seq=0, ts=T0, run_id="run_x", kind=AuditKind.RUN_STARTED, actor="orchestrator",
                payload={}, prev_hash=GENESIS_HASH, entry_hash="a" * 64)
    data.update(kw)
    return AuditEntry(**data)


def test_audit_entry_requires_utc_timestamp():
    assert _entry().ts.utcoffset() == timedelta(0)
    with pytest.raises(ValidationError):
        _entry(ts=datetime(2026, 1, 15, 10, 0))
    with pytest.raises(ValidationError):
        _entry(ts=datetime(2026, 1, 15, 11, 0, tzinfo=timezone(timedelta(hours=1))))


def test_audit_entry_hash_format_and_kind():
    with pytest.raises(ValidationError):
        _entry(entry_hash="XYZ")
    with pytest.raises(ValidationError):
        _entry(kind="not_a_kind")
    assert _entry(kind="tool_blocked").kind is AuditKind.TOOL_BLOCKED


def test_audit_entry_json_round_trip():
    e = _entry(payload={"k": "v"})
    assert AuditEntry.model_validate_json(e.model_dump_json()) == e


def test_chain_report_consistency():
    ChainVerificationReport(run_id="r", intact=True, entries_checked=3)
    ChainVerificationReport(run_id="r", intact=False, entries_checked=3, first_broken_seq=1, reason="hash mismatch")
    with pytest.raises(ValidationError):
        ChainVerificationReport(run_id="r", intact=False, entries_checked=3)
    with pytest.raises(ValidationError):
        ChainVerificationReport(run_id="r", intact=True, entries_checked=3, first_broken_seq=0)


def test_command_result_succeeded():
    assert CommandResult(command="dotnet test", exit_code=0).succeeded
    assert not CommandResult(command="dotnet test", exit_code=1).succeeded
    assert not CommandResult(command="dotnet test", exit_code=0, timed_out=True).succeeded


def test_run_defaults_terminal_and_findings_union():
    run = Run(run_id="run_x", incident=_incident(), created_at=T0)
    assert run.state is RunState.CREATED and not run.is_terminal
    run2 = run.model_copy(update={"state": RunState.HALTED})
    assert run2.is_terminal and run.state is RunState.CREATED
    run3 = Run(
        run_id="run_x", incident=_incident(), created_at=T0,
        findings={
            "telemetry": FindingSet(category="telemetry", findings=[], empty_reason="no telemetry in scope"),
            "dead_letter": Unavailable(category="dead_letter", reason="unknown reason", adapter_name="unknown adapter"),
        },
    )
    assert isinstance(run3.findings["dead_letter"], Unavailable)
    assert Run.model_validate_json(run3.model_dump_json()) == run3


def test_draft_fix_verification_literal():
    ok = CommandResult(command="c", exit_code=0)
    with pytest.raises(ValidationError):
        DraftFix(run_id="r", patch="", build=ok, repro_without_fix=ok, tests_with_fix=ok, verification="maybe")


def test_log_entry_optional_fields_default():
    e = LogEntry(id="l1", ts=T0, service="s", component="c", level="Error", message="boom")
    assert e.exception_type is None and e.stack == [] and e.trace_id is None
