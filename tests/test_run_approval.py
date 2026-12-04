"""Unit tests for ApprovalGate, ExternalWriteGuard, publishing, ScriptedApprover (task 8.11).

Requirements 9.6, 9.7, 10.1-10.6, 12.9, 17.1.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

import pytest

from incident_to_fix.adapters.base import AdapterError, DraftPrRequest, PrRef
from incident_to_fix.adapters.mock import MockPullRequestAdapter
from incident_to_fix.audit import AuditKind, AuditTrail
from incident_to_fix.config import I2fConfig
from incident_to_fix.masking import Masker
from incident_to_fix.models import (
    CommandResult,
    DlqMessage,
    DraftFix,
    EvidenceItem,
    Finding,
    FindingSet,
    LogEntry,
    RunState,
)
from incident_to_fix.rca import ArtefactIndex, RcaValidator
from incident_to_fix.run import (
    ApprovalDecisionError,
    ApprovalGate,
    ExternalWriteBlocked,
    IllegalTransition,
    Revision,
    RunController,
    ScriptedApprover,
)

T0 = datetime(2026, 1, 15, 9, 58, tzinfo=UTC)
LOG = LogEntry(id="log-0007", ts=T0, service="FulfilmentWorker", component="OrderConsumer",
               level="Error", message="deserialisation failed")
DLQ = DlqMessage(message_id="msg-0042", entity="orders/$DeadLetterQueue", enqueued_at=T0,
                 delivery_count=10, dead_letter_reason="MaxDeliveryCountExceeded", body="{}")
INCIDENT = {
    "incident_id": "INC-002", "timestamp": "2026-01-15T09:58:02Z",
    "service": "FulfilmentWorker", "description": "Orders stuck in fulfilment",
}
PATCH = "--- a/src/Shared.Contracts/OrderPlaced.cs\n+++ b/src/Shared.Contracts/OrderPlaced.cs\n"


def make_rca(run_id: str, confidence: float) -> dict:
    return {
        "schema_version": "1.0", "run_id": run_id, "incident_id": "INC-002",
        "ai_generated": True, "model_id": "azure-openai/gpt-4o-2024-08-06", "validity": "valid",
        "summary": "Consumer fails to deserialise OrderPlaced.",
        "failure_category": "message_contract_mismatch",
        "root_cause": {"statement": "customerId renamed", "evidence_ids": ["E1", "E2"]},
        "affected_components": ["FulfilmentWorker/OrderConsumer"],
        "timeline": [{"ts": "2026-01-15T09:58:02Z", "event": "first DLQ", "evidence_ids": ["E1"]}],
        "evidence": [
            {"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042", "excerpt": "x"},
            {"id": "E2", "source_type": "log", "source_id": "log-0007", "excerpt": "y"},
        ],
        "alternative_hypotheses": [{"hypothesis": "broker outage", "rejected_because": "healthy"}],
        "confidence": confidence, "suspected_commits": [],
        "recommended_fix": {"description": "restore name", "files": ["src/Shared.Contracts/OrderPlaced.cs"]},
        "unavailable_evidence_categories": [], "recommendation": "draft_fix",
    }


def _clock():
    ticks = count()
    return lambda: datetime(2026, 1, 15, 10, 15, tzinfo=UTC) + timedelta(seconds=next(ticks))


def _ok(category: str):
    fs = FindingSet(category=category, findings=[Finding(
        category=category, summary="f",
        evidence=[EvidenceItem(id="E1", source_type="log", source_id="log-0007", excerpt="x")])])
    return lambda scope, token: fs


def cmd(exit_code: int) -> CommandResult:
    return CommandResult(command="dotnet test", exit_code=exit_code)


def make_fix(run_id: str, verification: str = "verified") -> DraftFix:
    return DraftFix(run_id=run_id, patch=PATCH, test_files=["tests/T.cs"],
                    changed_files=["src/Shared.Contracts/OrderPlaced.cs"], build=cmd(0),
                    repro_without_fix=cmd(1), tests_with_fix=cmd(0), verification=verification)


class SpyPr:
    """Records every write it receives; used to prove the guard blocks writes."""

    name = "spy-pr"

    def __init__(self, fail: bool = False) -> None:
        self.calls: list[str] = []
        self.fail = fail

    def create_branch(self, run_id: str, base: str, patch: str) -> str:
        self.calls.append("create_branch")
        if self.fail:
            raise AdapterError("spy-pr", "host unreachable")
        return f"i2f/{run_id}"

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef:
        self.calls.append("open_draft_pr")
        return PrRef(id="1", url="https://example.invalid/pr/1", branch=request.branch)


@pytest.fixture
def trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "runs", lambda _r: Masker(), clock=_clock(), env={})


@pytest.fixture
def ctl(trail: AuditTrail) -> RunController:
    return RunController(trail, config=I2fConfig(),
                         validator=RcaValidator(ArtefactIndex(logs=[LOG], dlq_messages=[DLQ])),
                         clock=_clock())


def to_gate(ctl: RunController, gate: ApprovalGate, confidence: float = 0.82) -> str:
    run_id = ctl.start(INCIDENT).run_id
    ctl.determine_scope(run_id)
    ctl.dispatch_specialists(run_id, {c: _ok(c) for c in ("telemetry", "dead_letter", "change")})
    assert ctl.submit_rca(run_id, make_rca(run_id, confidence)).status == "accepted"
    if ctl.route_after_rca(run_id) == "draft_fix":
        gate.submit_fix(run_id, make_fix(run_id))
    assert ctl.get_run(run_id).state == RunState.AWAITING_APPROVAL
    return run_id


def kinds(trail: AuditTrail, run_id: str) -> list[AuditKind]:
    return [e.kind for e in trail.entries(run_id)]


# --------------------------------------------------------------------------- tests


def test_packet_contains_rca_diff_tests_confidence(ctl, trail) -> None:
    gate = ApprovalGate(ctl, SpyPr())
    run_id = to_gate(ctl, gate)
    packet = gate.request_approval(run_id)
    assert packet.diff == PATCH and packet.confidence == 0.82
    assert packet.test_results["repro_without_fix"]["succeeded"] is False
    assert packet.verification == "verified"
    assert run_id in packet.rca_markdown
    assert AuditKind.APPROVAL_REQUESTED in kinds(trail, run_id)


def test_writes_blocked_while_awaiting_approval(ctl, trail) -> None:
    spy = SpyPr()
    gate = ApprovalGate(ctl, spy)
    run_id = to_gate(ctl, gate)
    with pytest.raises(ExternalWriteBlocked):
        gate._pr.create_branch(run_id, "main", PATCH)
    with pytest.raises(IllegalTransition):
        gate.publish(run_id)
    assert spy.calls == []
    assert AuditKind.EXTERNAL_WRITE not in kinds(trail, run_id)


def test_approve_then_publish_opens_draft_pr(ctl, trail, tmp_path) -> None:
    adapter = MockPullRequestAdapter(I2fConfig(), runs_root=tmp_path / "out")
    gate = ApprovalGate(ctl, adapter)
    run_id = to_gate(ctl, gate)
    gate.request_approval(run_id)
    gate.decide(run_id, {"decision": "approve", "approver_id": "eng-1"})
    assert ctl.get_run(run_id).state == RunState.APPROVED
    result = gate.publish(run_id)
    assert result.status == "published" and result.pr.draft is True
    assert result.branch == f"i2f/{run_id}"
    assert ctl.get_run(run_id).state == RunState.CLOSED_PUBLISHED
    desc = (tmp_path / "out" / run_id / "pr" / "description.md").read_text(encoding="utf-8")
    for needle in (run_id, "AI-generated", "azure-openai/gpt-4o-2024-08-06", "Verification status",
                   "verified", "Test results", "Root-cause analysis: INC-002"):
        assert needle in desc
    ks = kinds(trail, run_id)
    assert ks.count(AuditKind.EXTERNAL_WRITE) == 2
    assert ks.index(AuditKind.APPROVAL_DECISION) < ks.index(AuditKind.EXTERNAL_WRITE)


def test_reject_closes_without_writes(ctl, trail) -> None:
    spy = SpyPr()
    gate = ApprovalGate(ctl, spy)
    run_id = to_gate(ctl, gate)
    gate.decide(run_id, {"decision": "reject", "approver_id": "eng-1", "comment": "wrong"})
    assert ctl.get_run(run_id).state == RunState.CLOSED_REJECTED
    with pytest.raises(IllegalTransition):
        gate.publish(run_id)
    with pytest.raises(ExternalWriteBlocked):
        gate._pr.create_branch(run_id, "main", PATCH)
    assert spy.calls == []
    ks = kinds(trail, run_id)
    assert AuditKind.RUN_CLOSED in ks and AuditKind.EXTERNAL_WRITE not in ks


@pytest.mark.parametrize("payload", [
    {"decision": "merge", "approver_id": "eng-1"},
    {"decision": "approve", "approver_id": ""},
    {"decision": "approve", "approver_id": "   "},
    {"decision": "approve"},
    {"decision": "approve", "approver_id": "eng-1", "bypass": True},
])
def test_invalid_decisions_rejected(ctl, payload) -> None:
    gate = ApprovalGate(ctl, SpyPr())
    run_id = to_gate(ctl, gate)
    with pytest.raises(ApprovalDecisionError):
        gate.decide(run_id, payload)
    assert ctl.get_run(run_id).state == RunState.AWAITING_APPROVAL
    assert ctl.get_run(run_id).decisions == []


def test_request_changes_routes_comment_to_fix_drafter(ctl) -> None:
    seen: list[tuple[str, str | None]] = []

    def reviser(run, target, comment):
        seen.append((target, comment))
        return Revision(draft_fix=make_fix(run.run_id).model_copy(update={"revisions": 1}))

    gate = ApprovalGate(ctl, SpyPr(), reviser=reviser)
    run_id = to_gate(ctl, gate)
    run = gate.decide(run_id, {"decision": "request_changes", "approver_id": "eng-1",
                               "comment": "add null guard"})
    assert seen == [("fix_drafter", "add null guard")]
    assert run.state == RunState.AWAITING_APPROVAL and run.draft_fix.revisions == 1


def test_request_changes_low_confidence_routes_to_specialists(ctl) -> None:
    gate = ApprovalGate(ctl, SpyPr())  # no reviser: caller submits revision
    run_id = to_gate(ctl, gate, confidence=0.3)
    run = gate.decide(run_id, {"decision": "request_changes", "approver_id": "eng-1"})
    assert run.state == RunState.REVISING
    revised = dict(run.rca, summary="revised")
    run = gate.submit_revision(run_id, Revision(rca=revised))
    assert run.state == RunState.AWAITING_APPROVAL and run.rca["summary"] == "revised"


def test_approved_without_fix_publishes_nothing(ctl) -> None:
    spy = SpyPr()
    gate = ApprovalGate(ctl, spy)
    run_id = to_gate(ctl, gate, confidence=0.3)
    gate.decide(run_id, {"decision": "approve", "approver_id": "eng-1"})
    assert gate.publish(run_id).status == "nothing_to_publish"
    assert spy.calls == [] and ctl.get_run(run_id).state == RunState.CLOSED_PUBLISHED


def test_adapter_failure_moves_run_to_failed(ctl, trail) -> None:
    gate = ApprovalGate(ctl, SpyPr(fail=True))
    run_id = to_gate(ctl, gate)
    gate.decide(run_id, {"decision": "approve", "approver_id": "eng-1"})
    result = gate.publish(run_id)
    assert result.status == "failed" and "host unreachable" in result.error
    assert ctl.get_run(run_id).state == RunState.FAILED
    assert AuditKind.RUN_FAILED in kinds(trail, run_id)


def test_scripted_approver_goes_through_gate(ctl, trail) -> None:
    spy = SpyPr()
    gate = ApprovalGate(ctl, spy)
    run_id = to_gate(ctl, gate)
    result = ScriptedApprover(gate).approve_and_publish(run_id)
    assert result.status == "published"
    decision = ctl.get_run(run_id).decisions[-1]
    assert decision.approver_id == "eval-harness" and decision.automated is True
    entry = next(e for e in trail.entries(run_id) if e.kind == AuditKind.APPROVAL_DECISION)
    assert entry.payload["automated"] is True


def test_no_config_key_bypasses_gate() -> None:
    with pytest.raises(Exception):
        I2fConfig.model_validate({"approval": {"bypass": True}})
    assert not any("approv" in name for name in I2fConfig.model_fields)
