"""Core data models for the Incident-to-Fix deterministic core.

All models are pydantic v2, immutable (``frozen=True``) and reject unknown
fields (``extra="forbid"``). JSON field names are snake_case. State changes
(for example a run moving between states) are expressed with
``model.model_copy(update=...)`` rather than mutation.

Requirements: 2.1, 3.5, 7.2, 10.3, 11.1.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
    "ApprovalDecision",
    "AuditEntry",
    "AuditKind",
    "ChainVerificationReport",
    "CommandResult",
    "Commit",
    "CommitChangeSet",
    "DlqMessage",
    "DraftFix",
    "EvidenceItem",
    "Finding",
    "FindingSet",
    "GENESIS_HASH",
    "IncidentInput",
    "InvestigationScope",
    "LogEntry",
    "Run",
    "RunState",
    "Span",
    "TERMINAL_STATES",
    "Unavailable",
]

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

#: ``prev_hash`` of the first audit entry in every chain (Req 11.2).
GENESIS_HASH = "0" * 64


class _Model(BaseModel):
    """Base for every core model: immutable, strict about unknown keys."""

    model_config = ConfigDict(frozen=True, extra="forbid")


def _require_aware(value: datetime, field: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware")
    return value


# ---------------------------------------------------------------------------
# Intake and scope
# ---------------------------------------------------------------------------


class IncidentInput(_Model):
    """A parsed alert payload or ticket (Req 2.2, 2.3)."""

    incident_id: str = Field(min_length=1)
    timestamp: datetime
    service: str = Field(min_length=1)
    description: str = Field(min_length=1)
    source_format: Literal["alert_json", "ticket_markdown"]
    correlation_ids: list[str] = Field(default_factory=list)
    severity: str | None = None

    @field_validator("timestamp")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return _require_aware(v, "timestamp")


class InvestigationScope(_Model):
    """Time window, services, queues and correlation IDs to investigate (Req 2.4)."""

    run_id: str = Field(min_length=1)
    window_start: datetime
    window_end: datetime
    services: list[str]
    queues: list[str]
    correlation_ids: list[str]
    lookback_days: int = Field(default=7, ge=0)

    @model_validator(mode="after")
    def _window_order(self) -> InvestigationScope:
        _require_aware(self.window_start, "window_start")
        _require_aware(self.window_end, "window_end")
        if self.window_start > self.window_end:
            raise ValueError("window_start must not be after window_end")
        return self


# ---------------------------------------------------------------------------
# Telemetry, dead letters, source control
# ---------------------------------------------------------------------------


class LogEntry(_Model):
    id: str = Field(min_length=1)
    ts: datetime
    service: str
    component: str
    level: str
    message: str
    exception_type: str | None = None
    stack: list[str] = Field(default_factory=list)
    trace_id: str | None = None
    span_id: str | None = None


class Span(_Model):
    """One OpenTelemetry span."""

    trace_id: str = Field(min_length=1)
    span_id: str = Field(min_length=1)
    parent_span_id: str | None = None
    service: str
    operation: str
    start: datetime
    end: datetime
    status: Literal["OK", "ERROR", "UNSET"]
    status_description: str | None = None
    attributes: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _end_after_start(self) -> Span:
        if self.end < self.start:
            raise ValueError("span end must not be before start")
        return self


class DlqMessage(_Model):
    """A dead-lettered message, as peeked (never received) from the DLQ."""

    message_id: str = Field(min_length=1)
    entity: str
    enqueued_at: datetime
    delivery_count: int = Field(ge=0)
    dead_letter_reason: str
    dead_letter_error_description: str | None = None
    application_properties: dict[str, str] = Field(default_factory=dict)
    body: str


class Commit(_Model):
    commit_id: str = Field(min_length=1)
    author_alias: str
    timestamp: datetime
    message: str
    changed_files: list[str] = Field(default_factory=list)
    changed_symbols: list[str] = Field(default_factory=list)

    def to_change_set(self) -> CommitChangeSet:
        """Project to the author-free view used for ranking (Req 17.3)."""
        return CommitChangeSet(
            commit_id=self.commit_id,
            timestamp=self.timestamp,
            changed_files=list(self.changed_files),
            changed_symbols=list(self.changed_symbols),
        )


class CommitChangeSet(_Model):
    """Code-change-only projection of a commit. Has no author fields by design."""

    commit_id: str = Field(min_length=1)
    timestamp: datetime
    changed_files: list[str] = Field(default_factory=list)
    changed_symbols: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class EvidenceItem(_Model):
    id: str = Field(min_length=1)  # "E1", "E2", ...
    source_type: Literal["log", "span", "dlq_message", "commit"]
    source_id: str = Field(min_length=1)
    excerpt: str  # masked


class Finding(_Model):
    """A specialist finding; always cites at least one Evidence_Item (Req 3.5)."""

    category: Literal["telemetry", "dead_letter", "change"]
    summary: str
    evidence: list[EvidenceItem] = Field(min_length=1)
    data: dict = Field(default_factory=dict)


class FindingSet(_Model):
    category: str
    findings: list[Finding] = Field(default_factory=list)
    empty_reason: str | None = None

    @model_validator(mode="after")
    def _reason_when_empty(self) -> FindingSet:
        if not self.findings and not self.empty_reason:
            raise ValueError("an empty FindingSet requires empty_reason")
        return self


class Unavailable(_Model):
    """Placeholder for an evidence category whose specialist failed (Req 2.7)."""

    category: str
    reason: str = Field(min_length=1)
    adapter_name: str | None = None


# ---------------------------------------------------------------------------
# Approval and fix
# ---------------------------------------------------------------------------


class ApprovalDecision(_Model):
    """Exactly one of approve / reject / request_changes with an approver (Req 10.3)."""

    decision: Literal["approve", "reject", "request_changes"]
    approver_id: str = Field(min_length=1)
    comment: str | None = None
    automated: bool = False

    @field_validator("approver_id")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("approver_id must not be blank")
        return v


class CommandResult(_Model):
    command: str
    exit_code: int | None = None  # None when the process was killed on timeout
    stdout: str = ""
    stderr: str = ""
    duration_s: float = Field(default=0.0, ge=0.0)
    timed_out: bool = False

    @property
    def succeeded(self) -> bool:
        return not self.timed_out and self.exit_code == 0


class DraftFix(_Model):
    run_id: str
    patch: str
    test_files: list[str] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)
    build: CommandResult
    repro_without_fix: CommandResult
    tests_with_fix: CommandResult
    verification: Literal["verified", "unverified"]
    revisions: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


class AuditKind(StrEnum):
    RUN_STARTED = "run_started"
    AGENT_INVOKED = "agent_invoked"
    TOOL_CALL = "tool_call"
    TOOL_BLOCKED = "tool_blocked"
    ADAPTER_CALL = "adapter_call"
    ADAPTER_ERROR = "adapter_error"
    MODEL_INPUT = "model_input"
    MODEL_OUTPUT = "model_output"
    MASK_COUNTS = "mask_counts"
    SPECIALIST_FAILED = "specialist_failed"
    RCA_VALIDATION_FAILED = "rca_validation_failed"
    FIX_BUILD = "fix_build"
    FIX_TEST = "fix_test"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECISION = "approval_decision"
    EXTERNAL_WRITE = "external_write"
    RUN_HALTED = "run_halted"
    RUN_CLOSED = "run_closed"
    RUN_FAILED = "run_failed"


class AuditEntry(_Model):
    """One hash-chained audit record with a UTC timestamp (Req 11.1, 11.2)."""

    seq: int = Field(ge=0)
    ts: datetime
    run_id: str = Field(min_length=1)
    kind: AuditKind
    actor: str
    payload: dict = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str

    @field_validator("ts")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        _require_aware(v, "ts")
        if v.utcoffset() != timedelta(0):
            raise ValueError("ts must be in UTC")
        return v

    @field_validator("prev_hash", "entry_hash")
    @classmethod
    def _hex64(cls, v: str) -> str:
        if not _HASH_RE.match(v):
            raise ValueError("hash must be 64 lowercase hex characters")
        return v


class ChainVerificationReport(_Model):
    run_id: str
    intact: bool
    entries_checked: int = Field(ge=0)
    first_broken_seq: int | None = None
    reason: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> ChainVerificationReport:
        if self.intact and self.first_broken_seq is not None:
            raise ValueError("an intact chain has no first_broken_seq")
        if not self.intact and self.first_broken_seq is None:
            raise ValueError("a broken chain must identify first_broken_seq")
        return self


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------


class RunState(StrEnum):
    CREATED = "CREATED"
    SCOPING = "SCOPING"
    INVESTIGATING = "INVESTIGATING"
    SYNTHESISING = "SYNTHESISING"
    DRAFTING_FIX = "DRAFTING_FIX"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REVISING = "REVISING"
    PUBLISHING = "PUBLISHING"
    CLOSED_REJECTED = "CLOSED_REJECTED"
    CLOSED_PUBLISHED = "CLOSED_PUBLISHED"
    FAILED = "FAILED"
    HALTED = "HALTED"


TERMINAL_STATES: frozenset[RunState] = frozenset(
    {RunState.HALTED, RunState.CLOSED_REJECTED, RunState.CLOSED_PUBLISHED, RunState.FAILED}
)


class Run(_Model):
    run_id: str = Field(min_length=1)
    incident: IncidentInput
    state: RunState = RunState.CREATED
    created_at: datetime
    scope: InvestigationScope | None = None
    findings: dict[str, FindingSet | Unavailable] = Field(default_factory=dict)
    rca: dict | None = None
    draft_fix: DraftFix | None = None
    decisions: list[ApprovalDecision] = Field(default_factory=list)

    @field_validator("created_at")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return _require_aware(v, "created_at")

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES
