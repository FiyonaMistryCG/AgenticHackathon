"""Structured Evaluation_Harness results (Req 12.8 seam for the report writers of task 19.2).

:class:`EvalResult` holds everything a JSON or Markdown report needs: per-incident and
aggregate values for every Evaluation_Metric, the Foundation_Model identifier, the Kit
version, the approval mode and the provenance of the Baseline_Measurements. Reports are
produced from ``EvalResult.model_dump(mode="json")``; nothing here writes files.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "AcceptanceResult",
    "AggregateMetrics",
    "BaselineComparison",
    "CategoryScore",
    "EvalResult",
    "IncidentEval",
    "MaskingScore",
    "RootCauseMatch",
    "RunTimings",
    "StepResult",
]

RESULT_SCHEMA_VERSION = "1.0"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunTimings(_Model):
    """Durations derived from one run's Audit_Trail (seconds; ``None`` = not reached)."""

    #: Req 12.2 / design: run_started -> first approval_requested (RCA at the gate).
    triage_time_s: float | None = None
    #: run_started -> RCA accepted (or finally marked invalid) by submit_rca.
    time_to_rca_s: float | None = None
    #: Req 12.3 / design: run_started -> first verified Draft_Fix, excluding approval wait.
    mttr_proxy_s: float | None = None
    #: run_started -> draft PR opened, excluding approval wait.
    time_to_draft_pr_s: float | None = None
    #: Total time spent in AWAITING_APPROVAL (approval_requested -> approval_decision).
    approval_wait_s: float = 0.0
    #: run_started -> last audit entry.
    total_run_s: float | None = None


class RootCauseMatch(_Model):
    expected_category: str
    predicted_category: str | None = None
    category_match: bool = False
    expected_culprit: str
    predicted_top_commit: str | None = None
    commit_match: bool = False

    @property
    def correct(self) -> bool:
        return self.category_match and self.commit_match


class StepResult(_Model):
    step: str
    command: str
    exit_code: int | None
    succeeded: bool
    duration_s: float


class AcceptanceResult(_Model):
    """Hidden acceptance tests run against the first Draft_Fix (harness-only working copy)."""

    ran: bool
    passed: bool
    base_commit: str | None = None
    filter: str | None = None
    failed_step: str | None = None
    reason: str | None = None
    steps: list[StepResult] = Field(default_factory=list)
    output_tail: str | None = None


class CategoryScore(_Model):
    labelled: int = 0
    detected: int = 0
    true_positives: int = 0
    recall: float | None = None
    precision: float | None = None


class MaskingScore(_Model):
    """Span-level detection scores: exact span and category is a true positive (Req 12.6)."""

    labelled: int = 0
    detected: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    recall: float | None = None
    precision: float | None = None
    per_category: dict[str, CategoryScore] = Field(default_factory=dict)


class BaselineComparison(_Model):
    """Kit values vs the Baseline_Measurement for one incident (Req 12.7)."""

    source: str
    baseline_triage_time_s: float | None = None
    baseline_time_to_fix_s: float | None = None
    triage_reduction_pct: float | None = None
    mttr_reduction_pct: float | None = None


class IncidentEval(_Model):
    incident_id: str
    run_id: str | None = None
    state: str | None = None
    status: str
    exit_code: int
    message: str = ""
    classification: str | None = None
    recommendation: str | None = None
    audit_intact: bool | None = None
    timings: RunTimings = Field(default_factory=RunTimings)
    root_cause: RootCauseMatch | None = None
    root_cause_correct: bool = False
    draft_fix_presented: bool = False
    draft_fix_verification: str | None = None
    draft_fix_revisions: int | None = None
    first_fix: AcceptanceResult | None = None
    first_fix_passed: bool = False
    masking: MaskingScore = Field(default_factory=MaskingScore)
    baseline: BaselineComparison | None = None


class AggregateMetrics(_Model):
    incidents: int
    completed_runs: int
    #: Fraction of all evaluated incidents (failed runs count as misses).
    root_cause_accuracy: float | None = None
    first_fix_accuracy: float | None = None
    mean_triage_time_s: float | None = None
    mean_time_to_rca_s: float | None = None
    mean_mttr_proxy_s: float | None = None
    mean_time_to_draft_pr_s: float | None = None
    masking: MaskingScore = Field(default_factory=MaskingScore)
    #: Sum-based: (sum(baseline) - sum(kit)) / sum(baseline) over incidents with both values.
    triage_reduction_pct: float | None = None
    mttr_reduction_pct: float | None = None


class EvalResult(_Model):
    schema_version: str = RESULT_SCHEMA_VERSION
    started_at: datetime
    finished_at: datetime
    kit_version: str
    model_id: str
    model_provider: str
    #: Provenance of the model responses (e.g. the replay manifest label).
    model_label: str | None = None
    approval_mode: Literal["automated", "human"]
    baseline_source: str
    baseline_note: str | None = None
    #: True only when the Baseline_Measurements were recorded manually (source "manual").
    reductions_are_measured: bool
    caveats: list[str] = Field(default_factory=list)
    incidents: list[IncidentEval]
    aggregate: AggregateMetrics
