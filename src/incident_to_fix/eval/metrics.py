"""Pure Evaluation_Metric computations (Req 12.2-12.7).

Everything here is deterministic and side-effect free so the formulas can be unit
tested on small fixtures:

* :func:`timings_from_audit` - triage time, time to RCA, MTTR proxy and time to draft
  PR from a run's Audit_Trail, excluding time spent in AWAITING_APPROVAL.
* :func:`match_root_cause` - failure category and top-ranked suspected commit vs truth.
* :func:`score_masking` - span-level recall/precision against labelled Sensitive_Data.
* :func:`reduction_pct` / :func:`compare_baseline` - percentage reduction vs baseline.
* :func:`aggregate` - aggregate values over the per-incident results.
"""

from __future__ import annotations

import statistics
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..models import AuditEntry, AuditKind
from .results import (
    AggregateMetrics,
    BaselineComparison,
    CategoryScore,
    IncidentEval,
    MaskingScore,
    RootCauseMatch,
    RunTimings,
)

__all__ = [
    "MIN_COMMIT_PREFIX",
    "SpanKey",
    "aggregate",
    "approval_waits",
    "compare_baseline",
    "match_commit",
    "match_root_cause",
    "reduction_pct",
    "score_masking",
    "timings_from_audit",
    "top_commit",
]

#: Shortest abbreviated commit identifier accepted as a match (git's default).
MIN_COMMIT_PREFIX = 7


# --------------------------------------------------------------------------- timings

Interval = tuple[datetime, datetime]


def approval_waits(entries: Sequence[AuditEntry]) -> list[Interval]:
    """AWAITING_APPROVAL intervals: each ``approval_requested`` to the next decision.

    A request without a later decision (run left at the gate) lasts until the last entry.
    """
    ordered = sorted(entries, key=lambda e: e.seq)
    waits: list[Interval] = []
    opened: datetime | None = None
    for e in ordered:
        if e.kind == AuditKind.APPROVAL_REQUESTED and opened is None:
            opened = e.ts
        elif e.kind == AuditKind.APPROVAL_DECISION and opened is not None:
            waits.append((opened, e.ts))
            opened = None
    if opened is not None and ordered:
        waits.append((opened, max(opened, ordered[-1].ts)))
    return waits


def _active(start: datetime, end: datetime, waits: Iterable[Interval]) -> float:
    """Seconds in ``[start, end]`` minus the overlap with the approval waits."""
    total = (end - start).total_seconds()
    for a, b in waits:
        lo, hi = max(a, start), min(b, end)
        if hi > lo:
            total -= (hi - lo).total_seconds()
    return max(total, 0.0)


def _first(entries: Sequence[AuditEntry], kind: AuditKind, **payload: Any) -> AuditEntry | None:
    for e in entries:
        if e.kind != kind:
            continue
        if all(e.payload.get(k) == v for k, v in payload.items()):
            return e
    return None


def timings_from_audit(entries: Iterable[AuditEntry]) -> RunTimings:
    """Compute run durations from audit entries (UTC timestamps, Req 11.1)."""
    ordered = sorted(entries, key=lambda e: e.seq)
    start_entry = _first(ordered, AuditKind.RUN_STARTED)
    if start_entry is None:
        return RunTimings()
    start = start_entry.ts
    waits = approval_waits(ordered)

    def since(e: AuditEntry | None, *, exclude_waits: bool = True) -> float | None:
        if e is None:
            return None
        return _active(start, e.ts, waits) if exclude_waits else (e.ts - start).total_seconds()

    rca = _first(ordered, AuditKind.TOOL_CALL, tool="submit_rca", result="accepted") or \
        _first(ordered, AuditKind.RCA_VALIDATION_FAILED)
    verified = next(
        (e for e in ordered if e.kind == AuditKind.FIX_TEST
         and e.payload.get("phase") == "tests_with_fix" and e.payload.get("succeeded") is True),
        None,
    )
    pr = _first(ordered, AuditKind.EXTERNAL_WRITE, action="open_draft_pr", result="ok")
    return RunTimings(
        triage_time_s=since(_first(ordered, AuditKind.APPROVAL_REQUESTED), exclude_waits=False),
        time_to_rca_s=since(rca),
        mttr_proxy_s=since(verified),
        time_to_draft_pr_s=since(pr),
        approval_wait_s=sum((b - a).total_seconds() for a, b in waits),
        total_run_s=(ordered[-1].ts - start).total_seconds(),
    )


# --------------------------------------------------------------------------- root cause


def match_commit(predicted: str | None, expected: str | None) -> bool:
    """Equal commits, allowing an abbreviated SHA of at least :data:`MIN_COMMIT_PREFIX`."""
    if not predicted or not expected:
        return False
    p, x = predicted.strip().lower(), expected.strip().lower()
    if p == x:
        return True
    short, full = sorted((p, x), key=len)
    return len(short) >= MIN_COMMIT_PREFIX and full.startswith(short)


def top_commit(rca: Mapping[str, Any] | None) -> str | None:
    """The top-ranked suspected commit (lowest ``rank``; list order breaks ties)."""
    commits = (rca or {}).get("suspected_commits") or []
    best: tuple[float, int, str] | None = None
    for i, c in enumerate(commits):
        if not isinstance(c, Mapping) or not isinstance(c.get("commit_id"), str):
            continue
        rank = c.get("rank")
        key = (float(rank) if isinstance(rank, (int, float)) and not isinstance(rank, bool)
               else float("inf"), i, c["commit_id"])
        if best is None or key < best:
            best = key
    return best[2] if best else None


def match_root_cause(rca: Mapping[str, Any] | None, truth: Mapping[str, Any]) -> RootCauseMatch:
    """Req 12.4: failure category and top-ranked suspected commit vs ground truth."""
    expected_cat = str(truth.get("failure_category") or "")
    expected_commit = str((truth.get("culprit") or {}).get("commit_id") or "")
    predicted_cat = (rca or {}).get("failure_category")
    predicted_cat = predicted_cat if isinstance(predicted_cat, str) else None
    top = top_commit(rca)
    return RootCauseMatch(
        expected_category=expected_cat,
        predicted_category=predicted_cat,
        category_match=bool(predicted_cat) and predicted_cat == expected_cat,
        expected_culprit=expected_commit,
        predicted_top_commit=top,
        commit_match=match_commit(top, expected_commit),
    )


# --------------------------------------------------------------------------- masking


@dataclass(frozen=True, order=True)
class SpanKey:
    """One labelled or detected span inside one field of one dataset record."""

    incident_id: str
    file: str
    record_id: str
    field: str
    start: int
    end: int
    category: str


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


def score_masking(labels: Iterable[SpanKey], detections: Iterable[SpanKey]) -> MaskingScore:
    """Exact span + category matches are true positives (design, Evaluation Harness)."""
    labelled, detected = set(labels), set(detections)
    tp = labelled & detected
    by_label = Counter(k.category for k in labelled)
    by_detect = Counter(k.category for k in detected)
    by_tp = Counter(k.category for k in tp)
    per_category = {
        cat: CategoryScore(
            labelled=by_label[cat], detected=by_detect[cat], true_positives=by_tp[cat],
            recall=_ratio(by_tp[cat], by_label[cat]),
            precision=_ratio(by_tp[cat], by_detect[cat]),
        )
        for cat in sorted(set(by_label) | set(by_detect))
    }
    return MaskingScore(
        labelled=len(labelled), detected=len(detected), true_positives=len(tp),
        false_positives=len(detected - tp), false_negatives=len(labelled - tp),
        recall=_ratio(len(tp), len(labelled)), precision=_ratio(len(tp), len(detected)),
        per_category=per_category,
    )


def _merge_masking(scores: Iterable[MaskingScore]) -> MaskingScore:
    labelled = detected = tp = 0
    cats: dict[str, list[int]] = {}
    for s in scores:
        labelled += s.labelled
        detected += s.detected
        tp += s.true_positives
        for cat, c in s.per_category.items():
            acc = cats.setdefault(cat, [0, 0, 0])
            acc[0] += c.labelled
            acc[1] += c.detected
            acc[2] += c.true_positives
    return MaskingScore(
        labelled=labelled, detected=detected, true_positives=tp,
        false_positives=detected - tp, false_negatives=labelled - tp,
        recall=_ratio(tp, labelled), precision=_ratio(tp, detected),
        per_category={
            cat: CategoryScore(labelled=lab, detected=det, true_positives=t,
                               recall=_ratio(t, lab), precision=_ratio(t, det))
            for cat, (lab, det, t) in sorted(cats.items())
        },
    )


# --------------------------------------------------------------------------- baseline


def reduction_pct(baseline: float | None, kit: float | None) -> float | None:
    """``(baseline - kit) / baseline * 100``; ``None`` when either value is missing."""
    if baseline is None or kit is None or baseline <= 0:
        return None
    return (baseline - kit) / baseline * 100.0


def compare_baseline(
    timings: RunTimings, baseline: Mapping[str, Any] | None, source: str
) -> BaselineComparison | None:
    """Req 12.7: triage time vs baseline triage, MTTR proxy vs baseline time to fix."""
    if not baseline:
        return None

    def num(key: str) -> float | None:
        v = baseline.get(key)
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    b_triage, b_fix = num("triage_time_s"), num("time_to_fix_s")
    return BaselineComparison(
        source=source,
        baseline_triage_time_s=b_triage,
        baseline_time_to_fix_s=b_fix,
        triage_reduction_pct=reduction_pct(b_triage, timings.triage_time_s),
        mttr_reduction_pct=reduction_pct(b_fix, timings.mttr_proxy_s),
    )


def _sum_reduction(pairs: Iterable[tuple[float | None, float | None]]) -> float | None:
    both = [(b, k) for b, k in pairs if b is not None and k is not None]
    return reduction_pct(sum(b for b, _ in both), sum(k for _, k in both)) if both else None


# --------------------------------------------------------------------------- aggregate


def _mean(values: Iterable[float | None]) -> float | None:
    present = [v for v in values if v is not None]
    return statistics.fmean(present) if present else None


def aggregate(incidents: Sequence[IncidentEval]) -> AggregateMetrics:
    """Aggregate metrics; accuracies use every evaluated incident as the denominator."""
    n = len(incidents)
    completed = sum(1 for i in incidents if i.status not in ("failed", "halted", "invalid_input",
                                                              "awaiting_approval"))
    baselines = [i.baseline for i in incidents]
    return AggregateMetrics(
        incidents=n,
        completed_runs=completed,
        root_cause_accuracy=_ratio(sum(i.root_cause_correct for i in incidents), n),
        first_fix_accuracy=_ratio(sum(i.first_fix_passed for i in incidents), n),
        mean_triage_time_s=_mean(i.timings.triage_time_s for i in incidents),
        mean_time_to_rca_s=_mean(i.timings.time_to_rca_s for i in incidents),
        mean_mttr_proxy_s=_mean(i.timings.mttr_proxy_s for i in incidents),
        mean_time_to_draft_pr_s=_mean(i.timings.time_to_draft_pr_s for i in incidents),
        masking=_merge_masking(i.masking for i in incidents),
        triage_reduction_pct=_sum_reduction(
            (b.baseline_triage_time_s if b else None, i.timings.triage_time_s)
            for b, i in zip(baselines, incidents, strict=True)),
        mttr_reduction_pct=_sum_reduction(
            (b.baseline_time_to_fix_s if b else None, i.timings.mttr_proxy_s)
            for b, i in zip(baselines, incidents, strict=True)),
    )
