"""Deterministic telemetry analyzers used by the Log_Trace_Analyst (Req 3).

Every function here is pure: it takes core models (``LogEntry``, ``Span``) and
returns plain, JSON-friendly data or core models. Nothing here talks to an
adapter, the network, or the model. Masking happens at the tool boundary, so
inputs are expected to be masked already; normalisation still treats existing
Mask_Tokens as variable parts of a message.

Requirements: 3.2, 3.3, 3.4, 3.5, 3.6.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any

from incident_to_fix.models import EvidenceItem, Finding, FindingSet, LogEntry, Span

__all__ = [
    "ERROR_LEVELS",
    "NO_ERRORS_REASON",
    "NO_TELEMETRY_REASON",
    "analyze_telemetry",
    "correlate_logs_traces",
    "first_failing_span",
    "first_failing_spans_by_trace",
    "group_error_signatures",
    "is_error_log",
    "normalise_message",
    "signature_key",
]

#: Exact reason string required by Req 3.6.
NO_TELEMETRY_REASON = "no telemetry in scope"
#: Reason used when telemetry exists but contains no error logs or error spans.
NO_ERRORS_REASON = "no error telemetry in scope"

#: Log levels (case-insensitive) treated as errors.
ERROR_LEVELS: frozenset[str] = frozenset({"error", "err", "critical", "crit", "fatal"})

#: Max Evidence_Items cited per signature finding; all refs stay in ``data``.
_MAX_EVIDENCE_PER_FINDING = 5
_EXCERPT_LEN = 240

# Order matters: the more specific patterns run first so a GUID is not
# partially eaten by the hex or number rules.
_NORMALISERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"<[A-Z][A-Z_]*_\d+>"), "<MASK>"),  # existing Mask_Tokens
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<GUID>",
    ),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<HEX>"),
    # Hex IDs (trace/span IDs, SHAs): 7+ hex chars containing at least one digit.
    (re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{7,}\b"), "<HEX>"),
    (re.compile(r"\"[^\"]*\"|'[^']*'"), "<STR>"),
    (re.compile(r"(?<![\w<])\d+(?:\.\d+)?"), "<NUM>"),
    (re.compile(r"\s+"), " "),
)


# ---------------------------------------------------------------------------
# Error-signature grouping (Req 3.2)
# ---------------------------------------------------------------------------


def normalise_message(message: str) -> str:
    """Replace variable parts of a log message with stable placeholders.

    GUIDs, hex identifiers, quoted literals, numbers, and Mask_Tokens become
    ``<GUID>``, ``<HEX>``, ``<STR>``, ``<NUM>``, and ``<MASK>``. Whitespace is
    collapsed. The function is idempotent.
    """
    out = message
    for pattern, replacement in _NORMALISERS:
        out = pattern.sub(replacement, out)
    return out.strip()


def is_error_log(entry: LogEntry) -> bool:
    """An entry is an error if its level is an error level or it carries an exception."""
    return entry.level.strip().lower() in ERROR_LEVELS or entry.exception_type is not None


def signature_key(entry: LogEntry) -> tuple[str, str, str]:
    """``(exception_type, normalised_message, component)`` grouping key."""
    return (entry.exception_type or "", normalise_message(entry.message), entry.component)


def group_error_signatures(logs: Iterable[LogEntry]) -> list[dict[str, Any]]:
    """Group error log entries by signature and count them.

    Returns one dict per signature::

        {"signature": {"exception_type", "message", "component"},
         "count": int, "evidence_refs": [log ids in input order]}

    Groups are ordered by count descending, then by signature key, so the
    output is deterministic. Non-error entries are ignored.
    """
    groups: dict[tuple[str, str, str], list[str]] = {}
    for entry in logs:
        if not is_error_log(entry):
            continue
        groups.setdefault(signature_key(entry), []).append(entry.id)

    result = [
        {
            "signature": {
                "exception_type": key[0] or None,
                "message": key[1],
                "component": key[2],
            },
            "count": len(refs),
            "evidence_refs": refs,
        }
        for key, refs in groups.items()
    ]
    result.sort(
        key=lambda g: (
            -g["count"],
            g["signature"]["exception_type"] or "",
            g["signature"]["message"],
            g["signature"]["component"],
        )
    )
    return result


# ---------------------------------------------------------------------------
# First failing span (Req 3.3)
# ---------------------------------------------------------------------------


def _depths(spans: Sequence[Span]) -> dict[str, int]:
    """Depth of each span_id within its trace (root = 0). Cycle- and orphan-safe."""
    parent_of = {s.span_id: s.parent_span_id for s in spans}
    depths: dict[str, int] = {}
    for span_id in parent_of:
        depth = 0
        seen = {span_id}
        current = parent_of.get(span_id)
        while current is not None and current in parent_of and current not in seen:
            seen.add(current)
            depth += 1
            current = parent_of[current]
        depths[span_id] = depth
    return depths


def _span_summary(span: Span, depth: int) -> dict[str, Any]:
    return {
        "trace_id": span.trace_id,
        "span_id": span.span_id,
        "service": span.service,
        "operation": span.operation,
        "status_description": span.status_description,
        "start": span.start.isoformat(),
        "depth": depth,
    }


def first_failing_span(trace_spans: Iterable[Span]) -> dict[str, Any] | None:
    """Return the first failing span of one trace, or ``None`` if no span errored.

    Selection: earliest ``start`` among ``ERROR`` spans; ties broken by
    greatest depth (deepest causal span), then by ``span_id`` ascending.
    Pass spans of a single trace; use :func:`first_failing_spans_by_trace`
    for mixed input.
    """
    spans = list(trace_spans)
    errors = [s for s in spans if s.status == "ERROR"]
    if not errors:
        return None
    depths = _depths(spans)
    chosen = min(errors, key=lambda s: (s.start, -depths.get(s.span_id, 0), s.span_id))
    return _span_summary(chosen, depths.get(chosen.span_id, 0))


def first_failing_spans_by_trace(spans: Iterable[Span]) -> list[dict[str, Any]]:
    """Apply :func:`first_failing_span` per trace; ordered by start, then trace_id."""
    by_trace: dict[str, list[Span]] = {}
    for span in spans:
        by_trace.setdefault(span.trace_id, []).append(span)
    results = [r for r in (first_failing_span(v) for v in by_trace.values()) if r is not None]
    results.sort(key=lambda r: (r["start"], r["trace_id"]))
    return results


# ---------------------------------------------------------------------------
# Log-trace correlation (Req 3.4)
# ---------------------------------------------------------------------------


def correlate_logs_traces(
    logs: Iterable[LogEntry], spans: Iterable[Span]
) -> list[dict[str, Any]]:
    """Link log entries to spans.

    A log whose ``(trace_id, span_id)`` equals a span's identifiers gets a
    ``match="span"`` link. Otherwise, a log whose ``trace_id`` matches any
    span's trace gets a ``match="trace"`` fallback link with ``span_id=None``.
    Logs without a matching trace are not linked. Each link is::

        {"log_id", "trace_id", "span_id", "match"}
    """
    span_keys: set[tuple[str, str]] = set()
    trace_ids: set[str] = set()
    for span in spans:
        span_keys.add((span.trace_id, span.span_id))
        trace_ids.add(span.trace_id)

    links: list[dict[str, Any]] = []
    for entry in logs:
        if entry.trace_id is None:
            continue
        if entry.span_id is not None and (entry.trace_id, entry.span_id) in span_keys:
            links.append(
                {
                    "log_id": entry.id,
                    "trace_id": entry.trace_id,
                    "span_id": entry.span_id,
                    "match": "span",
                }
            )
        elif entry.trace_id in trace_ids:
            links.append(
                {"log_id": entry.id, "trace_id": entry.trace_id, "span_id": None, "match": "trace"}
            )
    return links


# ---------------------------------------------------------------------------
# Finding assembly (Req 3.5, 3.6)
# ---------------------------------------------------------------------------


def _excerpt(text: str) -> str:
    return text if len(text) <= _EXCERPT_LEN else text[: _EXCERPT_LEN - 1] + "…"


def analyze_telemetry(logs: Iterable[LogEntry], spans: Iterable[Span]) -> FindingSet:
    """Run all telemetry analyzers and assemble an evidence-cited FindingSet.

    - No logs and no spans: empty set with reason ``"no telemetry in scope"``.
    - Telemetry but no errors: empty set with reason ``"no error telemetry in scope"``.
    - Otherwise one finding per error signature and one per trace with an
      error span. Every finding cites at least one Evidence_Item (Req 3.5).
    """
    logs = list(logs)
    spans = list(spans)
    if not logs and not spans:
        return FindingSet(category="telemetry", empty_reason=NO_TELEMETRY_REASON)

    logs_by_id = {e.id: e for e in logs}
    links = correlate_logs_traces(logs, spans)
    traces_by_log: dict[str, str] = {link["log_id"]: link["trace_id"] for link in links}

    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"E{counter}"

    findings: list[Finding] = []

    for group in group_error_signatures(logs):
        sig = group["signature"]
        refs: list[str] = group["evidence_refs"]
        evidence = [
            EvidenceItem(
                id=next_id(),
                source_type="log",
                source_id=ref,
                excerpt=_excerpt(logs_by_id[ref].message),
            )
            for ref in refs[:_MAX_EVIDENCE_PER_FINDING]
        ]
        label = sig["exception_type"] or "error"
        findings.append(
            Finding(
                category="telemetry",
                summary=f"{group['count']} x {label} in {sig['component']}: {sig['message']}",
                evidence=evidence,
                data={
                    "kind": "error_signature",
                    **group,
                    "trace_ids": sorted({traces_by_log[r] for r in refs if r in traces_by_log}),
                },
            )
        )

    for failing in first_failing_spans_by_trace(spans):
        correlated = [
            link["log_id"]
            for link in links
            if link["trace_id"] == failing["trace_id"]
            and link["span_id"] == failing["span_id"]
        ]
        desc = failing["status_description"] or "no status description"
        findings.append(
            Finding(
                category="telemetry",
                summary=(
                    f"First failing span {failing['operation']} in {failing['service']}: {desc}"
                ),
                evidence=[
                    EvidenceItem(
                        id=next_id(),
                        source_type="span",
                        source_id=failing["span_id"],
                        excerpt=_excerpt(f"{failing['service']} {failing['operation']}: {desc}"),
                    )
                ],
                data={"kind": "first_failing_span", **failing, "correlated_log_ids": correlated},
            )
        )

    if not findings:
        return FindingSet(category="telemetry", empty_reason=NO_ERRORS_REASON)
    return FindingSet(category="telemetry", findings=findings)
