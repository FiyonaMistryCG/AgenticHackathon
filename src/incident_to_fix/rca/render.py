"""Human-readable Markdown rendering of an RCA_Report (Req 7.1, 7.7, 17.1).

``render_markdown`` uses a fixed template with one section per RCA_Schema field, in
schema order. Every section heading names its JSON field, and every field value is
written verbatim (no escaping) so the rendering contains each value of the JSON
document (Req 7.7). Empty or absent values are rendered as ``None``.

The renderer accepts a typed :class:`RcaReport` or a plain mapping. Plain mappings
may be partial or invalid (Req 7.5: an invalid RCA is still presented at the
Approval_Gate), so missing fields render as ``None`` and unknown fields are listed
under "Additional fields" rather than dropped.

Every rendering starts with an AI-generated banner naming the Foundation_Model
identifier and the Incident_Run identifier (Req 17.1).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from incident_to_fix.rca.report import RcaReport, _format_number, canonical_rca_json, to_json

__all__ = ["FIELD_ORDER", "NONE", "RenderedRca", "render_markdown", "render_rca"]

NONE = "None"

# Schema field order; drives the fixed template.
FIELD_ORDER: tuple[str, ...] = (
    "schema_version",
    "run_id",
    "incident_id",
    "ai_generated",
    "model_id",
    "validity",
    "summary",
    "failure_category",
    "root_cause",
    "affected_components",
    "timeline",
    "evidence",
    "alternative_hypotheses",
    "confidence",
    "suspected_commits",
    "recommended_fix",
    "unavailable_evidence_categories",
    "recommendation",
)

_TITLES: dict[str, str] = {
    "schema_version": "Schema version",
    "run_id": "Run identifier",
    "incident_id": "Incident identifier",
    "ai_generated": "AI-generated",
    "model_id": "Foundation model",
    "validity": "Validity",
    "summary": "Summary",
    "failure_category": "Failure category",
    "root_cause": "Root cause",
    "affected_components": "Affected components",
    "timeline": "Timeline",
    "evidence": "Evidence",
    "alternative_hypotheses": "Alternative hypotheses",
    "confidence": "Confidence",
    "suspected_commits": "Suspected commits",
    "recommended_fix": "Recommended fix",
    "unavailable_evidence_categories": "Unavailable evidence categories",
    "recommendation": "Recommendation",
}

_BACKTICK_RUN = re.compile(r"`+")


@dataclass(frozen=True)
class RenderedRca:
    """The dual output of one RCA_Report (Req 7.1)."""

    json: str
    markdown: str


# --------------------------------------------------------------------------- scalars


def _is_empty(value: Any) -> bool:
    return value is None or (isinstance(value, (str, list, tuple, Mapping)) and len(value) == 0)


def _scalar(value: Any) -> str:
    """Render one value verbatim; empty values become ``None``."""
    if _is_empty(value):
        return NONE
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        try:
            return _format_number(value)
        except Exception:  # non-finite numbers in a partial report
            return str(value)
    if isinstance(value, str):
        return value
    # Unexpected nested structure in a partial report: show it as compact JSON.
    try:
        return canonical_rca_json(value)
    except Exception:
        return repr(value)


def _fenced(text: str) -> list[str]:
    """Fenced block whose fence is longer than any backtick run in ``text``."""
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN.finditer(text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + "text", text, fence]


def _ids(value: Any) -> str:
    if _is_empty(value):
        return NONE
    if isinstance(value, (list, tuple)):
        return ", ".join(_scalar(v) for v in value)
    return _scalar(value)


def _get(obj: Any, key: str) -> Any:
    return obj.get(key) if isinstance(obj, Mapping) else None


def _items(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else ([] if value is None else [value])


def _extra_keys(obj: Any, known: tuple[str, ...]) -> list[str]:
    return [k for k in obj if k not in known] if isinstance(obj, Mapping) else []


def _kv_lines(obj: Any, known: tuple[str, ...], indent: str = "") -> list[str]:
    """Bullet lines for unknown keys of a nested object (partial/invalid reports)."""
    return [f"{indent}- {k}: {_scalar(obj[k])}" for k in _extra_keys(obj, known)]


# --------------------------------------------------------------------------- sections


def _section_scalar(value: Any) -> list[str]:
    return [_scalar(value)]


def _section_list(value: Any) -> list[str]:
    items = _items(value)
    if not items:
        return [NONE]
    return [f"- {_scalar(v)}" for v in items]


def _section_root_cause(value: Any) -> list[str]:
    if _is_empty(value):
        return [NONE]
    if not isinstance(value, Mapping):
        return [_scalar(value)]
    known = ("statement", "evidence_ids")
    lines = [
        f"- Statement (statement): {_scalar(value.get('statement'))}",
        f"- Evidence cited (evidence_ids): {_ids(value.get('evidence_ids'))}",
    ]
    return lines + _kv_lines(value, known)


def _section_timeline(value: Any) -> list[str]:
    items = _items(value)
    if not items:
        return [NONE]
    known = ("ts", "event", "evidence_ids")
    lines: list[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            lines.append(f"- {_scalar(item)}")
            continue
        lines.append(
            f"- {_scalar(item.get('ts'))}: {_scalar(item.get('event'))} "
            f"(evidence: {_ids(item.get('evidence_ids'))})"
        )
        lines += _kv_lines(item, known, "  ")
    return lines


def _section_evidence(value: Any) -> list[str]:
    items = _items(value)
    if not items:
        return [NONE]
    known = ("id", "source_type", "source_id", "excerpt")
    lines: list[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            lines += [f"- {_scalar(item)}", ""]
            continue
        lines.append(
            f"### {_scalar(item.get('id'))}: {_scalar(item.get('source_type'))} "
            f"{_scalar(item.get('source_id'))}"
        )
        lines.append("")
        lines.append(f"- Source type (source_type): {_scalar(item.get('source_type'))}")
        lines.append(f"- Source identifier (source_id): {_scalar(item.get('source_id'))}")
        lines += _kv_lines(item, known)
        lines.append("")
        excerpt = item.get("excerpt")
        if _is_empty(excerpt):
            lines.append(f"Excerpt (excerpt): {NONE}")
        else:
            lines.append("Excerpt (excerpt):")
            lines.append("")
            lines += _fenced(_scalar(excerpt))
        lines.append("")
    while lines and lines[-1] == "":
        lines.pop()
    return lines


def _section_alternatives(value: Any) -> list[str]:
    items = _items(value)
    if not items:
        return [NONE]
    known = ("hypothesis", "rejected_because")
    lines: list[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            lines.append(f"- {_scalar(item)}")
            continue
        lines.append(f"- Hypothesis (hypothesis): {_scalar(item.get('hypothesis'))}")
        lines.append(f"  - Rejected because (rejected_because): {_scalar(item.get('rejected_because'))}")
        lines += _kv_lines(item, known, "  ")
    return lines


def _section_commits(value: Any) -> list[str]:
    items = _items(value)
    if not items:
        return [NONE]
    known = ("commit_id", "rank", "rationale", "matched_terms")
    lines: list[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            lines.append(f"- {_scalar(item)}")
            continue
        lines.append(f"- Rank (rank) {_scalar(item.get('rank'))}: commit (commit_id) {_scalar(item.get('commit_id'))}")
        lines.append(f"  - Rationale (rationale): {_scalar(item.get('rationale'))}")
        lines.append(f"  - Matched terms (matched_terms): {_ids(item.get('matched_terms'))}")
        lines += _kv_lines(item, known, "  ")
    return lines


def _section_fix(value: Any) -> list[str]:
    if _is_empty(value):
        return [NONE]
    if not isinstance(value, Mapping):
        return [_scalar(value)]
    known = ("description", "files")
    lines = [f"- Description (description): {_scalar(value.get('description'))}"]
    files = _items(value.get("files"))
    if files:
        lines.append("- Files (files):")
        lines += [f"  - {_scalar(f)}" for f in files]
    else:
        lines.append(f"- Files (files): {NONE}")
    return lines + _kv_lines(value, known)


_RENDERERS = {
    "root_cause": _section_root_cause,
    "affected_components": _section_list,
    "timeline": _section_timeline,
    "evidence": _section_evidence,
    "alternative_hypotheses": _section_alternatives,
    "suspected_commits": _section_commits,
    "recommended_fix": _section_fix,
    "unavailable_evidence_categories": _section_list,
}


# --------------------------------------------------------------------------- public API


def _as_doc(rca: RcaReport | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(rca, RcaReport):
        return rca.to_dict()
    if isinstance(rca, Mapping):
        return rca
    raise TypeError("render_markdown expects an RcaReport or a mapping")


def _banner(doc: Mapping[str, Any]) -> list[str]:
    model_id = _scalar(doc.get("model_id"))
    run_id = _scalar(doc.get("run_id"))
    lines = [
        "> **AI-generated content.** This RCA_Report was produced by an AI system and must be",
        "> reviewed by a Human_Approver before any action is taken.",
        f"> Foundation model: {model_id}",
        f"> Incident run: {run_id}",
    ]
    if doc.get("validity") == "invalid":
        lines.append("> **INVALID:** this report failed RCA_Schema validation and is shown as partial.")
    return lines


def render_markdown(rca: RcaReport | Mapping[str, Any]) -> str:
    """Render an RCA_Report (typed or plain, possibly partial) as Markdown."""
    doc = _as_doc(rca)
    incident = _scalar(doc.get("incident_id"))
    lines: list[str] = [f"# Root-cause analysis: {incident}", ""]
    lines += _banner(doc)
    lines.append("")
    for key in FIELD_ORDER:
        lines.append(f"## {_TITLES[key]} ({key})")
        lines.append("")
        lines += _RENDERERS.get(key, _section_scalar)(doc.get(key))
        lines.append("")
    extras = [k for k in doc if k not in FIELD_ORDER]
    if extras:
        lines.append("## Additional fields")
        lines.append("")
        lines += [f"- {k}: {_scalar(doc[k])}" for k in extras]
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def render_rca(rca: RcaReport | Mapping[str, Any]) -> RenderedRca:
    """Produce both the canonical JSON document and the Markdown rendering (Req 7.1)."""
    doc = _as_doc(rca)
    return RenderedRca(json=to_json(doc), markdown=render_markdown(doc))
