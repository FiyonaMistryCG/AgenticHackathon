"""Harness-only readers for the Synthetic_Dataset, its ground truth and labels.

Ground truth (``dataset/ground_truth/``) is read **only** here, by the Evaluation
Harness, and only after an Incident_Run has finished. It is never passed to an agent,
an ``i2f-tools`` call, an adapter, or a model input; the mock adapters deny the path
(:class:`~incident_to_fix.adapters.mock.MockDatasetFS`).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ..masking import Masker
from .metrics import SpanKey

__all__ = [
    "Baseline",
    "IncidentSpec",
    "RECORD_ID_FIELDS",
    "SCANNED_FIELDS",
    "discover_incidents",
    "load_baseline",
    "load_labels",
    "load_truth",
    "scan_detections",
    "truth_dir",
]

GROUND_TRUTH = "ground_truth"
INCIDENTS = "incidents"
LABELS = PurePosixPath("labels") / "sensitive.jsonl"
BASELINE = "baseline.json"
MANIFEST = "dataset.json"

#: Record identifier field per artefact file.
RECORD_ID_FIELDS: Mapping[str, str] = {
    "logs.jsonl": "id", "dlq.jsonl": "message_id", "traces.jsonl": "span_id",
}
#: Free-text fields scanned for masking effectiveness (plus any labelled field).
SCANNED_FIELDS: Mapping[str, tuple[str, ...]] = {
    "logs.jsonl": ("message",), "dlq.jsonl": ("body",),
}


@dataclass(frozen=True)
class IncidentSpec:
    incident_id: str
    input_path: Path


@dataclass(frozen=True)
class Baseline:
    source: str
    note: str | None
    incidents: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    @property
    def measured(self) -> bool:
        """Only manually recorded baselines count as measurements."""
        return self.source == "manual"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def discover_incidents(dataset_root: str | Path) -> list[IncidentSpec]:
    """Every Seeded_Incident, from ``dataset.json`` (or the ``incidents/`` folders)."""
    root = Path(dataset_root)
    specs: list[IncidentSpec] = []
    manifest = root / MANIFEST
    if manifest.is_file():
        for item in _read_json(manifest).get("incidents", []):
            specs.append(IncidentSpec(item["incident_id"], root / item["input"]))
    else:
        for d in sorted(p for p in (root / INCIDENTS).iterdir() if p.is_dir()):
            for name in ("incident.json", "ticket.md"):
                if (d / name).is_file():
                    specs.append(IncidentSpec(d.name, d / name))
                    break
    return sorted(specs, key=lambda s: s.incident_id)


def truth_dir(dataset_root: str | Path, incident_id: str) -> Path:
    if not incident_id or any(c in incident_id for c in "/\\") or ".." in incident_id:
        raise ValueError(f"invalid incident id: {incident_id!r}")
    return Path(dataset_root) / GROUND_TRUTH / incident_id


def load_truth(dataset_root: str | Path, incident_id: str) -> dict[str, Any]:
    return _read_json(truth_dir(dataset_root, incident_id) / "truth.json")


def load_baseline(dataset_root: str | Path) -> Baseline:
    path = Path(dataset_root) / BASELINE
    if not path.is_file():
        return Baseline(source="missing", note=f"{BASELINE} not found", incidents={})
    doc = _read_json(path)
    return Baseline(
        source=str(doc.get("source") or "unknown"),
        note=doc.get("note"),
        incidents=dict(doc.get("incidents") or {}),
    )


def load_labels(dataset_root: str | Path, incident_ids: Iterable[str] | None = None
                ) -> list[SpanKey]:
    """Labelled synthetic Sensitive_Data spans from ``labels/sensitive.jsonl``."""
    wanted = set(incident_ids) if incident_ids is not None else None
    path = Path(dataset_root) / LABELS
    out: list[SpanKey] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        d = json.loads(line)
        if wanted is not None and d["incident_id"] not in wanted:
            continue
        out.append(SpanKey(d["incident_id"], d["file"], str(d["record_id"]), d["field"],
                           int(d["start"]), int(d["end"]), str(d["category"])))
    return out


def _fields_to_scan(labels: Iterable[SpanKey]) -> dict[str, set[str]]:
    fields = {name: set(f) for name, f in SCANNED_FIELDS.items()}
    for k in labels:
        fields.setdefault(PurePosixPath(k.file).name, set()).add(k.field)
    return fields


def scan_detections(
    masker: Masker,
    dataset_root: str | Path,
    incident_ids: Iterable[str],
    labels: Iterable[SpanKey] = (),
) -> list[SpanKey]:
    """Run :meth:`Masker.scan` over every scanned field of every incident's artefacts."""
    root = Path(dataset_root)
    fields = _fields_to_scan(labels)
    out: list[SpanKey] = []
    for incident_id in incident_ids:
        for name, names in sorted(fields.items()):
            rel = PurePosixPath(INCIDENTS) / incident_id / name
            path = root / rel
            id_field = RECORD_ID_FIELDS.get(name)
            if not path.is_file() or id_field is None:
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                record_id = str(record.get(id_field))
                for fname in sorted(names):
                    value = record.get(fname)
                    if not isinstance(value, str) or not value:
                        continue
                    for span in masker.scan(value):
                        out.append(SpanKey(incident_id, str(rel), record_id, fname,
                                           span.start, span.end, str(span.category)))
    return out
