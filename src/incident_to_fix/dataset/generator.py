"""``i2f dataset generate``: deterministic Synthetic_Dataset generator (Req 13.3-13.6).

Inputs (hand-written, never modified except ``truth.json`` ``culprit.commit_id``):

* ``dataset/ground_truth/manifest.json`` and, per incident, ``scenario.json``,
  ``truth.json``, ``culprit.patch`` and ``reference.patch``;
* the SampleShop working tree in ``sample-app/`` (the history's baseline commit).

Outputs under ``dataset/``:

* ``incidents/<id>/{incident.json | ticket.md, logs.jsonl, traces.jsonl, dlq.jsonl}``
  in the kit's ``LogEntry`` / ``Span`` / ``DlqMessage`` shapes;
* ``repo.bundle``: linear history with ``sample-app/`` as the repository root:
  baseline, then per incident a noise commit, the culprit commit, a second noise
  commit, and the reference fix commit;
* ``labels/sensitive.jsonl``: every injected Sensitive_Data value with file, record,
  field, character span and category (for masking recall/precision, Req 12.6);
* ``baseline.json``: Baseline_Measurements per incident (synthetic, see the file);
* ``dataset.json``: seed, generator version, counts and SHA-256 of every output file.

Determinism: one seed drives a ``random.Random`` per incident (string seeds are hashed
with SHA-512 by CPython, so they are stable across runs and platforms), timestamps come
from the scenario timelines, and the git history is built with fixed identities and
dates. Generating twice with the same seed gives byte-identical output.

The generator never writes into ``ground_truth/`` except the culprit commit ID.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import tempfile
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from incident_to_fix.models import DlqMessage, LogEntry, Span

from .repo import PlannedCommit, build_repository
from .sensitive import ALL_CATEGORIES, SyntheticValues, is_fictional
from .telemetry import Alignment, IncidentTelemetry, iso_ms, parse_ts, synthesise_incident

__all__ = ["DEFAULT_SEED", "GENERATOR_VERSION", "GenerationReport", "generate_dataset"]

DEFAULT_SEED = 2026
GENERATOR_VERSION = "1.0"
GROUND_TRUTH = "ground_truth"
_BASELINE_COMMIT_AT = "2026-01-05T09:00:00Z"
_AUTHORS = ("dev-alder", "dev-aspen", "dev-cedar", "dev-hazel", "dev-maple", "dev-rowan", "dev-willow")
_OUTPUTS = ("incidents", "labels", "repo.bundle", "baseline.json", "dataset.json")

#: Fixed IDs so the rca-triage reference examples cite artefacts that exist.
ALIGNMENT: dict[str, Alignment] = {
    "INC-002": Alignment(
        first_dlq_message_number=42,
        first_failing_trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
        first_failing_span_ids={("FulfilmentWorker", "orders process", "ERROR"): "00f067aa0ba902b7"},
        log_ids={"log-0007": ("level", "Error"), "log-0011": ("message_prefix", "MessagePump")},
    ),
    "INC-003": Alignment(
        first_failing_span_ids={("FulfilmentWorker", "POST", "ERROR"): "a1b2c3d4e5f60718"},
        log_ids={"log-0103": ("level", "Error")},
    ),
}

# Synthetic manual-triage effort ranges in minutes (triage, additional time to fix).
_BASELINE_MINUTES = {
    "code_defect": ((40, 70), (60, 120)),
    "message_contract_mismatch": ((60, 100), (60, 150)),
    "configuration_error": ((70, 120), (30, 90)),
    "dependency_failure": ((80, 140), (90, 180)),
    "resource_exhaustion": ((120, 200), (120, 240)),
}


@dataclass(frozen=True)
class GenerationReport:
    seed: int
    dataset_root: Path
    head_commit: str
    culprits: dict[str, str]
    counts: dict[str, dict[str, int]]
    labels: int
    digest: str  # SHA-256 over dataset.json (covers every output file)


# --------------------------------------------------------------------------- helpers


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _jsonl(records: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in records)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fix_subject(incident: str, summary: str) -> str:
    first = re.split(r"(?<=[a-z0-9)\]])\.\s|;\s| \(", summary.strip(), maxsplit=1)[0].rstrip(".")
    if len(first) > 90:
        head = first[:90]
        first = head.rsplit(", ", 1)[0] if ", " in head else head.rsplit(" ", 1)[0]
    return f"fix({incident}): {first[0].lower()}{first[1:]}"


# --------------------------------------------------------------------------- commit plan


def _plan_commits(incidents: list[dict[str, Any]], rng: random.Random) -> list[PlannedCommit]:
    plan = [PlannedCommit("baseline", "chore: import SampleShop baseline", "dev-maple",
                          parse_ts(_BASELINE_COMMIT_AT))]
    for inc in incidents:
        sc, truth, iid = inc["scenario"], inc["truth"], inc["incident_id"]
        tl = sc["timeline"]
        culprit_at, onset, alert = (parse_ts(tl["culprit_committed_at"]), parse_ts(tl["onset_at"]),
                                    parse_ts(tl["alert_at"]))
        noise = list(sc.get("noise_commits") or [])
        before, after = noise[::2], noise[1::2]
        for i, n in enumerate(before):
            when = culprit_at - timedelta(hours=26 - 3 * i, minutes=rng.randint(0, 50), seconds=rng.randint(0, 59))
            plan.append(PlannedCommit(f"{iid}/noise-before-{i + 1}", n["subject"], rng.choice(_AUTHORS),
                                      when, edit_files=tuple(n["files"])))
        plan.append(PlannedCommit(f"{iid}/culprit", truth["culprit"]["subject"], truth["culprit"]["author_alias"],
                                  culprit_at, patch=inc["culprit_patch"]))
        gap = (onset - culprit_at) / (len(after) + 2)
        for i, n in enumerate(after):
            when = culprit_at + gap * (i + 1) + timedelta(seconds=rng.randint(0, 59))
            plan.append(PlannedCommit(f"{iid}/noise-after-{i + 1}", n["subject"], rng.choice(_AUTHORS),
                                      when.replace(microsecond=0), edit_files=tuple(n["files"])))
        fix_at = alert + timedelta(minutes=90 + rng.randint(0, 60), seconds=rng.randint(0, 59))
        plan.append(PlannedCommit(f"{iid}/fix", _fix_subject(iid, truth["reference_fix"]["summary"]),
                                  rng.choice(_AUTHORS), fix_at, patch=inc["reference_patch"]))
    return plan


# --------------------------------------------------------------------------- incident files


def _incident_input(sc: dict[str, Any], first_order: str | None) -> tuple[str, str]:
    inc, iid = sc["incident"], sc["incident_id"]
    alert_at = iso_ms(parse_ts(sc["timeline"]["alert_at"])).replace(".000Z", "Z")
    if inc["source_format"] == "alert_json":
        payload = {
            "incident_id": iid,
            "title": inc["title"],
            "timestamp": alert_at,
            "service": inc["service"],
            "severity": inc.get("severity"),
            "description": inc["description"],
            "source": "azure-monitor (synthetic)",
            "correlation_ids": [],
        }
        return "incident.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    lines = [
        f"# {iid}: {inc['title']}",
        "",
        f"- **Service:** {inc['service']}",
        f"- **Timestamp:** {alert_at}",
        f"- **Severity:** {inc.get('severity') or 'unknown'}",
    ]
    if first_order:
        lines.append(f"- **Correlation IDs:** {first_order}")
    lines += ["", "## Description", "", inc["description"], ""]
    if first_order:
        lines[-1:] = ["", f"Example affected order reported by a customer: {first_order}.", ""]
    return "ticket.md", "\n".join(lines)


def _baseline(incidents: list[dict[str, Any]], rng: random.Random) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for inc in incidents:
        cat = inc["truth"]["failure_category"]
        (t_lo, t_hi), (f_lo, f_hi) = _BASELINE_MINUTES.get(cat, ((60, 120), (60, 180)))
        triage = rng.randint(t_lo, t_hi) * 60 + rng.randint(0, 59)
        fix = triage + rng.randint(f_lo, f_hi) * 60 + rng.randint(0, 59)
        out[inc["incident_id"]] = {"failure_category": cat, "triage_time_s": triage, "time_to_fix_s": fix}
    return {
        "schema_version": "1.0",
        "source": "synthetic",
        "note": ("Seeded placeholder Baseline_Measurements (manual triage without the kit), drawn from "
                 "per-category effort ranges. Replace with recorded manual measurements before quoting "
                 "reductions as evidence."),
        "units": "seconds",
        "incidents": out,
    }


# --------------------------------------------------------------------------- validation


def _validate(iid: str, tel: IncidentTelemetry) -> None:
    for rec in tel.logs:
        LogEntry.model_validate(rec)
    for rec in tel.spans:
        Span.model_validate(rec)
    for rec in tel.dlq:
        DlqMessage.model_validate(rec)
    by_id = {("logs.jsonl", r["id"]): r["message"] for r in tel.logs}
    by_id |= {("dlq.jsonl", r["message_id"]): r["body"] for r in tel.dlq}
    for lab in tel.labels:
        text = by_id[(lab["file"].rsplit("/", 1)[-1], lab["record_id"])]
        if text[lab["start"]:lab["end"]] != lab["value"]:
            raise AssertionError(f"{iid}: label {lab} does not match its record")
        if not is_fictional(lab["category"], lab["value"]):
            raise AssertionError(f"{iid}: {lab['category']} value outside the reserved range")


# --------------------------------------------------------------------------- main


def _load_incidents(gt: Path) -> list[dict[str, Any]]:
    manifest = _read_json(gt / "manifest.json")
    out = []
    for iid in manifest["incidents"]:
        d = gt / iid
        out.append({
            "incident_id": iid,
            "scenario": _read_json(d / "scenario.json"),
            "truth": _read_json(d / "truth.json"),
            "culprit_patch": (d / "culprit.patch").read_text(encoding="utf-8"),
            "reference_patch": (d / "reference.patch").read_text(encoding="utf-8"),
        })
    return out


def _retry(fn, *args: Any, attempts: int = 10) -> None:
    """Retry a filesystem call that sync clients (OneDrive, indexers) may briefly block."""
    for i in range(attempts):
        try:
            fn(*args)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(0.2 * (i + 1))


def _sync_outputs(staging: Path, root: Path) -> None:
    """Make every output under ``root`` equal to ``staging``.

    Files are replaced in place (only when their bytes differ) and stale files removed;
    directories are kept rather than deleted and recreated, which avoids the transient
    "access denied" errors Windows sync clients raise on directory removal.
    """
    for name in _OUTPUTS:
        src, dst = staging / name, root / name
        if src.is_file():
            if dst.is_dir():
                shutil.rmtree(dst)
            if not dst.is_file() or dst.read_bytes() != src.read_bytes():
                _retry(shutil.copyfile, src, dst)
            continue
        wanted = {p.relative_to(src) for p in src.rglob("*") if p.is_file()}
        if dst.is_file():
            dst.unlink()
        for rel in sorted(wanted):
            s, d = src / rel, dst / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            if not d.is_file() or d.read_bytes() != s.read_bytes():
                _retry(shutil.copyfile, s, d)
        if dst.is_dir():
            for p in sorted(dst.rglob("*"), reverse=True):
                rel = p.relative_to(dst)
                if p.is_file() and rel not in wanted:
                    _retry(p.unlink)
                elif p.is_dir() and not any(p.iterdir()):
                    try:
                        p.rmdir()
                    except OSError:
                        pass  # an empty leftover directory is harmless


_COMMIT_ID_RE = re.compile(r'("commit_id"\s*:\s*)(null|"[0-9a-f]*")')


def _set_culprit_commit(truth_path: Path, sha: str) -> None:
    """Fill ``culprit.commit_id`` textually so the hand-written formatting is preserved."""
    text = truth_path.read_text(encoding="utf-8")
    new, n = _COMMIT_ID_RE.subn(lambda m: f'{m.group(1)}"{sha}"', text, count=1)
    if n != 1:
        raise ValueError(f"{truth_path}: no culprit.commit_id field")
    if json.loads(new)["culprit"]["commit_id"] != sha:
        raise ValueError(f"{truth_path}: commit_id is not under culprit")
    if new != text:
        truth_path.write_bytes(new.encode("utf-8"))


def generate_dataset(dataset_root: str | Path, sample_app: str | Path, seed: int = DEFAULT_SEED) -> GenerationReport:
    """Regenerate every Synthetic_Dataset output under ``dataset_root`` from ``seed``."""
    root = Path(dataset_root).resolve()
    app = Path(sample_app).resolve()
    gt = root / GROUND_TRUTH
    if not (gt / "manifest.json").is_file():
        raise FileNotFoundError(f"ground truth manifest not found: {gt / 'manifest.json'}")
    if not (app / "components.yaml").is_file():
        raise FileNotFoundError(f"sample app not found (components.yaml missing): {app}")
    incidents = _load_incidents(gt)

    staging = Path(tempfile.mkdtemp(prefix="i2f-dataset-"))
    try:
        # 1. Git history.
        plan = _plan_commits(incidents, random.Random(f"{seed}:history"))
        shas = build_repository(app, plan, staging / "repo.bundle")
        culprits = {i["incident_id"]: shas[f"{i['incident_id']}/culprit"] for i in incidents}

        # 2. Telemetry, dead letters, inputs, labels.
        labels: list[dict[str, Any]] = []
        counts: dict[str, dict[str, int]] = {}
        inputs: dict[str, str] = {}
        for inc in incidents:
            iid = inc["incident_id"]
            rng = random.Random(f"{seed}:{iid}")
            tel = synthesise_incident(inc["scenario"], rng, SyntheticValues(rng), ALIGNMENT.get(iid))
            _validate(iid, tel)
            d = staging / "incidents" / iid
            name, text = _incident_input(inc["scenario"], tel.first_failing_order_id)
            inputs[iid] = name
            _write(d / name, text)
            _write(d / "logs.jsonl", _jsonl(tel.logs))
            _write(d / "traces.jsonl", _jsonl(tel.spans))
            _write(d / "dlq.jsonl", _jsonl(tel.dlq))
            labels.extend(tel.labels)
            counts[iid] = {"logs": len(tel.logs), "spans": len(tel.spans), "dlq": len(tel.dlq),
                           "sensitive_labels": len(tel.labels)}
        missing = set(ALL_CATEGORIES) - {lab["category"] for lab in labels}
        if missing:
            raise AssertionError(f"Sensitive_Data categories not injected: {sorted(missing)}")
        labelled = [{"label_id": f"SD-{i:04d}", **lab} for i, lab in enumerate(labels, start=1)]
        _write(staging / "labels" / "sensitive.jsonl", _jsonl(labelled))
        _write(staging / "baseline.json",
               json.dumps(_baseline(incidents, random.Random(f"{seed}:baseline")), indent=2) + "\n")

        # 3. Dataset manifest with hashes of every output (no ground truth in it).
        files = sorted(p for p in staging.rglob("*") if p.is_file())
        meta = {
            "schema_version": "1.0",
            "generator": "incident_to_fix.dataset.generator",
            "generator_version": GENERATOR_VERSION,
            "seed": seed,
            "fictional": True,
            "repository": {"bundle": "repo.bundle", "branch": "main", "root": "sample-app",
                           "head": shas[plan[-1].key], "commits": len(plan)},
            "incidents": [{"incident_id": iid, "input": f"incidents/{iid}/{inputs[iid]}", **counts[iid]}
                          for iid in counts],
            "sensitive_labels": len(labelled),
            "files": {p.relative_to(staging).as_posix(): _sha256(p) for p in files},
        }
        _write(staging / "dataset.json", json.dumps(meta, indent=2) + "\n")

        # 4. Sync the staged outputs in; ground truth is untouched except commit IDs.
        _sync_outputs(staging, root)
        for iid, sha in culprits.items():
            _set_culprit_commit(gt / iid / "truth.json", sha)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    return GenerationReport(
        seed=seed, dataset_root=root, head_commit=meta["repository"]["head"], culprits=culprits,
        counts=counts, labels=len(labelled), digest=_sha256(root / "dataset.json"),
    )
