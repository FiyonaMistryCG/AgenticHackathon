"""Evaluation_Harness reports and the README supported-models table (Req 12.8, 15.2).

* :func:`write_reports` writes ``eval/results/<timestamp>-<model>.json`` and ``.md``
  from an :class:`~incident_to_fix.eval.results.EvalResult`.
* :func:`load_results` reads every result JSON back.
* :func:`render_models_table` builds the supported Foundation_Models table (latest
  result per model and approval mode) and :func:`update_readme` replaces the block
  between :data:`START_MARKER` and :data:`END_MARKER` in ``README.md``.

Honesty rules baked into the output:

* Baseline reductions are labelled illustrative unless the baseline source is ``manual``.
* Results produced with replayed scripted fixtures are labelled as such, never as a
  Foundation_Model benchmark; the table always notes that live models are configurable
  but only listed once a result file for them exists.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from pydantic import ValidationError

from .results import EvalResult, IncidentEval

__all__ = [
    "END_MARKER",
    "START_MARKER",
    "LoadedResult",
    "is_scripted",
    "load_results",
    "model_display",
    "render_markdown",
    "render_models_table",
    "result_stem",
    "update_readme",
    "write_reports",
]

START_MARKER = "<!-- i2f:models:start -->"
END_MARKER = "<!-- i2f:models:end -->"

_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


# --------------------------------------------------------------------------- formatting


def _pct(v: float | None) -> str:
    return "-" if v is None else f"{v * 100:.1f}%"


def _red(v: float | None) -> str:
    return "-" if v is None else f"{v:.1f}%"


def _secs(v: float | None) -> str:
    return "-" if v is None else f"{v:.1f}s"


def _yn(v: bool | None) -> str:
    return "-" if v is None else ("yes" if v else "no")


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return out


def is_scripted(result: EvalResult) -> bool:
    """True when the model responses were replayed from scripted demo fixtures."""
    from ..model import SCRIPTED_MODEL_ID

    label = (result.model_label or "").lower()
    return SCRIPTED_MODEL_ID in result.model_id or "scripted" in label


def model_display(result: EvalResult) -> str:
    """Honest model label for tables: replayed fixtures are never shown as a live model."""
    if is_scripted(result):
        return f"replay (scripted demo fixtures, `{result.model_id}`)"
    if result.model_provider == "replay":
        return f"replay (recorded responses of `{result.model_id}`)"
    return f"`{result.model_id}` ({result.model_provider})"


def result_stem(result: EvalResult) -> str:
    """``<UTC timestamp>-<model slug>``, safe as a file name on every platform."""
    ts = result.started_at.strftime("%Y%m%dT%H%M%SZ")
    slug = _SLUG.sub("-", result.model_id).strip("-.") or "model"
    return f"{ts}-{slug[:80]}"


# --------------------------------------------------------------------------- per-run report


def _baseline_banner(result: EvalResult) -> list[str]:
    if result.reductions_are_measured:
        return [f"Baseline source: `{result.baseline_source}` (manually recorded measurements)."]
    lines = [
        f"> **Baseline is not measured.** The Baseline_Measurements have source "
        f"`{result.baseline_source}`, not `manual`. The percentage reductions below are "
        "illustrative placeholders and must not be quoted as measured evidence.",
    ]
    if result.baseline_note:
        lines += [">", f"> Baseline note: {result.baseline_note}"]
    return lines


def _first_fix(i: IncidentEval) -> str:
    if i.first_fix_passed:
        return "pass"
    if i.first_fix and i.first_fix.ran:
        return f"fail ({i.first_fix.failed_step})"
    return "n/a"


def render_markdown(result: EvalResult) -> str:
    agg = result.aggregate
    red_label = "measured" if result.reductions_are_measured else "illustrative, not measured"
    lines: list[str] = [
        "# Incident-to-Fix evaluation results",
        "",
        *_baseline_banner(result),
        "",
    ]
    if is_scripted(result):
        lines += [
            "> **Model responses were replayed from scripted demo fixtures**, not produced by a "
            "Foundation_Model. These numbers show the governed pipeline working end to end; "
            "they are not a model benchmark.",
            "",
        ]
    lines += [
        "## Run",
        "",
        *_table(["Field", "Value"], [
            ("Model", model_display(result)),
            ("Model ID", f"`{result.model_id}`"),
            ("Provider", result.model_provider),
            ("Model label", result.model_label or "-"),
            ("Kit version", result.kit_version),
            ("Approval mode", result.approval_mode
             + (" (scripted approve, approver eval-harness)"
                if result.approval_mode == "automated" else "")),
            ("Baseline source", f"{result.baseline_source} ({red_label})"),
            ("Started (UTC)", result.started_at.isoformat()),
            ("Finished (UTC)", result.finished_at.isoformat()),
            ("Result schema", result.schema_version),
        ]),
        "",
        "## Aggregate metrics",
        "",
        *_table(["Metric", "Value"], [
            ("Incidents evaluated", agg.incidents),
            ("Completed runs", f"{agg.completed_runs}/{agg.incidents}"),
            ("Root-cause accuracy", _pct(agg.root_cause_accuracy)),
            ("First-fix accuracy", _pct(agg.first_fix_accuracy)),
            ("Mean triage time", _secs(agg.mean_triage_time_s)),
            ("Mean time to RCA", _secs(agg.mean_time_to_rca_s)),
            ("Mean MTTR proxy", _secs(agg.mean_mttr_proxy_s)),
            ("Mean time to draft PR (approval wait excluded)", _secs(agg.mean_time_to_draft_pr_s)),
            ("Masking recall", _pct(agg.masking.recall)),
            ("Masking precision", _pct(agg.masking.precision)),
            ("Masking TP / FP / FN", f"{agg.masking.true_positives} / "
             f"{agg.masking.false_positives} / {agg.masking.false_negatives}"),
            (f"Triage time reduction vs baseline ({red_label})", _red(agg.triage_reduction_pct)),
            (f"MTTR proxy reduction vs baseline ({red_label})", _red(agg.mttr_reduction_pct)),
        ]),
        "",
        "## Per incident",
        "",
        *_table(
            ["Incident", "Status", "Recommendation", "Category", "Top commit", "Root cause",
             "First fix", "Triage", "Time to RCA", "MTTR proxy", "Time to draft PR",
             "Approval wait", "Masking R/P", "Audit intact"],
            [(i.incident_id, i.status, i.recommendation or "-",
              _yn(i.root_cause.category_match if i.root_cause else None),
              _yn(i.root_cause.commit_match if i.root_cause else None),
              _yn(i.root_cause_correct), _first_fix(i),
              _secs(i.timings.triage_time_s), _secs(i.timings.time_to_rca_s),
              _secs(i.timings.mttr_proxy_s), _secs(i.timings.time_to_draft_pr_s),
              _secs(i.timings.approval_wait_s),
              f"{_pct(i.masking.recall)} / {_pct(i.masking.precision)}",
              _yn(i.audit_intact))
             for i in result.incidents]),
        "",
        f"### Baseline comparison ({red_label})",
        "",
        *_table(
            ["Incident", "Baseline triage", "Kit triage", "Triage reduction",
             "Baseline time to fix", "Kit MTTR proxy", "MTTR reduction"],
            [(i.incident_id,
              _secs(i.baseline.baseline_triage_time_s if i.baseline else None),
              _secs(i.timings.triage_time_s),
              _red(i.baseline.triage_reduction_pct if i.baseline else None),
              _secs(i.baseline.baseline_time_to_fix_s if i.baseline else None),
              _secs(i.timings.mttr_proxy_s),
              _red(i.baseline.mttr_reduction_pct if i.baseline else None))
             for i in result.incidents]),
        "",
        "### Masking by category (all incidents)",
        "",
        *_table(["Category", "Labelled", "Detected", "TP", "Recall", "Precision"],
                [(cat, c.labelled, c.detected, c.true_positives, _pct(c.recall),
                  _pct(c.precision)) for cat, c in agg.masking.per_category.items()]),
        "",
    ]
    problems = [i for i in result.incidents
                if i.status in ("failed", "halted", "invalid_input")
                or (i.first_fix and i.first_fix.ran and not i.first_fix.passed)]
    if problems:
        lines += ["### Failures", ""]
        for i in problems:
            reason = i.message if i.status in ("failed", "halted", "invalid_input") else (
                f"first fix failed at {i.first_fix.failed_step}: {i.first_fix.reason}"
                if i.first_fix else "")
            lines.append(f"- {i.incident_id}: {reason}")
        lines.append("")
    lines += [
        "## Definitions",
        "",
        "- Triage time: run start to RCA_Report presentation at the Approval_Gate (Req 12.2).",
        "- Time to RCA: run start to the RCA_Report accepted by `submit_rca`.",
        "- MTTR proxy: run start to the first verified Draft_Fix, minus time in "
        "AWAITING_APPROVAL (Req 12.3).",
        "- Time to draft PR: run start to the draft PR opened, minus time in AWAITING_APPROVAL.",
        "- Root-cause accuracy: failure category and top-ranked suspected commit both match "
        "ground truth (Req 12.4).",
        "- First-fix accuracy: the first Draft_Fix presented at the gate passes the hidden "
        "acceptance tests in a harness-only clone (Req 12.5). Incidents without a Draft_Fix "
        "count as misses.",
        "- Masking: exact span and category matches against `labels/sensitive.jsonl` (Req 12.6).",
        "- Reduction: `(baseline - kit) / baseline x 100`; the aggregate is sum-based over "
        "incidents with both values (Req 12.7).",
        "",
    ]
    if result.caveats:
        lines += ["## Caveats", "", *[f"- {c}" for c in result.caveats], ""]
    return "\n".join(lines)


_USER_DIR_RE = re.compile(r"(?i)(?:[a-z]:[\\/]+users|/home|/Users)[\\/]+[^\\/\s\"'<>]+")


def _path_variants(p: Path) -> list[str]:
    """Spellings of ``p`` that can appear in command lines, JSON and ``file://`` URIs."""
    raw = str(p.resolve())
    fwd = raw.replace("\\", "/")
    variants = {raw, fwd, raw.replace("\\", "\\\\"), quote(fwd, safe="/:")}
    return sorted((v for v in variants if len(v) > 3), key=len, reverse=True)


def sanitize_text(text: str, *, workspace: str | Path | None = None) -> str:
    """Strip machine-specific paths so published results never reveal user names or
    organisation folders (hackathon rule 6.2): the workspace becomes ``<workspace>``,
    the home directory ``~``, and any other user-profile prefix ``<user-home>``."""
    ws = Path(workspace) if workspace is not None else Path.cwd()
    for v in _path_variants(ws):
        text = text.replace(v, "<workspace>")
    for v in _path_variants(Path.home()):
        text = text.replace(v, "~")
    text = text.replace("file:///<workspace>", "<workspace>").replace("file://<workspace>", "<workspace>")
    return _USER_DIR_RE.sub("<user-home>", text)


def write_reports(result: EvalResult, out_dir: str | Path) -> tuple[Path, Path]:
    """Write the JSON and Markdown reports; returns ``(json_path, md_path)``.

    Both reports pass through :func:`sanitize_text` so local paths are never published.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = result_stem(result)
    json_path, md_path = out / f"{stem}.json", out / f"{stem}.md"
    n = 1
    while json_path.exists() or md_path.exists():  # never overwrite an earlier result
        n += 1
        json_path, md_path = out / f"{stem}-{n}.json", out / f"{stem}-{n}.md"
    json_text = sanitize_text(json.dumps(result.model_dump(mode="json"), indent=2) + "\n")
    json_path.write_text(json_text, encoding="utf-8", newline="\n")
    md_path.write_text(sanitize_text(render_markdown(result)), encoding="utf-8", newline="\n")
    return json_path, md_path


# --------------------------------------------------------------------------- models table


@dataclass(frozen=True)
class LoadedResult:
    path: Path
    result: EvalResult


def load_results(results_dir: str | Path) -> tuple[list[LoadedResult], list[str]]:
    """Every parseable result JSON (sorted by start time) and warnings for the rest."""
    loaded: list[LoadedResult] = []
    warnings: list[str] = []
    root = Path(results_dir)
    if not root.is_dir():
        return loaded, [f"results directory not found: {root}"]
    for path in sorted(root.glob("*.json")):
        try:
            loaded.append(LoadedResult(path, EvalResult.model_validate_json(
                path.read_text(encoding="utf-8"))))
        except (ValidationError, ValueError, OSError) as exc:
            warnings.append(f"skipped {path.name}: {type(exc).__name__}")
    loaded.sort(key=lambda r: (r.result.started_at, r.path.name))
    return loaded, warnings


def render_models_table(results: Sequence[LoadedResult], *, link_base: str = "eval/results"
                        ) -> str:
    """Supported-models table: the latest result per (model, provider, approval mode)."""
    latest: dict[tuple[str, str, str], LoadedResult] = {}
    for r in results:  # sorted oldest first, so later results replace earlier ones
        key = (r.result.model_id, r.result.model_provider, r.result.approval_mode)
        latest[key] = r
    rows = []
    for r in sorted(latest.values(), key=lambda x: x.result.started_at, reverse=True):
        res, agg = r.result, r.result.aggregate
        red = "" if res.reductions_are_measured else " (illustrative)"
        rows.append((
            model_display(res), res.kit_version, res.started_at.strftime("%Y-%m-%d"),
            res.approval_mode, f"{agg.completed_runs}/{agg.incidents}",
            _pct(agg.root_cause_accuracy), _pct(agg.first_fix_accuracy),
            _secs(agg.mean_triage_time_s), _secs(agg.mean_mttr_proxy_s),
            f"{_pct(agg.masking.recall)} / {_pct(agg.masking.precision)}",
            f"{_red(agg.triage_reduction_pct)} / {_red(agg.mttr_reduction_pct)}{red}",
            f"[{r.path.stem}]({link_base}/{r.path.with_suffix('.md').name})",
        ))
    header = ["Model", "Kit", "Date", "Approval", "Completed", "Root-cause acc.",
              "First-fix acc.", "Mean triage", "Mean MTTR proxy", "Masking R/P",
              "Reduction triage/MTTR", "Report"]
    if not rows:
        lines = ["No Evaluation_Harness results yet. Run `i2f eval run --automated` to "
                 "produce one."]
    else:
        lines = _table(header, rows)
    any_scripted = any(is_scripted(r.result) for r in latest.values())
    live = [r for r in latest.values() if r.result.model_provider != "replay"]
    any_synthetic = any(not r.result.reductions_are_measured for r in latest.values())
    notes = [""]
    if any_scripted:
        notes.append("- Replay rows use scripted demo fixtures authored by the kit developers, "
                     "not Foundation_Model output. They show the governed pipeline end to end "
                     "and are not a model benchmark.")
    if not live:
        notes.append("- Live Foundation_Models (`azure_openai`, `openai_compatible` in "
                     "`i2f.config.yaml`) are configurable but not yet benchmarked; a row is "
                     "added here once `i2f eval run --model <id>` has produced a result file.")
    if any_synthetic:
        notes.append("- Reductions marked illustrative compare against synthetic placeholder "
                     "baselines (`dataset/baseline.json` source is not `manual`) and are not "
                     "measured evidence.")
    notes.append("- Generated by `i2f eval readme-table` from `eval/results/*.json`.")
    return "\n".join(lines + (notes if len(notes) > 1 else []))


def update_readme(readme: str | Path, table: str) -> bool:
    """Replace the marked block in ``readme``; ``False`` if the markers are absent."""
    path = Path(readme)
    if not path.is_file():
        return False
    text = path.read_bytes().decode("utf-8")  # keep the file's own line endings
    start = text.find(START_MARKER)
    end = text.find(END_MARKER, start + len(START_MARKER)) if start >= 0 else -1
    if start < 0 or end < 0:
        return False
    newline = "\r\n" if "\r\n" in text else "\n"
    body = table.replace("\n", newline)
    updated = (text[:start + len(START_MARKER)] + newline + body + newline + text[end:])
    if updated != text:
        path.write_bytes(updated.encode("utf-8"))
    return True
