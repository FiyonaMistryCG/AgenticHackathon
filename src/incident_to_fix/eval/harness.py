"""Evaluation_Harness: run every Seeded_Incident headless and compute the metrics (Req 12).

:class:`EvalHarness` runs one headless Incident_Run per Seeded_Incident through the
same :class:`~incident_to_fix.headless.HeadlessRunner`, ``i2f-tools`` service, model
gateway and Approval_Gate as ``i2f run``. In automated mode the gate receives a
scripted ``approve`` (approver ``eval-harness``, ``automated=true``) through the normal
decision path, and the results are labelled ``approval_mode: automated`` (Req 12.9).

Ground-truth isolation: ``dataset/ground_truth/`` is read only by this module (via
:mod:`incident_to_fix.eval.dataset`) and only *after* each run has finished. The
hidden acceptance tests run in a harness-only clone under ``work_dir`` (see
:mod:`incident_to_fix.eval.acceptance`), never in a path an agent tool can read.

The result is an :class:`~incident_to_fix.eval.results.EvalResult`; the JSON and
Markdown reports are written by :mod:`incident_to_fix.eval.report`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import I2fConfig, load_config
from ..masking import build_masker
from ..models import Run
from .acceptance import AcceptanceRunner
from .dataset import (
    Baseline,
    IncidentSpec,
    discover_incidents,
    load_baseline,
    load_labels,
    load_truth,
    scan_detections,
    truth_dir,
)
from .metrics import (
    aggregate,
    compare_baseline,
    match_root_cause,
    score_masking,
    timings_from_audit,
)
from .results import AcceptanceResult, EvalResult, IncidentEval

__all__ = ["EvalHarness", "EvalSettings"]

REPLAY_MANIFEST = "manifest.yaml"
REPO_BUNDLE = "repo.bundle"


@dataclass
class EvalSettings:
    #: ``i2f.config.yaml``; ``None`` uses the default lookup of :func:`load_config`.
    config_path: Path | None = None
    #: Base directory for relative config paths (custom masking rules, playbook).
    base_dir: Path = field(default_factory=Path.cwd)
    runs_dir: Path = field(default_factory=lambda: Path("runs"))
    agents_dir: Path | None = None
    #: Directory holding one replay fixture directory per incident (``<root>/INC-00N``).
    replay_root: Path | None = None
    #: Restrict to these incident IDs (default: every Seeded_Incident).
    incidents: list[str] | None = None
    #: Override the configured model ID (ignored with replay fixtures).
    model_id: str | None = None
    automated: bool = True
    #: Harness-only work directory for acceptance-test clones.
    work_dir: Path | None = None
    keep_work: bool = False
    max_steps: int = 24
    #: ``announce(run_id, code)`` for human approval mode.
    announce: Callable[[str, str], None] | None = None
    approval_timeout_s: float | None = None


def _read_manifest(directory: Path) -> dict[str, Any]:
    import yaml

    path = directory / REPLAY_MANIFEST
    if not path.is_file():
        return {}
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return doc if isinstance(doc, dict) else {}


class _FirstPresentation:
    """Approver wrapper that captures the first Draft_Fix presented at the gate."""

    def __init__(self, inner: Any, service: Any) -> None:
        self.inner = inner
        self.service = service
        self.first_fix: Any = None
        self.presentations = 0

    def await_decision(self, run_id: str, packet: Mapping[str, Any]) -> Run:
        if self.presentations == 0:
            self.first_fix = self.service.controller.get_run(run_id).draft_fix
        self.presentations += 1
        return self.inner.await_decision(run_id, packet)

    def close(self) -> None:
        self.inner.close()


class EvalHarness:
    """Runs the Kit against the Seeded_Incidents and computes the Evaluation_Metrics."""

    def __init__(
        self,
        settings: EvalSettings,
        *,
        acceptance: AcceptanceRunner | None = None,
        out: Callable[[str], None] | None = None,
        progress: Callable[[str], None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.settings = settings
        self._acceptance = acceptance
        self._out = out or (lambda _line: None)
        self._progress = progress or (lambda _line: None)
        self._clock = clock
        self.config: I2fConfig = load_config(settings.config_path)
        self.dataset_root = Path(self.config.dataset.root).resolve()
        self.runs_dir = Path(settings.runs_dir).resolve()
        self.work_dir = Path(settings.work_dir).resolve() if settings.work_dir else (
            self.runs_dir.parent / ".i2f-eval-work")

    # ------------------------------------------------------------------ setup

    def incidents(self) -> list[IncidentSpec]:
        specs = discover_incidents(self.dataset_root)
        wanted = self.settings.incidents
        if wanted:
            known = {s.incident_id for s in specs}
            unknown = [i for i in wanted if i not in known]
            if unknown:
                raise ValueError(f"unknown incident(s): {', '.join(unknown)}")
            specs = [s for s in specs if s.incident_id in set(wanted)]
        if not specs:
            raise ValueError(f"no Seeded_Incidents found under {self.dataset_root}")
        return specs

    def _config_for(self, incident_id: str) -> tuple[I2fConfig, Path | None, str | None]:
        cfg = self.config
        replay = None
        label = None
        if self.settings.replay_root is not None:
            replay = Path(self.settings.replay_root) / incident_id
            if not replay.is_dir():
                raise FileNotFoundError(f"replay fixtures not found: {replay}")
            manifest = _read_manifest(replay)
            update: dict[str, Any] = {"provider": "replay"}
            if manifest.get("model_id"):
                update["model_id"] = str(manifest["model_id"])
            label = str(manifest["label"]) if manifest.get("label") else None
            cfg = cfg.model_copy(update={"model": cfg.model.model_copy(update=update)})
        elif self.settings.model_id:
            cfg = cfg.model_copy(update={"model": cfg.model.model_copy(
                update={"model_id": self.settings.model_id})})
        return cfg, replay, label

    def acceptance_runner(self) -> AcceptanceRunner:
        if self._acceptance is None:
            self._acceptance = AcceptanceRunner(
                self.dataset_root / REPO_BUNDLE, self.work_dir, keep=self.settings.keep_work)
        return self._acceptance

    # ------------------------------------------------------------------ one incident

    def run_incident(self, spec: IncidentSpec) -> tuple[IncidentEval, dict[str, Any]]:
        """Run one Incident_Run and score it (ground truth is read after the run)."""
        from ..headless import (
            AutomatedApprover,
            ChannelApprover,
            HeadlessRunner,
            load_agent_definitions,
        )
        from ..mcp_server import I2fToolService
        from ..model import ModelGateway

        cfg, replay, label = self._config_for(spec.incident_id)
        agents_dir = self.settings.agents_dir or _default_agents_dir()
        agents = load_agent_definitions(agents_dir)
        service = I2fToolService(cfg, agents_dir=agents_dir, runs_dir=self.runs_dir,
                                 base_dir=self.settings.base_dir)
        gateway = ModelGateway.from_config(
            cfg.model, service.audit, replay_dir=replay,
            halt=service.controller.halt, is_halted=service.controller.is_halted)
        meta = {"model_id": gateway.params.model_id,
                "provider": getattr(gateway.provider, "name", cfg.model.provider),
                "label": label}
        if self.settings.automated:
            inner: Any = AutomatedApprover(service, comment="evaluation harness (automated)")
        else:
            inner = ChannelApprover(service, announce=self.settings.announce or (lambda *_: None),
                                    timeout_s=self.settings.approval_timeout_s)
        approver = _FirstPresentation(inner, service)
        runner = HeadlessRunner(service, gateway, agents, approver,
                                max_steps=self.settings.max_steps, out=self._out)
        try:
            raw = spec.input_path.read_text(encoding="utf-8")
            outcome = runner.run(raw)
            result = IncidentEval(
                incident_id=spec.incident_id, run_id=outcome.run_id, state=outcome.state,
                status=outcome.status, exit_code=outcome.exit_code, message=outcome.message,
                classification=outcome.classification)
            run: Run | None = None
            if outcome.run_id:
                run = service.controller.get_run(outcome.run_id)
                entries = list(service.audit.entries(outcome.run_id))
                result.timings = timings_from_audit(entries)
                result.audit_intact = service.audit.verify(outcome.run_id).intact
                result.recommendation = (run.rca or {}).get("recommendation")
            # ----- scoring: ground truth is read only from here on -----
            truth = load_truth(self.dataset_root, spec.incident_id)
            result.root_cause = match_root_cause(run.rca if run else None, truth)
            result.root_cause_correct = result.root_cause.correct
            fix = approver.first_fix
            if fix is not None and run is not None:
                result.draft_fix_presented = True
                result.draft_fix_verification = fix.verification
                result.draft_fix_revisions = fix.revisions
                self._progress(f"{spec.incident_id}: running hidden acceptance tests")
                result.first_fix = self.acceptance_runner().run(
                    f"{spec.incident_id}-{outcome.run_id}", run.incident.timestamp, fix.patch,
                    truth_dir(self.dataset_root, spec.incident_id),
                    truth.get("acceptance_tests") or {})
            else:
                result.first_fix = AcceptanceResult(
                    ran=False, passed=False, reason="no Draft_Fix was presented at the gate")
            result.first_fix_passed = bool(result.first_fix and result.first_fix.passed)
            return result, meta
        finally:
            close = getattr(service.adapters.source_control, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - temp clone cleanup is best effort
                    pass

    # ------------------------------------------------------------------ all incidents

    def _masking(self, incident_ids: Iterable[str]) -> dict[str, Any]:
        ids = list(incident_ids)
        masker = build_masker(self.config.masking, base_dir=self.settings.base_dir)
        labels = load_labels(self.dataset_root, ids)
        detections = scan_detections(masker, self.dataset_root, ids, labels)
        return {i: score_masking([k for k in labels if k.incident_id == i],
                                 [k for k in detections if k.incident_id == i]) for i in ids}

    def run(self) -> EvalResult:
        started = self._clock()
        specs = self.incidents()
        baseline: Baseline = load_baseline(self.dataset_root)
        masking = self._masking(s.incident_id for s in specs)
        results: list[IncidentEval] = []
        metas: list[dict[str, Any]] = []
        for spec in specs:
            self._progress(f"{spec.incident_id}: running")
            try:
                result, meta = self.run_incident(spec)
            except Exception as exc:  # noqa: BLE001 - one broken incident never stops the eval
                from ..headless import EXIT_ENVIRONMENTAL, EXIT_KIT_DEFECT, classify_failure

                cls = classify_failure(exc)
                result = IncidentEval(
                    incident_id=spec.incident_id, status="failed",
                    exit_code=EXIT_ENVIRONMENTAL if cls == "environmental" else EXIT_KIT_DEFECT,
                    message=f"{type(exc).__name__}: {exc}", classification=cls)
                meta = {}
            result.masking = masking[spec.incident_id]
            result.baseline = compare_baseline(
                result.timings, baseline.incidents.get(spec.incident_id), baseline.source)
            results.append(result)
            metas.append(meta)
            self._progress(f"{spec.incident_id}: {result.status} ({result.state})")

        def joined(key: str) -> str | None:
            values = list(dict.fromkeys(str(m[key]) for m in metas if m.get(key)))
            return ", ".join(values) if values else None

        model_id = joined("model_id") or self.config.model.model_id
        caveats = _caveats(baseline, model_id, joined("label"), self.settings.automated)
        return EvalResult(
            started_at=started, finished_at=self._clock(), kit_version=__version__,
            model_id=model_id, model_provider=joined("provider") or self.config.model.provider,
            model_label=joined("label"),
            approval_mode="automated" if self.settings.automated else "human",
            baseline_source=baseline.source, baseline_note=baseline.note,
            reductions_are_measured=baseline.measured, caveats=caveats,
            incidents=results, aggregate=aggregate(results),
        )


def _default_agents_dir() -> Path:
    import os

    home = os.environ.get("I2F_HOME")
    root = Path(home) if home else Path(__file__).resolve().parents[3]
    return root / ".apm" / "agents"


def _caveats(baseline: Baseline, model_id: str, label: str | None, automated: bool) -> list[str]:
    from ..model import SCRIPTED_MODEL_ID

    out: list[str] = []
    if not baseline.measured:
        out.append(
            f"Baseline_Measurements have source '{baseline.source}', not 'manual': the "
            "percentage reductions are illustrative only and are not measured evidence.")
    if SCRIPTED_MODEL_ID in model_id or (label and "scripted" in label):
        out.append(
            f"Model responses were replayed from scripted demo fixtures ({model_id}); they "
            "are not Foundation_Model output, so accuracy reflects the pipeline, not a model.")
    if automated:
        out.append("Automated-approval runs: the gate received a scripted approve decision "
                   "(approver eval-harness).")
    out.append("Times are wall-clock durations of offline runs (mock adapters), including "
               "dotnet restore/build/test during fix verification.")
    return out
