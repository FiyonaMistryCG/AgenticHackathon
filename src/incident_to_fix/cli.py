"""``i2f`` command-line entry point (Req 2.1, 10.3, 11.3, 11.7, 16.7-16.9).

Commands:

* ``i2f run --incident <file>``: headless Incident_Run (see :mod:`incident_to_fix.headless`).
  The run waits at the Approval_Gate and shows a one-time approval code on stderr.
  ``--automated`` submits a scripted approve through the gate instead, labelled
  ``automated`` with approver ``eval-harness`` (evaluation and CI only).
* ``i2f approve --run <id> --decision <approve|reject|request_changes> --approver <id>
  [--comment ...]``: the Human_Approver channel. It must be run in an interactive
  terminal and asks for the approval code shown by the waiting run.
* ``i2f audit verify --run <id>`` / ``i2f audit export --run <id> --out <path>``.
* ``i2f package scan`` (task 21.1): pre-publish privacy and secret scan.
* ``i2f package validate [--strict]`` and ``i2f verify-install [--target ...]`` (task 15.6,
  see :mod:`incident_to_fix.packaging`).
* ``i2f dataset generate [--seed 2026]``: regenerate the Synthetic_Dataset (task 12.1,
  see :mod:`incident_to_fix.dataset`).
* ``i2f eval run [--automated] [--replay-dir ...] [--incidents ...]``: the Evaluation_Harness
  (task 19.1, see :mod:`incident_to_fix.eval`); writes ``eval/results/<ts>-<model>.json/.md``.
* ``i2f eval readme-table``: regenerate the README supported-models table between the
  ``<!-- i2f:models:start -->`` / ``<!-- i2f:models:end -->`` markers (task 19.2).

Exit codes for ``i2f run``: 0 closed (published, rejected or approved without fix),
1 Kit defect, 2 invalid input or configuration, 3 halted (masking failure),
4 environmental failure (External_Factor), 5 left waiting at the Approval_Gate.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

import typer

from incident_to_fix import __version__

app = typer.Typer(help="Incident-to-Fix kit CLI.", no_args_is_help=True)
audit_app = typer.Typer(help="Audit trail verification and export.", no_args_is_help=True)
dataset_app = typer.Typer(help="Synthetic dataset tools.", no_args_is_help=True)
package_app = typer.Typer(help="APM package tools.", no_args_is_help=True)
eval_app = typer.Typer(help="Evaluation harness.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")
app.add_typer(dataset_app, name="dataset")
app.add_typer(package_app, name="package")
app.add_typer(eval_app, name="eval")

DECISIONS = ("approve", "reject", "request_changes")

_CONFIG_OPT = typer.Option(None, "--config", help="Path to i2f.config.yaml.")
_RUNS_OPT = typer.Option(None, "--runs-dir", help="Runs directory (default: $I2F_RUNS_DIR or ./runs).")


@app.callback()
def main() -> None:
    """Incident-to-Fix kit CLI."""


@app.command()
def version() -> None:
    """Print the kit version."""
    typer.echo(__version__)


# --------------------------------------------------------------------------- helpers


def _err(message: str) -> None:
    typer.echo(message, err=True)


def _base_dir(config: Path | None) -> Path:
    path = config or (Path(os.environ["I2F_CONFIG"]) if os.environ.get("I2F_CONFIG") else None)
    return path.resolve().parent if path is not None else Path.cwd()


def _runs_dir(runs_dir: Path | None, config: Path | None = None) -> Path:
    if runs_dir is not None:
        return runs_dir
    if os.environ.get("I2F_RUNS_DIR"):
        return Path(os.environ["I2F_RUNS_DIR"])
    return _base_dir(config) / "runs"


def _default_agents_dir() -> Path:
    home = os.environ.get("I2F_HOME")
    root = Path(home) if home else Path(__file__).resolve().parents[2]
    return root / ".apm" / "agents"


def _stdin_is_interactive() -> bool:
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _read_approval_code(run_id: str) -> str:
    return getpass.getpass(f"Approval code shown by the waiting run {run_id}: ")


def _normalise_decision(value: str) -> str:
    return value.strip().lower().replace("-", "_")


FIXTURE_MANIFEST = "manifest.yaml"


def _read_fixture_manifest(directory: Path) -> dict[str, Any]:
    """``manifest.yaml`` of a replay fixture directory (empty when absent)."""
    import yaml

    path = directory / FIXTURE_MANIFEST
    if not path.is_file():
        return {}
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return doc if isinstance(doc, dict) else {}


def _write_fixture_manifest(directory: Path, doc: dict[str, Any]) -> None:
    import yaml

    directory.mkdir(parents=True, exist_ok=True)
    (directory / FIXTURE_MANIFEST).write_text(
        "# Replay fixtures for `i2f run --replay-dir`. Keys: masked prompt hash, then\n"
        "# (conversation opening, turn). Regenerate after changing agent definitions.\n"
        + yaml.safe_dump(doc, sort_keys=True), encoding="utf-8", newline="\n")


def _not_implemented(command: str, task: str) -> None:
    _err(f"i2f {command}: not implemented yet (task {task}).")
    raise typer.Exit(code=2)


# --------------------------------------------------------------------------- run


@app.command()
def run(
    incident: Path = typer.Option(..., "--incident", help="Alert JSON or ticket Markdown file."),
    config: Path | None = _CONFIG_OPT,
    runs_dir: Path | None = _RUNS_OPT,
    agents_dir: Path | None = typer.Option(None, "--agents-dir", help="Agent definitions directory."),
    replay_dir: Path | None = typer.Option(None, "--replay-dir", help="Replay fixtures (provider: replay)."),
    record_fixtures: Path | None = typer.Option(
        None, "--record-fixtures", help="Record masked prompt/response fixtures for replay."),
    automated: bool = typer.Option(
        False, "--automated",
        help="Scripted approve through the gate, labelled automated (evaluation/CI only)."),
    approval_timeout: float | None = typer.Option(
        None, "--approval-timeout", help="Seconds to wait for a human decision (default: no limit)."),
    max_steps: int = typer.Option(24, "--max-steps", min=1, help="Model turns per agent task."),
    parallel: bool = typer.Option(
        False, "--parallel/--sequential", help="Run telemetry and DLQ specialists concurrently."),
    scripted_demo: Path | None = typer.Option(
        None, "--scripted-demo",
        help="Use the scripted demo provider with these scenario files instead of a "
             "Foundation_Model (demo/fixture recording only; output is not model output)."),
) -> None:
    """Run one headless Incident_Run up to and through the Approval_Gate.

    With ``--replay-dir`` the ``replay`` provider is used regardless of the configured
    provider; the model ID comes from the fixture directory's ``manifest.yaml``.
    """
    from .config import ConfigError, load_config
    from .headless import (
        EXIT_INVALID_INPUT,
        AutomatedApprover,
        ChannelApprover,
        HeadlessRunner,
        load_agent_definitions,
    )
    from .mcp_server import I2fToolService
    from .model import (
        SCRIPTED_LABEL,
        SCRIPTED_MODEL_ID,
        ModelGateway,
        ModelParams,
        RecordingProvider,
        ScriptedDemoProvider,
    )
    from .policy import PolicyError

    try:
        raw = incident.read_text(encoding="utf-8")
    except OSError as exc:
        _err(f"cannot read incident file {incident}: {exc.strerror or exc}")
        raise typer.Exit(code=EXIT_INVALID_INPUT) from None
    try:
        if scripted_demo is not None and replay_dir is not None:
            raise ConfigError("--scripted-demo and --replay-dir are mutually exclusive")
        cfg = load_config(config)
        if replay_dir is not None:
            manifest = _read_fixture_manifest(replay_dir)
            model = {"provider": "replay"}
            if manifest.get("model_id"):
                model["model_id"] = str(manifest["model_id"])
            cfg = cfg.model_copy(update={"model": cfg.model.model_copy(update=model)})
        base = _base_dir(config)
        runs = _runs_dir(runs_dir, config)
        agents_path = agents_dir or _default_agents_dir()
        agents = load_agent_definitions(agents_path)
        service = I2fToolService(cfg, agents_dir=agents_path, runs_dir=runs, base_dir=base)
        if scripted_demo is not None:
            gateway = ModelGateway(
                ScriptedDemoProvider.from_dir(scripted_demo),
                ModelParams(model_id=SCRIPTED_MODEL_ID, temperature=cfg.model.temperature,
                            max_tokens=cfg.model.max_tokens),
                service.audit, halt=service.controller.halt,
                is_halted=service.controller.is_halted,
            )
        else:
            gateway = ModelGateway.from_config(
                cfg.model, service.audit, replay_dir=replay_dir,
                halt=service.controller.halt, is_halted=service.controller.is_halted,
            )
        if record_fixtures is not None:
            gateway.provider = RecordingProvider(gateway.provider, record_fixtures)
    except (ConfigError, PolicyError, FileNotFoundError, ValueError) as exc:
        _err(f"configuration error: {exc}")
        raise typer.Exit(code=EXIT_INVALID_INPUT) from None
    if scripted_demo is not None or replay_dir is not None:
        typer.echo(f"model: {gateway.params.model_id} via {gateway.provider.name}"
                   + (" - scripted demo, not a Foundation_Model"
                      if gateway.params.model_id == SCRIPTED_MODEL_ID else ""))

    def announce(run_id: str, code: str) -> None:
        _err("")
        _err(f"Approval code for {run_id}: {code}")
        _err("Share it only with the Human_Approver. To decide, run in another terminal:")
        _err(f"  i2f approve --run {run_id} --decision <approve|reject|request_changes> "
             "--approver <your-id> [--comment \"...\"]")
        if runs_dir is not None:
            _err(f"  (add --runs-dir {runs})")

    approver = (AutomatedApprover(service, comment="automated run (--automated)") if automated
                else ChannelApprover(service, announce=announce, timeout_s=approval_timeout))
    runner = HeadlessRunner(service, gateway, agents, approver, max_steps=max_steps,
                            parallel_specialists=parallel, out=typer.echo)
    outcome = runner.run(raw)

    if record_fixtures is not None and outcome.run_id:
        run_obj = service.controller.get_run(outcome.run_id)
        _write_fixture_manifest(record_fixtures, {
            "model_id": gateway.params.model_id,
            "provider": getattr(getattr(gateway.provider, "_inner", None), "name", None)
            or gateway.provider.name,
            "label": SCRIPTED_LABEL if scripted_demo is not None
            else "recorded Foundation_Model responses (masked prompts)",
            "incident_id": run_obj.incident.incident_id,
            "final_state": str(run_obj.state),
            "kit_version": __version__,
        })

    typer.echo("")
    if outcome.run_id:
        typer.echo(f"run_id: {outcome.run_id}")
    typer.echo(f"state:  {outcome.state}")
    typer.echo(f"result: {outcome.status}")
    if outcome.status in ("failed", "invalid_input"):
        typer.echo(f"cause:  {outcome.message}")
        if outcome.classification:
            label = ("environmental failure (External_Factor; not a Kit defect - see the "
                     "README troubleshooting steps and retry)"
                     if outcome.classification == "environmental" else "Kit defect")
            typer.echo(f"classification: {outcome.classification} - {label}")
    else:
        typer.echo(outcome.message)
    if automated:
        typer.echo("approval_mode: automated")
    raise typer.Exit(code=outcome.exit_code)


# --------------------------------------------------------------------------- approve


@app.command()
def approve(
    run_id: str = typer.Option(..., "--run", help="Incident_Run identifier."),
    decision: str = typer.Option(..., "--decision", help="approve | reject | request_changes"),
    approver: str = typer.Option(..., "--approver", help="Human_Approver identifier."),
    comment: str | None = typer.Option(None, "--comment", help="Optional comment."),
    runs_dir: Path | None = _RUNS_OPT,
    config: Path | None = _CONFIG_OPT,
) -> None:
    """Record a Human_Approver decision for a run waiting at the Approval_Gate."""
    from .headless import ApprovalChannelError, submit_decision

    choice = _normalise_decision(decision)
    if choice not in DECISIONS:
        _err(f"--decision must be one of: {', '.join(DECISIONS)}")
        raise typer.Exit(code=2)
    if not approver.strip():
        _err("--approver must be a non-empty Human_Approver identifier")
        raise typer.Exit(code=2)
    if not _stdin_is_interactive():
        _err("i2f approve must be run by the Human_Approver in an interactive terminal.")
        raise typer.Exit(code=2)
    code = _read_approval_code(run_id)
    payload: dict[str, Any] = {"decision": choice, "approver_id": approver.strip()}
    if comment:
        payload["comment"] = comment
    try:
        reply = submit_decision(_runs_dir(runs_dir, config), run_id, payload, code)
    except ApprovalChannelError as exc:
        _err(str(exc))
        raise typer.Exit(code=1) from None
    if not reply.get("ok"):
        _err(f"decision not accepted: {reply.get('error', 'unknown error')}")
        raise typer.Exit(code=1)
    typer.echo(f"decision recorded: {choice} by {approver.strip()}; state: {reply.get('state')}")
    publish = reply.get("publish")
    if publish:
        typer.echo(json.dumps(publish, indent=2, ensure_ascii=False))


# --------------------------------------------------------------------------- audit


@audit_app.command("verify")
def audit_verify(
    run_id: str = typer.Option(..., "--run", help="Incident_Run identifier."),
    runs_dir: Path | None = _RUNS_OPT,
    config: Path | None = _CONFIG_OPT,
) -> None:
    """Verify a run's audit hash chain and print the verification report."""
    from .audit import AuditError, AuditTrail

    try:
        report = AuditTrail(_runs_dir(runs_dir, config)).verify(run_id)
    except AuditError as exc:
        _err(str(exc))
        raise typer.Exit(code=2) from None
    typer.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    typer.echo("chain intact" if report.intact
               else f"chain BROKEN at seq {report.first_broken_seq}: {report.reason}")
    raise typer.Exit(code=0 if report.intact else 1)


@audit_app.command("export")
def audit_export(
    run_id: str = typer.Option(..., "--run", help="Incident_Run identifier."),
    out: Path = typer.Option(..., "--out", help="Destination JSON Lines file."),
    runs_dir: Path | None = _RUNS_OPT,
    config: Path | None = _CONFIG_OPT,
) -> None:
    """Export a run's audit trail as JSON Lines."""
    from .audit import AuditError, AuditTrail

    try:
        path = AuditTrail(_runs_dir(runs_dir, config)).export_jsonl(run_id, out)
    except AuditError as exc:
        _err(str(exc))
        raise typer.Exit(code=2) from None
    typer.echo(f"exported {run_id} to {path}")


# --------------------------------------------------------------------------- stubs (later tasks)


@dataset_app.command("generate")
def dataset_generate(
    seed: int = typer.Option(2026, "--seed", help="Seed; the same seed gives byte-identical output."),
    dataset_root: Path | None = typer.Option(
        None, "--dataset-root", help="Dataset directory holding ground_truth/ (default: <kit>/dataset)."),
    sample_app: Path | None = typer.Option(
        None, "--sample-app", help="SampleShop working tree used as the repo root (default: <kit>/sample-app)."),
) -> None:
    """Regenerate the Synthetic_Dataset deterministically from a fixed seed."""
    from .dataset import generate_dataset
    from .dataset.repo import GitError

    home = Path(os.environ["I2F_HOME"]) if os.environ.get("I2F_HOME") else Path(__file__).resolve().parents[2]
    try:
        report = generate_dataset(dataset_root or home / "dataset", sample_app or home / "sample-app", seed)
    except (FileNotFoundError, GitError, ValueError) as exc:
        _err(f"dataset generation failed: {exc}")
        raise typer.Exit(code=1) from None
    typer.echo(f"Synthetic_Dataset generated in {report.dataset_root} (seed {report.seed})")
    for iid, c in report.counts.items():
        typer.echo(f"  {iid}: {c['logs']} logs, {c['spans']} spans, {c['dlq']} dead letters, "
                   f"{c['sensitive_labels']} sensitive labels; culprit {report.culprits[iid][:12]}")
    typer.echo(f"  repo.bundle head {report.head_commit[:12]}; {report.labels} labelled values")
    typer.echo(f"  dataset.json sha256 {report.digest}")


@package_app.command("validate")
def package_validate(
    root: Path | None = typer.Option(
        None, "--root", help="Package root containing apm.yml (default: $I2F_HOME or this checkout)."),
    strict: bool = typer.Option(
        False, "--strict", help="Treat warnings (placeholders, stray files) as failures (publish mode)."),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON."),
) -> None:
    """Validate the APM package layout and manifest; report every missing path (Req 1.11)."""
    from .packaging import default_package_root, default_scanners, validate_package

    pkg_root = (root or default_package_root()).resolve()
    report = validate_package(pkg_root, strict=strict, scanners=default_scanners())
    if as_json:
        typer.echo(json.dumps(report.to_dict(), indent=2))
    else:
        for issue in report.issues:
            typer.echo(issue.render())
        typer.echo(f"package {pkg_root}: {'VALID' if report.ok else 'INVALID'} "
                   f"({len(report.errors)} error(s), {len(report.warnings)} warning(s))")
    raise typer.Exit(code=0 if report.ok else 1)


@package_app.command("scan")
def package_scan(
    root: Path | None = typer.Option(
        None, "--root", help="Package root to scan (default: $I2F_HOME or this checkout)."),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON."),
    show_suppressed: bool = typer.Option(
        False, "--show-suppressed", help="Also list findings suppressed by .i2f-scan-allow.yaml."),
) -> None:
    """Pre-publish privacy and secret scan; prints file:line per finding, values redacted
    (Req 13.5, 14.5). Exit 1 when any finding is not allow-listed."""
    from .packaging import default_package_root
    from .packaging.scan import scan_package

    pkg_root = (root or default_package_root()).resolve()
    report = scan_package(pkg_root)
    if as_json:
        typer.echo(json.dumps(report.to_dict(), indent=2))
    else:
        for finding in report.findings:
            typer.echo(f"{finding.level.upper():7} {finding.render()}")
        if show_suppressed:
            for finding in report.suppressed:
                typer.echo(f"ALLOWED {finding.render()} [allow-list: {finding.allowed_by}]")
        typer.echo(f"scan {pkg_root}: {'CLEAN' if report.ok else 'FINDINGS'} "
                   f"({len(report.errors)} finding(s), {len(report.warnings)} warning(s), "
                   f"{len(report.suppressed)} allow-listed, {report.files_scanned} file(s) "
                   f"scanned, {len(report.skipped_binary)} binary skipped)")
    raise typer.Exit(code=0 if report.ok else 1)


@app.command("verify-install")
def verify_install(
    manifest: Path | None = typer.Option(
        None, "--manifest", help="Package apm.yml (default: $I2F_HOME/apm.yml or this checkout)."),
    workspace: Path | None = typer.Option(
        None, "--workspace", help="Workspace apm install deployed into (default: current directory)."),
    target: list[str] | None = typer.Option(
        None, "--target", help="Harness target to check (copilot, claude, kiro); repeatable. "
                               "Default: targets detected in the workspace."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Check every declared artifact was deployed by apm install (Req 1.8-1.10)."""
    from .packaging import VerifyInstallError, default_package_root
    from .packaging import verify_install as run_verify

    manifest_path = (manifest or default_package_root() / "apm.yml").resolve()
    ws = (workspace or Path.cwd()).resolve()
    try:
        result = run_verify(manifest_path, ws, target or None)
    except VerifyInstallError as exc:
        typer.echo("FAILED: installation could not be verified")
        _err(f"  reason: {exc}")
        raise typer.Exit(code=2) from None
    typer.echo(json.dumps(result.to_dict(), indent=2) if as_json else result.render())
    raise typer.Exit(code=0 if result.success else 1)


def _fmt_s(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}s"


def _fmt_pct(value: float | None) -> str:
    return "-" if value is None else f"{value * 100:.1f}%"


def _fmt_red(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}%"


@eval_app.command("run")
def eval_run(
    model: str | None = typer.Option(
        None, "--model", help="Override the configured model ID (ignored with --replay-dir)."),
    automated: bool = typer.Option(
        False, "--automated",
        help="Scripted approve through the gate for every run, labelled automated."),
    incidents: list[str] | None = typer.Option(
        None, "--incidents", help="Incident IDs to evaluate (repeatable or comma-separated; "
                                  "default: every Seeded_Incident)."),
    replay_dir: Path | None = typer.Option(
        None, "--replay-dir", help="Replay fixture root with one directory per incident (INC-00N)."),
    config: Path | None = _CONFIG_OPT,
    runs_dir: Path | None = _RUNS_OPT,
    agents_dir: Path | None = typer.Option(None, "--agents-dir", help="Agent definitions directory."),
    work_dir: Path | None = typer.Option(
        None, "--work-dir", help="Harness-only work directory for acceptance-test clones."),
    keep_work: bool = typer.Option(False, "--keep-work", help="Keep acceptance-test clones."),
    results_dir: Path | None = typer.Option(
        None, "--results-dir",
        help="Where to write <timestamp>-<model>.json/.md (default: eval/results)."),
    no_report: bool = typer.Option(False, "--no-report", help="Do not write report files."),
    as_json: bool = typer.Option(False, "--json", help="Print the full result as JSON."),
    verbose: bool = typer.Option(False, "--verbose", help="Show headless runner output."),
) -> None:
    """Run the Evaluation_Harness over every Seeded_Incident (Req 12.1-12.9)."""
    from .config import ConfigError
    from .eval import EvalHarness, EvalSettings, write_reports
    from .headless import EXIT_INVALID_INPUT

    ids = [i.strip() for raw in incidents or [] for i in raw.split(",") if i.strip()] or None

    def announce(run_id: str, code: str) -> None:
        _err(f"\nApproval code for {run_id}: {code}")
        _err(f"  i2f approve --run {run_id} --decision <approve|reject|request_changes> "
             "--approver <your-id>" + (f" --runs-dir {runs_dir}" if runs_dir else ""))

    settings = EvalSettings(
        config_path=config, base_dir=_base_dir(config), runs_dir=_runs_dir(runs_dir, config),
        agents_dir=agents_dir, replay_root=replay_dir, incidents=ids, model_id=model,
        automated=automated, work_dir=work_dir, keep_work=keep_work, announce=announce)
    try:
        harness = EvalHarness(settings, out=typer.echo if verbose else None,
                              progress=lambda line: _err(f"[eval] {line}"))
        harness.incidents()  # validate the selection before running anything
    except (ConfigError, FileNotFoundError, ValueError) as exc:
        _err(f"configuration error: {exc}")
        raise typer.Exit(code=EXIT_INVALID_INPUT) from None
    result = harness.run()
    if not no_report:
        out_dir = results_dir or (_base_dir(config) / "eval" / "results")
        json_path, md_path = write_reports(result, out_dir)
        _err(f"[eval] results written: {json_path} and {md_path.name}")

    if as_json:
        typer.echo(json.dumps(result.model_dump(mode="json"), indent=2))
    else:
        agg = result.aggregate
        typer.echo(f"model: {result.model_id} ({result.model_provider})"
                   + (f" - {result.model_label}" if result.model_label else ""))
        typer.echo(f"kit_version: {result.kit_version}   approval_mode: {result.approval_mode}")
        typer.echo("")
        typer.echo(f"{'incident':9} {'result':18} {'category':8} {'commit':6} {'first-fix':9} "
                   f"{'triage':>8} {'mttr':>8} {'mask R/P':>13}")
        for i in result.incidents:
            rc = i.root_cause
            ff = ("pass" if i.first_fix_passed else
                  "fail" if i.first_fix and i.first_fix.ran else "n/a")
            typer.echo(
                f"{i.incident_id:9} {i.status:18} {('yes' if rc and rc.category_match else 'no'):8} "
                f"{('yes' if rc and rc.commit_match else 'no'):6} {ff:9} "
                f"{_fmt_s(i.timings.triage_time_s):>8} {_fmt_s(i.timings.mttr_proxy_s):>8} "
                f"{_fmt_pct(i.masking.recall):>6}/{_fmt_pct(i.masking.precision):<6}")
            if i.status in ("failed", "halted", "invalid_input"):
                typer.echo(f"          cause: {i.message}")
            elif i.first_fix and i.first_fix.ran and not i.first_fix.passed:
                typer.echo(f"          first fix: {i.first_fix.failed_step}: {i.first_fix.reason}")
        typer.echo("")
        typer.echo(f"root-cause accuracy: {_fmt_pct(agg.root_cause_accuracy)}   "
                   f"first-fix accuracy: {_fmt_pct(agg.first_fix_accuracy)}   "
                   f"completed runs: {agg.completed_runs}/{agg.incidents}")
        typer.echo(f"masking: recall {_fmt_pct(agg.masking.recall)}, precision "
                   f"{_fmt_pct(agg.masking.precision)} ({agg.masking.true_positives} TP, "
                   f"{agg.masking.false_positives} FP, {agg.masking.false_negatives} FN)")
        typer.echo(f"mean triage time {_fmt_s(agg.mean_triage_time_s)}, mean MTTR proxy "
                   f"{_fmt_s(agg.mean_mttr_proxy_s)}")
        label = "measured" if result.reductions_are_measured else "NOT measured, illustrative"
        typer.echo(f"reduction vs baseline (source: {result.baseline_source}; {label}): "
                   f"triage {_fmt_red(agg.triage_reduction_pct)}, "
                   f"MTTR {_fmt_red(agg.mttr_reduction_pct)}")
        for caveat in result.caveats:
            typer.echo(f"note: {caveat}")
    failed = any(i.status in ("failed", "halted", "invalid_input") for i in result.incidents)
    raise typer.Exit(code=1 if failed else 0)


@eval_app.command("readme-table")
def eval_readme_table(
    results_dir: Path = typer.Option(
        Path("eval/results"), "--results-dir", help="Directory with result JSON files."),
    readme: Path = typer.Option(Path("README.md"), "--readme", help="README to update."),
    print_only: bool = typer.Option(
        False, "--print", help="Print the table instead of updating the README."),
) -> None:
    """Regenerate the README supported Foundation_Models table from result files (Req 15.2)."""
    from .eval import load_results, render_models_table, update_readme
    from .eval.report import END_MARKER, START_MARKER

    results, warnings = load_results(results_dir)
    for w in warnings:
        _err(f"warning: {w}")
    try:
        link_base = Path(os.path.relpath(results_dir.resolve(), readme.resolve().parent))
    except ValueError:  # different drives on Windows
        link_base = results_dir
    table = render_models_table(results, link_base=link_base.as_posix())
    if print_only:
        typer.echo(table)
        return
    if update_readme(readme, table):
        _err(f"updated the supported-models table in {readme} ({len(results)} result file(s))")
        return
    typer.echo(table)
    _err(f"\n{readme} has no '{START_MARKER}' ... '{END_MARKER}' markers (or does not exist); "
         "the table was printed above. Add both markers on their own lines where the table "
         "belongs and re-run `i2f eval readme-table`.")


if __name__ == "__main__":
    app()
