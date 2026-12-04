"""Evaluation_Harness (tasks 19.1, 19.2): metrics, acceptance runs, reports, CLI.

Requirements 12.1-12.9, 15.2. Unit tests use small hand-built fixtures with
hand-computed expected values; one integration test runs ``i2f eval run`` end to end.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from incident_to_fix import cli
from incident_to_fix.eval.acceptance import AcceptanceRunner
from incident_to_fix.eval.dataset import load_baseline, load_labels, scan_detections
from incident_to_fix.eval.harness import EvalHarness, EvalSettings
from incident_to_fix.eval.metrics import (
    SpanKey,
    aggregate,
    compare_baseline,
    match_commit,
    match_root_cause,
    reduction_pct,
    score_masking,
    timings_from_audit,
    top_commit,
)
from incident_to_fix.eval.report import (
    END_MARKER,
    START_MARKER,
    load_results,
    render_markdown,
    render_models_table,
    update_readme,
    write_reports,
)
from incident_to_fix.eval.results import (
    AcceptanceResult,
    BaselineComparison,
    EvalResult,
    IncidentEval,
    MaskingScore,
    RunTimings,
)
from incident_to_fix.masking import build_masker
from incident_to_fix.models import AuditEntry, AuditKind, CommandResult

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "replay"
T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
H = "0" * 64


def entry(seq: int, at_s: float, kind: AuditKind, **payload) -> AuditEntry:
    return AuditEntry(seq=seq, ts=T0 + timedelta(seconds=at_s), run_id="run_x", kind=kind,
                      actor="test", payload=payload, prev_hash=H, entry_hash=H)


# --------------------------------------------------------------------------- timings


def published_trail() -> list[AuditEntry]:
    return [
        entry(0, 0, AuditKind.RUN_STARTED),
        entry(1, 12, AuditKind.TOOL_CALL, tool="submit_rca", result="ok"),  # server echo
        entry(2, 12, AuditKind.TOOL_CALL, tool="submit_rca", attempt=1, result="accepted"),
        entry(3, 30, AuditKind.FIX_TEST, phase="repro_without_fix", succeeded=False),
        entry(4, 50, AuditKind.FIX_TEST, phase="tests_with_fix", succeeded=False),
        entry(5, 80, AuditKind.FIX_TEST, phase="tests_with_fix", succeeded=True),
        entry(6, 85, AuditKind.APPROVAL_REQUESTED),
        entry(7, 385, AuditKind.APPROVAL_DECISION, decision="approve"),  # 300 s human wait
        entry(8, 390, AuditKind.EXTERNAL_WRITE, action="create_branch", result="ok"),
        entry(9, 392, AuditKind.EXTERNAL_WRITE, action="open_draft_pr", result="ok"),
        entry(10, 393, AuditKind.RUN_CLOSED, outcome="published"),
    ]


def test_timings_follow_the_design_formulas():
    t = timings_from_audit(published_trail())
    assert t.time_to_rca_s == 12
    assert t.triage_time_s == 85            # run_started -> approval_requested (Req 12.2)
    assert t.mttr_proxy_s == 80             # first verified tests_with_fix (Req 12.3)
    assert t.approval_wait_s == 300
    assert t.time_to_draft_pr_s == 92       # 392 s minus the 300 s approval wait
    assert t.total_run_s == 393


def test_mttr_excludes_approval_wait_of_a_request_changes_cycle():
    trail = [
        entry(0, 0, AuditKind.RUN_STARTED),
        entry(1, 10, AuditKind.APPROVAL_REQUESTED),
        entry(2, 110, AuditKind.APPROVAL_DECISION, decision="request_changes"),  # 100 s
        entry(3, 150, AuditKind.FIX_TEST, phase="tests_with_fix", succeeded=True),
        entry(4, 160, AuditKind.APPROVAL_REQUESTED),
        entry(5, 200, AuditKind.APPROVAL_DECISION, decision="approve"),          # 40 s
        entry(6, 210, AuditKind.EXTERNAL_WRITE, action="open_draft_pr", result="ok"),
    ]
    t = timings_from_audit(list(reversed(trail)))  # order comes from seq, not list order
    assert t.triage_time_s == 10
    assert t.mttr_proxy_s == 50     # 150 - 100
    assert t.time_to_draft_pr_s == 70  # 210 - 100 - 40
    assert t.approval_wait_s == 140


def test_timings_without_fix_or_start():
    manual = [entry(0, 0, AuditKind.RUN_STARTED),
              entry(1, 4, AuditKind.RCA_VALIDATION_FAILED),
              entry(2, 5, AuditKind.APPROVAL_REQUESTED)]
    t = timings_from_audit(manual)
    assert (t.time_to_rca_s, t.triage_time_s, t.mttr_proxy_s, t.time_to_draft_pr_s) == (4, 5, None, None)
    assert t.approval_wait_s == 0  # left at the gate: waits until the last entry
    assert timings_from_audit([]) == RunTimings()


# --------------------------------------------------------------------------- root cause


TRUTH = {"failure_category": "message_contract_mismatch",
         "culprit": {"commit_id": "0058e06394bc253b744902f11fd3ea9eb363aa66"}}


@pytest.mark.parametrize(("pred", "ok"), [
    ("0058e06394bc253b744902f11fd3ea9eb363aa66", True),
    ("0058E06", True),          # abbreviated, case-insensitive
    ("0058e0", False),          # shorter than 7
    ("0058e07", False),
    (None, False),
])
def test_match_commit(pred, ok):
    assert match_commit(pred, TRUTH["culprit"]["commit_id"]) is ok


def test_root_cause_needs_category_and_top_ranked_commit():
    rca = {"failure_category": "message_contract_mismatch", "suspected_commits": [
        {"commit_id": "aaaaaaa", "rank": 2}, {"commit_id": "0058e06", "rank": 1}]}
    assert top_commit(rca) == "0058e06"
    m = match_root_cause(rca, TRUTH)
    assert m.category_match and m.commit_match and m.correct

    wrong_cat = match_root_cause({**rca, "failure_category": "code_defect"}, TRUTH)
    assert not wrong_cat.correct and wrong_cat.commit_match
    swapped = {**rca, "suspected_commits": [{"commit_id": "0058e06", "rank": 2},
                                            {"commit_id": "aaaaaaa", "rank": 1}]}
    assert not match_root_cause(swapped, TRUTH).correct
    none = match_root_cause(None, TRUTH)
    assert not none.correct and none.predicted_category is None


# --------------------------------------------------------------------------- masking


def key(start, end, cat, rec="log-1", inc="INC-001"):
    return SpanKey(inc, f"incidents/{inc}/logs.jsonl", rec, "message", start, end, cat)


def test_masking_scores_are_exact_span_and_category():
    labels = [key(0, 5, "EMAIL"), key(10, 15, "PHONE"), key(20, 25, "PERSON_NAME")]
    detected = [key(0, 5, "EMAIL"),          # TP
                key(10, 15, "PERSON_NAME"),  # right span, wrong category: FP + FN
                key(20, 24, "PERSON_NAME"),  # partial span: FP + FN
                key(30, 40, "IP_ADDRESS")]   # FP
    s = score_masking(labels, detected)
    assert (s.labelled, s.detected, s.true_positives) == (3, 4, 1)
    assert (s.false_positives, s.false_negatives) == (3, 2)
    assert s.recall == pytest.approx(1 / 3) and s.precision == pytest.approx(1 / 4)
    assert s.per_category["EMAIL"].recall == 1.0 and s.per_category["EMAIL"].precision == 1.0
    assert s.per_category["PHONE"].recall == 0.0 and s.per_category["PHONE"].precision is None
    assert s.per_category["PERSON_NAME"].precision == 0.0
    empty = score_masking([], [])
    assert empty.recall is None and empty.precision is None


def test_scan_detections_against_labels_on_a_tiny_dataset(tmp_path):
    root = tmp_path / "dataset"
    (root / "incidents" / "INC-009").mkdir(parents=True)
    (root / "labels").mkdir()
    message = "order failed for jane.doe@example.com trace 4bf92f3577b34da6a3ce929d0e0e4736"
    (root / "incidents" / "INC-009" / "logs.jsonl").write_text(
        json.dumps({"id": "log-1", "message": message}) + "\n"
        + json.dumps({"id": "log-2", "message": "all good"}) + "\n", encoding="utf-8")
    start = message.index("jane")
    (root / "labels" / "sensitive.jsonl").write_text(json.dumps({
        "label_id": "SD-1", "incident_id": "INC-009", "file": "incidents/INC-009/logs.jsonl",
        "record_id": "log-1", "field": "message", "start": start,
        "end": start + len("jane.doe@example.com"), "category": "EMAIL",
        "value": "jane.doe@example.com"}) + "\n", encoding="utf-8")
    labels = load_labels(root)
    detections = scan_detections(build_masker(None), root, ["INC-009"], labels)
    s = score_masking(labels, detections)
    assert s.true_positives == 1 and s.recall == 1.0 and s.precision == 1.0  # trace id protected


# --------------------------------------------------------------------------- baseline / aggregate


def test_reduction_and_baseline_comparison():
    assert reduction_pct(1000, 250) == 75.0
    assert reduction_pct(100, 150) == -50.0
    assert reduction_pct(None, 1) is None and reduction_pct(0, 1) is None
    cmp = compare_baseline(RunTimings(triage_time_s=60, mttr_proxy_s=None),
                           {"triage_time_s": 2400, "time_to_fix_s": 8000}, "synthetic")
    assert cmp.source == "synthetic"
    assert cmp.triage_reduction_pct == 97.5 and cmp.mttr_reduction_pct is None
    assert compare_baseline(RunTimings(), None, "synthetic") is None


def test_shipped_baseline_is_labelled_synthetic():
    b = load_baseline(REPO / "dataset")
    assert b.source == "synthetic" and not b.measured
    assert set(b.incidents) >= {"INC-001", "INC-005"}


def _inc(iid, *, status="published", rc=False, ff=False, triage=None, mttr=None,
         b_triage=None, b_fix=None, tp=0, labelled=0, detected=0):
    return IncidentEval(
        incident_id=iid, status=status, exit_code=0, root_cause_correct=rc, first_fix_passed=ff,
        timings=RunTimings(triage_time_s=triage, mttr_proxy_s=mttr),
        masking=MaskingScore(labelled=labelled, detected=detected, true_positives=tp),
        baseline=BaselineComparison(source="synthetic", baseline_triage_time_s=b_triage,
                                    baseline_time_to_fix_s=b_fix))


def test_aggregate_uses_every_incident_as_the_denominator():
    incidents = [
        _inc("A", rc=True, ff=True, triage=100, mttr=200, b_triage=1000, b_fix=2000,
             tp=4, labelled=5, detected=4),
        _inc("B", status="nothing_to_publish", rc=True, triage=50, b_triage=1000, b_fix=3000,
             tp=1, labelled=1, detected=2),
        _inc("C", status="failed"),
        _inc("D", rc=False, ff=True, triage=150, mttr=400, b_triage=2000, b_fix=2000),
    ]
    a = aggregate(incidents)
    assert a.incidents == 4 and a.completed_runs == 3
    assert a.root_cause_accuracy == 0.5 and a.first_fix_accuracy == 0.5
    assert a.mean_triage_time_s == 100 and a.mean_mttr_proxy_s == 300
    assert a.masking.recall == pytest.approx(5 / 6) and a.masking.precision == pytest.approx(5 / 6)
    # sum-based over incidents with both values: (4000 - 300) / 4000, (4000 - 600) / 4000
    assert a.triage_reduction_pct == pytest.approx(92.5)
    assert a.mttr_reduction_pct == pytest.approx(85.0)


# --------------------------------------------------------------------------- acceptance runner


class FakeRunner:
    def __init__(self, fail: str | None = None, log: str = "") -> None:
        self.calls: list[tuple[list[str], Path]] = []
        self.fail = fail
        self.log = log

    def run(self, args: Sequence[str], *, cwd: Path, timeout_s: float,
            env: Mapping[str, str] | None = None) -> CommandResult:
        argv = [str(a) for a in args]
        self.calls.append((argv, Path(cwd)))
        verb = argv[1]
        if verb == "clone":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        stdout = self.log if verb == "log" else ""
        code = 1 if self.fail == verb else 0
        return CommandResult(command=" ".join(argv), exit_code=code, stdout=stdout)


def _truth_tree(tmp_path: Path) -> Path:
    truth = tmp_path / "gt" / "INC-002"
    (truth / "acceptance-tests" / "Shared.Tests").mkdir(parents=True)
    (truth / "acceptance-tests" / "Shared.Tests" / "Inc002AcceptanceTests.cs").write_text(
        "// hidden", encoding="utf-8")
    return truth


ACC = {"dir": "acceptance-tests", "target_dir": "tests",
       "files": ["Shared.Tests/Inc002AcceptanceTests.cs"],
       "filter": "FullyQualifiedName~Inc002AcceptanceTests"}
LOG = ("c" * 40 + f" {int((T0 + timedelta(hours=1)).timestamp())}\n"   # after the incident
       + "b" * 40 + f" {int(T0.timestamp())}\n"                          # at the incident
       + "a" * 40 + f" {int((T0 - timedelta(days=1)).timestamp())}\n")


def test_acceptance_runner_steps_and_harness_only_copy(tmp_path):
    fake = FakeRunner(log=LOG)
    work_root = tmp_path / "work"
    runner = AcceptanceRunner(tmp_path / "repo.bundle", work_root, runner=fake,
                              restore_source=None, keep=True)
    res = runner.run("INC-002-run_x", T0, "diff --git a/x b/x\n", _truth_tree(tmp_path), ACC)
    assert res.ran and res.passed and res.base_commit == "b" * 40
    verbs = [argv[1] for argv, _ in fake.calls]
    assert verbs == ["clone", "log", "checkout", "apply", "restore", "build", "test"]
    assert all(work_root in [cwd, *cwd.parents] for _, cwd in fake.calls)
    test_argv = fake.calls[-1][0]
    assert test_argv[-2:] == ["--filter", ACC["filter"]] and "--no-build" in test_argv
    copied = work_root / "INC-002-run_x" / "repo" / "tests" / "Shared.Tests" / "Inc002AcceptanceTests.cs"
    assert copied.read_text(encoding="utf-8") == "// hidden"


@pytest.mark.parametrize(("fail", "step"), [("apply", "apply_fix"), ("build", "build"),
                                             ("test", "acceptance_tests")])
def test_acceptance_runner_reports_the_failing_step(tmp_path, fail, step):
    runner = AcceptanceRunner(tmp_path / "b", tmp_path / "work", runner=FakeRunner(fail, LOG),
                              restore_source=None)
    res = runner.run("k", T0, "diff\n", _truth_tree(tmp_path), ACC)
    assert res.ran and not res.passed and res.failed_step == step
    assert not (tmp_path / "work" / "k").exists()  # cleaned up


def test_acceptance_runner_rejects_unsafe_inputs(tmp_path):
    runner = AcceptanceRunner(tmp_path / "b", tmp_path / "work", runner=FakeRunner(log=LOG),
                              restore_source=None)
    truth = _truth_tree(tmp_path)
    assert runner.run("k", T0, "", truth, ACC).reason == "no Draft_Fix patch"
    bad = {**ACC, "files": ["../../secrets.cs"]}
    assert not runner.run("k", T0, "d\n", truth, bad).ran
    assert not runner.run("k", T0, "d\n", truth, {**ACC, "filter": "x; rm -rf"}).ran
    with pytest.raises(ValueError):
        runner.run("../k", T0, "d\n", truth, ACC)


def test_base_commit_is_newest_at_or_before_the_incident():
    assert AcceptanceRunner.base_commit_from_log(LOG, T0) == "b" * 40
    assert AcceptanceRunner.base_commit_from_log(LOG, T0 - timedelta(days=2)) is None


# --------------------------------------------------------------------------- harness / CLI


def test_harness_work_dir_is_outside_the_runs_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO)
    h = EvalHarness(EvalSettings(runs_dir=tmp_path / "runs"))
    assert h.runs_dir not in [h.work_dir, *h.work_dir.parents]
    assert [s.incident_id for s in h.incidents()] == [f"INC-00{i}" for i in range(1, 6)]


def test_eval_run_rejects_unknown_incidents(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO)
    res = CliRunner().invoke(cli.app, ["eval", "run", "--automated", "--incidents", "INC-999",
                                       "--runs-dir", str(tmp_path / "runs")])
    assert res.exit_code == 2 and "unknown incident" in res.output


def test_failed_first_fix_counts_as_a_miss():
    inc = _inc("A", ff=False)
    inc.first_fix = AcceptanceResult(ran=True, passed=False, failed_step="acceptance_tests")
    assert aggregate([inc]).first_fix_accuracy == 0.0


requires_dataset = pytest.mark.skipif(
    not (REPO / "dataset" / "repo.bundle").is_file(), reason="dataset not generated")
requires_dotnet = pytest.mark.skipif(shutil.which("dotnet") is None, reason="dotnet not on PATH")


@pytest.mark.integration
@pytest.mark.requires_dotnet
@requires_dataset
@requires_dotnet
def test_eval_run_end_to_end(tmp_path, monkeypatch):
    """One fix incident and the manual-investigation incident through ``i2f eval run``."""
    monkeypatch.chdir(REPO)
    res = CliRunner().invoke(cli.app, [
        "eval", "run", "--automated", "--incidents", "INC-002,INC-003", "--json",
        "--replay-dir", str(FIXTURES), "--runs-dir", str(tmp_path / "runs"),
        "--work-dir", str(tmp_path / "work"), "--results-dir", str(tmp_path / "results"),
    ])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout[res.stdout.index("{"):])
    written = sorted(p.suffix for p in (tmp_path / "results").iterdir())
    assert written == [".json", ".md"]
    md = next((tmp_path / "results").glob("*.md")).read_text(encoding="utf-8")
    assert "Baseline is not measured" in md and "scripted demo fixtures" in md
    assert doc["approval_mode"] == "automated" and doc["kit_version"]
    assert doc["baseline_source"] == "synthetic" and doc["reductions_are_measured"] is False
    assert any("not measured" in c for c in doc["caveats"])
    by_id = {i["incident_id"]: i for i in doc["incidents"]}
    inc2, inc3 = by_id["INC-002"], by_id["INC-003"]

    assert inc2["status"] == "published" and inc2["audit_intact"]
    assert inc2["root_cause_correct"] and inc2["first_fix_passed"]
    assert inc2["first_fix"]["steps"][-1]["step"] == "acceptance_tests"
    t = inc2["timings"]
    assert 0 < t["time_to_rca_s"] <= t["mttr_proxy_s"] <= t["triage_time_s"]
    assert t["time_to_draft_pr_s"] >= t["triage_time_s"]

    assert inc3["status"] == "nothing_to_publish" and inc3["recommendation"] == "manual_investigation"
    assert inc3["timings"]["mttr_proxy_s"] is None and not inc3["first_fix_passed"]
    assert inc3["first_fix"]["ran"] is False

    agg = doc["aggregate"]
    assert agg["incidents"] == 2 and agg["first_fix_accuracy"] == 0.5
    assert agg["masking"]["labelled"] == 46 and agg["masking"]["recall"] is not None
    assert not (tmp_path / "work").exists() or not any((tmp_path / "work").iterdir())


# --------------------------------------------------------------------------- reports (19.2)


def _result(*, model_id="scripted-demo-v1", provider="replay", label="scripted demo fixture",
            source="synthetic", started=T0) -> EvalResult:
    incs = [_inc("INC-001", rc=True, ff=True, triage=100, mttr=200, b_triage=1000, b_fix=2000,
                 tp=4, labelled=5, detected=4),
            _inc("INC-003", status="nothing_to_publish", rc=True, triage=50, b_triage=1000)]
    return EvalResult(
        started_at=started, finished_at=started + timedelta(minutes=3), kit_version="0.1.0",
        model_id=model_id, model_provider=provider, model_label=label,
        approval_mode="automated", baseline_source=source, baseline_note="placeholder",
        reductions_are_measured=source == "manual", caveats=["c1"], incidents=incs,
        aggregate=aggregate(incs))


def test_write_reports_names_and_content(tmp_path):
    r = _result()
    j, m = write_reports(r, tmp_path)
    assert j.name == "20260115T100000Z-scripted-demo-v1.json" and m.suffix == ".md"
    doc = json.loads(j.read_text(encoding="utf-8"))
    for k in ("model_id", "kit_version", "approval_mode", "baseline_source", "aggregate"):
        assert k in doc
    assert len(doc["incidents"]) == 2
    md = m.read_text(encoding="utf-8")
    assert "Baseline is not measured" in md and "illustrative, not measured" in md
    assert "scripted demo fixtures" in md and "| INC-003 |" in md and "automated" in md
    j2, _ = write_reports(r, tmp_path)  # never overwrites
    assert j2.name.endswith("-2.json")


def test_markdown_for_manual_baseline_and_live_model_has_no_disclaimers():
    md = render_markdown(_result(model_id="gpt-4o", provider="azure_openai", label=None,
                                 source="manual"))
    assert "Baseline is not measured" not in md and "scripted demo" not in md
    assert "`gpt-4o` (azure_openai)" in md


def test_models_table_latest_per_model_and_honest_labels(tmp_path):
    write_reports(_result(started=T0 - timedelta(days=1)), tmp_path)
    write_reports(_result(), tmp_path)
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    results, warnings = load_results(tmp_path)
    assert len(results) == 2 and warnings == ["skipped broken.json: ValidationError"]
    table = render_models_table(results)
    rows = [line for line in table.splitlines() if line.startswith("| replay")]
    assert len(rows) == 1 and "2026-01-15" in rows[0]
    assert "replay (scripted demo fixtures" in rows[0] and "(illustrative)" in rows[0]
    assert "not yet benchmarked" in table and "not a model benchmark" in table
    live = render_models_table([*results, *load_results(_live_dir(tmp_path))[0]])
    assert "not yet benchmarked" not in live and "`gpt-4o` (azure_openai)" in live
    assert "No Evaluation_Harness results" in render_models_table([])


def _live_dir(tmp_path: Path) -> Path:
    d = tmp_path / "live"
    write_reports(_result(model_id="gpt-4o", provider="azure_openai", label=None), d)
    return d


def test_update_readme_between_markers(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_bytes(f"# Kit\r\n\r\n{START_MARKER}\r\nold\r\n{END_MARKER}\r\ntail\r\n".encode())
    assert update_readme(readme, "| a |\n|---|")
    text = readme.read_bytes().decode()
    assert text == f"# Kit\r\n\r\n{START_MARKER}\r\n| a |\r\n|---|\r\n{END_MARKER}\r\ntail\r\n"
    plain = tmp_path / "plain.md"
    plain.write_text("# no markers\n", encoding="utf-8")
    assert not update_readme(plain, "x") and plain.read_text(encoding="utf-8") == "# no markers\n"
    assert not update_readme(tmp_path / "missing.md", "x")


def test_readme_table_cli(tmp_path):
    results = tmp_path / "eval" / "results"
    write_reports(_result(), results)
    readme = tmp_path / "README.md"
    readme.write_text("# Kit\n", encoding="utf-8")
    args = ["eval", "readme-table", "--results-dir", str(results), "--readme", str(readme)]
    res = CliRunner().invoke(cli.app, args)
    assert res.exit_code == 0 and "| replay (scripted" in res.output and "markers" in res.output
    assert readme.read_text(encoding="utf-8") == "# Kit\n"
    readme.write_text(f"# Kit\n{START_MARKER}\n{END_MARKER}\n", encoding="utf-8")
    res = CliRunner().invoke(cli.app, args)
    assert res.exit_code == 0, res.output
    text = readme.read_text(encoding="utf-8")
    assert "| replay (scripted" in text and "(eval/results/20260115T100000Z" in text


def test_reports_strip_local_paths(tmp_path, monkeypatch):
    """Published results must not reveal user names or organisation folders (rule 6.2)."""
    from pathlib import Path

    from incident_to_fix.eval.report import sanitize_text

    ws = tmp_path / ("One" + "Drive - Example Org") / "kit"  # built at runtime: keeps the repo scan clean
    ws.mkdir(parents=True)
    home = tmp_path / "home-dir"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    fwd = str(ws).replace("\\", "/").replace(" ", "%20")
    text = (
        f'git clone "{ws}\\dataset\\repo.bundle"\n'
        f"draft PR opened: file:///{fwd}/runs/x/pr/description.md\n"
        f"restore --source {home}\\.nuget\\packages\n"
        "C:\\Users\\someone\\elsewhere /home/someone/x\n"
    )
    out = sanitize_text(text, workspace=ws)
    assert str(ws) not in out and "Example Org" not in out and str(home) not in out
    assert "someone" not in out
    assert "<workspace>" in out and "~" in out and "<user-home>" in out
