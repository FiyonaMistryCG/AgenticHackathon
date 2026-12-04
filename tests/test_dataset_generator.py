"""Tests for the Synthetic_Dataset generator (task 12.1).

The generator runs (via the CLI) against a copy of ``dataset/ground_truth`` in a temp
directory and the real ``sample-app/`` working tree, so the shipped dataset is never
touched. Requirements: 13.3, 13.4, 13.5, 13.6.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from incident_to_fix.adapters.mock import (
    DatasetAccessDenied,
    MockDatasetFS,
    MockDeadLetterAdapter,
    MockSourceControlAdapter,
    MockTelemetryAdapter,
)
from incident_to_fix.cli import app
from incident_to_fix.config import parse_config
from incident_to_fix.dataset import ALL_CATEGORIES, SyntheticValues, is_fictional
from incident_to_fix.dataset.repo import noise_edit
from incident_to_fix.dataset.telemetry import parse_ts
from incident_to_fix.masking import build_masker
from incident_to_fix.models import InvestigationScope
from incident_to_fix.run.intake import parse_incident

ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = ROOT / "dataset" / "ground_truth"
SAMPLE_APP = ROOT / "sample-app"
INCIDENTS = json.loads((GROUND_TRUTH / "manifest.json").read_text("utf-8"))["incidents"]

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _generate(dataset: Path, seed: int = 2026) -> None:
    res = CliRunner().invoke(app, ["dataset", "generate", "--seed", str(seed),
                                   "--dataset-root", str(dataset), "--sample-app", str(SAMPLE_APP)])
    assert res.exit_code == 0, res.output


def _snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Path:
    dataset = tmp_path_factory.mktemp("gen") / "dataset"
    shutil.copytree(GROUND_TRUTH, dataset / "ground_truth")
    for truth in (dataset / "ground_truth").glob("INC-*/truth.json"):  # start from the unfilled state
        truth.write_bytes(re.sub(rb'("commit_id"\s*:\s*)"[0-9a-f]+"', rb"\1null", truth.read_bytes()))
    _generate(dataset)
    return dataset


def _truth(dataset: Path, iid: str) -> dict:
    return json.loads((dataset / "ground_truth" / iid / "truth.json").read_text("utf-8"))


def _scenario(iid: str) -> dict:
    return json.loads((GROUND_TRUTH / iid / "scenario.json").read_text("utf-8"))


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def _scope(iid: str, services: list[str] | None = None) -> InvestigationScope:
    tl = _scenario(iid)["timeline"]
    alert = parse_ts(tl["alert_at"])
    return InvestigationScope(run_id="run_test", window_start=alert - timedelta(hours=2), window_end=alert,
                              services=services or [], queues=[], correlation_ids=[])


# --------------------------------------------------------------------------- determinism / layout


def test_same_seed_regenerates_byte_identical_output(generated: Path, tmp_path: Path) -> None:
    before = _snapshot(generated)
    _generate(generated)
    assert _snapshot(generated) == before


def test_layout_and_ground_truth_preserved(generated: Path) -> None:
    for name in ("repo.bundle", "baseline.json", "dataset.json", "labels/sensitive.jsonl"):
        assert (generated / name).is_file(), name
    for iid in INCIDENTS:
        d = generated / "incidents" / iid
        fmt = _scenario(iid)["incident"]["source_format"]
        assert (d / ("incident.json" if fmt == "alert_json" else "ticket.md")).is_file()
        for f in ("logs.jsonl", "traces.jsonl", "dlq.jsonl"):
            assert (d / f).is_file()
        # Only culprit.commit_id changed in the hand-written ground truth.
        original = (GROUND_TRUTH / iid / "truth.json").read_text("utf-8")
        filled = (generated / "ground_truth" / iid / "truth.json").read_text("utf-8")
        strip = lambda s: re.sub(r'"commit_id"\s*:\s*(null|"[0-9a-f]*")', '"commit_id": X', s)  # noqa: E731
        assert strip(original) == strip(filled)
        assert re.fullmatch(r"[0-9a-f]{40}", _truth(generated, iid)["culprit"]["commit_id"])
    meta = json.loads((generated / "dataset.json").read_text("utf-8"))
    assert meta["seed"] == 2026 and not any(k.startswith("ground_truth") for k in meta["files"])


def test_incident_inputs_parse(generated: Path) -> None:
    for iid in INCIDENTS:
        d = generated / "incidents" / iid
        path = next(p for p in (d / "incident.json", d / "ticket.md") if p.is_file())
        inc = parse_incident(path.read_text("utf-8"))
        sc = _scenario(iid)
        assert inc.incident_id == iid and inc.service == sc["incident"]["service"]
        assert inc.source_format == sc["incident"]["source_format"]
        assert inc.timestamp == parse_ts(sc["timeline"]["alert_at"])


# --------------------------------------------------------------------------- adapters


def test_mock_adapters_read_generated_telemetry(generated: Path) -> None:
    cfg = parse_config({"dataset": {"root": str(generated)}})
    for iid in INCIDENTS:
        sc = _scenario(iid)
        scope = _scope(iid)
        tel = MockTelemetryAdapter(cfg, incident=iid)
        logs, spans = tel.query_logs(scope), tel.query_traces(scope)
        assert len(logs) == len(_jsonl(generated / "incidents" / iid / "logs.jsonl"))
        assert any(s.status == "ERROR" for s in spans)
        # Error logs carry trace context that resolves to an exported span.
        span_keys = {(s.trace_id, s.span_id) for s in spans}
        errors = [e for e in logs if e.level == "Error"]
        assert errors and all((e.trace_id, e.span_id) in span_keys for e in errors)
        dlq = MockDeadLetterAdapter(cfg, incident=iid).peek_dead_letters(scope)
        if sc["symptoms"]["dlq"] is None:
            assert dlq == []
        else:
            assert len(dlq) == sc["traffic"]["failing_requests"]
            trace_ids = {s.trace_id for s in spans}
            assert all(m.application_properties["traceparent"].split("-")[1] in trace_ids for m in dlq)
            assert {m.dead_letter_reason for m in dlq} == {sc["symptoms"]["dlq"]["dead_letter_reason"]}


def test_repo_bundle_history_matches_ground_truth(generated: Path, tmp_path: Path) -> None:
    cfg = parse_config({"dataset": {"root": str(generated)}})
    scm = MockSourceControlAdapter(cfg, work_dir=str(tmp_path / "clone"))
    try:
        for iid in INCIDENTS:
            truth = _truth(generated, iid)
            sha = truth["culprit"]["commit_id"]
            alert = parse_ts(_scenario(iid)["timeline"]["alert_at"])
            commits = scm.list_commits([], alert - timedelta(days=7), alert)
            culprit = next(c for c in commits if c.commit_id == sha)
            assert culprit.author_alias == truth["culprit"]["author_alias"]
            assert culprit.changed_files == sorted(truth["culprit"]["changed_files"])
            assert len(commits) >= 3  # culprit plus unrelated noise in the look-back window
            # The reference fix applies cleanly on the incident base (culprit) commit.
            repo = tmp_path / "clone"
            subprocess.run(["git", "-c", "core.autocrlf=false", "checkout", "-q", "--detach", sha],
                           cwd=repo, check=True)
            patch = (GROUND_TRUTH / iid / "reference.patch").read_bytes()
            subprocess.run(["git", "apply", "--check", "-"], cwd=repo, input=patch, check=True)
    finally:
        scm.close()


def test_ground_truth_stays_hidden_from_adapters(generated: Path) -> None:
    with pytest.raises(DatasetAccessDenied):
        MockDatasetFS(generated).read_text("ground_truth/INC-001/truth.json")


# --------------------------------------------------------------------------- sensitive data


def test_labels_cover_every_category_and_are_detected_exactly(generated: Path) -> None:
    labels = _jsonl(generated / "labels" / "sensitive.jsonl")
    assert {lab["category"] for lab in labels} == set(ALL_CATEGORIES)
    records: dict[tuple[str, str], str] = {}
    for iid in INCIDENTS:
        d = generated / "incidents" / iid
        records |= {(f"incidents/{iid}/logs.jsonl", r["id"]): r["message"] for r in _jsonl(d / "logs.jsonl")}
        records |= {(f"incidents/{iid}/dlq.jsonl", r["message_id"]): r["body"] for r in _jsonl(d / "dlq.jsonl")}
    masker = build_masker()
    for lab in labels:
        text = records[(lab["file"], lab["record_id"])]
        assert text[lab["start"]:lab["end"]] == lab["value"]
        assert is_fictional(lab["category"], lab["value"]), lab["category"]
        found = {(s.start, s.end, s.category) for s in masker.scan(text)}
        assert (lab["start"], lab["end"], lab["category"]) in found, lab


def test_synthetic_values_are_fictional_and_real_looking_values_are_not() -> None:
    values = SyntheticValues(random.Random(7))
    for cat in ALL_CATEGORIES:
        for _ in range(25):
            assert is_fictional(cat, values.make(cat)), cat
    assert not is_fictional("IP_ADDRESS", "8.8.8.8")
    assert not is_fictional("EMAIL", "jane.doe@gmail.com")
    assert not is_fictional("PHONE", "+1 202-555-1234")
    assert not is_fictional("NATIONAL_ID", "123-45-6789")
    assert not is_fictional("CONNECTION_STRING", "Endpoint=sb://prod.servicebus.windows.net/;SharedAccessKey=x")


# --------------------------------------------------------------------------- rca-triage alignment


def test_reference_example_ids_resolve(generated: Path) -> None:
    inc2 = generated / "incidents" / "INC-002"
    logs = {r["id"]: r for r in _jsonl(inc2 / "logs.jsonl")}
    assert logs["log-0007"]["level"] == "Error"
    assert logs["log-0011"]["message"].startswith("MessagePump")
    assert "msg-0042" in {m["message_id"] for m in _jsonl(inc2 / "dlq.jsonl")}
    spans2 = {(s["trace_id"], s["span_id"]) for s in _jsonl(inc2 / "traces.jsonl")}
    assert ("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7") in spans2
    inc3 = generated / "incidents" / "INC-003"
    assert {r["id"]: r for r in _jsonl(inc3 / "logs.jsonl")}["log-0103"]["level"] == "Error"
    assert "a1b2c3d4e5f60718" in {s["span_id"] for s in _jsonl(inc3 / "traces.jsonl")}


# --------------------------------------------------------------------------- noise edits


def test_noise_edits_are_behaviour_neutral() -> None:
    cs = noise_edit("src/A.cs", "namespace A;\r\npublic class B {}\r\n", "docs: explain")
    assert cs == "namespace A;\npublic class B {}\n// docs: explain\n"
    settings = '{\n  "Logging": {\n    "LogLevel": {\n      "Default": "Information"\n    }\n  }\n}\n'
    edited = noise_edit("appsettings.json", settings, "chore: log level")
    assert json.loads(edited)["Logging"]["LogLevel"] == {
        "System.Net.Http.HttpClient": "Warning", "Default": "Information"}
    with pytest.raises(ValueError):
        noise_edit("x.json", "{}", "s")
