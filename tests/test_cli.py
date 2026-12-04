"""Unit tests for the ``i2f`` CLI (task 14.2). Requirements 2.2, 10.3, 11.3, 11.7, 16.7-16.9."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from incident_to_fix import cli
from test_mcp_server import INCIDENT, make_service

runner = CliRunner()


def invoke(*args: str):
    return runner.invoke(cli.app, list(args))


@pytest.fixture
def replay_config(tmp_path) -> Path:
    (tmp_path / "dataset").mkdir()
    (tmp_path / "replay").mkdir()
    cfg = tmp_path / "i2f.config.yaml"
    cfg.write_text(
        "model: {provider: replay, model_id: replay-test}\n"
        f"dataset: {{root: '{(tmp_path / 'dataset').as_posix()}'}}\n"
        "masking: {custom_rules: null}\n",
        encoding="utf-8",
    )
    return cfg


def test_run_rejects_incident_missing_required_fields(tmp_path, replay_config):
    incident = tmp_path / "bad.json"
    incident.write_text(json.dumps({"incident_id": "INC-9"}), encoding="utf-8")
    res = invoke("run", "--incident", str(incident), "--config", str(replay_config),
                 "--replay-dir", str(tmp_path / "replay"), "--runs-dir", str(tmp_path / "runs"))
    assert res.exit_code == 2, res.output
    for missing in ("timestamp", "service", "description"):
        assert missing in res.output


def test_run_reports_cause_and_classification_on_failure(tmp_path, replay_config):
    incident = tmp_path / "incident.json"
    incident.write_text(json.dumps(INCIDENT), encoding="utf-8")
    runs = tmp_path / "runs"
    res = invoke("run", "--incident", str(incident), "--config", str(replay_config),
                 "--replay-dir", str(tmp_path / "replay"), "--runs-dir", str(runs),
                 "--max-steps", "2")
    # an empty replay directory has no recorded responses: a Kit defect, not an outage
    assert res.exit_code == 1, res.output
    assert "cause:" in res.output and "ReplayMiss" in res.output
    assert "classification: kit_defect" in res.output
    run_id = next(line.split(": ", 1)[1] for line in res.output.splitlines()
                  if line.startswith("run_id: "))
    lines = (runs / run_id / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    kinds = [json.loads(line)["kind"] for line in lines]
    assert "run_started" in kinds and kinds[-1] == "run_failed"
    assert kinds.count("specialist_failed") == 3


def test_run_with_unreadable_incident_file_exits_2(tmp_path):
    res = invoke("run", "--incident", str(tmp_path / "missing.json"))
    assert res.exit_code == 2


def test_audit_verify_and_export(tmp_path):
    svc = make_service(tmp_path)
    run_id = svc.call("i2f-orchestrator", "start_run", {"incident": INCIDENT}).run_id
    runs = str(tmp_path / "runs")

    res = invoke("audit", "verify", "--run", run_id, "--runs-dir", runs)
    assert res.exit_code == 0, res.output
    assert "chain intact" in res.output

    out = tmp_path / "export" / "audit.jsonl"
    res = invoke("audit", "export", "--run", run_id, "--out", str(out), "--runs-dir", runs)
    assert res.exit_code == 0, res.output
    exported = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert [e["seq"] for e in exported] == list(range(len(exported)))

    trail = tmp_path / "runs" / run_id / "audit.jsonl"
    trail.write_text(trail.read_text(encoding="utf-8").replace("run_started", "run_closed", 1),
                     encoding="utf-8")
    res = invoke("audit", "verify", "--run", run_id, "--runs-dir", runs)
    assert res.exit_code == 1 and "BROKEN at seq 0" in res.output

    assert invoke("audit", "verify", "--run", "run_nope", "--runs-dir", runs).exit_code == 2


def test_approve_requires_an_interactive_terminal(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(cli, "_read_approval_code", lambda r: called.append(r) or "X")
    res = invoke("approve", "--run", "run_x", "--decision", "approve", "--approver", "eng-1",
                 "--runs-dir", str(tmp_path))
    assert res.exit_code == 2 and "interactive terminal" in res.output
    assert called == []


@pytest.mark.parametrize("decision", ["merge", "approve_all", ""])
def test_approve_rejects_unknown_decisions(tmp_path, decision):
    res = invoke("approve", "--run", "run_x", "--decision", decision, "--approver", "eng-1")
    assert res.exit_code == 2


def test_approve_without_waiting_run_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_stdin_is_interactive", lambda: True)
    monkeypatch.setattr(cli, "_read_approval_code", lambda r: "CODE")
    res = invoke("approve", "--run", "run_x", "--decision", "request-changes",
                 "--approver", "eng-1", "--comment", "x", "--runs-dir", str(tmp_path))
    assert res.exit_code == 1 and "no Incident_Run is waiting" in res.output
