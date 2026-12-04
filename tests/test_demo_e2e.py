"""End-to-end demo slice (task 16.1): headless runs with mock adapters and replay fixtures.

Requirements 2.4-2.6, 9.1-9.7, 10.1, 11.2-11.5, 14.3, 16.6.

The replay fixtures under ``tests/fixtures/replay/INC-00N`` were recorded from the
*scripted demo provider* (``i2f run --scripted-demo``), not from a Foundation_Model;
see ``tests/fixtures/replay/README.md``. Everything else in these runs is real: the
``i2f-tools`` service, tool policy, masking, audit chain, RCA validation, fix
verification (``dotnet`` in an isolated worktree), the Approval_Gate and the mock PR
adapter.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from incident_to_fix import cli
from incident_to_fix.audit import AuditTrail
from incident_to_fix.config import load_config
from incident_to_fix.mcp_server import I2fToolService
from incident_to_fix.model import (
    SCRIPTED_MODEL_ID,
    Message,
    ModelParams,
    ModelResponse,
    RecordingProvider,
    ReplayMiss,
    ReplayProvider,
)
from incident_to_fix.models import AuditKind

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "replay"
INCIDENTS = REPO / "dataset" / "incidents"
INCIDENT_IDS = ("INC-001", "INC-002", "INC-003", "INC-004", "INC-005")

#: Fix commits made after each alert (subjects from the generated history).
FIX_SUBJECT = re.compile(r"^fix\(INC-00\d\)")

requires_dataset = pytest.mark.skipif(
    not (REPO / "dataset" / "repo.bundle").is_file(), reason="dataset not generated")
requires_dotnet = pytest.mark.skipif(shutil.which("dotnet") is None, reason="dotnet not on PATH")


def incident_input(incident_id: str) -> Path:
    d = INCIDENTS / incident_id
    return d / "incident.json" if (d / "incident.json").exists() else d / "ticket.md"


def run_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, incident_id: str):
    monkeypatch.chdir(REPO)  # dataset root and config are repo-relative
    runs = tmp_path / "runs"
    result = CliRunner().invoke(cli.app, [
        "run", "--incident", str(incident_input(incident_id)), "--automated",
        "--replay-dir", str(FIXTURES / incident_id), "--runs-dir", str(runs),
    ])
    m = re.search(r"^run_id: (run_\S+)$", result.output, re.MULTILINE)
    assert m, result.output
    return result, runs, m.group(1)


def kinds(runs: Path, run_id: str, kind: AuditKind) -> list:
    return [e for e in AuditTrail(runs).entries(run_id) if e.kind == kind]


# --------------------------------------------------------------------------- fixtures


@pytest.mark.parametrize("incident_id", INCIDENT_IDS)
def test_replay_fixtures_exist_and_are_labelled_scripted(incident_id):
    d = FIXTURES / incident_id
    manifest = yaml.safe_load((d / "manifest.yaml").read_text(encoding="utf-8"))
    assert manifest["model_id"] == SCRIPTED_MODEL_ID
    assert "scripted" in manifest["label"] and "not Foundation_Model output" in manifest["label"]
    assert manifest["incident_id"] == incident_id
    provider = ReplayProvider.from_dir(d)
    assert len(provider) >= 5
    for f in d.glob("*.json"):  # fixtures hold only masked replies, never ground truth
        record = json.loads(f.read_text(encoding="utf-8"))
        assert record["response"]["model_id"] == SCRIPTED_MODEL_ID


def test_replay_falls_back_to_conversation_position(tmp_path):
    class Fixed:
        name = "fixed"

        def complete(self, messages, params):
            return ModelResponse(content='{"tool": "get_run"}', model_id="m")

    params = ModelParams(model_id="m", temperature=0, max_tokens=8)
    recorded = [Message(role="system", content="agent"), Message(role="user", content="task"),
                Message(role="assistant", content="{}"),
                Message(role="user", content="Tool result: took 1.2 s")]
    RecordingProvider(Fixed(), tmp_path).complete(recorded, params)
    replay = ReplayProvider.from_dir(tmp_path)
    # same opening and turn, different run-specific tool output: positional hit
    later = recorded[:3] + [Message(role="user", content="Tool result: took 9.9 s")]
    assert replay.complete(later, params).content == '{"tool": "get_run"}'
    # a different task (or agent definition) never replays
    with pytest.raises(ReplayMiss):
        replay.complete([recorded[0], Message(role="user", content="other task"),
                         *recorded[2:]], params)


# --------------------------------------------------------------------------- leak bounds


@pytest.mark.integration
@requires_dataset
def test_fix_tools_see_only_the_incident_time_repository(tmp_path, monkeypatch):
    """Base commit, source reads and diffs never include commits made after the alert."""
    monkeypatch.chdir(REPO)
    svc = I2fToolService(load_config(REPO / "i2f.config.yaml"), runs_dir=tmp_path / "runs",
                         base_dir=REPO)
    started = svc.call("i2f-orchestrator", "start_run",
                       {"incident": incident_input("INC-002").read_text(encoding="utf-8")})
    run_id = started.run_id
    svc.call("i2f-orchestrator", "determine_scope", {"run_id": run_id})

    provider = svc._provider()
    repo = provider.repo()
    base = provider.base_commit(run_id)
    log = provider._git("log", "--format=%H %ct %s", "HEAD").splitlines()
    by_sha = {line.split(" ", 2)[0]: line.split(" ", 2) for line in log}
    incident_ts = svc.controller.get_run(run_id).incident.timestamp.timestamp()
    assert int(by_sha[base][1]) <= incident_ts
    newer = [s for s, (_, ct, _) in by_sha.items() if int(ct) > incident_ts]
    assert newer and base not in newer
    # base is the newest commit at or before the alert
    assert all(int(ct) <= int(by_sha[base][1]) for s, (_, ct, _) in by_sha.items()
               if int(ct) <= incident_ts)

    # the INC-002 fix (committed after the alert) cannot be diffed
    fix_sha = next(s for s, (_, _, subj) in by_sha.items() if subj.startswith("fix(INC-002)"))
    res = svc.call("i2f-change-correlator", "get_diff_excerpt",
                   {"run_id": run_id, "commit_id": fix_sha})
    assert not res.ok and res.error == "not_found"

    # source reads come from the base snapshot: the culprit's rename is still there
    root = provider.source_root(run_id)
    assert root != repo
    text = (root / "src" / "Shared.Contracts" / "OrderPlaced.cs").read_text(encoding="utf-8")
    assert 'JsonPropertyName("customerRef")' in text
    assert not (root / "ground_truth").exists() and not (root / "dataset").exists()


# --------------------------------------------------------------------------- demo runs


@pytest.mark.integration
@requires_dataset
def test_low_confidence_incident_routes_to_manual_investigation(tmp_path, monkeypatch):
    result, runs, run_id = run_cli(tmp_path, monkeypatch, "INC-003")
    assert result.exit_code == 0, result.output
    assert "state:  CLOSED_PUBLISHED" in result.output
    assert "result: nothing_to_publish" in result.output
    assert "approval_mode: automated" in result.output
    assert not (runs / run_id / "pr").exists()  # no Fix_Drafter, no external write

    trail = AuditTrail(runs)
    assert trail.verify(run_id).intact
    routes = [e.payload for e in kinds(runs, run_id, AuditKind.TOOL_CALL)
              if e.payload.get("tool") == "route_after_rca"]
    assert routes and routes[-1]["route"] == "manual_investigation"
    assert not kinds(runs, run_id, AuditKind.FIX_BUILD)
    assert not kinds(runs, run_id, AuditKind.EXTERNAL_WRITE)
    decision = kinds(runs, run_id, AuditKind.APPROVAL_DECISION)[-1].payload
    assert decision["decision"] == "approve" and decision["automated"] is True


@pytest.mark.integration
@pytest.mark.requires_dotnet
@requires_dataset
@requires_dotnet
def test_inc002_demo_run_publishes_a_verified_draft_pr(tmp_path, monkeypatch):
    result, runs, run_id = run_cli(tmp_path, monkeypatch, "INC-002")
    assert result.exit_code == 0, result.output
    assert "state:  CLOSED_PUBLISHED" in result.output
    assert "draft PR opened" in result.output

    # every specialist and the orchestrator/fix drafter went through the gateway
    agents = {e.payload["agent"] for e in kinds(runs, run_id, AuditKind.MODEL_INPUT)}
    assert agents == {"i2f-orchestrator", "i2f-log-trace-analyst", "i2f-dlq-inspector",
                      "i2f-change-correlator", "i2f-fix-drafter"}
    assert not kinds(runs, run_id, AuditKind.SPECIALIST_FAILED)
    assert not kinds(runs, run_id, AuditKind.RCA_VALIDATION_FAILED)

    # fix verification: offline restore, repro fails without the fix, build + tests pass
    phases = {e.payload["phase"]: e.payload
              for e in kinds(runs, run_id, AuditKind.FIX_BUILD) + kinds(runs, run_id, AuditKind.FIX_TEST)}
    assert phases["restore"]["succeeded"] and "--locked-mode" in phases["restore"]["command"]
    assert phases["repro_without_fix"]["exit_code"] not in (0, None)
    assert phases["build_with_fix"]["succeeded"] and phases["tests_with_fix"]["succeeded"]

    # gate: automated approve, then draft PR via the mock adapter on a new branch
    decision = kinds(runs, run_id, AuditKind.APPROVAL_DECISION)[-1].payload
    assert decision["decision"] == "approve" and decision["approver_id"] == "eval-harness"
    pr = runs / run_id / "pr"
    description = (pr / "description.md").read_text(encoding="utf-8")
    assert "draft: true" in description and run_id in description
    assert "AI-generated" in description and SCRIPTED_MODEL_ID in description
    assert "message_contract_mismatch" in description and "verified" in description
    assert (pr / "branch.txt").read_text(encoding="utf-8").startswith(f"i2f/{run_id}")
    assert 'JsonPropertyName("customerId")' in (pr / "fix.patch").read_text(encoding="utf-8")

    report = AuditTrail(runs).verify(run_id)
    assert report.intact and report.entries_checked > 50
