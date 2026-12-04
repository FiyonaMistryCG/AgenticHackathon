"""Unit tests for the headless runner, approval channel and failure classification (task 14.2).

Requirements 2.1, 2.7, 10.1-10.5, 16.7-16.9, 17.4.

The Foundation_Model is replaced by a scripted provider (the runner's real input is
model text); everything else (tool service, policy, masking, audit, gate) is real.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest

from incident_to_fix.adapters.base import AdapterError
from incident_to_fix.headless import (
    AGENT_CHANGE,
    AGENT_DLQ,
    AGENT_FIX,
    AGENT_LOG_TRACE,
    AGENT_ORCHESTRATOR,
    ENDPOINT_FILE,
    RUN_ALIAS,
    AgentDefinition,
    ApprovalChannel,
    ApprovalChannelError,
    AutomatedApprover,
    ChannelApprover,
    ExternalServiceUnavailable,
    HeadlessRunner,
    NetworkUnavailable,
    ProtocolError,
    classify_failure,
    load_agent_definitions,
    parse_action,
    submit_decision,
)
from incident_to_fix.model import (
    ModelEndpointUnavailable,
    ModelGateway,
    ModelParams,
    ModelResponse,
    ReplayMiss,
)
from incident_to_fix.models import AuditKind, RunState
from test_mcp_server import INCIDENT, PATCH, SpyPr, make_service, rca

REPO = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------- scripted model


def call(tool: str, **arguments) -> str:
    return json.dumps({"tool": tool, "arguments": arguments})


class ScriptedProvider:
    """Replies per agent and per turn; an Exception entry is raised, a float sleeps."""

    name = "scripted"

    def __init__(self, scripts: dict[str, list]) -> None:
        self.scripts = scripts
        self.prompts: list[tuple[str, list]] = []

    def complete(self, messages, params):
        agent = messages[0].content.split("\n", 1)[0].removeprefix("AGENT:")
        self.prompts.append((agent, list(messages)))
        script = self.scripts[agent]
        turn = sum(1 for m in messages if m.role == "assistant")
        step = script[min(turn, len(script) - 1)]
        if isinstance(step, tuple):  # (sleep seconds, reply)
            time.sleep(step[0])
            step = step[1]
        if isinstance(step, BaseException):
            raise step
        return ModelResponse(content=step, model_id="scripted-1")


AGENTS = {
    name: AgentDefinition(name=name, tools=frozenset(), prompt=f"AGENT:{name}\nTest agent.")
    for name in (AGENT_ORCHESTRATOR, AGENT_LOG_TRACE, AGENT_DLQ, AGENT_CHANGE, AGENT_FIX)
}

TELEMETRY = {"category": "telemetry", "findings": [], "empty_reason": "no telemetry in scope"}
DLQ_FINDINGS = {"category": "dead_letter", "findings": [{
    "category": "dead_letter", "summary": "contract mismatch",
    "evidence": [{"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042",
                  "excerpt": "x"}]}]}
CHANGE = {"category": "change", "findings": [], "empty_reason": "no changes in look-back window"}

FIX_SCRIPT = [call("propose_patch", patch=PATCH), call("verify_fix"), call("submit_fix")]


def happy_scripts(confidence: float = 0.9) -> dict[str, list]:
    return {
        AGENT_LOG_TRACE: [
            call("get_commits"),  # not declared for this agent: blocked and audited
            call("get_logs", run_id="run_someone_else"),  # run_id is pinned by the runner
            call("submit_findings", category="telemetry", findings=TELEMETRY),
        ],
        AGENT_DLQ: ["not json at all", call("submit_findings", category="dead_letter",
                                             findings=DLQ_FINDINGS)],
        AGENT_CHANGE: [call("submit_findings", category="change", findings=CHANGE)],
        AGENT_ORCHESTRATOR: [call("get_run"),
                             call("submit_rca", rca=rca(RUN_ALIAS, confidence=confidence))],
        AGENT_FIX: FIX_SCRIPT,
    }


def make_runner(tmp_path, scripts, *, approver_factory=None, pr=None, **kwargs):
    svc = make_service(tmp_path, pr=pr or SpyPr())
    provider = ScriptedProvider(scripts)
    gateway = ModelGateway(provider, ModelParams(model_id="scripted-1", temperature=0.0,
                                                 max_tokens=512),
                           svc.audit, halt=svc.controller.halt,
                           is_halted=svc.controller.is_halted)
    approver = (approver_factory or AutomatedApprover)(svc)
    lines: list[str] = []
    runner = HeadlessRunner(svc, gateway, AGENTS, approver, out=lines.append, **kwargs)
    return svc, provider, runner, lines


def entries(svc, run_id, kind):
    return [e for e in svc.audit.entries(run_id) if e.kind == kind]


# --------------------------------------------------------------------------- end to end


def test_automated_run_reaches_draft_pr_through_the_gate(tmp_path):
    pr = SpyPr()
    svc, provider, runner, _ = make_runner(tmp_path, happy_scripts(), pr=pr)
    outcome = runner.run(INCIDENT)

    assert outcome.exit_code == 0, outcome
    assert outcome.status == "published" and outcome.state == "CLOSED_PUBLISHED"
    assert pr.calls == ["create_branch", "open_draft_pr"]
    run_id = outcome.run_id
    run = svc.controller.get_run(run_id)
    assert run.decisions[-1].automated is True
    assert run.decisions[-1].approver_id == "eval-harness"

    # every agent was invoked through the gateway, with its identity injected
    agents = {e.payload["agent"] for e in entries(svc, run_id, AuditKind.MODEL_INPUT)}
    assert agents == set(AGENTS)
    blocked = entries(svc, run_id, AuditKind.TOOL_BLOCKED)
    assert any(e.payload.get("agent") == AGENT_LOG_TRACE and e.payload.get("tool") == "get_commits"
               for e in blocked)
    # the model never sees the real run identifier (replay fixtures stay stable)
    for _, messages in provider.prompts:
        assert all(run_id not in m.content for m in messages)
    assert svc.audit.verify(run_id).intact


def test_specialist_failures_mark_categories_unavailable_and_run_continues(tmp_path):
    scripts = happy_scripts(confidence=0.3)
    scripts[AGENT_LOG_TRACE] = [(0.5, call("get_logs"))]  # slower than the timeout
    scripts[AGENT_DLQ] = [ModelEndpointUnavailable("scripted", "HTTP 503")]
    scripts[AGENT_CHANGE] = [json.dumps({"done": True})]  # never submits: step limit
    svc, _, runner, lines = make_runner(tmp_path, scripts, specialist_timeout_s=0.2, max_steps=3)
    outcome = runner.run(INCIDENT)

    assert outcome.exit_code == 0, outcome
    assert outcome.status == "nothing_to_publish"  # low confidence: manual investigation
    assert svc.controller.failed_categories(outcome.run_id) == ["change", "dead_letter", "telemetry"]
    assert len(entries(svc, outcome.run_id, AuditKind.SPECIALIST_FAILED)) == 3
    assert any("timed out" in line for line in lines)


def test_model_endpoint_outage_is_classified_environmental(tmp_path):
    scripts = happy_scripts()
    scripts[AGENT_ORCHESTRATOR] = [ModelEndpointUnavailable("scripted", "ConnectError")]
    svc, _, runner, _ = make_runner(tmp_path, scripts)
    outcome = runner.run(INCIDENT)

    assert outcome.status == "failed" and outcome.exit_code == 4
    assert outcome.classification == "environmental"
    assert "ModelEndpointUnavailable" in outcome.message
    failed = entries(svc, outcome.run_id, AuditKind.RUN_FAILED)
    assert failed[-1].payload["classification"] == "environmental"
    assert failed[-1].payload["stage"] == "synthesising"


def test_kit_defect_failure_is_reported(tmp_path):
    scripts = happy_scripts()
    scripts[AGENT_ORCHESTRATOR] = [ReplayMiss("abc")]
    svc, _, runner, _ = make_runner(tmp_path, scripts)
    outcome = runner.run(INCIDENT)
    assert outcome.exit_code == 1 and outcome.classification == "kit_defect"
    assert entries(svc, outcome.run_id, AuditKind.RUN_FAILED)[-1].payload["classification"] == "kit_defect"


def test_invalid_incident_is_rejected_before_a_run_exists(tmp_path):
    _, _, runner, _ = make_runner(tmp_path, happy_scripts())
    outcome = runner.run({"incident_id": "INC-9"})
    assert outcome.run_id is None and outcome.exit_code == 2
    for missing in ("timestamp", "service", "description"):
        assert missing in outcome.message


# --------------------------------------------------------------------------- approval channel


def _wait_for(predicate, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition not met in time")


def test_human_decisions_over_the_channel_request_changes_then_reject(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from incident_to_fix import cli

    codes: list[tuple[str, str]] = []
    pr = SpyPr()
    svc, _, runner, _ = make_runner(
        tmp_path, happy_scripts(), pr=pr,
        approver_factory=lambda s: ChannelApprover(
            s, announce=lambda run_id, code: codes.append((run_id, code)), timeout_s=30),
    )
    result: dict = {}
    thread = threading.Thread(target=lambda: result.setdefault("o", runner.run(INCIDENT)))
    thread.start()
    _wait_for(lambda: codes)
    run_id, code = codes[0]
    runs = svc.runs_dir
    endpoint = (runs / run_id / ENDPOINT_FILE).read_text(encoding="utf-8")
    assert code not in endpoint and code.replace("-", "") not in endpoint  # no authority on disk

    # an agent that can read files but not the console cannot decide
    forged = submit_decision(runs, run_id, {"decision": "approve", "approver_id": "agent"},
                             "AAAA-BBBB-CCCC")
    assert forged["ok"] is False and "rejected" in forged["error"]
    assert svc.controller.get_run(run_id).state == RunState.AWAITING_APPROVAL
    assert any(e.actor == "approval-channel" for e in entries(svc, run_id, AuditKind.TOOL_BLOCKED))

    reply = submit_decision(runs, run_id, {"decision": "request_changes", "approver_id": "eng-1",
                                           "comment": "add a null check", "automated": True},
                            code.lower())  # case/dash-insensitive
    assert reply["ok"] is True and reply["state"] == "REVISING"
    _wait_for(lambda: svc.controller.get_run(run_id).state == RunState.AWAITING_APPROVAL
              and len(entries(svc, run_id, AuditKind.APPROVAL_REQUESTED)) == 2)

    monkeypatch.setattr(cli, "_stdin_is_interactive", lambda: True)
    monkeypatch.setattr(cli, "_read_approval_code", lambda _run: code)
    res = CliRunner().invoke(cli.app, ["approve", "--run", run_id, "--decision", "reject",
                                       "--approver", "eng-1", "--runs-dir", str(runs)])
    assert res.exit_code == 0, res.output
    assert "CLOSED_REJECTED" in res.output
    thread.join(timeout=10)

    outcome = result["o"]
    assert outcome.status == "rejected" and outcome.exit_code == 0
    run = svc.controller.get_run(run_id)
    assert [d.decision for d in run.decisions] == ["request_changes", "reject"]
    assert all(d.automated is False for d in run.decisions)  # client cannot claim automation
    assert pr.calls == []
    assert not (runs / run_id / ENDPOINT_FILE).exists()
    assert svc.audit.verify(run_id).intact


def test_channel_locks_after_repeated_bad_codes(tmp_path):
    decided = []
    with ApprovalChannel(tmp_path, "run_x", lambda d: decided.append(d) or {"ok": True},
                         max_failures=2) as channel:
        for _ in range(2):
            reply = submit_decision(tmp_path, "run_x", {"decision": "approve", "approver_id": "a"},
                                    "WRONG")
            assert reply["ok"] is False
        assert channel.locked.wait(2)
    assert decided == []


def test_channel_rejects_non_loopback_and_missing_endpoint(tmp_path):
    with pytest.raises(ValueError):
        ApprovalChannel(tmp_path, "run_x", lambda d: {"ok": True}, host="0.0.0.0")
    with pytest.raises(ApprovalChannelError):
        submit_decision(tmp_path, "run_missing", {"decision": "approve", "approver_id": "a"}, "X")


# --------------------------------------------------------------------------- pure helpers


@pytest.mark.parametrize("exc", [
    ModelEndpointUnavailable("azure_openai", "HTTP 503"),
    NetworkUnavailable("offline"),
    ExternalServiceUnavailable("github down"),
    httpx.ConnectError("refused"),
    ConnectionRefusedError(),
    socket.gaierror("dns"),
    AdapterError("github", "ConnectError: refused"),
])
def test_external_factors_are_environmental(exc):
    assert classify_failure(exc) == "environmental"


def test_external_factor_in_cause_chain_is_environmental():
    try:
        try:
            raise httpx.ReadTimeout("slow")
        except httpx.ReadTimeout as inner:
            raise RuntimeError("specialist failed") from inner
    except RuntimeError as outer:
        assert classify_failure(outer) == "environmental"


@pytest.mark.parametrize("exc", [
    ValueError("bad"), KeyError("x"), ReplayMiss("h"), AdapterError("mock-telemetry", "missing"),
    TimeoutError("agent deadline"),
])
def test_other_failures_are_kit_defects(exc):
    assert classify_failure(exc) == "kit_defect"


def test_parse_action_accepts_fenced_json_and_done():
    a = parse_action('```json\n{"tool": "get_logs", "arguments": {"limit": 5}}\n```')
    assert a.tool == "get_logs" and a.arguments == {"limit": 5}
    assert parse_action('Sure. {"done": true, "summary": "ok"}').done
    for bad in ("", "no json", "[1]", '{"tool": ""}', '{"tool": "x", "arguments": []}', "{}"):
        with pytest.raises(ProtocolError):
            parse_action(bad)


def test_shipped_agent_definitions_load_as_system_prompts():
    agents = load_agent_definitions(REPO / ".apm" / "agents")
    assert set(AGENTS) <= set(agents)
    orc = agents[AGENT_ORCHESTRATOR]
    assert "submit_rca" in orc.tools
    assert not orc.prompt.startswith("---") and "# i2f-orchestrator" in orc.prompt
