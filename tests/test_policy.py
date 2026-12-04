"""Unit tests for ToolPolicy (Req 17.4, 17.5).

The allow-list lives in code (``AGENT_TOOL_ALLOWLIST``); agent frontmatter supplies only
the agent names, which must match the allow-list entries one-to-one.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from incident_to_fix.audit import AuditTrail
from incident_to_fix.masking import Masker
from incident_to_fix.mcp_server import AGENT_TOOLS
from incident_to_fix.policy import (
    AGENT_TOOL_ALLOWLIST,
    WRITE_TOOLS,
    PolicyError,
    ToolNotPermitted,
    ToolPolicy,
    parse_agent_definition,
)

ROOT = Path(__file__).resolve().parents[1]
RUN = "run_20260115T101500Z_7f3a0c1d"

LTA = """---
name: i2f-log-trace-analyst
description: Use when analysing logs and traces.
---
# Log/Trace Analyst
"""

CC = """---
name: i2f-change-correlator
description: Ranks commits.
---
body
"""

GRANTS = {
    "i2f-log-trace-analyst": ["get_logs", "get_traces", "group_error_signatures",
                              "submit_findings"],
    "i2f-change-correlator": ["get_commits", "get_diff_excerpt", "rank_commits",
                              "submit_findings"],
}


def _write(d: Path, fname: str, text: str) -> None:
    (d / fname).write_text(text, encoding="utf-8")


@pytest.fixture
def agents_dir(tmp_path: Path) -> Path:
    d = tmp_path / "agents"
    d.mkdir()
    _write(d, "i2f-log-trace-analyst.agent.md", LTA)
    _write(d, "i2f-change-correlator.agent.md", CC)
    _write(d, "README.md", "not an agent")
    return d


@pytest.fixture
def trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "runs", Masker(), clock=lambda: datetime(2026, 1, 15, tzinfo=UTC), env={})


def test_load_binds_allowlist_to_agent_names(agents_dir: Path) -> None:
    policy = ToolPolicy.load(agents_dir, allowlist=GRANTS)
    assert policy.agents == {"i2f-log-trace-analyst", "i2f-change-correlator"}
    assert policy.tools_for("i2f-log-trace-analyst") == {
        "get_logs", "get_traces", "group_error_signatures", "submit_findings"}
    assert "rank_commits" in policy.tools_for("i2f-change-correlator")


def test_shipped_agents_match_code_allowlist() -> None:
    policy = ToolPolicy.load(ROOT / ".apm" / "agents")
    assert policy.agents == set(AGENT_TOOL_ALLOWLIST)
    for agent, tools in AGENT_TOOL_ALLOWLIST.items():
        assert policy.tools_for(agent) == tools
        assert tools <= AGENT_TOOLS
        assert not tools & WRITE_TOOLS


def test_frontmatter_tools_do_not_widen_grants(agents_dir: Path) -> None:
    _write(agents_dir, "i2f-change-correlator.agent.md",
           "---\nname: i2f-change-correlator\ntools: [get_logs]\n---\n")
    policy = ToolPolicy.load(agents_dir, allowlist=GRANTS)
    assert not policy.check("i2f-change-correlator", "get_logs").allowed


def test_agent_file_without_policy_entry_rejected(agents_dir: Path) -> None:
    _write(agents_dir, "i2f-rogue.agent.md", "---\nname: i2f-rogue\n---\n")
    with pytest.raises(PolicyError, match="i2f-rogue"):
        ToolPolicy.load(agents_dir, allowlist=GRANTS)


def test_policy_entry_without_agent_file_rejected(agents_dir: Path) -> None:
    (agents_dir / "i2f-change-correlator.agent.md").unlink()
    with pytest.raises(PolicyError, match="i2f-change-correlator"):
        ToolPolicy.load(agents_dir, allowlist=GRANTS)


def test_write_tool_in_allowlist_rejected(agents_dir: Path) -> None:
    bad = {**GRANTS, "i2f-change-correlator": ["get_commits", "open_draft_pr"]}
    with pytest.raises(PolicyError):
        ToolPolicy.load(agents_dir, allowlist=bad)


def test_declared_tool_allowed_without_audit(agents_dir: Path, trail: AuditTrail) -> None:
    policy = ToolPolicy.load(agents_dir, trail, allowlist=GRANTS)
    decision = policy.check("i2f-log-trace-analyst", "get_logs", RUN)
    assert decision.allowed and decision.error is None
    assert list(trail.entries(RUN)) == []


def test_undeclared_tool_denied_and_audited(agents_dir: Path, trail: AuditTrail) -> None:
    policy = ToolPolicy.load(agents_dir, trail, allowlist=GRANTS)
    decision = policy.check("i2f-log-trace-analyst", "get_commits", RUN)
    assert not decision.allowed
    assert decision.error["error"] == "tool_blocked"
    entries = list(trail.entries(RUN))
    assert len(entries) == 1
    assert entries[0].kind == "tool_blocked"
    assert entries[0].payload["agent"] == "i2f-log-trace-analyst"
    assert entries[0].payload["tool"] == "get_commits"


@pytest.mark.parametrize("agent", ["", "i2f-unknown"])
def test_unknown_or_missing_agent_denied(agents_dir: Path, trail: AuditTrail, agent: str) -> None:
    policy = ToolPolicy.load(agents_dir, trail, allowlist=GRANTS)
    assert not policy.check(agent, "get_logs", RUN).allowed
    assert [e.kind for e in trail.entries(RUN)] == ["tool_blocked"]


def test_enforce_raises(agents_dir: Path) -> None:
    policy = ToolPolicy.load(agents_dir, allowlist=GRANTS)
    policy.enforce("i2f-change-correlator", "rank_commits")
    with pytest.raises(ToolNotPermitted) as info:
        policy.enforce("i2f-change-correlator", "get_logs")
    assert info.value.decision.tool == "get_logs"


def test_name_defaults_to_file_stem(tmp_path: Path) -> None:
    _write(tmp_path, "i2f-dlq-inspector.agent.md", "---\ndescription: x\n---\n")
    policy = ToolPolicy.load(tmp_path, allowlist={"i2f-dlq-inspector": ["get_dlq_messages"]})
    assert policy.check("i2f-dlq-inspector", "get_dlq_messages").allowed


def test_no_legacy_tools_field() -> None:
    name, tools = parse_agent_definition("---\nname: a\n---\nbody")
    assert name == "a" and tools == frozenset()


@pytest.mark.parametrize(
    "text",
    [
        "no frontmatter",
        "---\nname: [bad\n---\n",
        "---\n- a\n- b\n---\n",
        "---\nname: a\ntools: 5\n---\n",
        "---\nname: a\ntools: [open_draft_pr]\n---\n",
    ],
)
def test_malformed_or_write_tool_definitions_rejected(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_agent_definition(text)


def test_write_tools_rejected_in_constructor() -> None:
    with pytest.raises(PolicyError):
        ToolPolicy({"i2f-fix-drafter": ["create_branch"]})


def test_duplicate_agent_names_rejected(tmp_path: Path) -> None:
    _write(tmp_path, "a.agent.md", "---\nname: same\n---\n")
    _write(tmp_path, "b.agent.md", "---\nname: same\n---\n")
    with pytest.raises(PolicyError):
        ToolPolicy.load(tmp_path, allowlist={"same": []})


def test_missing_agents_dir(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        ToolPolicy.load(tmp_path / "nope")
