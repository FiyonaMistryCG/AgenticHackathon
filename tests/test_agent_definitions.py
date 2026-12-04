"""The shipped `.apm/agents/*.agent.md` definitions load under ToolPolicy (Req 1.2, 17.4)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from incident_to_fix.policy import AGENT_TOOL_ALLOWLIST
from incident_to_fix.policy.tool_policy import WRITE_TOOLS, ToolPolicy, parse_agent_definition

AGENTS_DIR = Path(__file__).resolve().parents[1] / ".apm" / "agents"
SKILLS_DIR = AGENTS_DIR.parent / "skills"

# Allow-lists from the design's agent tool table.
EXPECTED: dict[str, frozenset[str]] = {
    "i2f-orchestrator": frozenset({
        "start_run", "determine_scope", "get_run", "submit_findings",
        "submit_rca", "render_rca", "request_approval", "get_decision",
    }),
    "i2f-log-trace-analyst": frozenset({
        "get_logs", "get_traces", "group_error_signatures",
        "first_failing_span", "correlate_logs_traces", "submit_findings",
    }),
    "i2f-dlq-inspector": frozenset({
        "get_dlq_messages", "group_dlq", "validate_message_contract",
        "correlate_dlq_traces", "submit_findings",
    }),
    "i2f-change-correlator": frozenset({
        "get_commits", "get_diff_excerpt", "rank_commits", "submit_findings",
    }),
    "i2f-fix-drafter": frozenset({
        "read_source_file", "propose_patch", "verify_fix", "submit_fix",
    }),
}


@pytest.fixture(scope="module")
def policy() -> ToolPolicy:
    return ToolPolicy.load(AGENTS_DIR)


def test_exactly_the_five_agents_are_defined(policy: ToolPolicy) -> None:
    assert policy.agents == frozenset(EXPECTED)


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_agent_tool_sets_match_design(policy: ToolPolicy, agent: str) -> None:
    assert policy.tools_for(agent) == EXPECTED[agent]


def test_no_agent_is_granted_write_tools(policy: ToolPolicy) -> None:
    for agent in policy.agents:
        assert not (policy.tools_for(agent) & WRITE_TOOLS)
        for tool in WRITE_TOOLS:
            assert not policy.check(agent, tool).allowed


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_file_name_matches_declared_name_and_has_body(agent: str) -> None:
    path = AGENTS_DIR / f"{agent}.agent.md"
    text = path.read_text(encoding="utf-8")
    name, _ = parse_agent_definition(text, path.name)
    assert name == agent
    body = text.split("---", 2)[2]
    # Role, inputs, outputs, and rules sections (task 15.1).
    for heading in ("## Inputs", "## Outputs", "## Rules", "## Skills you use", "## Tools"):
        assert heading in body
    assert "untrusted" in body.lower()


def _frontmatter(agent: str) -> dict:
    text = (AGENTS_DIR / f"{agent}.agent.md").read_text(encoding="utf-8")
    return yaml.safe_load(text.split("---", 2)[1])


def _section(agent: str, heading: str) -> str:
    body = (AGENTS_DIR / f"{agent}.agent.md").read_text(encoding="utf-8").split("---", 2)[2]
    match = re.search(rf"^{re.escape(heading)}\s*$(.*?)(?=^## |\Z)", body, re.M | re.S)
    assert match, f"{agent}: missing {heading}"
    return match.group(1)


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_frontmatter_has_only_name_and_description(agent: str) -> None:
    meta = _frontmatter(agent)
    # APM harnesses expect harness-specific selectors in `tools`; the kit's policy is in code.
    assert set(meta) == {"name", "description"}
    assert meta["name"] == agent and meta["description"].strip()


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_skills_section_names_shipped_skills(agent: str) -> None:
    section = _section(agent, "## Skills you use")
    named = set(re.findall(r"^- `([a-z0-9-]+)`", section, re.M))
    named |= {s for line in section.splitlines() if line.startswith("- ")
              for s in re.findall(r"`([a-z0-9-]+)`", line.split(" for ", 1)[0])}
    shipped = {p.parent.name for p in SKILLS_DIR.glob("*/SKILL.md")}
    assert named and named <= shipped, named - shipped


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_tools_section_matches_server_allowlist(agent: str) -> None:
    section = _section(agent, "## Tools")
    listed = set(re.findall(r"^- `([a-z_]+)`", section, re.M))
    assert listed == EXPECTED[agent] == AGENT_TOOL_ALLOWLIST[agent]
    assert "i2f-tools" in section and "server-side" in section
    # Fallback when the MCP server is not installed: the bundled deterministic engine.
    assert "scripts/i2f_engine.py" in section
    for tool in WRITE_TOOLS:
        assert tool not in section
