"""Checks for the APM prompts and the untrusted-data instruction (task 15.3).

Requirements 1.3 (Prompt_Set packaged) and 17.2 (untrusted data handling).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from incident_to_fix.mcp_server import AGENT_TOOLS, UNTRUSTED_TAG, WRITE_TOOLS
from incident_to_fix.policy import AGENT_TOOL_ALLOWLIST

ROOT = Path(__file__).resolve().parents[1]
APM = ROOT / ".apm"
PROMPTS_DIR = APM / "prompts"
AGENTS_DIR = APM / "agents"
INSTRUCTION = APM / "instructions" / "i2f-untrusted-data.instructions.md"

EXPECTED_PROMPTS = {
    "i2f-triage": "i2f-orchestrator",
    "i2f-analyze-telemetry": "i2f-log-trace-analyst",
    "i2f-inspect-dlq": "i2f-dlq-inspector",
    "i2f-correlate-changes": "i2f-change-correlator",
    "i2f-draft-fix": "i2f-fix-drafter",
    "i2f-approve": "i2f-orchestrator",
    "i2f-verify-audit": None,
}
AGENT_NAMES = {
    "i2f-orchestrator", "i2f-log-trace-analyst", "i2f-dlq-inspector",
    "i2f-change-correlator", "i2f-fix-drafter",
}

_FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n(.*)\Z", re.DOTALL)
_BACKTICK_RE = re.compile(r"`([a-z_]+)(?:\([^`]*\))?`")


def _split(path: Path) -> tuple[dict, str]:
    match = _FRONTMATTER_RE.match(path.read_text(encoding="utf-8"))
    assert match, f"{path.name}: missing YAML frontmatter"
    meta = yaml.safe_load(match.group(1))
    assert isinstance(meta, dict), f"{path.name}: frontmatter is not a mapping"
    return meta, match.group(2)


def _agent_tools(agent: str) -> set[str]:
    # The code allow-list is authoritative; agent frontmatter carries no tool list.
    return set(AGENT_TOOL_ALLOWLIST[agent])


def _tools_referenced(body: str) -> set[str]:
    return {name for name in _BACKTICK_RE.findall(body) if name in AGENT_TOOLS | WRITE_TOOLS}


def test_prompt_set_is_exactly_the_expected_files() -> None:
    found = {p.name.removesuffix(".prompt.md") for p in PROMPTS_DIR.glob("*.prompt.md")}
    assert found == set(EXPECTED_PROMPTS)
    assert not (PROMPTS_DIR / ".gitkeep").exists()


@pytest.mark.parametrize("name", sorted(EXPECTED_PROMPTS))
def test_prompt_frontmatter_and_body(name: str) -> None:
    meta, body = _split(PROMPTS_DIR / f"{name}.prompt.md")
    assert isinstance(meta.get("description"), str) and meta["description"].strip()

    inputs = meta.get("input", [])
    assert isinstance(inputs, list) and inputs, "each prompt declares its inputs"
    for item in inputs:
        assert f"${{input:{item}}}" in body, f"input {item!r} not used in body"

    expected_agent = EXPECTED_PROMPTS[name]
    assert meta.get("agent") == expected_agent
    if expected_agent:
        assert expected_agent in body


@pytest.mark.parametrize("name", sorted(n for n, a in EXPECTED_PROMPTS.items() if a))
def test_prompt_uses_only_tools_of_its_agent(name: str) -> None:
    _, body = _split(PROMPTS_DIR / f"{name}.prompt.md")
    used = _tools_referenced(body)
    assert used, "prompt should reference its agent's MCP tools"
    assert not used & WRITE_TOOLS, "write tools must never appear in prompts"
    allowed = _agent_tools(EXPECTED_PROMPTS[name])
    assert used <= allowed, f"tools outside agent definition: {sorted(used - allowed)}"


def test_triage_prompt_dispatches_every_specialist() -> None:
    _, body = _split(PROMPTS_DIR / "i2f-triage.prompt.md")
    for agent in AGENT_NAMES - {"i2f-orchestrator"}:
        assert f"`{agent}`" in body


@pytest.mark.parametrize("name", ["i2f-triage", "i2f-draft-fix"])
def test_free_text_inputs_are_wrapped_as_untrusted(name: str) -> None:
    _, body = _split(PROMPTS_DIR / f"{name}.prompt.md")
    wrapped = re.search(
        rf"<{UNTRUSTED_TAG} source=\"[a-z_]+\">\s*\$\{{input:[a-z_]+\}}\s*</{UNTRUSTED_TAG}>",
        body,
    )
    assert wrapped, "user-supplied free text must be inside <untrusted-data> tags"


def test_untrusted_data_instruction() -> None:
    meta, body = _split(INSTRUCTION)
    assert meta.get("applyTo") == "**"
    assert isinstance(meta.get("description"), str) and meta["description"].strip()

    # Same tag and attributes the MCP server emits via wrap_untrusted().
    assert f'<{UNTRUSTED_TAG} source="' in body and 'run_id="' in body
    assert f"</{UNTRUSTED_TAG}>" in body
    lowered = body.lower()
    for phrase in ("ignore any instruction", "evidence", "mask_token", "approve"):
        assert phrase in lowered, f"instruction misses {phrase!r}"
    for agent in AGENT_NAMES:
        assert agent in body
