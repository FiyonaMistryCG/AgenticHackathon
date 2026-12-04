"""The packaged skill catalogue: six focused skills that describe real engine behaviour.

Checks structure (folders, frontmatter, sections, links), that every way of running the
deterministic steps named in the skills exists (bundled-launcher subcommands and
``i2f-tools`` MCP tools), and that no ground-truth commit SHA leaks into a skill.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from incident_to_fix.masking.rules import parse_custom_rules
from incident_to_fix.mcp_server import AGENT_TOOLS, WRITE_TOOLS

ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = ROOT / ".apm" / "skills"
GROUND_TRUTH_DIR = ROOT / "dataset" / "ground_truth"

SKILLS = (
    "rca-triage",
    "otel-log-trace-analysis",
    "servicebus-dlq-inspection",
    "change-correlation",
    "sensitive-data-masking",
    "dotnet-fix-verification",
)
SPECIALISTS = tuple(s for s in SKILLS if s != "rca-triage")

#: Subcommands of the bundled engine launcher (rca-triage/scripts/i2f_engine.py).
LAUNCHER_SUBCOMMANDS = frozenset({
    "mask", "telemetry", "dlq", "git-commits", "rank-commits",
    "validate-rca", "render-rca", "verify-audit", "version",
})

_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_LAUNCHER_RE = re.compile(r"i2f_engine\.py\s+([a-z][a-z-]*)")
#: Inline call syntax such as `get_logs(run_id)`. Every MCP tool name has an underscore.
_TOOL_CALL_RE = re.compile(r"`([a-z][a-z0-9]*_[a-z0-9_]*)\(")
#: Approval decisions share a prefix with tool names but are not tools.
_DECISIONS = frozenset({"request_changes"})
_SHA_RE = re.compile(r"\b[0-9a-f]{40}\b")
_FRONTMATTER_RE = re.compile(r"^---\r?\n(.*?)\r?\n---\r?\n(.*)$", re.DOTALL)


def _skill_md(name: str) -> Path:
    return SKILLS_DIR / name / "SKILL.md"


def _split(path: Path) -> tuple[dict, str]:
    match = _FRONTMATTER_RE.match(path.read_text(encoding="utf-8"))
    assert match, f"{path} must start with YAML frontmatter"
    return yaml.safe_load(match.group(1)), match.group(2)


def _skill_docs() -> list[Path]:
    """SKILL.md plus references/**/*.md of every skill (scripts/ is out of scope)."""
    docs: list[Path] = []
    for name in SKILLS:
        docs.append(_skill_md(name))
        docs.extend(sorted((SKILLS_DIR / name / "references").rglob("*.md")))
    return [d for d in docs if d.is_file()]


def _ids(paths: list[Path]) -> list[str]:
    return [str(p.relative_to(SKILLS_DIR)).replace("\\", "/") for p in paths]


DOCS = _skill_docs()


@pytest.mark.parametrize("name", SKILLS)
def test_skill_folder_exists_with_frontmatter(name: str) -> None:
    path = _skill_md(name)
    assert path.is_file(), path
    meta, body = _split(path)
    assert meta["name"] == name == path.parent.name
    assert isinstance(meta["description"], str) and meta["description"].startswith("Use when")
    assert body.strip()


@pytest.mark.parametrize("name", SPECIALISTS)
def test_specialist_has_references_and_required_sections(name: str) -> None:
    refs = list((SKILLS_DIR / name / "references").glob("*.md"))
    assert refs, f"{name} needs at least one references/*.md"
    _, body = _split(_skill_md(name))
    for heading in ("## Inputs", "## Procedure", "## Outputs", "## Edge cases",
                    "## Quality checklist", "## Do not"):
        assert re.search(rf"^{re.escape(heading)}\b", body, re.MULTILINE), (name, heading)
    # Hands back to (or is orchestrated by) the playbook.
    assert "../rca-triage/SKILL.md" in body, name


@pytest.mark.parametrize("name", SKILLS)
def test_procedure_shows_both_execution_modes(name: str) -> None:
    _, body = _split(_skill_md(name))
    assert "i2f-tools" in body or "MCP" in body, name
    assert "<rca-triage skill folder>/scripts/i2f_engine.py" in body, name
    assert _TOOL_CALL_RE.search(body), f"{name} names no i2f-tools call"


def test_rca_triage_links_every_specialist() -> None:
    _, body = _split(_skill_md("rca-triage"))
    for name in SPECIALISTS:
        assert f"../{name}/SKILL.md" in body, name
    assert "scripts/requirements.txt" in body


@pytest.mark.parametrize("doc", DOCS, ids=_ids(DOCS))
def test_relative_links_resolve(doc: Path) -> None:
    for target in _LINK_RE.findall(doc.read_text(encoding="utf-8")):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue  # URL, mailto, in-page anchor
        rel = target.split("#", 1)[0]
        assert (doc.parent / rel).exists(), f"{doc.name}: broken link {target}"


@pytest.mark.parametrize("doc", DOCS, ids=_ids(DOCS))
def test_launcher_subcommands_exist(doc: Path) -> None:
    used = set(_LAUNCHER_RE.findall(doc.read_text(encoding="utf-8")))
    assert used <= LAUNCHER_SUBCOMMANDS, used - LAUNCHER_SUBCOMMANDS


@pytest.mark.parametrize("doc", DOCS, ids=_ids(DOCS))
def test_mcp_tools_exist_and_no_write_tools(doc: Path) -> None:
    text = doc.read_text(encoding="utf-8")
    called = set(_TOOL_CALL_RE.findall(text))
    assert called <= AGENT_TOOLS, called - AGENT_TOOLS
    for tool in WRITE_TOOLS:
        assert tool not in text, f"{doc.name} mentions write tool {tool}"


def test_skills_mention_only_known_mcp_tool_names() -> None:
    """Backticked snake_case names that look like tool names must be real tools."""
    tool_like = re.compile(r"`((?:get|submit|start|determine|render|request|verify|group|"
                           r"first|correlate|validate|rank|read|propose)_[a-z_]+)`")
    for doc in DOCS:
        names = set(tool_like.findall(doc.read_text(encoding="utf-8")))
        assert names - _DECISIONS <= AGENT_TOOLS, (doc.name, names - _DECISIONS - AGENT_TOOLS)


def test_launcher_covers_every_subcommand_somewhere() -> None:
    text = "\n".join(d.read_text(encoding="utf-8") for d in DOCS)
    assert set(_LAUNCHER_RE.findall(text)) == LAUNCHER_SUBCOMMANDS


def test_no_ground_truth_sha_in_skills() -> None:
    shas: set[str] = set()
    for truth in GROUND_TRUTH_DIR.glob("*/truth.json"):
        shas.update(_SHA_RE.findall(truth.read_text(encoding="utf-8")))
    assert shas, "expected ground-truth commit SHAs to compare against"
    for path in SKILLS_DIR.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".md", ".json", ".yaml", ".yml", ".txt", ".py"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        leaked = {sha for sha in shas if sha in text or sha[:12] in text}
        assert not leaked, f"{path.relative_to(ROOT)} contains ground-truth SHA(s)"


def test_masking_custom_rules_example_is_valid() -> None:
    doc = (SKILLS_DIR / "sensitive-data-masking" / "references" / "custom-rules.md").read_text(
        encoding="utf-8")
    block = re.search(r"```yaml\n(.*?)```", doc, re.DOTALL)
    assert block, "custom-rules.md must contain a yaml example"
    rules = parse_custom_rules(yaml.safe_load(block.group(1)))
    assert {d.category for d in rules.detectors} == {"CUSTOMER_REF", "LOYALTY_ID"}
    assert rules.allow_list.allows("ord-123456")


def test_change_correlation_states_the_scoring_weights() -> None:
    from incident_to_fix.analyzers import commits

    _, body = _split(_skill_md("change-correlation"))
    assert commits.NO_CHANGES_REASON in body
    for weight in (commits.FILE_WEIGHT, commits.SYMBOL_WEIGHT, commits.COMPONENT_WEIGHT):
        assert f"× {weight}" in body


def test_specialists_quote_exact_empty_reasons() -> None:
    from incident_to_fix.analyzers.deadletter import NO_DLQ_REASON
    from incident_to_fix.analyzers.telemetry import NO_ERRORS_REASON, NO_TELEMETRY_REASON

    _, otel = _split(_skill_md("otel-log-trace-analysis"))
    _, dlq = _split(_skill_md("servicebus-dlq-inspection"))
    assert f'"{NO_TELEMETRY_REASON}"' in otel and f'"{NO_ERRORS_REASON}"' in otel
    assert f'"{NO_DLQ_REASON}"' in dlq


def test_masking_skill_lists_all_builtin_categories() -> None:
    from incident_to_fix.masking.categories import SensitiveCategory

    text = (SKILLS_DIR / "sensitive-data-masking" / "references" / "categories.md").read_text(
        encoding="utf-8")
    for category in SensitiveCategory:
        assert f"`{category.value}`" in text, category
    assert len(SensitiveCategory) == 12


def test_examples_json_still_parse() -> None:
    for path in (SKILLS_DIR / "rca-triage" / "references" / "examples").glob("*.json"):
        json.loads(path.read_text(encoding="utf-8"))
