"""The packaged `rca-triage` skill matches the enforced playbook and output contract (task 15.2).

Requirements: 1.3, 6.1, 6.2, 6.3, 6.4, 6.6
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from incident_to_fix.rca import PlaybookLoader, RcaValidator
from incident_to_fix.rca.render import render_markdown

SKILL_DIR = Path(__file__).resolve().parents[1] / ".apm" / "skills" / "rca-triage"
SKILL_MD = SKILL_DIR / "SKILL.md"
EXAMPLES_DIR = SKILL_DIR / "references" / "examples"
EXAMPLES = sorted(EXAMPLES_DIR.glob("*.rca.json"))

# Artefact identifiers the reference examples cite. Stands in for the adapters so the
# examples are checked against every validator rule, including evidence resolution.
EXAMPLE_ARTEFACTS: frozenset[tuple[str, str]] = frozenset({
    ("dlq_message", "msg-0042"),
    ("log", "log-0007"),
    ("log", "log-0011"),
    ("log", "log-0103"),
    ("span", "4bf92f3577b34da6a3ce929d0e0e4736:00f067aa0ba902b7"),
    ("span", "a1b2c3d4e5f60718"),
    ("span", "0f1e2d3c4b5a6978"),
    ("commit", "9c1e2b4"),
})


class _FixedResolver:
    def __init__(self, known: frozenset[tuple[str, str]]) -> None:
        self._known = known

    def resolves(self, source_type: str, source_id: str) -> bool:
        return (source_type, source_id) in self._known


def _split_frontmatter(text: str) -> tuple[dict, str]:
    match = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n(.*)$", text, re.DOTALL)
    assert match, "SKILL.md must start with YAML frontmatter"
    return yaml.safe_load(match.group(1)), match.group(2)


@pytest.fixture(scope="module")
def skill() -> tuple[dict, str]:
    return _split_frontmatter(SKILL_MD.read_text(encoding="utf-8"))


def test_frontmatter_name_matches_folder_and_description_is_trigger(skill) -> None:
    meta, _ = skill
    assert meta["name"] == SKILL_DIR.name == "rca-triage"
    assert meta["description"].startswith("Use when")


def test_lists_every_base_step_in_order(skill) -> None:
    _, body = skill
    ids = PlaybookLoader.base().step_ids
    positions = [body.find(f"`{sid}`") for sid in ids]
    assert all(p >= 0 for p in positions), dict(zip(ids, positions))
    assert positions == sorted(positions), "base steps must appear in playbook order"
    # Each base step has its own numbered heading, in order.
    headings = re.findall(r"^### (\d)\. `([a-z_]+)`", body, re.MULTILINE)
    assert headings == [(str(i), sid) for i, sid in enumerate(ids, start=1)]


def test_lists_every_base_category(skill) -> None:
    _, body = skill
    for category in PlaybookLoader.base().category_ids:
        assert f"`{category}`" in body, category


def test_references_document_every_step_and_category() -> None:
    playbook = (SKILL_DIR / "references" / "playbook.md").read_text(encoding="utf-8")
    categories = (SKILL_DIR / "references" / "failure-categories.md").read_text(encoding="utf-8")
    base = PlaybookLoader.base()
    for sid in base.step_ids:
        assert f"`{sid}`" in playbook, sid
    for cid in base.category_ids:
        assert f"## `{cid}`" in categories, cid


def test_referenced_resources_exist(skill) -> None:
    _, body = skill
    referenced = set(re.findall(r"`((?:assets|references)/[^`]+)`", body))
    assert {"assets/rca.schema.json", "references/evidence-rules.md"} <= referenced
    for rel in referenced:
        assert (SKILL_DIR / rel).exists(), rel


def test_states_evidence_rules(skill) -> None:
    _, body = skill
    assert "at least two" in body
    assert "rejected_because" in body
    assert "unavailable_evidence_categories" in body


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_reference_example_passes_validator(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    validator = RcaValidator(_FixedResolver(EXAMPLE_ARTEFACTS), PlaybookLoader.base())
    assert validator.validate(doc) == []


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_reference_example_fails_when_evidence_does_not_resolve(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    errors = RcaValidator(_FixedResolver(frozenset()), PlaybookLoader.base()).validate(doc)
    assert errors and {e.rule for e in errors} == {"evidence_resolution"}


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_reference_markdown_matches_renderer(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    md_path = path.with_name(path.name.replace(".rca.json", ".rca.md"))
    assert md_path.read_text(encoding="utf-8") == render_markdown(doc)


def test_examples_cover_both_recommendations() -> None:
    assert len(EXAMPLES) >= 2
    recs = {json.loads(p.read_text(encoding="utf-8"))["recommendation"] for p in EXAMPLES}
    assert recs == {"draft_fix", "manual_investigation"}
