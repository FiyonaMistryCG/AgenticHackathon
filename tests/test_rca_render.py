"""Unit tests for the RCA Markdown renderer (task 7.6).

Requirements: 7.1, 7.7, 17.1
"""

from __future__ import annotations

import copy

from incident_to_fix.rca import from_json, render_markdown, render_rca, to_json
from incident_to_fix.rca.render import FIELD_ORDER, NONE
from tests.test_rca_validator import make_rca


def test_every_schema_field_has_a_section() -> None:
    md = render_markdown(make_rca())
    for key in FIELD_ORDER:
        assert f"({key})" in md, key


def test_banner_names_model_and_run() -> None:
    doc = make_rca()
    md = render_markdown(doc)
    head = md.split("## ")[0]
    assert "AI-generated" in head
    assert doc["model_id"] in head
    assert doc["run_id"] in head


def test_values_are_rendered_verbatim() -> None:
    doc = make_rca()
    md = render_markdown(doc)
    for value in (
        doc["summary"], doc["root_cause"]["statement"], "E1, E2", "0.82",
        "msg-0042", "other queues healthy", "renames field", "OrderPlaced.cs",
        "src/Shared.Contracts/OrderPlaced.cs", "2026-01-15T09:58:02Z", "draft_fix",
    ):
        assert value in md, value


def test_empty_values_render_as_none() -> None:
    md = render_markdown(make_rca())
    section = md.split("(unavailable_evidence_categories)")[1].split("## ")[0]
    assert NONE in section
    # Empty excerpt on E3 renders as None.
    assert f"Excerpt (excerpt): {NONE}" in md


def test_excerpt_with_backticks_keeps_fence_intact() -> None:
    doc = make_rca()
    doc["evidence"][0]["excerpt"] = "line1\n```\nline3"
    md = render_markdown(doc)
    assert "````text\nline1\n```\nline3\n````" in md


def test_typed_report_and_mapping_render_identically() -> None:
    doc = make_rca()
    assert render_markdown(from_json(to_json(doc))) == render_markdown(doc)


def test_partial_invalid_report_renders_with_none_and_extras() -> None:
    doc = copy.deepcopy(make_rca())
    doc["validity"] = "invalid"
    del doc["summary"]
    doc["unexpected"] = "kept"
    md = render_markdown(doc)
    assert "INVALID" in md
    assert md.split("(summary)")[1].split("## ")[0].strip() == NONE
    assert "- unexpected: kept" in md


def test_render_rca_produces_json_and_markdown() -> None:
    out = render_rca(make_rca())
    assert out.json == to_json(make_rca())
    assert out.markdown == render_markdown(make_rca())
