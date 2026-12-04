"""Unit tests for RCA schema assets and the playbook loader (task 7.1).

Requirements: 6.1, 6.2, 6.5, 6.6, 7.2
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from incident_to_fix.config import ConfigError, PlaybookConfig
from incident_to_fix.rca import (
    PlaybookError,
    PlaybookLoader,
    assets_dir,
    load_playbook_extension_schema,
    load_rca_schema,
    rca_schema_validator,
)

REQUIRED_RCA_FIELDS = {
    "schema_version", "run_id", "incident_id", "ai_generated", "model_id", "validity",
    "summary", "failure_category", "root_cause", "affected_components", "timeline",
    "evidence", "alternative_hypotheses", "confidence", "suspected_commits",
    "recommended_fix", "unavailable_evidence_categories", "recommendation",
}

SAMPLE_RCA = {
    "schema_version": "1.0",
    "run_id": "run_20260115T101500Z_7f3a9b2c",
    "incident_id": "INC-002",
    "ai_generated": True,
    "model_id": "azure-openai/gpt-4o-2024-08-06",
    "validity": "valid",
    "summary": "Consumer fails to deserialise OrderPlaced after field rename.",
    "failure_category": "message_contract_mismatch",
    "root_cause": {"statement": "customerId renamed to customerRef", "evidence_ids": ["E1", "E2"]},
    "affected_components": ["FulfilmentWorker/OrderConsumer"],
    "timeline": [{"ts": "2026-01-15T09:58:02Z", "event": "first DLQ message", "evidence_ids": ["E1"]}],
    "evidence": [
        {"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042", "excerpt": "..."},
        {"id": "E2", "source_type": "commit", "source_id": "9c1e2b4", "excerpt": "..."},
    ],
    "alternative_hypotheses": [{"hypothesis": "broker outage", "rejected_because": "no 5xx"}],
    "confidence": 0.82,
    "suspected_commits": [
        {"commit_id": "9c1e2b4", "rank": 1, "rationale": "renames field", "matched_terms": ["OrderPlaced.cs"]}
    ],
    "recommended_fix": {"description": "restore field name", "files": ["src/Shared.Contracts/OrderPlaced.cs"]},
    "unavailable_evidence_categories": [],
    "recommendation": "draft_fix",
}

BASE_STEP_IDS = (
    "scope_determination", "evidence_collection", "hypothesis_generation",
    "hypothesis_validation", "root_cause_selection", "fix_recommendation",
)
BASE_CATEGORY_IDS = {
    "code_defect", "configuration_error", "dependency_failure",
    "message_contract_mismatch", "resource_exhaustion", "unknown",
}


@pytest.fixture(scope="module")
def loader() -> PlaybookLoader:
    return PlaybookLoader()


# --------------------------------------------------------------------- schema assets


def test_assets_are_packaged_in_skill_folder():
    d = assets_dir()
    assert d.parts[-3:] == ("skills", "rca-triage", "assets")
    for name in ("rca.schema.json", "playbook-extension.schema.json", "playbook-extension.example.yaml"):
        assert (d / name).is_file(), name


def test_schemas_are_valid_draft_2020_12():
    # load_* runs Draft202012Validator.check_schema
    load_rca_schema()
    load_playbook_extension_schema()


def test_rca_schema_requires_every_design_field():
    schema = load_rca_schema()
    assert set(schema["required"]) == REQUIRED_RCA_FIELDS
    assert set(schema["properties"]) == REQUIRED_RCA_FIELDS
    assert schema["additionalProperties"] is False


def test_sample_rca_is_schema_valid():
    assert list(rca_schema_validator().iter_errors(SAMPLE_RCA)) == []


@pytest.mark.parametrize("field", sorted(REQUIRED_RCA_FIELDS))
def test_missing_field_is_schema_invalid(field):
    doc = copy.deepcopy(SAMPLE_RCA)
    del doc[field]
    assert not rca_schema_validator().is_valid(doc)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(confidence=1.5),
        lambda d: d.update(confidence=-0.1),
        lambda d: d["root_cause"].update(evidence_ids=["E1"]),
        lambda d: d.update(alternative_hypotheses=[]),
        lambda d: d["alternative_hypotheses"][0].update(rejected_because=""),
        lambda d: d.update(ai_generated=False),
        lambda d: d.update(recommendation="merge"),
        lambda d: d.update(unavailable_evidence_categories=["logs"]),
        lambda d: d.update(extra_field=1),
    ],
)
def test_structural_violations_are_schema_invalid(mutate):
    doc = copy.deepcopy(SAMPLE_RCA)
    mutate(doc)
    assert not rca_schema_validator().is_valid(doc)


def test_schema_accepts_extension_category_shape():
    # Category membership is a semantic rule (merged set), not a schema enum.
    doc = copy.deepcopy(SAMPLE_RCA)
    doc["failure_category"] = "feature_flag_misconfiguration"
    assert rca_schema_validator().is_valid(doc)


# --------------------------------------------------------------------- base playbook


def test_base_playbook_ordered_steps_and_categories(loader):
    pb = loader.load(None)
    assert pb.step_ids == BASE_STEP_IDS
    assert pb.category_ids == BASE_CATEGORY_IDS


def test_load_from_config_without_extension_returns_base(loader):
    assert loader.load_from_config(PlaybookConfig()) == PlaybookLoader.base()


# --------------------------------------------------------------------- extension merge


def test_example_extension_merges_steps_and_categories(loader):
    pb = loader.load(assets_dir() / "playbook-extension.example.yaml")
    assert pb.step_ids == (
        "scope_determination", "evidence_collection", "feature_flag_review",
        "hypothesis_generation", "hypothesis_validation", "root_cause_selection",
        "fix_recommendation", "regulatory_impact_note",
    )
    assert pb.category_ids == BASE_CATEGORY_IDS | {"feature_flag_misconfiguration", "data_quality"}
    assert {s.source for s in pb.steps if s.id == "feature_flag_review"} == {"extension"}


def test_steps_sharing_an_anchor_keep_file_order(loader):
    ext = {
        "version": 1,
        "steps": [
            {"id": "a", "title": "A", "instructions": "a", "after": "scope_determination"},
            {"id": "b", "title": "B", "instructions": "b", "after": "scope_determination"},
            {"id": "c", "title": "C", "instructions": "c", "after": "a"},
        ],
    }
    pb = loader.merge(ext)
    assert pb.step_ids[:5] == ("scope_determination", "a", "c", "b", "evidence_collection")
    # Base order is preserved as a subsequence.
    assert tuple(s for s in pb.step_ids if s in BASE_STEP_IDS) == BASE_STEP_IDS


def test_redeclared_base_category_is_noop(loader):
    pb = loader.merge({"version": 1, "categories": [{"id": "code_defect", "description": "x"}]})
    assert pb.category_ids == BASE_CATEGORY_IDS
    assert len(pb.categories) == len(BASE_CATEGORY_IDS)


def test_load_from_config_resolves_relative_path(loader, tmp_path: Path):
    (tmp_path / "i2f.playbook.yaml").write_text(
        yaml.safe_dump({"version": 1, "categories": [{"id": "data_quality", "description": "d"}]}),
        encoding="utf-8",
    )
    pb = loader.load_from_config(PlaybookConfig(extension="./i2f.playbook.yaml"), base_dir=tmp_path)
    assert "data_quality" in pb.category_ids


@pytest.mark.parametrize(
    "ext, fragment",
    [
        ({"version": 1, "steps": [{"id": "x", "title": "X", "instructions": "x", "after": "nope"}]}, "unknown step"),
        ({"version": 1, "steps": [{"id": "evidence_collection", "title": "X", "instructions": "x"}]}, "duplicate"),
        ({"version": 1, "categories": [{"id": "Bad-Id", "description": "x"}]}, "invalid playbook extension"),
        ({"version": 2}, "invalid playbook extension"),
        ({"version": 1, "unexpected": True}, "invalid playbook extension"),
        (["not", "a", "mapping"], "must be a mapping"),
    ],
)
def test_invalid_extensions_raise_playbook_error(loader, ext, fragment):
    with pytest.raises(PlaybookError, match=fragment):
        loader.merge(ext)


def test_missing_or_malformed_extension_file(loader, tmp_path: Path):
    with pytest.raises(PlaybookError, match="cannot read"):
        loader.load(tmp_path / "absent.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: [1\n", encoding="utf-8")
    with pytest.raises(PlaybookError, match="not valid YAML"):
        loader.load(bad)


def test_playbook_error_is_config_error():
    assert issubclass(PlaybookError, ConfigError)
