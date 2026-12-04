"""Unit tests for RcaValidator, EvidenceResolver, and canonical RCA serialisation (task 7.3).

Requirements: 6.3, 6.4, 7.2, 7.6, 7.8
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta

import pytest

from incident_to_fix.adapters.base import AdapterError
from incident_to_fix.models import Commit, DlqMessage, InvestigationScope, LogEntry, Span
from incident_to_fix.rca import (
    ArtefactIndex,
    EvidenceResolver,
    PlaybookLoader,
    RcaParseError,
    RcaReport,
    RcaValidator,
    from_json,
    to_json,
)

T0 = datetime(2026, 1, 15, 9, 58, tzinfo=UTC)

LOG = LogEntry(
    id="log-0007", ts=T0, service="FulfilmentWorker", component="OrderConsumer",
    level="Error", message="deserialisation failed", exception_type="JsonException",
    trace_id="4bf92f3577b34da6a3ce929d0e0e4736", span_id="00f067aa0ba902b7",
)
SPAN = Span(
    trace_id="4bf92f3577b34da6a3ce929d0e0e4736", span_id="00f067aa0ba902b7",
    service="FulfilmentWorker", operation="OrderPlaced process", start=T0,
    end=T0 + timedelta(milliseconds=5), status="ERROR", status_description="boom",
)
DLQ = DlqMessage(
    message_id="msg-0042", entity="orders/$DeadLetterQueue", enqueued_at=T0,
    delivery_count=10, dead_letter_reason="MaxDeliveryCountExceeded", body="{}",
)
COMMIT = Commit(
    commit_id="9c1e2b4f00112233445566778899aabbccddeeff", author_alias="dev-a",
    timestamp=T0 - timedelta(days=1), message="rename field",
    changed_files=["src/Shared.Contracts/OrderPlaced.cs"],
)


def make_rca() -> dict:
    return {
        "schema_version": "1.0",
        "run_id": "run_20260115T101500Z_7f3a9b2c",
        "incident_id": "INC-002",
        "ai_generated": True,
        "model_id": "azure-openai/gpt-4o-2024-08-06",
        "validity": "valid",
        "summary": "Consumer fails to deserialise OrderPlaced after field rename.",
        "failure_category": "message_contract_mismatch",
        "root_cause": {"statement": "customerId renamed", "evidence_ids": ["E1", "E2"]},
        "affected_components": ["FulfilmentWorker/OrderConsumer"],
        "timeline": [{"ts": "2026-01-15T09:58:02Z", "event": "first DLQ", "evidence_ids": ["E1"]}],
        "evidence": [
            {"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042", "excerpt": "x"},
            {"id": "E2", "source_type": "log", "source_id": "log-0007", "excerpt": "y"},
            {"id": "E3", "source_type": "span", "source_id": "00f067aa0ba902b7", "excerpt": ""},
            {"id": "E4", "source_type": "commit", "source_id": "9c1e2b4", "excerpt": "diff"},
        ],
        "alternative_hypotheses": [
            {"hypothesis": "broker outage", "rejected_because": "other queues healthy"}
        ],
        "confidence": 0.82,
        "suspected_commits": [
            {"commit_id": "9c1e2b4", "rank": 1, "rationale": "renames field",
             "matched_terms": ["OrderPlaced.cs"]}
        ],
        "recommended_fix": {"description": "restore name",
                            "files": ["src/Shared.Contracts/OrderPlaced.cs"]},
        "unavailable_evidence_categories": [],
        "recommendation": "draft_fix",
    }


@pytest.fixture()
def index() -> ArtefactIndex:
    return ArtefactIndex(logs=[LOG], spans=[SPAN], dlq_messages=[DLQ], commits=[COMMIT])


@pytest.fixture()
def validator(index: ArtefactIndex) -> RcaValidator:
    return RcaValidator(index)


def rules(errors) -> set[str]:
    return {e.rule for e in errors}


# ------------------------------------------------------------------ validator


def test_valid_rca_is_accepted(validator: RcaValidator) -> None:
    assert validator.validate(make_rca()) == []
    assert validator.is_valid(make_rca())


@pytest.mark.parametrize("field", sorted(make_rca().keys()))
def test_every_required_field_is_enforced(validator: RcaValidator, field: str) -> None:
    doc = make_rca()
    del doc[field]
    assert "schema" in rules(validator.validate(doc))


def test_root_cause_must_cite_two_existing_evidence_items(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["root_cause"]["evidence_ids"] = ["E1", "E99"]  # schema-valid, E99 dangling
    errors = validator.validate(doc)
    assert rules(errors) == {"root_cause_evidence"}
    assert any(e.path == "/root_cause/evidence_ids/1" for e in errors)


def test_root_cause_with_one_citation_fails(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["root_cause"]["evidence_ids"] = ["E1"]
    assert {"schema", "root_cause_evidence"} <= rules(validator.validate(doc))


def test_alternative_hypotheses_required_with_reason(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["alternative_hypotheses"] = []
    assert "alternative_hypotheses" in rules(validator.validate(doc))
    doc["alternative_hypotheses"] = [{"hypothesis": "h", "rejected_because": "   "}]
    assert rules(validator.validate(doc)) == {"alternative_hypotheses"}


@pytest.mark.parametrize("value", [-0.01, 1.01, True, "0.5"])
def test_confidence_out_of_range_or_wrong_type(validator: RcaValidator, value) -> None:
    doc = make_rca()
    doc["confidence"] = value
    assert {"schema", "confidence"} <= rules(validator.validate(doc))


@pytest.mark.parametrize("value", [0, 1, 0.0, 1.0, 0.6])
def test_confidence_boundaries_accepted(validator: RcaValidator, value) -> None:
    doc = make_rca()
    doc["confidence"] = value
    assert validator.validate(doc) == []


def test_unknown_category_rejected(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["failure_category"] = "cosmic_rays"
    assert rules(validator.validate(doc)) == {"failure_category"}


def test_extension_category_accepted_with_merged_playbook(index: ArtefactIndex) -> None:
    playbook = PlaybookLoader().merge(
        {"version": 1, "categories": [{"id": "data_corruption", "description": "Bad data."}]}
    )
    doc = make_rca()
    doc["failure_category"] = "data_corruption"
    assert RcaValidator(index).validate(doc) != []
    assert RcaValidator(index, playbook).validate(doc) == []


def test_unresolvable_evidence_rejected(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["evidence"][2]["source_id"] = "ffffffffffffffff"
    errors = validator.validate(doc)
    assert rules(errors) == {"evidence_resolution"}
    assert errors[0].path == "/evidence/2"


def test_non_object_document_reports_schema_error(validator: RcaValidator) -> None:
    assert rules(validator.validate([1, 2])) == {"schema"}


def test_additional_property_rejected(validator: RcaValidator) -> None:
    doc = make_rca()
    doc["approval_bypass"] = True
    assert "schema" in rules(validator.validate(doc))


# ------------------------------------------------------------------ resolver


def test_artefact_index_resolution_rules(index: ArtefactIndex) -> None:
    assert isinstance(index, EvidenceResolver)
    assert index.resolves("log", "log-0007")
    assert not index.resolves("log", "msg-0042")  # wrong source type
    assert index.resolves("span", "00f067aa0ba902b7")
    assert index.resolves("span", f"{SPAN.trace_id}:{SPAN.span_id}")
    assert index.resolves("dlq_message", "msg-0042")
    assert index.resolves("commit", COMMIT.commit_id)
    assert index.resolves("commit", "9C1E2B4")  # case-insensitive prefix
    assert not index.resolves("commit", "9c1e2b")  # prefix too short
    assert not index.resolves("unknown", "x")


def test_ambiguous_commit_prefix_does_not_resolve() -> None:
    other = COMMIT.model_copy(update={"commit_id": "9c1e2b4aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    idx = ArtefactIndex(commits=[COMMIT, other])
    assert not idx.resolves("commit", "9c1e2b4")
    assert idx.resolves("commit", "9c1e2b4f")


class _Telemetry:
    name = "mock-telemetry"

    def query_logs(self, scope):
        return [LOG]

    def query_traces(self, scope):
        return [SPAN]


class _BrokenDlq:
    name = "mock-dlq"

    def peek_dead_letters(self, scope):
        raise ConnectionError("refused")


class _SourceControl:
    name = "mock-git"

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def list_commits(self, services, since, until):
        self.calls.append((services, since, until))
        return [COMMIT]

    def diff(self, commit_id, paths=None):
        return ""


def test_from_adapters_indexes_results_and_records_failures() -> None:
    scope = InvestigationScope(
        run_id="run_20260115T101500Z_7f3a9b2c", window_start=T0 - timedelta(hours=1),
        window_end=T0 + timedelta(hours=1), services=["FulfilmentWorker"], queues=["orders"],
        correlation_ids=[], lookback_days=7,
    )
    sc = _SourceControl()
    idx = ArtefactIndex.from_adapters(
        scope, telemetry=_Telemetry(), dead_letter=_BrokenDlq(), source_control=sc
    )
    assert idx.resolves("log", "log-0007") and idx.resolves("span", SPAN.span_id)
    assert idx.resolves("commit", COMMIT.commit_id)
    assert not idx.resolves("dlq_message", "msg-0042")
    err = idx.unavailable["dead_letter"]
    assert isinstance(err, AdapterError) and err.adapter_name == "mock-dlq"
    assert "refused" in err.reason
    _, since, until = sc.calls[0]
    assert until == scope.window_end and since == scope.window_end - timedelta(days=7)


# ------------------------------------------------------------------ serialisation


def test_to_json_is_canonical() -> None:
    text = to_json(make_rca())
    assert text == json.dumps(
        json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def test_round_trip_identity_for_valid_rca() -> None:
    first = to_json(make_rca())
    report = from_json(first)
    assert isinstance(report, RcaReport)
    assert to_json(report) == first
    assert to_json(from_json(to_json(report))) == first


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0.0, "0"), (1.0, "1"), (0.5, "0.5"), (1e-05, "0.00001"), (1.234e-06, "0.000001234"),
     (1e-07, "1e-7"), (0.1 + 0.2, "0.30000000000000004")],
)
def test_number_formatting_is_ecmascript_style(value: float, expected: str) -> None:
    doc = make_rca()
    doc["confidence"] = value
    text = to_json(doc)
    assert f'"confidence":{expected},' in text
    assert to_json(from_json(text)) == text


def test_from_json_rejects_duplicate_keys() -> None:
    text = to_json(make_rca())
    dup = text[:-1] + ',"summary":"again"}'
    with pytest.raises(RcaParseError, match="duplicate"):
        from_json(dup)


def test_from_json_rejects_nan_unknown_fields_and_coercion() -> None:
    base = make_rca()
    with pytest.raises(RcaParseError):
        from_json(to_json(base).replace('"confidence":0.82', '"confidence":NaN'))
    extra = copy.deepcopy(base)
    extra["extra"] = 1
    with pytest.raises(RcaParseError):
        from_json(json.dumps(extra))
    coerced = copy.deepcopy(base)
    coerced["suspected_commits"][0]["rank"] = "1"
    with pytest.raises(RcaParseError):
        from_json(json.dumps(coerced))
    with pytest.raises(RcaParseError):
        from_json("{not json")
