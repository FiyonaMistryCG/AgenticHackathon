"""Unit tests for incident intake and run identifiers (task 8.1, Req 2.1-2.3).

All alerts and tickets below are synthetic.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from incident_to_fix.run import (
    REQUIRED_FIELDS,
    RUN_ID_PATTERN,
    IncidentValidationError,
    RunIdCollisionError,
    allocate_run_id,
    format_run_id,
    is_valid_run_id,
    parse_alert_json,
    parse_incident,
    parse_run_id_timestamp,
    parse_ticket_markdown,
    render_alert_json,
    render_ticket_markdown,
)

SCHEMA = Path(__file__).resolve().parents[1] / ".apm/skills/rca-triage/assets/rca.schema.json"
TS = datetime(2026, 1, 15, 9, 58, 2, tzinfo=UTC)

ALERT = {
    "incident_id": "INC-002",
    "timestamp": "2026-01-15T09:58:02Z",
    "service": "FulfilmentWorker",
    "description": "OrderPlaced messages are dead-lettered after deserialisation failures.",
    "correlation_ids": ["4bf92f3577b34da6a3ce929d0e0e4736", "ord-1001"],
    "severity": "Sev2",
}

TICKET = """# INC-002: Orders stuck in fulfilment

- **Service:** FulfilmentWorker
- **Timestamp:** 2026-01-15T10:58:02+01:00
- **Severity:** Sev2
- **Correlation IDs:** 4bf92f3577b34da6a3ce929d0e0e4736, ord-1001

## Description

OrderPlaced messages are dead-lettered after deserialisation failures.

## Notes
- Owner: synthetic-oncall
"""


# --------------------------------------------------------------------- alerts


def test_alert_json_parses_flat_payload() -> None:
    inc = parse_incident(json.dumps(ALERT))
    assert inc.source_format == "alert_json"
    assert (inc.incident_id, inc.service, inc.severity) == ("INC-002", "FulfilmentWorker", "Sev2")
    assert inc.timestamp == TS
    assert inc.correlation_ids == ALERT["correlation_ids"]


def test_alert_mapping_and_camel_case_aliases() -> None:
    inc = parse_incident(
        {"alertId": "INC-009", "firedAt": "2026-01-15T09:58:02Z", "serviceName": "OrderService",
         "summary": "5xx spike", "correlationId": "ord-7"}
    )
    assert (inc.incident_id, inc.service, inc.description) == ("INC-009", "OrderService", "5xx spike")
    assert inc.correlation_ids == ["ord-7"]


def test_alert_azure_common_schema() -> None:
    payload = {
        "schemaId": "azureMonitorCommonAlertSchema",
        "data": {"essentials": {
            "alertId": "/subscriptions/00000000-0000-0000-0000-000000000000/alerts/abc",
            "alertRule": "FulfilmentWorker DLQ depth",
            "severity": "Sev2",
            "firedDateTime": "2026-01-15T09:58:02.123456Z",
            "configurationItems": ["fulfilmentworker"],
        }},
    }
    inc = parse_alert_json(payload)
    assert inc.service == "fulfilmentworker"
    assert inc.description == "FulfilmentWorker DLQ depth"
    assert inc.timestamp.tzinfo is not None


@pytest.mark.parametrize("drop", [(), ("incident_id",), ("timestamp", "description"), REQUIRED_FIELDS])
def test_alert_missing_fields_are_all_listed(drop: tuple[str, ...]) -> None:
    payload = {k: v for k, v in ALERT.items() if k not in drop}
    if not drop:
        parse_incident(payload)
        return
    with pytest.raises(IncidentValidationError) as err:
        parse_incident(payload)
    assert err.value.missing_fields == tuple(f for f in REQUIRED_FIELDS if f in drop)
    for field in drop:
        assert field in str(err.value)


def test_blank_and_null_values_count_as_missing() -> None:
    with pytest.raises(IncidentValidationError) as err:
        parse_incident({**ALERT, "service": "   ", "description": None})
    assert err.value.missing_fields == ("service", "description")


@pytest.mark.parametrize("ts", ["yesterday", "2026-01-15T09:58:02"])
def test_invalid_or_naive_timestamp_rejected(ts: str) -> None:
    with pytest.raises(IncidentValidationError) as err:
        parse_incident({**ALERT, "timestamp": ts})
    assert err.value.missing_fields == ()
    assert "timestamp" in err.value.invalid_fields


@pytest.mark.parametrize("raw", ["{not json", "[1, 2]", 42])
def test_bad_payload_shapes_rejected(raw: object) -> None:
    with pytest.raises(IncidentValidationError):
        parse_incident(raw)  # type: ignore[arg-type]


# -------------------------------------------------------------------- tickets


def test_ticket_markdown_parses_and_normalises_to_utc() -> None:
    inc = parse_incident(TICKET)
    assert inc.source_format == "ticket_markdown"
    assert inc.incident_id == "INC-002"
    assert inc.timestamp == TS and inc.timestamp.utcoffset() == timedelta(0)
    assert inc.description == ALERT["description"]
    assert inc.correlation_ids == ALERT["correlation_ids"]


def test_plain_text_ticket() -> None:
    text = (
        "Incident ID: INC-004\nService: FulfilmentWorker\nTimestamp: 2026-01-15T09:58:02Z\n"
        "Description: InventoryApi 503s fail orders\n"
    )
    inc = parse_ticket_markdown(text)
    assert (inc.incident_id, inc.description) == ("INC-004", "InventoryApi 503s fail orders")


def test_ticket_missing_fields_listed() -> None:
    with pytest.raises(IncidentValidationError) as err:
        parse_incident("# Something broke\n\n- **Severity:** Sev3\n")
    assert err.value.missing_fields == REQUIRED_FIELDS


def test_both_formats_parse_to_equivalent_incidents() -> None:
    a = parse_incident(json.dumps(ALERT))
    t = parse_incident(TICKET)
    assert a.model_dump(exclude={"source_format"}) == t.model_dump(exclude={"source_format"})


def test_render_round_trip() -> None:
    inc = parse_incident(ALERT)
    assert parse_incident(render_alert_json(inc)) == inc
    t = parse_incident(render_ticket_markdown(inc))
    assert t.model_dump(exclude={"source_format"}) == inc.model_dump(exclude={"source_format"})


# -------------------------------------------------------------------- run ids


def test_run_id_pattern_matches_rca_schema() -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["properties"]["run_id"]["pattern"] == RUN_ID_PATTERN


def test_format_run_id_uses_utc() -> None:
    local = datetime(2026, 1, 15, 11, 15, 0, tzinfo=timezone(timedelta(hours=1)))
    run_id = format_run_id(local, "7f3a9b2c")
    assert run_id == "run_20260115T101500Z_7f3a9b2c"
    assert parse_run_id_timestamp(run_id) == datetime(2026, 1, 15, 10, 15, tzinfo=UTC)
    with pytest.raises(ValueError):
        format_run_id(datetime(2026, 1, 15), "7f3a9b2c")
    with pytest.raises(ValueError):
        format_run_id(local, "7f3a")


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("run_20260115T101500Z_7f3a9b2c", True),
        ("run_20260115T101500Z_7f3a", False),  # design sample; does not match stated format
        ("run_20261315T101500Z_7f3a9b2c", False),  # month 13
        ("run_20260115T101500Z_7F3A9B2C", False),
        (None, False),
    ],
)
def test_is_valid_run_id(value: object, ok: bool) -> None:
    assert is_valid_run_id(value) is ok


def test_allocate_run_id_reserves_directory_and_is_unique(tmp_path: Path) -> None:
    ids = {allocate_run_id(tmp_path) for _ in range(50)}
    assert len(ids) == 50
    for run_id in ids:
        assert re.match(RUN_ID_PATTERN, run_id)
        assert (tmp_path / run_id).is_dir()


def test_allocate_run_id_skips_existing_directories(tmp_path: Path) -> None:
    clock = lambda: TS  # noqa: E731
    (tmp_path / format_run_id(TS, "aaaaaaaa")).mkdir()
    suffixes = iter(["aaaaaaaa", "bbbbbbbb"])
    run_id = allocate_run_id(tmp_path, clock=clock, suffix_source=lambda: next(suffixes))
    assert run_id == "run_20260115T095802Z_bbbbbbbb"


def test_allocate_run_id_raises_when_every_attempt_collides(tmp_path: Path) -> None:
    (tmp_path / format_run_id(TS, "aaaaaaaa")).mkdir()
    with pytest.raises(RunIdCollisionError):
        allocate_run_id(tmp_path, clock=lambda: TS, suffix_source=lambda: "aaaaaaaa", max_attempts=3)
