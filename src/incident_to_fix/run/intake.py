"""Incident intake: parse alert JSON or ticket Markdown into ``IncidentInput``.

Requirements 2.2 and 2.3.

Accepted inputs (:func:`parse_incident`):

* a mapping, or a string/bytes whose first non-blank character is ``{``: an
  alert payload in JSON. Both a flat payload and the Azure Monitor common alert
  schema (``data.essentials``) are recognised.
* any other string/bytes: a ticket in Markdown or plain text.

Flat alert JSON keys (first match wins, case-insensitive)::

    incident_id   : incident_id, incidentId, id, alert_id, alertId, ticket_id
    timestamp     : timestamp, fired_at, firedAt, firedDateTime, time, ts
    service       : service, service_name, serviceName, component
    description   : description, summary, message, title
    correlation_ids (optional) : correlation_ids, correlationIds, correlation_id
    severity (optional)        : severity, sev

Ticket Markdown::

    # INC-002: Orders stuck in fulfilment          <- optional "<id>: <title>"
    - **Service:** FulfilmentWorker                <- "key: value" lines,
    - **Timestamp:** 2026-01-15T09:58:02Z             bullets and bold optional
    - **Severity:** Sev2
    - **Correlation IDs:** 4bf92f35..., ord-1001

    ## Description
    Free text until the next heading.

An explicit ``Incident ID:`` line overrides the heading identifier. A
``Description:`` line is used when there is no Description section.

Every missing required field (absent, null, or blank) is reported together in
one :class:`IncidentValidationError`; unparseable values are reported in
``invalid_fields``. Timestamps must carry a UTC offset and are normalised to UTC.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from ..models import IncidentInput

__all__ = [
    "REQUIRED_FIELDS",
    "IncidentValidationError",
    "parse_alert_json",
    "parse_incident",
    "parse_ticket_markdown",
    "render_alert_json",
    "render_ticket_markdown",
]

#: Required Incident_Input fields, in reporting order (Req 2.2).
REQUIRED_FIELDS: tuple[str, ...] = ("incident_id", "timestamp", "service", "description")


class IncidentValidationError(ValueError):
    """The Incident_Input was rejected; lists every missing or invalid field."""

    def __init__(
        self,
        missing_fields: tuple[str, ...] | list[str] = (),
        invalid_fields: Mapping[str, str] | None = None,
    ) -> None:
        self.missing_fields: tuple[str, ...] = tuple(missing_fields)
        self.invalid_fields: dict[str, str] = dict(invalid_fields or {})
        parts: list[str] = []
        if self.missing_fields:
            parts.append("missing required fields: " + ", ".join(self.missing_fields))
        if self.invalid_fields:
            parts.append(
                "invalid fields: "
                + "; ".join(f"{k} ({v})" for k, v in self.invalid_fields.items())
            )
        super().__init__("Incident input rejected: " + "; ".join(parts or ["unknown error"]))


# ---------------------------------------------------------------------------
# Shared field handling
# ---------------------------------------------------------------------------

_ALERT_KEYS: dict[str, tuple[str, ...]] = {
    "incident_id": ("incident_id", "incidentid", "id", "alert_id", "alertid", "ticket_id"),
    "timestamp": ("timestamp", "fired_at", "firedat", "fireddatetime", "time", "ts"),
    "service": ("service", "service_name", "servicename", "component"),
    "description": ("description", "summary", "message", "title"),
    "correlation_ids": ("correlation_ids", "correlationids", "correlation_id", "correlationid"),
    "severity": ("severity", "sev"),
}


def _blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        ts = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith(("z", "Z")):
            text = text[:-1] + "+00:00"
        try:
            ts = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("not an ISO 8601 timestamp") from None
    else:
        raise ValueError("not an ISO 8601 timestamp")
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return ts.astimezone(UTC)


def _as_id_list(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    out: list[str] = []
    for item in items:
        s = str(item).strip()
        if s and s not in out:
            out.append(s)
    return out


def _build(fields: Mapping[str, Any], source_format: str) -> IncidentInput:
    missing = [f for f in REQUIRED_FIELDS if _blank(fields.get(f))]
    invalid: dict[str, str] = {}
    timestamp: datetime | None = None
    if "timestamp" not in missing:
        try:
            timestamp = _parse_timestamp(fields["timestamp"])
        except ValueError as exc:
            invalid["timestamp"] = str(exc)
    for name in ("incident_id", "service", "description"):
        if name not in missing and not isinstance(fields[name], (str, int)):
            invalid[name] = "must be a string"
    if missing or invalid:
        raise IncidentValidationError(missing, invalid)
    severity = fields.get("severity")
    return IncidentInput(
        incident_id=str(fields["incident_id"]).strip(),
        timestamp=timestamp,
        service=str(fields["service"]).strip(),
        description=str(fields["description"]).strip(),
        source_format=source_format,
        correlation_ids=_as_id_list(fields.get("correlation_ids")),
        severity=None if _blank(severity) else str(severity).strip(),
    )


# ---------------------------------------------------------------------------
# Alert JSON
# ---------------------------------------------------------------------------


def _pick(payload: Mapping[str, Any], names: tuple[str, ...]) -> Any:
    lowered = {str(k).lower(): v for k, v in payload.items()}
    for name in names:
        if name in lowered and not _blank(lowered[name]):
            return lowered[name]
    return None


def _from_azure_common_schema(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    data = payload.get("data")
    essentials = data.get("essentials") if isinstance(data, Mapping) else None
    if not isinstance(essentials, Mapping):
        return None
    items = essentials.get("configurationItems") or essentials.get("alertTargetIDs") or []
    service = items[0] if isinstance(items, list) and items else None
    if isinstance(service, str) and "/" in service:
        service = service.rstrip("/").rsplit("/", 1)[-1]
    return {
        "incident_id": essentials.get("alertId"),
        "timestamp": essentials.get("firedDateTime"),
        "service": service,
        "description": essentials.get("description") or essentials.get("alertRule"),
        "correlation_ids": None,
        "severity": essentials.get("severity"),
    }


def parse_alert_json(payload: str | bytes | Mapping[str, Any]) -> IncidentInput:
    """Parse an alert payload (JSON text or an already-decoded mapping)."""
    if isinstance(payload, (str, bytes)):
        try:
            payload = json.loads(payload)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise IncidentValidationError(invalid_fields={"payload": "not valid JSON"}) from None
    if not isinstance(payload, Mapping):
        raise IncidentValidationError(invalid_fields={"payload": "alert JSON must be an object"})
    fields = _from_azure_common_schema(payload)
    if fields is None:
        fields = {name: _pick(payload, keys) for name, keys in _ALERT_KEYS.items()}
    return _build(fields, "alert_json")


# ---------------------------------------------------------------------------
# Ticket Markdown / text
# ---------------------------------------------------------------------------

_TICKET_KEYS: dict[str, str] = {
    "incident id": "incident_id",
    "incident": "incident_id",
    "id": "incident_id",
    "ticket": "incident_id",
    "ticket id": "incident_id",
    "timestamp": "timestamp",
    "time": "timestamp",
    "reported at": "timestamp",
    "occurred at": "timestamp",
    "service": "service",
    "affected service": "service",
    "description": "description",
    "summary": "description",
    "severity": "severity",
    "correlation ids": "correlation_ids",
    "correlation id": "correlation_ids",
}

_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_FIELD_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:\*\*|__)?\s*([A-Za-z][A-Za-z ]*?)\s*(?::\s*(?:\*\*|__)|(?:\*\*|__)\s*:|:)\s*(.*?)\s*$"
)
_TITLE_ID_RE = re.compile(r"^\[?([A-Za-z][A-Za-z0-9]*-\d+)\]?\s*(?:[:\-\u2013\u2014]\s*(.*))?$")


def parse_ticket_markdown(text: str | bytes) -> IncidentInput:
    """Parse a ticket written in Markdown or plain ``key: value`` text."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise IncidentValidationError(invalid_fields={"payload": "not UTF-8 text"}) from None
    fields: dict[str, Any] = {}
    heading_id: str | None = None
    description_lines: list[str] | None = None
    section_is_description = False

    for line in text.splitlines():
        heading = _HEADING_RE.match(line)
        if heading:
            title = heading.group(2)
            section_is_description = title.strip().lower() in {"description", "summary", "details"}
            if section_is_description:
                description_lines = description_lines or []
            elif heading_id is None and len(heading.group(1)) == 1:
                m = _TITLE_ID_RE.match(title)
                if m:
                    heading_id = m.group(1)
            continue
        if section_is_description:
            description_lines.append(line)  # type: ignore[union-attr]
            continue
        m = _FIELD_RE.match(line)
        if m:
            key = _TICKET_KEYS.get(m.group(1).strip().lower())
            if key and key not in fields and m.group(2):
                fields[key] = m.group(2)

    if description_lines is not None:
        section = "\n".join(description_lines).strip()
        if section:
            fields["description"] = section
    if _blank(fields.get("incident_id")) and heading_id:
        fields["incident_id"] = heading_id
    return _build(fields, "ticket_markdown")


# ---------------------------------------------------------------------------
# Dispatch and rendering
# ---------------------------------------------------------------------------


def parse_incident(raw: str | bytes | Mapping[str, Any]) -> IncidentInput:
    """Parse an Incident_Input in either supported format (Req 2.3)."""
    if isinstance(raw, Mapping):
        return parse_alert_json(raw)
    if isinstance(raw, (str, bytes)):
        head = raw.lstrip()[:1]
        if head in ("{", b"{"):
            return parse_alert_json(raw)
        return parse_ticket_markdown(raw)
    raise IncidentValidationError(
        invalid_fields={"payload": "expected alert JSON or ticket Markdown text"}
    )


def _iso(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def render_alert_json(incident: IncidentInput) -> str:
    """Render an incident as flat alert JSON accepted by :func:`parse_alert_json`."""
    doc: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "timestamp": _iso(incident.timestamp),
        "service": incident.service,
        "description": incident.description,
        "correlation_ids": list(incident.correlation_ids),
    }
    if incident.severity is not None:
        doc["severity"] = incident.severity
    return json.dumps(doc, indent=2, ensure_ascii=False)


def render_ticket_markdown(incident: IncidentInput) -> str:
    """Render an incident as a ticket accepted by :func:`parse_ticket_markdown`."""
    lines = [
        f"# Incident {incident.incident_id}",
        "",
        f"- **Incident ID:** {incident.incident_id}",
        f"- **Service:** {incident.service}",
        f"- **Timestamp:** {_iso(incident.timestamp)}",
    ]
    if incident.severity is not None:
        lines.append(f"- **Severity:** {incident.severity}")
    if incident.correlation_ids:
        lines.append(f"- **Correlation IDs:** {', '.join(incident.correlation_ids)}")
    lines += ["", "## Description", "", incident.description, ""]
    return "\n".join(lines)
