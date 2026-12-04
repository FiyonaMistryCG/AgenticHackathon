"""Azure telemetry (Application Insights) and Service Bus dead-letter adapters (Req 4.5, 14.4-14.7).

* :class:`AppInsightsTelemetryAdapter` runs KQL over the classic Application Insights
  tables ``traces``, ``exceptions``, ``requests`` and ``dependencies`` through
  ``azure-monitor-query``'s ``LogsQueryClient.query_resource`` and maps rows to
  :class:`LogEntry` / :class:`Span`.
* :class:`ServiceBusDeadLetterAdapter` browses the ``$DeadLetterQueue`` sub-queue with
  ``peek_messages`` **only**. It never receives, completes, abandons, defers or
  dead-letters a message, so inspection leaves the queue unchanged (Req 4.5). The SDK
  receiver is wrapped in :class:`_PeekOnlyReceiver`, which exposes nothing but peek.

Credentials come only from ``azure.identity.DefaultAzureCredential`` (managed identity,
environment variables, developer sign-in), never from configuration (Req 14.5). The
Azure SDKs are an optional extra (``uv sync --extra azure``) imported lazily, so the kit
works offline with mock adapters when they are absent. Every SDK or connection failure
is normalised to :class:`AdapterError` (Req 14.7).

Non-secret settings (registry options or environment variables):

* ``appinsights_resource_id`` / ``I2F_APPINSIGHTS_RESOURCE_ID`` - ARM id of the
  Application Insights component.
* ``appinsights_max_rows`` - per-query row cap (default 5000).
* ``servicebus_namespace`` / ``I2F_SERVICEBUS_NAMESPACE`` - fully qualified namespace,
  e.g. ``contoso.servicebus.windows.net``.
* ``servicebus_queues`` - default entities when the scope names none.
* ``servicebus_max_messages`` - per-entity peek cap (default 500).
* ``logs_client`` / ``servicebus_client`` / ``azure_credential`` - injected clients
  (tests use fakes; no network).
"""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from incident_to_fix.adapters.base import AdapterError
from incident_to_fix.adapters.github import _setting
from incident_to_fix.config import I2fConfig
from incident_to_fix.models import DlqMessage, InvestigationScope, LogEntry, Span

__all__ = ["AppInsightsTelemetryAdapter", "ServiceBusDeadLetterAdapter", "kql_string"]

AZURE_EXTRA_HINT = "install the optional Azure dependencies with `uv sync --extra azure`"
DEFAULT_MAX_ROWS = 5000
DEFAULT_MAX_DLQ = 500
PEEK_BATCH = 100
DEAD_LETTER_SUFFIX = "/$DeadLetterQueue"

_SEVERITY = {0: "Debug", 1: "Information", 2: "Warning", 3: "Error", 4: "Critical"}
_RESOURCE_ID = re.compile(r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/[^/]+/[^/]+/[^/]+$", re.I)
_NAMESPACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]*(\.[A-Za-z0-9\-]+)+$")
_ENTITY_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-~]*$")


# --------------------------------------------------------------------------- helpers


def _import(adapter_name: str, module: str) -> Any:
    try:
        return importlib.import_module(module)
    except ImportError:
        raise AdapterError(adapter_name, f"optional dependency '{module}' is not installed; {AZURE_EXTRA_HINT}") from None


def _default_credential(adapter_name: str, options: Mapping[str, Any]) -> Any:
    cred = options.get("azure_credential")
    if cred is not None:
        return cred
    identity = _import(adapter_name, "azure.identity")
    return identity.DefaultAzureCredential()


def kql_string(value: str) -> str:
    """Quote ``value`` as a KQL string literal (prevents KQL injection)."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def _kql_datetime(ts: datetime) -> str:
    return f"datetime({_utc(ts).strftime('%Y-%m-%dT%H:%M:%S.%fZ')})"


def _utc(ts: datetime) -> datetime:
    if ts.tzinfo is None or ts.utcoffset() is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return dict(parsed) if isinstance(parsed, Mapping) else {}
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _to_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return _utc(value)
    return _utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))


def _parent_id(operation_id: str | None, parent: Any) -> str | None:
    """App Insights sets ``operation_ParentId`` to the trace id for root items."""
    p = _text(parent)
    if not p or p == operation_id:
        return None
    # Classic SDK format "|<trace>.<span>." -> span part
    m = re.match(r"^\|[0-9a-fA-F]+\.([0-9a-fA-F]+)\.?$", p)
    return m.group(1) if m else p


def _rows(result: Any, adapter_name: str) -> list[dict[str, Any]]:
    """Flatten a ``LogsQueryResult`` into dict rows; partial/failed results raise."""
    status = getattr(result, "status", None)
    status_text = str(getattr(status, "value", status) or "").lower()
    if status_text and status_text != "success" or getattr(result, "tables", None) is None:
        error = getattr(result, "partial_error", None) or getattr(result, "error", None)
        detail = getattr(error, "message", None) or getattr(error, "code", None) or status_text or "no tables"
        raise AdapterError(adapter_name, f"query did not complete successfully: {detail}")
    out: list[dict[str, Any]] = []
    for table in result.tables or []:
        names = [c if isinstance(c, str) else getattr(c, "name", str(c)) for c in table.columns]
        for row in table.rows:
            values = list(row)
            out.append(dict(zip(names, values, strict=False)))
    return out


def _stack(details: Any) -> list[str]:
    frames: list[str] = []
    for d in _as_list(details)[:1]:
        if not isinstance(d, Mapping):
            continue
        for f in d.get("parsedStack") or []:
            if not isinstance(f, Mapping) or not f.get("method"):
                continue
            frame = f"at {f['method']}"
            if f.get("fileName"):
                frame += f" in {f['fileName']}"
                if f.get("line"):
                    frame += f":line {f['line']}"
            frames.append(frame)
        if not frames and d.get("rawStack"):
            frames = [ln.strip() for ln in str(d["rawStack"]).splitlines() if ln.strip()]
    return frames


# --------------------------------------------------------------------------- App Insights


class AppInsightsTelemetryAdapter:
    """Logs and spans from Application Insights via KQL (Req 3.1, 14.4)."""

    name = "appinsights-telemetry"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self._options = dict(options)
        self._resource_id = _setting(options, "appinsights_resource_id", "I2F_APPINSIGHTS_RESOURCE_ID")
        self._max_rows = int(options.get("appinsights_max_rows") or DEFAULT_MAX_ROWS)
        self._client = options.get("logs_client")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r}, resource_id={self._resource_id!r})"

    def _get_client(self) -> Any:
        if self._client is None:
            query = _import(self.name, "azure.monitor.query")
            self._client = query.LogsQueryClient(_default_credential(self.name, self._options))
        return self._client

    def _resource(self) -> str:
        if not self._resource_id or not _RESOURCE_ID.match(self._resource_id):
            raise AdapterError(self.name, "Application Insights resource not configured (I2F_APPINSIGHTS_RESOURCE_ID)")
        return self._resource_id

    def _filters(self, scope: InvestigationScope, time_col: str = "timestamp") -> str:
        clauses = [f"{time_col} between ({_kql_datetime(scope.window_start)} .. {_kql_datetime(scope.window_end)})"]
        if scope.services:
            clauses.append("cloud_RoleName in (" + ", ".join(kql_string(s) for s in scope.services) + ")")
        return " and ".join(clauses)

    def _query(self, kql: str, scope: InvestigationScope) -> list[dict[str, Any]]:
        resource = self._resource()
        try:
            client = self._get_client()
            result = client.query_resource(
                resource, kql, timespan=(_utc(scope.window_start), _utc(scope.window_end) + timedelta(seconds=1))
            )
            return _rows(result, self.name)
        except AdapterError:
            raise
        except Exception as exc:  # SDK / auth / network errors
            raise AdapterError.from_exception(self.name, exc) from None

    # -- KQL text (public for inspection/tests)

    def logs_queries(self, scope: InvestigationScope) -> tuple[str, str]:
        where = self._filters(scope)
        traces = (
            f"traces | where {where} "
            "| project itemId, timestamp, cloud_RoleName, operation_Id, operation_ParentId, "
            "severityLevel, message, customDimensions "
            f"| order by timestamp asc, itemId asc | take {self._max_rows}"
        )
        exceptions = (
            f"exceptions | where {where} "
            "| project itemId, timestamp, cloud_RoleName, operation_Id, operation_ParentId, "
            "severityLevel, type, message=iff(isnotempty(outerMessage), outerMessage, innermostMessage), "
            "details, customDimensions "
            f"| order by timestamp asc, itemId asc | take {self._max_rows}"
        )
        return traces, exceptions

    def traces_query(self, scope: InvestigationScope) -> str:
        where = self._filters(scope)
        cols = (
            "id, operation_Id, operation_ParentId, cloud_RoleName, name, timestamp, duration, "
            "success, resultCode, kind=itemType, target, type, customDimensions"
        )
        return (
            f"let ops = union requests, dependencies | where {where} | distinct operation_Id; "
            f"union requests, dependencies | where operation_Id in (ops) "
            f"| project {cols} | order by operation_Id asc, timestamp asc, id asc | take {self._max_rows}"
        )

    # -- TelemetryAdapter

    def query_logs(self, scope: InvestigationScope) -> list[LogEntry]:
        traces_kql, exceptions_kql = self.logs_queries(scope)
        entries: list[LogEntry] = []
        try:
            for row in self._query(traces_kql, scope):
                entries.append(self._log_from_row(row, exception=False))
            for row in self._query(exceptions_kql, scope):
                entries.append(self._log_from_row(row, exception=True))
        except AdapterError:
            raise
        except (ValueError, TypeError, KeyError) as exc:
            raise AdapterError(self.name, f"unexpected telemetry row: {type(exc).__name__}") from None
        return sorted(entries, key=lambda e: (e.ts, e.id))

    def _log_from_row(self, row: Mapping[str, Any], exception: bool) -> LogEntry:
        dims = _as_dict(row.get("customDimensions"))
        service = _text(row.get("cloud_RoleName")) or "unknown"
        op_id = _text(row.get("operation_Id"))
        sev = row.get("severityLevel")
        level = _SEVERITY.get(int(sev), "Information") if sev is not None else ("Error" if exception else "Information")
        return LogEntry(
            id=_text(row.get("itemId")) or f"{op_id or 'item'}-{row.get('timestamp')}",
            ts=_to_datetime(row["timestamp"]),
            service=service,
            component=_text(dims.get("CategoryName")) or service,
            level=level,
            message=str(row.get("message") or row.get("outerMessage") or ""),
            exception_type=_text(row.get("type")) if exception else None,
            stack=_stack(row.get("details")) if exception else [],
            trace_id=op_id,
            span_id=_parent_id(op_id, row.get("operation_ParentId")),
        )

    def query_traces(self, scope: InvestigationScope) -> list[Span]:
        spans: list[Span] = []
        try:
            for row in self._query(self.traces_query(scope), scope):
                spans.append(self._span_from_row(row))
        except AdapterError:
            raise
        except (ValueError, TypeError, KeyError) as exc:
            raise AdapterError(self.name, f"unexpected span row: {type(exc).__name__}") from None
        return sorted(spans, key=lambda s: (s.trace_id, s.start, s.span_id))

    @staticmethod
    def _duration(value: Any) -> timedelta:
        if isinstance(value, timedelta):
            return value
        return timedelta(milliseconds=float(value or 0))

    def _span_from_row(self, row: Mapping[str, Any]) -> Span:
        trace_id = str(row["operation_Id"])
        start = _to_datetime(row["timestamp"])
        success = row.get("success")
        failed = success is False or str(success).lower() == "false"
        result_code = _text(row.get("resultCode"))
        attributes = {k: str(v) for k, v in _as_dict(row.get("customDimensions")).items()}
        for key in ("kind", "target", "type", "resultCode"):
            if _text(row.get(key)):
                attributes[f"ai.{key}"] = str(row[key])
        return Span(
            trace_id=trace_id,
            span_id=str(row["id"]),
            parent_span_id=_parent_id(trace_id, row.get("operation_ParentId")),
            service=_text(row.get("cloud_RoleName")) or "unknown",
            operation=str(row.get("name") or ""),
            start=start,
            end=start + self._duration(row.get("duration")),
            status="ERROR" if failed else ("OK" if success is not None else "UNSET"),
            status_description=(f"result code {result_code}" if result_code else "failed") if failed else None,
            attributes=attributes,
        )


# --------------------------------------------------------------------------- Service Bus


class _PeekOnlyReceiver:
    """Exposes only ``peek_messages`` of an SDK receiver (Req 4.5).

    Settlement operations (``receive_messages``, ``complete_message``,
    ``abandon_message``, ``dead_letter_message``, ``defer_message``,
    ``renew_message_lock``) are deliberately unreachable through this wrapper.
    """

    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def peek_messages(self, max_message_count: int, sequence_number: int) -> list[Any]:
        return list(self._inner.peek_messages(max_message_count=max_message_count, sequence_number=sequence_number))

    def close(self) -> None:
        close = getattr(self._inner, "close", None)
        if callable(close):
            close()


def _decode(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _body_text(message: Any) -> str:
    body = getattr(message, "body", None)
    if body is None:
        return ""
    if isinstance(body, (bytes, bytearray, memoryview, str)):
        return _decode(body)
    if isinstance(body, Mapping):
        return json.dumps(body, sort_keys=True, default=str)
    if isinstance(body, Iterable):
        chunks = list(body)
        if all(isinstance(c, (bytes, bytearray, memoryview)) for c in chunks):
            return b"".join(bytes(c) for c in chunks).decode("utf-8", errors="replace")
        return json.dumps([_decode(c) for c in chunks])
    return _decode(body)


def _parse_entity(entity: str, adapter_name: str) -> tuple[str, str | None, str]:
    """``queue`` or ``topic/Subscriptions/sub`` -> (queue_or_topic, subscription, display)."""
    base = entity.strip().removesuffix(DEAD_LETTER_SUFFIX).strip("/")
    parts = base.split("/")
    if len(parts) == 1 and _ENTITY_PART.match(parts[0]):
        return parts[0], None, parts[0]
    if len(parts) == 3 and parts[1].lower() == "subscriptions" and all(_ENTITY_PART.match(p) for p in (parts[0], parts[2])):
        return parts[0], parts[2], f"{parts[0]}/Subscriptions/{parts[2]}"
    raise AdapterError(adapter_name, f"invalid Service Bus entity name: {entity!r}")


class ServiceBusDeadLetterAdapter:
    """Peek-only browsing of Service Bus dead-letter sub-queues (Req 4.1, 4.5)."""

    name = "servicebus-dead-letter"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self._options = dict(options)
        self._namespace = _setting(options, "servicebus_namespace", "I2F_SERVICEBUS_NAMESPACE")
        self._max = int(options.get("servicebus_max_messages") or DEFAULT_MAX_DLQ)
        self._default_queues = list(options.get("servicebus_queues") or [])
        self._client = options.get("servicebus_client")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r}, namespace={self._namespace!r})"

    def _make_client(self) -> tuple[Any, bool]:
        """Return ``(client, owned)``; owned clients are closed after use."""
        if self._client is not None:
            return self._client, False
        if not self._namespace or not _NAMESPACE.match(self._namespace):
            raise AdapterError(self.name, "Service Bus namespace not configured (I2F_SERVICEBUS_NAMESPACE)")
        sb = _import(self.name, "azure.servicebus")
        client = sb.ServiceBusClient(
            fully_qualified_namespace=self._namespace,
            credential=_default_credential(self.name, self._options),
        )
        return client, True

    @staticmethod
    def _dead_letter_sub_queue() -> Any:
        try:
            from azure.servicebus import ServiceBusSubQueue  # type: ignore[import-not-found]

            return ServiceBusSubQueue.DEAD_LETTER
        except ImportError:  # fakes in tests; the SDK accepts the same string value
            return "deadletter"

    def _open_receiver(self, client: Any, entity: str, subscription: str | None) -> _PeekOnlyReceiver:
        sub_queue = self._dead_letter_sub_queue()
        if subscription is None:
            inner = client.get_queue_receiver(queue_name=entity, sub_queue=sub_queue)
        else:
            inner = client.get_subscription_receiver(
                topic_name=entity, subscription_name=subscription, sub_queue=sub_queue
            )
        return _PeekOnlyReceiver(inner)

    def _peek_all(self, receiver: _PeekOnlyReceiver) -> Iterator[Any]:
        next_seq, seen = 0, 0
        while seen < self._max:
            batch = receiver.peek_messages(max_message_count=min(PEEK_BATCH, self._max - seen), sequence_number=next_seq)
            if not batch:
                return
            for msg in batch:
                seen += 1
                yield msg
            last = getattr(batch[-1], "sequence_number", None)
            if last is None:
                return
            next_seq = int(last) + 1

    def _to_model(self, msg: Any, display: str) -> DlqMessage:
        props: dict[str, str] = {}
        for k, v in (getattr(msg, "application_properties", None) or {}).items():
            props[_decode(k)] = _decode(v)
        corr = getattr(msg, "correlation_id", None)
        if corr and "correlationId" not in props:
            props["correlationId"] = _decode(corr)
        enqueued = getattr(msg, "enqueued_time_utc", None)
        if enqueued is None:
            raise AdapterError(self.name, "dead-lettered message has no enqueued time")
        seq = getattr(msg, "sequence_number", None)
        return DlqMessage(
            message_id=_text(getattr(msg, "message_id", None)) or f"seq-{seq}",
            entity=display,
            enqueued_at=_utc(enqueued),
            delivery_count=int(getattr(msg, "delivery_count", 0) or 0),
            dead_letter_reason=_text(getattr(msg, "dead_letter_reason", None)) or "unknown",
            dead_letter_error_description=_text(getattr(msg, "dead_letter_error_description", None)),
            application_properties=props,
            body=_body_text(msg),
        )

    def peek_dead_letters(self, scope: InvestigationScope) -> list[DlqMessage]:
        queues = list(scope.queues) or self._default_queues
        if not queues:
            raise AdapterError(self.name, "no Service Bus entities in scope")
        targets = [_parse_entity(q, self.name) for q in queues]
        lo, hi = _utc(scope.window_start), _utc(scope.window_end)
        out: list[DlqMessage] = []
        client = None
        owned = False
        try:
            client, owned = self._make_client()
            for entity, subscription, display in targets:
                receiver = self._open_receiver(client, entity, subscription)
                try:
                    for msg in self._peek_all(receiver):
                        model = self._to_model(msg, display)
                        if lo <= model.enqueued_at <= hi:
                            out.append(model)
                finally:
                    receiver.close()
        except AdapterError:
            raise
        except Exception as exc:  # SDK / auth / network errors
            raise AdapterError.from_exception(self.name, exc) from None
        finally:
            if owned and client is not None:
                try:
                    client.close()
                except Exception:  # noqa: BLE001 - closing must not mask the real error
                    pass
        return sorted(out, key=lambda m: (m.enqueued_at, m.message_id))
