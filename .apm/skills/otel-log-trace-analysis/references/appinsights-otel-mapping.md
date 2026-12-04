# Application Insights and OpenTelemetry mapping

The telemetry adapter reads the classic Application Insights tables with KQL (`traces`, `exceptions`, `requests`, `dependencies`) and maps rows to the two record shapes the analysis uses. OpenTelemetry exports map the same way.

## W3C trace context

`traceparent` = `version-traceid-parentid-flags`, for example `00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01`.

| Part | Length | Meaning |
|---|---|---|
| version | 2 hex | `00`; `ff` is invalid |
| trace-id | 32 hex | Shared by every span and log of one distributed operation. All zeros is invalid. |
| parent-id | 16 hex | The span that sent the context (the caller's span). All zeros is invalid. |
| flags | 2 hex | `01` = sampled |

Application Insights stores the trace ID as `operation_Id` and the caller span as `operation_ParentId`. The Service Bus SDK copies the context into the `Diagnostic-Id` application property; see [servicebus-dlq-inspection](../../servicebus-dlq-inspection/SKILL.md).

## Log entries (`traces` and `exceptions` tables)

| Field | App Insights column | OpenTelemetry |
|---|---|---|
| `id` | `itemId` | log record ID (exporter-assigned) |
| `ts` | `timestamp` | `Timestamp` |
| `service` | `cloud_RoleName` | resource `service.name` |
| `component` | `customDimensions.CategoryName` (ILogger category) | instrumentation scope / logger name |
| `level` | `severityLevel` 0–4 → Debug, Information, Warning, Error, Critical | `SeverityText` |
| `message` | `message` (`outerMessage`/`innermostMessage` for exceptions) | `Body` |
| `exception_type` | `exceptions.type` | `exception.type` attribute |
| `stack` | parsed `details` | `exception.stacktrace` |
| `trace_id` | `operation_Id` | `TraceId` |
| `span_id` | `operation_ParentId`, unless it equals `operation_Id` (root item) | `SpanId` |

## Spans (`requests` and `dependencies` tables)

| Field | App Insights column | OpenTelemetry |
|---|---|---|
| `trace_id` | `operation_Id` | `TraceId` |
| `span_id` | `id` | `SpanId` |
| `parent_span_id` | `operation_ParentId` (null for roots) | `ParentSpanId` |
| `service` | `cloud_RoleName` | resource `service.name` |
| `operation` | `name` | span name |
| `start`, `end` | `timestamp`, `timestamp + duration` | `StartTime`, `EndTime` |
| `status` | `success == false` → `ERROR` | `Status.Code` |
| `status_description` | `resultCode` plus target | `Status.Description` |
| `attributes` | `customDimensions`, `target`, `type` | span attributes |

## Reading tips

- `requests` are server spans (incoming HTTP, message processing); `dependencies` are client spans (HTTP out, SQL, Service Bus send). The first failing span is often a dependency, which tells you where the call went, not why it failed.
- `success == false` with `resultCode` 0 or empty usually means a client-side timeout or cancellation, not a server error.
- When `operation_ParentId` equals `operation_Id`, the item is a root; the adapter stores no parent.
- Logs written outside an `Activity` have no trace ID. That is normal for hosted-service startup and timers.
