# Dead-letter reason taxonomy

Service Bus sets `DeadLetterReason` and `DeadLetterErrorDescription` on every dead-lettered message. The broker sets them for system reasons; the consumer sets them when it calls `DeadLetterMessageAsync(message, reason, description)`. Both arrive as `dead_letter_reason` and `dead_letter_error_description` in the analysis (`"unknown"` when the reason is absent).

## Broker-set reasons

| Reason | Set when | Delivery count | Usual meaning | Next check |
|---|---|---|---|---|
| `MaxDeliveryCountExceeded` | The message was abandoned or its lock expired `MaxDeliveryCount` times (default 10) | = max | The consumer threw every time. The description is often empty; telemetry holds the exception. | Exception signature for the message's trace; is it a parse error (poison) or a timeout/5xx (dependency)? |
| `TTLExpiredException` | Time to live elapsed with dead-lettering on expiry enabled | Usually 0 | No consumer processed it in time: consumer stopped, scaled to zero, or overwhelmed | Consumer liveness and throughput in the window |
| `HeaderSizeExceeded` | Message headers exceeded the quota | 0 | Producer adds too many or too-large properties | Producer change |
| `Session id is null` | Sent to a session-enabled entity without `SessionId` | 0 | Producer misconfiguration | Producer setup |
| `MaxTransferHopCountExceeded` | Forwarding chain longer than 4 hops | 0 | Topology loop | Auto-forward configuration |

## Consumer-set (custom) reasons

Teams choose their own strings. Common conventions in .NET consumers:

| Reason | Meaning | Delivery count | Leaning category |
|---|---|---|---|
| `DeserializationFailed` | Body could not be bound to the contract type | 1 | `message_contract_mismatch` |
| `ValidationFailed` / `ContractViolation` | Body parsed but failed business or schema validation | 1 | `message_contract_mismatch` or `code_defect` |
| `UnsupportedMessageType` / `UnknownVersion` | `messageType` or `contractVersion` property not handled | 1 | `message_contract_mismatch` |
| `ProcessingFailed` + exception text | Handler caught an exception and dead-lettered instead of retrying | 1 | Depends on the exception; read it with the telemetry |
| `DependencyUnavailable` / `RetriesExhausted` | Handler gave up on a downstream call | 1 or max | `dependency_failure` or `configuration_error` |

A low delivery count with a custom reason means the consumer decided on the first attempt. A max delivery count means the broker decided after retries.

## Description patterns

| Description contains | Points to |
|---|---|
| `could not be mapped to any .NET member`, `JSON property … missing`, `JsonException` | Field renamed, removed or added on one side |
| `The JSON value could not be converted to System.Int32` (or another type) | Field type changed |
| `TaskCanceledException`, `The operation was canceled`, `timeout` | Timeout; compare with configured timeouts before blaming the dependency |
| `503`, `Service Unavailable`, `connection refused` | Dependency unhealthy |
| `SocketException`, `address already in use` | Resource exhaustion in the consumer |
| Empty | Look in telemetry; correlate by trace context |

## Correlation properties

| Property | Format | Used for |
|---|---|---|
| `Diagnostic-Id` | W3C `traceparent` (`00-<32 hex>-<16 hex>-<2 hex>`) or legacy hierarchical ID | Trace link, first choice |
| `traceparent` | W3C | Trace link, second choice |
| `correlationId` / `correlation-id` / `correlation_id` | Free text (often a business ID such as an order number) | Fallback link to spans with `correlation_id`, `correlationId`, `messaging.message.conversation_id` or `messaging.correlation_id` attributes |
| `messageType`, `contractVersion` | Free text | Pick the right contract schema |

A `Diagnostic-Id` in the legacy hierarchical format (`|abc.1.`) does not parse as W3C and gives no trace-context link; the correlation-ID fallback still applies.
