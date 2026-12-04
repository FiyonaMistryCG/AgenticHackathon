# Failure categories

Each RCA_Report has exactly one `failure_category`. The IDs below are the base set from `incident_to_fix.rca.playbook.BASE_CATEGORIES`. Team extensions may add more; the validator accepts the merged set.

Classify by root cause, not by symptom.

## `code_defect`

Application logic is wrong for an input it should handle.

- Signals: one dominant exception signature (`NullReferenceException`, `InvalidOperationException`, `ArgumentOutOfRangeException`) with stack frames in team code; the first failing span is in-process; a suspect commit touches the method in the top stack frame.
- Example: discount calculation throws `NullReferenceException` when an order has no coupon.
- Not this category if the input itself violates a shared contract (`message_contract_mismatch`) or the code is correct but configured wrongly (`configuration_error`).

## `configuration_error`

The code is correct, but a configuration value or setting is wrong for the environment.

- Signals: errors start right after a deployment or settings change; the suspect commit touches `appsettings*.json`, options classes, or infrastructure parameters; behaviour differs by environment; timeouts or limits that are implausibly small or large.
- Example: `PaymentGateway:TimeoutMs` changed from 5000 to 50 in `appsettings.Production.json`, so every payment call times out.
- Tie-breaker against `dependency_failure`: if the dependency is healthy and only our setting makes it look slow, it is a configuration error.

## `dependency_failure`

A downstream dependency failed, and the code did not handle it with the expected resilience.

- Signals: error spans on client/dependency operations with HTTP 5xx or connection errors; failures are intermittent and correlate with dependency status; retries or circuit breakers absent or recently removed.
- Example: the retry policy for `InventoryApi` was removed, so transient 503s fail orders.
- If our own setting causes the failure, use `configuration_error`. If we exhaust a local resource while calling the dependency, use `resource_exhaustion`.

## `message_contract_mismatch`

Producer and consumer disagree on a message's shape or semantics.

- Signals: deserialisation or validation exceptions in the consumer; dead-lettered messages with `MaxDeliveryCountExceeded` or an explicit contract reason; `validate_message_contract` reports failing JSON pointers; a suspect commit changes a contract type or schema on one side only.
- Example: the producer renames `customerId` to `customerRef`; the consumer fails to deserialise and messages are dead-lettered.
- Differs from `code_defect` in that both sides are individually "correct" against their own view of the contract.

## `resource_exhaustion`

A finite resource ran out: sockets, connections, memory, threads, handles, or quota.

- Signals: errors grow with load or uptime; `SocketException` (address in use), connection pool timeouts, `OutOfMemoryException`, thread-pool starvation; latency climbs before errors start.
- Example: an `HttpClient` created per message causes socket exhaustion under load.
- Timeouts alone are not enough; look for the growth pattern or the exhausted resource.

## `unknown`

The evidence does not support any category with confidence.

- Use it when no hypothesis survives validation, or when key categories are unavailable and the remaining evidence fits several categories equally.
- Pair it with low confidence and `recommendation: "manual_investigation"`, and say in `recommended_fix.description` what evidence would settle the question.
