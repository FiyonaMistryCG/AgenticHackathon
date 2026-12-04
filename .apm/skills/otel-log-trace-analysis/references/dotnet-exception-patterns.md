# Common .NET exception patterns

Use this table to turn a signature into candidate hypotheses for [rca-triage](../../rca-triage/SKILL.md). A pattern suggests a category; only cross-checked evidence confirms it.

| Exception type (and typical message) | Usual mechanism | Leaning category | Check next |
|---|---|---|---|
| `System.NullReferenceException` | An optional value (coupon, address line, header) is null on a path that assumed it was set | `code_defect` | Top team stack frame; which input shape triggers it |
| `System.ArgumentOutOfRangeException`, `IndexOutOfRangeException` | Collection or boundary assumption broken (empty basket, large basket) | `code_defect` | Input sizes in the failing requests |
| `System.InvalidOperationException` ("Sequence contains no elements") | `First()`/`Single()` on an empty result | `code_defect` | Data or filter change |
| `System.Text.Json.JsonException` ("could not be mapped", "required property … missing") | Producer and consumer disagree on a field | `message_contract_mismatch` | DLQ contract violations; contract commits |
| `System.FormatException` on a message field | Type or format changed (number → string, date format) | `message_contract_mismatch` | Contract schema `type`/`format` |
| `System.Threading.Tasks.TaskCanceledException` / `TimeoutException` from `HttpClient` | Call exceeded `HttpClient.Timeout` or a Polly timeout | `configuration_error` if the timeout is implausibly small; `dependency_failure` if the dependency is slow | Config values in the look-back window; dependency span durations |
| `System.Net.Http.HttpRequestException` (503, 502, "connection refused") | Dependency unhealthy or unreachable | `dependency_failure` | Retry/circuit-breaker setup; whether earlier bursts were absorbed |
| `Polly.CircuitBreaker.BrokenCircuitException` | Breaker open after repeated failures | `dependency_failure` (symptom of it) | What tripped it first |
| `System.Net.Sockets.SocketException` ("Only one usage of each socket address", "address already in use") | Ephemeral port exhaustion, typically a new `HttpClient` per call | `resource_exhaustion` | Growth with load; restart helps temporarily |
| `System.OutOfMemoryException`, `InsufficientExecutionStackException` | Memory or stack exhausted | `resource_exhaustion` | Uptime correlation; large payloads |
| `Azure.Messaging.ServiceBus.ServiceBusException` (`MessageLockLost`) | Processing took longer than the lock | `configuration_error` or `resource_exhaustion` | Handler duration vs lock duration |
| `Microsoft.Data.SqlClient.SqlException` (timeout, pool) | Slow query or pool exhausted | `dependency_failure` or `resource_exhaustion` | Pool-size settings; concurrent connections |

## Reading a stack

- The first frame in the team's namespace (for example `SampleShop.*`) is the most useful join key for [change-correlation](../../change-correlation/SKILL.md): it names the type, the method and often the file.
- Frames in `System.*` or `Microsoft.*` tell you which API failed, not which code is wrong.
- Async state-machine frames (`MoveNext`, `<>c__DisplayClass`) belong to the method named in the angle brackets.

## Worked example (fictional)

A fictional label-printing service starts returning HTTP 500 for some parcels. Telemetry shows one dominant signature, `NullReferenceException` in `Parcels.Labels.AddressFormatter` with normalised message `Object reference not set to an instance of an object.`, 40 occurrences across 40 traces, plus a smaller `TaskCanceledException` signature in the same traces. The first failing span in each trace is the in-process `FormatAddress` operation at depth 2, and every log in the main signature links to it with `match: "span"`. The cancellations start later in the same traces, on the outbound print call.

Reading: one in-process origin span, and the cancellations are a downstream cascade (the request is aborted after the first failure). The lead is a `code_defect` in the formatter. That is a finding, not a conclusion: the RCA still needs a second, independent citation, for example a commit that touched the method in the top stack frame.
