# Scoring details and decoy commits

## Where terms come from

Terms are extracted from telemetry and dead-letter findings only (`incident_to_fix.analyzers.commits.extract_terms`):

| Term kind | Finding data keys | Also from |
|---|---|---|
| Files | `file`, `files`, `source_file`, `path`, `paths` | Stack frames `at Ns.Type.Method(...) in C:\build\src\Type.cs:line 42`; file names with `.cs`, `.csproj`, `.json`, `.yaml`/`.yml`, `.xml`, `.config`, `.props`, `.targets` in evidence excerpts |
| Symbols | `symbol(s)`, `exception_type`, `operation(s)`, `method`, `type` | Stack-frame method (`Ns.Type.Method`) and declaring type (`Ns.Type`) |
| Components | `component(s)`, `service(s)`, `entity` | Split on `/` and `\` |

## Matching

- **Files match on file name only.** Stack frames carry build-machine paths that never share a prefix with repository paths, so `C:\build\src\Consumers\OrderConsumer.cs` matches `src/Worker/Consumers/OrderConsumer.cs`. Two different files with the same name both match.
- **Symbols** are compared case-insensitively after removing generic arity (`` `1 ``) and turning nested-type `+` into `.`. `Shop.Pricing.Calculator.Apply` matches `Calculator.Apply`.
- **Components** must equal a directory segment of a changed path. `OrderConsumer` does not match `OrderConsumers/`.
- Each term counts once per commit, however many files it matches.

## Worked scoring example (fictional)

Findings name: file `LabelFormatter.cs`; symbols `Parcels.Labels.LabelFormatter.Format`, `Parcels.Labels.LabelFormatter`; components `LabelService`, `Labels`.

| Commit | Changed | Matched | Score |
|---|---|---|---|
| `aaaa111` | `src/LabelService/Labels/LabelFormatter.cs`; symbol `Parcels.Labels.LabelFormatter.Format` | file, 2 symbols (method and type), `LabelService`, `Labels` | 3 + 4 + 2 = 9 |
| `bbbb222` | `src/LabelService/Labels/LabelFormatter.cs` (whitespace only); no symbols | file, `LabelService`, `Labels` | 3 + 2 = 5 |
| `cccc333` | `src/LabelService/README.md` | `LabelService` | 1 |
| `dddd444` | `src/BillingService/Invoice.cs` | none | not a candidate |

`bbbb222` ranks second on file overlap alone. Its diff is whitespace: a decoy.

## Decoy patterns

| Pattern | How it scores | How to tell |
|---|---|---|
| Formatting / whitespace / `using` reordering on the failing file | File × 3 plus components | Diff has no token changes on executable lines; `changed_symbols` is empty or lists only unchanged members |
| Logging-level tweak in `appsettings*.json` | File × 3 when a finding names the settings file, else component | Only a `Logging:LogLevel` entry changes; no functional key |
| Documentation (`README.md`, XML doc comments) | Component × 1, sometimes file × 3 for doc comments in the `.cs` file | Only comment lines change |
| Rename or move with no behaviour change | File and symbol | Diff is a rename; call sites updated consistently |
| Test-only change | Component (test project directory) | Only `*Tests.cs` files; cannot change production behaviour |
| Same file name in another service | File × 3 | Changed path is outside the scoped services |
| Change reverted before the incident | Full score | A later commit in the window restores the hunk |

When a decoy ranks above the real suspect, keep the engine's order in the FindingSet and state "decoy: whitespace only" in its rationale. The RCA's `suspected_commits` keeps rank and matched terms from the ranking; the rationale carries your diff judgement.

## Config and infra changes that look innocent

| Change | Symptom it explains |
|---|---|
| Timeout lowered (`TimeoutMs`, `HttpClient.Timeout`) | `TaskCanceledException` on every call, healthy dependency |
| Retry or circuit-breaker policy removed from a setup class | Transient 5xx bursts now fail requests that used to be absorbed |
| Connection or pool limits changed | Pool timeouts under load |
| `MaxDeliveryCount`, lock duration or TTL changed in IaC | Dead-letters appear sooner or with a different reason |
| Feature flag default flipped | A code path that was dark starts running |

## Seeded incidents (prose only)

The kit's evaluation dataset has five seeded incidents on a fictional shop (an `OrderService` API and a `FulfilmentWorker` consumer). The synthetic history interleaves behaviour-neutral noise commits with the real changes: a single comment line appended to a source file, or a logging-level entry added to an `appsettings` file. They can touch the very files the findings name, so they score on file and component overlap, and recency alone would often pick one of them. Reading the hunk exposes them at once. Two of the five are configuration or resilience-setup problems where the decisive evidence is a value or a missing policy in the diff, not a stack frame. This skill never names the seeded culprits; the evaluation harness scores the ranking against held-out ground truth.
