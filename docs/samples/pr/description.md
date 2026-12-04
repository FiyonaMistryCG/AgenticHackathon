# [AI draft] INC-002: fix for incident run run_20261204T084628Z_fe23c985

<!-- draft: true | base: main | branch: i2f/run_20261204T084628Z_fe23c985 -->

> **AI-generated draft pull request.** Produced by the Incident-to-Fix kit; a human reviewer must review and decide whether to merge.
> Foundation model: scripted-demo-v1
> Incident run: run_20261204T084628Z_fe23c985

Incident run identifier: `run_20261204T084628Z_fe23c985`
Incident: INC-002

## Verification status

verified

## Test results

- Build (`dotnet build --no-restore`): passed (exit 0)
- Reproduction test without fix (`dotnet test --no-restore --filter FullyQualifiedName~OrderFlowTests|FullyQualifiedName~OrderPlacedContractTests`): failed (exit 1; expected to fail)
- Test suite with fix (`dotnet test --no-restore --no-build`): passed (exit 0)
- Revisions: 0

## Root-cause analysis

# Root-cause analysis: INC-002

> **AI-generated content.** This RCA_Report was produced by an AI system and must be
> reviewed by a Human_Approver before any action is taken.
> Foundation model: scripted-demo-v1
> Incident run: run_20261204T084628Z_fe23c985

## Schema version (schema_version)

1.0

## Run identifier (run_id)

run_20261204T084628Z_fe23c985

## Incident identifier (incident_id)

INC-002

## AI-generated (ai_generated)

true

## Foundation model (model_id)

scripted-demo-v1

## Validity (validity)

valid

## Summary (summary)

Every OrderPlaced message published since about 09:58 UTC is dead-lettered by FulfilmentWorker with DeserializationFailed because the producer now sends customerRef instead of the v1 field customerId.

## Failure category (failure_category)

message_contract_mismatch

## Root cause (root_cause)

- Statement (statement): Commit 0058e06394bc renamed the OrderPlaced v1 wire field customerId to customerRef in Shared.Contracts without a new contract version. FulfilmentWorker's strict v1 deserialiser rejects the unknown customerRef member, so OrderConsumer fails on the first delivery and every new message is dead-lettered with DeserializationFailed.
- Evidence cited (evidence_ids): E4, E1, E6

## Affected components (affected_components)

- Shared.Contracts
- FulfilmentWorker/OrderConsumer

## Timeline (timeline)

- 2026-01-15T09:41:10Z: Commit 0058e06394bc lands (/app/src/Shared.Contracts/ContractSerializer.cs, SampleShop.Contracts.ContractSerializer, SampleShop.Contracts.OrderPlaced, orders) (evidence: E6)
- 2026-01-15T09:58:02.016000+00:00: 31 failing traces; the first failing span is FulfilmentWorker 'orders process': DeserializationFailed: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to ... (evidence: E3)
- 2026-01-15T09:58:02.023000Z: 31 error log entries with SampleShop.Contracts.ContractViolationException in SampleShop.FulfilmentWorker.Consumers.OrderConsumer: Message msg-<NUM> violates the OrderPlaced v1 contract SampleShop.C... (evidence: E1)
- 2026-01-15T10:05:00Z: Incident reported (evidence: None)

## Evidence (evidence)

### E1: log log-0007

- Source type (source_type): log
- Source identifier (source_id): log-0007

Excerpt (excerpt):

```text
Message msg-0042 violates the OrderPlaced v1 contract SampleShop.Contracts.ContractViolationException: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to any .NET member contained in type 'Sampl...
```

### E2: log log-0009

- Source type (source_type): log
- Source identifier (source_id): log-0009

Excerpt (excerpt):

```text
Message msg-0043 violates the OrderPlaced v1 contract SampleShop.Contracts.ContractViolationException: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to any .NET member contained in type 'Sampl...
```

### E3: span 4bf92f3577b34da6a3ce929d0e0e4736:00f067aa0ba902b7

- Source type (source_type): span
- Source identifier (source_id): 4bf92f3577b34da6a3ce929d0e0e4736:00f067aa0ba902b7

Excerpt (excerpt):

```text
DeserializationFailed: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to any .NET member contained in type 'SampleShop.Contracts.OrderPlaced'.
```

### E4: dlq_message msg-0042

- Source type (source_type): dlq_message
- Source identifier (source_id): msg-0042

Excerpt (excerpt):

```text
DeserializationFailed: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to any .NET member contained in type 'SampleShop.Contracts.OrderPlaced'.
```

### E5: dlq_message msg-0043

- Source type (source_type): dlq_message
- Source identifier (source_id): msg-0043

Excerpt (excerpt):

```text
DeserializationFailed: OrderPlaced v1 deserialisation failed: The JSON property 'customerRef' could not be mapped to any .NET member contained in type 'SampleShop.Contracts.OrderPlaced'.
```

### E6: commit 0058e06394bc253b744902f11fd3ea9eb363aa66

- Source type (source_type): commit
- Source identifier (source_id): 0058e06394bc253b744902f11fd3ea9eb363aa66

Excerpt (excerpt):

```text
diff --git a/contracts/order-placed.v1.sample.json b/contracts/order-placed.v1.sample.json index b1275af..97666ec 100644 --- a/contracts/order-placed.v1.sample.json +++ b/contracts/order-placed.v1.sample.json @@ -1 +1 @@ -{"orderId":"ord-000001","customerId":"cust-0001","items":[{"sku":"SKU-MUG-RED","quantity":2}],"couponCode":"WELCOME10","totalAmount":22.50,"currency":"EUR","placedAt":"2026-01-15T09:58:02+00:00"} +{"orderId":"ord-000001","customerRef":"cust-0001","items":[{"sku":"SKU-MUG-RED","quantity":2}],"couponCode":"WELCOME10","totalAmount":22.50,"currency":"EUR","placedAt":"2026-01-15T09:58:02+00:00"} diff --git a/src/OrderService/Orders/OrderPlacementService.cs b/src/OrderService/Orders/OrderPlacementService.cs index 6f49904..32b51b2 100644 --- a/src/OrderService/Orders/OrderPlacementService.cs +++ b/src/OrderService/Orders/OrderPlacementService.cs @@ -52,7 +52,7 @@ public sealed class OrderPlacementService var order = new OrderPlaced { OrderId =
```

## Alternative hypotheses (alternative_hypotheses)

- Hypothesis (hypothesis): Transient broker or lock-expiry problem causing redelivery exhaustion.
  - Rejected because (rejected_because): Messages are dead-lettered on delivery 1 with DeserializationFailed, not MaxDeliveryCountExceeded, and the error names the unmapped customerRef property.
- Hypothesis (hypothesis): Malformed messages from a single bad producer instance.
  - Rejected because (rejected_because): All dead-lettered messages since 09:58 fail identically and the failure starts right after the contract commit; there is no per-instance pattern.

## Confidence (confidence)

0.86

## Suspected commits (suspected_commits)

- Rank (rank) 1: commit (commit_id) 0058e06394bc253b744902f11fd3ea9eb363aa66
  - Rationale (rationale): Changes /app/src/Shared.Contracts/ContractSerializer.cs, SampleShop.Contracts.ContractSerializer, SampleShop.Contracts.OrderPlaced, orders, which the telemetry and dead-letter findings name.
  - Matched terms (matched_terms): /app/src/Shared.Contracts/ContractSerializer.cs, SampleShop.Contracts.ContractSerializer, SampleShop.Contracts.OrderPlaced, orders

## Recommended fix (recommended_fix)

- Description (description): Restore the v1 wire name with [JsonPropertyName("customerId")] (keep the C# property CustomerRef), restore the golden sample and contract tests, and add a test that pins the v1 wire names.
- Files (files):
  - src/Shared.Contracts/OrderPlaced.cs
  - src/Shared.Contracts/ContractSerializer.cs
  - contracts/order-placed.v1.sample.json

## Unavailable evidence categories (unavailable_evidence_categories)

None

## Recommendation (recommendation)

draft_fix

