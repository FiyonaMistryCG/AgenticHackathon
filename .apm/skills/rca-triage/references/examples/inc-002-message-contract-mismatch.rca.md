# Root-cause analysis: INC-002

> **AI-generated content.** This RCA_Report was produced by an AI system and must be
> reviewed by a Human_Approver before any action is taken.
> Foundation model: azure-openai/gpt-4o-2024-08-06
> Incident run: run_20260115T101500Z_7f3a9b2c

## Schema version (schema_version)

1.0

## Run identifier (run_id)

run_20260115T101500Z_7f3a9b2c

## Incident identifier (incident_id)

INC-002

## AI-generated (ai_generated)

true

## Foundation model (model_id)

azure-openai/gpt-4o-2024-08-06

## Validity (validity)

valid

## Summary (summary)

Order fulfilment stopped for new orders from 09:58 UTC: FulfilmentWorker cannot deserialise OrderPlaced messages and they are dead-lettered after 10 deliveries. The producer renamed customerId to customerRef in the shared contract. Recommend restoring the field name and adding a contract round-trip test.

## Failure category (failure_category)

message_contract_mismatch

## Root cause (root_cause)

- Statement (statement): Commit 9c1e2b4 renamed the OrderPlaced property customerId to customerRef in Shared.Contracts and the producer now serialises customerRef. The FulfilmentWorker OrderConsumer still requires customerId, so deserialisation throws JsonException on every new message and the broker dead-letters it after MaxDeliveryCount.
- Evidence cited (evidence_ids): E1, E2, E4

## Affected components (affected_components)

- Shared.Contracts
- FulfilmentWorker/OrderConsumer

## Timeline (timeline)

- 2026-01-15T09:41:10Z: Commit 9c1e2b4 renaming customerId to customerRef deployed with OrderService (evidence: E4)
- 2026-01-15T09:58:02Z: First JsonException in OrderConsumer for an OrderPlaced message (evidence: E2, E3)
- 2026-01-15T09:58:40Z: First OrderPlaced message dead-lettered with MaxDeliveryCountExceeded (evidence: E1)

## Evidence (evidence)

### E1: dlq_message msg-0042

- Source type (source_type): dlq_message
- Source identifier (source_id): msg-0042

Excerpt (excerpt):

```text
DeadLetterReason=MaxDeliveryCountExceeded; DeliveryCount=10; body: {"orderId":"ord-1007","customerRef":"<PERSON_NAME_1>",...}
```

### E2: log log-0007

- Source type (source_type): log
- Source identifier (source_id): log-0007

Excerpt (excerpt):

```text
System.Text.Json.JsonException: JSON deserialization for type 'OrderPlaced' was missing required properties, including: 'customerId'.
```

### E3: span 4bf92f3577b34da6a3ce929d0e0e4736:00f067aa0ba902b7

- Source type (source_type): span
- Source identifier (source_id): 4bf92f3577b34da6a3ce929d0e0e4736:00f067aa0ba902b7

Excerpt (excerpt):

```text
FulfilmentWorker 'OrderPlaced process' status=ERROR: deserialisation failed
```

### E4: commit 9c1e2b4

- Source type (source_type): commit
- Source identifier (source_id): 9c1e2b4

Excerpt (excerpt):

```text
src/Shared.Contracts/OrderPlaced.cs: -    public required string CustomerId { get; init; } +    public required string CustomerRef { get; init; }
```

### E5: log log-0011

- Source type (source_type): log
- Source identifier (source_id): log-0011

Excerpt (excerpt):

```text
MessagePump: subscription 'payments' processed 412 messages, 0 failures
```

## Alternative hypotheses (alternative_hypotheses)

- Hypothesis (hypothesis): Service Bus broker or namespace outage causing delivery failures (dependency_failure).
  - Rejected because (rejected_because): Other subscriptions on the same namespace processed messages without failures during the window (E5), and every dead-letter carries a deserialisation error rather than a broker error (E1).
- Hypothesis (hypothesis): Bug in OrderConsumer handling logic introduced in the consumer itself (code_defect).
  - Rejected because (rejected_because): No commit in the look-back window touches FulfilmentWorker/Consumers; the exception is raised during deserialisation before handler code runs (E2, E3).

## Confidence (confidence)

0.9

## Suspected commits (suspected_commits)

- Rank (rank) 1: commit (commit_id) 9c1e2b4
  - Rationale (rationale): Changes the OrderPlaced contract type named in the consumer exception and DLQ bodies; the renamed property is exactly the missing required property.
  - Matched terms (matched_terms): OrderPlaced.cs, OrderPlaced, Shared.Contracts

## Recommended fix (recommended_fix)

- Description (description): Restore the serialised name customerId on OrderPlaced (keep the C# property name if desired via JsonPropertyName) and add a contract test that round-trips the v1 sample message through ContractSerializer.
- Files (files):
  - src/Shared.Contracts/OrderPlaced.cs
  - tests/Shared.Tests/OrderPlacedContractTests.cs

## Unavailable evidence categories (unavailable_evidence_categories)

None

## Recommendation (recommendation)

draft_fix
