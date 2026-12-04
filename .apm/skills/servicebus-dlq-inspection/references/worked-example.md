# Worked example: a contract mismatch (fictional)

Everything below is invented for illustration. Identifiers are placeholders, not values from the kit's dataset.

## Situation

A fictional `InvoiceWorker` consumes `InvoiceRequested` messages from the `invoices` queue. An alert fires: dead-letter count above 20. The producer reports no errors.

## 1. Groups

| Reason | Description | Count | Delivery count |
|---|---|---|---|
| `DeserializationFailed` | `InvoiceRequested v2 deserialisation failed: The JSON property <STR> could not be mapped to any .NET member…` | 26 | 1–1 |
| `MaxDeliveryCountExceeded` | (empty) | 2 | 10–10 |

The first group is the incident: one reason, one description, the consumer dead-lettered on the first attempt. The second group is older and small; check whether it predates the window before discussing it.

## 2. Contract validation

Validating three messages from the first group against the consumer's `InvoiceRequested v2` schema returns the same pointers every time:

```json
["/accountId", "/accountRef"]
```

`/accountId` is missing (required) and `/accountRef` is unexpected (`additionalProperties: false`). The masked body shows `"accountRef": "<PERSON_NAME_4>"`, so the new field carries a name where an ID was expected. That is a second clue, not a value to recover.

## 3. Trace links

24 of 26 messages link by `method: "trace_context"` through `Diagnostic-Id`. Each linked trace has its earliest error span in `InvoiceWorker` `ProcessInvoiceRequested`, and the producer span in the same trace is `OK`. Two messages had no trace context and link by `correlationId`.

## 4. Classification

| Signal | Reading |
|---|---|
| Custom reason, delivery count 1 | Consumer decided on first attempt: poison/contract |
| Same failing pointers for every message | Systematic, not data-dependent |
| Producer span `OK` | Producer believes it sent a valid message |
| Leaning category | `message_contract_mismatch` |

## 5. Hand-off

The FindingSet names `accountId`, `accountRef`, the contract title and the consumer component. [change-correlation](../../change-correlation/SKILL.md) uses those as symbols and components to rank commits; a commit that renamed the property in the shared contract type would score on symbol and component overlap. The RCA then cites a `dlq_message` and a `commit`: two categories, one mechanism.

## Rival hypothesis, rejected with evidence

"Broker outage on the namespace" predicts failures on other queues and `MaxDeliveryCountExceeded` or `TTLExpiredException` reasons. Observed: a custom deserialisation reason at delivery count 1, and other queues drained normally. Rejected.
