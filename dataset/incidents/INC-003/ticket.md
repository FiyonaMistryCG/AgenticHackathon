# INC-003: Payments failing for all new orders

- **Service:** FulfilmentWorker
- **Timestamp:** 2026-01-18T14:20:00Z
- **Severity:** Sev2
- **Correlation IDs:** ord-003700

## Description

Support ticket: since about 14:00 UTC no order has been charged. Customers see 'payment pending' indefinitely and the orders dead-letter queue is growing. The payment provider status page shows no outage.

Example affected order reported by a customer: ord-003700.
