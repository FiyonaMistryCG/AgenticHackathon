# INC-005: Payments fail intermittently under morning peak load

- **Service:** FulfilmentWorker
- **Timestamp:** 2026-01-24T11:31:00Z
- **Severity:** Sev2
- **Correlation IDs:** ord-006730

## Description

On-call ticket: from about 11:15 UTC, during the morning order peak, a growing share of payment calls from FulfilmentWorker fail with socket errors. Restarting a worker instance helps for a while, then failures return. Payment provider reports healthy.

Example affected order reported by a customer: ord-006730.
