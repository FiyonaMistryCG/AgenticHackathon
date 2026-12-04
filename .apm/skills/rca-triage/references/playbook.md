# rca-triage playbook: step-by-step reference

This reference expands the six ordered steps in `SKILL.md`. Step IDs match `incident_to_fix.rca.playbook.BASE_STEPS` and are the anchors that team extensions use with `after:`.

| # | Step ID | Owner | Tools | Produces |
|---|---|---|---|---|
| 1 | `scope_determination` | i2f-orchestrator | `start_run`, `determine_scope` | InvestigationScope |
| 2 | `evidence_collection` | specialists | see below, then `submit_findings` | FindingSets per category |
| 3 | `hypothesis_generation` | i2f-orchestrator | `get_run` | 2–4 candidate hypotheses |
| 4 | `hypothesis_validation` | i2f-orchestrator | `get_run` | accepted / rejected with reasons |
| 5 | `root_cause_selection` | i2f-orchestrator | `submit_rca`, `render_rca` | valid RCA_Report |
| 6 | `fix_recommendation` | i2f-orchestrator → i2f-fix-drafter | `request_approval`; drafter: `read_source_file`, `propose_patch`, `verify_fix`, `submit_fix` | Draft_Fix or manual-investigation note |

## 1. `scope_determination`

- Call `start_run` with the Incident_Input exactly as received. A validation error lists every missing required field (`incident_id`, `timestamp`, `service`, `description`). Report them and stop.
- Call `determine_scope(run_id)`. The scope contains `window_start`, `window_end`, `services`, `queues`, `correlation_ids`, and `lookback_days` (default 7).
- Sanity checks: the incident timestamp lies in the window; the reported service is in `services`; any correlation IDs from the input are carried over.

## 2. `evidence_collection`

Dispatch in parallel, each with `run_id` and the scope.

**i2f-log-trace-analyst** (`telemetry`)
- `get_logs`, `get_traces` for the scope.
- `group_error_signatures`: groups by (exception type, normalised message, component) with counts. The dominant signature is usually the symptom closest to the root cause.
- `first_failing_span`: earliest error span (ties broken by depth, then span ID). Report its service, operation, span ID, and status description.
- `correlate_logs_traces`: links log entries to spans on (trace_id, span_id).

**i2f-dlq-inspector** (`dead_letter`)
- `get_dlq_messages` (peek only; the queue is never modified).
- `group_dlq`: groups by (dead-letter reason, error description) with count and delivery-count range. `MaxDeliveryCountExceeded` with a deserialisation description points to a poison message; a low delivery count with an explicit reason points to the consumer dead-lettering on purpose.
- `validate_message_contract`: JSON pointers of fields that violate the expected contract.
- `correlate_dlq_traces`: links messages to traces via `diagnostic-id`/`traceparent`, then `correlationId`.

**i2f-change-correlator** (`change`)
- Wait for the telemetry and DLQ findings, then `get_commits` in the look-back window.
- `rank_commits`: score = files × 3 + symbols × 2 + path components × 1 against terms from the other findings. Only overlapping commits are returned, at most 5, ordered deterministically. Author identity is never an input.
- `get_diff_excerpt` for the top candidates; the relevant hunk becomes a `commit` Evidence_Item.

Empty results carry exact reasons: `"no telemetry in scope"`, `"no dead-lettered messages in scope"`, `"no changes in look-back window"`. Failures and timeouts mark the category unavailable.

## 3. `hypothesis_generation`

Write each hypothesis as: *mechanism* + *category* + *triggering evidence*.

Seed rivals from the categories you have not yet ruled out. A useful checklist:

- Did something change in code (`code_defect`, `message_contract_mismatch`)?
- Did something change in configuration or environment (`configuration_error`)?
- Did a dependency degrade (`dependency_failure`)?
- Did load or a leak exhaust a resource (`resource_exhaustion`)?

## 4. `hypothesis_validation`

For each hypothesis, record:

| Question | Example |
|---|---|
| Predicted and observed? | Rename of `customerId` predicts `JsonException` on `customerId` in the consumer: observed (E2). |
| Predicted but absent? | A broker outage predicts failures on every queue: absent, other queues drained (E5). |
| Directly contradicted? | Retry exhaustion predicts delivery count = max: observed range is 10–10, consistent. |

A hypothesis is rejected only with a cited contradiction or a cited absence.

## 5. `root_cause_selection`

- Prefer the hypothesis that explains every error signature with one mechanism.
- Cross-category corroboration (telemetry or DLQ + commit) is the strongest pattern.
- Build the report per the output contract in `SKILL.md`, call `submit_rca`, and fix exactly the returned errors if any. At most two regenerations are allowed.

## 6. `fix_recommendation`

- `confidence >= threshold` → `draft_fix`. The Fix_Drafter adds a reproduction test that fails on the base commit, applies the smallest code change, and verifies build and tests in an isolated worktree. Patches outside `affected_components` are rejected. After `fix.max_revisions` (default 2) failed attempts the fix is marked `unverified` and still goes to the gate.
- `confidence < threshold` → `manual_investigation`. State the next checks a human should run.
- Then `request_approval(run_id)`. The Human_Approver decides `approve`, `reject`, or `request_changes`. Only `approve` leads to a draft PR, opened by the run controller.
