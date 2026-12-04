# Implementation Plan: Incident-to-Fix Kit

## Overview

Implementation follows the design's two layers: a deterministic Python 3.11+ core (`src/incident_to_fix`, `uv`-managed, `pytest` + `hypothesis`) exposed as the `i2f-tools` MCP server and the `i2f` CLI, and the APM agentic layer under `.apm/`. The sample app is a .NET 8 solution (C#, xUnit).

Ordering targets the Dec 7, 2026 23:59 CET deadline (today: Nov 26, 2026):

- Days 1–3 (tasks 1–10): governance core first (config, masking, audit, adapters, analyzers, RCA, run controller, approval gate, model gateway).
- Days 4–7 (tasks 11–17): sample app, seeded incidents, dataset generator, fix verifier, MCP server/CLI, APM package, then an end-to-end mock demo. Task 17 is the demoable-slice milestone.
- Days 8–11 (tasks 18–22): real adapters, evaluation harness, README with demo evidence, pre-publish privacy/secret scan, final checkpoint.

All property tests use Hypothesis with `@settings(max_examples=100)` minimum and carry the tag comment `# Feature: incident-to-fix-kit, Property <N>: <text>`. Each property test lives in its own test module, and generators live in per-area modules under `tests/strategies/` to avoid file conflicts between parallel tasks.

## Tasks

- [x] 1. Set up repository, Python core skeleton, configuration, and data models
  - [x] 1.1 Scaffold the repository and Python project
    - Create the layout from the design: `apm.yml` placeholder, `.apm/`, `src/incident_to_fix/{masking,audit,rca,adapters,analyzers,run,policy,fix,model,dataset,eval,packaging}/`, `sample-app/`, `dataset/`, `eval/results/`, `tests/`, `tests/strategies/` (one module per area)
    - Create `pyproject.toml` with pinned versions of `pydantic` v2, `jsonschema`, `typer`, `httpx`, `pyyaml`, `mcp`, `hypothesis`, `pytest`; generate `uv.lock`
    - Configure pytest markers `integration`, `requires_dotnet`, `requires_network_sandbox` and a Hypothesis CI profile with a saved example database
    - Add `.gitignore` entries for `runs/` and local vault files
    - _Requirements: 13.7, 14.2_

  - [x] 1.2 Implement the configuration loader
    - Pydantic config model for `i2f.config.yaml` (`model`, `adapters`, `thresholds`, `fix`, `masking`, `playbook`, `dataset`) with `extra="forbid"` and no approval-related keys
    - `${ENV_VAR}` expansion; reject literal values for keys matching `(?i)(key|secret|token|password|connection.?string)`; raise `ConfigError`
    - Ship default `i2f.config.yaml` using mock adapters, confidence 0.6, timeout 120 s, look-back 7 days, max candidates 5, max revisions 2
    - _Requirements: 2.7, 2.8, 5.1, 5.3, 9.4, 10.6, 14.5, 14.6, 15.1_

  - [ ]* 1.3 Write property test for secret-shaped configuration rejection
    - **Property 35: Secret-shaped configuration values are rejected**
    - Cover the loader half here; the "never in audit/model inputs" half is re-checked by Property 7 in task 16.2
    - **Validates: Requirements 14.5**

  - [x] 1.4 Implement core data models
    - Pydantic v2 frozen models with `extra="forbid"`: `IncidentInput`, `InvestigationScope`, `LogEntry`, `Span`, `DlqMessage`, `Commit`, `CommitChangeSet`, `EvidenceItem`, `Finding` (evidence `min_length=1`), `FindingSet`, `Unavailable`, `ApprovalDecision`, `DraftFix`, `CommandResult`, `AuditEntry`, `AuditKind`, `ChainVerificationReport`, `Run`, `RunState`
    - _Requirements: 2.1, 3.5, 7.2, 10.3, 11.1_

- [x] 2. Implement the sensitive-data masking engine
  - [x] 2.1 Implement detectors, protected patterns, Vault, and Masker
    - Built-in detectors for every Glossary category: PERSON_NAME, EMAIL, PHONE, POSTAL_ADDRESS, DATE_OF_BIRTH, NATIONAL_ID, MRN, IP_ADDRESS, CONNECTION_STRING, API_KEY, BEARER_TOKEN, PASSWORD
    - Protected patterns and protected fields (trace/span IDs, `traceparent`, GUID correlation IDs, git SHAs, exception types, stack frames, existing `<CATEGORY_N>` tokens) that take precedence over detectors
    - Overlap resolution (longest match, then category priority), right-to-left replacement, per-category counts in `MaskResult`; `mask_text`, `mask_record`, `scan`
    - Per-run `Vault` (memory, optional AES-GCM local file) issuing stable `<CATEGORY_N>` tokens; mapping never serialisable into outputs
    - Custom rules from `i2f.masking.yaml` (extra regex detectors and allow-list); invalid rule, exception, or 5 s timeout raises `MaskingError`
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.10_

  - [ ]* 2.2 Write property test for complete masking
    - **Property 1: Masking leaves no detectable sensitive data**
    - **Validates: Requirements 8.1, 8.2**

  - [ ]* 2.3 Write property test for stable, injective tokens
    - **Property 2: Stable, injective mask tokens within a run**
    - **Validates: Requirements 8.3**

  - [ ]* 2.4 Write property test for identifier preservation
    - **Property 3: Masking preserves non-sensitive identifiers**
    - **Validates: Requirements 8.4**

  - [ ]* 2.5 Write property test for masking idempotence
    - **Property 4: Masking is idempotent**
    - **Validates: Requirements 8.5**

  - [ ]* 2.6 Write property test for custom masking rules
    - **Property 6: Custom masking rules apply in addition to built-ins**
    - **Validates: Requirements 8.10**

- [x] 3. Implement the hash-chained audit trail
  - [x] 3.1 Implement AuditTrail, canonical JSON, verification, and export
    - Append-only `runs/<run_id>/audit.jsonl` with exclusive lock; no update or delete API
    - RFC 8785-subset canonical JSON; `entry_hash = sha256(canonical(entry minus entry_hash))`; genesis `prev_hash` of 64 zeros; contiguous `seq`; UTC timestamps
    - Every payload passes through `Masker.mask_record`; reject payloads containing vault keys or credential field names
    - `verify_chain` returning `ChainVerificationReport` (intact, entries_checked, first_broken_seq, reason) as the only producer of verification reports; `export_jsonl`
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.7_

  - [ ]* 3.2 Write property test for UTC timestamps
    - **Property 32: Audit entries are UTC-timestamped**
    - **Validates: Requirements 11.1**

  - [ ]* 3.3 Write property test for tamper detection
    - **Property 33: Hash-chain tamper detection**
    - **Validates: Requirements 11.2, 11.5**

  - [ ]* 3.4 Write property test for JSON Lines export
    - **Property 34: Audit export round-trips as JSON Lines**
    - **Validates: Requirements 11.7**

  - [ ]* 3.5 Write unit tests for verification report production
    - Report is produced only via `verify_chain`; no other API returns a `ChainVerificationReport`
    - _Requirements: 11.3, 11.4_

- [x] 4. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 5. Implement adapter interfaces and mock adapters
  - [x] 5.1 Define adapter protocols, errors, and registry
    - `TelemetryAdapter`, `DeadLetterAdapter` (peek only), `SourceControlAdapter`, `PullRequestAdapter` (no merge or mark-ready method; `draft=True` always)
    - `AdapterError(adapter_name, reason)` with `"unknown adapter"` and `"unknown reason"` defaults
    - `AdapterRegistry.from_config` selecting implementations by name
    - _Requirements: 9.7, 14.1, 14.6, 14.7, 14.9, 14.10_

  - [x] 5.2 Implement mock adapters over the Synthetic_Dataset
    - Telemetry and DLQ mocks reading `dataset/incidents/*/{logs,traces,dlq}.jsonl`; source-control mock over a local clone of `repo.bundle`; PR mock writing `runs/<run_id>/pr/{description.md, fix.patch, branch.txt}`
    - `MockDatasetFS` denies any path under `dataset/ground_truth/`; DLQ mock never mutates its source file
    - _Requirements: 4.5, 14.2, 14.3_

  - [ ]* 5.3 Write property test for read-only DLQ inspection
    - **Property 19: DLQ inspection is read-only**
    - **Validates: Requirements 4.5**

  - [ ]* 5.4 Write unit tests for adapter selection and ground-truth denial
    - Config names resolve to expected implementation types; ground-truth reads are rejected
    - _Requirements: 14.2, 14.6_

- [x] 6. Implement deterministic analyzers
  - [x] 6.1 Implement telemetry analyzers
    - `normalise_message`, `group_error_signatures` keyed by (exception type, normalised message, component) with counts and evidence refs
    - `first_failing_span` (earliest start, tie-break by greatest depth then span_id) returning service, operation, span_id, status description
    - `correlate_logs_traces` joining on (trace_id, span_id) with trace_id fallback
    - Empty result with reason `"no telemetry in scope"`
    - _Requirements: 3.2, 3.3, 3.4, 3.5, 3.6_

  - [ ]* 6.2 Write property test for error-signature grouping
    - **Property 14: Error-signature grouping is a counting partition**
    - **Validates: Requirements 3.2**

  - [ ]* 6.3 Write property test for first failing span
    - **Property 15: First failing span selection**
    - **Validates: Requirements 3.3**

  - [ ]* 6.4 Write property test for log-trace correlation
    - **Property 16: Log-trace correlation matches exactly on identifiers**
    - **Validates: Requirements 3.4**

  - [ ]* 6.5 Write unit tests for empty-scope reasons
    - Exact reason strings `"no telemetry in scope"` and `"no dead-lettered messages in scope"`
    - _Requirements: 3.6, 4.6_

  - [x] 6.6 Implement dead-letter analyzers
    - `group_dlq` by (reason, error description) with count and [min, max] delivery count
    - `validate_message_contract` returning failing JSON pointers; `correlate_dlq_traces` via `diagnostic-id`/`traceparent`, then `correlationId`
    - Empty result with reason `"no dead-lettered messages in scope"`
    - _Requirements: 4.2, 4.3, 4.4, 4.6_

  - [ ]* 6.7 Write property test for DLQ grouping
    - **Property 17: DLQ grouping is a counting partition with correct delivery ranges**
    - **Validates: Requirements 4.2**

  - [ ]* 6.8 Write property test for contract validation
    - **Property 18: Contract validation reports exactly the violating fields**
    - **Validates: Requirements 4.4**

  - [x] 6.9 Implement commit ranking
    - Project `Commit` to author-free `CommitChangeSet`; overlap score per design (files ×3, symbols ×2, path components ×1); keep only overlap > 0
    - Order by (overlap desc, timestamp desc, commit_id asc), cap at `max_candidates`; return matched terms per candidate; re-join author alias for display only
    - Empty result with reason `"no changes in look-back window"`
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 17.3_

  - [ ]* 6.10 Write property test for ranking order and bound
    - **Property 20: Commit ranking is deterministically ordered and bounded**
    - **Validates: Requirements 5.2, 5.3**

  - [ ]* 6.11 Write property test for overlap-only candidates
    - **Property 21: Ranking includes exactly the overlapping commits**
    - **Validates: Requirements 5.5, 5.6**

  - [ ]* 6.12 Write property test for author invariance
    - **Property 22: Ranking is invariant under author identity**
    - **Validates: Requirements 17.3**

- [x] 7. Implement RCA schema, playbook loading, validation, and rendering
  - [x] 7.1 Create RCA schema assets and the playbook loader
    - `.apm/skills/rca-triage/assets/rca.schema.json` (Draft 2020-12, all design fields required), `playbook-extension.schema.json`, `playbook-extension.example.yaml`
    - `PlaybookLoader` with the six ordered base steps and six base failure categories; merges extension steps (via `after:` anchor) and categories
    - _Requirements: 6.1, 6.2, 6.5, 6.6, 7.2_

  - [ ]* 7.2 Write property test for playbook extension merge
    - **Property 27: Playbook extension merge is additive**
    - **Validates: Requirements 6.5**

  - [x] 7.3 Implement RcaValidator, EvidenceResolver, and canonical serialisation
    - JSON Schema validation plus semantic rules: root cause cites ≥2 existing evidence IDs, ≥1 alternative with non-empty `rejected_because`, confidence in [0,1], category in merged set, every evidence `source_type`/`source_id` resolves through adapters
    - `to_json` (canonical JSON) and strict `from_json`
    - _Requirements: 6.3, 6.4, 7.2, 7.6, 7.8_

  - [ ]* 7.4 Write property test for RCA validator
    - **Property 23: RCA validator accepts if and only if all rules hold**
    - **Validates: Requirements 6.3, 6.4, 7.2, 7.8**

  - [ ]* 7.5 Write property test for RCA round-trip
    - **Property 24: RCA JSON round-trip identity**
    - **Validates: Requirements 7.6**

  - [x] 7.6 Implement the Markdown renderer
    - Fixed template with one section per schema field, "None" for empty values, AI-generated banner with model ID and run ID
    - _Requirements: 7.1, 7.7, 17.1_

  - [ ]* 7.7 Write property test for Markdown completeness
    - **Property 25: Markdown rendering includes every RCA field**
    - **Validates: Requirements 7.7**

  - [ ]* 7.8 Write unit tests for dual output and AI banner
    - One RCA produces JSON and Markdown; banner contains model ID and run ID
    - _Requirements: 7.1, 17.1_

- [x] 8. Implement run intake, run controller, approval gate, and tool policy
  - [x] 8.1 Implement incident intake and run identifiers
    - Parse alert JSON and ticket Markdown into `IncidentInput`; `IncidentValidationError` listing every missing required field
    - Run ID `run_<UTC yyyymmddThhmmssZ>_<8 hex>` with collision check against `runs/`
    - _Requirements: 2.1, 2.2, 2.3_

  - [ ]* 8.2 Write property test for missing-field reporting
    - **Property 9: Incident input validation reports exactly the missing required fields**
    - **Validates: Requirements 2.2**

  - [ ]* 8.3 Write property test for input format equivalence
    - **Property 10: Both input formats parse to equivalent incidents**
    - **Validates: Requirements 2.3**

  - [ ]* 8.4 Write property test for unique run identifiers
    - **Property 11: Unique run identifiers**
    - **Validates: Requirements 2.1**

  - [x] 8.5 Implement RunController state machine
    - Static transition table from the design; `IllegalTransition` audited
    - `start` (audit `run_started`), `determine_scope` via playbook, `dispatch_specialists` with `asyncio.wait_for` timeouts; failures and `AdapterError` recorded as `specialist_failed` and category marked unavailable
    - `submit_rca` with up to 2 regenerations, then `rca_validation_failed` (write wrapped in try) and `validity: "invalid"` presentation
    - `route_after_rca` on confidence threshold; `halt` on any `MaskingError` with cancellation token, `RunHalted` on later dispatch or model calls, `run_halted` audit entry
    - _Requirements: 2.1, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 7.3, 7.4, 7.5, 8.7, 8.8, 8.9, 14.8, 14.9, 14.10_

  - [ ]* 8.6 Write property test for specialist failure handling
    - **Property 12: Specialist failures mark exactly the failed categories unavailable**
    - **Validates: Requirements 2.7**

  - [ ]* 8.7 Write property test for confidence routing
    - **Property 13: Confidence threshold routing**
    - **Validates: Requirements 2.8, 2.9**

  - [ ]* 8.8 Write property test for bounded RCA regeneration
    - **Property 26: Bounded RCA regeneration then invalid presentation**
    - Use fault injection for audit-write failure
    - **Validates: Requirements 7.3, 7.4, 7.5**

  - [ ]* 8.9 Write property test for adapter error placeholders
    - **Property 36: Adapter error placeholders do not halt the run**
    - **Validates: Requirements 14.9, 14.10**

  - [ ]* 8.10 Write stateful property test for masking halt
    - **Property 8: Masking failure halts the run before any model or specialist dispatch**
    - `RuleBasedStateMachine` injecting `MaskingError` at arbitrary points
    - **Validates: Requirements 8.7, 8.8, 8.9**

  - [x] 8.11 Implement ApprovalGate, ExternalWriteGuard, publishing, and ScriptedApprover
    - `request_approval` packet (RCA, diff, test results, confidence); `decide` accepting exactly approve, reject, or request_changes with non-empty approver ID
    - request_changes routes the comment to Fix_Drafter or specialists and returns to the gate; reject closes with no external writes
    - `ExternalWriteGuard` wraps every PR/ticket write and reads state from the controller; `publish` only from APPROVED, opening a draft PR on a new branch whose description has RCA Markdown, test results, verification status, and run ID
    - `ScriptedApprover` submitting a normal `approve` with `approver_id="eval-harness"`, `automated=true`
    - _Requirements: 9.6, 9.7, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 12.9, 17.1_

  - [ ]* 8.12 Write stateful property test for approval-gate safety
    - **Property 29: Approval gate safety invariant**
    - **Validates: Requirements 9.6, 10.2, 10.5, 10.6**

  - [ ]* 8.13 Write property test for draft-only pull requests
    - **Property 30: Every pull request is a draft**
    - **Validates: Requirements 9.7**

  - [ ]* 8.14 Write property test for decision validation
    - **Property 31: Approval decision validation**
    - **Validates: Requirements 10.3**

  - [x] 8.15 Implement ToolPolicy
    - Parse `tools` frontmatter from `.apm/agents/*.agent.md`; `check(agent, tool)`; deny returns an error and writes `tool_blocked`
    - _Requirements: 17.4, 17.5_

  - [ ]* 8.16 Write property test for tool policy
    - **Property 37: Tool policy allows exactly the declared tools**
    - **Validates: Requirements 17.4, 17.5**

- [x] 9. Implement the model gateway
  - [x] 9.1 Implement ModelGateway and providers
    - Providers `azure_openai`, `openai_compatible`, and `replay` (responses keyed by hash of masked prompt)
    - `invoke`: mask each message (`MaskingError` triggers `RunController.halt`), audit `model_input` with model ID, temperature, max tokens, and `mask_counts`; call provider; audit masked `model_output`
    - Map connection/DNS/TLS errors and HTTP 502/503/504 to `ModelEndpointUnavailable`
    - _Requirements: 8.1, 8.6, 8.11, 11.1, 15.1, 15.3_

  - [ ]* 9.2 Write property test for mask counts
    - **Property 5: Per-category mask counts are accurate**
    - **Validates: Requirements 8.11**

- [x] 10. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Build the .NET 8 sample application and seeded incidents
  - [x] 11.1 Create the SampleShop solution
    - `SampleShop.sln` with `OrderService` (minimal API, publishes `OrderPlaced`), `FulfilmentWorker` (consumer, calls stub `InventoryApi`/`PaymentGateway`), `Shared.Messaging` (`IMessageBus` in-memory with `MaxDeliveryCount`, `DeadLetterReason`, `DeadLetterErrorDescription`, `traceparent` properties), `Shared.Contracts`
    - OpenTelemetry tracing and logging exported to local OTLP-JSON files; xUnit tests runnable with `dotnet test` and no network or Azure credentials
    - Add `components.yaml` mapping component names to directories
    - _Requirements: 13.1, 13.7_

  - [x] 11.2 Implement seeded incidents and ground truth
    - Defect patches for INC-001 (code_defect), INC-002 (message_contract_mismatch), INC-003 (configuration_error), INC-004 (dependency_failure), INC-005 (resource_exhaustion)
    - Per incident: `truth.json` (category, culprit commit, affected components), `reference.patch`, hidden `acceptance-tests/`, and reproduction scenario used to emit telemetry
    - _Requirements: 13.2, 13.3_

  - [ ]* 11.3 Write smoke test for offline sample-app build
    - `dotnet build` and `dotnet test` succeed with no Azure credentials; marked `requires_dotnet`
    - _Requirements: 13.7_

- [x] 12. Implement the synthetic dataset generator
  - [x] 12.1 Implement `i2f dataset generate --seed 2026`
    - Seeded `random.Random`, vendored synthetic name/address lists, fixed base timestamp
    - Deterministic git history in `repo.bundle` with fixed author/committer dates and synthetic aliases, including each culprit commit and unrelated noise commits
    - Generate `incident.json`/`ticket.md`, `logs.jsonl`, `traces.jsonl`, `dlq.jsonl` per incident; inject labelled Sensitive_Data of every category from reserved ranges and write `labels/sensitive.jsonl`; write `baseline.json`
    - _Requirements: 13.3, 13.4, 13.5, 13.6_

  - [ ]* 12.2 Write property test for deterministic, fictional generation
    - **Property 40: Dataset generation is deterministic and fictional**
    - **Validates: Requirements 13.5, 13.6**

  - [ ]* 12.3 Write smoke test for dataset completeness
    - At least 5 incidents across at least 4 categories, every artefact present and well-formed, every Sensitive_Data category labelled
    - _Requirements: 13.2, 13.3, 13.4_

- [x] 13. Implement the fix verifier
  - [x] 13.1 Implement FixVerifier and PathScope
    - `git worktree add` into `runs/<run_id>/work` from the incident base commit
    - `PathScope.check` rejecting hunks outside affected components from `components.yaml`
    - Split patch into test and code parts: test-only run must fail, then build and full test with code must pass; `--no-restore` against offline cache, wall-clock timeout; audit `fix_build` and `fix_test`
    - Revision loop up to `fix.max_revisions`, then `verification: "unverified"` with failing output
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5_

  - [ ]* 13.2 Write property test for path scope
    - **Property 28: Draft fix is restricted to affected components**
    - **Validates: Requirements 9.5**

  - [ ]* 13.3 Write integration tests per seeded incident
    - For INC-001…005 the reproduction test fails on base and passes with `reference.patch`; marked `integration`, `requires_dotnet`
    - _Requirements: 9.1, 9.2, 9.3_

- [x] 14. Implement the MCP server, CLI, and headless runner
  - [x] 14.1 Implement the `i2f-tools` MCP server
    - Expose every tool from the design's agent tool table plus `verify_audit`; require an `agent` field and check `ToolPolicy` on every call
    - Mask every result with `Masker` and wrap artefact payloads in `<untrusted-data>` tags; audit `tool_call` and `adapter_call`
    - Write tools (`create_branch`, `open_draft_pr`, `update_ticket`) not exposed to agents
    - _Requirements: 8.1, 11.1, 17.2, 17.4, 17.5_

  - [x] 14.2 Implement the `i2f` CLI and headless runner
    - Commands: `run`, `approve` (approve/reject/request-changes with approver ID and comment), `audit verify`, `audit export`, `dataset generate`, `package validate`, `verify-install`, `eval run`, `eval readme-table` (later commands may be stubs filled by tasks 15 and 19)
    - Headless runner drives `RunController` and loads `.apm/agents/*.agent.md` as system prompts through `ModelGateway`, injecting agent identity for `ToolPolicy`
    - `classify_failure` (environmental vs kit_defect); print cause and classification and record `run_failed`
    - _Requirements: 2.1, 10.3, 11.3, 11.7, 16.7, 16.8, 16.9_

  - [ ]* 14.3 Write property test for failure classification
    - **Property 41: Failure classification separates environmental from kit defects**
    - **Validates: Requirements 16.8, 16.9**

  - [ ]* 14.4 Write unit tests for untrusted-data wrapping and masked tool results
    - Every artefact result is wrapped in `<untrusted-data>` and contains no labelled Sensitive_Data
    - _Requirements: 8.1, 17.2_

- [x] 15. Build the APM package primitives, manifest, and installer
  - [x] 15.1 Write the five agent definitions
    - `.apm/agents/i2f-orchestrator`, `i2f-log-trace-analyst`, `i2f-dlq-inspector`, `i2f-change-correlator`, `i2f-fix-drafter` `.agent.md` with `name`, `description`, `tools` (per design table), role, inputs, outputs, and rules (evidence citation, untrusted data, no direct writes)
    - _Requirements: 1.2, 2.5, 17.2, 17.4_

  - [x] 15.2 Write the `rca-triage` skill
    - `SKILL.md` (frontmatter `name: rca-triage`, "Use when..." description) with the ordered steps, categories, evidence rules, and output contract
    - `references/playbook.md`, `failure-categories.md`, `evidence-rules.md`, and `references/examples/` reference RCA JSON + Markdown that pass `RcaValidator`
    - _Requirements: 1.3, 6.1, 6.2, 6.3, 6.4, 6.6_

  - [x] 15.3 Write prompts and the untrusted-data instruction
    - `.apm/prompts/i2f-triage`, `i2f-analyze-telemetry`, `i2f-inspect-dlq`, `i2f-correlate-changes`, `i2f-draft-fix`, `i2f-approve`, `i2f-verify-audit` `.prompt.md`
    - `.apm/instructions/i2f-untrusted-data.instructions.md` with `applyTo: "**"`
    - _Requirements: 1.3, 17.2_

  - [x] 15.4 Implement the masking hook
    - `.apm/hooks/i2f-masking.json` (`UserPromptSubmit`, `PreToolUse`) and `scripts/i2f_mask_hook.py` reading event JSON from stdin, running `Masker.scan`, exiting 2 with masked preview on detection or on masking error (fail closed)
    - _Requirements: 1.3, 8.1, 8.7_

  - [x] 15.5 Write the `apm.yml` manifest
    - Name, semver version, description, author team, licence, `includes: auto`, `dependencies.mcp` for `i2f-tools`, and the `x-capgemini` block (capability ER&D Software Engineering, Transversal, optional Life Sciences, artifact list, runtime dependencies); add `LICENSE`
    - _Requirements: 1.1, 1.4, 1.5, 1.6_

  - [x] 15.6 Implement package validation, post-install verification, and installer scripts
    - `i2f package validate`: manifest parses, `x-capgemini` fields present, every listed artifact exists, every `.apm/` primitive listed, skill name equals folder, README and LICENSE present; report every missing path
    - `i2f verify-install`: map artifacts to harness deploy locations, print `SUCCESS` or `FAILED` with name and path per missing artifact, non-zero exit on failure
    - `install.ps1` and `install.sh` running `apm install` then `i2f verify-install`
    - _Requirements: 1.1, 1.7, 1.8, 1.9, 1.10, 1.11_

  - [ ]* 15.7 Write property test for post-install verification
    - **Property 38: Post-install verification reports exactly the missing artifacts**
    - **Validates: Requirements 1.8, 1.9, 1.10**

  - [ ]* 15.8 Write property test for package validation
    - **Property 39: Package validation fails on missing referenced artifacts**
    - **Validates: Requirements 1.11**

  - [ ]* 15.9 Write unit tests for the masking hook script
    - Exit 2 on Sensitive_Data, exit 2 on masking error, exit 0 on clean input
    - _Requirements: 8.1, 8.7_

- [x] 16. Wire the end-to-end demo slice
  - [x] 16.1 Wire a full headless Incident_Run with mock adapters and replay provider
    - `i2f run --incident dataset/incidents/INC-002/incident.json` goes through scope, specialists, RCA, Fix_Drafter, FixVerifier, gate, and draft PR artefact
    - Record replay fixtures for all five seeded incidents under `tests/fixtures/replay/`
    - _Requirements: 2.4, 2.5, 2.6, 9.6, 10.1, 14.3, 16.6_

  - [ ]* 16.2 Write property test for no sensitive-data leaks
    - **Property 7: No sensitive value leaks into any sink**
    - Check model inputs, audit trail, RCA, and draft PR artefacts for original values and vault entries; also env-provided credentials (Property 35 second half)
    - **Validates: Requirements 8.6, 11.6**

  - [ ]* 16.3 Write integration tests for the end-to-end demo and network isolation
    - Completed run, draft PR artefact, intact audit chain; mock-only run with outbound network blocked except the model stub; APM install into a temp workspace followed by `verify-install`
    - _Requirements: 1.7, 14.3, 16.6_

- [x] 17. Checkpoint - Demoable end-to-end slice
  - Ensure all tests pass, ask the user if questions arise.

- [x] 18. Implement real adapters
  - [x] 18.1 Implement Azure telemetry and Service Bus adapters
    - App Insights via `azure-monitor-query` (KQL over `traces`, `exceptions`, `requests`, `dependencies`); Service Bus `peek_messages` on `$DeadLetterQueue` only; credentials from `DefaultAzureCredential`; errors normalised to `AdapterError`
    - _Requirements: 4.5, 14.4, 14.5, 14.7_

  - [x] 18.2 Implement GitHub and Azure DevOps adapters
    - Source control (commits, diffs) and PR hosting via REST with `httpx`; GitHub `draft: true`, Azure DevOps `isDraft: true`; tokens from `GITHUB_TOKEN`/`AZURE_DEVOPS_PAT` env vars; all writes through `ExternalWriteGuard`
    - _Requirements: 9.7, 14.4, 14.5, 14.7_

  - [x] 18.3 Register real adapters in AdapterRegistry and config schema
    - Names `appinsights`, `servicebus`, `github`, `azure_devops`
    - _Requirements: 14.6_

  - [ ]* 18.4 Write unit tests for real adapters with mocked HTTP/SDK clients
    - Draft flag always set, peek-only DLQ calls, credentials absent from audit entries, connection errors produce `AdapterError`
    - _Requirements: 4.5, 9.7, 14.5, 14.7_

- [x] 19. Implement the evaluation harness
  - [x] 19.1 Implement `i2f eval run` and metrics
    - Run every seeded incident headless in one command with `ScriptedApprover` in `--automated` mode
    - Compute triage time, MTTR proxy excluding AWAITING_APPROVAL time, root-cause accuracy, first-fix accuracy against hidden acceptance tests in a separate harness-only worktree, masking recall/precision against `labels/sensitive.jsonl`, and percentage reduction vs `baseline.json`
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7, 12.9_

  - [x] 19.2 Implement results reports and README model table
    - `eval/results/<timestamp>-<model>.json` and `.md` with per-incident and aggregate metrics, model ID, kit version, `approval_mode`; `i2f eval readme-table` regenerates the supported-models table
    - _Requirements: 12.8, 15.2_

  - [ ]* 19.3 Write unit tests for metric formulas
    - Fixed fixtures with hand-computed expected values for every metric
    - _Requirements: 12.2, 12.3, 12.4, 12.5, 12.6, 12.7_

- [x] 20. Write the README and demo evidence
  - [x] 20.1 Generate demo evidence artefacts
    - Script `scripts/build_demo_evidence.py` producing `docs/samples/` sample RCA (JSON + Markdown), draft PR description, audit trail excerpt with verification report, latest eval results, and placeholders for screenshots/demo link
    - _Requirements: 16.3, 16.4_

  - [x] 20.2 Write README.md with all mandatory sections
    - Problem statement and target use case, intended users, how to use (setup, installation, execution), inputs, outputs, parameters, supported Foundation_Models (generated table), expected benefits, prerequisites and dependencies, example usage, demonstration evidence
    - Capability mapping (ER&D Software Engineering), Transversal applicability with optional Life Sciences angle; Responsible AI measures and known limitations; External_Factor retry and troubleshooting steps
    - _Requirements: 15.2, 16.1, 16.2, 16.3, 16.4, 16.5, 16.10_

  - [ ]* 20.3 Write unit test for README completeness
    - Assert every mandatory section heading, capability/industry statements, and sample artefact links exist
    - _Requirements: 16.1, 16.2, 16.3, 16.5_

- [x] 21. Implement the pre-publish privacy and secret scan
  - [x] 21.1 Implement `i2f package scan`
    - Scan every file that would be published for secrets (key/token/connection-string patterns, high-entropy strings), unmasked Sensitive_Data outside reserved fictional ranges, `dataset/ground_truth/` leakage into the package, `runs/` or vault files, and real-looking infrastructure endpoints; non-zero exit with file and line per finding
    - Invoke the scan from `i2f package validate`
    - _Requirements: 13.5, 14.5_

  - [ ]* 21.2 Write unit tests for the scanner
    - Seeded secret and real-looking PII fixtures are reported; reserved-range synthetic values pass
    - _Requirements: 13.5, 14.5_

  - [x] 21.3 Add a CI workflow
    - `.github/workflows/ci.yml` running `uv run pytest` (Hypothesis CI profile), `dotnet test` for the sample app, `i2f package validate`, and `i2f package scan`
    - _Requirements: 1.11, 13.7, 14.5_

- [x] 22. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP; the demo slice (task 17) does not depend on them.
- Each of the design's 41 correctness properties maps to exactly one property test sub-task.
- Checkpoints at tasks 4, 10, 17, and 22 give incremental validation; task 17 is the demo milestone to hit before real adapters and reporting.
- Live-model evaluation runs (needed for the README model table) require a configured Foundation_Model endpoint; CI uses the `replay` provider.
- The Capgemini publish page could not be retrieved during design (assumption A1); adjust task 15.5–15.6 layout checks once it is reviewed.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.4"] },
    { "id": 2, "tasks": ["1.3", "2.1"] },
    { "id": 3, "tasks": ["2.2", "2.3", "2.4", "2.5", "2.6", "3.1"] },
    { "id": 4, "tasks": ["3.2", "3.3", "3.4", "3.5"] },
    { "id": 5, "tasks": ["4"] },
    { "id": 6, "tasks": ["5.1", "6.1", "6.6", "6.9", "7.1", "8.1"] },
    { "id": 7, "tasks": ["5.2", "6.2", "6.3", "6.4", "6.5", "6.7", "6.8", "6.10", "6.11", "6.12", "7.2", "7.3", "8.2", "8.3", "8.4", "8.15"] },
    { "id": 8, "tasks": ["5.3", "5.4", "7.4", "7.5", "7.6", "8.16", "9.1"] },
    { "id": 9, "tasks": ["7.7", "7.8", "8.5", "9.2"] },
    { "id": 10, "tasks": ["8.6", "8.7", "8.8", "8.9", "8.10"] },
    { "id": 11, "tasks": ["8.11"] },
    { "id": 12, "tasks": ["8.12", "8.13", "8.14"] },
    { "id": 13, "tasks": ["10"] },
    { "id": 14, "tasks": ["11.1", "13.1", "14.1", "15.1", "15.2", "15.3", "15.4"] },
    { "id": 15, "tasks": ["11.2", "13.2", "14.2", "14.4", "15.5"] },
    { "id": 16, "tasks": ["11.3", "12.1", "14.3", "15.6", "15.9"] },
    { "id": 17, "tasks": ["12.2", "12.3", "13.3", "15.7", "15.8"] },
    { "id": 18, "tasks": ["16.1"] },
    { "id": 19, "tasks": ["16.2", "16.3"] },
    { "id": 20, "tasks": ["17"] },
    { "id": 21, "tasks": ["18.1", "18.2", "19.1", "21.1"] },
    { "id": 22, "tasks": ["18.3", "19.2", "21.2"] },
    { "id": 23, "tasks": ["18.4", "19.3", "20.1", "21.3"] },
    { "id": 24, "tasks": ["20.2"] },
    { "id": 25, "tasks": ["20.3"] },
    { "id": 26, "tasks": ["22"] }
  ]
}
```
