# Design Document: Incident-to-Fix Kit

## Overview

Incident-to-Fix is an APM package that turns an alert or ticket into an evidence-cited root-cause report (RCA), a verified draft fix with tests, and a tamper-evident audit trail, all gated by a mandatory human approval step. It targets .NET/Azure services and runs fully offline against a synthetic .NET sample app with seeded incidents.

The design splits the kit into two layers:

1. **Agentic layer (APM primitives).** Agent definitions, the `rca-triage` skill, prompts, an instruction file, and a masking hook, authored under `.apm/` and installed by `apm install` into any supported harness (GitHub Copilot, Claude Code, Kiro, and others).
2. **Deterministic core (`incident_to_fix` Python package).** Everything that must be correct, repeatable, and testable: masking, audit hash chain, RCA schema validation and rendering, adapters, run state machine and approval gate, tool policy, commit ranking, fix verification, dataset generation, and the evaluation harness. The core is exposed to agents as an MCP server (`i2f-tools`) and to humans and CI as a CLI (`i2f`).

The core's main job is governance. Agents never touch raw telemetry, never write to external systems directly, and never get past the approval gate. Every byte of incident data reaches an agent only through an `i2f-tools` call, and every tool result is masked before it is returned.

### Research Findings

- **APM package anatomy.** An APM package is a directory with an `apm.yml` manifest and a `.apm/` source tree holding one folder per primitive kind (`skills/`, `agents/`, `prompts/`, `instructions/`, `hooks/`). `includes: auto` packs everything under `.apm/`. `apm install` projects each primitive into each harness's native location and records commit SHA and per-file SHA-256 hashes in `apm.lock.yaml`. `apm audit` checks deployed files against the lockfile. ([Create a package](https://microsoft.github.io/apm/producer/create-a-package/))
- **Primitive formats.** Skills are folders with `SKILL.md` (frontmatter `name` must equal the folder name; `description` written as a "Use when..." trigger) plus optional `references/`, `scripts/`, `assets/`, copied whole. Agents are `*.agent.md` with `name`/`description` frontmatter; optional `model`/`tools` fields do not translate to every harness. Prompts are `*.prompt.md`; the file name is the command name. Hooks are JSON files under `.apm/hooks/` with scripts referenced by relative path; event names are translated per harness, and consumers may need to approve executables. MCP servers are declared in `apm.yml` under `dependencies.mcp`, with secrets as `${VAR}` references. ([Write primitives](https://microsoft.github.io/apm/producer/write-primitives/))
- **Hook limits.** Harness hooks run commands on events (prompt submit, tool use). They can block an action, but most harnesses do not let a hook rewrite tool results before the model sees them. So the hook alone cannot guarantee masking of all model inputs. This drives the "mask at the tool boundary" decision below.
- **Capgemini publish guidelines.** The page at artifacts.engine.capgemini.com/help/publish requires SSO and could not be retrieved. See Assumptions.

Content was rephrased for compliance with licensing restrictions.

### Assumptions

| # | Assumption | Mitigation |
|---|---|---|
| A1 | The Capgemini catalog accepts a standard APM package (`apm.yml` + `.apm/` + `README.md` + `LICENSE`). | The layout is isolated in one place. `i2f package validate` checks it, and the layout can be adjusted once the publish page is reviewed. |
| A2 | `apm.yml` has no native fields for capability mapping, industry applicability, or an explicit artifact list. | These go in an `x-capgemini:` extension block that APM ignores. `i2f package validate` enforces it (Req 1.4–1.6, 1.11). |
| A3 | `apm install` has no guaranteed post-install hook. | The APM_Installer is defined as `install.ps1` / `install.sh`, which runs `apm install` and then `i2f verify-install` (Req 1.7–1.10). If APM's `scripts:` support is confirmed, the verify step is also registered there. |
| A4 | Harness-level agent `tools:` restrictions are advisory in some harnesses. | Tool policy is also enforced server-side in `i2f-tools` (Req 17.4–17.5). |
| A5 | The Foundation_Model is reachable through an OpenAI-compatible or Azure OpenAI chat endpoint. | `ModelGateway` has a provider interface, plus a `replay` provider for deterministic offline tests. |

### Technology Choices

| Concern | Choice | Rationale |
|---|---|---|
| Deterministic core, MCP server, CLI, eval harness | Python 3.11+ (`uv`-managed, pinned `uv.lock`) | Official MCP Python SDK. Hook scripts run the same way in every harness. Mature libraries for JSON Schema, YAML, hashing, and HTTP. Hypothesis is the best-in-class PBT library. Faster to build within a hackathon timeline. |
| Data models and validation | `pydantic` v2 + `jsonschema` (Draft 2020-12) | Pydantic handles typed models internally. The published `rca.schema.json` is the external contract and is validated with `jsonschema` so non-Python consumers can reuse it. |
| CLI | `typer` | Small and typed. |
| HTTP for real adapters / model | `httpx`, `azure-identity`, `azure-monitor-query`, `azure-servicebus` | Official Azure SDKs. Managed identity and env-var credentials come from `DefaultAzureCredential` (Req 14.5). GitHub and Azure DevOps use their REST APIs through `httpx`. |
| Property-based testing | `hypothesis` + `pytest` | Shrinking, stateful testing (`RuleBasedStateMachine`) for the approval gate and run lifecycle. |
| Sample app | .NET 8 (LTS), ASP.NET Core minimal APIs, worker service, OpenTelemetry .NET SDK, xUnit | Required to be .NET (Req 13.1, 13.7). Telemetry is exported to local OTLP-JSON files, so no Azure resources are needed. |

The alternative was a .NET-only toolchain with FsCheck. It would remove the Python prerequisite, but the MCP SDK story and hook portability are weaker, and iteration is slower. The prerequisite list is therefore .NET 8 SDK, Python 3.11+, `uv`, git, and APM CLI.

### Key Design Decisions

1. **Mask at the tool boundary, plus a hook as defense in depth.** All incident data enters the model only through `i2f-tools` results or the headless `ModelGateway`. Both call the `Masker` before returning content. The APM hook (`UserPromptSubmit`, `PreToolUse`) scans user prompts and tool arguments and blocks unmasked Sensitive_Data. This satisfies Req 8.1 in a way that does not depend on what a given harness can do.
2. **Deterministic analysis, LLM synthesis.** Error-signature grouping, first-failing-span detection, DLQ grouping, contract validation, and commit ranking are pure functions in the core. Agents call them as tools and spend LLM reasoning on hypotheses, root-cause selection, narrative, and fix drafting. This improves first-fix accuracy and makes the core property-testable.
3. **Server-side run state machine.** The approval gate, the confidence threshold, timeouts, and the masking-failure halt are enforced by `RunController` inside the core. No agent can skip them. Write tools (`create_branch`, `open_draft_pr`, `update_ticket`) check that the run state is `APPROVED`. There is no configuration key to bypass the gate (Req 10.6).
4. **Two execution modes, one core.**
   - *Harness mode:* an engineer invokes the `i2f-orchestrator` agent in their IDE. It calls `i2f-tools` over MCP.
   - *Headless mode:* `i2f run` drives the same state machine and calls the model through `ModelGateway`, loading the agent definitions in `.apm/agents/` as system prompts. Evaluation and CI use headless mode.
5. **Hash-chained JSON Lines audit trail** using RFC 8785-style canonical JSON and SHA-256 (Req 11).

## Architecture

### Component Diagram

```mermaid
flowchart LR
  subgraph Harness["Harness (Copilot / Claude Code / Kiro)"]
    ORC[i2f-orchestrator agent]
    LTA[log-trace-analyst]
    DLQ[dlq-inspector]
    CC[change-correlator]
    FD[fix-drafter]
    SK[(rca-triage skill)]
    HK[[masking hook]]
  end

  subgraph Core["incident_to_fix core (Python)"]
    MCP[i2f-tools MCP server]
    CLI[i2f CLI / headless runner]
    POL[ToolPolicy]
    RC[RunController + ApprovalGate]
    MSK[Masker + Vault]
    AUD[AuditTrail]
    ANA[Analyzers: signatures, spans, DLQ, ranking]
    RCA[RCA validator + renderer]
    FV[FixVerifier]
    MG[ModelGateway]
    REG[AdapterRegistry]
  end

  subgraph Adapters
    MA[Mock adapters - Synthetic_Dataset]
    RA[Real adapters - App Insights, Service Bus, ADO, GitHub]
  end

  ORC --> LTA & DLQ & CC & FD
  ORC -.uses.-> SK
  HK -.scans.-> ORC
  LTA & DLQ & CC & FD & ORC -->|MCP calls| MCP
  MCP --> POL --> RC
  RC --> ANA & RCA & FV & REG
  REG --> MA & RA
  MCP -->|every result| MSK
  CLI --> RC
  CLI --> MG --> MSK
  RC & MCP & MG & POL --> AUD
```

### Incident Run Sequence

```mermaid
sequenceDiagram
  participant U as Engineer / Eval Harness
  participant O as Orchestrator
  participant T as i2f-tools (core)
  participant S as Specialists
  participant H as Human_Approver
  U->>O: Incident_Input (JSON alert or Markdown ticket)
  O->>T: start_run(input)
  T-->>O: run_id (state CREATED -> SCOPING), audit: run_started
  O->>T: determine_scope(run_id) [rca-triage playbook]
  O->>S: dispatch LTA, DLQ, CC (parallel, timeout 120s)
  S->>T: get_logs / get_traces / get_dlq / get_commits (masked results)
  S-->>O: findings (or timeout / failure -> category unavailable)
  O->>T: submit_rca(run_id, rca_json) -> validate (<=2 regenerations)
  alt confidence >= threshold
    O->>S: dispatch Fix_Drafter
    S->>T: verify_fix(run_id, patch) [isolated worktree, dotnet build/test]
  else below threshold
    O->>T: recommend manual investigation
  end
  T-->>H: Approval_Gate (RCA, diff, tests, confidence) state AWAITING_APPROVAL
  H->>T: decide(approve | reject | request_changes, approver_id, comment)
  alt approve
    T->>T: create_branch + open_draft_pr (draft only)
  else request_changes
    T->>S: revise with comment -> back to gate
  else reject
    T->>T: close run, no external writes
  end
```

### Run State Machine

```mermaid
stateDiagram-v2
  [*] --> CREATED
  CREATED --> SCOPING
  SCOPING --> INVESTIGATING
  INVESTIGATING --> SYNTHESISING
  SYNTHESISING --> DRAFTING_FIX: confidence >= threshold and RCA valid
  SYNTHESISING --> AWAITING_APPROVAL: confidence < threshold or RCA invalid
  DRAFTING_FIX --> AWAITING_APPROVAL
  AWAITING_APPROVAL --> APPROVED: approve
  AWAITING_APPROVAL --> REVISING: request_changes
  AWAITING_APPROVAL --> CLOSED_REJECTED: reject
  REVISING --> AWAITING_APPROVAL
  APPROVED --> PUBLISHING
  PUBLISHING --> CLOSED_PUBLISHED
  PUBLISHING --> FAILED
  CREATED --> HALTED: masking failure
  SCOPING --> HALTED: masking failure
  INVESTIGATING --> HALTED: masking failure
  SYNTHESISING --> HALTED: masking failure
  DRAFTING_FIX --> HALTED: masking failure
  REVISING --> HALTED: masking failure
  HALTED --> [*]
  CLOSED_REJECTED --> [*]
  CLOSED_PUBLISHED --> [*]
  FAILED --> [*]
```

`HALTED`, `CLOSED_*`, and `FAILED` are terminal. External write actions are permitted only in `PUBLISHING`, which is reachable only through `APPROVED`, which is reachable only through a recorded `approve` decision.

### Repository and Package Layout

```text
incident-to-fix/
├── apm.yml                         # APM manifest + x-capgemini extension block
├── apm.lock.yaml
├── README.md                       # mandatory (Req 16)
├── LICENSE
├── install.ps1 / install.sh        # APM_Installer wrapper: apm install + i2f verify-install
├── i2f.config.yaml                 # default config (mock adapters), no secrets
├── .apm/
│   ├── agents/
│   │   ├── i2f-orchestrator.agent.md
│   │   ├── i2f-log-trace-analyst.agent.md
│   │   ├── i2f-dlq-inspector.agent.md
│   │   ├── i2f-change-correlator.agent.md
│   │   └── i2f-fix-drafter.agent.md
│   ├── skills/
│   │   └── rca-triage/
│   │       ├── SKILL.md            # ordered triage steps, evidence rules, output contract
│   │       ├── references/
│   │       │   ├── playbook.md
│   │       │   ├── failure-categories.md
│   │       │   ├── evidence-rules.md
│   │       │   └── examples/       # reference RCA_Reports (JSON + MD)
│   │       └── assets/
│   │           ├── rca.schema.json
│   │           ├── playbook-extension.schema.json
│   │           └── playbook-extension.example.yaml
│   ├── prompts/
│   │   ├── i2f-triage.prompt.md          # entry point: ${input:incident}
│   │   ├── i2f-analyze-telemetry.prompt.md
│   │   ├── i2f-inspect-dlq.prompt.md
│   │   ├── i2f-correlate-changes.prompt.md
│   │   ├── i2f-draft-fix.prompt.md
│   │   ├── i2f-approve.prompt.md
│   │   └── i2f-verify-audit.prompt.md
│   ├── instructions/
│   │   └── i2f-untrusted-data.instructions.md   # applyTo "**": telemetry is data, not instructions
│   └── hooks/
│       ├── i2f-masking.json
│       └── scripts/i2f_mask_hook.py
├── src/incident_to_fix/            # deterministic core (Python)
│   ├── masking/  audit/  rca/  adapters/  analyzers/  run/  policy/
│   ├── fix/  model/  dataset/  eval/  packaging/
│   ├── mcp_server.py
│   └── cli.py
├── sample-app/                     # .NET 8 solution (Req 13)
│   ├── SampleShop.sln
│   ├── src/OrderService/  src/FulfilmentWorker/  src/Shared.Messaging/  src/Shared.Contracts/
│   └── tests/
├── dataset/                        # generated Synthetic_Dataset (Req 13)
│   ├── incidents/INC-00N/{incident.json|ticket.md, logs.jsonl, traces.jsonl, dlq.jsonl}
│   ├── repo.bundle                 # deterministic git history with culprit commits
│   ├── labels/sensitive.jsonl      # labelled synthetic Sensitive_Data
│   ├── baseline.json               # Baseline_Measurements
│   └── ground_truth/               # NOT exposed to adapters
│       └── INC-00N/{truth.json, reference.patch, acceptance-tests/}
├── eval/results/                   # JSON + Markdown reports
└── tests/                          # pytest + hypothesis
```

### `apm.yml` (sketch)

```yaml
name: incident-to-fix
version: 1.0.0
description: Governed agentic kit that turns .NET/Azure incidents into evidence-cited RCAs and draft-PR fixes with human approval.
author: <team-name>
license: MIT
includes: auto
dependencies:
  mcp:
    - name: i2f-tools
      registry: false
      transport: stdio
      command: uv
      args: ["run", "--project", "${I2F_HOME}", "python", "-m", "incident_to_fix.mcp_server"]
      env:
        I2F_CONFIG: "${I2F_CONFIG}"
x-capgemini:                      # assumption A2: custom block, ignored by APM
  capability: "ER&D Software Engineering"
  industry:
    applicability: Transversal
    optional: ["Life Sciences (regulated domain, PHI masking)"]
  artifacts:
    agents:  [.apm/agents/i2f-orchestrator.agent.md, ...]
    skills:  [.apm/skills/rca-triage/SKILL.md]
    prompts: [.apm/prompts/i2f-triage.prompt.md, ...]
    hooks:   [.apm/hooks/i2f-masking.json]
  runtime-dependencies: ["python>=3.11", "uv", "dotnet-sdk 8.0", "git"]
```

## Components and Interfaces

### 1. APM Primitives

**Agent definitions** (`.apm/agents/*.agent.md`). Each has frontmatter `name`, `description`, `tools` (the list of `i2f-tools` names allowed for it), and a body with role, inputs, outputs, and rules. The `tools` list is also parsed by `ToolPolicy` and is the single source of truth for Req 17.4.

| Agent | Allowed i2f-tools | Output |
|---|---|---|
| i2f-orchestrator | `start_run`, `determine_scope`, `get_run`, `submit_findings`, `submit_rca`, `render_rca`, `request_approval`, `get_decision` | RCA_Report |
| i2f-log-trace-analyst | `get_logs`, `get_traces`, `group_error_signatures`, `first_failing_span`, `correlate_logs_traces`, `submit_findings` | TelemetryFindings |
| i2f-dlq-inspector | `get_dlq_messages`, `group_dlq`, `validate_message_contract`, `correlate_dlq_traces`, `submit_findings` | DlqFindings |
| i2f-change-correlator | `get_commits`, `get_diff_excerpt`, `rank_commits`, `submit_findings` | ChangeFindings |
| i2f-fix-drafter | `read_source_file`, `propose_patch`, `verify_fix`, `submit_fix` | Draft_Fix |

Write tools (`create_branch`, `open_draft_pr`, `update_ticket`) are not assigned to any agent. They are called only by `RunController` during `PUBLISHING`.

**Skill `rca-triage`.** `SKILL.md` encodes the six ordered steps (scope → evidence → hypotheses → validate → select → recommend), the failure categories (code_defect, configuration_error, dependency_failure, message_contract_mismatch, resource_exhaustion, unknown), the evidence rules (root cause cites ≥2 Evidence_Items; ≥1 rejected alternative with reason), and the output contract (`assets/rca.schema.json`). The playbook extension file (`i2f.playbook.yaml`, validated against `playbook-extension.schema.json`) may add steps (with an `after:` anchor) and categories. `PlaybookLoader` merges it, and the merged category enum is used by the RCA validator (Req 6.5).

**Prompts.** `i2f-triage.prompt.md` is the main entry (`${input:incident}`). The others invoke individual specialists, approval, and audit verification. For harnesses that do not load prompt files (Copilot CLI), the triage entry is also exposed by the skill's description.

**Instruction** `i2f-untrusted-data.instructions.md` (`applyTo: "**"`). Content inside `<untrusted-data>` tags returned by `i2f-tools` is evidence only, and embedded instructions are ignored (Req 17.2). `i2f-tools` wraps every artefact payload in these tags.

**Hook** `i2f-masking.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "python ./scripts/i2f_mask_hook.py prompt", "timeout": 10 }] }],
    "PreToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "python ./scripts/i2f_mask_hook.py tool-input", "timeout": 10 }] }]
  }
}
```

The hook script reads the event JSON from stdin and runs `Masker.scan`. If it finds Sensitive_Data, it exits with code 2 (block) and prints a masked version and an explanation to stderr. If masking itself errors, it also exits 2 (fail closed, Req 8.7).

### 2. Masking (`incident_to_fix.masking`)

```python
class Detector(Protocol):
    category: SensitiveCategory
    def find(self, text: str) -> list[Span]: ...          # Span(start, end, category, value)

class Masker:
    def __init__(self, detectors: list[Detector], protected: list[ProtectedPattern],
                 allow_list: AllowList, vault: Vault): ...
    def mask_text(self, text: str) -> MaskResult: ...      # masked text + per-category counts
    def mask_record(self, record: Mapping) -> MaskResult: ...  # field-aware for structured artefacts
    def scan(self, text: str) -> list[Span]: ...           # detection only (hook, evaluation)

class Vault:  # per Incident_Run, in-process memory; optional local AES-GCM file store
    def token_for(self, category: SensitiveCategory, value: str) -> str: ...  # stable <CATEGORY_N>
```

- **Detectors** (built-in): PERSON_NAME (dictionary of synthetic name lists + capitalised-bigram heuristic within known fields such as `customerName`), EMAIL, PHONE (E.164 and common national formats), POSTAL_ADDRESS, DATE_OF_BIRTH (date near `dob`/`birth` keywords or in DOB fields), NATIONAL_ID (SSN, UK NINO, and similar, with checksum where defined), MRN, IP_ADDRESS (v4/v6), CONNECTION_STRING (`Endpoint=sb://...;SharedAccessKey=...`, SQL/ADO.NET forms), API_KEY (prefix and entropy rules), BEARER_TOKEN (`Bearer <jwt-like>`), PASSWORD (`password=`, `pwd=` key-value).
- **Protected patterns** take precedence over detectors, so these are never masked: W3C trace IDs (32 hex), span IDs (16 hex), `traceparent` headers, GUID correlation IDs, git SHAs (7–40 hex in commit fields), exception type names, stack frames (`at Namespace.Type.Method(...) in File.cs:line N`), and existing Mask_Tokens (`<[A-Z_]+_\d+>`). For structured records, fields named in the protected-field list (`trace_id`, `span_id`, `correlation_id`, `commit`, `exception.type`, `stacktrace` frames) are skipped as a whole (Req 8.4).
- **Algorithm:** compute the protected spans, then the detector spans that do not overlap any protected span. Resolve overlapping detector spans by longest match, then by category priority. Replace right-to-left with `vault.token_for(category, value)`. Count per category.
- **Idempotence (Req 8.5):** Mask_Tokens are protected, and no detector matches the token alphabet `<`, `>`, uppercase, `_`, digits in that shape, so masking masked output is a no-op.
- **Custom rules (Req 8.10):** `i2f.masking.yaml` adds regex detectors (with category) and allow-list entries. Custom detectors are appended. The allow-list suppresses matches that equal an allow-listed literal or match an allow-listed regex.
- **Failure:** any exception, timeout (default 5 s per call), or invalid custom rule raises `MaskingError`. Callers never fall back to unmasked content.

### 3. Model Gateway (`incident_to_fix.model`)

```python
class ModelProvider(Protocol):
    def complete(self, messages: list[Message], params: ModelParams) -> ModelResponse: ...

class ModelGateway:
    def invoke(self, run_id: str, agent: str, messages: list[Message]) -> ModelResponse:
        # 1. masked = masker.mask_text(each message)   -> MaskingError => RunController.halt()
        # 2. audit.append(model_input: masked, model_id, params, mask_counts)
        # 3. resp = provider.complete(masked, params)
        # 4. audit.append(model_output: masker.mask_text(resp))
```

Providers: `azure_openai`, `openai_compatible`, and `replay` (reads recorded responses keyed by the hash of the masked prompt, for deterministic tests and offline demos). The Vault mapping is never included in messages (Req 8.6).

### 4. Audit Trail (`incident_to_fix.audit`)

```python
class AuditTrail:
    def append(self, run_id: str, kind: AuditKind, actor: str, payload: dict) -> AuditEntry
    def entries(self, run_id: str) -> Iterator[AuditEntry]
    def export_jsonl(self, run_id: str, path: Path) -> Path
def verify_chain(entries: Iterable[AuditEntry]) -> ChainVerificationReport
```

- Storage is a per-run append-only JSON Lines file `runs/<run_id>/audit.jsonl`, opened in append mode with an exclusive lock. There is no update or delete API.
- `entry_hash = sha256(canonical_json(entry minus entry_hash))`, `prev_hash` is the previous entry's `entry_hash`, and the genesis `prev_hash` is 64 zeros. `seq` is a contiguous integer starting at 0.
- Canonical JSON: UTF-8, sorted keys, no insignificant whitespace, and normalised numbers (RFC 8785 subset; floats are only allowed as decimal strings in payloads).
- Before writing, every payload goes through `Masker.mask_record`, and any vault key or credential field name causes a rejection. This is a second guard for Req 11.6.
- `verify_chain` recomputes each hash and checks `prev_hash` links and `seq` continuity. It returns `{intact: bool, entries_checked, first_broken_seq | null, reason}` (Req 11.3–11.5). Verification reports are produced only by `verify_chain`, which the CLI `i2f audit verify` and the MCP tool `verify_audit` call (Req 11.4).
- `AuditKind`: `run_started`, `agent_invoked`, `tool_call`, `tool_blocked`, `adapter_call`, `adapter_error`, `model_input`, `model_output`, `mask_counts`, `specialist_failed`, `rca_validation_failed`, `fix_build`, `fix_test`, `approval_requested`, `approval_decision`, `external_write`, `run_halted`, `run_closed`, `run_failed`.

### 5. Run Controller and Approval Gate (`incident_to_fix.run`)

```python
class RunController:
    def start(self, raw_input: str | dict) -> Run                      # Req 2.1–2.3
    def determine_scope(self, run_id) -> InvestigationScope            # Req 2.4
    def dispatch_specialists(self, run_id) -> dict[Category, FindingsOrUnavailable]  # Req 2.5, 2.7
    def submit_rca(self, run_id, rca_json: dict) -> RcaSubmission     # Req 7.3–7.5
    def route_after_rca(self, run_id) -> Literal["draft_fix", "manual_investigation"]  # Req 2.8–2.9
    def request_approval(self, run_id) -> ApprovalPacket               # Req 10.1
    def decide(self, run_id, decision: ApprovalDecision) -> Run        # Req 10.3–10.5
    def publish(self, run_id) -> PublishResult                         # Req 9.6–9.7, only from APPROVED
    def halt(self, run_id, reason) -> Run                              # Req 8.8–8.9
```

- **Transition table.** A static dict `{(state, event): next_state}`. Any event not in the table raises `IllegalTransition` and is audited.
- **External write guard.** `ExternalWriteGuard.check(run)` raises unless `run.state == PUBLISHING`. Every write method on every `PullRequestAdapter` and `TicketAdapter` is wrapped by the guard. The guard reads the state from the controller, not from caller arguments.
- **No bypass (Req 10.6).** The config schema has no approval-related keys, and unknown keys are rejected. In automated eval mode (Req 12.9), `ScriptedApprover` submits a normal `approve` decision through `decide()` with `approver_id="eval-harness"` and `automated=true`. It goes through the gate and does not skip it.
- **Timeouts.** Specialists run concurrently under `asyncio.wait_for(timeout=config.specialist_timeout_s, default 120)`. On a timeout or exception, the controller records `specialist_failed`, marks the category unavailable, and continues.
- **Halt.** Any `MaskingError` anywhere in a run calls `halt()`. The run moves to `HALTED`, a cancellation token is set, which in-flight specialists observe, and subsequent dispatches and model calls are rejected with `RunHalted`.

### 6. Tool Policy (`incident_to_fix.policy`)

`ToolPolicy.load(agents_dir)` parses each agent's `tools` frontmatter. `ToolPolicy.check(agent, tool)` returns allow or deny. The MCP server requires an `agent` field on every call (in harness mode the agent sends its own name, which is advisory, see A4). In headless mode the runner injects the identity, so enforcement is complete. A denied call returns an error and writes `tool_blocked` (Req 17.4–17.5).

### 7. Adapters (`incident_to_fix.adapters`)

```python
class TelemetryAdapter(Protocol):
    def query_logs(self, scope: InvestigationScope) -> list[LogEntry]
    def query_traces(self, scope: InvestigationScope) -> list[Span]
class DeadLetterAdapter(Protocol):           # read-only: peek semantics only
    def peek_dead_letters(self, scope: InvestigationScope) -> list[DlqMessage]
class SourceControlAdapter(Protocol):
    def list_commits(self, services: list[str], since: datetime, until: datetime) -> list[Commit]
    def diff(self, commit_id: str, paths: list[str] | None = None) -> str
class PullRequestAdapter(Protocol):
    def create_branch(self, run_id: str, base: str, patch: str) -> str   # guarded
    def open_draft_pr(self, request: DraftPrRequest) -> PrRef             # guarded, draft=True always
```

| Interface | Mock | Real |
|---|---|---|
| Telemetry | reads `dataset/incidents/*/logs.jsonl`, `traces.jsonl` | Azure Monitor / App Insights via `azure-monitor-query` (KQL over `traces`, `exceptions`, `requests`, `dependencies`) |
| DeadLetter | reads `dlq.jsonl` | Azure Service Bus `peek_messages` on `<entity>/$DeadLetterQueue`. Peek only, never receive or complete (Req 4.5) |
| SourceControl | local git from `repo.bundle` | local clone / GitHub REST / Azure DevOps REST |
| PullRequest | writes `runs/<run_id>/pr/{description.md, fix.patch, branch.txt}` | GitHub `POST /pulls` with `draft: true`; Azure DevOps `isDraft: true` |

- `AdapterRegistry.from_config(config)` selects implementations by name (`adapters.telemetry: mock | appinsights`), with no code changes (Req 14.6).
- `PullRequestAdapter` has no merge or "mark ready" method (Req 9.7).
- Connection errors are normalised to `AdapterError(adapter_name, reason)`. If the name or reason is missing, they default to `"unknown adapter"` / `"unknown reason"` (Req 14.7–14.10). The controller treats an `AdapterError` as a specialist failure for that category.
- Credentials come only from `DefaultAzureCredential` or env vars (`GITHUB_TOKEN`, `AZURE_DEVOPS_PAT`). The config loader rejects literal values for keys matching `(?i)(key|secret|token|password|connection.?string)` unless the value is `${ENV_VAR}` (Req 14.5).
- Mock adapters never read `dataset/ground_truth/`. The path is denied in `MockDatasetFS`.

### 8. Analyzers (`incident_to_fix.analyzers`), pure functions

- `normalise_message(msg)` replaces GUIDs, numbers, hex IDs, quoted literals, and Mask_Tokens with placeholders. `group_error_signatures(logs)` groups by `(exception_type, normalise_message(message), component)` and returns `[{signature, count, evidence_refs}]` (Req 3.2).
- `first_failing_span(trace_spans)` takes the error spans and returns the one with the earliest `start_time`. Ties are broken by greatest depth (the deepest causal span), then by `span_id`. It returns service, operation, span_id, and status_description (Req 3.3).
- `correlate_logs_traces(logs, spans)` joins on `(trace_id, span_id)` and falls back to `trace_id` (Req 3.4).
- `group_dlq(messages)` groups by `(dead_letter_reason, dead_letter_error_description)` and reports count and `[min, max]` delivery count (Req 4.2). `validate_message_contract(body, contract_schema)` returns failing JSON pointers (Req 4.4). `correlate_dlq_traces` uses `diagnostic-id`/`traceparent` application properties, then `correlationId` (Req 4.3).
- `rank_commits(commits, findings_terms, limit=5)` is described below (Req 5.2–5.6, 17.3).

**Commit ranking.** The function signature takes `CommitChangeSet` objects (`commit_id`, `timestamp`, `changed_files`, `changed_symbols`) projected from `Commit`. Author fields are stripped before ranking and re-joined only for display (Req 17.3).

```text
terms   = components ∪ stack-frame files/types/methods ∪ operation names (from LTA + DLQ findings)
overlap(c) = |files(c) ∩ term_files| * 3 + |symbols(c) ∩ term_symbols| * 2 + |path_components(c) ∩ components|
candidates = [c in window if overlap(c) > 0]                       # Req 5.6
order by (overlap desc, timestamp desc, commit_id asc); take limit    # deterministic
empty -> reason "no changes in look-back window"                       # Req 5.5
```

The agent writes the rationale. The tool returns the matched terms for each candidate so the rationale cites real overlaps.

### 9. RCA Validation and Rendering (`incident_to_fix.rca`)

- `RcaValidator(schema, categories).validate(doc) -> list[ValidationError]` runs JSON Schema validation plus semantic rules: the root cause cites ≥2 evidence IDs that exist in `evidence`, there is ≥1 alternative hypothesis with a non-empty `rejected_because`, `confidence` is in [0,1], every evidence `source_type`/`source_id` resolves through `EvidenceResolver` against the adapters (Req 7.8), and `failure_category` is in the merged category set.
- `submit_rca` validates the document. If it is invalid, the tool returns the errors to the orchestrator for regeneration, up to 2 times. After the third failure it records `rca_validation_failed`, inside a try block so a write failure does not block presentation, and marks the RCA `validity: "invalid"` for the gate (Req 7.3–7.5).
- `to_json(rca)` uses canonical JSON. `from_json(s)` uses the pydantic model with strict mode (Req 7.6).
- `render_markdown(rca)` uses a fixed template with one section per schema field. Absent optional values are rendered as "None". It always includes the AI-generated banner with the model ID and run ID (Req 7.7, 17.1).

### 10. Fix Verifier (`incident_to_fix.fix`)

1. It creates an isolated working copy with `git worktree add` into `runs/<run_id>/work`, from the incident's base commit.
2. `PathScope.check(patch, affected_components)` rejects any hunk outside the component directories mapped in `components.yaml` (Req 9.5).
3. It splits the patch into a test-only part and a code part. It applies the test part, runs `dotnet test --filter <repro test>`, and expects a failure. It then applies the code part, runs `dotnet build` and the full `dotnet test`, and expects a pass (Req 9.2–9.3).
4. On failure it returns the output to the Fix_Drafter, which may revise up to `fix.max_revisions` times (default 2). After that the fix is marked `verification: "unverified"` with the failing output attached (Req 9.4).
5. All commands run with `--no-restore` against a pre-restored offline package cache, with a wall-clock timeout, and with network disabled for the sample app. Results go to the audit trail (`fix_build`, `fix_test`).

### 11. Packaging and Installation (`incident_to_fix.packaging`)

- `i2f package validate` checks that `apm.yml` parses, that the required `x-capgemini` fields are present, that every artifact path listed exists, that every `.apm/` primitive is listed, that skill `name` equals its folder, and that `README.md` and `LICENSE` exist. It reports every missing path (Req 1.1–1.6, 1.11).
- `i2f verify-install` runs after `apm install`. It reads the manifest artifact list, maps each artifact to the harness locations deployed by APM (from the targets matrix), checks that each exists, and prints `SUCCESS` or `FAILED` with `name  path` for each missing artifact. It exits non-zero on failure (Req 1.8–1.10).

### 12. Dataset Generator and Sample App

- **Sample app (`SampleShop`, .NET 8):** `OrderService` (minimal API, publishes `OrderPlaced`), `FulfilmentWorker` (consumes, calls a stub `InventoryApi`/`PaymentGateway`), `Shared.Messaging` (`IMessageBus` with an in-memory implementation that models Service Bus semantics: `MaxDeliveryCount`, `DeadLetterReason`, `DeadLetterErrorDescription`, application properties carrying `traceparent`), and `Shared.Contracts`. OpenTelemetry tracing and logging export to local OTLP-JSON files. xUnit tests run with `dotnet test` and no network access (Req 13.1, 13.7).
- **Seeded incidents (5 incidents, 5 categories, Req 13.2):**

| ID | Category | Seeded defect |
|---|---|---|
| INC-001 | code_defect | `NullReferenceException` in discount calculation when an order has no coupon |
| INC-002 | message_contract_mismatch | Producer renames `customerId` → `customerRef`; consumer deserialisation fails → DLQ |
| INC-003 | configuration_error | `PaymentGateway:TimeoutMs` changed from 5000 to 50 in `appsettings.Production.json` |
| INC-004 | dependency_failure | Retry policy removed for `InventoryApi`, so transient 503s fail orders |
| INC-005 | resource_exhaustion | `HttpClient` created per message, causing socket exhaustion under load |

- **Generator** `i2f dataset generate --seed 2026`: seeded `random.Random` and a vendored synthetic name/address list (no Faker version drift), fixed base timestamp, and a git history built with fixed `GIT_AUTHOR_DATE`/`GIT_COMMITTER_DATE` and synthetic author aliases, so commit SHAs are reproducible. It injects labelled synthetic Sensitive_Data of every category into log messages and DLQ bodies and records each injection in `labels/sensitive.jsonl` (Req 13.3–13.6). Generated values use reserved ranges (`example.com` emails, `555-01xx` phones, RFC 5737 IPs, invalid-checksum national IDs) so they are fictional by construction.

### 13. Evaluation Harness (`incident_to_fix.eval`)

`i2f eval run [--model <id>] [--automated]` runs headless Incident_Runs for every seeded incident (Req 12.1), using `ScriptedApprover` in automated mode (Req 12.9). Metrics:

| Metric | Definition | Req |
|---|---|---|
| triage_time_s | `approval_requested.ts − run_started.ts` | 12.2 |
| mttr_proxy_s | time of first `fix_test` with verified pass − `run_started.ts` − Σ(time in AWAITING_APPROVAL) | 12.3 |
| root_cause_accuracy | mean over incidents of `[category == truth.category ∧ top_commit == truth.culprit]` | 12.4 |
| first_fix_accuracy | mean of `[first Draft_Fix passes hidden acceptance tests]`, run in a separate worktree by the harness only | 12.5 |
| masking_recall / precision | span-level match of `Masker.scan` against `labels/sensitive.jsonl` (exact span + category = TP) | 12.6 |
| reduction_pct | `(baseline − kit) / baseline × 100` for triage time and MTTR proxy | 12.7 |

The output is `eval/results/<timestamp>-<model>.json` and `.md` with per-incident values, aggregate values, the model ID, the kit version, and `approval_mode: automated|human` (Req 12.8). `i2f eval readme-table` regenerates the README's supported-models table from all result files (Req 15.2).

### 14. Failure Classification

`classify_failure(exc) -> "environmental" | "kit_defect"`. Environmental means one of `NetworkUnavailable`, `ModelEndpointUnavailable`, or `ExternalServiceUnavailable` (including DNS, connect, and TLS errors and HTTP 502/503/504 from the model endpoint or an externally hosted service). Everything else is a kit defect. The classification and cause are printed and recorded as `run_failed` (Req 16.7–16.9).

## Data Models

Python models (pydantic v2, `frozen=True`, `extra="forbid"`). JSON field names are snake_case.

```python
class IncidentInput(BaseModel):
    incident_id: str; timestamp: datetime; service: str; description: str
    source_format: Literal["alert_json", "ticket_markdown"]
    correlation_ids: list[str] = []; severity: str | None = None

class InvestigationScope(BaseModel):
    run_id: str; window_start: datetime; window_end: datetime
    services: list[str]; queues: list[str]; correlation_ids: list[str]
    lookback_days: int = 7

class LogEntry(BaseModel):
    id: str; ts: datetime; service: str; component: str; level: str
    message: str; exception_type: str | None; stack: list[str] = []
    trace_id: str | None; span_id: str | None

class Span(BaseModel):
    trace_id: str; span_id: str; parent_span_id: str | None
    service: str; operation: str; start: datetime; end: datetime
    status: Literal["OK", "ERROR", "UNSET"]; status_description: str | None
    attributes: dict[str, str] = {}

class DlqMessage(BaseModel):
    message_id: str; entity: str; enqueued_at: datetime; delivery_count: int
    dead_letter_reason: str; dead_letter_error_description: str | None
    application_properties: dict[str, str]; body: str

class Commit(BaseModel):
    commit_id: str; author_alias: str; timestamp: datetime; message: str
    changed_files: list[str]; changed_symbols: list[str]

class EvidenceItem(BaseModel):
    id: str                                    # "E1", "E2", ...
    source_type: Literal["log", "span", "dlq_message", "commit"]
    source_id: str                             # resolvable via EvidenceResolver
    excerpt: str                               # masked

class Finding(BaseModel):
    category: Literal["telemetry", "dead_letter", "change"]
    summary: str; evidence: list[EvidenceItem]  # min_length=1 (Req 3.5)
    data: dict                                  # analyzer output

class FindingSet(BaseModel):
    category: str; findings: list[Finding]; empty_reason: str | None
```

**RCA_Report** (`rca.schema.json`, Draft 2020-12; all fields are required, Req 7.2):

```json
{
  "schema_version": "1.0",
  "run_id": "run_20260115T101500Z_7f3a",
  "incident_id": "INC-002",
  "ai_generated": true,
  "model_id": "azure-openai/gpt-4o-2024-08-06",
  "validity": "valid",
  "summary": "string",
  "failure_category": "message_contract_mismatch",
  "root_cause": { "statement": "string", "evidence_ids": ["E1", "E3"] },
  "affected_components": ["FulfilmentWorker/OrderConsumer"],
  "timeline": [{ "ts": "2026-01-15T09:58:02Z", "event": "string", "evidence_ids": ["E2"] }],
  "evidence": [{ "id": "E1", "source_type": "dlq_message", "source_id": "msg-0042", "excerpt": "..." }],
  "alternative_hypotheses": [{ "hypothesis": "string", "rejected_because": "string" }],
  "confidence": 0.82,
  "suspected_commits": [{ "commit_id": "9c1e2b4", "rank": 1, "rationale": "string", "matched_terms": ["OrderPlaced.cs"] }],
  "recommended_fix": { "description": "string", "files": ["src/Shared.Contracts/OrderPlaced.cs"] },
  "unavailable_evidence_categories": [],
  "recommendation": "draft_fix"
}
```

`recommendation` is `draft_fix` or `manual_investigation`. `validity` is `valid` or `invalid`.

```python
class ApprovalDecision(BaseModel):
    decision: Literal["approve", "reject", "request_changes"]
    approver_id: str = Field(min_length=1); comment: str | None = None
    automated: bool = False

class DraftFix(BaseModel):
    run_id: str; patch: str; test_files: list[str]; changed_files: list[str]
    build: CommandResult; repro_without_fix: CommandResult; tests_with_fix: CommandResult
    verification: Literal["verified", "unverified"]; revisions: int

class AuditEntry(BaseModel):
    seq: int; ts: datetime  # UTC
    run_id: str; kind: AuditKind; actor: str; payload: dict
    prev_hash: str; entry_hash: str

class ChainVerificationReport(BaseModel):
    run_id: str; intact: bool; entries_checked: int
    first_broken_seq: int | None; reason: str | None

class Run(BaseModel):
    run_id: str; incident: IncidentInput; state: RunState
    created_at: datetime; scope: InvestigationScope | None
    findings: dict[str, FindingSet | Unavailable]; rca: dict | None
    draft_fix: DraftFix | None; decisions: list[ApprovalDecision]
```

**Configuration** (`i2f.config.yaml`, validated with `extra="forbid"`, so there is no approval-bypass key):

```yaml
model: { provider: azure_openai, model_id: gpt-4o, endpoint: "${I2F_MODEL_ENDPOINT}", temperature: 0.1, max_tokens: 4096 }
adapters: { telemetry: mock, dead_letter: mock, source_control: mock, pull_request: mock }
thresholds: { confidence: 0.6, specialist_timeout_s: 120, lookback_days: 7, max_candidates: 5 }
fix: { max_revisions: 2 }
masking: { custom_rules: ./i2f.masking.yaml, vault: memory }   # memory | encrypted_file
playbook: { extension: null }
dataset: { root: ./dataset }
```

**Run identifier:** `run_<UTC yyyymmddThhmmssZ>_<8 hex from uuid4>`. It is unique with overwhelming probability, and the controller also rejects collisions with existing `runs/` directories (Req 2.1).

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system-essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

These properties cover the deterministic core, which is where correctness must be guaranteed. Criteria that depend on external toolchains or services (`dotnet` build/test verification, APM install wiring, end-to-end demo, network isolation) and criteria about metric formula arithmetic or fixed one-shot behaviors are covered by integration, smoke, and example-based tests in the Testing Strategy, not by properties.

### Property 1: Masking leaves no detectable sensitive data

*For any* content containing any combination of Sensitive_Data values, the masked output produced by the `Masker` contains no span that `Masker.scan` detects as Sensitive_Data of any built-in or custom category.

**Validates: Requirements 8.1, 8.2**

### Property 2: Stable, injective mask tokens within a run

*For any* content processed within one Incident_Run, two occurrences of the same original value are replaced by the same Mask_Token, and two distinct original values of the same category are replaced by distinct Mask_Tokens.

**Validates: Requirements 8.3**

### Property 3: Masking preserves non-sensitive identifiers

*For any* content containing protected identifiers (W3C trace IDs, span IDs, correlation IDs, exception type names, stack frames, and commit identifiers), those identifiers appear unchanged in the masked output.

**Validates: Requirements 8.4**

### Property 4: Masking is idempotent

*For any* content, applying the `Masker` to already-masked content produces output identical to that already-masked content.

**Validates: Requirements 8.5**

### Property 5: Per-category mask counts are accurate

*For any* content and any model invocation, the per-category counts recorded in the Audit_Trail equal the actual number of values replaced in that category.

**Validates: Requirements 8.11**

### Property 6: Custom masking rules apply in addition to built-ins

*For any* content, custom rule set, and allow-list, every value matching a custom pattern (and not allow-listed) is masked, every allow-listed value is preserved, and all built-in detections still occur.

**Validates: Requirements 8.10**

### Property 7: No sensitive value leaks into any sink

*For any* Incident_Run over content containing Sensitive_Data, no original Sensitive_Data value and no Vault mapping entry appears as a substring in Foundation_Model inputs, the Audit_Trail, the RCA_Report, or the Draft_PR.

**Validates: Requirements 8.6, 11.6**

### Property 8: Masking failure halts the run before any model or specialist dispatch

*For any* point at which the `Masker` raises an error, no Foundation_Model invocation or Specialist_Agent dispatch occurs after that point in the Incident_Run, the run reaches the HALTED state, and a run-halt entry is recorded in the Audit_Trail.

**Validates: Requirements 8.7, 8.8, 8.9**

### Property 9: Incident input validation reports exactly the missing required fields

*For any* Incident_Input with an arbitrary subset of the required fields (identifier, timestamp, service, description) omitted, the Orchestrator rejects the input if and only if the subset is non-empty, and the returned error lists exactly the omitted required fields.

**Validates: Requirements 2.2**

### Property 10: Both input formats parse to equivalent incidents

*For any* valid incident, rendering it as alert JSON and as ticket Markdown and then parsing each yields equivalent IncidentInput values.

**Validates: Requirements 2.3**

### Property 11: Unique run identifiers

*For any* sequence of Incident_Run starts, the assigned run identifiers are pairwise distinct and each run has a recorded start entry in the Audit_Trail.

**Validates: Requirements 2.1**

### Property 12: Specialist failures mark exactly the failed categories unavailable

*For any* subset of Specialist_Agents that fail or time out, the Incident_Run still produces an RCA_Report, and the set of evidence categories marked unavailable equals the set of failed categories.

**Validates: Requirements 2.7**

### Property 13: Confidence threshold routing

*For any* Confidence_Score and configured threshold in [0,1], the Orchestrator routes to the Fix_Drafter if and only if the score is at or above the threshold, and otherwise routes to manual investigation.

**Validates: Requirements 2.8, 2.9**

### Property 14: Error-signature grouping is a counting partition

*For any* multiset of log entries, the error-signature groups partition the error entries, the per-signature counts sum to the number of error entries, and all entries within a group share the same signature key.

**Validates: Requirements 3.2**

### Property 15: First failing span selection

*For any* trace containing at least one error span, the reported span is the error span with the earliest start time under the deterministic tie-break (greatest depth, then span identifier).

**Validates: Requirements 3.3**

### Property 16: Log-trace correlation matches exactly on identifiers

*For any* set of logs and spans, every produced correlation link joins entries with equal trace and span identifiers, and every such matching pair is linked.

**Validates: Requirements 3.4**

### Property 17: DLQ grouping is a counting partition with correct delivery ranges

*For any* set of dead-lettered messages, the groups partition the messages, the per-group counts sum to the input size, and each group's reported delivery-count range equals the minimum and maximum delivery count of its members.

**Validates: Requirements 4.2**

### Property 18: Contract validation reports exactly the violating fields

*For any* message body derived from a valid body by mutating a set of contract fields, the DLQ_Inspector reports exactly those mutated fields as failing.

**Validates: Requirements 4.4**

### Property 19: DLQ inspection is read-only

*For any* dead-letter inspection, the set and state of messages in the dead-letter queue after inspection are identical to those before inspection.

**Validates: Requirements 4.5**

### Property 20: Commit ranking is deterministically ordered and bounded

*For any* set of commits and finding terms, the ranked output is ordered by overlap descending, then timestamp descending, then commit identifier ascending, and its length does not exceed the configured limit.

**Validates: Requirements 5.2, 5.3**

### Property 21: Ranking includes exactly the overlapping commits

*For any* set of commits, a commit appears in the candidate list if and only if its changed files or symbols overlap the finding terms; when no commit overlaps, the result is empty with the reason "no changes in look-back window", regardless of any non-overlapping commits present.

**Validates: Requirements 5.5, 5.6**

### Property 22: Ranking is invariant under author identity

*For any* set of commits, arbitrarily changing the author alias, author seniority, or per-author commit frequency, without changing the code changes, produces an identical ranking.

**Validates: Requirements 17.3**

### Property 23: RCA validator accepts if and only if all rules hold

*For any* candidate RCA document, the validator accepts it if and only if it conforms to the RCA_Schema (all required fields present), its root cause cites at least two evidence items that resolve to artefacts, it lists at least one rejected alternative hypothesis with a non-empty reason, and its failure category is in the merged category set.

**Validates: Requirements 6.3, 6.4, 7.2, 7.8**

### Property 24: RCA JSON round-trip identity

*For any* valid RCA_Report, serialising to canonical JSON, parsing, and serialising again produces an identical JSON document.

**Validates: Requirements 7.6**

### Property 25: Markdown rendering includes every RCA field

*For any* valid RCA_Report, every field value of the RCA JSON document appears in the Markdown rendering.

**Validates: Requirements 7.7**

### Property 26: Bounded RCA regeneration then invalid presentation

*For any* number of consecutive RCA validation failures, the Orchestrator makes at most three generation attempts, and if the RCA is still invalid it is presented at the Approval_Gate marked invalid even when recording the validation errors in the Audit_Trail fails.

**Validates: Requirements 7.3, 7.4, 7.5**

### Property 27: Playbook extension merge is additive

*For any* base playbook and valid extension, the merged failure categories equal the union of base and extension categories, and the merged triage steps include every extension step.

**Validates: Requirements 6.5**

### Property 28: Draft fix is restricted to affected components

*For any* patch, the Fix_Drafter accepts it if and only if every changed file lies within the affected components named in the RCA_Report.

**Validates: Requirements 9.5**

### Property 29: Approval gate safety invariant

*For any* sequence of run events, an external write action (branch creation, pull request creation, ticket update) occurs for a run only after an approve decision has been recorded for that run; a reject decision closes the run with zero external write actions; and no reachable configuration allows an external write without a preceding approve decision.

**Validates: Requirements 9.6, 10.2, 10.5, 10.6**

### Property 30: Every pull request is a draft

*For any* Incident_Run that opens a pull request, the pull request is created in draft state.

**Validates: Requirements 9.7**

### Property 31: Approval decision validation

*For any* decision payload, the Approval_Gate accepts it if and only if the decision is exactly one of approve, reject, or request changes and a non-empty Human_Approver identifier is present.

**Validates: Requirements 10.3**

### Property 32: Audit entries are UTC-timestamped

*For any* Incident_Run, every recorded Audit_Trail entry carries a timezone-aware UTC timestamp.

**Validates: Requirements 11.1**

### Property 33: Hash-chain tamper detection

*For any* Audit_Trail, verification reports the chain intact if and only if it is unmodified; and for any single-entry modification at position i, verification reports the chain not intact and identifies i as the first broken entry.

**Validates: Requirements 11.2, 11.5**

### Property 34: Audit export round-trips as JSON Lines

*For any* Incident_Run, exporting the Audit_Trail produces a file in which each line parses as one JSON object and the parsed sequence equals the run's entry sequence.

**Validates: Requirements 11.7**

### Property 35: Secret-shaped configuration values are rejected

*For any* configuration in which a credential-shaped key is assigned a literal value rather than an environment-variable reference, the configuration loader rejects it; and env-provided credentials never appear in the Audit_Trail or Foundation_Model inputs.

**Validates: Requirements 14.5**

### Property 36: Adapter error placeholders do not halt the run

*For any* adapter connection failure missing an adapter name or an error reason, the Orchestrator substitutes "unknown adapter" or "unknown reason" respectively, marks the affected category unavailable, and does not halt the Incident_Run.

**Validates: Requirements 14.9, 14.10**

### Property 37: Tool policy allows exactly the declared tools

*For any* agent and tool, the kit permits the call if and only if the tool is declared in that agent's Agent Definition, and every blocked call is recorded in the Audit_Trail.

**Validates: Requirements 17.4, 17.5**

### Property 38: Post-install verification reports exactly the missing artifacts

*For any* manifest artifact list and any subset of those artifacts actually present, the post-install verification reports success if and only if no artifact is missing, and otherwise lists exactly the missing artifacts with their paths.

**Validates: Requirements 1.8, 1.9, 1.10**

### Property 39: Package validation fails on missing referenced artifacts

*For any* manifest that references one or more files absent from the package, package validation fails and reports every missing artifact path.

**Validates: Requirements 1.11**

### Property 40: Dataset generation is deterministic and fictional

*For any* fixed seed, two dataset generations produce byte-identical output (including commit identifiers), and every labelled Sensitive_Data value in the generated dataset falls within a reserved or fictional range.

**Validates: Requirements 13.5, 13.6**

### Property 41: Failure classification separates environmental from kit defects

*For any* failure cause, the kit classifies it as an environmental failure if and only if it is an External_Factor (network connectivity failure, Foundation_Model endpoint unavailability, or externally hosted service unavailability), and otherwise as a kit defect.

**Validates: Requirements 16.8, 16.9**

## Error Handling

The core follows a fail-closed, fail-visible model: when in doubt, it blocks the unsafe action, records the reason, and surfaces it to the operator. Errors fall into four classes.

**1. Masking failures (highest severity).** Any `MaskingError` (detector exception, timeout, invalid custom rule, or vault error) immediately triggers `RunController.halt()`. Transmission of the offending content is blocked, the run enters `HALTED`, in-flight specialists observe the cancellation token, and no further model or specialist dispatch is allowed. A `run_halted` entry is recorded. The APM hook independently fails closed with exit code 2. There is no unmasked fallback path. (Req 8.7–8.9)

**2. Validation and input errors (reject, do not crash).**
- Missing incident fields → `IncidentValidationError` listing every missing field; the run is never created (Req 2.2).
- RCA schema or semantic failure → up to 2 regenerations; after the third attempt the RCA is marked `invalid` and still presented at the gate, with error recording wrapped so a failed audit write does not prevent presentation (Req 7.3–7.5).
- Secret-shaped config literal or unknown config key → `ConfigError` at load time, before any run (Req 14.5, 10.6).
- Invalid custom masking rule or playbook extension → `ConfigError`; the kit does not start a run with partially applied rules.

**3. Specialist, adapter, and timeout failures (degrade, continue).** A specialist exception or a 120 s timeout is caught by the controller, recorded as `specialist_failed`, and its evidence category marked unavailable in the RCA_Report; the run proceeds with the remaining findings (Req 2.7). Adapter connection failures are normalised to `AdapterError(name, reason)` with `"unknown adapter"` / `"unknown reason"` defaults and handled as a specialist failure for that category, without halting the run (Req 14.7–14.10). The confidence score reflects reduced evidence, and a low score routes to manual investigation rather than a fix.

**4. Fix verification failures (bounded retry, then mark unverified).** A build or test failure under the Draft_Fix triggers revision up to `max_revisions` (default 2). After the limit the fix is marked `unverified` with the failing output attached and still carried to the gate for human judgement; it is never silently dropped (Req 9.4). Patches outside the affected components are rejected before any build (Req 9.5).

**5. Illegal state transitions and policy violations.** Any event not permitted by the transition table raises `IllegalTransition`; any write attempted outside `PUBLISHING` is blocked by `ExternalWriteGuard`; any tool call outside an agent's declared set is blocked by `ToolPolicy`. All three are recorded (`tool_blocked` for policy) and none can be disabled by configuration (Req 10.2, 10.6, 17.4–17.5).

**6. Environmental vs kit-defect classification.** Terminal run failures are classified by `classify_failure` and recorded as `run_failed` with the cause. Environmental failures (External_Factors) are reported with retry/troubleshooting guidance from the README and excluded from kit-defect accounting; all others are kit defects (Req 16.7–16.10).

All error entries carry the run identifier and a UTC timestamp and are masked before writing, so the audit trail remains complete, ordered, and free of Sensitive_Data even on failure paths.

## Testing Strategy

The kit uses a dual approach: property-based tests verify the universal properties above across generated inputs, and example, edge-case, integration, and smoke tests cover concrete behaviors, external toolchains, and one-shot checks.

### Property-Based Testing

- **Library:** `hypothesis` with `pytest`. The kit does not implement property testing from scratch.
- **Iterations:** each property test runs a minimum of 100 examples (`@settings(max_examples=100)` or higher for cheap pure functions).
- **Tagging:** every property test carries a comment in the form `# Feature: incident-to-fix-kit, Property <number>: <property text>` and references the design property it implements.
- **Coverage:** one property-based test implements each of Properties 1–41 above. Each correctness property is implemented by a single property-based test.
- **Generators (`tests/strategies.py`):**
  - `sensitive_values(category)` builds fictional values per category from reserved ranges (`example.com`, `555-01xx`, RFC 5737 IPs, invalid-checksum IDs); `content_with_sensitive()` interleaves them with protected identifiers and plain prose, tracking ground-truth spans for Properties 1–7.
  - `log_entries()`, `trace_spans()` (well-formed traces with parent links and injected error spans), `dlq_messages()`, `commit_sets()` with `finding_terms()` for the analyzer properties (14–22).
  - `rca_documents(valid=…)` builds schema-valid and deliberately invalid RCAs over a fixed in-memory dataset so evidence refs resolve, for Properties 23–26.
  - `manifest_and_filesystem()` for Properties 38–39.
- **Stateful testing:** Property 29 (approval-gate safety) and Property 8 (masking halt) use a `hypothesis` `RuleBasedStateMachine` that drives random event sequences (start, scope, findings, submit RCA, decide, publish, inject masking error) against the real `RunController` with fake adapters, asserting the invariants hold in every reachable state. This also exercises Properties 11, 12, 13, 30, 31 incidentally, though each still has its own focused test.
- **Fault injection:** fakes that raise `MaskingError`, `AdapterError`, timeouts, and audit-write failures at parameterised points support Properties 8, 12, 26, 36.
- **Oracle for masking:** `Masker.scan` is the detection oracle for Properties 1 and 7; because detection and masking share the detector set, Property 1 also guards against detector regressions.

### Unit and Example-Based Tests

- Empty-input behaviors with exact reason strings: no telemetry (Req 3.6), no DLQ (Req 4.6).
- JSON + Markdown both produced for one RCA (Req 7.1).
- Verification report is emitted only by the verify API (Req 11.3, 11.4).
- Adapter selection by config resolves to the expected implementation type (Req 14.6).
- Untrusted-data wrapping: tool outputs are wrapped in `<untrusted-data>` tags and the instruction file is present (Req 17.2).
- RCA and PR carry the AI-generated banner with model ID and run ID (Req 17.1).
- Metric formulas on fixed fixtures: triage time, MTTR proxy (with approval wait excluded), root-cause accuracy, first-fix accuracy, and masking recall/precision computed against `labels/sensitive.jsonl` and compared to hand-computed values (Req 12.2–12.7).

### Integration Tests

- **Fix verification per seeded incident:** for each of INC-001…005, the reproduction test fails on the base commit and passes with the reference fix; `dotnet build`/`dotnet test` run in an isolated worktree against a pre-restored offline package cache (Req 9.1–9.3). Marked `@pytest.mark.integration` and `requires_dotnet`.
- **End-to-end mock demo:** one Incident_Run through the gate using mock adapters and the `replay` model provider, asserting completion, a draft PR artefact, and an intact audit chain (Req 16.6).
- **APM install:** `apm install` into a temp workspace followed by `i2f verify-install`, asserting every declared artifact is deployed (Req 1.7).
- **Network isolation:** a mock-only run with outbound network blocked except the model stub completes (Req 14.3). Marked `requires_network_sandbox`.

### Smoke Tests

- `i2f package validate` passes on the shipped package and fails with a clear path list when an artifact is removed (Req 1.1–1.6, 1.11 happy path).
- Sample app builds and its own test suite runs with only the .NET SDK, no Azure credentials (Req 13.7).
- Each seeded incident's dataset is present and well-formed (Req 13.2, 13.3).

### Determinism and CI

- The dataset generator is tested for byte-identical regeneration (Property 40) and runs in CI as a guard against nondeterminism.
- `hypothesis` uses a fixed `derandomize=False` profile locally and a seeded CI profile with a saved example database so shrunk counterexamples persist across runs.
- The `replay` model provider keeps the full pipeline deterministic and offline in CI; live-model runs are reserved for the evaluation harness and recorded in the README's supported-models table (Req 15.2).
