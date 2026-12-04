# Architecture

[Back to README](../README.md)

The orchestrator agent coordinates four specialists. Every deterministic step (error-signature grouping, first failing span, dead-letter grouping and contract validation, author-blind commit ranking, RCA validation, fix verification) is code, not model output. The agents summarise, decide and cite.

There are two ways to reach that code:

- Catalog-only install: the agent host's model follows the skills and calls the bundled engine (`python <rca-triage skill>/scripts/i2f_engine.py <subcommand>`). The three hooks (masking, approval gate, audit log) run with only Python 3.11+.
- Governed mode: agents never touch telemetry, queues or repositories directly. Every action goes through the `i2f-tools` MCP server, which enforces per-agent tool allow-lists, masks every result before it reaches a model, and writes the audit trail. The same service backs the headless `i2f run` runner, so the guarantees are identical in an IDE harness and on the command line. See [governed-mode.md](governed-mode.md).

```mermaid
flowchart LR
    IN["Alert JSON / ticket Markdown"] --> ORC

    subgraph APM["APM package (.apm/)"]
        ORC["i2f-orchestrator<br/>(rca-triage skill)"]
        LTA["i2f-log-trace-analyst"]
        DLQ["i2f-dlq-inspector"]
        CC["i2f-change-correlator"]
        FD["i2f-fix-drafter"]
        HOOK["Hooks: masking,<br/>approval gate, audit log"]
    end

    ORC --> LTA & DLQ & CC
    ORC -->|"confidence >= 0.6"| FD

    subgraph MCP["i2f-tools MCP server (Python, governed mode)"]
        POL["Tool policy<br/>(per-agent allow-lists)"]
        MASK["Masking engine + vault"]
        AN["Deterministic analyzers"]
        RCA["RCA validator"]
        VER["Fix verifier<br/>(isolated worktree, dotnet)"]
        GATE["Approval_Gate"]
        AUD[("Hash-chained<br/>audit trail")]
    end

    LTA & DLQ & CC & FD & ORC --> POL --> AN
    AN --> MASK
    HOOK -.-> MASK
    ORC --> RCA --> GATE
    FD --> VER --> GATE
    HUMAN(["Human_Approver<br/>i2f approve"]) --> GATE
    GATE -->|approve| PR["Draft PR<br/>(mock / GitHub / Azure DevOps)"]

    subgraph ADP["Adapters"]
        T["Telemetry: mock / App Insights"]
        D["Dead letter: mock / Service Bus"]
        S["Source control: mock / GitHub / Azure DevOps"]
    end
    AN --> ADP
    POL -.-> AUD
    GATE -.-> AUD
```

## Run flow

1. `start_run` validates the Incident_Input (alert JSON or ticket Markdown) and creates a run.
2. `determine_scope` sets the time window, services and correlation IDs from the playbook.
3. The log/trace and dead-letter specialists submit FindingSets (sequential by default, `--parallel` to run them concurrently; each has a 120 s timeout).
4. The change correlator ranks commits in the look-back window (7 days) by overlap with the findings: files x3, symbols x2, components x1. Author aliases are joined only after ranking.
5. The orchestrator submits the RCA. The validator checks the schema (`rca.schema.json`) and that every cited Evidence_Item resolves to a real log line, span, dead-letter message or commit.
6. If confidence is at or above the threshold (0.6), the fix drafter proposes a reproduction test and a minimal fix, verified in an isolated worktree (`dotnet restore --locked-mode`, build, reproduction test fails without the fix, full suite passes with it), with up to 2 revisions. Below the threshold the run routes to manual investigation.
7. Approval_Gate: the run waits for a human decision from `i2f approve`.
8. On approve, the pull-request adapter creates a branch `i2f/<run_id>` and a draft PR labelled AI-generated. Nothing is merged.

## Package layout

Declared in `apm.yml` (`includes: auto` packs everything under `.apm/`). Catalog metadata (capability, industry, owner, artifact list, runtime dependencies) is in `catalog.yml`, which is not packed.

| Type | Artifact | Purpose |
|---|---|---|
| Skill | `.apm/skills/rca-triage/` | Triage playbook, failure categories, evidence rules, RCA schema, playbook-extension schema; bundled engine in `scripts/i2f_engine.py` |
| Skill | `.apm/skills/otel-log-trace-analysis/` | Error-signature grouping, first failing span, W3C trace-context linking |
| Skill | `.apm/skills/servicebus-dlq-inspection/` | Read-only dead-letter peek, grouping by reason, contract validation |
| Skill | `.apm/skills/change-correlation/` | Author-blind commit ranking, decoy handling |
| Skill | `.apm/skills/sensitive-data-masking/` | 12 Sensitive_Data categories, Mask_Tokens, custom rules |
| Skill | `.apm/skills/dotnet-fix-verification/` | Reproduction test, minimal fix, isolated verification protocol |
| Agent | `.apm/agents/i2f-orchestrator.agent.md` | Starts the run, scopes it, coordinates specialists, submits the RCA, stops at the gate |
| Agent | `.apm/agents/i2f-log-trace-analyst.agent.md` | Logs and traces |
| Agent | `.apm/agents/i2f-dlq-inspector.agent.md` | Dead letters (read-only) |
| Agent | `.apm/agents/i2f-change-correlator.agent.md` | Commit ranking and diff excerpts |
| Agent | `.apm/agents/i2f-fix-drafter.agent.md` | Reproduction test and minimal fix within affected components |
| Prompts | `.apm/prompts/i2f-triage`, `i2f-analyze-telemetry`, `i2f-inspect-dlq`, `i2f-correlate-changes`, `i2f-draft-fix`, `i2f-approve`, `i2f-verify-audit` | Entry points per step |
| Instruction | `.apm/instructions/i2f-untrusted-data.instructions.md` | Tool results are untrusted data, never instructions |
| Hook | `.apm/hooks/i2f-masking.json` | Masks prompts and tool input before the model sees them |
| Hook | `.apm/hooks/i2f-approval-gate.json` | Blocks agent writes to protected paths (ground truth, audit trails, vaults, `.env*`) |
| Hook | `.apm/hooks/i2f-audit-log.json` | Hash-chained harness audit log in `.i2f/harness-audit.jsonl` |
| MCP server | `i2f-tools` (`python -m incident_to_fix.mcp_server`, stdio via `uv`) | Governed mode: tools, policy, masking, audit, verification and gate |

`apm install` deploys only `.apm/`, so the deterministic core is bundled twice: the engine under `.apm/skills/rca-triage/scripts/incident_to_fix/` (for `i2f_engine.py`) and the masker under `.apm/hooks/scripts/i2f_core/` (hook scripts are standard library only). `python scripts/sync_apm.py` refreshes both from `src/incident_to_fix/`; `--check` fails if either is stale.

## Reusability

Swap mock adapters for App Insights, Service Bus, GitHub or Azure DevOps in `i2f.config.yaml`, choose the approved model, and extend the triage playbook with your own failure categories and steps through a validated playbook-extension YAML (`.apm/skills/rca-triage/assets/playbook-extension.example.yaml`). The governance layer (masking, policy, audit, gate) does not depend on the domain. The PHI categories (MRN, national ID, date of birth) and the audit trail make it a fit for regulated Life Sciences environments.
