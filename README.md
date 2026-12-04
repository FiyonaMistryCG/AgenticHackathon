# Incident-to-Fix

An APM package with six Agent Skills that let coding agents turn a .NET/Azure incident into an evidence-cited root-cause analysis (RCA) and a verified draft-PR fix, which a person approves.

![i2f run for INC-002](docs/screenshots/01-run.png)

| | |
|---|---|
| Artifact types | 6 Skills (primary), 5 Agent definitions, 7 Prompts, 1 Instruction, 3 Hooks, optional MCP server |
| Capability | ER&D Software Engineering |
| Industry | Transversal. Optional: Life Sciences (PHI masking, tamper-evident audit trail) |
| Stack | .NET 8 services on Azure (App Insights / OpenTelemetry, Service Bus, GitHub or Azure DevOps) |
| Data | Synthetic only (`sample-app/` "SampleShop" and five seeded incidents in `dataset/`). No client data, no credentials |
| Owner | `Incident-to-Fix` (`deep.b.patel@capgemini.com, harsh-champakkumar.shah@capgemini.com, fiyona.mistry@capgemini.com`) |

## Problem it solves
On-call engineers correlate logs, traces, dead-letter queues and recent commits by hand, under time pressure. The RCA is rarely written up with its evidence, and the fix is drafted from memory. Example: *"orders dead-letter queue growing"* turns out to be a renamed JSON field in a shared contract, found an hour later.

## Intended users
On-call and SRE engineers on .NET/Azure services, the developers who own the affected services, and the leads who approve fixes and audit what the AI did. Delivery teams can extend it with their own failure categories and adapters.

## Expected benefits
- Faster triage: deterministic code does the correlation; the agent explains and cites.
- Reviewable RCAs: schema-validated, every claim cites a log line, span, dead letter or commit that exists. Invalid RCAs are rejected.
- Safer fixes: a reproduction test fails without the fix, and build and full test suite pass with it, before a human sees it.
- Governance by construction: masking before any model call, a human Approval_Gate with no bypass, draft-only PRs, hash-chained audit trail.
- Honest caveat: on the synthetic dataset the kit reaches an RCA in about 109 s per incident, but those runs replay scripted fixtures, not a live model, and no manual baseline has been measured yet. Time savings are unproven.

## What is inside
| Skill | Use it to |
|---|---|
| `rca-triage` | Run the six-step triage playbook, classify the failure, produce a valid RCA (bundled engine in `scripts/i2f_engine.py`) |
| `otel-log-trace-analysis` | Group error logs into signatures, find the first failing span, link logs to traces |
| `servicebus-dlq-inspection` | Peek dead letters read-only, group by reason, validate bodies against the message contract |
| `change-correlation` | Rank recent commits by author-blind code-change overlap, spot decoy commits |
| `sensitive-data-masking` | Mask 12 categories of personal data, PHI and secrets before a model sees them |
| `dotnet-fix-verification` | Write a reproduction test and a minimal fix, verify it in an isolated worktree |

Agents: `i2f-orchestrator` plus four specialists (log/trace analyst, DLQ inspector, change correlator, fix drafter).
Prompts: `i2f-triage`, `i2f-analyze-telemetry`, `i2f-inspect-dlq`, `i2f-correlate-changes`, `i2f-draft-fix`, `i2f-approve`, `i2f-verify-audit`.
Instruction: `i2f-untrusted-data` (tool results are data, never instructions).
Hooks: `i2f-masking` (masks prompts and tool input), `i2f-approval-gate` (blocks agent writes to ground truth, audit trails, vaults and `.env*`), `i2f-audit-log` (hash-chained harness log). Optional MCP server `i2f-tools` for [governed mode](docs/governed-mode.md). Details: [docs/architecture.md](docs/architecture.md).

## How to use
```bash
apm install https://assets.engine.capgemini.com/<namespace>/incident-to-fix
python -m pip install -r <rca-triage skill>/scripts/requirements.txt   # pydantic, jsonschema, pyyaml
```
`<rca-triage skill>` is where your host deployed the skill (for example `.github/skills/rca-triage` or `.claude/skills/rca-triage`). The hooks need only Python 3.11+. Then ask your agent host in plain language:
- "Triage this alert and give me an evidence-cited RCA." (paste the alert JSON or ticket)
- "Group these dead letters by reason and check them against the OrderPlaced v1 contract."
- "Which recent commits best explain these errors? Show the diff excerpts."
- "Draft a minimal fix with a reproduction test. I will review it."

The host's model drives the skills and calls the bundled launcher for every count, ranking and validation.

Governed mode (full checkout, MCP server, headless runner, approval channel, eval harness):
```powershell
uv sync
uv run i2f run --incident dataset/incidents/INC-002/incident.json --replay-dir tests/fixtures/replay/INC-002
uv run i2f approve --run <run_id> --decision approve --approver <your-id>   # second terminal, one-time code
uv run i2f audit verify --run <run_id>
uv run i2f eval run --automated --replay-dir tests/fixtures/replay
uv run i2f eval readme-table
```
See [docs/governed-mode.md](docs/governed-mode.md) and [docs/cli.md](docs/cli.md).

### Inputs
| Input | Format | Example |
|---|---|---|
| Alert payload | JSON: `incident_id`, `title`, `timestamp` (UTC), `service`, `severity`, `description`, optional `correlation_ids` | `dataset/incidents/INC-002/incident.json` |
| Incident ticket | Markdown with the same fields | `dataset/incidents/INC-00N/ticket.md` |
| Telemetry, dead letters, commits | Exported files (bundled engine) or adapters: mock, App Insights, Service Bus, GitHub, Azure DevOps | `dataset/` |
| Playbook extension (optional) | YAML validated against `playbook-extension.schema.json` | `.apm/skills/rca-triage/assets/playbook-extension.example.yaml` |

### Outputs
RCA_Report (JSON per `rca.schema.json`, plus rendered Markdown), Draft_Fix (unified diff, reproduction test, verification results), draft PR (always draft, labelled AI-generated), audit trail (JSON Lines, SHA-256 hash chain), and evaluation reports in `eval/results/`.

### Parameters
Confidence threshold `0.6` (below it no fix is drafted), specialist timeout `120` s, commit look-back `7` days, max suspected commits `5`, max fix revisions `2`, adapters `mock` by default. Every key and environment variable: [docs/configuration.md](docs/configuration.md); template: [.env.example](.env.example).

## Supported foundation models
Model-agnostic. With the catalog install the host's own model is used. Governed mode supports `azure_openai`, `openai_compatible` and `replay` (recorded fixtures, not a model). The model needs reliable JSON output and tool calling; see [docs/configuration.md](docs/configuration.md#foundation-model-providers). The table is generated by `i2f eval readme-table`.

<!-- i2f:models:start -->
| Model | Kit | Date | Approval | Completed | Root-cause acc. | First-fix acc. | Mean triage | Mean MTTR proxy | Masking R/P | Reduction triage/MTTR | Report |
|---|---|---|---|---|---|---|---|---|---|---|---|
| replay (scripted demo fixtures, `scripted-demo-v1`) | 0.1.0 | 2026-12-02 | automated | 5/5 | 60.0% | 80.0% | 109.4s | 135.4s | 100.0% / 100.0% | 98.0% / 98.9% (illustrative) | [20261202T125447Z-scripted-demo-v1](eval/results/20261202T125447Z-scripted-demo-v1.md) |

- Replay rows use scripted demo fixtures authored by the kit developers, not Foundation_Model output. They show the governed pipeline end to end and are not a model benchmark.
- Live Foundation_Models (`azure_openai`, `openai_compatible` in `i2f.config.yaml`) are configurable but not yet benchmarked; a row is added here once `i2f eval run --model <id>` has produced a result file.
- Reductions marked illustrative compare against synthetic placeholder baselines (`dataset/baseline.json` source is not `manual`) and are not measured evidence.
- Generated by `i2f eval readme-table` from `eval/results/*.json`.
<!-- i2f:models:end -->

## Prerequisites and dependencies
- APM and an APM-compatible agent host (GitHub Copilot, Claude Code, Kiro).
- Python 3.11+. Hooks use the standard library only; the bundled engine needs `pydantic`, `jsonschema`, `pyyaml` (pinned in its `requirements.txt`).
- No network, credentials or model endpoint for the offline demo.
- Governed mode adds [uv](https://docs.astral.sh/uv/), .NET SDK 8.0 and git; real Azure adapters need `uv sync --extra azure`.

## Example usage and evidence
INC-002, "orders dead-letter queue growing" on FulfilmentWorker (abridged from [docs/samples/run/console.txt](docs/samples/run/console.txt)):
```text
$ i2f run --incident dataset/incidents/INC-002/incident.json --replay-dir tests/fixtures/replay/INC-002 --automated
model: scripted-demo-v1 via replay - scripted demo, not a Foundation_Model
run_id: run_20261204T084628Z_fe23c985
rca submitted; state: DRAFTING_FIX
[...]
APPROVAL GATE - human decision required
[...]
- Statement (statement): Commit 0058e06394bc renamed the OrderPlaced v1 wire field customerId to customerRef in Shared.Contracts without a new contract version. [...]
- Evidence cited (evidence_ids): E4, E1, E6
[...]
verification: verified
confidence:   0.86
validity:     valid
recommendation: draft_fix

state:  CLOSED_PUBLISHED
result: published
approval_mode: automated
```
All artefacts (RCA, PR description, patch, audit excerpt, chain verification): [docs/samples/](docs/samples/README.md). Screens: [RCA](docs/screenshots/02-rca.png), [approval packet](docs/screenshots/03-approval.png), [evaluation](docs/screenshots/04-eval.png).

Latest evaluation, [eval/results/20261202T125447Z-scripted-demo-v1.md](eval/results/20261202T125447Z-scripted-demo-v1.md) (5 seeded incidents, mock adapters, automated approval):

| Metric | Result |
|---|---|
| Runs completed | 5/5 |
| Failure-category accuracy | 5/5 |
| Root-cause accuracy (category and top commit) | 60% (3/5) |
| First-fix accuracy (hidden acceptance tests) | 80% (4/5; INC-003 routes to manual investigation by design at confidence 0.45) |
| Masking recall / precision | 100% / 100% (73 labelled values, 12 categories) |
| Audit chains intact | 5/5 |
| Mean triage time / MTTR proxy | 109.4 s / 135.4 s (wall-clock, includes `dotnet` build and test) |

Read this honestly:
1. Model replies were replayed from scripted fixtures written by the kit developers. This shows the pipeline works end to end; it is not a model benchmark.
2. `dataset/baseline.json` is synthetic, so the 98.0% / 98.9% reductions in the report are illustrative, not measured.
3. The deterministic commit ranking misranks INC-001 and INC-004 (the culprit is not ranked first), which is why root-cause accuracy is 60%.

## Responsible AI and safety
- Mask before model, fail closed: values become tokens such as `<EMAIL_1>`; if masking fails the run halts.
- Mandatory human approval: no config key, tool or agent path approves. Only `i2f approve` in a terminal, with a one-time code. `--automated` is for evaluation/CI and is labelled.
- Draft-only PRs on a new branch, nothing merged. RCAs and PRs are labelled AI-generated with model and run ID.
- Hash-chained, UTC-timestamped audit trail; `i2f audit verify` detects edits, deletions and reordering.
- Evidence-cited conclusions; unavailable evidence is stated; low confidence routes to manual investigation.
- Per-agent tool allow-lists, untrusted-data handling, and author-blind commit ranking.
- No secrets in config or package: credential keys accept only `${ENV_VAR}`; `i2f package scan` runs before publishing.
- Hook scripts run on your machine. Review them before enabling.

## Known limits
- Not yet benchmarked on a live foundation model; the baseline is synthetic.
- Commit ranking is lexical overlap; it misranks INC-001 and INC-004 and can miss config-only or infrastructure changes.
- Fix verification targets .NET (`dotnet`) solutions only.
- Masking is pattern- and dictionary-based. The synthetic names come from the detector's own lists, so 100% recall is partly by construction; add custom rules for your domain.
- The approval channel defends against forged decisions from agents, not against a malicious process running as the same OS user.
- Small dataset: 5 seeded incidents, one sample application.
- Real GitHub, Azure DevOps, App Insights and Service Bus adapters are tested against stubs only.

More: [troubleshooting](docs/troubleshooting.md), [publishing checklist](docs/publishing.md).

## License
MIT ([LICENSE](LICENSE))
