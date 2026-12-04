# Governed mode

[Back to README](../README.md)

Governed mode is the full checkout: the `i2f-tools` MCP server, the headless runner `i2f run`, the human approval channel `i2f approve`, the evaluation harness and the real Azure, GitHub and Azure DevOps adapters. Use it when the masking, tool policy, audit trail and Approval_Gate must be enforced by the server rather than by the skills' instructions.

## Install

Prerequisites: Python 3.11+, [uv](https://docs.astral.sh/uv/), .NET SDK 8.0, git, and the APM CLI for harness installs.

```powershell
git clone <repository-url> incident-to-fix
cd incident-to-fix
uv sync                       # add --extra azure for real App Insights / Service Bus adapters
uv run i2f version
```

Python dependencies are pinned in `pyproject.toml` / `uv.lock` (pydantic, jsonschema, typer, httpx, pyyaml, mcp, cryptography).

Install the package into a harness workspace (runs `apm install`, `apm compile` when Claude Code is a target, then `i2f verify-install`):

```powershell
./install.ps1 -Workspace C:\src\my-service -Target copilot,claude
```

```sh
./install.sh --workspace ~/src/my-service --target copilot,kiro
```

Or manually: `apm install <path-or-repo-of-this-kit>` in the workspace, then `uv run --project <kit> i2f verify-install --workspace .`. The installer prints `SUCCESS`, or `FAILED` with the name and path of every missing artifact. Set `I2F_HOME` to the kit checkout; the MCP server registration in `apm.yml` uses `${I2F_HOME}` and `${I2F_CONFIG}`.

## MCP server `i2f-tools`

Registered in `apm.yml` as a stdio server: `uv run --project ${I2F_HOME} python -m incident_to_fix.mcp_server`. It exposes the run tools (`start_run`, `determine_scope`, `get_run`, `submit_findings`, `submit_rca`, `render_rca`, `request_approval`, `get_decision`, `verify_audit`, plus the analyzer and fix tools) and:

- enforces each agent's tool allow-list from its definition (blocked calls are audited as `tool_blocked`);
- masks every tool result and wraps it as untrusted data;
- writes every call to the hash-chained audit trail in `runs/<run_id>/audit.jsonl`.

In a harness, invoke the `i2f-triage` prompt (or the `i2f-orchestrator` agent) with the alert payload or ticket. The human approves with `i2f approve` in a terminal, never through an agent tool.

## Headless runner

Offline demo with mock adapters and replayed scripted-demo fixtures (no model endpoint):

```powershell
uv run i2f run --incident dataset/incidents/INC-002/incident.json --replay-dir tests/fixtures/replay/INC-002
```

The run prints the Approval_Gate packet (RCA, Draft_Fix diff, test results, confidence), shows a one-time approval code and waits.

With a live model: set `model.provider`, `model.model_id` and `model.endpoint` in `i2f.config.yaml`, export `I2F_MODEL_ENDPOINT` and `I2F_MODEL_API_KEY`, and drop `--replay-dir`. See [configuration.md](configuration.md).

## Approval channel

In a second terminal:

```powershell
uv run i2f approve --run <run_id> --decision approve --approver <your-id> --comment "LGTM"
uv run i2f audit verify --run <run_id>
```

`i2f approve` prompts for the one-time code (hidden input) and authenticates the decision with an HMAC challenge over loopback to the waiting run. Decisions are `approve`, `reject` or `request_changes`. On approve, the mock PR adapter writes the draft PR to `runs/<run_id>/pr/`; the GitHub and Azure DevOps adapters create a branch `i2f/<run_id>` and a draft PR.

`--automated` replaces the human decision with a scripted approve (approver `eval-harness`). It is for evaluation and CI only and is labelled `automated` in the output and the audit trail.

## Evaluation harness

```powershell
uv run i2f eval run --automated --replay-dir tests/fixtures/replay      # scripted pipeline check
uv run i2f eval run --automated                                         # configured live model
uv run i2f eval readme-table                                            # refresh the README models table
```

The harness runs every seeded incident, checks each first Draft_Fix against hidden acceptance tests in a harness-only clone, and writes `eval/results/<timestamp>-<model>.json` and `.md`. Metrics: root-cause accuracy (category and top commit), first-fix accuracy, triage time, time to RCA, MTTR proxy (approval wait excluded), masking recall and precision, and reductions against `dataset/baseline.json`. Reductions are labelled illustrative unless the baseline has `"source": "manual"`.

Replay fixtures under `tests/fixtures/replay/INC-00N` were recorded from the scripted demo provider. After changing agents, tools, dataset or masking rules, re-record them (see [tests/fixtures/replay/README.md](../tests/fixtures/replay/README.md)).

## Real adapters

| Adapter | Config value | Needs |
|---|---|---|
| Application Insights telemetry | `adapters.telemetry: appinsights` | `uv sync --extra azure`, Azure Identity, `I2F_APPINSIGHTS_RESOURCE_ID` |
| Service Bus dead letters (peek only) | `adapters.dead_letter: servicebus` | `uv sync --extra azure`, Azure Identity, `I2F_SERVICEBUS_NAMESPACE` |
| GitHub source control / draft PR | `adapters.source_control` / `adapters.pull_request: github` | `GITHUB_TOKEN`, `I2F_GITHUB_REPO` |
| Azure DevOps source control / draft PR | `... : azure_devops` | `AZURE_DEVOPS_PAT`, `I2F_AZURE_DEVOPS_ORG_URL`, `I2F_AZURE_DEVOPS_PROJECT`, `I2F_AZURE_DEVOPS_REPO` |

The real adapters are unit-tested against stubs only; they have not been exercised against live tenants. PR adapters only create a new branch and a draft PR after approval; nothing is pushed to the base branch or merged.

## Demo evidence

`uv run python scripts/build_demo_evidence.py` regenerates [docs/samples/](samples/README.md) from a fresh INC-002 run (needs `dotnet`, takes a few minutes). `uv run python scripts/capture_screens.py` then renders the screenshots in [docs/screenshots/](screenshots/) with headless Microsoft Edge.
