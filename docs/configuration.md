# Configuration

[Back to README](../README.md)

Two sources: `i2f.config.yaml` and environment variables. A template with every variable is in [`.env.example`](../.env.example) (empty values; copy to `.env`, which is git-ignored, or export the variables in your shell; the kit does not load `.env` files itself).

## `i2f.config.yaml`

Path from `--config` or `I2F_CONFIG`, else `./i2f.config.yaml`; when neither exists the built-in defaults (mock adapters) apply. Credential-shaped keys accept only `${ENV_VAR}` references, and there is deliberately no approval-related key: the Approval_Gate cannot be configured away.

| Key | Default | Values / notes |
|---|---|---|
| `model.provider` | `azure_openai` | `azure_openai`, `openai_compatible`, `replay` |
| `model.model_id` | `gpt-4o` | Deployment (Azure) or model name |
| `model.endpoint` | none (shipped file: `${I2F_MODEL_ENDPOINT}`) | Base URL |
| `model.temperature` | `0.1` | 0.0-2.0 |
| `model.max_tokens` | `4096` | > 0 |
| `adapters.telemetry` | `mock` | `mock`, `appinsights` |
| `adapters.dead_letter` | `mock` | `mock`, `servicebus` |
| `adapters.source_control` | `mock` | `mock`, `github`, `azure_devops` |
| `adapters.pull_request` | `mock` | `mock`, `github`, `azure_devops` |
| `thresholds.confidence` | `0.6` | 0.0-1.0. Below this no fix is drafted; the run routes to manual investigation |
| `thresholds.specialist_timeout_s` | `120` | Per specialist, > 0 |
| `thresholds.lookback_days` | `7` | Commit window before the incident, >= 1 |
| `thresholds.max_candidates` | `5` | Suspected commits kept, >= 1 |
| `fix.max_revisions` | `2` | Fix revisions after a failed verification, >= 0 |
| `masking.custom_rules` | `./i2f.masking.yaml` | Optional extra masking rules (see the `sensitive-data-masking` skill) |
| `masking.vault` | `memory` | `memory`, `encrypted_file` (needs `I2F_VAULT_KEY`) |
| `playbook.extension` | `null` | Path to a playbook-extension YAML |
| `dataset.root` | `./dataset` | Synthetic dataset for the mock adapters |

## Foundation model providers

- `azure_openai`: `POST {endpoint}/openai/deployments/{model_id}/chat/completions`, `api-key` header from `I2F_MODEL_API_KEY`, API version from `I2F_AZURE_OPENAI_API_VERSION` (default `2024-10-21`).
- `openai_compatible`: `POST {endpoint}/chat/completions` with an optional bearer key from `I2F_MODEL_API_KEY`.
- `replay`: replays recorded, masked replies from `--replay-dir` or `I2F_REPLAY_DIR`. Not a model.

Required capabilities: a chat-completions model that follows long system prompts and emits one JSON object per turn (headless protocol `{"tool": ..., "arguments": {...}}`). In a harness the host's own model must support tool calling (MCP in governed mode). The model ID, temperature and max tokens of every call are recorded in the audit trail.

## Environment variables

| Variable | Used by | Purpose |
|---|---|---|
| `I2F_HOME` | CLI, MCP server, eval harness, RCA schema lookup, `apm.yml` MCP registration | Kit checkout (agents, skill assets, MCP server project) |
| `I2F_CONFIG` | CLI, MCP server, masking hook | Path to `i2f.config.yaml` |
| `I2F_RUNS_DIR` | CLI, MCP server | Runs directory (default `./runs` next to the config) |
| `I2F_WORKSPACE` | Hooks | Where the hooks keep `.i2f/` (falls back to `CLAUDE_PROJECT_DIR`, the event cwd, the process cwd) |
| `I2F_MODEL_ENDPOINT` | `i2f.config.yaml` (`model.endpoint`) | Model endpoint |
| `I2F_MODEL_API_KEY` | Model gateway | Model API key (secret) |
| `I2F_AZURE_OPENAI_API_VERSION` | Model gateway | Azure OpenAI API version (default `2024-10-21`) |
| `I2F_REPLAY_DIR` | Model gateway | Replay fixtures when `--replay-dir` is not given |
| `I2F_VAULT_KEY` | Masking vault, audit trail leak check | Base64 32-byte key for `masking.vault: encrypted_file` (secret) |
| `I2F_APPINSIGHTS_RESOURCE_ID` | `appinsights` adapter | Application Insights resource ID |
| `I2F_SERVICEBUS_NAMESPACE` | `servicebus` adapter | Service Bus namespace |
| `GITHUB_TOKEN` | GitHub adapters | Token (secret) |
| `I2F_GITHUB_REPO` | GitHub adapters | `owner/repo` |
| `GITHUB_API_URL` | GitHub adapters | API base URL (default `https://api.github.com`) |
| `AZURE_DEVOPS_PAT` | Azure DevOps adapters | Personal access token (secret) |
| `I2F_AZURE_DEVOPS_ORG_URL`, `I2F_AZURE_DEVOPS_PROJECT`, `I2F_AZURE_DEVOPS_REPO` | Azure DevOps adapters | Target organisation, project and repository |
| `NUGET_PACKAGES` | Fix verifier | Pre-restored NuGet folder used as the offline restore source (default `~/.nuget/packages`) |

The App Insights and Service Bus adapters authenticate with Azure Identity (`DefaultAzureCredential`: `az login`, managed identity or the standard `AZURE_*` variables) and are read-only. They need `uv sync --extra azure`. Secrets are read lazily, never stored in plain attributes and redacted from errors.

## Publishing rules for `.env` files

- `.gitignore` ignores `.env` and `.env.*` but not `.env.example`.
- `i2f package scan` flags any `.env` or `.env.<name>` file that would be published. Templates (`.env.example`, `.env.sample`, `.env.template`) are allowed, but a credential-shaped variable in them (`*KEY`, `*TOKEN`, `*PAT`, `*SECRET`, `*PASSWORD`, connection strings) must be empty or a placeholder such as `<your-token>` or `${VAR}`.
- The `i2f-approval-gate` hook blocks agent writes to every `.env*` path, the template included. Humans edit `.env` files; agents do not.
