# CLI reference

[Back to README](../README.md)

The `i2f` command is installed by `uv sync` (or run it as `python -m incident_to_fix.cli`). This page mirrors `i2f <command> --help`; run that for the authoritative list.

## `i2f run`

One headless Incident_Run up to and through the Approval_Gate.

| Option | Notes |
|---|---|
| `--incident PATH` | Alert JSON or ticket Markdown. Required |
| `--config PATH` | `i2f.config.yaml` |
| `--runs-dir PATH` | Default `$I2F_RUNS_DIR` or `./runs` |
| `--agents-dir PATH` | Agent definitions directory |
| `--replay-dir PATH` | Replay fixtures; forces provider `replay` (model ID from the fixture `manifest.yaml`) |
| `--record-fixtures PATH` | Record masked prompt/response fixtures for replay |
| `--automated` | Scripted approve, labelled `automated` (evaluation/CI only) |
| `--approval-timeout FLOAT` | Seconds to wait for a human decision (default: no limit) |
| `--max-steps INT` | Model turns per agent task (default 24) |
| `--parallel / --sequential` | Run telemetry and DLQ specialists concurrently (default sequential) |
| `--scripted-demo PATH` | Scripted demo provider instead of a model (fixture recording only; output is not model output) |

Exit codes: `0` closed (published, rejected, or approved without fix), `1` Kit defect, `2` invalid input or configuration, `3` halted (masking failure), `4` environmental failure (External_Factor), `5` left waiting at the Approval_Gate.

## `i2f approve`

Record a Human_Approver decision for a run waiting at the gate. Prompts (hidden input) for the one-time code shown on the waiting console.

| Option | Notes |
|---|---|
| `--run TEXT` | Run ID. Required |
| `--decision TEXT` | `approve`, `reject` or `request_changes`. Required |
| `--approver TEXT` | Approver identifier. Required |
| `--comment TEXT` | Optional |
| `--runs-dir PATH`, `--config PATH` | As for `run` |

## `i2f audit`

| Command | Options |
|---|---|
| `audit verify` | `--run` (required), `--runs-dir`, `--config`. Verifies the hash chain and prints the report |
| `audit export` | `--run`, `--out` (both required), `--runs-dir`, `--config`. Writes JSON Lines |

## `i2f dataset generate`

Regenerate the synthetic dataset deterministically. `--seed` (default 2026; same seed gives byte-identical output), `--dataset-root`, `--sample-app`.

## `i2f eval`

| Command | Options |
|---|---|
| `eval run` | `--model`, `--automated`, `--incidents` (repeatable or comma-separated), `--replay-dir` (one folder per incident), `--config`, `--runs-dir`, `--agents-dir`, `--work-dir`, `--keep-work`, `--results-dir` (default `eval/results`), `--no-report`, `--json`, `--verbose` |
| `eval readme-table` | `--results-dir` (default `eval/results`), `--readme` (default `README.md`), `--print`. Rewrites the table between `<!-- i2f:models:start -->` and `<!-- i2f:models:end -->` |

## `i2f package`

| Command | Options |
|---|---|
| `package validate` | `--root` (default `$I2F_HOME` or this checkout), `--strict` (placeholders and stray files fail), `--json` |
| `package scan` | `--root`, `--json`, `--show-suppressed`. Exit 1 when any finding is not allow-listed; values are redacted |

## Other commands

| Command | Purpose |
|---|---|
| `i2f verify-install` | Check every declared artifact was deployed by `apm install`. `--manifest`, `--workspace`, `--target copilot\|claude\|kiro` (repeatable), `--json` |
| `i2f version` | Print the kit version |

## Bundled engine (catalog-only install)

Without the checkout, the skills call the engine shipped in the `rca-triage` skill folder:

```text
python <rca-triage skill>/scripts/i2f_engine.py {mask,telemetry,dlq,git-commits,rank-commits,validate-rca,render-rca,verify-audit,version} ...
```

| Subcommand | Purpose |
|---|---|
| `mask` | Mask a file or stdin; counts JSON on stderr |
| `telemetry` | Telemetry FindingSet from logs (and traces) |
| `dlq` | Dead-letter FindingSet from peeked messages (read-only) |
| `git-commits` | Commits JSONL from the local git log |
| `rank-commits` | Author-blind overlap ranking |
| `validate-rca` / `render-rca` | Validate an RCA_Report JSON / render it as Markdown |
| `verify-audit` | Verify an audit trail hash chain |
| `version` | Engine version and location |
