# Troubleshooting and External_Factor retries

[Back to README](../README.md)

A failed run prints `cause:` and `classification:` and records `run_failed` in the audit trail. `environmental` (exit 4) means an External_Factor (network, model endpoint, hosted service) and is not a Kit defect; `kit_defect` (exit 1) should be reported. Retrying creates a new run ID; the failed run's audit trail is kept.

| Symptom | Steps |
|---|---|
| `ModelEndpointUnavailable`, timeouts, HTTP 502/503/504 (environmental) | Check `I2F_MODEL_ENDPOINT` and connectivity (`curl` the endpoint), check provider status and quota, wait and re-run the same command. |
| HTTP 401/403 from the model | Check `I2F_MODEL_API_KEY`, the deployment name in `model.model_id`, and for Azure the API version (`I2F_AZURE_OPENAI_API_VERSION`). |
| Adapter errors (App Insights, Service Bus, GitHub, Azure DevOps) | Run `az login` or check the token/PAT and its scopes; confirm the resource variables. The specialist's category is marked unavailable and the RCA says so; re-run once the service is reachable. To isolate, switch that adapter back to `mock`. |
| `dotnet restore` fails during fix verification | Restore runs offline (`--locked-mode` against the local NuGet cache). Run `dotnet restore` once in `sample-app/` with network access to populate the cache, check `dotnet --version` is 8.x, then retry. `NUGET_PACKAGES` overrides the cache location. |
| `ReplayMiss: no replay fixture` | `--replay-dir` must point at the incident's folder (`tests/fixtures/replay/INC-00N`) for `i2f run`, or at the root (`tests/fixtures/replay`) for `i2f eval run`. After changing agents, tools, dataset or masking rules, re-record fixtures (see [tests/fixtures/replay/README.md](../tests/fixtures/replay/README.md)). |
| `dataset not generated` / missing `repo.bundle` | `uv run i2f dataset generate` (same seed gives byte-identical output). |
| Run exits 5 (waiting at the gate) | `--approval-timeout` elapsed; run `i2f approve` sooner, or re-run. |
| Run exits 3 (halted) | Masking failed closed. Check `masking.custom_rules` and, for `encrypted_file`, `I2F_VAULT_KEY`. |
| `verify-install` FAILED | Re-run the installer for the listed targets; for Claude Code run `apm compile`. |
| Bundled engine import error after a catalog install | `python -m pip install -r <rca-triage skill>/scripts/requirements.txt` (pydantic, jsonschema, pyyaml). `mask` needs none of them. |
| A hook blocks an agent edit | Expected for protected paths (`dataset/ground_truth/**`, run audit trails, `.i2f/harness-audit.jsonl`, vault files, `.env*`). Make the change yourself if it is intended. |
| `i2f package scan` reports `secret_file` on `.env.example` | A credential-shaped variable has a value. Leave it empty or use a placeholder such as `<your-token>`. |
