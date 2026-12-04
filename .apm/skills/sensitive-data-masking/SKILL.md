---
name: sensitive-data-masking
description: Use when incident artefacts (logs, traces, dead-letter bodies, diffs, tickets, prompts) may contain personal data, PHI or secrets and must be masked before a model, an RCA, an audit trail or a PR sees them. Covers the 12 Sensitive_Data categories, stable per-run Mask_Tokens, protected identifiers (trace/span IDs, SHAs, GUIDs, stack frames), fail-closed behaviour, custom rules and allow-lists in i2f.masking.yaml, and regulated-domain handling.
---

# sensitive-data-masking: the boundary control every other skill relies on

Every other skill in this package reads incident data. This one makes sure that data reaches the model only in masked form, and that what is masked stays masked. Masking is deterministic code: detectors, overlap resolution and a per-run vault. Your job is to run it on every artefact before you read it, keep tokens intact, and stop when it fails.

## When to use

- Before reading any raw artefact in launcher mode: log/trace/DLQ exports, `git show` output, tickets.
- When a team needs to add its own identifiers (customer references, internal account numbers) or allow-list known-safe values.
- When reviewing an RCA or PR for leaks.

In governed mode the `i2f-tools` server masks every artefact tool result (`get_logs`, `get_traces`, `get_dlq_messages`, `get_commits`, `get_diff_excerpt`, `read_source_file`, ...) and the masking hooks check prompts and tool inputs. You still apply this skill's rules when you write excerpts.

## Inputs

| Input | Notes |
|---|---|
| Text or a JSONL/JSON artefact | Structured records are masked field-aware (see below); free text by detectors. |
| `i2f.masking.yaml` (optional) | Custom rules and allow-list. Default location `./i2f.masking.yaml`; configured via `masking.custom_rules` in `i2f.config.yaml`. Format in [references/custom-rules.md](references/custom-rules.md). |
| Vault mode | `masking.vault: memory` (default) or `encrypted_file` (AES-256-GCM, key in `I2F_VAULT_KEY`, base64 of 32 bytes). |
| Category reference | [references/categories.md](references/categories.md): detectors, priority, regulated-domain notes. |

## Procedure

1. **Mask before reading.**
   - (a) MCP: there is no separate mask tool. Every artefact tool, for example `get_logs(run_id)`, `get_dlq_messages(run_id)` or `get_diff_excerpt(run_id, commit_id)`, masks its result in the server and wraps it in `<untrusted-data>` tags. Prompts and tool inputs pass the `i2f-masking` hooks (`UserPromptSubmit`, `PreToolUse`) as a second layer: content with Sensitive_Data is blocked (exit 2) with a masked preview and per-category counts, so you resend the masked version. Any hook error also blocks (fail closed).
   - (b) Launcher:
     ```text
     python <rca-triage skill folder>/scripts/i2f_engine.py mask logs.jsonl > logs.masked.jsonl
     git show HEAD~1 -- src/Worker | python <rca-triage skill folder>/scripts/i2f_engine.py mask - --rules ./i2f.masking.yaml
     ```
   `mask` is field-aware for JSON and JSON Lines input (each record masked as a structured record) and falls back to text masking otherwise. It writes the masked content to stdout and the per-category counts as JSON to stderr; exit code `2` means masking failed and nothing was printed. The analysis subcommands (`telemetry`, `dlq`, `git-commits`, `rank-commits`, ...) mask their own output too, but masking the raw files first keeps raw data out of your working set. Read only the masked output. Delete raw copies you created.
2. **Check that it succeeded.** A masking error means nothing was produced. Do not fall back to the raw file, and do not "mask by hand". Fix the cause (invalid rules file, timeout on a huge file: split it) and rerun.
3. **Use tokens as opaque labels.** `<EMAIL_2>` in two log lines of one run means the same address; that is a valid correlation. Tokens from different runs or separate `mask` invocations are not comparable.
4. **Cite with tokens intact.** Excerpts in findings, RCAs and PR text keep the tokens exactly as produced.
5. **Extend, do not bypass.** When a sensitive value slips through, add a custom rule (step-by-step in [references/custom-rules.md](references/custom-rules.md)); when a safe value is over-masked, add an allow-list entry. Rerun.

Hand-offs: the masked artefacts feed [otel-log-trace-analysis](../otel-log-trace-analysis/SKILL.md), [servicebus-dlq-inspection](../servicebus-dlq-inspection/SKILL.md) and [change-correlation](../change-correlation/SKILL.md); excerpts in the RCA follow the evidence rules of [rca-triage](../rca-triage/SKILL.md); fix code and tests from [dotnet-fix-verification](../dotnet-fix-verification/SKILL.md) use fictional values only.

## How masking works

| Stage | Behaviour |
|---|---|
| Protected spans | **Hard:** existing Mask_Tokens; a detector match touching one is dropped (idempotence). **Soft:** W3C `traceparent`, GUIDs, hex IDs of 7–40 chars with at least one digit and one a–f letter (trace/span IDs, git SHAs), exception type names, stack frames (`at Ns.Type.Method(...) in File.cs:line 42`). A match entirely inside a soft span is dropped; a match that extends beyond it is still masked, so a protected shape cannot smuggle data out. A hex run that directly follows a credential-style label (`x-api-key=`, `api_key:`, `subscription-key=`, `token=`, `auth_token=`, `secret=` and similar, optionally quoted) is not protected and is masked as `API_KEY`. |
| Detection | Built-in detectors, then custom rules. Allow-listed values are skipped. |
| Overlaps | Longest match wins, then category priority (secrets first), then leftmost. |
| Tokens | `<CATEGORY_N>`, numbered per category from 1 per run. Same `(category, value)` → same token; distinct values → distinct tokens; tokens already in the content are reserved and never reissued. |
| Convergence | Output is rescanned up to 4 passes until clean. No convergence is an error. |
| Structured records | Fields such as `customerName`, `email`, `phone`, `shippingAddress`, `dob`, `ssn`, `mrn`, `clientIp`, `connectionString`, `apiKey`, `x-api-key`, `token`, `secret`, `accessToken`, `password` are masked as a whole value, even when the value is hex. Fields `traceId`, `spanId`, `parentSpanId`, `traceparent`, `diagnosticId`, `correlationId`, `commit`, `commitId`, `sha`, `exceptionType` are kept when the value is identifier-shaped (no spaces, no `@`, not an IP). A mislabelled field is masked as normal text. |
| Counts | Each result reports replacements per category, so you can say "masked 3 EMAIL, 1 BEARER_TOKEN" without showing values. |

## Fail-closed rules

| Failure | Result |
|---|---|
| Detector exception | Masking error, no output. Error text never echoes content. |
| Timeout (5 s per artefact by default) | Masking error. |
| Invalid custom rules (bad regex, unknown key, pattern matching the empty string, bad category name) | Masking error before any masking starts. |
| Configured rules file missing | Masking error. (Only the default `./i2f.masking.yaml` may be absent.) |
| Vault cannot be read or written, key missing | Masking error. |

In governed mode a masking error makes the artefact unavailable to the agent; the evidence category may end up unavailable in the RCA. That is the correct outcome.

## Outputs

Masked text or records, plus per-category counts. Never a mapping from tokens to values: the vault refuses serialisation, and its contents never reach model inputs, the audit trail, RCAs or PRs.

## Edge cases

| Situation | Handling |
|---|---|
| A business ID (order number, SKU) is masked by a built-in detector | Allow-list its exact shape (fullmatch), for example `ord-\d{6}`. |
| A customer reference format is not detected | Add a custom rule with a category such as `CUSTOMER_REF`. |
| A hex-only secret (for example a 32-hex API key) | After a credential-style label (`x-api-key=`, `api_key:`, `token=`, `secret=` ...) or in a field with such a name, it is masked as `API_KEY` by the built-ins. A bare hex run with no label is still protected as a trace/span ID or SHA, so if your secrets travel under a different label (for example `loyaltyKey=`), add a custom rule whose match includes that label (`loyaltyKey=[0-9a-f]{32}`). Mixed-case or base64 keys are caught by the built-in detectors. |
| Text already masked | Running mask again changes nothing (idempotent). |
| Free-text names in non-English text | The name detector is dictionary- and field-based; add rules for your locale. |
| Need the original value to debug | Out of scope for the agent. A human with vault access works outside the kit. |

## Quality checklist

- [ ] Every artefact I read was masked output (or came from an `i2f-tools` result).
- [ ] Every excerpt I wrote keeps Mask_Tokens exactly.
- [ ] I correlated tokens only within one run.
- [ ] A masking error stopped me; I fixed the cause instead of reading raw data.
- [ ] New rules or allow-list entries are as narrow as possible and documented.

## Do not

- Never un-mask, guess, reconstruct or ask anyone for the value behind a token.
- Never read or paste raw artefacts "just to check".
- Never turn masking off, or allow-list broad patterns (`.*@.*`) to silence findings.
- Never write vault files, keys, or token-to-value tables anywhere.
- Never copy real customer data into examples, tests or skills; use reserved fictional values (`example.com`, `555-0100`–`0199`, `192.0.2.0/24`).
