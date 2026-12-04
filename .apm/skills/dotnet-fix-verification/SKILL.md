---
name: dotnet-fix-verification
description: Use when an approved-for-drafting RCA (confidence at or above the threshold) needs a minimal .NET code fix. Writes a reproduction test that fails before the fix and passes after it, keeps the patch inside the affected components from components.yaml, verifies it with dotnet restore --locked-mode, build and test in an isolated git worktree, revises at most twice, and hands a draft-PR-only Draft_Fix to the human Approval_Gate.
---

# dotnet-fix-verification: prove the fix before anyone reviews it

A Draft_Fix is worth a reviewer's time only if it demonstrably reproduces the failure and removes it. This skill is the last step of the [rca-triage](../rca-triage/SKILL.md) playbook (`fix_recommendation`). It turns the RCA's `recommended_fix` into a patch with a reproduction test, and proves it in a throwaway worktree so the user's checkout is never touched.

## When to use

- The RCA has `recommendation: "draft_fix"` (confidence ≥ threshold, default 0.6), as the `i2f-fix-drafter`.
- A human sent a fix back with `request_changes` and a comment.

Not for: RCAs with `manual_investigation`, refactoring, dependency upgrades, or anything outside `affected_components`.

## Inputs

| Input | Source | Notes |
|---|---|---|
| RCA_Report | [rca-triage](../rca-triage/SKILL.md) | `root_cause`, `affected_components`, `recommended_fix`, evidence. |
| `components.yaml` | Target repo root | Component → directories. `Component/Sub` names resolve to their own entry, else to `Component`. Unknown names resolve to nothing (patch rejected). |
| Base commit | Incident run | The commit the incident ran on; the worktree starts here. |
| Source files | `read_source_file` or the worktree | Masked in governed mode. |
| Protocol | [references/verification-protocol.md](references/verification-protocol.md) | Exact commands, failure messages and what to do about each. |
| Test patterns | [references/reproduction-test-patterns.md](references/reproduction-test-patterns.md) | xUnit reproduction tests per failure category. |

## Procedure

0. **Confirm the RCA allows drafting.** `recommendation` must be `draft_fix` and the report valid.
   - (a) MCP: the run controller routes on `confidence`; `get_decision(run_id)` shows the run state.
   - (b) Launcher: `python <rca-triage skill folder>/scripts/i2f_engine.py validate-rca REPORT.json --artefacts ARTEFACTS.json` must report no errors.
1. **Read the code on the failing path.** (a) `read_source_file(run_id, path)` for the files named in the RCA and the top stack frame. (b) Read them in the worktree you create in step 4.
2. **Write the reproduction test first.** One test (or a small class) that encodes the incident's trigger and asserts the correct behaviour. Put it in the component's test project, in a file whose name ends in `Tests.cs` or `Test.cs` (or under a `tests/` / `*.Tests` directory) so it is recognised as a test. The class name is the file stem; the reproduction filter is `FullyQualifiedName~<Stem>`.
3. **Write the smallest code change** that makes the test pass: one guard, one restored policy, one corrected value, one contract alignment. No renames, formatting or drive-by fixes.
4. **Check scope and verify.**
   - (a) MCP: `propose_patch(run_id, patch)` checks the patch against `affected_components` and rejects files outside them before anything is built. Then `verify_fix(run_id)` runs the protocol.
   - (b) Launcher mode has no fix subcommand. Run the same protocol by hand (details in [references/verification-protocol.md](references/verification-protocol.md)):
     ```text
     git worktree add --detach runs/<run_id>/work <base_commit>
     cd runs/<run_id>/work
     dotnet restore --locked-mode
     git apply tests.patch
     dotnet test --no-restore --filter "FullyQualifiedName~<Stem>"     # must FAIL
     git apply code.patch
     dotnet build --no-restore                                          # must pass
     dotnet test --no-restore --no-build                                # must pass
     ```
     Check scope yourself: every changed path must lie under a directory of an affected component in `components.yaml`.
5. **Revise if it failed**, using only the failing step's output. At most two revisions (`fix.max_revisions`, default 2), so at most three attempts.
6. **Submit.** (a) `submit_fix(run_id)` sends the Draft_Fix, verified or not, to the gate. (b) Give a human the patch, the three command results and the verification status. In both modes the only route to a repository is a **draft** PR opened by the run controller after a human `approve`.

## Verification verdicts

| Outcome | Status | What goes to the gate |
|---|---|---|
| Repro fails without fix, build passes, all tests pass with fix | `verified` | Patch, test files, the three command results |
| Any step fails after the last allowed revision | `unverified` | Patch plus the failing step's output; the approver sees it is unproven |
| Patch out of scope, no test file, no code file, unparsable patch | `unverified` without running anything | The rejection reason |

## Rules

| Rule | Why |
|---|---|
| A test file **and** a code file are mandatory. | No reproduction, no proof. |
| The repro test must fail on the base commit. A test that passes without the fix proves nothing and is rejected. | Guards against tests that do not exercise the bug. |
| Every changed file lies inside `affected_components`. | Fix creep and blast radius. |
| Commands run with `--no-restore` after one locked-mode restore, with an argument array and a timeout. Each run is audited (`fix_build`, `fix_test`). | Reproducible, offline-capable, tamper-evident. |
| `packages.lock.json` is never regenerated by the fix. | `--locked-mode` fails if the patch changes dependencies; that is intended. |
| Draft PR only, after `approve`. | Human in the loop. |

## Outputs

A Draft_Fix: `patch`, `test_files`, `changed_files`, `build`, `repro_without_fix`, `tests_with_fix` (each a command result with exit code and output tail), `verification` (`verified`/`unverified`), `revisions`.

## Edge cases

| Situation | Handling |
|---|---|
| Fix needs a file in a component the RCA did not list | Stop. Ask the orchestrator to amend `affected_components` with evidence, or mark the fix unverified with that reason. Never widen scope silently. |
| Root cause is configuration (`appsettings.Production.json`) | The test loads the settings file or the options binding and asserts the safe value; the code change is the value. Both files must be inside the component. |
| Repro needs a live dependency | Fake it: a stub `HttpMessageHandler`, an in-memory queue. Tests must run offline. |
| Flaky repro (sometimes passes) | Make it deterministic (fixed clock, seeded data, no `Task.Delay`). A flaky repro is not a reproduction. |
| Restore fails in locked mode | Report it; do not drop `--locked-mode` or edit the lock file. |
| Base commit or run ID rejected | Do not substitute another commit. Report. |
| Approver says `request_changes` | Address exactly the comment, re-verify, resubmit. Revision limits apply per verification cycle. |

## Quality checklist

- [ ] The reproduction test fails without the code change, for the reason in the RCA.
- [ ] The code change is the smallest one that removes the root cause.
- [ ] Every changed file is inside an affected component.
- [ ] Restore, build and full test run passed in the isolated worktree (or the fix is clearly marked `unverified` with the failing output).
- [ ] Nothing was pushed, merged or opened as a non-draft PR.

## Do not

- Do not modify or delete existing tests to make the suite pass.
- Do not skip the failing-before step or write tests that cannot fail.
- Do not touch files outside `affected_components`, `packages.lock.json`, CI pipelines or `components.yaml`.
- Do not exceed two revisions, or keep retrying after `unverified`.
- Do not push, create branches, open PRs or update tickets. The run controller does that after `approve`.
- Do not copy masked tokens into code or test data; use fictional values (`example.com`, `555-0100`).
