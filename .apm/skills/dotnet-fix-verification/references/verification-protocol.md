# Verification protocol

The governed verifier (`incident_to_fix.fix.verifier.FixVerifier`) runs this sequence for each attempt. In launcher mode, run the same commands by hand.

| # | Step | Command (argument array, no shell) | Must | Audited as |
|---|---|---|---|---|
| 1 | Parse and scope-check | (none) | every path inside an affected component | |
| 2 | Content check | (none) | ≥ 1 test file and ≥ 1 code file | |
| 3 | Isolated working copy | `git worktree add --detach runs/<run_id>/work <base_commit>` | succeed | |
| 3b | Restore (when enabled) | `dotnet restore --locked-mode [--source <local package folder>]` | succeed | `fix_build` / `restore` |
| 4 | Apply test part only | `git apply --whitespace=nowarn <tests.patch>` | apply | |
| 4b | Reproduce | `dotnet test --no-restore --filter FullyQualifiedName~<Stem>` | **fail** (non-zero exit, completed) | `fix_test` / `repro_without_fix` |
| 5 | Apply code part | `git apply --whitespace=nowarn <code.patch>` | apply | |
| 5b | Build | `dotnet build --no-restore` | pass | `fix_build` / `build_with_fix` |
| 5c | Full test suite | `dotnet test --no-restore --no-build` | pass | `fix_test` / `tests_with_fix` |

Environment for every `dotnet` call: `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`, `MSBUILDDISABLENODEREUSE=1`, `DOTNET_CLI_USE_MSBUILD_SERVER=0`, `UseSharedCompilation=false` (no lingering build servers holding output pipes), and `NUGET_PACKAGES` pointing at a pre-restored offline cache when configured. Default timeout 600 s per command.

## Test-file recognition

A file is a test file when a path segment is `test`/`tests` or ends in `.Tests`/`.Test`, or the file name ends in `Tests.cs`, `Test.cs` or `Spec.cs`. Everything else is code. The repro filter is built from test file stems, so `OrderPricingTests.cs` gives `FullyQualifiedName~OrderPricingTests`; name the class after the file.

## Scope check

`components.yaml` maps names to directories:

```yaml
components:
  LabelService:
    paths: [src/LabelService, tests/LabelService.Tests]
  LabelService/Formatting:
    paths: [src/LabelService/Formatting, tests/LabelService.Tests]
```

An RCA component `LabelService/Formatting` allows only its two directories. `LabelService/Printing` (not declared) falls back to `LabelService`. An undeclared top-level name allows nothing, and the patch is rejected (fail closed).

## Failure messages and what to do

| Message | Meaning | Next action |
|---|---|---|
| `patch rejected by path scope: files outside affected components: …` | A file is out of scope | Remove it, or escalate to the orchestrator with evidence; never widen silently |
| `patch contains no reproduction test` | No recognised test file | Add one with a `*Tests.cs` name |
| `patch contains no code change` | Only tests | Add the fix |
| `cannot derive a reproduction test filter …` | Test file stem is not a C# identifier | Rename the file and class |
| `dotnet restore failed in the isolated working copy` | Lock file or package cache problem | Report; do not edit the lock file or drop `--locked-mode` |
| `test part of the patch does not apply` / `code part …` | Patch built against a different base | Regenerate the diff against the base commit |
| `reproduction test run did not complete` | Timeout or crash | Remove waits, external calls; make the test deterministic |
| `reproduction test passes without the code change` | Test does not exercise the bug | Rewrite the test from the incident trigger |
| `build failed with the Draft_Fix applied` | Compile error | Fix using the build output only |
| `tests fail with the Draft_Fix applied` | Fix incomplete or breaks another test | Fix the code; never edit other tests |

## Revision budget

`fix.max_revisions` (default 2) revisions after the first attempt: at most three attempts. Each revision uses only the failing output of the previous attempt. After the last one the Draft_Fix is `unverified`, carries the failing output, and still goes to the gate so a human can decide.

## After the gate

Only `approve` leads anywhere: the run controller creates a branch and opens a **draft** pull request with the patch, the RCA and the verification results. `request_changes` returns the fix with the approver's comment; `reject` closes the run. The worktree under `runs/<run_id>/work` is disposable and never published.
