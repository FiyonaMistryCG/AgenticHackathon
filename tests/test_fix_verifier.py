"""Unit tests for incident_to_fix.fix: patch parsing, PathScope, FixVerifier (task 13.1).

dotnet is always scripted. Git is scripted in most tests; one test uses the real git
binary (skipped when absent) to exercise worktree creation and ``git apply``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from incident_to_fix.audit.trail import AuditTrail
from incident_to_fix.config import parse_config
from incident_to_fix.fix import (
    FixVerifier,
    PatchError,
    PathScope,
    SubprocessRunner,
    VerifierSettings,
    derive_repro_filter,
    is_test_path,
    parse_patch,
    split_patch,
)
from incident_to_fix.models import CommandResult

RUN_ID = "run_20260115T101500Z_7f3a0b1c"

COMPONENTS = {
    "components": {
        "OrderService": {"path": "src/OrderService", "tests": ["tests/OrderService.Tests"]},
        "FulfilmentWorker": ["src/FulfilmentWorker", "tests/FulfilmentWorker.Tests"],
        "Shared.Contracts": "src/Shared.Contracts",
    }
}

CODE_HUNK = """diff --git a/src/OrderService/Discount.cs b/src/OrderService/Discount.cs
--- a/src/OrderService/Discount.cs
+++ b/src/OrderService/Discount.cs
@@ -1,4 +1,4 @@
 public static class Discount
 {
-    public static decimal Apply(Order o) => o.Coupon.Rate;
+    public static decimal Apply(Order o) => o.Coupon?.Rate ?? 0m;
 }
"""

TEST_HUNK = """diff --git a/tests/OrderService.Tests/DiscountTests.cs b/tests/OrderService.Tests/DiscountTests.cs
new file mode 100644
--- /dev/null
+++ b/tests/OrderService.Tests/DiscountTests.cs
@@ -0,0 +1,2 @@
+public class DiscountTests
+{ }
"""

PATCH = CODE_HUNK + TEST_HUNK


def ok(cmd: str = "x", out: str = "") -> CommandResult:
    return CommandResult(command=cmd, exit_code=0, stdout=out)


def fail(cmd: str = "x", out: str = "boom") -> CommandResult:
    return CommandResult(command=cmd, exit_code=1, stdout=out)


class ScriptedRunner:
    """Records every call. git succeeds (creating the worktree dir); dotnet results
    are taken from per-verb queues keyed ``repro``, ``build``, ``test``."""

    def __init__(self, dotnet: Mapping[str, list[CommandResult]] | None = None,
                 git: SubprocessRunner | None = None) -> None:
        self.calls: list[tuple[list[str], Path, float, Mapping[str, str] | None]] = []
        self.dotnet = {k: list(v) for k, v in (dotnet or {}).items()}
        self.real_git = git

    def run(self, args: Sequence[str], *, cwd: Path, timeout_s: float,
            env: Mapping[str, str] | None = None) -> CommandResult:
        argv = list(args)
        self.calls.append((argv, cwd, timeout_s, env))
        assert all(isinstance(a, str) for a in argv)
        assert timeout_s > 0
        if argv[0] == "git":
            if self.real_git is not None:
                return self.real_git.run(argv, cwd=cwd, timeout_s=timeout_s, env=env)
            if argv[1:3] == ["worktree", "add"]:
                Path(argv[4]).mkdir(parents=True, exist_ok=True)
            return ok(" ".join(argv))
        assert argv[0] == "dotnet"
        key = "repro" if "--filter" in argv else argv[1]
        queue = self.dotnet.get(key)
        assert queue, f"unexpected dotnet call {argv}"
        return queue.pop(0)

    def dotnet_calls(self) -> list[list[str]]:
        return [c[0] for c in self.calls if c[0][0] == "dotnet"]


@pytest.fixture
def scope() -> PathScope:
    return PathScope.from_mapping(COMPONENTS)


def make_verifier(tmp_path: Path, scope: PathScope, runner, audit=None, **settings):
    return FixVerifier(
        tmp_path / "repo",
        scope,
        runs_dir=tmp_path / "runs",
        audit=audit,
        runner=runner,
        settings=VerifierSettings(solution="SampleShop.sln", **settings),
    )


# ---------------------------------------------------------------- patch parsing


def test_parse_and_split_patch() -> None:
    files = parse_patch(PATCH)
    assert [f.paths for f in files] == [
        ("src/OrderService/Discount.cs",),
        ("tests/OrderService.Tests/DiscountTests.cs",),
    ]
    assert files[1].old_path is None
    tests, code = split_patch(PATCH)
    assert [f.new_path for f in tests] == ["tests/OrderService.Tests/DiscountTests.cs"]
    assert [f.new_path for f in code] == ["src/OrderService/Discount.cs"]


def test_parse_plain_unified_diff_without_git_headers() -> None:
    plain = "--- a/src/A.cs\n+++ b/src/A.cs\n@@ -1 +1 @@\n-x\n+y\n--- a/src/B.cs\n+++ b/src/B.cs\n@@ -1 +1 @@\n-x\n+y\n"
    assert [f.new_path for f in parse_patch(plain)] == ["src/A.cs", "src/B.cs"]


@pytest.mark.parametrize("bad", ["", "   ", "not a diff",
                                 "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
                                 "--- /abs/x.cs\n+++ /abs/x.cs\n@@ -1 +1 @@\n-a\n+b\n"])
def test_parse_rejects_empty_or_unsafe_patches(bad: str) -> None:
    with pytest.raises(PatchError):
        parse_patch(bad)


@pytest.mark.parametrize(("path", "expected"), [
    ("tests/OrderService.Tests/DiscountTests.cs", True),
    ("src/OrderService.Tests/Foo.cs", True),
    ("src/OrderService/OrderTest.cs", True),
    ("src/OrderService/Contest.cs", False),
    ("src/OrderService/Discount.cs", False),
])
def test_is_test_path(path: str, expected: bool) -> None:
    assert is_test_path(path) is expected


def test_derive_repro_filter() -> None:
    assert derive_repro_filter(["tests/X.Tests/ATests.cs", "tests/X.Tests/BTests.cs"]) == (
        "FullyQualifiedName~ATests|FullyQualifiedName~BTests"
    )
    with pytest.raises(PatchError):
        derive_repro_filter(["tests/readme.md"])


# ---------------------------------------------------------------- PathScope


def test_path_scope_accepts_files_inside_affected_components(scope: PathScope) -> None:
    result = scope.check(PATCH, ["OrderService"])
    assert result.allowed and result.reason is None


def test_path_scope_resolves_sub_components(scope: PathScope) -> None:
    files = ["src/FulfilmentWorker/OrderConsumer.cs"]
    assert scope.check(files, ["FulfilmentWorker/OrderConsumer"]).allowed


def test_path_scope_rejects_files_outside_components(scope: PathScope) -> None:
    result = scope.check(PATCH, ["Shared.Contracts"])
    assert not result.allowed
    assert set(result.violations) == {
        "src/OrderService/Discount.cs", "tests/OrderService.Tests/DiscountTests.cs"}
    assert "outside affected components" in result.reason


def test_path_scope_rejects_prefix_lookalike_and_unknown_components(scope: PathScope) -> None:
    assert not scope.check(["src/OrderServiceEvil/X.cs"], ["OrderService"]).allowed
    result = scope.check(["src/OrderService/X.cs"], ["NoSuchComponent"])
    assert not result.allowed and result.unknown_components == ("NoSuchComponent",)
    assert not scope.check([], ["OrderService"]).allowed


def test_path_scope_from_file(tmp_path: Path) -> None:
    f = tmp_path / "components.yaml"
    f.write_text("OrderService: src/OrderService\n", encoding="utf-8")
    assert PathScope.from_file(f).resolve("OrderService") == ("src/OrderService",)


# ---------------------------------------------------------------- FixVerifier


def test_verified_fix_runs_repro_then_build_then_full_tests(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner({"repro": [fail()], "build": [ok()], "test": [ok()]})
    audit = AuditTrail(tmp_path / "runs")
    v = make_verifier(tmp_path, scope, runner, audit=audit, package_cache=tmp_path / "nuget")

    attempt = v.verify(RUN_ID, "abc1234", PATCH, ["OrderService"])

    assert attempt.verified, attempt.failure
    fix = attempt.draft_fix
    assert fix.verification == "verified" and fix.revisions == 0
    assert fix.test_files == ["tests/OrderService.Tests/DiscountTests.cs"]
    assert not fix.repro_without_fix.succeeded and fix.build.succeeded and fix.tests_with_fix.succeeded

    calls = runner.dotnet_calls()
    assert calls == [
        ["dotnet", "test", "SampleShop.sln", "--no-restore", "--filter",
         "FullyQualifiedName~DiscountTests"],
        ["dotnet", "build", "SampleShop.sln", "--no-restore"],
        ["dotnet", "test", "SampleShop.sln", "--no-restore", "--no-build"],
    ]
    # Every command runs in the isolated worktree with a timeout and offline env.
    worktree = v.worktree_path(RUN_ID)
    for argv, cwd, timeout, env in runner.calls:
        if argv[0] == "dotnet":
            assert Path(cwd).resolve() == worktree.resolve()
            assert env["NUGET_PACKAGES"] == str((tmp_path / "nuget").resolve())
    git_calls = [c[0] for c in runner.calls if c[0][0] == "git"]
    assert ["git", "worktree", "add", "--detach", str(worktree), "abc1234"] in git_calls
    # Test part is applied before the code part.
    applied = [Path(a[-1]).name for a in git_calls if a[1] == "apply"]
    assert applied == ["attempt0-tests.patch", "attempt0-code.patch"]

    kinds = [(e.kind.value, e.payload["phase"]) for e in audit.entries(RUN_ID)]
    assert kinds == [("fix_test", "repro_without_fix"), ("fix_build", "build_with_fix"),
                     ("fix_test", "tests_with_fix")]


def test_repro_passing_without_fix_is_unverified(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner({"repro": [ok(out="1 passed")]})
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, "abc1234", PATCH, ["OrderService"])
    assert not attempt.verified
    assert "passes without the code change" in attempt.failure
    assert len(runner.dotnet_calls()) == 1  # no build after an invalid reproduction


def test_build_failure_is_unverified_with_output(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner({"repro": [fail()], "build": [fail(out="CS1002: ; expected")]})
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, "abc1234", PATCH, ["OrderService"])
    assert not attempt.verified and "build failed" in attempt.failure
    assert "CS1002" in attempt.failing_output
    assert attempt.draft_fix.tests_with_fix.command == "(not run)"


def test_timed_out_repro_is_not_a_valid_reproduction(tmp_path: Path, scope: PathScope) -> None:
    timeout = CommandResult(command="dotnet test", exit_code=None, timed_out=True)
    runner = ScriptedRunner({"repro": [timeout]})
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, "abc1234", PATCH, ["OrderService"])
    assert not attempt.verified and "did not complete" in attempt.failure


def test_out_of_scope_patch_rejected_before_any_command(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner()
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, "abc1234", PATCH, ["Shared.Contracts"])
    assert not attempt.verified and "path scope" in attempt.failure
    assert runner.calls == []


@pytest.mark.parametrize(("patch", "message"), [
    (CODE_HUNK, "no reproduction test"),
    (TEST_HUNK, "no code change"),
    ("garbage", "invalid patch"),
])
def test_patch_must_contain_test_and_code(tmp_path: Path, scope: PathScope, patch: str,
                                          message: str) -> None:
    runner = ScriptedRunner()
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, "abc1234", patch, ["OrderService"])
    assert not attempt.verified and message in attempt.failure
    assert runner.calls == []


@pytest.mark.parametrize("base", ["--upload-pack=evil", "", "a b"])
def test_option_like_base_commit_rejected(tmp_path: Path, scope: PathScope, base: str) -> None:
    runner = ScriptedRunner()
    attempt = make_verifier(tmp_path, scope, runner).verify(RUN_ID, base, PATCH, ["OrderService"])
    assert attempt.failure == "invalid base commit" and runner.calls == []


def test_invalid_run_id_rejected(tmp_path: Path, scope: PathScope) -> None:
    with pytest.raises(ValueError):
        make_verifier(tmp_path, scope, ScriptedRunner()).verify("../x", "abc1234", PATCH, ["OrderService"])


def test_revision_loop_succeeds_on_second_attempt(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner({"repro": [fail(), fail()], "build": [fail(), ok()], "test": [ok()]})
    seen: list[str] = []

    def revise(current: str, failed) -> str:
        seen.append(failed.failure)
        return current + "\n"

    result = make_verifier(tmp_path, scope, runner).verify_with_revisions(
        RUN_ID, "abc1234", PATCH, ["OrderService"], revise)
    assert result.verified and result.draft_fix.revisions == 1
    assert len(result.attempts) == 2 and result.failing_output is None
    assert seen == ["build failed with the Draft_Fix applied"]


def test_revision_limit_marks_unverified_with_failing_output(tmp_path: Path, scope: PathScope) -> None:
    runner = ScriptedRunner({"repro": [fail()] * 3, "build": [fail(out="error CS0103")] * 3})
    calls = []
    v = make_verifier(tmp_path, scope, runner, max_revisions=2)
    result = v.verify_with_revisions(RUN_ID, "abc1234", PATCH, ["OrderService"],
                                     lambda p, a: calls.append(a) or p)
    assert not result.verified
    assert len(result.attempts) == 3 and len(calls) == 2
    assert result.draft_fix.revisions == 2 and result.draft_fix.verification == "unverified"
    assert "error CS0103" in result.failing_output


def test_from_config_uses_max_revisions(tmp_path: Path) -> None:
    f = tmp_path / "components.yaml"
    f.write_text(json.dumps(COMPONENTS), encoding="utf-8")
    cfg = parse_config({"fix": {"max_revisions": 0}})
    v = FixVerifier.from_config(cfg, tmp_path, f, runner=ScriptedRunner())
    assert v.settings.max_revisions == 0


# ---------------------------------------------------------------- real git, scripted dotnet


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_real_git_worktree_and_apply(tmp_path: Path, scope: PathScope) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "OrderService").mkdir(parents=True)
    (repo / "src" / "OrderService" / "Discount.cs").write_text(
        "public static class Discount\n{\n    public static decimal Apply(Order o) => o.Coupon.Rate;\n}\n",
        encoding="utf-8", newline="\n")

    def git(*args: str) -> str:
        return subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=repo, check=True,
                              capture_output=True, text=True, timeout=60).stdout.strip()

    git("init", "-q")
    # Repo-local setting so worktree checkouts keep LF regardless of the host's git config.
    git("config", "core.autocrlf", "false")
    git("add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")

    runner = ScriptedRunner({"repro": [fail()], "build": [ok()], "test": [ok()]},
                            git=SubprocessRunner())
    v = make_verifier(tmp_path, scope, runner)
    attempt = v.verify(RUN_ID, base, PATCH, ["OrderService"])
    assert attempt.verified, f"{attempt.failure}\n{attempt.failing_output}"

    wt = v.worktree_path(RUN_ID)
    assert "Coupon?.Rate" in (wt / "src/OrderService/Discount.cs").read_text(encoding="utf-8")
    assert (wt / "tests/OrderService.Tests/DiscountTests.cs").exists()
    # The source checkout is untouched.
    assert "Coupon.Rate" in (repo / "src/OrderService/Discount.cs").read_text(encoding="utf-8")

    v.remove_worktree(RUN_ID)
    assert not wt.exists()
