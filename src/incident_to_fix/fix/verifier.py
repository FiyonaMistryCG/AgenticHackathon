"""FixVerifier: prove a Draft_Fix in an isolated working copy (Req 9.1–9.5).

One verification attempt:

1. Parse the patch and check it with :class:`PathScope` against the RCA's affected
   components. Out-of-scope patches are rejected before anything is built (Req 9.5).
2. Require at least one test file and at least one code file (Req 9.1).
3. ``git worktree add --detach runs/<run_id>/work <base_commit>`` from the incident's
   base commit, so the user's checkout is never touched.
4. Apply the test-only part and run the reproduction test filter; it must fail.
5. Apply the code part, ``dotnet build``, then the full ``dotnet test``; both must pass
   (Req 9.2, 9.3).

Every test/build invocation runs with ``--no-restore`` (against a pre-restored offline
package cache when configured), an argument array, and a wall-clock timeout, and is
recorded in the Audit_Trail as ``fix_build`` / ``fix_test``. With
``VerifierSettings.restore`` the fresh worktree is first restored with
``dotnet restore --locked-mode`` (optionally ``--source <local package folder>`` so it
never touches the network), audited as ``fix_build`` phase ``restore``.

:meth:`FixVerifier.verify_with_revisions` repeats this up to ``fix.max_revisions``
additional times using a caller-supplied revise callback (the Fix_Drafter), after
which the fix is marked ``unverified`` with the failing output attached (Req 9.4).
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from ..audit.trail import AuditTrail
from ..config import I2fConfig
from ..models import AuditKind, CommandResult, DraftFix
from .patch import FilePatch, PatchError, join_patch, parse_patch
from .runner import CommandRunner, SubprocessRunner
from .scope import PathScope

__all__ = [
    "FixVerificationResult",
    "FixVerifier",
    "ReviseFn",
    "VerificationAttempt",
    "VerifierSettings",
    "derive_repro_filter",
]

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
# Commit-ish: hex SHA or a simple ref name. Never starts with "-" (no option injection).
_COMMIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^-]*$")
_FILTER_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.~=!&|(), -]*$")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_AUDIT_OUTPUT_CHARS = 4_000
_NOT_RUN = "(not run)"

#: ``(current_patch, failed_attempt) -> revised_patch`` or ``None`` to stop revising.
ReviseFn = Callable[[str, "VerificationAttempt"], "str | None"]


@dataclass(frozen=True)
class VerifierSettings:
    dotnet: str = "dotnet"
    git: str = "git"
    #: Solution or project path relative to the worktree root; ``None`` lets dotnet
    #: discover it in the working directory.
    solution: str | None = None
    #: Directory, relative to the worktree root, in which dotnet commands run.
    workdir: str = "."
    command_timeout_s: float = 600.0
    git_timeout_s: float = 120.0
    #: Pre-restored offline NuGet package cache (``NUGET_PACKAGES``).
    package_cache: Path | None = None
    max_revisions: int = 2
    #: Run ``dotnet restore --locked-mode`` once in each fresh worktree (it has no
    #: ``obj/``). With ``restore_source`` set (normally the global packages folder),
    #: the restore reads only that local folder, so it needs no network.
    restore: bool = False
    restore_source: Path | None = None


@dataclass(frozen=True)
class VerificationAttempt:
    attempt: int
    draft_fix: DraftFix
    failure: str | None = None
    failing_output: str = ""

    @property
    def verified(self) -> bool:
        return self.draft_fix.verification == "verified"


@dataclass(frozen=True)
class FixVerificationResult:
    draft_fix: DraftFix
    attempts: tuple[VerificationAttempt, ...] = field(default=())

    @property
    def verified(self) -> bool:
        return self.draft_fix.verification == "verified"

    @property
    def failing_output(self) -> str | None:
        """Output of the failing step of the last attempt; ``None`` when verified."""
        if self.verified or not self.attempts:
            return None
        last = self.attempts[-1]
        return f"{last.failure}\n{last.failing_output}".strip()


def _not_run(reason: str) -> CommandResult:
    return CommandResult(command=_NOT_RUN, exit_code=None, stderr=reason)


def _output_of(result: CommandResult) -> str:
    return "\n".join(p for p in (result.stdout, result.stderr) if p).strip()


def derive_repro_filter(test_files: Iterable[str]) -> str:
    """``dotnet test --filter`` expression selecting the test classes in ``test_files``.

    Uses the file stem as the class name (``OrderTests.cs`` -> ``FullyQualifiedName~OrderTests``).
    """
    names = []
    for path in test_files:
        p = PurePosixPath(path)
        if p.suffix.lower() != ".cs":
            continue
        if _IDENT.match(p.stem) and p.stem not in names:
            names.append(p.stem)
    if not names:
        raise PatchError("cannot derive a reproduction test filter from the test files")
    return "|".join(f"FullyQualifiedName~{n}" for n in names)


class FixVerifier:
    """Verifies Draft_Fix patches in ``runs/<run_id>/work`` git worktrees."""

    def __init__(
        self,
        repo_path: str | Path,
        path_scope: PathScope,
        *,
        runs_dir: str | Path = "runs",
        audit: AuditTrail | None = None,
        runner: CommandRunner | None = None,
        settings: VerifierSettings | None = None,
        actor: str = "fix-verifier",
    ) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.path_scope = path_scope
        self.runs_dir = Path(runs_dir).resolve()
        self.audit = audit
        self.runner: CommandRunner = runner or SubprocessRunner()
        self.settings = settings or VerifierSettings()
        self.actor = actor
        if self.settings.max_revisions < 0:
            raise ValueError("max_revisions must be >= 0")

    @classmethod
    def from_config(
        cls,
        config: I2fConfig,
        repo_path: str | Path,
        components_file: str | Path,
        **kwargs,
    ) -> FixVerifier:
        """Build a verifier using ``fix.max_revisions`` from the configuration."""
        settings: VerifierSettings = kwargs.pop("settings", None) or VerifierSettings()
        settings = replace(settings, max_revisions=config.fix.max_revisions)
        return cls(repo_path, PathScope.from_file(components_file), settings=settings, **kwargs)

    # ------------------------------------------------------------------ paths

    @staticmethod
    def _check_run_id(run_id: str) -> str:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id) or ".." in run_id:
            raise ValueError("invalid run id")
        return run_id

    def run_dir(self, run_id: str) -> Path:
        return self.runs_dir / self._check_run_id(run_id)

    def worktree_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "work"

    # ------------------------------------------------------------------ commands

    def _git(self, *args: str, cwd: Path | None = None) -> CommandResult:
        return self.runner.run(
            [self.settings.git, *args],
            cwd=cwd or self.repo_path,
            timeout_s=self.settings.git_timeout_s,
        )

    def _dotnet_env(self) -> Mapping[str, str]:
        env = {
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_NOLOGO": "1",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
            # No lingering MSBuild / compiler server processes: they would inherit the
            # captured output pipes and keep the verifier waiting until the timeout.
            "MSBUILDDISABLENODEREUSE": "1",
            "DOTNET_CLI_USE_MSBUILD_SERVER": "0",
            "UseSharedCompilation": "false",
        }
        if self.settings.package_cache is not None:
            env["NUGET_PACKAGES"] = str(Path(self.settings.package_cache).resolve())
        return env

    def _dotnet(self, worktree: Path, verb: str, *extra: str) -> CommandResult:
        args = [self.settings.dotnet, verb]
        if self.settings.solution:
            args.append(self.settings.solution)
        args.extend(extra)
        return self.runner.run(
            args,
            cwd=worktree / self.settings.workdir,
            timeout_s=self.settings.command_timeout_s,
            env=self._dotnet_env(),
        )

    def _audit(self, run_id: str, kind: AuditKind, phase: str, attempt: int,
               result: CommandResult) -> None:
        if self.audit is None:
            return
        self.audit.append(
            run_id,
            kind,
            self.actor,
            {
                "phase": phase,
                "attempt": attempt,
                "command": result.command,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "succeeded": result.succeeded,
                "duration_s": result.duration_s,
                "stdout_tail": result.stdout[-_AUDIT_OUTPUT_CHARS:],
                "stderr_tail": result.stderr[-_AUDIT_OUTPUT_CHARS:],
            },
        )

    # ------------------------------------------------------------------ worktree

    def remove_worktree(self, run_id: str) -> None:
        """Remove ``runs/<run_id>/work`` (git registration and directory)."""
        path = self.worktree_path(run_id)
        if path.exists():
            self._git("worktree", "remove", "--force", str(path))
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)
        self._git("worktree", "prune")

    def _prepare_worktree(self, run_id: str, base_commit: str) -> tuple[Path, CommandResult]:
        path = self.worktree_path(run_id)
        self.remove_worktree(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        result = self._git("worktree", "add", "--detach", str(path), base_commit)
        return path, result

    def _apply(self, run_id: str, worktree: Path, files: list[FilePatch], name: str
               ) -> CommandResult:
        patch_dir = self.run_dir(run_id) / "patches"
        patch_dir.mkdir(parents=True, exist_ok=True)
        patch_file = patch_dir / f"{name}.patch"
        patch_file.write_text(join_patch(files), encoding="utf-8", newline="\n")
        return self._git("apply", "--whitespace=nowarn", str(patch_file), cwd=worktree)

    # ------------------------------------------------------------------ verify

    def verify(
        self,
        run_id: str,
        base_commit: str,
        patch: str,
        affected_components: Iterable[str],
        *,
        repro_filter: str | None = None,
        attempt: int = 0,
    ) -> VerificationAttempt:
        """Run one verification attempt. Never raises for patch or command failures."""
        self._check_run_id(run_id)
        affected = list(affected_components)
        build = repro = tests = _not_run("not reached")
        test_paths: list[str] = []
        all_paths: list[str] = []

        def done(verified: bool, failure: str | None = None, output: str = "") -> VerificationAttempt:
            fix = DraftFix(
                run_id=run_id,
                patch=patch,
                test_files=test_paths,
                changed_files=all_paths,
                build=build,
                repro_without_fix=repro,
                tests_with_fix=tests,
                verification="verified" if verified else "unverified",
                revisions=attempt,
            )
            return VerificationAttempt(attempt, fix, failure, output)

        # 1. Parse and scope-check before any command runs.
        try:
            files = parse_patch(patch)
        except PatchError as exc:
            return done(False, f"invalid patch: {exc}")
        test_files = [f for f in files if f.is_test]
        code_files = [f for f in files if not f.is_test]
        test_paths = list(dict.fromkeys(p for f in test_files for p in f.paths))
        all_paths = list(dict.fromkeys(p for f in files for p in f.paths))

        scope = self.path_scope.check(files, affected)
        if not scope.allowed:
            return done(False, f"patch rejected by path scope: {scope.reason}")

        # 2. A reproduction test and a code change are both mandatory (Req 9.1).
        if not test_files:
            return done(False, "patch contains no reproduction test")
        if not code_files:
            return done(False, "patch contains no code change")
        if not _COMMIT_RE.match(base_commit or ""):
            return done(False, "invalid base commit")
        try:
            flt = repro_filter or derive_repro_filter(test_paths)
        except PatchError as exc:
            return done(False, str(exc))
        if not _FILTER_SAFE.match(flt):
            return done(False, "invalid reproduction test filter")

        # 3. Isolated working copy from the incident base commit.
        worktree, wt = self._prepare_worktree(run_id, base_commit)
        if not wt.succeeded:
            return done(False, "could not create isolated working copy", _output_of(wt))

        # 3b. A fresh worktree has no obj/: restore once, offline from the local cache.
        if self.settings.restore:
            extra = ["--locked-mode"]
            if self.settings.restore_source is not None:
                extra += ["--source", str(Path(self.settings.restore_source).resolve())]
            restored = self._dotnet(worktree, "restore", *extra)
            self._audit(run_id, AuditKind.FIX_BUILD, "restore", attempt, restored)
            if not restored.succeeded:
                build = restored
                return done(False, "dotnet restore failed in the isolated working copy",
                            _output_of(restored))

        # 4. Test-only part: the reproduction test must fail.
        applied = self._apply(run_id, worktree, test_files, f"attempt{attempt}-tests")
        if not applied.succeeded:
            return done(False, "test part of the patch does not apply", _output_of(applied))
        repro = self._dotnet(worktree, "test", "--no-restore", "--filter", flt)
        self._audit(run_id, AuditKind.FIX_TEST, "repro_without_fix", attempt, repro)
        if repro.timed_out or repro.exit_code is None:
            return done(False, "reproduction test run did not complete", _output_of(repro))
        if repro.exit_code == 0:
            return done(False, "reproduction test passes without the code change",
                        _output_of(repro))

        # 5. Code part: build and full test suite must pass.
        applied = self._apply(run_id, worktree, code_files, f"attempt{attempt}-code")
        if not applied.succeeded:
            return done(False, "code part of the patch does not apply", _output_of(applied))
        build = self._dotnet(worktree, "build", "--no-restore")
        self._audit(run_id, AuditKind.FIX_BUILD, "build_with_fix", attempt, build)
        if not build.succeeded:
            tests = _not_run("build failed")
            return done(False, "build failed with the Draft_Fix applied", _output_of(build))
        tests = self._dotnet(worktree, "test", "--no-restore", "--no-build")
        self._audit(run_id, AuditKind.FIX_TEST, "tests_with_fix", attempt, tests)
        if not tests.succeeded:
            return done(False, "tests fail with the Draft_Fix applied", _output_of(tests))
        return done(True)

    def verify_with_revisions(
        self,
        run_id: str,
        base_commit: str,
        patch: str,
        affected_components: Iterable[str],
        revise: ReviseFn | None = None,
        *,
        repro_filter: str | None = None,
    ) -> FixVerificationResult:
        """Verify, revising up to ``max_revisions`` times, then mark unverified (Req 9.4)."""
        affected = list(affected_components)
        attempts: list[VerificationAttempt] = []
        current = patch
        for n in range(self.settings.max_revisions + 1):
            result = self.verify(run_id, base_commit, current, affected,
                                 repro_filter=repro_filter, attempt=n)
            attempts.append(result)
            if result.verified or n == self.settings.max_revisions or revise is None:
                break
            revised = revise(current, result)
            if not revised:
                break
            current = revised
        return FixVerificationResult(attempts[-1].draft_fix, tuple(attempts))
