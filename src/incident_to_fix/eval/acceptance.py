"""First-fix accuracy: hidden acceptance tests against the first Draft_Fix (Req 12.5).

The harness makes its **own** working copy, separate from everything an Incident_Run
can reach: a fresh clone of ``dataset/repo.bundle`` under the harness work directory
(not ``runs/<run_id>/``, not the adapters' clone). In it:

1. check out the incident base commit: the newest first-parent commit of ``HEAD``
   committed at or before the incident timestamp (the same rule the fix verifier uses,
   so the Draft_Fix applies to the code it was verified against);
2. apply the Draft_Fix patch exactly as presented at the Approval_Gate;
3. copy the hidden acceptance tests from ``ground_truth/<INC>/acceptance-tests/``;
4. ``dotnet restore --locked-mode`` (offline from the local package folder),
   ``dotnet build --no-restore`` and ``dotnet test --no-build --filter <acceptance filter>``.

The Draft_Fix passes iff every step succeeds. All commands are argument arrays
(``shell=False``) with timeouts, through a :class:`~incident_to_fix.fix.runner.CommandRunner`.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from ..fix.provider import default_restore_source
from ..fix.runner import CommandRunner, SubprocessRunner
from ..models import CommandResult
from .results import AcceptanceResult, StepResult

__all__ = ["AcceptanceRunner"]

_FILTER_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.~=!&|(), -]*$")
_KEY_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")
_OUTPUT_TAIL = 3_000

_DOTNET_ENV = {
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_NOLOGO": "1",
    "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
    "MSBUILDDISABLENODEREUSE": "1",
    "DOTNET_CLI_USE_MSBUILD_SERVER": "0",
    "UseSharedCompilation": "false",
}


def _rmtree(path: Path) -> None:
    def retry(func: Any, p: str, _exc: Any) -> None:  # git objects are read-only on Windows
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:  # pragma: no cover - Python 3.11
        shutil.rmtree(path, onerror=retry)


def _safe_rel(raw: str) -> PurePosixPath:
    p = PurePosixPath(str(raw).replace("\\", "/"))
    if p.is_absolute() or not p.parts or any(part in ("", ".", "..") for part in p.parts) \
            or ":" in p.parts[0]:
        raise ValueError(f"unsafe path in acceptance tests: {raw!r}")
    return p


def _output(result: CommandResult) -> str:
    text = "\n".join(p for p in (result.stdout, result.stderr) if p).strip()
    return text[-_OUTPUT_TAIL:]


class AcceptanceRunner:
    """Runs hidden acceptance tests in harness-only clones under ``work_root``."""

    def __init__(
        self,
        bundle: str | Path,
        work_root: str | Path,
        *,
        runner: CommandRunner | None = None,
        restore_source: Path | None | bool = True,
        git: str = "git",
        dotnet: str = "dotnet",
        git_timeout_s: float = 120.0,
        command_timeout_s: float = 900.0,
        keep: bool = False,
    ) -> None:
        self.bundle = Path(bundle).resolve()
        self.work_root = Path(work_root).resolve()
        self.runner: CommandRunner = runner or SubprocessRunner()
        self.restore_source = default_restore_source() if restore_source is True else (
            restore_source or None)
        self.git = git
        self.dotnet = dotnet
        self.git_timeout_s = git_timeout_s
        self.command_timeout_s = command_timeout_s
        self.keep = keep

    # ------------------------------------------------------------------ helpers

    def _git(self, *args: str, cwd: Path) -> CommandResult:
        return self.runner.run([self.git, *args], cwd=cwd, timeout_s=self.git_timeout_s,
                               env={"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})

    def _dotnet(self, *args: str, cwd: Path) -> CommandResult:
        return self.runner.run([self.dotnet, *args], cwd=cwd, timeout_s=self.command_timeout_s,
                               env=_DOTNET_ENV)

    @staticmethod
    def base_commit_from_log(log: str, incident_time: datetime) -> str | None:
        """Newest ``<sha> <committer epoch>`` line at or before ``incident_time``."""
        ts = incident_time.replace(tzinfo=UTC) if incident_time.tzinfo is None else incident_time
        cutoff = ts.timestamp()
        for line in log.splitlines():  # newest first
            sha, _, ct = line.strip().partition(" ")
            if _SHA.match(sha) and ct.isdigit() and int(ct) <= cutoff:
                return sha
        return None

    # ------------------------------------------------------------------ run

    def run(
        self,
        key: str,
        incident_time: datetime,
        patch: str,
        truth_dir: str | Path,
        acceptance: Mapping[str, Any],
    ) -> AcceptanceResult:
        """Apply ``patch`` and run the hidden acceptance tests. Never raises for failures."""
        if not _KEY_SAFE.match(key or ""):
            raise ValueError(f"invalid acceptance work key: {key!r}")
        steps: list[StepResult] = []
        state: dict[str, Any] = {"base": None, "filter": None}

        def record(step: str, result: CommandResult) -> CommandResult:
            steps.append(StepResult(step=step, command=result.command, exit_code=result.exit_code,
                                    succeeded=result.succeeded, duration_s=result.duration_s))
            return result

        def fail(step: str, reason: str, result: CommandResult | None = None) -> AcceptanceResult:
            return AcceptanceResult(ran=True, passed=False, base_commit=state["base"],
                                    filter=state["filter"], failed_step=step, reason=reason,
                                    steps=steps, output_tail=_output(result) if result else None)

        flt = str(acceptance.get("filter") or "")
        if not _FILTER_SAFE.match(flt):
            return AcceptanceResult(ran=False, passed=False, failed_step="setup",
                                    reason="invalid or missing acceptance test filter")
        state["filter"] = flt
        try:
            src_dir = Path(truth_dir) / _safe_rel(str(acceptance.get("dir") or "acceptance-tests"))
            target = _safe_rel(str(acceptance.get("target_dir") or "tests"))
            files = [_safe_rel(f) for f in acceptance.get("files") or []]
        except ValueError as exc:
            return AcceptanceResult(ran=False, passed=False, failed_step="setup", reason=str(exc))
        if not files or not all((src_dir / f).is_file() for f in files):
            return AcceptanceResult(ran=False, passed=False, failed_step="setup",
                                    reason="acceptance test files not found")
        if not patch or not patch.strip():
            return AcceptanceResult(ran=False, passed=False, failed_step="setup",
                                    reason="no Draft_Fix patch")

        work = self.work_root / key
        repo = work / "repo"
        _rmtree(work)
        work.mkdir(parents=True, exist_ok=True)
        try:
            r = record("clone", self._git("clone", "--quiet", "--no-checkout", "--config",
                                          "core.autocrlf=false", str(self.bundle), str(repo),
                                          cwd=work))
            if not r.succeeded:
                return fail("clone", "could not clone the repository bundle", r)
            r = self._git("log", "--first-parent", "--format=%H %ct", "HEAD", cwd=repo)
            if not r.succeeded:
                return fail("base_commit", "git log failed", record("base_commit", r))
            base = self.base_commit_from_log(r.stdout, incident_time)
            if base is None:
                return fail("base_commit", "no commit at or before the incident timestamp")
            state["base"] = base
            r = record("checkout", self._git("checkout", "--quiet", "--detach", base, cwd=repo))
            if not r.succeeded:
                return fail("checkout", "could not check out the base commit", r)

            patch_file = work / "draft-fix.patch"
            patch_file.write_text(patch if patch.endswith("\n") else patch + "\n",
                                  encoding="utf-8", newline="\n")
            r = record("apply_fix", self._git("apply", "--whitespace=nowarn", str(patch_file),
                                              cwd=repo))
            if not r.succeeded:
                return fail("apply_fix", "the Draft_Fix does not apply to the base commit", r)

            for f in files:
                dest = repo / target / f
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src_dir / f, dest)

            restore = ["restore", "--locked-mode"]
            if self.restore_source is not None:
                restore += ["--source", str(Path(self.restore_source).resolve())]
            r = record("restore", self._dotnet(*restore, cwd=repo))
            if not r.succeeded:
                return fail("restore", "dotnet restore failed", r)
            r = record("build", self._dotnet("build", "--no-restore", cwd=repo))
            if not r.succeeded:
                return fail("build", "build failed with the Draft_Fix and acceptance tests", r)
            r = record("acceptance_tests", self._dotnet("test", "--no-restore", "--no-build",
                                                        "--filter", flt, cwd=repo))
            if not r.succeeded:
                return fail("acceptance_tests", "hidden acceptance tests failed", r)
            return AcceptanceResult(ran=True, passed=True, base_commit=base, filter=flt,
                                    steps=steps)
        finally:
            if not self.keep:
                _rmtree(work)
