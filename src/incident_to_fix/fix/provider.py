"""``build_fix_provider``: the ``i2f-tools`` fix seam over :class:`FixVerifier` (Req 9.1-9.5).

:class:`RepoFixProvider` implements :class:`~incident_to_fix.mcp_server.FixToolsProvider`
for a source-control adapter that keeps a local clone (the mock adapter clones
``dataset/repo.bundle``).

Base commit (what the Draft_Fix is verified against)
----------------------------------------------------
The base is **the repository state at the incident timestamp**: the newest commit on
the first-parent history of ``HEAD`` whose committer time is at or before
``incident.timestamp``. It is derived only from the Incident_Input and the git history
the adapters already expose, never from ``dataset/ground_truth/`` (where the culprit
SHA is recorded). This is also what a responder would do in practice: reproduce
against what was deployed when the alert fired. Any fix commit made after the alert
is excluded from the working copy, from ``read_source_file`` and from
``get_diff_excerpt`` (the service bounds diffs to the look-back window).

Working copies
--------------
* ``runs/<run_id>/source``: a detached worktree at the base commit, read by
  ``read_source_file``. Created once per run.
* ``runs/<run_id>/work``: recreated by :class:`FixVerifier` for every verification
  attempt (restore offline, reproduction test without the code change, build and full
  test suite with it).

``components.yaml`` (component -> directories, for :class:`PathScope`) is read from the
base commit.
"""

from __future__ import annotations

import os
import subprocess
import threading
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from ..models import CommandResult, DraftFix
from .patch import PatchError
from .runner import SubprocessRunner
from .scope import PathScope, PathScopeError
from .verifier import FixVerifier, VerifierSettings

__all__ = ["COMPONENTS_FILE", "RepoFixProvider", "build_fix_provider", "default_restore_source"]

COMPONENTS_FILE = "components.yaml"
_GIT_TIMEOUT_S = 120


def default_restore_source() -> Path | None:
    """The NuGet global packages folder, if it exists (used as an offline restore source)."""
    env = os.environ.get("NUGET_PACKAGES")
    path = Path(env) if env else Path.home() / ".nuget" / "packages"
    return path if path.is_dir() else None


def _as_utc(ts: datetime) -> datetime:
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


class RepoFixProvider:
    """Fix tools over a local git clone, verifying against the incident-time base commit."""

    def __init__(
        self,
        repo_path: Callable[[], Path] | Path,
        incident_time: Callable[[str], datetime],
        *,
        runs_dir: str | Path,
        audit: Any = None,
        max_revisions: int = 2,
        settings: VerifierSettings | None = None,
        runner: Any = None,
    ) -> None:
        self._repo_path = repo_path
        self._incident_time = incident_time
        self.runs_dir = Path(runs_dir)
        self._audit = audit
        self._runner = runner or SubprocessRunner()
        base = settings or VerifierSettings(restore=True, restore_source=default_restore_source())
        self.settings = replace(base, max_revisions=max_revisions)
        self._lock = threading.Lock()
        self._bases: dict[str, str] = {}
        self._scopes: dict[str, PathScope] = {}
        self._attempts: dict[str, int] = {}
        self._verifier: FixVerifier | None = None

    # ------------------------------------------------------------------ repository

    def repo(self) -> Path:
        path = self._repo_path() if callable(self._repo_path) else self._repo_path
        return Path(path).resolve()

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        proc = subprocess.run(  # noqa: S603 - argv list, shell=False
            ["git", "-c", "core.quotepath=off", *args], cwd=str(cwd or self.repo()), env=env,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=_GIT_TIMEOUT_S, check=False, stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            detail = (proc.stderr.strip().splitlines() or ["no output"])[-1]
            raise RuntimeError(f"git {args[0]} failed: {detail}")
        return proc.stdout

    def base_commit(self, run_id: str) -> str:
        """Newest first-parent commit of HEAD committed at or before the incident time."""
        with self._lock:
            if run_id in self._bases:
                return self._bases[run_id]
        cutoff = _as_utc(self._incident_time(run_id)).timestamp()
        log = self._git("log", "--first-parent", "--format=%H %ct", "HEAD")
        base = None
        for line in log.splitlines():  # newest first
            sha, _, ct = line.strip().partition(" ")
            if sha and ct.isdigit() and int(ct) <= cutoff:
                base = sha
                break
        if base is None:
            raise RuntimeError("no commit exists at or before the incident timestamp")
        with self._lock:
            self._bases[run_id] = base
        return base

    def path_scope(self, run_id: str | None = None) -> PathScope:
        """Component map from the run's base commit (or HEAD when no run is given)."""
        key = run_id or ""
        with self._lock:
            if key in self._scopes:
                return self._scopes[key]
        rev = self.base_commit(run_id) if run_id else "HEAD"
        try:
            doc = yaml.safe_load(self._git("show", f"{rev}:{COMPONENTS_FILE}"))
        except (RuntimeError, yaml.YAMLError) as exc:
            raise PathScopeError(f"cannot read {COMPONENTS_FILE} at the base commit") from exc
        scope = PathScope.from_mapping(doc)
        with self._lock:
            self._scopes[key] = scope
        return scope

    def source_root(self, run_id: str) -> Path:
        """Read-only worktree of the base commit for ``read_source_file``."""
        FixVerifier._check_run_id(run_id)
        target = (self.runs_dir / run_id / "source").resolve()
        if (target / ".git").exists():
            return target
        base = self.base_commit(run_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        self._git("worktree", "add", "--detach", str(target), base)
        return target

    def _verifier_for(self, run_id: str) -> FixVerifier:
        return FixVerifier(self.repo(), self.path_scope(run_id), runs_dir=self.runs_dir,
                           audit=self._audit, runner=self._runner, settings=self.settings)

    # ------------------------------------------------------------------ FixToolsProvider

    def check_scope(self, patch: str, affected_components: list[str]) -> list[str]:
        try:
            result = self.path_scope().check(patch, affected_components)
        except PatchError as exc:
            return [f"<invalid patch: {exc}>"]
        if result.allowed:
            return []
        if result.violations:
            return list(result.violations)
        if result.unknown_components:
            return [f"<unknown component: {c}>" for c in result.unknown_components]
        return ["<patch touches no files>"]

    def verify(self, run_id: str, patch: str, rca: Mapping[str, Any]) -> DraftFix:
        affected = [c for c in rca.get("affected_components") or [] if isinstance(c, str)]
        with self._lock:
            attempt = self._attempts.get(run_id, 0)
            self._attempts[run_id] = attempt + 1
        if attempt > self.settings.max_revisions:  # Req 9.4: limit reached
            note = CommandResult(command="(not run)", exit_code=None,
                                 stderr=f"revision limit reached ({self.settings.max_revisions})")
            return DraftFix(run_id=run_id, patch=patch, test_files=[], changed_files=[],
                            build=note, repro_without_fix=note, tests_with_fix=note,
                            verification="unverified", revisions=attempt)
        result = self._verifier_for(run_id).verify(
            run_id, self.base_commit(run_id), patch, affected, attempt=attempt)
        fix = result.draft_fix
        if not result.verified and result.failure:
            reason = f"{result.failure}\n{result.failing_output}".strip()
            updates = {}
            for name in ("repro_without_fix", "build", "tests_with_fix"):
                r: CommandResult = getattr(fix, name)
                if r.command == "(not run)":
                    updates[name] = r.model_copy(update={"stderr": reason})
            fix = fix.model_copy(update=updates)
        return fix


def build_fix_provider(service: Any) -> RepoFixProvider | None:
    """Factory discovered lazily by :class:`~incident_to_fix.mcp_server.I2fToolService`.

    Returns ``None`` (``fix_tools_unavailable``) when the source-control adapter keeps
    no local clone to build worktrees from.
    """
    sc = service.adapters.source_control
    clone = getattr(sc, "_ensure_repo", None) or getattr(sc, "repo_path", None)
    if clone is None:
        return None
    repo = clone if callable(clone) else (lambda: Path(clone))

    def incident_time(run_id: str) -> datetime:
        return service.controller.get_run(run_id).incident.timestamp

    return RepoFixProvider(repo, incident_time, runs_dir=service.runs_dir, audit=service.audit,
                           max_revisions=service.config.fix.max_revisions)
