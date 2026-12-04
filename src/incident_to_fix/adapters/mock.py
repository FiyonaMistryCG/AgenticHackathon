"""Mock adapters over the local Synthetic_Dataset (Req 14.2, 14.3).

All four mocks work offline, with no credentials and no network access:

* :class:`MockTelemetryAdapter` reads ``dataset/incidents/*/logs.jsonl`` and
  ``traces.jsonl``.
* :class:`MockDeadLetterAdapter` reads ``dataset/incidents/*/dlq.jsonl``. It opens the
  file read-only and never writes, moves, or deletes anything, so the "queue" is left
  unchanged by every inspection (Req 4.5).
* :class:`MockSourceControlAdapter` clones ``dataset/repo.bundle`` into a local working
  directory and reads commits and diffs with ``git``.
* :class:`MockPullRequestAdapter` writes ``runs/<run_id>/pr/{description.md, fix.patch,
  branch.txt}``. Every PR it "opens" is a draft (Req 9.7).

Every dataset read goes through :class:`MockDatasetFS`, which denies any path under
``dataset/ground_truth/`` (and any path escaping the dataset root), so ground-truth root
causes, reference fixes, and hidden acceptance tests are never reachable via adapters.

Factories follow the registry contract ``cls(config, **options)``. Recognised options:

* ``dataset_root`` - overrides ``config.dataset.root``.
* ``incident`` - restricts telemetry/DLQ reads to ``incidents/<incident>/``.
* ``runs_root`` - root for PR artefacts (default ``./runs``).
* ``work_dir`` - where the source-control mock clones ``repo.bundle`` (default: a fresh
  temporary directory).

Unknown options are ignored because the registry passes the same options to all four
adapters.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from incident_to_fix.adapters.base import AdapterError, DraftPrRequest, PrRef
from incident_to_fix.config import I2fConfig
from incident_to_fix.models import Commit, DlqMessage, InvestigationScope, LogEntry, Span

__all__ = [
    "GROUND_TRUTH_DIR",
    "DatasetAccessDenied",
    "MockDatasetFS",
    "MockDeadLetterAdapter",
    "MockPullRequestAdapter",
    "MockSourceControlAdapter",
    "MockTelemetryAdapter",
]

GROUND_TRUTH_DIR = "ground_truth"
INCIDENTS_DIR = "incidents"
REPO_BUNDLE = "repo.bundle"
COMPONENTS_FILE = "components.yaml"

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")
_COMMIT_ID = re.compile(r"^[0-9a-fA-F]{4,64}$")


# --------------------------------------------------------------------------- helpers


def _as_utc(value: datetime) -> datetime:
    """Treat naive timestamps as UTC so window comparisons never raise."""
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _in_window(ts: datetime, scope: InvestigationScope) -> bool:
    return _as_utc(scope.window_start) <= _as_utc(ts) <= _as_utc(scope.window_end)


def _norm(path: Path) -> str:
    return os.path.normcase(str(path))


def _is_within(child: Path, parent: Path) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def _dataset_root(config: I2fConfig, options: dict[str, Any]) -> Path:
    return Path(options.get("dataset_root") or config.dataset.root)


# --------------------------------------------------------------------------- dataset FS


class DatasetAccessDenied(PermissionError):
    """A dataset path is outside the adapter-visible part of the Synthetic_Dataset."""


class MockDatasetFS:
    """Read-only view of the Synthetic_Dataset that hides ``ground_truth/``.

    Paths are resolved (following symlinks) before the checks, so neither ``..``
    segments nor links can reach the ground-truth directory or leave the dataset root.
    """

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        self._denied = (self.root / GROUND_TRUTH_DIR).resolve()

    def resolve(self, relative: str | Path) -> Path:
        rel = Path(relative)
        if rel.is_absolute():
            raise DatasetAccessDenied(f"absolute dataset paths are not allowed: {relative}")
        full = (self.root / rel).resolve()
        if not _is_within(full, self.root):
            raise DatasetAccessDenied(f"path escapes the dataset root: {relative}")
        if _is_within(full, self._denied):
            raise DatasetAccessDenied(f"access to {GROUND_TRUTH_DIR}/ is denied: {relative}")
        return full

    def exists(self, relative: str | Path) -> bool:
        return self.resolve(relative).exists()

    def read_text(self, relative: str | Path) -> str:
        return self.resolve(relative).read_text(encoding="utf-8")

    def incident_dirs(self, incident: str | None = None) -> list[str]:
        """Relative paths of incident folders, sorted; optionally just one incident."""
        base = self.resolve(INCIDENTS_DIR)
        if not base.is_dir():
            return []
        if incident is not None:
            if not _SAFE_ID.match(incident):
                raise DatasetAccessDenied(f"invalid incident identifier: {incident!r}")
            rel = f"{INCIDENTS_DIR}/{incident}"
            return [rel] if self.resolve(rel).is_dir() else []
        out = []
        for child in sorted(base.iterdir(), key=lambda p: p.name):
            rel = f"{INCIDENTS_DIR}/{child.name}"
            try:
                if self.resolve(rel).is_dir():
                    out.append(rel)
            except DatasetAccessDenied:
                continue  # e.g. a link pointing into ground_truth/
        return out

    def iter_jsonl(self, relative: str | Path) -> Iterator[tuple[int, dict[str, Any]]]:
        """Yield ``(line_number, record)`` from a JSON Lines file; missing file = empty."""
        path = self.resolve(relative)
        if not path.is_file():
            return
        with path.open("r", encoding="utf-8") as fh:  # read-only by construction
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError(f"{relative}:{lineno}: expected a JSON object")
                yield lineno, record


class _DatasetAdapter:
    """Shared plumbing: dataset FS, optional incident filter, error normalisation."""

    name = "mock"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self.fs = MockDatasetFS(_dataset_root(config, options))
        self.incident: str | None = options.get("incident")

    def _check_root(self) -> None:
        if not self.fs.root.is_dir():
            raise AdapterError(self.name, f"dataset root not found: {self.fs.root}")

    def _load(self, filename: str, model: type[BaseModel]) -> list[Any]:
        self._check_root()
        items: list[Any] = []
        try:
            for rel_dir in self.fs.incident_dirs(self.incident):
                rel = f"{rel_dir}/{filename}"
                for lineno, record in self.fs.iter_jsonl(rel):
                    try:
                        items.append(model.model_validate(record))
                    except ValidationError as exc:
                        fields = sorted({".".join(map(str, e["loc"])) for e in exc.errors()})
                        raise AdapterError(
                            self.name, f"{rel}:{lineno}: invalid record (fields: {', '.join(fields)})"
                        ) from None
        except AdapterError:
            raise
        except DatasetAccessDenied:
            raise
        except (OSError, ValueError) as exc:  # JSONDecodeError is a ValueError
            raise AdapterError.from_exception(self.name, exc) from None
        return items


# --------------------------------------------------------------------------- telemetry


class MockTelemetryAdapter(_DatasetAdapter):
    """Logs and spans from ``incidents/*/{logs,traces}.jsonl`` (Req 3.1, 14.2)."""

    name = "mock-telemetry"

    def query_logs(self, scope: InvestigationScope) -> list[LogEntry]:
        services = set(scope.services)
        logs = [
            e
            for e in self._load("logs.jsonl", LogEntry)
            if _in_window(e.ts, scope) and (not services or e.service in services)
        ]
        return sorted(logs, key=lambda e: (_as_utc(e.ts), e.id))

    def query_traces(self, scope: InvestigationScope) -> list[Span]:
        """Return every span of each trace that touches a scoped service in the window.

        Whole traces are returned (not just matching spans) so the first failing span
        and parent links can be analysed even when it sits in a downstream service.
        """
        services = set(scope.services)
        spans: list[Span] = self._load("traces.jsonl", Span)
        in_scope = {
            s.trace_id
            for s in spans
            if (not services or s.service in services)
            and _as_utc(s.start) <= _as_utc(scope.window_end)
            and _as_utc(s.end) >= _as_utc(scope.window_start)
        }
        selected = [s for s in spans if s.trace_id in in_scope]
        return sorted(selected, key=lambda s: (s.trace_id, _as_utc(s.start), s.span_id))


# --------------------------------------------------------------------------- dead letters


class MockDeadLetterAdapter(_DatasetAdapter):
    """Peek-only dead-letter access over ``incidents/*/dlq.jsonl`` (Req 4.1, 4.5).

    There is no receive, complete, abandon, or delete operation. The source file is
    opened for reading only, and returned messages are immutable models.
    """

    name = "mock-dead-letter"

    @staticmethod
    def _entity_matches(entity: str, queues: list[str]) -> bool:
        if not queues:
            return True
        base = entity.removesuffix("/$DeadLetterQueue").casefold()
        for q in queues:
            q = q.removesuffix("/$DeadLetterQueue").casefold()
            if base == q or base.startswith(q + "/"):
                return True
        return False

    def peek_dead_letters(self, scope: InvestigationScope) -> list[DlqMessage]:
        msgs = [
            m
            for m in self._load("dlq.jsonl", DlqMessage)
            if _in_window(m.enqueued_at, scope) and self._entity_matches(m.entity, scope.queues)
        ]
        return sorted(msgs, key=lambda m: (_as_utc(m.enqueued_at), m.message_id))


# --------------------------------------------------------------------------- source control

_HUNK_CONTEXT = re.compile(r"^@@ [^@]* @@\s?(.*)$")
_TYPE_DECL = re.compile(r"\b(?:class|record|struct|interface|enum)\s+([A-Za-z_]\w*)")
_METHOD_DECL = re.compile(
    r"\b(?:public|private|protected|internal|static|async|override|virtual|sealed)\b"
    r"[^=;(){}]*?\b([A-Za-z_]\w*)\s*\("
)
_CONTROL_WORDS = frozenset({"if", "for", "foreach", "while", "switch", "catch", "using", "lock", "return", "new"})


def _symbols_from_diff(diff_text: str) -> list[str]:
    """Extract declared type/method names from hunk headers and changed lines."""
    found: dict[str, None] = {}
    for line in diff_text.splitlines():
        if line.startswith("@@"):
            m = _HUNK_CONTEXT.match(line)
            candidates = [m.group(1)] if m and m.group(1) else []
        elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            candidates = [line[1:]]
        else:
            continue
        for text in candidates:
            for rx in (_TYPE_DECL, _METHOD_DECL):
                for sym in rx.findall(text):
                    if sym not in _CONTROL_WORDS:
                        found.setdefault(sym, None)
    return list(found)


class MockSourceControlAdapter:
    """Commit history and diffs from a local clone of ``dataset/repo.bundle``.

    ``services`` filter: if the repository has a ``components.yaml`` mapping every
    requested service to directories (``Name: dir`` or ``Name: [dirs]`` or
    ``Name: {paths: [dirs]}``, optionally under a top-level ``components:`` key), only
    commits touching those directories are returned. Otherwise the whole repository is
    treated as the scoped services' code and ranking (task 6.9) does the narrowing.
    """

    name = "mock-source-control"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self.fs = MockDatasetFS(_dataset_root(config, options))
        self._work_dir_opt: str | None = options.get("work_dir")
        self._repo: Path | None = None

    # -- git plumbing

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        try:
            proc = subprocess.run(
                ["git", "-c", "core.quotepath=off", *args],
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except FileNotFoundError:
            raise AdapterError(self.name, "git executable not found") from None
        except subprocess.TimeoutExpired:
            raise AdapterError(self.name, f"git {args[0]} timed out") from None
        if proc.returncode != 0:
            detail = proc.stderr.strip().splitlines()[-1:] or ["no output"]
            raise AdapterError(self.name, f"git {args[0]} failed: {detail[0]}")
        return proc.stdout

    def _ensure_repo(self) -> Path:
        if self._repo is not None:
            return self._repo
        bundle = self.fs.resolve(REPO_BUNDLE)
        if not bundle.is_file():
            raise AdapterError(self.name, f"repository bundle not found: {bundle}")
        if self._work_dir_opt:
            target = Path(self._work_dir_opt).resolve()
            if target.exists() and (target / ".git").exists():
                self._repo = target
                return target
            if target.exists() and any(target.iterdir()):
                raise AdapterError(self.name, f"work_dir is not empty: {target}")
        else:
            target = Path(tempfile.mkdtemp(prefix="i2f-mock-repo-")) / "repo"
        self._git("clone", "--quiet", "--no-hardlinks", str(bundle), str(target))
        self._repo = target
        return target

    def close(self) -> None:
        """Remove a temporary clone (no-op for a caller-provided ``work_dir``)."""
        if self._repo is not None and not self._work_dir_opt:
            shutil.rmtree(self._repo.parent, ignore_errors=True)
        self._repo = None

    # -- service -> directory mapping

    def _service_dirs(self, repo: Path, services: list[str]) -> list[str] | None:
        path = repo / COMPONENTS_FILE
        if not services or not path.is_file():
            return None
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return None
        if isinstance(doc, dict) and isinstance(doc.get("components"), dict):
            doc = doc["components"]
        if not isinstance(doc, dict):
            return None
        dirs: list[str] = []
        for svc in services:
            entry = doc.get(svc)
            if isinstance(entry, dict):
                entry = entry.get("paths")
            if isinstance(entry, str):
                entry = [entry]
            if not isinstance(entry, list) or not entry:
                return None  # unmapped service: do not filter at all
            dirs.extend(str(d).replace("\\", "/").strip("/") for d in entry)
        return dirs

    # -- public API

    _RECORD_SEP = "\x1e"

    def _all_commits(self, repo: Path) -> list[Commit]:
        """Every commit with files and symbols, from a single ``git log -p`` (cached).

        One git invocation instead of two per commit keeps listing fast on machines
        where process start-up is slow. The clone never changes, so the result is
        cached for the adapter's lifetime.
        """
        cached = getattr(self, "_commit_cache", None)
        if cached is not None:
            return cached
        out = self._git(
            "log", "--all", "--no-color", "--no-ext-diff", "--no-renames", "-p", "-U0",
            f"--format={self._RECORD_SEP}%H%x1f%an%x1f%cI%x1f%s", cwd=repo,
        )
        commits: list[Commit] = []
        for record in out.split(self._RECORD_SEP):
            if not record.strip():
                continue
            header, _, patch = record.partition("\n")
            sha, author, ts_raw, subject = (header.split("\x1f") + ["", "", "", ""])[:4]
            if not sha:
                continue
            files: set[str] = set()
            for line in patch.splitlines():
                if line.startswith("diff --git "):
                    m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
                    if m:
                        files.update({m.group(1), m.group(2)})
            commits.append(Commit(
                commit_id=sha,
                author_alias=author,
                timestamp=_as_utc(datetime.fromisoformat(ts_raw)),
                message=subject,
                changed_files=sorted(files),
                changed_symbols=_symbols_from_diff(patch),
            ))
        self._commit_cache = commits
        return commits

    def list_commits(self, services: list[str], since: datetime, until: datetime) -> list[Commit]:
        repo = self._ensure_repo()
        lo, hi = _as_utc(since), _as_utc(until)
        dirs = self._service_dirs(repo, services)
        commits: list[Commit] = []
        for c in self._all_commits(repo):
            if not (lo <= c.timestamp <= hi):
                continue
            if dirs is not None and not any(
                f == d or f.startswith(d + "/") for f in c.changed_files for d in dirs
            ):
                continue
            commits.append(c)
        return sorted(commits, key=lambda c: (c.timestamp, c.commit_id), reverse=True)

    def diff(self, commit_id: str, paths: list[str] | None = None) -> str:
        if not _COMMIT_ID.match(commit_id or ""):
            raise AdapterError(self.name, f"invalid commit identifier: {commit_id!r}")
        safe_paths: list[str] = []
        for p in paths or []:
            norm = str(p).replace("\\", "/")
            if not norm or norm.startswith(("-", "/")) or ".." in norm.split("/"):
                raise AdapterError(self.name, f"invalid path filter: {p!r}")
            safe_paths.append(norm)
        repo = self._ensure_repo()
        return self._git(
            "show", "--no-color", "--no-ext-diff", "--format=", commit_id, "--", *safe_paths, cwd=repo
        )


# --------------------------------------------------------------------------- pull requests


class MockPullRequestAdapter:
    """Writes PR artefacts to ``runs/<run_id>/pr/`` instead of a real PR host.

    * ``create_branch`` writes ``fix.patch`` and ``branch.txt`` and returns
      ``i2f/<run_id>``. A branch is created once per run (always a *new* branch).
    * ``open_draft_pr`` writes ``description.md`` and returns a draft :class:`PrRef`.

    Write gating (``ExternalWriteGuard``) is applied by the run controller (task 8.11).
    """

    name = "mock-pull-request"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self.runs_root = Path(options.get("runs_root") or "runs")

    def _pr_dir(self, run_id: str) -> Path:
        if not _SAFE_ID.match(run_id or ""):
            raise AdapterError(self.name, f"invalid run identifier: {run_id!r}")
        return self.runs_root / run_id / "pr"

    def create_branch(self, run_id: str, base: str, patch: str) -> str:
        pr_dir = self._pr_dir(run_id)
        branch = f"i2f/{run_id}"
        branch_file = pr_dir / "branch.txt"
        if branch_file.exists():
            raise AdapterError(self.name, f"branch already exists for run {run_id}")
        try:
            pr_dir.mkdir(parents=True, exist_ok=True)
            (pr_dir / "fix.patch").write_text(patch, encoding="utf-8", newline="\n")
            branch_file.write_text(f"{branch}\nbase: {base}\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            raise AdapterError.from_exception(self.name, exc) from None
        return branch

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef:
        pr_dir = self._pr_dir(request.run_id)
        branch_file = pr_dir / "branch.txt"
        if not branch_file.is_file():
            raise AdapterError(self.name, f"no branch created for run {request.run_id}")
        created = branch_file.read_text(encoding="utf-8").splitlines()[0].strip()
        if created != request.branch:
            raise AdapterError(self.name, f"branch {request.branch!r} was not created for this run")
        desc = pr_dir / "description.md"
        try:
            desc.write_text(
                f"# {request.title}\n\n"
                f"<!-- draft: true | base: {request.base} | branch: {request.branch} -->\n\n"
                f"{request.description}\n",
                encoding="utf-8",
                newline="\n",
            )
        except OSError as exc:
            raise AdapterError.from_exception(self.name, exc) from None
        return PrRef(
            id=f"mock-pr-{request.run_id}",
            url=desc.resolve().as_uri(),
            branch=request.branch,
            draft=True,
        )
