"""Deterministic git history for the Synthetic_Dataset (Req 13.3, 13.6).

The SampleShop working tree (``sample-app/``) is copied into a scratch directory and
committed as the repository root, then the planned commits are applied in order:
noise commits, each incident's culprit commit (``culprit.patch``) and its reference
fix commit (``reference.patch``), matching the ``linear`` history mode in
``dataset/ground_truth/manifest.json``. The result is written as ``repo.bundle``.

Commit SHAs are reproducible because every input to the hash is fixed:

* git runs with an isolated configuration (no system/global config, no hooks, no
  signing) plus ``core.autocrlf=false``; ``sample-app/.gitattributes`` forces LF;
* author and committer identity and dates come from the plan (UTC, ``+0000``);
* patches are normalised to LF and applied with ``git apply --index``;
* the bundle is packed single-threaded so the pack bytes are stable too.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

__all__ = ["GitError", "PlannedCommit", "build_repository", "noise_edit"]

#: Working-tree entries never copied into the repository (build output, local state).
_IGNORED = ("bin", "obj", "TestResults", "telemetry", ".vs", ".git", "*.user")

_GIT_CONFIG = (
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.filemode=false",
    "core.quotepath=off",
    "core.hooksPath=.i2f-no-hooks",
    "commit.gpgsign=false",
    "tag.gpgsign=false",
    "init.defaultBranch=main",
    "i18n.commitEncoding=UTF-8",
    "pack.threads=1",
    "gc.auto=0",
)


class GitError(RuntimeError):
    """A git command failed while building the dataset repository."""


@dataclass(frozen=True)
class PlannedCommit:
    """One commit of the synthetic history."""

    key: str  # e.g. "baseline", "INC-001/culprit", "INC-001/noise-1"
    subject: str
    author: str
    when: datetime
    patch: str | None = None  # unified diff applied with git apply
    edit_files: tuple[str, ...] = field(default_factory=tuple)  # noise edits

    def email(self) -> str:
        return f"{self.author}@example.com"


def _git_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    empty = home / "gitconfig"
    empty.write_text("", encoding="utf-8")
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(empty),
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
        "TZ": "UTC",
    })
    return env


class _Git:
    def __init__(self, repo: Path, env: dict[str, str]) -> None:
        self.repo, self.env = repo, env

    def __call__(self, *args: str, stdin: bytes | None = None,
                 extra_env: dict[str, str] | None = None) -> str:
        cmd = ["git"]
        for item in _GIT_CONFIG:
            cmd += ["-c", item]
        cmd += list(args)
        try:
            proc = subprocess.run(
                cmd, cwd=self.repo, env={**self.env, **(extra_env or {})}, input=stdin,
                capture_output=True, timeout=300, check=False,
            )
        except FileNotFoundError:
            raise GitError("git executable not found on PATH") from None
        except subprocess.TimeoutExpired:
            raise GitError(f"git {args[0]} timed out") from None
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise GitError(f"git {' '.join(args[:2])} failed: {err}")
        return proc.stdout.decode("utf-8", "replace")


def _git_date(when: datetime) -> str:
    if when.tzinfo is None:
        raise ValueError("commit dates must be timezone-aware")
    return f"{int(when.astimezone(UTC).timestamp())} +0000"


def _lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


# --------------------------------------------------------------------------- noise edits

_LOGLEVEL_RE = re.compile(r'^(?P<indent>[ \t]*)"LogLevel"\s*:\s*\{\s*$', re.MULTILINE)


def noise_edit(path: str, text: str, subject: str) -> str:
    """Apply a behaviour-neutral edit for a noise commit.

    * C# and other text files: append a single comment line at the end (line numbers
      cited in stack frames stay valid, and no hunk of a seeded patch touches EOF).
    * JSON settings: add one ``Logging:LogLevel`` category, inserted textually so the
      rest of the file keeps its formatting.
    """
    text = _lf(text)
    if path.endswith(".json"):
        m = _LOGLEVEL_RE.search(text)
        if m is None:
            raise ValueError(f"noise edit: no Logging:LogLevel section in {path}")
        category = ("System.Net.Http.HttpClient"
                    if '"System.Net.Http.HttpClient"' not in text else "SampleShop.FulfilmentWorker")
        level = "Warning" if category.startswith("System.") else "Information"
        line = f'{m.group("indent")}  "{category}": "{level}",\n'
        return text[: m.end() + 1] + line + text[m.end() + 1:]
    comment = "//" if path.endswith((".cs", ".ts", ".js")) else "#"
    if not text.endswith("\n"):
        text += "\n"
    return text + f"{comment} {subject}\n"


# --------------------------------------------------------------------------- build


def _copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*_IGNORED))


def _commit(git: _Git, c: PlannedCommit) -> str:
    date = _git_date(c.when)
    env = {
        "GIT_AUTHOR_NAME": c.author, "GIT_AUTHOR_EMAIL": c.email(), "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_NAME": c.author, "GIT_COMMITTER_EMAIL": c.email(), "GIT_COMMITTER_DATE": date,
    }
    git("commit", "--quiet", "--no-verify", "--allow-empty-message", "-m", c.subject, extra_env=env)
    return git("rev-parse", "HEAD").strip()


def build_repository(sample_app: Path, plan: Iterable[PlannedCommit], bundle_path: Path) -> dict[str, str]:
    """Build the history described by ``plan`` and write ``bundle_path``.

    The first planned commit imports the working tree of ``sample_app``. Returns a map
    from planned-commit key to commit SHA.
    """
    plan = list(plan)
    if not plan:
        raise ValueError("empty commit plan")
    times = [c.when for c in plan]
    if any(b <= a for a, b in zip(times, times[1:])):
        raise ValueError("planned commit times must be strictly increasing")

    scratch = Path(tempfile.mkdtemp(prefix="i2f-dataset-repo-"))
    try:
        repo = scratch / "repo"
        _copy_tree(sample_app, repo)
        git = _Git(repo, _git_env(scratch))
        git("init", "--quiet", "--initial-branch=main")

        shas: dict[str, str] = {}
        first, rest = plan[0], plan[1:]
        git("add", "--all")
        shas[first.key] = _commit(git, first)
        # Re-checkout so the working tree carries the normalised (LF) content.
        for rel in git("ls-files", "-z").split("\0"):
            if rel:
                (repo / rel).unlink()
        git("checkout", "--quiet", "--", ".")

        for c in rest:
            if c.patch is not None:
                git("apply", "--index", "--whitespace=nowarn", "-", stdin=_lf(c.patch).encode("utf-8"))
            for rel in c.edit_files:
                target = repo / rel
                if not target.is_file():
                    raise GitError(f"noise commit {c.key}: file not in repository: {rel}")
                new = noise_edit(rel, target.read_text(encoding="utf-8"), c.subject)
                target.write_text(new, encoding="utf-8", newline="\n")
                git("add", "--", rel)
            if c.patch is None and not c.edit_files:
                raise ValueError(f"planned commit {c.key} changes nothing")
            shas[c.key] = _commit(git, c)

        git("fsck", "--no-progress", "--strict")
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_bundle = scratch / "repo.bundle"
        # Include HEAD so `git clone repo.bundle` checks out main.
        git("bundle", "create", "--quiet", str(tmp_bundle), "HEAD", "main")
        shutil.copyfile(tmp_bundle, bundle_path)
        return shas
    finally:
        _rmtree(scratch)


def _rmtree(path: Path) -> None:
    """Remove a scratch tree, clearing the read-only bit git sets on object files."""
    def _retry(func, p, *_):  # noqa: ANN001
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_retry)
    else:  # pragma: no cover - Python 3.11
        shutil.rmtree(path, onerror=_retry)
