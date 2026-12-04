"""GitHub source-control and pull-request adapters over the REST API (Req 9.7, 14.4-14.7).

* :class:`GitHubSourceControlAdapter` lists commits (with changed files and symbols) and
  returns unified diffs.
* :class:`GitHubPullRequestAdapter` creates a *new* branch with the fix applied (git data
  API: blobs/tree/commit/ref) and opens a pull request with ``draft: true``. There is no
  merge or "mark ready for review" method (Req 9.7). The adapter is always wrapped by the
  run controller's ``GuardedPullRequestAdapter`` / ``ExternalWriteGuard``, so writes only
  happen in ``PUBLISHING`` (Req 9.6, 10.2).

Credentials (Req 14.5): the token is read only from the ``GITHUB_TOKEN`` environment
variable, lazily on first use. It is never stored in a plain attribute, never included
in ``repr``, and redacted from every error message. Every HTTP or connection failure is
normalised to :class:`AdapterError` (Req 14.7).

Non-secret settings come from registry options or environment variables:

* ``github_repo`` / ``I2F_GITHUB_REPO`` - ``owner/name`` (required).
* ``github_api_url`` / ``GITHUB_API_URL`` - defaults to ``https://api.github.com``.
* ``service_paths`` - optional ``{service: [dir, ...]}`` used to filter commits by path.
* ``http_transport`` - an ``httpx`` transport (tests use ``httpx.MockTransport``).

This module also hosts the small HTTP/patch helpers shared with the Azure DevOps adapter.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from incident_to_fix.adapters.base import AdapterError, DraftPrRequest, PrRef
from incident_to_fix.adapters.mock import _symbols_from_diff
from incident_to_fix.config import I2fConfig
from incident_to_fix.models import Commit

__all__ = [
    "FilePatch",
    "GitHubPullRequestAdapter",
    "GitHubSourceControlAdapter",
    "PatchError",
    "apply_file_patch",
    "branch_name_for_run",
    "filter_diff_by_paths",
    "parse_unified_diff",
]

GITHUB_TOKEN_ENV = "GITHUB_TOKEN"
DEFAULT_GITHUB_API = "https://api.github.com"
HTTP_TIMEOUT_S = 30.0
MAX_PAGES = 10
PAGE_SIZE = 100

_SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*$")
_SAFE_REF = re.compile(r"^(?!.*\.\.)(?!/)(?!.*//)[A-Za-z0-9][A-Za-z0-9_.\-/]*(?<!/)(?<!\.lock)$")
_COMMIT_ID = re.compile(r"^[0-9a-fA-F]{4,64}$")
_REPO = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")


# =========================================================================== shared helpers


class _Secret:
    """Holds a credential; ``repr``/``str`` never reveal it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__


def _redact(text: str, secret: _Secret | None) -> str:
    if secret is not None and secret.reveal():
        text = text.replace(secret.reveal(), "<redacted>")
    return text


def _env_secret(adapter_name: str, var: str) -> _Secret:
    value = (os.environ.get(var) or "").strip()
    if not value:
        # Name the variable, never a value.
        raise AdapterError(adapter_name, f"environment variable {var} is not set")
    return _Secret(value)


def _setting(options: Mapping[str, Any], option: str, env_var: str, default: str | None = None) -> str | None:
    value = options.get(option)
    if value is None:
        value = os.environ.get(env_var)
    value = str(value).strip() if value is not None else ""
    return value or default


def _iso(ts: datetime) -> str:
    if ts.tzinfo is None or ts.utcoffset() is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def branch_name_for_run(run_id: str, adapter_name: str) -> str:
    """Every fix goes to a new, run-specific branch ``i2f/<run_id>``."""
    if not _SAFE_RUN_ID.match(run_id or ""):
        raise AdapterError(adapter_name, f"invalid run identifier: {run_id!r}")
    return f"i2f/{run_id}"


def _check_ref(name: str, adapter_name: str, what: str = "branch") -> str:
    if not name or not _SAFE_REF.match(name):
        raise AdapterError(adapter_name, f"invalid {what} name: {name!r}")
    return name


def _check_commit_id(commit_id: str, adapter_name: str) -> str:
    if not _COMMIT_ID.match(commit_id or ""):
        raise AdapterError(adapter_name, f"invalid commit identifier: {commit_id!r}")
    return commit_id


def _check_path(path: str, adapter_name: str) -> str:
    norm = str(path).replace("\\", "/").lstrip("/") if path else ""
    if not norm or norm.startswith("-") or ".." in norm.split("/") or re.match(r"^[A-Za-z]:", norm):
        raise AdapterError(adapter_name, f"invalid path: {path!r}")
    return norm


class _HttpApi:
    """Lazy ``httpx`` client with error normalisation and secret redaction."""

    def __init__(
        self,
        adapter_name: str,
        base_url: str,
        make_auth: Callable[[], tuple[dict[str, str], httpx.Auth | None, _Secret]],
        transport: httpx.BaseTransport | None,
        default_headers: Mapping[str, str] | None = None,
        error_message_key: str = "message",
    ) -> None:
        self._adapter = adapter_name
        self._base_url = base_url.rstrip("/")
        self._make_auth = make_auth
        self._transport = transport
        self._default_headers = dict(default_headers or {})
        self._error_key = error_message_key
        self._client: httpx.Client | None = None
        self._secret: _Secret | None = None

    def __repr__(self) -> str:
        return f"_HttpApi(adapter={self._adapter!r}, base_url={self._base_url!r})"

    def _get_client(self) -> httpx.Client:
        if self._client is None:
            headers, auth, secret = self._make_auth()
            self._secret = secret
            self._client = httpx.Client(
                base_url=self._base_url,
                headers={**self._default_headers, **headers},
                auth=auth,
                transport=self._transport,
                timeout=HTTP_TIMEOUT_S,
                follow_redirects=False,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        accept: str | None = None,
        allow_status: Iterable[int] = (),
    ) -> httpx.Response:
        client = self._get_client()
        headers = {"Accept": accept} if accept else None
        try:
            resp = client.request(method, path, params=params, json=json, headers=headers)
        except httpx.HTTPError as exc:
            # Connection/timeout/protocol errors: type + message, redacted.
            reason = _redact(f"{type(exc).__name__}: {exc}", self._secret)
            raise AdapterError(self._adapter, f"{method} {path} failed: {reason}") from None
        if resp.status_code >= 400 and resp.status_code not in set(allow_status):
            raise AdapterError(self._adapter, self._status_reason(method, path, resp))
        return resp

    def _status_reason(self, method: str, path: str, resp: httpx.Response) -> str:
        detail = ""
        try:
            body = resp.json()
            if isinstance(body, Mapping) and body.get(self._error_key):
                detail = str(body[self._error_key])
        except ValueError:
            detail = ""
        detail = _redact(detail, self._secret)[:200]
        reason = f"{method} {path} returned HTTP {resp.status_code}"
        return f"{reason}: {detail}" if detail else reason

    def json(self, method: str, path: str, **kwargs: Any) -> Any:
        resp = self.request(method, path, **kwargs)
        try:
            return resp.json()
        except ValueError:
            raise AdapterError(self._adapter, f"{method} {path} returned a non-JSON response") from None


# --------------------------------------------------------------------------- patches


class PatchError(ValueError):
    """A unified diff could not be parsed or does not apply to the base content."""


@dataclass
class _Hunk:
    old_start: int
    old_len: int
    new_len: int = 0
    lines: list[str] = field(default_factory=list)  # each starts with ' ', '-', '+'


@dataclass
class FilePatch:
    """One file section of a unified diff. ``None`` paths mean ``/dev/null``."""

    old_path: str | None
    new_path: str | None
    hunks: list[_Hunk] = field(default_factory=list)
    no_newline_at_end: bool = False

    @property
    def is_new(self) -> bool:
        return self.old_path is None

    @property
    def is_delete(self) -> bool:
        return self.new_path is None

    @property
    def is_rename(self) -> bool:
        return self.old_path is not None and self.new_path is not None and self.old_path != self.new_path

    @property
    def paths(self) -> list[str]:
        return [p for p in dict.fromkeys([self.old_path, self.new_path]) if p]


_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _strip_prefix(raw: str) -> str | None:
    path = raw.split("\t", 1)[0].strip()
    if path == "/dev/null":
        return None
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path


def parse_unified_diff(patch: str) -> list[FilePatch]:
    """Parse a git-style or plain unified diff into per-file patches."""
    files: list[FilePatch] = []
    current: FilePatch | None = None
    hunk: _Hunk | None = None
    pending_git: tuple[str | None, str | None] | None = None
    git_new = git_delete = False

    def _finish() -> None:
        nonlocal current, hunk
        if current is not None and (current.hunks or current.is_new or current.is_delete or current.is_rename):
            files.append(current)
        current, hunk = None, None

    for line in patch.splitlines():
        if line.startswith("diff --git "):
            _finish()
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            pending_git = (m.group(1), m.group(2)) if m else None
            git_new = git_delete = False
            if pending_git:
                current = FilePatch(pending_git[0], pending_git[1])
            continue
        if line.startswith("new file mode") and current is not None:
            git_new = True
            current.old_path = None
            continue
        if line.startswith("deleted file mode") and current is not None:
            git_delete = True
            current.new_path = None
            continue
        if line.startswith("rename from ") and current is not None:
            current.old_path = line[len("rename from "):].strip()
            continue
        if line.startswith("rename to ") and current is not None:
            current.new_path = line[len("rename to "):].strip()
            continue
        if line.startswith("--- ") and (hunk is None or _hunk_complete(hunk)):
            if current is None or current.hunks:
                _finish()
                current = FilePatch(None, None)
            old = _strip_prefix(line[4:])
            if not git_new:
                current.old_path = old
            continue
        if line.startswith("+++ ") and current is not None and not current.hunks and (hunk is None):
            new = _strip_prefix(line[4:])
            if not git_delete:
                current.new_path = new
            continue
        m = _HUNK_HEADER.match(line)
        if m and current is not None:
            hunk = _Hunk(
                int(m.group(1)),
                int(m.group(2)) if m.group(2) is not None else 1,
                int(m.group(4)) if m.group(4) is not None else 1,
            )
            current.hunks.append(hunk)
            continue
        if hunk is not None and current is not None:
            if line.startswith("\\"):
                # "\ No newline at end of file" after the last new-side line
                if hunk.lines and hunk.lines[-1][:1] in ("+", " "):
                    current.no_newline_at_end = True
                continue
            if _hunk_complete(hunk):
                continue
            if line[:1] in (" ", "-", "+"):
                hunk.lines.append(line)
            elif line == "":
                hunk.lines.append(" ")
    _finish()
    if not files and patch.strip():
        raise PatchError("patch contains no file changes")
    for fp in files:
        if fp.old_path is None and fp.new_path is None:
            raise PatchError("patch has a file section without paths")
    return files


def _hunk_complete(h: _Hunk) -> bool:
    old = sum(1 for ln in h.lines if ln[:1] in (" ", "-"))
    new = sum(1 for ln in h.lines if ln[:1] in (" ", "+"))
    return old >= h.old_len and new >= h.new_len


def apply_file_patch(original: str | None, fp: FilePatch) -> str | None:
    """Apply one file patch to ``original`` text; returns ``None`` for deletions."""
    if fp.is_delete:
        return None
    text = original or ""
    newline = "\r\n" if "\r\n" in text else "\n"
    had_trailing = text.endswith(("\n", "\r\n")) or not text
    lines = text.splitlines()
    offset = 0
    for h in fp.hunks:
        old = [ln[1:] for ln in h.lines if ln[:1] in (" ", "-")]
        new = [ln[1:] for ln in h.lines if ln[:1] in (" ", "+")]
        expected = max(h.old_start - 1, 0) + offset if h.old_len else h.old_start + offset
        pos = _locate(lines, old, expected)
        if pos is None:
            raise PatchError(f"hunk at line {h.old_start} does not apply to {fp.old_path or fp.new_path}")
        lines[pos:pos + len(old)] = new
        offset += len(new) - len(old)
    result = newline.join(lines)
    if lines and (had_trailing and not fp.no_newline_at_end):
        result += newline
    return result


def _locate(lines: list[str], old: list[str], expected: int) -> int | None:
    if not old:
        return min(max(expected, 0), len(lines))
    n = len(old)
    for delta in range(0, len(lines) + 1):
        for pos in (expected - delta, expected + delta) if delta else (expected,):
            if 0 <= pos <= len(lines) - n and lines[pos:pos + n] == old:
                return pos
    return None


def filter_diff_by_paths(diff_text: str, paths: list[str] | None) -> str:
    """Keep only ``diff --git`` sections touching one of ``paths`` (files or dirs)."""
    if not paths:
        return diff_text
    wanted = [p.replace("\\", "/").strip("/") for p in paths]

    def _match(path: str) -> bool:
        return any(path == w or path.startswith(w + "/") for w in wanted)

    out: list[str] = []
    keep = False
    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.+?) b/(.+?)\s*$", line)
            keep = bool(m) and (_match(m.group(1)) or _match(m.group(2)))
        if keep:
            out.append(line)
    return "".join(out)


def _service_path_filters(options: Mapping[str, Any], services: list[str]) -> list[str] | None:
    """Directories for ``services`` from the ``service_paths`` option, else ``None``."""
    mapping = options.get("service_paths")
    if not services or not isinstance(mapping, Mapping):
        return None
    dirs: list[str] = []
    for svc in services:
        entry = mapping.get(svc)
        if isinstance(entry, str):
            entry = [entry]
        if not entry:
            return None  # an unmapped service: do not filter
        dirs.extend(str(d).replace("\\", "/").strip("/") for d in entry)
    return dirs


# =========================================================================== GitHub


class _GitHubBase:
    name = "github"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self._options = dict(options)
        self._repo = _setting(options, "github_repo", "I2F_GITHUB_REPO")
        api_url = _setting(options, "github_api_url", "GITHUB_API_URL", DEFAULT_GITHUB_API)
        self._api = _HttpApi(
            self.name,
            api_url or DEFAULT_GITHUB_API,
            self._auth,
            options.get("http_transport"),
            default_headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "incident-to-fix",
            },
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r}, repo={self._repo!r})"

    def _auth(self) -> tuple[dict[str, str], None, _Secret]:
        secret = _env_secret(self.name, GITHUB_TOKEN_ENV)
        return {"Authorization": f"Bearer {secret.reveal()}"}, None, secret

    def _repo_path(self) -> str:
        if not self._repo or not _REPO.match(self._repo):
            raise AdapterError(self.name, "GitHub repository not configured (set I2F_GITHUB_REPO to owner/name)")
        return f"/repos/{self._repo}"

    def close(self) -> None:
        self._api.close()


class GitHubSourceControlAdapter(_GitHubBase):
    """Commits and diffs from the GitHub REST API (read-only)."""

    name = "github-source-control"

    def _commit_pages(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            batch = self._api.json(
                "GET", f"{self._repo_path()}/commits", params={**params, "per_page": PAGE_SIZE, "page": page}
            )
            if not isinstance(batch, list):
                raise AdapterError(self.name, "unexpected commits response shape")
            out.extend(b for b in batch if isinstance(b, Mapping))
            if len(batch) < PAGE_SIZE:
                break
        return out

    def list_commits(self, services: list[str], since: datetime, until: datetime) -> list[Commit]:
        base = {"since": _iso(since), "until": _iso(until)}
        dirs = _service_path_filters(self._options, services)
        listed: dict[str, Mapping[str, Any]] = {}
        for path in dirs or [None]:
            params = dict(base, path=path) if path else base
            for item in self._commit_pages(params):
                sha = str(item.get("sha") or "")
                if sha:
                    listed.setdefault(sha, item)
        commits = [self._load_commit(sha, item) for sha, item in listed.items()]
        return sorted(commits, key=lambda c: (c.timestamp, c.commit_id), reverse=True)

    def _load_commit(self, sha: str, summary: Mapping[str, Any]) -> Commit:
        _check_commit_id(sha, self.name)
        detail = self._api.json("GET", f"{self._repo_path()}/commits/{sha}")
        meta = detail.get("commit") or summary.get("commit") or {}
        author = detail.get("author") or {}
        alias = (author.get("login") if isinstance(author, Mapping) else None) or (meta.get("author") or {}).get("name") or ""
        when = (meta.get("committer") or {}).get("date") or (meta.get("author") or {}).get("date")
        if not when:
            raise AdapterError(self.name, f"commit {sha} has no timestamp")
        files: set[str] = set()
        patch_text: list[str] = []
        for f in detail.get("files") or []:
            for key in ("filename", "previous_filename"):
                if f.get(key):
                    files.add(str(f[key]))
            if f.get("patch"):
                patch_text.append(str(f["patch"]))
        message = str(meta.get("message") or "").splitlines()
        return Commit(
            commit_id=sha,
            author_alias=str(alias),
            timestamp=_parse_ts(str(when)),
            message=message[0] if message else "",
            changed_files=sorted(files),
            changed_symbols=_symbols_from_diff("\n".join(patch_text)),
        )

    def diff(self, commit_id: str, paths: list[str] | None = None) -> str:
        sha = _check_commit_id(commit_id, self.name)
        safe = [_check_path(p, self.name) for p in paths or []]
        resp = self._api.request("GET", f"{self._repo_path()}/commits/{sha}", accept="application/vnd.github.diff")
        return filter_diff_by_paths(resp.text, safe)


class GitHubPullRequestAdapter(_GitHubBase):
    """New branch + draft pull request via the GitHub REST API.

    Only ``create_branch`` and ``open_draft_pr`` exist; there is no merge, update or
    "ready for review" operation (Req 9.7). Calls are gated by ``ExternalWriteGuard``.
    """

    name = "github-pull-request"

    def _file_content(self, path: str, ref: str) -> str:
        resp = self._api.request(
            "GET",
            f"{self._repo_path()}/contents/{quote(path)}",
            params={"ref": ref},
            accept="application/vnd.github.raw+json",
        )
        return resp.text

    def create_branch(self, run_id: str, base: str, patch: str) -> str:
        branch = branch_name_for_run(run_id, self.name)
        _check_ref(base, self.name, "base branch")
        try:
            file_patches = parse_unified_diff(patch)
        except PatchError as exc:
            raise AdapterError(self.name, f"invalid patch: {exc}") from None
        if not file_patches:
            raise AdapterError(self.name, "patch is empty")
        repo = self._repo_path()

        existing = self._api.request("GET", f"{repo}/git/ref/heads/{branch}", allow_status=(404,))
        if existing.status_code != 404:
            raise AdapterError(self.name, f"branch {branch} already exists")
        ref = self._api.json("GET", f"{repo}/git/ref/heads/{base}")
        base_sha = str((ref.get("object") or {}).get("sha") or "")
        _check_commit_id(base_sha, self.name)
        base_commit = self._api.json("GET", f"{repo}/git/commits/{base_sha}")
        base_tree = str((base_commit.get("tree") or {}).get("sha") or "")
        if not base_tree:
            raise AdapterError(self.name, f"base commit {base_sha} has no tree")

        tree: list[dict[str, Any]] = []
        for fp in file_patches:
            for p in fp.paths:
                _check_path(p, self.name)
            original = None if fp.is_new else self._file_content(fp.old_path or "", base_sha)
            try:
                updated = apply_file_patch(original, fp)
            except PatchError as exc:
                raise AdapterError(self.name, f"patch does not apply: {exc}") from None
            if fp.is_rename or fp.is_delete:
                tree.append({"path": fp.old_path, "mode": "100644", "type": "blob", "sha": None})
            if updated is not None:
                tree.append({"path": fp.new_path, "mode": "100644", "type": "blob", "content": updated})

        new_tree = self._api.json("POST", f"{repo}/git/trees", json={"base_tree": base_tree, "tree": tree})
        commit = self._api.json(
            "POST",
            f"{repo}/git/commits",
            json={
                "message": f"i2f: draft fix for run {run_id}",
                "tree": new_tree.get("sha"),
                "parents": [base_sha],
            },
        )
        self._api.json("POST", f"{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit.get("sha")})
        return branch

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef:
        if request.draft is not True:  # model already forbids it; defence in depth
            raise AdapterError(self.name, "pull requests must be drafts")
        _check_ref(request.branch, self.name)
        _check_ref(request.base, self.name, "base branch")
        body = self._api.json(
            "POST",
            f"{self._repo_path()}/pulls",
            json={
                "title": request.title,
                "head": request.branch,
                "base": request.base,
                "body": request.description,
                "draft": True,
            },
        )
        if body.get("draft") is False:
            raise AdapterError(self.name, "GitHub created a non-draft pull request; review it manually")
        number = body.get("number")
        if number is None:
            raise AdapterError(self.name, "pull request response has no number")
        return PrRef(id=str(number), url=str(body.get("html_url") or ""), branch=request.branch, draft=True)
