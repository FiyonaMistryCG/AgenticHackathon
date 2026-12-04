"""Azure DevOps (Azure Repos) source-control and pull-request adapters (Req 9.7, 14.4-14.7).

* :class:`AzureDevOpsSourceControlAdapter` lists commits (changed files and symbols) and
  builds unified diffs from item contents at the commit and its first parent.
* :class:`AzureDevOpsPullRequestAdapter` pushes the fix to a *new* branch (``pushes``
  API, ``oldObjectId`` all zeros so an existing branch is never overwritten) and opens a
  pull request with ``isDraft: true``. There is no merge, complete, auto-complete or
  "publish" (mark ready) method (Req 9.7). The run controller wraps it in
  ``GuardedPullRequestAdapter`` so writes only happen in ``PUBLISHING``.

Credentials (Req 14.5): a personal access token from the ``AZURE_DEVOPS_PAT``
environment variable only, read lazily, sent as HTTP basic auth, never stored in a plain
attribute, never in ``repr`` and redacted from every error. All HTTP and connection
failures become :class:`AdapterError` (Req 14.7).

Non-secret settings (registry options or environment variables):

* ``azure_devops_org_url`` / ``I2F_AZURE_DEVOPS_ORG_URL`` - e.g. ``https://dev.azure.com/contoso``
* ``azure_devops_project`` / ``I2F_AZURE_DEVOPS_PROJECT``
* ``azure_devops_repo`` / ``I2F_AZURE_DEVOPS_REPO`` - repository name or id
* ``service_paths`` - optional ``{service: [dir, ...]}`` commit path filter
* ``http_transport`` - an ``httpx`` transport (tests use ``httpx.MockTransport``)
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from incident_to_fix.adapters.base import AdapterError, DraftPrRequest, PrRef
from incident_to_fix.adapters.github import (
    MAX_PAGES,
    PAGE_SIZE,
    PatchError,
    _check_commit_id,
    _check_path,
    _check_ref,
    _env_secret,
    _HttpApi,
    _iso,
    _parse_ts,
    _Secret,
    _service_path_filters,
    _setting,
    apply_file_patch,
    branch_name_for_run,
    filter_diff_by_paths,
    parse_unified_diff,
)
from incident_to_fix.adapters.mock import _symbols_from_diff
from incident_to_fix.config import I2fConfig
from incident_to_fix.models import Commit

__all__ = ["AzureDevOpsPullRequestAdapter", "AzureDevOpsSourceControlAdapter"]

AZURE_DEVOPS_PAT_ENV = "AZURE_DEVOPS_PAT"
API_VERSION = "7.1"
ZERO_OID = "0" * 40
#: Azure DevOps rejects PR descriptions longer than 4000 characters.
MAX_DESCRIPTION = 4000
_TRUNCATION_NOTE = "\n\n_(description truncated; full RCA is in the run artefacts)_"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]*$")


class _AzureDevOpsBase:
    name = "azure-devops"

    def __init__(self, config: I2fConfig, **options: Any) -> None:
        self.config = config
        self._options = dict(options)
        org = _setting(options, "azure_devops_org_url", "I2F_AZURE_DEVOPS_ORG_URL") or ""
        self._org_url = org.rstrip("/")
        self._project = _setting(options, "azure_devops_project", "I2F_AZURE_DEVOPS_PROJECT")
        self._repo = _setting(options, "azure_devops_repo", "I2F_AZURE_DEVOPS_REPO")
        self._api = _HttpApi(
            self.name,
            self._org_url or "https://dev.azure.com/unconfigured",
            self._auth,
            options.get("http_transport"),
            default_headers={"Accept": "application/json", "User-Agent": "incident-to-fix"},
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(name={self.name!r}, org_url={self._org_url!r}, "
            f"project={self._project!r}, repo={self._repo!r})"
        )

    def _auth(self) -> tuple[dict[str, str], httpx.Auth, _Secret]:
        secret = _env_secret(self.name, AZURE_DEVOPS_PAT_ENV)
        return {}, httpx.BasicAuth("", secret.reveal()), secret

    def _repo_path(self) -> str:
        if not self._org_url.startswith("https://"):
            raise AdapterError(self.name, "Azure DevOps organisation URL not configured (I2F_AZURE_DEVOPS_ORG_URL)")
        for label, value in (("project", self._project), ("repository", self._repo)):
            if not value or not _NAME.match(value):
                raise AdapterError(self.name, f"Azure DevOps {label} not configured or invalid")
        return f"/{quote(self._project or '')}/_apis/git/repositories/{quote(self._repo or '')}"

    def _get(self, sub: str, params: Mapping[str, Any] | None = None, **kw: Any) -> Any:
        return self._api.json("GET", f"{self._repo_path()}{sub}", params={**(params or {}), "api-version": API_VERSION}, **kw)

    def _post(self, sub: str, body: Any) -> Any:
        return self._api.json("POST", f"{self._repo_path()}{sub}", params={"api-version": API_VERSION}, json=body)

    def _item_content(self, path: str, commit_id: str) -> str | None:
        """File text at ``commit_id``; ``None`` if the item does not exist there."""
        resp = self._api.request(
            "GET",
            f"{self._repo_path()}/items",
            params={
                "path": "/" + path,
                "versionDescriptor.version": commit_id,
                "versionDescriptor.versionType": "commit",
                "includeContent": "true",
                "api-version": API_VERSION,
            },
            allow_status=(404,),
        )
        if resp.status_code == 404:
            return None
        try:
            body = resp.json()
        except ValueError:
            return resp.text
        content = body.get("content") if isinstance(body, Mapping) else None
        return str(content) if content is not None else ""

    def close(self) -> None:
        self._api.close()


def _strip_slash(path: str) -> str:
    return str(path).lstrip("/")


class AzureDevOpsSourceControlAdapter(_AzureDevOpsBase):
    """Commits and diffs from Azure Repos (read-only)."""

    name = "azure-devops-source-control"

    def _commit_pages(self, params: dict[str, Any]) -> list[Mapping[str, Any]]:
        out: list[Mapping[str, Any]] = []
        for page in range(MAX_PAGES):
            body = self._get(
                "/commits", {**params, "searchCriteria.$top": PAGE_SIZE, "searchCriteria.$skip": page * PAGE_SIZE}
            )
            batch = body.get("value") if isinstance(body, Mapping) else None
            if not isinstance(batch, list):
                raise AdapterError(self.name, "unexpected commits response shape")
            out.extend(b for b in batch if isinstance(b, Mapping))
            if len(batch) < PAGE_SIZE:
                break
        return out

    def _changes(self, commit_id: str) -> list[tuple[str, str, str | None]]:
        """``(change_type, path, original_path)`` for blob changes of a commit."""
        body = self._get(f"/commits/{commit_id}/changes")
        out: list[tuple[str, str, str | None]] = []
        for ch in body.get("changes") or []:
            item = ch.get("item") or {}
            if item.get("gitObjectType", "blob") != "blob" or item.get("isFolder"):
                continue
            path = _strip_slash(item.get("path") or "")
            if path:
                orig = ch.get("sourceServerItem") or ch.get("originalPath")
                out.append((str(ch.get("changeType") or "edit").lower(), path, _strip_slash(orig) if orig else None))
        return out

    def _build_diff(self, commit_id: str, parent: str | None, changes: list[tuple[str, str, str | None]],
                    paths: list[str] | None) -> str:
        parts: list[str] = []
        for change_type, path, orig in changes:
            old_path = orig if (orig and "rename" in change_type) else path
            if paths and not any(p in (path, old_path) or path.startswith(p.rstrip("/") + "/") for p in paths):
                continue
            new_text = None if "delete" in change_type else self._item_content(path, commit_id)
            old_text = None if ("add" in change_type or parent is None) else self._item_content(old_path, parent)
            a_name = f"a/{old_path}" if old_text is not None else "/dev/null"
            b_name = f"b/{path}" if new_text is not None else "/dev/null"
            body = "".join(
                difflib.unified_diff(
                    (old_text or "").splitlines(keepends=True),
                    (new_text or "").splitlines(keepends=True),
                    a_name,
                    b_name,
                    n=3,
                )
            )
            header = f"diff --git a/{old_path} b/{path}\n"
            if body and not body.endswith("\n"):
                body += "\n"
            parts.append(header + body)
        return "".join(parts)

    def _parent(self, commit_id: str) -> str | None:
        body = self._get(f"/commits/{commit_id}")
        parents = body.get("parents") or []
        return str(parents[0]) if parents else None

    def list_commits(self, services: list[str], since: datetime, until: datetime) -> list[Commit]:
        base = {"searchCriteria.fromDate": _iso(since), "searchCriteria.toDate": _iso(until)}
        dirs = _service_path_filters(self._options, services)
        listed: dict[str, Mapping[str, Any]] = {}
        for path in dirs or [None]:
            params = dict(base, **{"searchCriteria.itemPath": "/" + path}) if path else base
            for item in self._commit_pages(params):
                cid = str(item.get("commitId") or "")
                if cid:
                    listed.setdefault(cid, item)
        commits: list[Commit] = []
        for cid, item in listed.items():
            _check_commit_id(cid, self.name)
            changes = self._changes(cid)
            files = sorted({p for _, p, _o in changes} | {o for _, _p, o in changes if o})
            parent = (item.get("parents") or [None])[0] if "parents" in item else self._parent(cid)
            diff_text = self._build_diff(cid, parent, changes, None)
            who = item.get("author") or {}
            when = (item.get("committer") or {}).get("date") or who.get("date")
            if not when:
                raise AdapterError(self.name, f"commit {cid} has no timestamp")
            subject = str(item.get("comment") or "").splitlines()
            commits.append(
                Commit(
                    commit_id=cid,
                    author_alias=str(who.get("name") or ""),
                    timestamp=_parse_ts(str(when)),
                    message=subject[0] if subject else "",
                    changed_files=files,
                    changed_symbols=_symbols_from_diff(diff_text),
                )
            )
        return sorted(commits, key=lambda c: (c.timestamp, c.commit_id), reverse=True)

    def diff(self, commit_id: str, paths: list[str] | None = None) -> str:
        cid = _check_commit_id(commit_id, self.name)
        safe = [_check_path(p, self.name) for p in paths or []]
        text = self._build_diff(cid, self._parent(cid), self._changes(cid), safe or None)
        return filter_diff_by_paths(text, safe)


class AzureDevOpsPullRequestAdapter(_AzureDevOpsBase):
    """New branch push + draft pull request (``isDraft: true``) on Azure Repos.

    Only ``create_branch`` and ``open_draft_pr`` exist (Req 9.7); writes are gated by
    ``ExternalWriteGuard`` in the run controller.
    """

    name = "azure-devops-pull-request"

    def _base_oid(self, base: str) -> str:
        body = self._get("/refs", {"filter": f"heads/{base}"})
        for ref in body.get("value") or []:
            if ref.get("name") == f"refs/heads/{base}":
                return _check_commit_id(str(ref.get("objectId") or ""), self.name)
        raise AdapterError(self.name, f"base branch {base!r} not found")

    def create_branch(self, run_id: str, base: str, patch: str) -> str:
        branch = branch_name_for_run(run_id, self.name)
        _check_ref(base, self.name, "base branch")
        try:
            file_patches = parse_unified_diff(patch)
        except PatchError as exc:
            raise AdapterError(self.name, f"invalid patch: {exc}") from None
        if not file_patches:
            raise AdapterError(self.name, "patch is empty")
        base_oid = self._base_oid(base)

        changes: list[dict[str, Any]] = []
        for fp in file_patches:
            for p in fp.paths:
                _check_path(p, self.name)
            original = None
            if not fp.is_new:
                original = self._item_content(fp.old_path or "", base_oid)
                if original is None:
                    raise AdapterError(self.name, f"file not found on {base}: {fp.old_path}")
            try:
                updated = apply_file_patch(original, fp)
            except PatchError as exc:
                raise AdapterError(self.name, f"patch does not apply: {exc}") from None
            if fp.is_delete or fp.is_rename:
                changes.append({"changeType": "delete", "item": {"path": "/" + (fp.old_path or "")}})
            if updated is not None:
                changes.append(
                    {
                        "changeType": "add" if (fp.is_new or fp.is_rename) else "edit",
                        "item": {"path": "/" + (fp.new_path or "")},
                        "newContent": {"content": updated, "contentType": "rawtext"},
                    }
                )

        self._post(
            "/pushes",
            {
                # oldObjectId all zeros: the ref must not exist yet (always a new branch).
                "refUpdates": [{"name": f"refs/heads/{branch}", "oldObjectId": ZERO_OID}],
                "commits": [
                    {"comment": f"i2f: draft fix for run {run_id}", "parents": [base_oid], "changes": changes}
                ],
            },
        )
        return branch

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef:
        if request.draft is not True:  # model already forbids it; defence in depth
            raise AdapterError(self.name, "pull requests must be drafts")
        _check_ref(request.branch, self.name)
        _check_ref(request.base, self.name, "base branch")
        description = request.description
        if len(description) > MAX_DESCRIPTION:
            description = description[: MAX_DESCRIPTION - len(_TRUNCATION_NOTE)] + _TRUNCATION_NOTE
        body = self._post(
            "/pullrequests",
            {
                "sourceRefName": f"refs/heads/{request.branch}",
                "targetRefName": f"refs/heads/{request.base}",
                "title": request.title,
                "description": description,
                "isDraft": True,
            },
        )
        if body.get("isDraft") is False:
            raise AdapterError(self.name, "Azure DevOps created a non-draft pull request; review it manually")
        pr_id = body.get("pullRequestId")
        if pr_id is None:
            raise AdapterError(self.name, "pull request response has no pullRequestId")
        web_url = f"{self._org_url}/{quote(self._project or '')}/_git/{quote(self._repo or '')}/pullrequest/{pr_id}"
        return PrRef(id=str(pr_id), url=web_url, branch=request.branch, draft=True)
