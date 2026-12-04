"""Commit ranking for the Change_Correlator (design §8, Req 5.1-5.6, 17.3).

Pure functions over model inputs. Nothing here touches adapters.

Ranking only ever sees :class:`CommitChangeSet` objects (code changes, no author
fields). Author aliases are re-joined by commit id *after* ranking, for display only,
so author identity, seniority or per-author frequency cannot influence the order
(Req 17.3).

Scoring (design §8)::

    overlap(c) = |files(c) ∩ term_files| * 3
               + |symbols(c) ∩ term_symbols| * 2
               + |path_components(c) ∩ components|

Only commits with ``overlap > 0`` are candidates (Req 5.6). Order is
``(overlap desc, timestamp desc, commit_id asc)``, capped at ``limit`` (Req 5.2, 5.3).
When nothing overlaps the result is empty with reason
``"no changes in look-back window"`` (Req 5.5).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from incident_to_fix.models import (
    Commit,
    CommitChangeSet,
    EvidenceItem,
    Finding,
    FindingSet,
)

__all__ = [
    "DEFAULT_MAX_CANDIDATES",
    "NO_CHANGES_REASON",
    "CommitRanking",
    "FindingTerms",
    "RankedCommit",
    "extract_terms",
    "lookback_window",
    "rank_change_sets",
    "rank_commits",
    "ranking_to_finding_set",
    "score_change_set",
]

NO_CHANGES_REASON = "no changes in look-back window"
DEFAULT_MAX_CANDIDATES = 5

FILE_WEIGHT = 3
SYMBOL_WEIGHT = 2
COMPONENT_WEIGHT = 1


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FindingTerms(_Model):
    """Terms named in Log_Trace_Analyst / DLQ_Inspector findings."""

    files: frozenset[str] = frozenset()
    symbols: frozenset[str] = frozenset()
    components: frozenset[str] = frozenset()

    @property
    def is_empty(self) -> bool:
        return not (self.files or self.symbols or self.components)


class RankedCommit(_Model):
    commit_id: str
    rank: int = Field(ge=1)
    score: int = Field(ge=1)
    timestamp: datetime
    changed_files: list[str]
    changed_symbols: list[str]
    matched_terms: list[str]
    author_alias: str | None = None  # display only, joined after ranking


class CommitRanking(_Model):
    candidates: list[RankedCommit] = Field(default_factory=list)
    empty_reason: str | None = None


# --------------------------------------------------------------------------- terms

# .NET stack frame: "at Ns.Type.Method(args) in C:\path\File.cs:line 42"
_FRAME_RE = re.compile(
    r"at\s+(?P<symbol>[A-Za-z_][\w.`<>+]*?)\s*\((?P<args>[^)]*)\)"
    r"(?:\s+in\s+(?P<file>(?:[A-Za-z]:)?[^:\r\n]+?\.\w+)(?=:line|\s|$))?"
)
_FILE_RE = re.compile(r"[\w./\\-]+\.(?:cs|csproj|json|ya?ml|xml|config|props|targets)\b")

# Finding.data keys whose values name terms of each kind.
_FILE_KEYS = frozenset({"file", "files", "source_file", "path", "paths"})
_SYMBOL_KEYS = frozenset(
    {"symbol", "symbols", "exception_type", "operation", "operations", "method", "type"}
)
_COMPONENT_KEYS = frozenset({"component", "components", "service", "services", "entity"})
_FRAME_KEYS = frozenset({"stack", "stack_frames", "frames", "stacktrace"})


def _norm_path(p: str) -> str:
    return p.strip().replace("\\", "/").strip("/").lower()


def _norm_symbol(s: str) -> str:
    # Drop generic arity/backticks and nested-type markers so frames match symbols.
    s = re.sub(r"`\d+", "", s.strip())
    return s.replace("+", ".").strip(".").lower()


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        out: list[str] = []
        for v in value.values():
            out.extend(_strings(v))
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        out = []
        for v in value:
            out.extend(_strings(v))
        return out
    return []


def _frame_terms(text: str, files: set[str], symbols: set[str]) -> None:
    for m in _FRAME_RE.finditer(text):
        sym = m.group("symbol")
        symbols.add(sym)
        parts = sym.split(".")
        if len(parts) >= 2:
            symbols.add(".".join(parts[:-1]))  # declaring type
        if m.group("file"):
            files.add(m.group("file"))


def _walk(data: Any, files: set[str], symbols: set[str], components: set[str]) -> None:
    if isinstance(data, Mapping):
        for k, v in data.items():
            key = str(k).lower()
            if key in _FILE_KEYS:
                files.update(_strings(v))
            elif key in _SYMBOL_KEYS:
                symbols.update(_strings(v))
            elif key in _COMPONENT_KEYS:
                components.update(_strings(v))
            elif key in _FRAME_KEYS:
                for s in _strings(v):
                    _frame_terms(s, files, symbols)
            else:
                _walk(v, files, symbols, components)
    elif isinstance(data, (list, tuple)):
        for v in data:
            _walk(v, files, symbols, components)


def extract_terms(findings: Iterable[Finding | FindingSet]) -> FindingTerms:
    """Collect components, stack-frame files/types/methods and operation names.

    Only telemetry and dead-letter findings contribute (Req 5.2); change findings are
    ignored so ranking never feeds on its own output.
    """
    files: set[str] = set()
    symbols: set[str] = set()
    components: set[str] = set()
    flat: list[Finding] = []
    for f in findings:
        flat.extend(f.findings if isinstance(f, FindingSet) else [f])
    for finding in flat:
        if finding.category == "change":
            continue
        _walk(finding.data, files, symbols, components)
        for ev in finding.evidence:
            _frame_terms(ev.excerpt, files, symbols)
            files.update(_FILE_RE.findall(ev.excerpt))
    # "FulfilmentWorker/OrderConsumer" names both a component and a sub-component.
    split_components = {
        part for c in components for part in re.split(r"[/\\]", c) if part.strip()
    }
    return FindingTerms(
        files=frozenset(f for f in files if f.strip()),
        symbols=frozenset(s for s in symbols if s.strip()),
        components=frozenset(c.strip() for c in split_components),
    )


# --------------------------------------------------------------------------- scoring


def _file_matches(changed: str, term: str) -> bool:
    """Match on file name. Stack frames carry build-machine absolute paths
    (``C:\\build\\src\\X.cs``) that never share a prefix with repo-relative paths, so
    the file name is the only reliable join key."""
    a, b = _norm_path(changed), _norm_path(term)
    if not a or not b:
        return False
    return a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def _symbol_matches(changed: str, term: str) -> bool:
    a, b = _norm_symbol(changed), _norm_symbol(term)
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _path_components(path: str) -> set[str]:
    parts = _norm_path(path).split("/")
    return {p for p in parts[:-1] if p}  # directories only


def score_change_set(change: CommitChangeSet, terms: FindingTerms) -> tuple[int, list[str]]:
    """Return ``(overlap score, sorted matched terms)`` for one change set.

    Each distinct finding term counts at most once per commit.
    """
    matched_files = {
        t for t in terms.files if any(_file_matches(f, t) for f in change.changed_files)
    }
    matched_symbols = {
        t for t in terms.symbols if any(_symbol_matches(s, t) for s in change.changed_symbols)
    }
    dirs: set[str] = set()
    for f in change.changed_files:
        dirs |= _path_components(f)
    matched_components = {t for t in terms.components if t.strip().lower() in dirs}
    score = (
        len(matched_files) * FILE_WEIGHT
        + len(matched_symbols) * SYMBOL_WEIGHT
        + len(matched_components) * COMPONENT_WEIGHT
    )
    return score, sorted(matched_files | matched_symbols | matched_components)


def lookback_window(incident_ts: datetime, lookback_days: int = 7) -> tuple[datetime, datetime]:
    """``(since, until)`` for the Change_Correlator look-back window (Req 5.1)."""
    if lookback_days < 0:
        raise ValueError("lookback_days must be non-negative")
    return incident_ts - timedelta(days=lookback_days), incident_ts


def rank_change_sets(
    changes: Iterable[CommitChangeSet],
    terms: FindingTerms,
    *,
    limit: int = DEFAULT_MAX_CANDIDATES,
    since: datetime | None = None,
    until: datetime | None = None,
) -> CommitRanking:
    """Rank author-free change sets. Deterministic for any input order."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    seen: set[str] = set()
    scored: list[tuple[int, CommitChangeSet, list[str]]] = []
    for c in changes:
        if c.commit_id in seen:
            continue
        seen.add(c.commit_id)
        if since is not None and c.timestamp < since:
            continue
        if until is not None and c.timestamp > until:
            continue
        score, matched = score_change_set(c, terms)
        if score > 0:
            scored.append((score, c, matched))
    if not scored:
        return CommitRanking(candidates=[], empty_reason=NO_CHANGES_REASON)
    # overlap desc, timestamp desc, commit_id asc
    scored.sort(key=lambda x: x[1].commit_id)
    scored.sort(key=lambda x: (x[0], x[1].timestamp), reverse=True)
    return CommitRanking(
        candidates=[
            RankedCommit(
                commit_id=c.commit_id,
                rank=i,
                score=score,
                timestamp=c.timestamp,
                changed_files=list(c.changed_files),
                changed_symbols=list(c.changed_symbols),
                matched_terms=matched,
            )
            for i, (score, c, matched) in enumerate(scored[:limit], start=1)
        ]
    )


def rank_commits(
    commits: Iterable[Commit],
    terms: FindingTerms,
    *,
    limit: int = DEFAULT_MAX_CANDIDATES,
    since: datetime | None = None,
    until: datetime | None = None,
) -> CommitRanking:
    """Rank commits on code-change evidence only, then re-join author alias for display."""
    commits = list(commits)
    aliases: dict[str, str] = {}
    for c in commits:
        aliases.setdefault(c.commit_id, c.author_alias)
    ranking = rank_change_sets(
        (c.to_change_set() for c in commits), terms, limit=limit, since=since, until=until
    )
    return ranking.model_copy(
        update={
            "candidates": [
                rc.model_copy(update={"author_alias": aliases.get(rc.commit_id)})
                for rc in ranking.candidates
            ]
        }
    )


def ranking_to_finding_set(
    ranking: CommitRanking,
    diff_excerpts: Mapping[str, str] | None = None,
    *,
    evidence_prefix: str = "C",
) -> FindingSet:
    """Turn a ranking into a ``change`` FindingSet, one finding per candidate.

    ``diff_excerpts`` maps commit id to the (already masked) diff excerpt relevant to the
    matched terms (Req 5.4). Without one, the evidence excerpt lists the matched terms.
    """
    if not ranking.candidates:
        return FindingSet(
            category="change", findings=[], empty_reason=ranking.empty_reason or NO_CHANGES_REASON
        )
    diff_excerpts = diff_excerpts or {}
    findings = []
    for rc in ranking.candidates:
        excerpt = diff_excerpts.get(rc.commit_id) or "matched: " + ", ".join(rc.matched_terms)
        findings.append(
            Finding(
                category="change",
                summary=(
                    f"Commit {rc.commit_id} (rank {rc.rank}, overlap {rc.score}) touches "
                    + ", ".join(rc.matched_terms)
                ),
                evidence=[
                    EvidenceItem(
                        id=f"{evidence_prefix}{rc.rank}",
                        source_type="commit",
                        source_id=rc.commit_id,
                        excerpt=excerpt,
                    )
                ],
                data=rc.model_dump(mode="json"),
            )
        )
    return FindingSet(category="change", findings=findings)
