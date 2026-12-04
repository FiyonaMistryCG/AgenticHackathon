"""Evidence resolution: every RCA Evidence_Item must point at a real artefact (Req 7.8).

An Evidence_Item is identified by ``(source_type, source_id)``:

=============  ==========================================================
source_type    source_id
=============  ==========================================================
``log``        ``LogEntry.id``
``span``       ``Span.span_id`` or ``"<trace_id>:<span_id>"``
``dlq_message`` ``DlqMessage.message_id``
``commit``     full commit SHA or a unique prefix of at least 7 characters
=============  ==========================================================

:class:`ArtefactIndex` is the concrete resolver. It is built either from artefacts
already in hand or by querying the configured adapters over an investigation scope
(:meth:`ArtefactIndex.from_adapters`). An adapter that fails is recorded in
``unavailable`` and its artefacts simply do not resolve; the index never raises for it.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import Protocol, runtime_checkable

from incident_to_fix.adapters.base import (
    AdapterError,
    DeadLetterAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.models import Commit, DlqMessage, InvestigationScope, LogEntry, Span

__all__ = ["ArtefactIndex", "EvidenceResolver", "SOURCE_TYPES", "MIN_COMMIT_PREFIX"]

SOURCE_TYPES: tuple[str, ...] = ("log", "span", "dlq_message", "commit")
MIN_COMMIT_PREFIX = 7


@runtime_checkable
class EvidenceResolver(Protocol):
    """Answers whether an evidence reference resolves to an existing artefact."""

    def resolves(self, source_type: str, source_id: str) -> bool: ...


class ArtefactIndex:
    """In-memory index of artefact identifiers, usable as an :class:`EvidenceResolver`."""

    def __init__(
        self,
        logs: Iterable[LogEntry] = (),
        spans: Iterable[Span] = (),
        dlq_messages: Iterable[DlqMessage] = (),
        commits: Iterable[Commit] = (),
    ) -> None:
        self._logs: set[str] = set()
        self._spans: set[str] = set()
        self._dlq: set[str] = set()
        self._commits: set[str] = set()
        #: adapter kind -> AdapterError recorded by :meth:`from_adapters`.
        self.unavailable: dict[str, AdapterError] = {}
        self.add(logs=logs, spans=spans, dlq_messages=dlq_messages, commits=commits)

    def add(
        self,
        logs: Iterable[LogEntry] = (),
        spans: Iterable[Span] = (),
        dlq_messages: Iterable[DlqMessage] = (),
        commits: Iterable[Commit] = (),
    ) -> ArtefactIndex:
        self._logs.update(e.id for e in logs)
        for s in spans:
            self._spans.add(s.span_id)
            self._spans.add(f"{s.trace_id}:{s.span_id}")
        self._dlq.update(m.message_id for m in dlq_messages)
        self._commits.update(c.commit_id.lower() for c in commits)
        return self

    @classmethod
    def from_adapters(
        cls,
        scope: InvestigationScope,
        *,
        telemetry: TelemetryAdapter | None = None,
        dead_letter: DeadLetterAdapter | None = None,
        source_control: SourceControlAdapter | None = None,
    ) -> ArtefactIndex:
        """Index every artefact the adapters return for ``scope``.

        Commits are listed over the look-back window ending at ``scope.window_end``
        (widened to include ``window_start``), matching the Change_Correlator's view.
        """
        index = cls()
        if telemetry is not None:
            index._guard("telemetry", telemetry, lambda: index.add(
                logs=telemetry.query_logs(scope), spans=telemetry.query_traces(scope)
            ))
        if dead_letter is not None:
            index._guard("dead_letter", dead_letter, lambda: index.add(
                dlq_messages=dead_letter.peek_dead_letters(scope)
            ))
        if source_control is not None:
            since = min(
                scope.window_start, scope.window_end - timedelta(days=scope.lookback_days)
            )
            index._guard("source_control", source_control, lambda: index.add(
                commits=source_control.list_commits(list(scope.services), since, scope.window_end)
            ))
        return index

    def _guard(self, kind: str, adapter: object, action) -> None:  # noqa: ANN001
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - normalised, never propagated
            self.unavailable[kind] = AdapterError.from_exception(
                getattr(adapter, "name", None), exc
            )

    def resolves(self, source_type: str, source_id: str) -> bool:
        if not isinstance(source_id, str) or not source_id:
            return False
        if source_type == "log":
            return source_id in self._logs
        if source_type == "span":
            return source_id in self._spans
        if source_type == "dlq_message":
            return source_id in self._dlq
        if source_type == "commit":
            sid = source_id.lower()
            if sid in self._commits:
                return True
            if len(sid) < MIN_COMMIT_PREFIX:
                return False
            matches = [c for c in self._commits if c.startswith(sid)]
            return len(matches) == 1
        return False
