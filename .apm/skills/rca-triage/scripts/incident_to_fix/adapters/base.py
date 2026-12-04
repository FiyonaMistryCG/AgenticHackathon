"""Adapter interfaces, adapter errors, and pull-request request/response models.

One interface per data source or target system (Req 14.1):

* :class:`TelemetryAdapter` - logs and OpenTelemetry traces.
* :class:`DeadLetterAdapter` - dead-letter queue access, **peek only** (Req 4.5).
* :class:`SourceControlAdapter` - commit history and diffs.
* :class:`PullRequestAdapter` - branch creation and *draft* pull requests. There is
  deliberately no merge or "mark ready for review" method (Req 9.7). Every write is
  guarded by the run controller's ``ExternalWriteGuard`` (task 8.11).

Connection failures are normalised to :class:`AdapterError` so the orchestrator always
receives an adapter name and an error reason, substituting the placeholders
``"unknown adapter"`` / ``"unknown reason"`` when either is missing (Req 14.7, 14.9, 14.10).
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from incident_to_fix.models import Commit, DlqMessage, InvestigationScope, LogEntry, Span

__all__ = [
    "ADAPTER_KINDS",
    "AdapterError",
    "AdapterKind",
    "DeadLetterAdapter",
    "DraftPrRequest",
    "PrRef",
    "PullRequestAdapter",
    "SourceControlAdapter",
    "TelemetryAdapter",
    "UNKNOWN_ADAPTER",
    "UNKNOWN_REASON",
]

UNKNOWN_ADAPTER = "unknown adapter"
UNKNOWN_REASON = "unknown reason"

AdapterKind = Literal["telemetry", "dead_letter", "source_control", "pull_request"]
ADAPTER_KINDS: tuple[AdapterKind, ...] = (
    "telemetry",
    "dead_letter",
    "source_control",
    "pull_request",
)


# --------------------------------------------------------------------------- errors


def _clean(value: object | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


class AdapterError(Exception):
    """An adapter could not reach or read its data source (Req 14.7).

    ``adapter_name`` and ``reason`` are always non-empty strings: a missing or blank
    value is replaced by ``"unknown adapter"`` / ``"unknown reason"`` (Req 14.9, 14.10).
    """

    def __init__(self, adapter_name: str | None = None, reason: str | None = None) -> None:
        self.adapter_name: str = _clean(adapter_name) or UNKNOWN_ADAPTER
        self.reason: str = _clean(reason) or UNKNOWN_REASON
        super().__init__(f"{self.adapter_name}: {self.reason}")

    @classmethod
    def from_exception(cls, adapter_name: str | None, exc: BaseException) -> AdapterError:
        """Normalise an arbitrary connection exception into an ``AdapterError``.

        An existing ``AdapterError`` keeps its own name unless it was unknown. The reason
        is the exception type plus its message, so the cause is visible to operators.
        """
        if isinstance(exc, AdapterError):
            name = exc.adapter_name if exc.adapter_name != UNKNOWN_ADAPTER else adapter_name
            return cls(name, exc.reason)
        message = _clean(exc)
        reason = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
        return cls(adapter_name, reason)

    def to_dict(self) -> dict[str, str]:
        return {"adapter_name": self.adapter_name, "reason": self.reason}


# --------------------------------------------------------------------------- PR models


class DraftPrRequest(BaseModel):
    """Request to open a pull request. ``draft`` is fixed to ``True`` (Req 9.7)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str = Field(min_length=1)
    branch: str = Field(min_length=1)
    base: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str
    draft: Literal[True] = True


class PrRef(BaseModel):
    """Reference to an opened pull request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)
    url: str
    branch: str = Field(min_length=1)
    draft: Literal[True] = True


# --------------------------------------------------------------------------- protocols


@runtime_checkable
class TelemetryAdapter(Protocol):
    """Read logs and spans for an investigation scope."""

    name: str

    def query_logs(self, scope: InvestigationScope) -> list[LogEntry]: ...

    def query_traces(self, scope: InvestigationScope) -> list[Span]: ...


@runtime_checkable
class DeadLetterAdapter(Protocol):
    """Read-only dead-letter access: peek semantics only, never receive/complete."""

    name: str

    def peek_dead_letters(self, scope: InvestigationScope) -> list[DlqMessage]: ...


@runtime_checkable
class SourceControlAdapter(Protocol):
    """Commit history and diffs for the affected services."""

    name: str

    def list_commits(
        self, services: list[str], since: datetime, until: datetime
    ) -> list[Commit]: ...

    def diff(self, commit_id: str, paths: list[str] | None = None) -> str: ...


@runtime_checkable
class PullRequestAdapter(Protocol):
    """Branch creation and draft-only pull requests. No merge / mark-ready method."""

    name: str

    def create_branch(self, run_id: str, base: str, patch: str) -> str: ...

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef: ...
