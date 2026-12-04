"""RunController: the server-side Incident_Run state machine.

Requirements 2.1, 2.4-2.9, 7.3-7.5, 8.7-8.9, 14.8-14.10.

Lifecycle handled here (task 8.5)::

    start()                CREATED -> SCOPING            audit run_started
    determine_scope()      SCOPING -> INVESTIGATING      playbook step scope_determination
    dispatch_specialists() INVESTIGATING -> SYNTHESISING concurrent, per-specialist timeout
    submit_rca()           (stays SYNTHESISING)          <= 1 + 2 regenerations
    route_after_rca()      SYNTHESISING -> DRAFTING_FIX | AWAITING_APPROVAL
    halt()                 any non-terminal -> HALTED    audit run_halted, token cancelled

Every legal move is listed in :data:`TRANSITIONS`; anything else raises
:class:`IllegalTransition` and is audited as ``tool_blocked``.

Seam for task 8.11 (ApprovalGate / ExternalWriteGuard / publishing): the transition
table already contains the approval and publishing events (``fix_ready``, ``approve``,
``reject``, ``request_changes``, ``revision_ready``, ``publish``, ``published``,
``publish_failed``). The gate drives them through :meth:`RunController.transition`
and records decisions through :meth:`RunController.update_run`. This module performs
no external write and has no way to bypass the gate.

Masking halt: any :class:`MaskingError` raised inside a controller operation
(specialists, the model gateway, audit masking) halts the whole run immediately. The
halt sets the run's :class:`CancellationToken`, records ``run_halted``, and every later
operation on the run (dispatch, model calls via ``is_halted``) raises :class:`RunHalted`.
The design's state diagram lists HALTED only from the pre-approval states; this
controller allows it from every non-terminal state so the run fails closed wherever
the masking failure happens.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import threading
from collections.abc import Awaitable, Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict

from ..adapters.base import AdapterError
from ..audit import AuditTrail
from ..config import I2fConfig, default_config
from ..masking import MaskingError
from ..models import (
    TERMINAL_STATES,
    AuditKind,
    FindingSet,
    IncidentInput,
    InvestigationScope,
    Run,
    RunState,
    Unavailable,
)
from ..rca.playbook import Playbook, PlaybookLoader
from .ids import allocate_run_id
from .intake import parse_incident

__all__ = [
    "CONTROLLER_ACTOR",
    "EVIDENCE_CATEGORIES",
    "MAX_RCA_ATTEMPTS",
    "TRANSITIONS",
    "CancellationToken",
    "IllegalTransition",
    "RcaSubmission",
    "RcaValidatorLike",
    "RunController",
    "RunControllerError",
    "RunHalted",
    "Specialist",
    "UnknownRun",
]

CONTROLLER_ACTOR = "run-controller"

#: Evidence categories produced by the investigating specialists (Req 2.5).
EVIDENCE_CATEGORIES: tuple[str, ...] = ("telemetry", "dead_letter", "change")

#: One initial generation plus up to 2 regenerations (Req 7.3).
MAX_RCA_ATTEMPTS = 3

#: Static transition table ``(state, event) -> next_state``.
TRANSITIONS: Mapping[tuple[RunState, str], RunState] = {
    (RunState.CREATED, "begin_scoping"): RunState.SCOPING,
    (RunState.SCOPING, "scope_determined"): RunState.INVESTIGATING,
    (RunState.INVESTIGATING, "findings_collected"): RunState.SYNTHESISING,
    (RunState.SYNTHESISING, "rca_confident"): RunState.DRAFTING_FIX,
    (RunState.SYNTHESISING, "rca_low_confidence"): RunState.AWAITING_APPROVAL,
    (RunState.SYNTHESISING, "rca_invalid"): RunState.AWAITING_APPROVAL,
    # --- seam for task 8.11 (approval gate and publishing) ---
    (RunState.DRAFTING_FIX, "fix_ready"): RunState.AWAITING_APPROVAL,
    (RunState.AWAITING_APPROVAL, "approve"): RunState.APPROVED,
    (RunState.AWAITING_APPROVAL, "request_changes"): RunState.REVISING,
    (RunState.AWAITING_APPROVAL, "reject"): RunState.CLOSED_REJECTED,
    (RunState.REVISING, "revision_ready"): RunState.AWAITING_APPROVAL,
    (RunState.APPROVED, "publish"): RunState.PUBLISHING,
    (RunState.PUBLISHING, "published"): RunState.CLOSED_PUBLISHED,
    (RunState.PUBLISHING, "publish_failed"): RunState.FAILED,
}


# --------------------------------------------------------------------------- errors


class RunControllerError(RuntimeError):
    """Base class for controller errors."""


class UnknownRun(RunControllerError, KeyError):
    def __init__(self, run_id: str) -> None:
        RunControllerError.__init__(self, f"unknown run {run_id}")
        self.run_id = run_id

    def __str__(self) -> str:  # KeyError would quote the message
        return f"unknown run {self.run_id}"


class IllegalTransition(RunControllerError):
    def __init__(self, run_id: str, state: RunState, event: str) -> None:
        super().__init__(f"run {run_id}: event {event!r} is not allowed in state {state}")
        self.run_id = run_id
        self.state = state
        self.event = event


class RunHalted(RunControllerError):
    """The run is halted (masking failure); no further dispatch or model call (Req 8.8)."""

    def __init__(self, run_id: str, reason: str | None = None) -> None:
        msg = f"run {run_id} is halted"
        super().__init__(f"{msg}: {reason}" if reason else msg)
        self.run_id = run_id
        self.reason = reason


# --------------------------------------------------------------------------- helpers


class CancellationToken:
    """Thread-safe cancellation flag shared with in-flight specialists."""

    def __init__(self) -> None:
        self._event = threading.Event()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def cancel(self) -> None:
        self._event.set()

    def raise_if_cancelled(self, run_id: str = "") -> None:
        if self._event.is_set():
            raise RunHalted(run_id)


class Specialist(Protocol):
    """A specialist: ``(scope, token) -> FindingSet`` (sync or async)."""

    def __call__(
        self, scope: InvestigationScope, token: CancellationToken
    ) -> FindingSet | Awaitable[FindingSet]: ...


class RcaValidatorLike(Protocol):
    def validate(self, doc: Any) -> list[Any]: ...


class RcaSubmission(BaseModel):
    """Result of one ``submit_rca`` call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["accepted", "regenerate", "invalid"]
    attempt: int
    attempts_remaining: int
    errors: list[dict[str, Any]]
    validity: Literal["valid", "invalid"] | None = None
    #: For ``invalid``: whether ``rca_validation_failed`` was written (Req 7.4/7.5).
    audit_recorded: bool | None = None


class _RunAux:
    """Mutable per-run bookkeeping that is not part of the immutable ``Run``."""

    def __init__(self) -> None:
        self.token = CancellationToken()
        self.rca_attempts = 0
        self.halt_reason: str | None = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _error_dict(err: Any) -> dict[str, Any]:
    if hasattr(err, "model_dump"):
        return dict(err.model_dump())
    if isinstance(err, Mapping):
        return dict(err)
    return {"rule": "unknown", "path": "", "message": str(err)}


# --------------------------------------------------------------------------- controller


class RunController:
    """Drives Incident_Runs through the state machine and enforces its invariants."""

    def __init__(
        self,
        audit: AuditTrail,
        *,
        config: I2fConfig | None = None,
        validator: RcaValidatorLike | None = None,
        playbook: Playbook | None = None,
        runs_dir: str | Path | None = None,
        clock: Callable[[], datetime] = _utc_now,
        window_before: timedelta = timedelta(hours=1),
        window_after: timedelta = timedelta(minutes=15),
        queue_resolver: Callable[[IncidentInput], list[str]] | None = None,
    ) -> None:
        self.audit = audit
        self.config = config or default_config()
        self.validator = validator
        self.playbook = playbook or PlaybookLoader.base()
        self.runs_dir = Path(runs_dir) if runs_dir is not None else audit.runs_dir
        self._clock = clock
        self._window_before = window_before
        self._window_after = window_after
        self._queue_resolver = queue_resolver
        self._runs: dict[str, Run] = {}
        self._aux: dict[str, _RunAux] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ access

    def get_run(self, run_id: str) -> Run:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise UnknownRun(run_id)
        return run

    def token_for(self, run_id: str) -> CancellationToken:
        self.get_run(run_id)
        return self._aux[run_id].token

    def is_halted(self, run_id: str) -> bool:
        """For ``ModelGateway(is_halted=...)``. Unknown runs count as not halted."""
        with self._lock:
            run = self._runs.get(run_id)
        return run is not None and run.state == RunState.HALTED

    def failed_categories(self, run_id: str) -> list[str]:
        run = self.get_run(run_id)
        return sorted(k for k, v in run.findings.items() if isinstance(v, Unavailable))

    def update_run(self, run_id: str, **fields: Any) -> Run:
        """Replace fields on the stored run (``state`` must go through ``transition``)."""
        if "state" in fields:
            raise RunControllerError("use transition() to change state")
        with self._lock:
            run = self.get_run(run_id)
            run = run.model_copy(update=fields)
            self._runs[run_id] = run
            return run

    # ------------------------------------------------------------------ audit helpers

    def _audit(self, run_id: str, kind: AuditKind, payload: Mapping[str, Any]) -> None:
        """Append an entry; a masking failure in the audit path halts the run."""
        try:
            self.audit.append(run_id, kind, CONTROLLER_ACTOR, payload)
        except MaskingError as exc:
            self.halt(run_id, f"masking failure in audit: {exc}" if str(exc) else "masking failure in audit")
            raise RunHalted(run_id, self._aux[run_id].halt_reason) from None

    def _check_active(self, run_id: str) -> Run:
        run = self.get_run(run_id)
        if run.state == RunState.HALTED:
            raise RunHalted(run_id, self._aux[run_id].halt_reason)
        return run

    @contextmanager
    def guard(self, run_id: str) -> Iterator[None]:
        """Halt the run on any ``MaskingError`` raised inside the block (Req 8.7-8.9)."""
        self._check_active(run_id)
        try:
            yield
        except MaskingError as exc:
            self.halt(run_id, f"masking failure: {exc}" if str(exc) else "masking failure")
            raise RunHalted(run_id, self._aux[run_id].halt_reason) from None

    # ------------------------------------------------------------------ transitions

    def transition(self, run_id: str, event: str, **updates: Any) -> Run:
        """Apply ``event`` via :data:`TRANSITIONS`; illegal events are audited and raised."""
        with self._lock:
            run = self.get_run(run_id)
            if run.state == RunState.HALTED:
                raise RunHalted(run_id, self._aux[run_id].halt_reason)
            nxt = TRANSITIONS.get((run.state, event))
            if nxt is None:
                illegal = IllegalTransition(run_id, run.state, event)
            else:
                run = run.model_copy(update={**updates, "state": nxt})
                self._runs[run_id] = run
                return run
        try:
            self._audit(
                run_id,
                AuditKind.TOOL_BLOCKED,
                {"reason": "illegal_transition", "state": str(illegal.state), "event": event},
            )
        except Exception:  # noqa: BLE001 - the illegal transition is still refused
            pass
        raise illegal

    def halt(self, run_id: str, reason: str) -> Run:
        """Halt the run immediately (Req 8.8) and record it (Req 8.9). Idempotent.

        Signature matches ``ModelGateway(halt=...)``. ``reason`` must not contain content.
        """
        with self._lock:
            run = self.get_run(run_id)
            aux = self._aux[run_id]
            aux.token.cancel()  # in-flight specialists observe this first
            if run.state == RunState.HALTED:
                return run
            if run.state in TERMINAL_STATES:
                return run  # already finished; nothing left to dispatch
            from_state = run.state
            aux.halt_reason = reason or "masking failure"
            run = run.model_copy(update={"state": RunState.HALTED})
            self._runs[run_id] = run
            # Written while holding the lock so anyone who observes HALTED (via
            # is_halted / get_run) also observes the run_halted audit entry.
            try:
                self.audit.append(
                    run_id,
                    AuditKind.RUN_HALTED,
                    CONTROLLER_ACTOR,
                    {"reason": aux.halt_reason, "from_state": str(from_state)},
                )
            except Exception:  # noqa: BLE001 - the halt itself must never be undone
                pass
            return run

    # ------------------------------------------------------------------ start / scope

    def start(self, raw_input: str | bytes | Mapping[str, Any] | IncidentInput) -> Run:
        """Validate the input, create a run with a unique ID, audit ``run_started`` (Req 2.1-2.3).

        Raises ``IncidentValidationError`` (listing every missing field) before any run
        is created.
        """
        incident = raw_input if isinstance(raw_input, IncidentInput) else parse_incident(raw_input)
        run_id = allocate_run_id(self.runs_dir, clock=self._clock)
        created_at = self._clock().astimezone(UTC)
        run = Run(run_id=run_id, incident=incident, created_at=created_at)
        with self._lock:
            self._runs[run_id] = run
            self._aux[run_id] = _RunAux()
        self._audit(
            run_id,
            AuditKind.RUN_STARTED,
            {
                "incident_id": incident.incident_id,
                "service": incident.service,
                "source_format": incident.source_format,
                "incident_timestamp": incident.timestamp,
                "started_at": created_at,
            },
        )
        return self.transition(run_id, "begin_scoping")

    def determine_scope(self, run_id: str) -> InvestigationScope:
        """Playbook step ``scope_determination``: window, services, correlation IDs (Req 2.4)."""
        run = self._check_active(run_id)
        if run.state != RunState.SCOPING:
            self.transition(run_id, "scope_determined")  # raises IllegalTransition
        incident = run.incident
        lookback = self.config.thresholds.lookback_days
        queues = list(self._queue_resolver(incident)) if self._queue_resolver else []
        scope = InvestigationScope(
            run_id=run_id,
            window_start=incident.timestamp - self._window_before,
            window_end=incident.timestamp + self._window_after,
            services=[incident.service],
            queues=queues,
            correlation_ids=list(dict.fromkeys(incident.correlation_ids)),
            lookback_days=lookback,
        )
        self._audit(
            run_id,
            AuditKind.TOOL_CALL,
            {
                "tool": "determine_scope",
                "playbook_step": self.playbook.steps[0].id,
                "window_start": scope.window_start,
                "window_end": scope.window_end,
                "services": scope.services,
                "queues": scope.queues,
                "correlation_ids": scope.correlation_ids,
                "lookback_days": lookback,
            },
        )
        self.transition(run_id, "scope_determined", scope=scope)
        return scope

    # ------------------------------------------------------------------ specialists

    def dispatch_specialists(
        self,
        run_id: str,
        specialists: Mapping[str, Specialist],
        *,
        timeout_s: float | None = None,
    ) -> dict[str, FindingSet | Unavailable]:
        """Synchronous wrapper around :meth:`adispatch_specialists`."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.adispatch_specialists(run_id, specialists, timeout_s=timeout_s))
        raise RunControllerError(
            "dispatch_specialists called inside an event loop; await adispatch_specialists"
        )

    async def adispatch_specialists(
        self,
        run_id: str,
        specialists: Mapping[str, Specialist],
        *,
        timeout_s: float | None = None,
    ) -> dict[str, FindingSet | Unavailable]:
        """Run the Log_Trace_Analyst, DLQ_Inspector and Change_Correlator concurrently.

        * Each runs under ``timeout_s`` (default ``thresholds.specialist_timeout_s``).
        * A timeout, exception, or :class:`AdapterError` is recorded as
          ``specialist_failed`` and the category becomes :class:`Unavailable`; the run
          continues (Req 2.7, 14.7-14.10). Missing adapter name/reason use the
          ``"unknown adapter"`` / ``"unknown reason"`` placeholders.
        * A :class:`MaskingError` halts the run immediately, cancels pending
          specialists and raises :class:`RunHalted` (Req 8.8).
        """
        run = self._check_active(run_id)
        if run.state != RunState.INVESTIGATING or run.scope is None:
            self.transition(run_id, "findings_collected")  # raises IllegalTransition
        scope = run.scope
        token = self._aux[run_id].token
        timeout = self.config.thresholds.specialist_timeout_s if timeout_s is None else timeout_s

        categories = list(dict.fromkeys([*EVIDENCE_CATEGORIES, *specialists.keys()]))
        executor = ThreadPoolExecutor(max_workers=max(1, len(categories)), thread_name_prefix="i2f-spec")
        loop = asyncio.get_running_loop()

        async def call(category: str) -> FindingSet:
            spec = specialists[category]
            if inspect.iscoroutinefunction(spec) or inspect.iscoroutinefunction(
                getattr(spec, "__call__", None)
            ):
                result = await spec(scope, token)
            else:
                result = await loop.run_in_executor(executor, spec, scope, token)
                if inspect.isawaitable(result):
                    result = await result
            if not isinstance(result, FindingSet):
                raise TypeError(f"specialist returned {type(result).__name__}, not FindingSet")
            return result

        results: dict[str, FindingSet | Unavailable] = {}
        tasks: dict[asyncio.Task, str] = {}
        try:
            for category in categories:
                if category not in specialists:
                    results[category] = Unavailable(category=category, reason="no specialist configured")
                    continue
                self._audit(
                    run_id, AuditKind.AGENT_INVOKED, {"category": category, "timeout_s": timeout}
                )
                tasks[asyncio.ensure_future(asyncio.wait_for(call(category), timeout))] = category

            pending = set(tasks)
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    category = tasks[task]
                    exc = None if task.cancelled() else task.exception()
                    if isinstance(exc, RunHalted) or task.cancelled():
                        # A specialist observed the cancellation token: the run is halted.
                        for p in pending:
                            p.cancel()
                        if not self.is_halted(run_id):
                            self.halt(run_id, "specialist cancelled")
                        raise RunHalted(run_id, self._aux[run_id].halt_reason)
                    if isinstance(exc, MaskingError):
                        for p in pending:
                            p.cancel()
                        self.halt(
                            run_id,
                            f"masking failure in {category} specialist: {exc}"
                            if str(exc) else f"masking failure in {category} specialist",
                        )
                        raise RunHalted(run_id, self._aux[run_id].halt_reason)
                    if exc is None:
                        results[category] = task.result()
                    else:
                        results[category] = self._record_failure(run_id, category, exc, timeout)
                if self.is_halted(run_id):  # halted elsewhere (e.g. by the model gateway)
                    for p in pending:
                        p.cancel()
                    raise RunHalted(run_id, self._aux[run_id].halt_reason)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            executor.shutdown(wait=False, cancel_futures=True)

        ordered = {c: results[c] for c in categories}
        self.transition(run_id, "findings_collected", findings=ordered)
        return ordered

    def _record_failure(
        self, run_id: str, category: str, exc: BaseException, timeout: float
    ) -> Unavailable:
        adapter_name: str | None = None
        if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
            kind, reason = "timeout", f"timed out after {timeout:g}s"
        elif isinstance(exc, AdapterError):
            # AdapterError already substitutes "unknown adapter" / "unknown reason".
            kind, adapter_name, reason = "adapter_error", exc.adapter_name, exc.reason
            self._audit(
                run_id,
                AuditKind.ADAPTER_ERROR,
                {"category": category, "adapter_name": adapter_name, "reason": reason},
            )
        else:
            message = str(exc).strip()
            kind = "exception"
            reason = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
        payload: dict[str, Any] = {"category": category, "failure": kind, "reason": reason}
        if adapter_name is not None:
            payload["adapter_name"] = adapter_name
        self._audit(run_id, AuditKind.SPECIALIST_FAILED, payload)
        return Unavailable(category=category, reason=reason, adapter_name=adapter_name)

    # ------------------------------------------------------------------ RCA

    def submit_rca(self, run_id: str, rca_doc: Any) -> RcaSubmission:
        """Validate a generated RCA (Req 7.3-7.5).

        The controller fills ``unavailable_evidence_categories`` from failed specialists
        (Req 2.7) and checks ``run_id`` / ``incident_id`` before validation. Up to
        :data:`MAX_RCA_ATTEMPTS` submissions are accepted: failures before the last
        return ``regenerate``; the last failure records ``rca_validation_failed``
        (errors swallowed) and stores the partial RCA marked ``invalid``.
        """
        if self.validator is None:
            raise RunControllerError("no RCA validator configured")
        run = self._check_active(run_id)
        if run.state != RunState.SYNTHESISING:
            raise IllegalTransition(run_id, run.state, "submit_rca")
        if run.rca is not None:
            raise RunControllerError(f"run {run_id}: RCA already finalised")

        aux = self._aux[run_id]
        with self._lock:
            aux.rca_attempts += 1
            attempt = aux.rca_attempts
        unavailable = self.failed_categories(run_id)

        doc: Any = copy.deepcopy(rca_doc)
        if isinstance(doc, dict):
            submitted = doc.get("unavailable_evidence_categories")
            merged = set(unavailable)
            if isinstance(submitted, list):
                merged.update(x for x in submitted if isinstance(x, str))
            doc["unavailable_evidence_categories"] = sorted(merged)

        errors = [_error_dict(e) for e in self.validator.validate(doc)]
        if isinstance(doc, Mapping):
            for field, expected in (("run_id", run_id), ("incident_id", run.incident.incident_id)):
                if field in doc and doc[field] != expected:
                    errors.append(
                        {"rule": "run_identity", "path": f"/{field}",
                         "message": f"{field} must be {expected!r}"}
                    )

        if not errors:
            doc["validity"] = "valid"
            self.update_run(run_id, rca=doc)
            self._audit(
                run_id, AuditKind.TOOL_CALL,
                {"tool": "submit_rca", "attempt": attempt, "result": "accepted"},
            )
            return RcaSubmission(
                status="accepted", attempt=attempt,
                attempts_remaining=MAX_RCA_ATTEMPTS - attempt, errors=[], validity="valid",
            )

        if attempt < MAX_RCA_ATTEMPTS:
            self._audit(
                run_id, AuditKind.TOOL_CALL,
                {"tool": "submit_rca", "attempt": attempt, "result": "regenerate",
                 "error_count": len(errors)},
            )
            return RcaSubmission(
                status="regenerate", attempt=attempt,
                attempts_remaining=MAX_RCA_ATTEMPTS - attempt, errors=errors,
            )

        # Final failure: record errors (best effort) then present as invalid regardless.
        audit_recorded = True
        try:
            self.audit.append(
                run_id, AuditKind.RCA_VALIDATION_FAILED, CONTROLLER_ACTOR,
                {"attempts": attempt, "errors": errors},
            )
        except MaskingError as exc:
            # A masking failure still halts the run (Req 8.8 outranks presentation).
            self.halt(run_id, f"masking failure in audit: {exc}" if str(exc) else "masking failure in audit")
            raise RunHalted(run_id, aux.halt_reason) from None
        except Exception:  # noqa: BLE001 - Req 7.5: presentation must not depend on audit
            audit_recorded = False

        partial: dict[str, Any] = dict(doc) if isinstance(doc, Mapping) else {}
        listed = partial.get("unavailable_evidence_categories")
        merged = set(unavailable)
        if isinstance(listed, list):
            merged.update(x for x in listed if isinstance(x, str))
        partial.update(
            {
                "run_id": run_id,
                "incident_id": run.incident.incident_id,
                "validity": "invalid",
                "recommendation": "manual_investigation",
                "unavailable_evidence_categories": sorted(merged),
            }
        )
        self.update_run(run_id, rca=partial)
        return RcaSubmission(
            status="invalid", attempt=attempt, attempts_remaining=0, errors=errors,
            validity="invalid", audit_recorded=audit_recorded,
        )

    def route_after_rca(self, run_id: str) -> Literal["draft_fix", "manual_investigation"]:
        """Route on validity and the confidence threshold (Req 2.8, 2.9).

        Valid and ``confidence >= thresholds.confidence`` -> DRAFTING_FIX; otherwise
        AWAITING_APPROVAL with ``recommendation: manual_investigation``.
        """
        run = self._check_active(run_id)
        if run.state != RunState.SYNTHESISING or run.rca is None:
            raise IllegalTransition(run_id, run.state, "route_after_rca")
        rca = dict(run.rca)
        threshold = self.config.thresholds.confidence
        confidence = rca.get("confidence")
        if rca.get("validity") != "valid":
            route, event = "manual_investigation", "rca_invalid"
        elif (
            isinstance(confidence, (int, float))
            and not isinstance(confidence, bool)
            and confidence >= threshold
        ):
            route, event = "draft_fix", "rca_confident"
        else:
            route, event = "manual_investigation", "rca_low_confidence"
        rca["recommendation"] = route
        self._audit(
            run_id, AuditKind.TOOL_CALL,
            {"tool": "route_after_rca", "route": route, "confidence": confidence,
             "threshold": threshold, "validity": rca.get("validity")},
        )
        self.transition(run_id, event, rca=rca)
        return route  # type: ignore[return-value]
