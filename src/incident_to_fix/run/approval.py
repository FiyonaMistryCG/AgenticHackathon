"""Approval gate, external-write guard, draft-PR publishing, scripted approver.

Requirements 9.6, 9.7, 10.1-10.6, 12.9, 17.1.

Flow (all state changes go through :meth:`RunController.transition`)::

    submit_fix()        DRAFTING_FIX      -> AWAITING_APPROVAL   (fix_ready)
    request_approval()  AWAITING_APPROVAL                         audit approval_requested
    decide(approve)     AWAITING_APPROVAL -> APPROVED
    decide(reject)      AWAITING_APPROVAL -> CLOSED_REJECTED      audit run_closed, no writes
    decide(request_changes)
                        AWAITING_APPROVAL -> REVISING -> AWAITING_APPROVAL (revision_ready)
    publish()           APPROVED -> PUBLISHING -> CLOSED_PUBLISHED | FAILED

Safety invariants:

* :class:`ExternalWriteGuard` reads the run state from the controller (never from the
  caller) and refuses every write unless the run is ``PUBLISHING``. ``PUBLISHING`` is
  reachable only from ``APPROVED``, which is reachable only through a recorded
  ``approve`` decision. ``publish`` additionally checks that the latest recorded
  decision is ``approve``.
* Every pull-request write goes through :class:`GuardedPullRequestAdapter`; the wrapped
  adapter is never exposed. Pull requests are always drafts (``DraftPrRequest.draft``
  is ``Literal[True]``) and there is no merge / mark-ready path (Req 9.7).
* There is no configuration option or parameter that skips the gate (Req 10.6). The
  :class:`ScriptedApprover` used by the evaluation harness submits an ordinary
  ``approve`` decision through :meth:`ApprovalGate.decide` (Req 12.9).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from ..adapters.base import DraftPrRequest, PrRef, PullRequestAdapter
from ..masking import MaskingError
from ..models import ApprovalDecision, AuditKind, CommandResult, DraftFix, Run, RunState
from ..rca.render import render_markdown
from .controller import IllegalTransition, RunController, RunControllerError, RunHalted

__all__ = [
    "SCRIPTED_APPROVER_ID",
    "ApprovalDecisionError",
    "ApprovalGate",
    "ApprovalPacket",
    "ExternalWriteBlocked",
    "ExternalWriteGuard",
    "GuardedPullRequestAdapter",
    "PublishResult",
    "Revision",
    "Reviser",
    "ScriptedApprover",
    "build_pr_description",
]

GATE_ACTOR = "approval-gate"
SCRIPTED_APPROVER_ID = "eval-harness"


# --------------------------------------------------------------------------- errors


class ApprovalDecisionError(RunControllerError, ValueError):
    """The decision payload is not exactly approve/reject/request_changes + approver (Req 10.3)."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("invalid approval decision: " + "; ".join(errors))
        self.errors = errors


class ExternalWriteBlocked(RunControllerError):
    """An external write was attempted while the run is not PUBLISHING (Req 10.2)."""

    def __init__(self, run_id: str, action: str, state: RunState) -> None:
        super().__init__(f"run {run_id}: external write {action!r} blocked in state {state}")
        self.run_id = run_id
        self.action = action
        self.state = state


# --------------------------------------------------------------------------- models


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ApprovalPacket(_Frozen):
    """What the Human_Approver sees at the gate (Req 10.1)."""

    run_id: str
    incident_id: str
    rca: dict[str, Any]
    rca_markdown: str
    diff: str | None
    test_results: dict[str, Any] | None
    verification: Literal["verified", "unverified"] | None
    confidence: float | None
    validity: str | None
    recommendation: str | None


class PublishResult(_Frozen):
    run_id: str
    status: Literal["published", "failed", "nothing_to_publish"]
    branch: str | None = None
    pr: PrRef | None = None
    error: str | None = None


class Revision(_Frozen):
    """Output of a revision round triggered by ``request_changes`` (Req 10.4)."""

    rca: dict[str, Any] | None = None
    draft_fix: DraftFix | None = None


class Reviser(Protocol):
    """Routes the approver's comment to the Fix_Drafter or the specialists.

    ``target`` is ``"fix_drafter"`` when the run has a Draft_Fix, else ``"specialists"``.
    """

    def __call__(self, run: Run, target: str, comment: str | None) -> Revision: ...


# --------------------------------------------------------------------------- guard


class ExternalWriteGuard:
    """Permits external writes only while the controller reports ``PUBLISHING``."""

    def __init__(self, controller: RunController) -> None:
        self._controller = controller

    def check(self, run_id: str, action: str) -> None:
        run = self._controller.get_run(run_id)  # state from the controller, not the caller
        if run.state != RunState.PUBLISHING:
            try:
                self._controller._audit(  # noqa: SLF001 - same package seam
                    run_id,
                    AuditKind.TOOL_BLOCKED,
                    {"reason": "external_write_blocked", "action": action, "state": str(run.state)},
                )
            except Exception:  # noqa: BLE001 - the write is refused regardless
                pass
            raise ExternalWriteBlocked(run_id, action, run.state)

    def write(self, run_id: str, action: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run one external write under the guard and audit it as ``external_write``."""
        self.check(run_id, action)
        result = fn(*args, **kwargs)
        self._controller._audit(  # noqa: SLF001
            run_id, AuditKind.EXTERNAL_WRITE, {"action": action, "result": "ok"}
        )
        return result


class GuardedPullRequestAdapter:
    """Wraps a :class:`PullRequestAdapter`; every write is checked by the guard."""

    def __init__(self, inner: PullRequestAdapter, guard: ExternalWriteGuard) -> None:
        self._inner = inner
        self._guard = guard
        self.name = getattr(inner, "name", "pull-request")

    def create_branch(self, run_id: str, base: str, patch: str) -> str:
        return self._guard.write(run_id, "create_branch", self._inner.create_branch, run_id, base, patch)

    def open_draft_pr(self, request: DraftPrRequest) -> PrRef:
        if request.draft is not True:  # defence in depth; the model already forbids it
            raise ValueError("pull requests must be drafts")
        ref = self._guard.write(request.run_id, "open_draft_pr", self._inner.open_draft_pr, request)
        if ref.draft is not True:
            raise ValueError("adapter returned a non-draft pull request")
        return ref


# --------------------------------------------------------------------------- helpers


def _command_summary(result: CommandResult) -> dict[str, Any]:
    return {
        "command": result.command,
        "exit_code": result.exit_code,
        "succeeded": result.succeeded,
        "timed_out": result.timed_out,
        "duration_s": result.duration_s,
    }


def _test_results(fix: DraftFix) -> dict[str, Any]:
    return {
        "build": _command_summary(fix.build),
        "repro_without_fix": _command_summary(fix.repro_without_fix),
        "tests_with_fix": _command_summary(fix.tests_with_fix),
        "revisions": fix.revisions,
    }


def _status(result: CommandResult) -> str:
    return "passed" if result.succeeded else ("timed out" if result.timed_out else "failed")


def build_pr_description(run: Run) -> str:
    """Draft PR description: AI banner, RCA Markdown, test results, verification, run ID (Req 9.6, 17.1)."""
    rca = dict(run.rca or {})
    rca.setdefault("run_id", run.run_id)
    rca.setdefault("incident_id", run.incident.incident_id)
    model_id = rca.get("model_id") or "unknown"
    fix = run.draft_fix
    lines = [
        "> **AI-generated draft pull request.** Produced by the Incident-to-Fix kit; "
        "a human reviewer must review and decide whether to merge.",
        f"> Foundation model: {model_id}",
        f"> Incident run: {run.run_id}",
        "",
        f"Incident run identifier: `{run.run_id}`",
        f"Incident: {run.incident.incident_id}",
        "",
        "## Verification status",
        "",
        f"{fix.verification if fix else 'no draft fix'}",
        "",
        "## Test results",
        "",
    ]
    if fix is None:
        lines.append("None")
    else:
        lines += [
            f"- Build (`{fix.build.command}`): {_status(fix.build)} (exit {fix.build.exit_code})",
            f"- Reproduction test without fix (`{fix.repro_without_fix.command}`): "
            f"{_status(fix.repro_without_fix)} (exit {fix.repro_without_fix.exit_code}; expected to fail)",
            f"- Test suite with fix (`{fix.tests_with_fix.command}`): "
            f"{_status(fix.tests_with_fix)} (exit {fix.tests_with_fix.exit_code})",
            f"- Revisions: {fix.revisions}",
        ]
        if fix.verification == "unverified":
            output = (fix.tests_with_fix.stdout + "\n" + fix.tests_with_fix.stderr).strip()
            if not fix.build.succeeded:
                output = (fix.build.stdout + "\n" + fix.build.stderr).strip()
            if output:
                lines += ["", "Failing output:", "", "```text", output, "```"]
    lines += ["", "## Root-cause analysis", "", render_markdown(rca)]
    return "\n".join(lines).rstrip("\n") + "\n"


# --------------------------------------------------------------------------- gate


class ApprovalGate:
    """Mandatory human-in-the-loop gate and the only path to external writes."""

    def __init__(
        self,
        controller: RunController,
        pull_requests: PullRequestAdapter,
        *,
        reviser: Reviser | None = None,
        base_branch: str = "main",
        masker_for: Callable[[str], Any] | None = None,
    ) -> None:
        self.controller = controller
        self.guard = ExternalWriteGuard(controller)
        self._pr = GuardedPullRequestAdapter(pull_requests, self.guard)
        self._reviser = reviser
        self._base = base_branch
        self._masker_for = masker_for

    # ------------------------------------------------------------------ helpers

    def _audit(self, run_id: str, kind: AuditKind, payload: Mapping[str, Any]) -> None:
        self.controller._audit(run_id, kind, payload)  # noqa: SLF001 - halts on MaskingError

    def _require(self, run_id: str, state: RunState, event: str) -> Run:
        run = self.controller.get_run(run_id)
        if run.state == RunState.HALTED:
            raise RunHalted(run_id)
        if run.state != state:
            try:
                self._audit(
                    run_id, AuditKind.TOOL_BLOCKED,
                    {"reason": "illegal_transition", "state": str(run.state), "event": event},
                )
            except RunHalted:
                raise
            except Exception:  # noqa: BLE001 - the event is refused regardless
                pass
            raise IllegalTransition(run_id, run.state, event)
        return run

    @staticmethod
    def parse_decision(decision: ApprovalDecision | Mapping[str, Any]) -> ApprovalDecision:
        if isinstance(decision, ApprovalDecision):
            return decision
        if not isinstance(decision, Mapping):
            raise ApprovalDecisionError(["decision payload must be an object"])
        try:
            return ApprovalDecision.model_validate(dict(decision))
        except ValidationError as exc:
            raise ApprovalDecisionError(
                [f"{'.'.join(map(str, e['loc'])) or 'decision'}: {e['msg']}" for e in exc.errors()]
            ) from None

    # ------------------------------------------------------------------ fix -> gate

    def submit_fix(self, run_id: str, draft_fix: DraftFix) -> Run:
        """Attach the Draft_Fix and move DRAFTING_FIX -> AWAITING_APPROVAL."""
        self._require(run_id, RunState.DRAFTING_FIX, "fix_ready")
        if draft_fix.run_id != run_id:
            raise RunControllerError(f"draft fix belongs to run {draft_fix.run_id}, not {run_id}")
        return self.controller.transition(run_id, "fix_ready", draft_fix=draft_fix)

    def request_approval(self, run_id: str) -> ApprovalPacket:
        """Present RCA, diff, test results and confidence; the run waits here (Req 10.1)."""
        run = self._require(run_id, RunState.AWAITING_APPROVAL, "request_approval")
        rca = dict(run.rca or {})
        rca.setdefault("run_id", run.run_id)
        rca.setdefault("incident_id", run.incident.incident_id)
        fix = run.draft_fix
        confidence = rca.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            confidence = None
        packet = ApprovalPacket(
            run_id=run_id,
            incident_id=run.incident.incident_id,
            rca=rca,
            rca_markdown=render_markdown(rca),
            diff=fix.patch if fix else None,
            test_results=_test_results(fix) if fix else None,
            verification=fix.verification if fix else None,
            confidence=float(confidence) if confidence is not None else None,
            validity=rca.get("validity"),
            recommendation=rca.get("recommendation"),
        )
        self._audit(
            run_id,
            AuditKind.APPROVAL_REQUESTED,
            {
                "confidence": packet.confidence,
                "validity": packet.validity,
                "recommendation": packet.recommendation,
                "has_draft_fix": fix is not None,
                "verification": packet.verification,
            },
        )
        return packet

    # ------------------------------------------------------------------ decisions

    def decide(self, run_id: str, decision: ApprovalDecision | Mapping[str, Any]) -> Run:
        """Record exactly one of approve / reject / request_changes (Req 10.3-10.5)."""
        parsed = self.parse_decision(decision)  # invalid payloads never touch the run
        run = self._require(run_id, RunState.AWAITING_APPROVAL, parsed.decision)
        self._audit(
            run_id,
            AuditKind.APPROVAL_DECISION,
            {
                "decision": parsed.decision,
                "approver_id": parsed.approver_id,
                "comment": parsed.comment,
                "automated": parsed.automated,
            },
        )
        decisions = [*run.decisions, parsed]
        if parsed.decision == "approve":
            return self.controller.transition(run_id, "approve", decisions=decisions)
        if parsed.decision == "reject":
            run = self.controller.transition(run_id, "reject", decisions=decisions)
            self._audit(
                run_id, AuditKind.RUN_CLOSED,
                {"outcome": "rejected", "external_writes": 0, "approver_id": parsed.approver_id},
            )
            return run
        # request_changes
        run = self.controller.transition(run_id, "request_changes", decisions=decisions)
        if self._reviser is None:
            return run  # caller submits the revision via submit_revision()
        target = "fix_drafter" if run.draft_fix is not None else "specialists"
        self._audit(run_id, AuditKind.AGENT_INVOKED, {"revision_target": target})
        with self.controller.guard(run_id):  # a masking failure while revising halts the run
            revision = self._reviser(run, target, parsed.comment)
        return self.submit_revision(run_id, revision)

    def submit_revision(self, run_id: str, revision: Revision) -> Run:
        """Return revised output to the gate: REVISING -> AWAITING_APPROVAL (Req 10.4)."""
        run = self._require(run_id, RunState.REVISING, "revision_ready")
        updates: dict[str, Any] = {}
        if revision.rca is not None:
            updates["rca"] = dict(revision.rca)
        if revision.draft_fix is not None:
            if revision.draft_fix.run_id != run_id:
                raise RunControllerError("revised draft fix belongs to another run")
            updates["draft_fix"] = revision.draft_fix
        self._audit(
            run_id, AuditKind.TOOL_CALL,
            {"tool": "submit_revision", "rca_revised": "rca" in updates,
             "fix_revised": "draft_fix" in updates, "prior_decisions": len(run.decisions)},
        )
        return self.controller.transition(run_id, "revision_ready", **updates)

    # ------------------------------------------------------------------ publishing

    def _mask(self, run_id: str, text: str) -> str:
        if self._masker_for is None:
            return text
        with self.controller.guard(run_id):
            return self._masker_for(run_id).mask_text(text).text

    def publish(self, run_id: str) -> PublishResult:
        """Open a draft PR on a new branch; only from APPROVED (Req 9.6, 9.7, 10.2)."""
        run = self._require(run_id, RunState.APPROVED, "publish")
        if not run.decisions or run.decisions[-1].decision != "approve":
            raise RunControllerError(f"run {run_id}: no recorded approve decision")
        run = self.controller.transition(run_id, "publish")  # -> PUBLISHING

        if run.draft_fix is None:
            # Approved RCA without a fix (manual investigation): nothing to write.
            self.controller.transition(run_id, "published")
            self._audit(
                run_id, AuditKind.RUN_CLOSED,
                {"outcome": "approved_without_fix", "external_writes": 0},
            )
            return PublishResult(run_id=run_id, status="nothing_to_publish")

        branch: str | None = None
        try:
            description = self._mask(run_id, build_pr_description(run))
            branch = self._pr.create_branch(run_id, self._base, run.draft_fix.patch)
            title = f"[AI draft] {run.incident.incident_id}: fix for incident run {run_id}"
            ref = self._pr.open_draft_pr(
                DraftPrRequest(
                    run_id=run_id, branch=branch, base=self._base,
                    title=title, description=description,
                )
            )
        except (RunHalted, MaskingError):
            raise
        except Exception as exc:  # noqa: BLE001 - adapter or write failure
            reason = f"{type(exc).__name__}: {exc}".rstrip(": ")
            if not self.controller.is_halted(run_id):
                self.controller.transition(run_id, "publish_failed")
                try:
                    self._audit(run_id, AuditKind.RUN_FAILED, {"stage": "publish", "reason": reason})
                except Exception:  # noqa: BLE001
                    pass
            return PublishResult(run_id=run_id, status="failed", branch=branch, error=reason)

        self.controller.transition(run_id, "published")
        self._audit(
            run_id, AuditKind.RUN_CLOSED,
            {"outcome": "published", "branch": branch, "pr_id": ref.id, "draft": ref.draft},
        )
        return PublishResult(run_id=run_id, status="published", branch=branch, pr=ref)


# --------------------------------------------------------------------------- scripted approver


class ScriptedApprover:
    """Automated-mode approver for the evaluation harness (Req 12.9).

    Submits a normal ``approve`` decision through :meth:`ApprovalGate.decide`; it goes
    through the gate rather than around it, and is labelled ``automated=True``.
    """

    approver_id = SCRIPTED_APPROVER_ID

    def __init__(self, gate: ApprovalGate, comment: str | None = "automated evaluation run") -> None:
        self.gate = gate
        self.comment = comment

    def approve(self, run_id: str) -> Run:
        self.gate.request_approval(run_id)
        return self.gate.decide(
            run_id,
            ApprovalDecision(
                decision="approve", approver_id=self.approver_id,
                comment=self.comment, automated=True,
            ),
        )

    def approve_and_publish(self, run_id: str) -> PublishResult:
        self.approve(run_id)
        return self.gate.publish(run_id)
