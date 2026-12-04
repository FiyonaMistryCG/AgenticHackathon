"""Scripted demo provider: deterministic stand-in for a Foundation_Model (demo/CI only).

**This is not a model.** :class:`ScriptedDemoProvider` replies to the headless protocol
with tool calls chosen by fixed rules, so the whole pipeline (tool boundary, masking,
audit, RCA validation, fix verification, Approval_Gate, draft PR) can be demonstrated
and tested offline when no Foundation_Model endpoint is available. Its replies are
recorded as replay fixtures (``i2f run --scripted-demo ... --record-fixtures ...``) and
replayed with the ``replay`` provider.

What is scripted and what is not:

* Specialists are generic. They call the deterministic analyzers through the normal
  tools and turn the (masked) results into FindingSets: top error signatures with a
  sample stack, the earliest failing span, dead-letter groups (plus a contract check
  for deserialisation failures), and the ranked commits with a diff excerpt. Evidence
  identifiers are always taken from tool results, never invented.
* The narrative that a model would write (failure category, root-cause statement,
  alternatives, confidence, recommended fix) and the Draft_Fix patch come from a
  per-incident **scenario file** authored by the kit developers with knowledge of the
  seeded defect. Scenario files live with the fixtures (``tests/fixtures/replay/
  scenarios/``), are read only by this provider, and are never reachable through
  ``i2f-tools``. Results produced this way demonstrate the kit, not model accuracy.

Every reply is labelled with model ID :data:`SCRIPTED_MODEL_ID` so RCA reports and
draft PRs built from it say so.

The provider only sees what the gateway sends: masked messages. It parses the
``Tool result:`` messages the headless runner appends after each call.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..config import ConfigError
from .types import Message, ModelParams, ModelResponse

__all__ = [
    "SCRIPTED_MODEL_ID",
    "SCRIPTED_LABEL",
    "Scenario",
    "ScriptedDemoProvider",
    "load_scenarios",
]

SCRIPTED_MODEL_ID = "scripted-demo-v1"
SCRIPTED_LABEL = "scripted demo fixture (authored by the kit developers; not Foundation_Model output)"

RUN_ALIAS = "<RUN_ID>"  # mirrors incident_to_fix.headless.RUN_ALIAS (no import cycle)

_AGENT_RE = re.compile(r"^#\s+(i2f-[a-z-]+)", re.MULTILINE)
_MODEL_ID_RE = re.compile(r'model_id "([^"]+)"')
_TYPE_RE = re.compile(r"type '([A-Za-z_][\w.]*)'")

#: OrderPlaced v1 wire contract, as a model would reconstruct it from the consumer's
#: error ("could not be mapped to any .NET member contained in type ...OrderPlaced").
ORDER_PLACED_V1_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["orderId", "customerId", "items", "totalAmount", "currency", "placedAt"],
    "properties": {
        "orderId": {"type": "string"},
        "customerId": {"type": "string"},
        "items": {"type": "array", "minItems": 1},
        "couponCode": {"type": ["string", "null"]},
        "totalAmount": {"type": "number"},
        "currency": {"type": "string"},
        "placedAt": {"type": "string"},
    },
}


# --------------------------------------------------------------------------- scenarios


@dataclass(frozen=True)
class Scenario:
    """Per-incident narrative and Draft_Fix authored by the kit developers."""

    incident_id: str
    rca: Mapping[str, Any]
    fix: Mapping[str, Any] | None = None
    patch: str | None = None
    source: Path | None = None


def load_scenarios(directory: str | Path) -> dict[str, Scenario]:
    """Load ``*.yaml`` scenario files; ``fix.patch_file`` is resolved next to the file."""
    root = Path(directory)
    if not root.is_dir():
        raise ConfigError(f"scenario directory not found: {root}")
    out: dict[str, Scenario] = {}
    for path in sorted(root.glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        iid = doc.get("incident_id")
        rca = doc.get("rca")
        if not isinstance(iid, str) or not isinstance(rca, Mapping):
            raise ConfigError(f"invalid scenario file: {path.name}")
        fix = doc.get("fix")
        patch = None
        if isinstance(fix, Mapping) and fix.get("patch_file"):
            patch = (path.parent / str(fix["patch_file"])).read_text(encoding="utf-8")
            patch = patch.replace("\r\n", "\n")
        out[iid] = Scenario(iid, rca, fix if isinstance(fix, Mapping) else None, patch, path)
    if not out:
        raise ConfigError(f"no scenario files in {root}")
    return out


# --------------------------------------------------------------------------- parsing


def _call(tool: str, **arguments: Any) -> str:
    return json.dumps({"tool": tool, "arguments": arguments}, ensure_ascii=False)


@dataclass
class _Turn:
    tool: str | None
    arguments: dict[str, Any]
    ok: bool = False
    data: Any = None


def _parse_result(text: str) -> tuple[bool, Any]:
    body = text.split("Tool result:\n", 1)[-1]
    head, _, rest = body.partition("\n")
    try:
        env = json.loads(head)
    except ValueError:
        return False, None
    if not env.get("ok"):
        return False, env
    if env.get("untrusted"):
        start = rest.find(">\n")
        end = rest.rfind("\n</untrusted-data>")
        if start < 0 or end < 0:
            return True, None
        try:
            return True, json.loads(rest[start + 2:end])
        except ValueError:
            return True, None
    return True, env.get("data")


def _history(messages: Sequence[Message]) -> list[_Turn]:
    """Tool calls made so far (assistant replies) with their parsed results."""
    turns: list[_Turn] = []
    for i, m in enumerate(messages):
        if m.role != "assistant":
            continue
        try:
            doc = json.loads(m.content)
        except ValueError:
            doc = {}
        turn = _Turn(doc.get("tool"), dict(doc.get("arguments") or {}))
        nxt = messages[i + 1] if i + 1 < len(messages) else None
        if nxt is not None and nxt.role == "user" and nxt.content.startswith("Tool result:"):
            turn.ok, turn.data = _parse_result(nxt.content)
        turns.append(turn)
    return turns


def _last(turns: list[_Turn], tool: str) -> _Turn | None:
    for t in reversed(turns):
        if t.tool == tool:
            return t
    return None


def _called(turns: list[_Turn], tool: str) -> bool:
    return _last(turns, tool) is not None


def _short(text: Any, limit: int = 240) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[: limit - 3] + "..."


# --------------------------------------------------------------------------- provider


@dataclass
class ScriptedDemoProvider:
    """Rule-based replies for the five headless agents (see module docstring)."""

    scenarios: Mapping[str, Scenario]
    model_id: str = SCRIPTED_MODEL_ID
    name: str = "scripted_demo"
    calls: int = field(default=0, init=False)

    @classmethod
    def from_dir(cls, directory: str | Path) -> ScriptedDemoProvider:
        return cls(load_scenarios(directory))

    def complete(self, messages: Sequence[Message], params: ModelParams) -> ModelResponse:
        self.calls += 1
        system = messages[0].content if messages else ""
        m = _AGENT_RE.search(system)
        agent = m.group(1) if m else ""
        turns = _history(messages)
        handler = {
            "i2f-log-trace-analyst": self._log_trace,
            "i2f-dlq-inspector": self._dlq,
            "i2f-change-correlator": self._change,
            "i2f-orchestrator": self._orchestrator,
            "i2f-fix-drafter": self._fix,
        }.get(agent)
        if handler is None:
            content = json.dumps({"done": True, "summary": "unknown agent"})
        else:
            content = handler(messages, turns)
        return ModelResponse(content=content, model_id=self.model_id, finish_reason="stop")

    # ------------------------------------------------------------------ specialists

    def _log_trace(self, messages: Sequence[Message], turns: list[_Turn]) -> str:
        for tool, args in (("group_error_signatures", {}), ("first_failing_span", {}),
                           ("get_logs", {"limit": 200})):
            if not _called(turns, tool):
                return _call(tool, **args)
        sig = _last(turns, "group_error_signatures")
        ffs = _last(turns, "first_failing_span")
        logs_t = _last(turns, "get_logs")
        groups = list((sig.data or {}).get("groups") or []) if sig and sig.ok else []
        spans = list((ffs.data or {}).get("first_failing_spans") or []) if ffs and ffs.ok else []
        logs = {e.get("id"): e for e in ((logs_t.data or {}).get("logs") or [])} \
            if logs_t and logs_t.ok else {}
        findings: list[dict[str, Any]] = []
        n = 0
        for g in sorted(groups, key=lambda g: -int(g.get("count") or 0))[:2]:
            s = g.get("signature") or {}
            refs = [r for r in g.get("evidence_refs") or [] if isinstance(r, str)]
            known = sorted((logs[r] for r in refs if r in logs), key=lambda e: str(e.get("ts")))
            chosen = [e["id"] for e in known[:2]] or sorted(refs)[:2]
            if not chosen:
                continue
            sample = known[0] if known else {}
            evidence = []
            for rid in chosen:
                n += 1
                entry = logs.get(rid, {})
                evidence.append({"id": f"T{n}", "source_type": "log", "source_id": rid,
                                 "excerpt": _short(entry.get("message") or s.get("message"))})
            data: dict[str, Any] = {"exception_type": s.get("exception_type"),
                                    "component": s.get("component"), "count": g.get("count")}
            if sample.get("stack"):
                data["stack_frames"] = list(sample["stack"])
            if sample.get("ts"):
                data["first_seen"] = sample["ts"]
            findings.append({
                "category": "telemetry",
                "summary": _short(f"{g.get('count')} error log entries with "
                                  f"{s.get('exception_type')} in {s.get('component')}: "
                                  f"{s.get('message')}"),
                "evidence": evidence, "data": data,
            })
        if spans:
            first = sorted(spans, key=lambda s: str(s.get("start")))[0]
            n += 1
            findings.append({
                "category": "telemetry",
                "summary": _short(f"{len(spans)} failing traces; the first failing span is "
                                  f"{first.get('service')} '{first.get('operation')}': "
                                  f"{first.get('status_description')}"),
                "evidence": [{"id": f"T{n}", "source_type": "span",
                              "source_id": f"{first.get('trace_id')}:{first.get('span_id')}",
                              "excerpt": _short(first.get("status_description"))}],
                "data": {"service": first.get("service"), "operation": first.get("operation"),
                         "status_description": first.get("status_description"),
                         "start": first.get("start"), "failing_traces": len(spans)},
            })
        fs: dict[str, Any] = {"category": "telemetry", "findings": findings}
        if not findings:
            fs["empty_reason"] = "no telemetry in scope"
        return _call("submit_findings", category="telemetry", findings=fs)

    def _dlq(self, messages: Sequence[Message], turns: list[_Turn]) -> str:
        if not _called(turns, "group_dlq"):
            return _call("group_dlq")
        grouped = _last(turns, "group_dlq")
        groups = list((grouped.data or {}).get("groups") or []) if grouped and grouped.ok else []
        groups.sort(key=lambda g: -int(g.get("count") or 0))
        top = groups[0] if groups else None
        contract: _Turn | None = _last(turns, "validate_message_contract")
        if (top is not None and contract is None
                and top.get("dead_letter_reason") == "DeserializationFailed"
                and "OrderPlaced" in str(top.get("dead_letter_error_description"))
                and top.get("message_ids")):
            return _call("validate_message_contract", message_id=top["message_ids"][0],
                         contract_schema=ORDER_PLACED_V1_SCHEMA)
        findings: list[dict[str, Any]] = []
        n = 0
        for g in groups[:2]:
            ids = [m for m in g.get("message_ids") or [] if isinstance(m, str)][:2]
            if not ids:
                continue
            desc = g.get("dead_letter_error_description")
            evidence = []
            for mid in ids:
                n += 1
                evidence.append({"id": f"D{n}", "source_type": "dlq_message", "source_id": mid,
                                 "excerpt": _short(f"{g.get('dead_letter_reason')}: {desc}")})
            lo, hi = (list(g.get("delivery_count_range") or [None, None]) + [None, None])[:2]
            data: dict[str, Any] = {
                "dead_letter_reason": g.get("dead_letter_reason"),
                "dead_letter_error_description": desc, "count": g.get("count"),
                "delivery_count_range": [lo, hi], "entity": g.get("entities") or [],
            }
            types = _TYPE_RE.findall(str(desc or ""))
            if types:
                data["type"] = types
            if g is top and contract is not None and contract.ok and contract.data:
                data["contract"] = "OrderPlaced v1"
                data["failing_fields"] = contract.data.get("failing_fields") or []
            summary = (f"{g.get('count')} messages dead-lettered on "
                       f"{', '.join(g.get('entities') or [])} with {g.get('dead_letter_reason')} "
                       f"(delivery count {lo}-{hi}): {desc}")
            if data.get("failing_fields"):
                summary += "; contract check fails at " + ", ".join(
                    str(f.get("pointer", f)) if isinstance(f, Mapping) else str(f)
                    for f in data["failing_fields"])
            findings.append({"category": "dead_letter", "summary": _short(summary, 400),
                             "evidence": evidence, "data": data})
        fs: dict[str, Any] = {"category": "dead_letter", "findings": findings}
        if not findings:
            fs["empty_reason"] = "no dead-lettered messages in scope"
        return _call("submit_findings", category="dead_letter", findings=fs)

    def _change(self, messages: Sequence[Message], turns: list[_Turn]) -> str:
        if not _called(turns, "rank_commits"):
            return _call("rank_commits")
        ranked = _last(turns, "rank_commits")
        cands = list((ranked.data or {}).get("candidates") or []) if ranked and ranked.ok else []
        if cands and not _called(turns, "get_diff_excerpt"):
            top = cands[0]
            return _call("get_diff_excerpt", commit_id=top["commit_id"],
                         paths=list(top.get("changed_files") or [])[:4], max_chars=1500)
        diff_t = _last(turns, "get_diff_excerpt")
        diff = (diff_t.data or {}).get("diff") if diff_t and diff_t.ok else None
        findings = []
        for c in cands[:3]:
            terms = [t for t in c.get("matched_terms") or [] if isinstance(t, str) and t]
            excerpt = diff if (c is cands[0] and diff) else "matched: " + ", ".join(terms)
            findings.append({
                "category": "change",
                "summary": _short(f"Commit {c['commit_id'][:12]} (rank {c.get('rank')}, overlap "
                                  f"{c.get('score')}) touches {', '.join(terms)}"),
                "evidence": [{"id": f"C{c.get('rank')}", "source_type": "commit",
                              "source_id": c["commit_id"], "excerpt": _short(excerpt, 1500)}],
                "data": {k: c.get(k) for k in ("commit_id", "rank", "score", "timestamp",
                                               "changed_files", "matched_terms")},
            })
        fs: dict[str, Any] = {"category": "change", "findings": findings}
        if not findings:
            fs["empty_reason"] = (ranked.data or {}).get("empty_reason") if ranked else None
            fs["empty_reason"] = fs["empty_reason"] or "no changes in look-back window"
        return _call("submit_findings", category="change", findings=fs)

    # ------------------------------------------------------------------ orchestrator

    def _orchestrator(self, messages: Sequence[Message], turns: list[_Turn]) -> str:
        run_t = _last(turns, "get_run")
        if run_t is None or not run_t.ok:
            return _call("get_run")
        run = run_t.data or {}
        incident = run.get("incident") or {}
        scenario = self.scenarios.get(str(incident.get("incident_id")))
        if scenario is None:
            return json.dumps({"done": True, "summary": "no scenario for this incident"})
        task = next((m.content for m in messages if m.role == "user"), "")
        mm = _MODEL_ID_RE.search(task)
        model_id = mm.group(1) if mm else self.model_id
        return _call("submit_rca", rca=self._build_rca(run, scenario, model_id))

    def _build_rca(self, run: Mapping[str, Any], sc: Scenario, model_id: str) -> dict[str, Any]:
        findings = run.get("findings") or {}

        def items(category: str) -> list[dict[str, Any]]:
            fs = findings.get(category) or {}
            return list(fs.get("findings") or []) if isinstance(fs, Mapping) else []

        evidence: list[dict[str, Any]] = []
        by_cat: dict[str, list[str]] = {}
        seen: set[tuple[str, str]] = set()

        def add(category: str, ev: Mapping[str, Any]) -> str | None:
            key = (str(ev.get("source_type")), str(ev.get("source_id")))
            if key in seen:
                return None
            seen.add(key)
            eid = f"E{len(evidence) + 1}"
            evidence.append({"id": eid, "source_type": key[0], "source_id": key[1],
                             "excerpt": str(ev.get("excerpt") or "")})
            by_cat.setdefault(category, []).append(eid)
            return eid

        timeline: list[dict[str, Any]] = []
        for f in items("telemetry"):
            ids = [add("telemetry", ev) for ev in (f.get("evidence") or [])[:2]]
            ids = [i for i in ids if i]
            data = f.get("data") or {}
            ts = data.get("first_seen") or data.get("start")
            if ts and ids:
                timeline.append({"ts": ts, "event": _short(f.get("summary"), 200),
                                 "evidence_ids": ids[:1]})
        for f in items("dead_letter")[:1]:
            for ev in (f.get("evidence") or [])[:2]:
                add("dead_letter", ev)
        change = items("change")
        top_commit = None
        if change:
            top = change[0]
            data = top.get("data") or {}
            top_commit = data.get("commit_id")
            ids = [add("change", ev) for ev in (top.get("evidence") or [])[:1]]
            ids = [i for i in ids if i]
            if data.get("timestamp") and ids:
                timeline.append({"ts": data["timestamp"],
                                 "event": f"Commit {str(top_commit)[:12]} lands "
                                          f"({', '.join(data.get('matched_terms') or [])})",
                                 "evidence_ids": ids})
        if incident_ts := (run.get("incident") or {}).get("timestamp"):
            timeline.append({"ts": incident_ts, "event": "Incident reported", "evidence_ids": []})
        timeline.sort(key=lambda t: str(t["ts"]))

        rc = sc.rca
        cite: list[str] = []
        for cat in rc.get("cite") or ["dead_letter", "telemetry", "change"]:
            cite.extend(by_cat.get(cat, [])[:1])
        for cat_ids in by_cat.values():  # at least two citations (Req 6.3)
            for eid in cat_ids:
                if len(cite) >= 2:
                    break
                if eid not in cite:
                    cite.append(eid)
        short = str(top_commit)[:12] if top_commit else "(none)"

        def fill(text: Any) -> str:
            return str(text or "").replace("{top_commit}", short)

        suspected = []
        for f in change:
            d = f.get("data") or {}
            terms = [t for t in d.get("matched_terms") or [] if isinstance(t, str) and t]
            suspected.append({
                "commit_id": d.get("commit_id"), "rank": d.get("rank"),
                "rationale": "Changes " + ", ".join(terms) + ", which the telemetry and "
                             "dead-letter findings name.",
                "matched_terms": terms,
            })
        confidence = float(rc.get("confidence", 0.5))
        return {
            "schema_version": "1.0",
            "run_id": RUN_ALIAS,
            "incident_id": (run.get("incident") or {}).get("incident_id"),
            "ai_generated": True,
            "model_id": model_id,
            "validity": "valid",
            "summary": fill(rc.get("summary")),
            "failure_category": rc.get("failure_category"),
            "root_cause": {"statement": fill(rc.get("statement")), "evidence_ids": cite},
            "affected_components": list(rc.get("affected_components") or []),
            "timeline": timeline,
            "evidence": evidence,
            "alternative_hypotheses": [
                {"hypothesis": fill(a.get("hypothesis")),
                 "rejected_because": fill(a.get("rejected_because"))}
                for a in rc.get("alternative_hypotheses") or []
            ],
            "confidence": confidence,
            "suspected_commits": suspected,
            "recommended_fix": {
                "description": fill((rc.get("recommended_fix") or {}).get("description")),
                "files": list((rc.get("recommended_fix") or {}).get("files") or []),
            },
            "unavailable_evidence_categories": sorted(run.get("unavailable_categories") or []),
            "recommendation": "draft_fix" if confidence >= 0.6 else "manual_investigation",
        }

    # ------------------------------------------------------------------ fix drafter

    def _fix(self, messages: Sequence[Message], turns: list[_Turn]) -> str:
        task = next((m.content for m in messages if m.role == "user"), "")
        m = re.search(r'"incident_id":\s*"([^"]+)"', task)
        scenario = self.scenarios.get(m.group(1)) if m else None
        if scenario is None or not scenario.patch:
            return json.dumps({"done": True, "summary": "no scripted fix for this incident"})
        fix = scenario.fix or {}
        read = fix.get("read_file")
        if read and not _called(turns, "read_source_file"):
            return _call("read_source_file", path=read)
        if not _called(turns, "propose_patch"):
            return _call("propose_patch", patch=scenario.patch)
        if not _called(turns, "verify_fix"):
            return _call("verify_fix")
        return _call("submit_fix")
