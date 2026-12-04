"""Synthesise logs, OpenTelemetry spans and dead-lettered messages for one incident.

Input is a hand-written ``scenario.json`` from ``dataset/ground_truth/INC-00N/``; output
records use the kit's ``LogEntry`` / ``Span`` / ``DlqMessage`` shapes (as JSON-ready
dicts) plus span-level labels for every injected Sensitive_Data value.

Scenario semantics:

* ``traffic.failing_requests`` / ``healthy_requests`` requests are spread over the
  window. Failing requests start at ``timeline.onset_at`` and end before ``alert_at``;
  healthy requests span the whole window, or only the part before the onset when
  ``reproduction.orders_before_onset`` is set.
* Each symptom template carries ``per``: ``failing_request``, ``healthy_request``,
  ``delivery`` (once per delivery attempt of a failing message, up to the dead-letter
  delivery count) or ``window`` (every five minutes across the window).
* Span templates name their parent by operation. A parent missing from the same
  request is synthesised from the scenario's template for that operation with status
  ``UNSET`` (e.g. the healthy ``PlaceOrder`` span in INC-001). A consumer under a
  producer starts after the producer ends (asynchronous messaging).
* Logs are attached to the span of the same service they would be written in
  (``Kestrel`` -> server span, ``HttpClient`` handlers -> client span, otherwise the
  deepest internal/consumer span), and carry that span's trace and span IDs.
* ``sensitive_data_templates`` are emitted three times each between onset and alert
  (the second occurrence repeats the first one's values, so Mask_Token stability is
  exercised); ``dlq_body_field`` entries fill that body field with a fictional value.
"""

from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from .sensitive import ALL_CATEGORIES, SyntheticValues

__all__ = ["Alignment", "IncidentTelemetry", "synthesise_incident", "iso_ms", "parse_ts"]

MS = timedelta(milliseconds=1)
_PLACEHOLDER = re.compile(r"\{([A-Za-z_]+)\}")
_SENSITIVE_OCCURRENCES = 3
_WINDOW_LOG_EVERY = timedelta(minutes=5)

_PRICES = {
    "SKU-MUG-RED": Decimal("12.50"), "SKU-MUG-BLUE": Decimal("12.50"),
    "SKU-TEE-M": Decimal("19.99"), "SKU-TEE-L": Decimal("19.99"),
    "SKU-CAP-01": Decimal("15.00"), "SKU-BOTTLE-750": Decimal("24.00"),
}
_COUPONS = {"WELCOME10": Decimal(10), "SPRING15": Decimal(15), "STAFF25": Decimal(25)}

_DURATION_MS = {  # default (min, max) span durations by kind when the template has none
    "server": (18, 60), "internal": (8, 30), "producer": (2, 6), "consumer": (3, 10), "client": (15, 60),
}


# --------------------------------------------------------------------------- time helpers


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


def iso_ms(ts: datetime) -> str:
    ts = ts.astimezone(UTC)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _ms(ts: datetime) -> datetime:
    """Truncate to millisecond precision so serialised and in-memory times agree."""
    return ts.replace(microsecond=(ts.microsecond // 1000) * 1000)


# --------------------------------------------------------------------------- data


@dataclass(frozen=True)
class Alignment:
    """Optional fixed IDs so the rca-triage reference examples resolve to real artefacts."""

    first_dlq_message_number: int | None = None
    first_failing_trace_id: str | None = None
    # (service, operation, status) of a span in the first failing request -> span ID.
    first_failing_span_ids: dict[tuple[str, str, str], str] = field(default_factory=dict)
    # target log ID -> selector: ("level", "Error") or ("message_prefix", "MessagePump")
    log_ids: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass
class _Node:
    tmpl: dict[str, Any]
    span_id: str
    parent: _Node | None
    status: str
    implied: bool = False
    children: list[_Node] = field(default_factory=list)
    start: datetime | None = None
    end: datetime | None = None
    attrs: dict[str, str] = field(default_factory=dict)
    status_description: str | None = None

    @property
    def service(self) -> str:
        return self.tmpl["service"]

    @property
    def operation(self) -> str:
        return self.tmpl["operation"]

    @property
    def kind(self) -> str:
        return self.tmpl.get("kind", "internal")

    def depth(self) -> int:
        d, p = 0, self.parent
        while p is not None:
            d, p = d + 1, p.parent
        return d


@dataclass
class _Request:
    kind: str  # failing_request | healthy_request
    anchor: datetime
    trace_id: str = ""
    order_id: str = ""
    message_id: str | None = None
    customer: tuple[str, str] = ("", "")  # (customer_id, person name)
    connection_id: str = ""
    nodes: list[_Node] = field(default_factory=list)
    deliveries: list[list[_Node]] = field(default_factory=list)
    delivery_starts: list[datetime] = field(default_factory=list)
    producer_parent_id: str = ""


@dataclass
class IncidentTelemetry:
    logs: list[dict[str, Any]]
    spans: list[dict[str, Any]]
    dlq: list[dict[str, Any]]
    labels: list[dict[str, Any]]  # without label_id; file is relative to the dataset root
    first_failing_order_id: str | None


# --------------------------------------------------------------------------- synthesiser


class _Synth:
    def __init__(self, scenario: dict[str, Any], rng: random.Random, values: SyntheticValues,
                 alignment: Alignment) -> None:
        self.sc, self.rng, self.values, self.align = scenario, rng, values, alignment
        self.incident = scenario["incident_id"]
        tl = scenario["timeline"]
        self.onset = parse_ts(tl["onset_at"])
        self.alert = parse_ts(tl["alert_at"])
        self.window_start = self.alert - timedelta(minutes=int(tl["window_minutes"]))
        sym = scenario["symptoms"]
        self.span_tmpls: list[dict[str, Any]] = sym.get("spans") or []
        self.log_tmpls: list[dict[str, Any]] = sym.get("logs") or []
        self.dlq_tmpl: dict[str, Any] | None = sym.get("dlq")
        self.repro: dict[str, Any] = scenario.get("reproduction") or {}
        self.used_ids: set[str] = set()
        self.logs: list[tuple[dict[str, Any], list[tuple[int, int, str, str]]]] = []
        self.dlq: list[tuple[dict[str, Any], list[tuple[int, int, str, str]]]] = []
        self.span_nodes: list[tuple[_Request, _Node]] = []

    # -- random helpers

    def _hex(self, bits: int) -> str:
        while True:
            v = f"{self.rng.getrandbits(bits):0{bits // 4}x}"
            if v.strip("0") and v not in self.used_ids:
                self.used_ids.add(v)
                return v

    def _between(self, lo: datetime, hi: datetime) -> datetime:
        span_ms = max(int((hi - lo) / MS), 0)
        return lo + self.rng.randint(0, span_ms) * MS

    def _dur(self, tmpl: dict[str, Any]) -> timedelta:
        if "duration_ms" in tmpl:
            return (int(tmpl["duration_ms"]) + self.rng.randint(0, 2)) * MS
        lo, hi = _DURATION_MS.get(tmpl.get("kind", "internal"), (5, 20))
        if tmpl.get("status") == "ERROR" and tmpl.get("kind") in ("server", "internal"):
            lo, hi = max(lo // 2, 2), max(hi // 2, 4)
        return self.rng.randint(lo, hi) * MS

    # -- rendering

    def _render(self, template: str, ctx: dict[str, Any],
                sensitive: dict[str, str] | None = None) -> tuple[str, list[tuple[int, int, str, str]]]:
        out: list[str] = []
        labels: list[tuple[int, int, str, str]] = []
        pos, length = 0, 0
        for m in _PLACEHOLDER.finditer(template):
            lit = template[pos:m.start()]
            out.append(lit)
            length += len(lit)
            name = m.group(1)
            if name in ALL_CATEGORIES:
                if sensitive is None or name not in sensitive:
                    raise ValueError(f"{self.incident}: no value for sensitive placeholder {{{name}}}")
                value = sensitive[name]
                labels.append((length, length + len(value), name, value))
            else:
                if name not in ctx:
                    raise ValueError(f"{self.incident}: unknown placeholder {{{name}}} in {template!r}")
                value = str(ctx[name])
            out.append(value)
            length += len(value)
            pos = m.end()
        out.append(template[pos:])
        return "".join(out), labels

    # -- requests

    def _requests(self) -> list[_Request]:
        traffic = self.sc.get("traffic") or {}
        n_fail = int(traffic.get("failing_requests", 0))
        n_ok = int(traffic.get("healthy_requests", 0))
        last = self.alert - timedelta(seconds=10)
        fail = [self.onset] + [self._between(self.onset, last) for _ in range(max(n_fail - 1, 0))]
        fail = fail[:n_fail]
        ok_hi = self.onset - MS if self.repro.get("orders_before_onset") else last
        ok = [self._between(self.window_start, ok_hi) for _ in range(n_ok)]
        reqs = [_Request("failing_request", _ms(t)) for t in fail] + [_Request("healthy_request", _ms(t)) for t in ok]
        reqs.sort(key=lambda r: (r.anchor, r.kind))
        return reqs

    def _publishes(self, kind: str) -> bool:
        if kind == "healthy_request":
            return True
        kinds = {t.get("kind") for t in self.span_tmpls if t.get("per") in (kind, "delivery")}
        return self.dlq_tmpl is not None or bool(kinds & {"producer", "consumer"})

    def _delivery_count(self) -> int:
        if self.dlq_tmpl is not None:
            return int(self.dlq_tmpl.get("delivery_count", 1))
        return int(self.repro.get("max_delivery_count", 1))

    # -- spans

    def _template_for(self, operation: str) -> dict[str, Any] | None:
        for t in self.span_tmpls:
            if t["operation"] == operation:
                return t
        return None

    def _instantiate(self, tmpls: list[dict[str, Any]], scope: list[_Node], outer: list[_Node]) -> list[_Node]:
        """Create nodes for ``tmpls``; parents resolve in ``scope``, then ``outer``, else implied."""

        def find(op: str) -> _Node | None:
            for pool in (scope, outer):
                for n in pool:
                    if n.operation == op:
                        return n
            return None

        def ensure_parent(op: str) -> _Node | None:
            found = find(op)
            if found is not None:
                return found
            base = self._template_for(op)
            if base is None:
                return None
            grand = ensure_parent(base["parent"]) if base.get("parent") else None
            implied = dict(base, status="UNSET")
            implied.pop("status_description", None)
            implied["attributes"] = {k: v for k, v in (base.get("attributes") or {}).items()
                                     if k not in ("exception.type", "error.type")}
            node = _Node(implied, self._hex(64), grand, "UNSET", implied=True)
            if grand is not None:
                grand.children.append(node)
            scope.append(node)
            return node

        created: list[_Node] = []
        for t in tmpls:
            parent = ensure_parent(t["parent"]) if t.get("parent") else None
            node = _Node(t, self._hex(64), parent, t.get("status", "UNSET"))
            if parent is not None:
                parent.children.append(node)
            scope.append(node)
            created.append(node)
        return scope

    def _layout(self, node: _Node, start: datetime) -> datetime:
        node.start = start
        own = self._dur(node.tmpl)
        cursor, last_child_end = start + MS, None
        for child in node.children:
            if child.kind == "consumer" and node.kind == "producer":
                continue  # asynchronous: laid out after the producer ends
            last_child_end = self._layout(child, cursor)
            cursor = last_child_end + MS
        node.end = max(start + own, (last_child_end + MS) if last_child_end else start + own)
        return node.end

    def _build_request_spans(self, req: _Request, align_first: bool) -> None:
        req.trace_id = (self.align.first_failing_trace_id
                        if align_first and self.align.first_failing_trace_id else self._hex(128))
        req.producer_parent_id = self._hex(64)
        req_tmpls = [t for t in self.span_tmpls if t.get("per") == req.kind]
        req.nodes = self._instantiate(req_tmpls, [], [])
        roots = [n for n in req.nodes if n.parent is None]
        cursor = req.anchor
        for root in roots:
            cursor = self._layout(root, cursor) + MS
        for n in req.nodes:
            if n.kind == "consumer" and n.parent is not None and n.parent.kind == "producer":
                self._layout(n, n.parent.end + self.rng.randint(5, 40) * MS)
        producers = [n for n in req.nodes if n.kind == "producer"]
        if producers:
            req.producer_parent_id = producers[0].span_id

        delivery_tmpls = [t for t in self.span_tmpls if t.get("per") == "delivery"]
        if req.kind == "failing_request" and (delivery_tmpls or any(
                t.get("per") == "delivery" for t in self.log_tmpls)):
            publish_end = producers[0].end if producers else req.anchor
            prev_end = publish_end
            for d in range(1, self._delivery_count() + 1):
                gap = self.rng.randint(5, 40) if d == 1 else self.rng.randint(30, 250)
                start = prev_end + gap * MS
                nodes = self._instantiate(delivery_tmpls, [], req.nodes)
                # Roots of this delivery: no parent, or a parent in the request scope.
                d_roots = [n for n in nodes if n.parent is None or n.parent not in nodes]
                cursor = start
                for root in d_roots:
                    cursor = self._layout(root, cursor) + MS
                prev_end = max((n.end for n in nodes), default=start)
                req.delivery_starts.append(start)
                for n in nodes:
                    n.attrs["_delivery"] = str(d)
                req.deliveries.append(nodes)

        if align_first:
            for nodes in [req.nodes, *(req.deliveries[:1])]:
                for n in nodes:
                    fixed = self.align.first_failing_span_ids.get((n.service, n.operation, n.status))
                    if fixed and fixed not in {m.span_id for m in nodes}:
                        self.used_ids.add(fixed)
                        n.span_id = fixed

    def _finalise_spans(self, req: _Request, ctx_base: dict[str, Any]) -> None:
        for d_index, nodes in enumerate([req.nodes, *req.deliveries]):
            for n in nodes:
                delivery = n.attrs.pop("_delivery", None)
                ctx = dict(ctx_base, delivery_count=delivery or "1")
                attrs = {"span.kind": n.kind}
                for k, v in (n.tmpl.get("attributes") or {}).items():
                    attrs[k] = self._render(str(v), ctx)[0]
                if n.kind in ("producer", "consumer") and req.message_id:
                    attrs.setdefault("messaging.message.id", req.message_id)
                if n.kind == "consumer" and delivery is not None:
                    attrs["messaging.servicebus.message.delivery_count"] = delivery
                n.attrs = attrs
                desc = n.tmpl.get("status_description")
                n.status_description = self._render(desc, ctx)[0] if desc else None
                self.span_nodes.append((req, n))

    # -- logs

    @staticmethod
    def _log_target(tmpl: dict[str, Any], nodes: list[_Node]) -> _Node | None:
        same = [n for n in nodes if n.service == tmpl["service"]]
        if not same:
            return None
        comp = tmpl.get("component", "")
        if comp.startswith("System.Net.Http.HttpClient"):
            clients = [n for n in same if n.kind == "client"]
            if clients:
                errs = [n for n in clients if n.status == "ERROR"]
                return (errs or clients)[0]
        if "AspNetCore" in comp:
            servers = [n for n in same if n.kind == "server"]
            if servers:
                return servers[0]
        inner = [n for n in same if n.kind not in ("client", "producer")] or same
        if tmpl.get("level") == "Error":
            inner = [n for n in inner if n.status == "ERROR"] or inner
        return max(inner, key=lambda n: (n.depth(), -inner.index(n)))

    def _emit_log(self, tmpl: dict[str, Any], ts: datetime, ctx: dict[str, Any],
                  trace_id: str | None, span_id: str | None,
                  sensitive: dict[str, str] | None = None) -> None:
        message, labels = self._render(tmpl["message"], ctx, sensitive)
        exc_type = tmpl.get("exception_type")
        if exc_type and tmpl.get("exception_message"):
            message += f"\n{exc_type}: {self._render(tmpl['exception_message'], ctx)[0]}"
            if tmpl.get("inner_exception_type"):
                message += f"\n ---> {tmpl['inner_exception_type']}"
        record = {
            "id": "",
            "ts": iso_ms(ts),
            "service": tmpl["service"],
            "component": tmpl["component"],
            "level": tmpl["level"],
            "message": message,
            "exception_type": exc_type,
            "stack": list(tmpl.get("stack") or []),
            "trace_id": trace_id,
            "span_id": span_id,
        }
        self.logs.append((record, labels))

    def _request_logs(self, req: _Request, ctx_base: dict[str, Any]) -> None:
        for tmpl in self.log_tmpls:
            per = tmpl.get("per")
            if per == req.kind:
                scopes = [(req.nodes, None)]
            elif per == "delivery" and req.kind == "failing_request":
                scopes = [(nodes, i + 1) for i, nodes in enumerate(req.deliveries)]
            else:
                continue
            for nodes, delivery in scopes:
                target = self._log_target(tmpl, nodes)
                ctx = dict(ctx_base, delivery_count=delivery or 1)
                if target is not None:
                    ts = max(target.end - MS, target.start)
                    dur = (target.end - target.start) / MS
                    ctx["elapsed_ms"] = f"{max(dur - self.rng.randint(1, 9) / 10, 0.1):.4f}"
                else:
                    base = req.delivery_starts[delivery - 1] if delivery else req.anchor
                    ts = base + self.rng.randint(100, 400) * MS
                    ctx["elapsed_ms"] = f"{self.rng.randint(5, 60) + self.rng.random():.4f}"
                self._emit_log(tmpl, ts, ctx, req.trace_id, target.span_id if target else None)

    def _window_logs(self) -> None:
        for tmpl in (t for t in self.log_tmpls if t.get("per") == "window"):
            t = self.window_start
            while t < self.alert:
                ts = _ms(t + self.rng.randint(0, 30_000) * MS)
                self._emit_log(tmpl, ts, {"count": self.rng.randint(300, 500)}, None, None)
                t += _WINDOW_LOG_EVERY

    def _sensitive_logs(self) -> None:
        for tmpl in self.sc.get("sensitive_data_templates") or []:
            if "message" not in tmpl:
                continue
            cats = [m.group(1) for m in _PLACEHOLDER.finditer(tmpl["message"]) if m.group(1) in ALL_CATEGORIES]
            previous: dict[str, str] | None = None
            for occ in range(_SENSITIVE_OCCURRENCES):
                if occ == 1 and previous is not None:
                    values = previous
                else:
                    values = {}
                    for c in cats:
                        if c == "EMAIL" and "PERSON_NAME" in values:
                            values[c] = self.values.email(values["PERSON_NAME"])
                        else:
                            values[c] = self.values.make(c)
                previous = values
                ts = _ms(self._between(self.onset, self.alert - MS))
                self._emit_log(tmpl, ts, {"count": self.rng.randint(2, 9)}, None, None, values)

    # -- dead letters

    def _dlq_message(self, req: _Request) -> None:
        tmpl = self.dlq_tmpl
        assert tmpl is not None
        consumers = [n for n in [*req.nodes, *(x for d in req.deliveries for x in d)]
                     if n.kind == "consumer" and n.end is not None]
        last_end = max((n.end for n in consumers), default=req.anchor + 50 * MS)
        enqueued = last_end + self.rng.randint(1, 5) * MS
        ctx = self._ctx(req)
        body_fields = {t["dlq_body_field"]: t["category"]
                       for t in self.sc.get("sensitive_data_templates") or [] if "dlq_body_field" in t}

        def fill(value: Any) -> Any:
            if isinstance(value, str):
                return self._render(value, ctx)[0]
            if isinstance(value, list):
                return [fill(v) for v in value]
            if isinstance(value, dict):
                return {k: fill(v) for k, v in value.items()}
            return value

        body = fill(tmpl["body_template"])
        for fld, cat in body_fields.items():
            if fld in body:
                body[fld] = req.customer[1] if cat == "PERSON_NAME" else self.values.make(cat)
        text = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
        labels: list[tuple[int, int, str, str]] = []
        for fld, cat in body_fields.items():
            if fld in body:
                key = f'"{fld}":"'
                start = text.index(key) + len(key)
                value = str(body[fld])
                assert text[start:start + len(value)] == value
                labels.append((start, start + len(value), cat, value))
        traceparent = f"00-{req.trace_id}-{req.producer_parent_id}-01"
        props_all = {
            "traceparent": traceparent, "Diagnostic-Id": traceparent, "correlationId": req.order_id,
            "messageType": "OrderPlaced", "contractVersion": "1",
        }
        props = {k: props_all[k] for k in tmpl.get("application_properties") or [] if k in props_all}
        record = {
            "message_id": req.message_id,
            "entity": tmpl["entity"],
            "enqueued_at": iso_ms(enqueued),
            "delivery_count": int(tmpl.get("delivery_count", 1)),
            "dead_letter_reason": tmpl["dead_letter_reason"],
            "dead_letter_error_description": self._render(tmpl.get("dead_letter_error_description") or "", ctx)[0] or None,
            "application_properties": props,
            "body": text,
        }
        self.dlq.append((record, labels))

    # -- context

    def _order_payload(self, req: _Request) -> dict[str, Any]:
        key = "failing_request" if req.kind == "failing_request" else "healthy_request"
        return self.repro.get(key) or self.repro.get("failing_request") or {"items": []}

    def _ctx(self, req: _Request) -> dict[str, Any]:
        payload = self._order_payload(req)
        items = payload.get("items") or []
        subtotal = sum((_PRICES.get(i["sku"], Decimal(0)) * int(i["quantity"]) for i in items), Decimal(0))
        pct = _COUPONS.get((payload.get("couponCode") or "").upper(), Decimal(0))
        discount = (subtotal * pct / 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
        anchor = req.anchor
        return {
            "order_id": req.order_id,
            "message_id": req.message_id or "",
            "customer_id": req.customer[0],
            "customer_ref": req.customer[1],
            "placed_at": anchor.strftime("%Y-%m-%dT%H:%M:%S.") + f"{anchor.microsecond // 1000:03d}+00:00",
            "line_count": len(items),
            "total_amount": f"{subtotal - discount:.2f}",
            "connection_id": req.connection_id,
            "request_id": f"{req.connection_id}:00000002",
        }

    # -- main

    def run(self) -> IncidentTelemetry:
        reqs = self._requests()
        customers = [(f"cust-{self.rng.randint(1, 9999):04d}", self.values.person_name()) for _ in range(8)]
        order_base = self.rng.randint(1000, 8000)
        publishing = [r for r in reqs if self._publishes(r.kind)]
        msg_base = 1
        if self.align.first_dlq_message_number is not None:
            first_fail = next((i for i, r in enumerate(publishing) if r.kind == "failing_request"), 0)
            msg_base = self.align.first_dlq_message_number - first_fail
        for i, r in enumerate(reqs):
            r.order_id = f"ord-{order_base + i:06d}"
            r.customer = self.rng.choice(customers)
            r.connection_id = "0HN" + "".join(self.rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(10))
        for i, r in enumerate(publishing):
            r.message_id = f"msg-{msg_base + i:04d}"

        first_failing = next((r for r in reqs if r.kind == "failing_request"), None)
        for r in reqs:
            self._build_request_spans(r, align_first=r is first_failing)
            ctx = self._ctx(r)
            self._finalise_spans(r, ctx)
            self._request_logs(r, ctx)
            if r.kind == "failing_request" and self.dlq_tmpl is not None:
                self._dlq_message(r)
        self._window_logs()
        self._sensitive_logs()
        return self._collect(first_failing)

    def _collect(self, first_failing: _Request | None) -> IncidentTelemetry:
        logs = sorted(self.logs, key=lambda x: (x[0]["ts"], x[0]["service"], x[0]["component"], x[0]["message"]))
        for i, (rec, _) in enumerate(logs, start=1):
            rec["id"] = f"log-{i:04d}"
        self._align_log_ids([rec for rec, _ in logs])

        spans = []
        for req, n in self.span_nodes:
            spans.append({
                "trace_id": req.trace_id,
                "span_id": n.span_id,
                "parent_span_id": n.parent.span_id if n.parent is not None else None,
                "service": n.service,
                "operation": n.operation,
                "start": iso_ms(n.start),
                "end": iso_ms(n.end),
                "status": n.status,
                "status_description": n.status_description,
                "attributes": n.attrs,
            })
        spans.sort(key=lambda s: (s["start"], s["trace_id"], s["span_id"]))
        dlq = sorted(self.dlq, key=lambda x: (x[0]["enqueued_at"], x[0]["message_id"]))

        base = f"incidents/{self.incident}"
        labels: list[dict[str, Any]] = []
        for file, field_name, id_key, items in (("logs.jsonl", "message", "id", logs),
                                                ("dlq.jsonl", "body", "message_id", dlq)):
            for rec, spans_ in items:
                for start, end, cat, value in spans_:
                    labels.append({
                        "incident_id": self.incident, "file": f"{base}/{file}", "record_id": rec[id_key],
                        "field": field_name, "start": start, "end": end, "category": cat, "value": value,
                    })
        return IncidentTelemetry(
            logs=[rec for rec, _ in logs], spans=spans, dlq=[rec for rec, _ in dlq], labels=labels,
            first_failing_order_id=first_failing.order_id if first_failing else None,
        )

    def _align_log_ids(self, logs: list[dict[str, Any]]) -> None:
        for target_id, (kind, value) in self.align.log_ids.items():
            if kind == "level":
                match = next((r for r in logs if r["level"] == value), None)
            elif kind == "message_prefix":
                match = next((r for r in logs if r["message"].startswith(value)), None)
            else:
                raise ValueError(f"unknown log alignment selector {kind!r}")
            holder = next((r for r in logs if r["id"] == target_id), None)
            if match is None or holder is None or match is holder:
                continue
            match["id"], holder["id"] = holder["id"], match["id"]


def synthesise_incident(scenario: dict[str, Any], rng: random.Random, values: SyntheticValues,
                        alignment: Alignment | None = None) -> IncidentTelemetry:
    """Generate telemetry, dead letters and Sensitive_Data labels for one scenario."""
    return _Synth(scenario, rng, values, alignment or Alignment()).run()
