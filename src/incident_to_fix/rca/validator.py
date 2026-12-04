"""RCA_Report validation: JSON Schema plus semantic rules (Req 6.3, 6.4, 7.2, 7.8).

A document is accepted if and only if:

1. it conforms to ``rca.schema.json`` (Draft 2020-12; all fields required);
2. ``root_cause.evidence_ids`` cites at least two distinct IDs present in ``evidence``;
3. at least one alternative hypothesis has a non-blank ``rejected_because``;
4. ``confidence`` is a finite number in [0, 1];
5. ``failure_category`` is in the merged playbook category set (base + extension);
6. every evidence ``(source_type, source_id)`` resolves through the EvidenceResolver.

Semantic rules are evaluated even when the schema fails, as far as the document's
shape allows, so a regeneration request lists every problem at once.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import BaseModel, ConfigDict

from incident_to_fix.rca.evidence import EvidenceResolver
from incident_to_fix.rca.playbook import Playbook, PlaybookLoader
from incident_to_fix.rca.schema import rca_schema_validator

__all__ = ["RcaValidationError", "RcaValidator"]


class RcaValidationError(BaseModel):
    """One validation problem. ``path`` is a JSON pointer into the document."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    rule: str  # "schema" | "root_cause_evidence" | "alternative_hypotheses" | ...
    path: str
    message: str


def _pointer(parts: Iterable[Any]) -> str:
    tokens = [str(p).replace("~", "~0").replace("/", "~1") for p in parts]
    return "/" + "/".join(tokens) if tokens else ""


class RcaValidator:
    """Validates candidate RCA documents against the schema and semantic rules."""

    def __init__(
        self,
        resolver: EvidenceResolver,
        categories: Playbook | Iterable[str] | None = None,
        schema_dir: Path | None = None,
    ) -> None:
        self._resolver = resolver
        if categories is None:
            categories = PlaybookLoader.base()
        if isinstance(categories, Playbook):
            self._categories = categories.category_ids
        else:
            self._categories = frozenset(categories)
        self._schema: Draft202012Validator = rca_schema_validator(schema_dir)

    @property
    def categories(self) -> frozenset[str]:
        return self._categories

    def is_valid(self, doc: Any) -> bool:
        return not self.validate(doc)

    def validate(self, doc: Any) -> list[RcaValidationError]:
        errors: list[RcaValidationError] = []
        for e in sorted(self._schema.iter_errors(doc), key=lambda e: list(map(str, e.path))):
            errors.append(
                RcaValidationError(rule="schema", path=_pointer(e.path), message=e.message)
            )
        if not isinstance(doc, Mapping):
            return errors
        errors.extend(self._root_cause(doc))
        errors.extend(self._alternatives(doc))
        errors.extend(self._confidence(doc))
        errors.extend(self._category(doc))
        errors.extend(self._evidence_resolution(doc))
        return errors

    # ------------------------------------------------------------------ rules

    @staticmethod
    def _evidence_ids(doc: Mapping[str, Any]) -> set[str]:
        evidence = doc.get("evidence")
        if not isinstance(evidence, list):
            return set()
        return {
            item["id"]
            for item in evidence
            if isinstance(item, Mapping) and isinstance(item.get("id"), str)
        }

    def _root_cause(self, doc: Mapping[str, Any]) -> list[RcaValidationError]:
        rc = doc.get("root_cause")
        cited = rc.get("evidence_ids") if isinstance(rc, Mapping) else None
        if not isinstance(cited, list):
            return [
                RcaValidationError(
                    rule="root_cause_evidence",
                    path="/root_cause/evidence_ids",
                    message="root cause must cite at least two Evidence_Items",
                )
            ]
        known = self._evidence_ids(doc)
        errors: list[RcaValidationError] = []
        for i, eid in enumerate(cited):
            if not isinstance(eid, str) or eid not in known:
                errors.append(
                    RcaValidationError(
                        rule="root_cause_evidence",
                        path=f"/root_cause/evidence_ids/{i}",
                        message=f"cited evidence {eid!r} is not in evidence",
                    )
                )
        existing = {eid for eid in cited if isinstance(eid, str) and eid in known}
        if len(existing) < 2:
            errors.append(
                RcaValidationError(
                    rule="root_cause_evidence",
                    path="/root_cause/evidence_ids",
                    message="root cause must cite at least two existing Evidence_Items "
                    f"(found {len(existing)})",
                )
            )
        return errors

    @staticmethod
    def _alternatives(doc: Mapping[str, Any]) -> list[RcaValidationError]:
        alts = doc.get("alternative_hypotheses")
        if isinstance(alts, list):
            for alt in alts:
                if not isinstance(alt, Mapping):
                    continue
                reason = alt.get("rejected_because")
                if isinstance(reason, str) and reason.strip():
                    return []
        return [
            RcaValidationError(
                rule="alternative_hypotheses",
                path="/alternative_hypotheses",
                message="at least one alternative hypothesis with a non-empty "
                "rejected_because is required",
            )
        ]

    @staticmethod
    def _confidence(doc: Mapping[str, Any]) -> list[RcaValidationError]:
        c = doc.get("confidence")
        ok = (
            isinstance(c, (int, float))
            and not isinstance(c, bool)
            and math.isfinite(c)
            and 0.0 <= c <= 1.0
        )
        if ok:
            return []
        return [
            RcaValidationError(
                rule="confidence",
                path="/confidence",
                message="confidence must be a number in [0, 1]",
            )
        ]

    def _category(self, doc: Mapping[str, Any]) -> list[RcaValidationError]:
        cat = doc.get("failure_category")
        if isinstance(cat, str) and cat in self._categories:
            return []
        return [
            RcaValidationError(
                rule="failure_category",
                path="/failure_category",
                message=f"failure_category {cat!r} is not one of "
                f"{sorted(self._categories)}",
            )
        ]

    def _evidence_resolution(self, doc: Mapping[str, Any]) -> list[RcaValidationError]:
        evidence = doc.get("evidence")
        if not isinstance(evidence, list):
            return []
        errors: list[RcaValidationError] = []
        for i, item in enumerate(evidence):
            if not isinstance(item, Mapping):
                continue
            st, sid = item.get("source_type"), item.get("source_id")
            if not (isinstance(st, str) and isinstance(sid, str)):
                continue  # shape problems are reported by the schema
            if not self._resolver.resolves(st, sid):
                errors.append(
                    RcaValidationError(
                        rule="evidence_resolution",
                        path=f"/evidence/{i}",
                        message=f"evidence {item.get('id')!r} ({st} {sid!r}) does not "
                        "resolve to an artefact",
                    )
                )
        return errors
