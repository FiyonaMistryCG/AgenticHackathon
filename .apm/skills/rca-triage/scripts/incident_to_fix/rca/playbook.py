"""rca-triage playbook: base triage steps, base failure categories, and extension merge.

Req 6.1: six ordered base steps. Req 6.2: six base failure categories.
Req 6.5: a team extension file (``playbook.extension`` in ``i2f.config.yaml``, validated
against ``playbook-extension.schema.json``) adds steps and categories. The merge is
additive: base steps and categories are never removed or reordered.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ConfigDict

from incident_to_fix.config import ConfigError, PlaybookConfig
from incident_to_fix.rca.schema import load_playbook_extension_schema

__all__ = [
    "BASE_CATEGORIES",
    "BASE_STEPS",
    "FailureCategory",
    "Playbook",
    "PlaybookError",
    "PlaybookLoader",
    "TriageStep",
]


class PlaybookError(ConfigError):
    """Raised when a playbook extension file is missing, malformed, or inconsistent."""


class TriageStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    title: str
    instructions: str
    source: str = "base"  # "base" | "extension"


class FailureCategory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    description: str
    source: str = "base"


BASE_STEPS: tuple[TriageStep, ...] = (
    TriageStep(
        id="scope_determination",
        title="Scope determination",
        instructions="Derive the time window, affected services, queues, and correlation "
        "identifiers from the Incident_Input.",
    ),
    TriageStep(
        id="evidence_collection",
        title="Evidence collection",
        instructions="Dispatch the Log_Trace_Analyst, DLQ_Inspector, and Change_Correlator "
        "over the scope and collect their findings with Evidence_Items.",
    ),
    TriageStep(
        id="hypothesis_generation",
        title="Hypothesis generation",
        instructions="Propose candidate root causes, each mapped to a failure category.",
    ),
    TriageStep(
        id="hypothesis_validation",
        title="Hypothesis validation against evidence",
        instructions="Test each hypothesis against the collected evidence; reject those the "
        "evidence contradicts and record the reason.",
    ),
    TriageStep(
        id="root_cause_selection",
        title="Root-cause selection",
        instructions="Select the best-supported hypothesis; cite at least two Evidence_Items "
        "and list at least one rejected alternative with its reason.",
    ),
    TriageStep(
        id="fix_recommendation",
        title="Fix recommendation",
        instructions="Recommend a fix restricted to the affected components, or manual "
        "investigation when confidence is below the threshold.",
    ),
)

BASE_CATEGORIES: tuple[FailureCategory, ...] = (
    FailureCategory(id="code_defect", description="A defect in application code."),
    FailureCategory(
        id="configuration_error", description="An incorrect configuration value or setting."
    ),
    FailureCategory(
        id="dependency_failure",
        description="A downstream dependency failed or is handled without resilience.",
    ),
    FailureCategory(
        id="message_contract_mismatch",
        description="Producer and consumer disagree on a message contract.",
    ),
    FailureCategory(
        id="resource_exhaustion",
        description="A resource (sockets, memory, threads, connections) was exhausted.",
    ),
    FailureCategory(id="unknown", description="The evidence does not support a category."),
)


class Playbook(BaseModel):
    """The effective (base + extension) playbook."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    steps: tuple[TriageStep, ...]
    categories: tuple[FailureCategory, ...]

    @property
    def step_ids(self) -> tuple[str, ...]:
        return tuple(s.id for s in self.steps)

    @property
    def category_ids(self) -> frozenset[str]:
        """Merged category set used by the RCA validator."""
        return frozenset(c.id for c in self.categories)


class PlaybookLoader:
    """Builds the effective playbook from the base definition and an optional extension."""

    def __init__(self, schema_dir: Path | None = None) -> None:
        self._validator = Draft202012Validator(load_playbook_extension_schema(schema_dir))

    @staticmethod
    def base() -> Playbook:
        return Playbook(steps=BASE_STEPS, categories=BASE_CATEGORIES)

    def load(self, extension_path: str | Path | None = None) -> Playbook:
        """Return the base playbook merged with the extension at ``extension_path``."""
        if extension_path is None:
            return self.base()
        path = Path(extension_path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise PlaybookError(
                f"cannot read playbook extension {path}: {exc.strerror}"
            ) from None
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            raise PlaybookError(f"playbook extension {path} is not valid YAML") from None
        return self.merge(doc, origin=str(path))

    def load_from_config(
        self, config: PlaybookConfig, base_dir: Path | None = None
    ) -> Playbook:
        """Resolve ``playbook.extension`` (relative to ``base_dir`` if given) and load it."""
        if config.extension is None:
            return self.base()
        path = Path(config.extension)
        if base_dir is not None and not path.is_absolute():
            path = base_dir / path
        return self.load(path)

    def merge(self, extension: Any, origin: str = "<extension>") -> Playbook:
        """Validate ``extension`` against the schema and merge it into the base playbook."""
        if not isinstance(extension, Mapping):
            raise PlaybookError(f"{origin}: playbook extension must be a mapping")
        errors = sorted(self._validator.iter_errors(extension), key=lambda e: list(e.path))
        if errors:
            details = "; ".join(
                f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors
            )
            raise PlaybookError(f"{origin}: invalid playbook extension: {details}")

        steps = list(BASE_STEPS)
        # Track the last step inserted after each anchor so that several extension steps
        # sharing one anchor keep their file order.
        last_after: dict[str, str] = {}
        for raw in extension.get("steps", []):
            step = TriageStep(
                id=raw["id"],
                title=raw["title"],
                instructions=raw["instructions"],
                source="extension",
            )
            ids = [s.id for s in steps]
            if step.id in ids:
                raise PlaybookError(f"{origin}: duplicate triage step id '{step.id}'")
            anchor = raw.get("after")
            if anchor is None:
                steps.append(step)
                continue
            if anchor not in ids:
                raise PlaybookError(
                    f"{origin}: step '{step.id}' anchors after unknown step '{anchor}'"
                )
            insert_after = last_after.get(anchor, anchor)
            steps.insert(ids.index(insert_after) + 1, step)
            last_after[anchor] = step.id

        categories = list(BASE_CATEGORIES)
        known = {c.id for c in categories}
        for raw in extension.get("categories", []):
            if raw["id"] in known:
                continue  # union semantics: re-declaring a category is a no-op
            categories.append(
                FailureCategory(id=raw["id"], description=raw["description"], source="extension")
            )
            known.add(raw["id"])

        return Playbook(steps=tuple(steps), categories=tuple(categories))
