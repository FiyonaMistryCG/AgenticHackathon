"""Location and loading of the packaged rca-triage skill assets.

The JSON schemas are the external contract and live in the APM skill folder
(``.apm/skills/rca-triage/assets/``) so non-Python consumers can reuse them. They are
always validated as JSON Schema Draft 2020-12.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

__all__ = [
    "RCA_SCHEMA_FILENAME",
    "PLAYBOOK_EXTENSION_SCHEMA_FILENAME",
    "assets_dir",
    "load_schema",
    "load_rca_schema",
    "load_playbook_extension_schema",
    "rca_schema_validator",
]

RCA_SCHEMA_FILENAME = "rca.schema.json"
PLAYBOOK_EXTENSION_SCHEMA_FILENAME = "playbook-extension.schema.json"

_SKILL_ASSETS = Path(".apm") / "skills" / "rca-triage" / "assets"


def assets_dir() -> Path:
    """Return the rca-triage skill ``assets/`` directory.

    Resolution order:

    1. Bundled engine (``<skill>/scripts/incident_to_fix/rca/schema.py``, written by
       ``scripts/sync_apm.py``): the skill's own ``assets/`` folder, so a catalog
       install always validates against the schemas it shipped with.
    2. ``$I2F_HOME`` (the kit root).
    3. The repository containing this source tree.
    """
    here = Path(__file__).resolve()
    if here.parents[2].name == "scripts":
        bundled = here.parents[3] / "assets"
        if (bundled / RCA_SCHEMA_FILENAME).is_file():
            return bundled
    home = os.environ.get("I2F_HOME")
    root = Path(home) if home else here.parents[3]
    return root / _SKILL_ASSETS


@lru_cache(maxsize=8)
def _load_cached(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def load_schema(filename: str, directory: Path | None = None) -> dict[str, Any]:
    """Load a packaged schema and check it is a valid Draft 2020-12 schema."""
    path = (directory or assets_dir()) / filename
    schema = json.loads(_load_cached(str(path)))
    Draft202012Validator.check_schema(schema)
    return schema


def load_rca_schema(directory: Path | None = None) -> dict[str, Any]:
    return load_schema(RCA_SCHEMA_FILENAME, directory)


def load_playbook_extension_schema(directory: Path | None = None) -> dict[str, Any]:
    return load_schema(PLAYBOOK_EXTENSION_SCHEMA_FILENAME, directory)


def rca_schema_validator(directory: Path | None = None) -> Draft202012Validator:
    """Structural (JSON Schema) validator for RCA_Report documents.

    Semantic rules (evidence resolution, merged category set) are layered on top by the
    RCA validator.
    """
    return Draft202012Validator(
        load_rca_schema(directory), format_checker=Draft202012Validator.FORMAT_CHECKER
    )
