"""Shared reading of the APM manifest (``apm.yml``) and the catalog file (``catalog.yml``).

``apm.yml`` is the minimal APM manifest (name, version, ..., ``dependencies``).
``catalog.yml`` sits next to it at the package root (outside ``.apm/``, so it is not
packed) and holds the Capgemini catalog metadata: capability, industry, owner,
runtime dependencies and the explicit artifact list. That artifact list is the single
source of truth for both ``i2f package validate`` (Req 1.11) and ``i2f verify-install``
(Req 1.8-1.10).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

MANIFEST_NAME = "apm.yml"
#: Capgemini catalog metadata, next to apm.yml at the package root (not packed).
CATALOG_NAME = "catalog.yml"

# Artifact kinds in the catalog's ``artifacts`` block, mapped to the file suffix their
# entries must carry. "hooks" accepts a hook JSON file or a hook script.
FILE_KINDS: dict[str, tuple[str, ...]] = {
    "agents": (".agent.md",),
    "skills": ("SKILL.md",),
    "prompts": (".prompt.md",),
    "instructions": (".instructions.md",),
    "hooks": (".json", ".py", ".sh", ".ps1"),
}
MCP_KIND = "mcp-servers"

# Primitive kinds Req 1.8 requires verification for; instructions and MCP servers are
# checked as well because they are declared in the same manifest list.
VERIFIED_KINDS = ("agents", "skills", "prompts", "instructions", "hooks", MCP_KIND)

PLACEHOLDER = re.compile(r"<[a-z][a-z0-9-]*>")


class ManifestError(Exception):
    """The manifest is missing or cannot be parsed into a mapping."""


@dataclass(frozen=True)
class DeclaredArtifact:
    """One artifact declared in the catalog's ``artifacts`` block.

    ``path`` is the package-relative POSIX path (``None`` for MCP servers, which are
    declared in ``dependencies.mcp`` rather than as files).
    """

    kind: str
    name: str
    path: str | None

    @property
    def is_hook_script(self) -> bool:
        return self.kind == "hooks" and self.path is not None and not self.path.endswith(".json")


def default_package_root() -> Path:
    """``$I2F_HOME`` if set, otherwise the checkout this module was imported from."""
    home = os.environ.get("I2F_HOME")
    return Path(home) if home else Path(__file__).resolve().parents[3]


def _load_yaml_mapping(path: Path, what: str) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ManifestError(f"{what} not found: {path}") from None
    except OSError as exc:
        raise ManifestError(f"cannot read {what} {path}: {exc.strerror or exc}") from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ManifestError(f"{what} {path} is not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{what} {path} must be a YAML mapping")
    return data


def load_manifest(path: Path) -> dict[str, Any]:
    """Parse ``apm.yml``."""
    return _load_yaml_mapping(path, "manifest")


def catalog_path_for(manifest_path: Path) -> Path:
    """``catalog.yml`` lives next to ``apm.yml``."""
    return manifest_path.parent / CATALOG_NAME


def load_catalog(path: Path) -> dict[str, Any]:
    """Parse ``catalog.yml``."""
    return _load_yaml_mapping(path, "catalog")


def artifact_name(kind: str, path: str) -> str:
    """Primitive name as harnesses see it (file name minus the kind suffix)."""
    p = Path(path)
    if kind == "skills":
        return p.parent.name
    for suffix in (".agent.md", ".prompt.md", ".instructions.md"):
        if p.name.endswith(suffix):
            return p.name[: -len(suffix)]
    if kind == "hooks" and p.suffix == ".json":
        return p.stem
    return p.name


def declared_artifacts(catalog: dict[str, Any]) -> list[DeclaredArtifact]:
    """Flatten the catalog's ``artifacts`` block in file order. Malformed entries are
    skipped (``validate_package`` reports them)."""
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, dict):
        return []
    out: list[DeclaredArtifact] = []
    for kind, entries in artifacts.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, str) or not entry.strip():
                continue
            if kind == MCP_KIND:
                out.append(DeclaredArtifact(kind, entry.strip(), None))
            else:
                path = entry.strip().replace("\\", "/")
                out.append(DeclaredArtifact(str(kind), artifact_name(str(kind), path), path))
    return out


def mcp_server_names(manifest: dict[str, Any]) -> list[str]:
    deps = manifest.get("dependencies")
    servers = deps.get("mcp") if isinstance(deps, dict) else None
    names: list[str] = []
    for server in servers or []:
        if isinstance(server, dict) and isinstance(server.get("name"), str):
            names.append(server["name"])
        elif isinstance(server, str):
            names.append(server)
    return names
