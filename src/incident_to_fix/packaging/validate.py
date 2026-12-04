"""``i2f package validate``: structural validation of the APM package (Req 1.1-1.6, 1.11).

Checks, each reported as an :class:`Issue` (every problem is reported, not just the first):

* ``apm.yml`` parses and declares name, semantic version, description, author, licence,
  ``includes`` and ``dependencies`` (Req 1.4).
* ``catalog.yml`` (package root, not packed) maps the package to "ER&D Software
  Engineering", marks it Transversal with Life Sciences as an optional applicability,
  lists the contained artifacts and the runtime dependencies (Req 1.4-1.6, A2).
* Every listed artifact path exists inside the package (Req 1.11) and has the suffix of
  its kind; every MCP server listed is declared in ``dependencies.mcp`` and vice versa.
* Every primitive found under ``.apm/`` is listed in the manifest, and each skill's
  frontmatter ``name`` equals its folder name.
* ``README.md`` and ``LICENSE`` exist.

Placeholder values such as ``<team-name>`` and stray non-primitive files under ``.apm/``
are warnings; ``strict=True`` (publish mode) turns warnings into failures.

Seam for task 21.1: ``validate_package`` runs every callable in ``scanners`` after the
structural checks and merges the issues they return. The CLI passes
:func:`default_scanners`, which runs the ``i2f package scan`` privacy and secret scan.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

import yaml

from .manifest import (
    CATALOG_NAME,
    FILE_KINDS,
    MANIFEST_NAME,
    MCP_KIND,
    PLACEHOLDER,
    ManifestError,
    declared_artifacts,
    load_catalog,
    load_manifest,
    mcp_server_names,
)

#: Prefix used in messages for catalog fields (``catalog.yml:artifacts.agents``).
CAT = CATALOG_NAME
#: Where the catalog metadata lived before it moved to catalog.yml.
LEGACY_EXTENSION_KEY = "x-capgemini"

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
REQUIRED_CAPABILITY = "ER&D Software Engineering"
REQUIRED_APPLICABILITY = "Transversal"
OPTIONAL_DOMAIN = "Life Sciences"
REQUIRED_TOP_LEVEL = ("name", "version", "description", "author", "license", "includes",
                      "dependencies")
REQUIRED_ARTIFACT_KINDS = ("agents", "skills", "prompts", "hooks")
IGNORED_PARTS = {"__pycache__", ".DS_Store"}

Level = Literal["error", "warning"]


@dataclass(frozen=True)
class Issue:
    level: Level
    code: str
    message: str
    path: str | None = None

    def render(self) -> str:
        where = f"  {self.path}" if self.path else ""
        return f"{self.level.upper():7} {self.code}: {self.message}{where}"


@dataclass
class ValidationReport:
    root: Path
    strict: bool = False
    issues: list[Issue] = field(default_factory=list)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors and not (self.strict and self.warnings)

    @property
    def missing_paths(self) -> list[str]:
        return [i.path for i in self.issues if i.code == "missing_artifact" and i.path]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "ok": self.ok,
            "strict": self.strict,
            "errors": [i.__dict__ for i in self.errors],
            "warnings": [i.__dict__ for i in self.warnings],
        }


Scanner = Callable[[Path], Iterable[Issue]]


def default_scanners() -> list[Scanner]:
    """Pre-publish scanners run by ``i2f package validate``: the privacy and secret scan
    (``i2f package scan``, task 21.1)."""
    from .scan import scan_issues  # local import: scan imports Issue from this module

    return [scan_issues]


# --------------------------------------------------------------------------- helpers


def _frontmatter(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not text.startswith("---"):
        return None
    parts = text.split("---", 2)
    if len(parts) < 3:
        return None
    try:
        data = yaml.safe_load(parts[1])
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


def _safe_relative(root: Path, rel: str) -> Path | None:
    """Resolve a manifest path inside the package; ``None`` if absolute or escaping."""
    pure = PurePosixPath(rel)
    if pure.is_absolute() or re.match(r"^[A-Za-z]:", rel) or ".." in pure.parts:
        return None
    return root.joinpath(*pure.parts)


def _primitives_on_disk(root: Path) -> tuple[dict[str, str], list[str]]:
    """Map package-relative primitive path -> kind for files under ``.apm/``, plus the
    stray files that are not part of any primitive."""
    apm = root / ".apm"
    found: dict[str, str] = {}
    stray: list[str] = []
    if not apm.is_dir():
        return found, stray
    skill_dirs = {p.parent for p in (apm / "skills").glob("*/SKILL.md")}
    for file in sorted(p for p in apm.rglob("*") if p.is_file()):
        rel_parts = file.relative_to(root).parts
        if IGNORED_PARTS.intersection(rel_parts) or file.suffix == ".pyc":
            continue
        rel = "/".join(rel_parts)
        sub = rel_parts[1] if len(rel_parts) > 1 else ""
        if sub == "agents" and len(rel_parts) == 3 and file.name.endswith(".agent.md"):
            found[rel] = "agents"
        elif sub == "prompts" and len(rel_parts) == 3 and file.name.endswith(".prompt.md"):
            found[rel] = "prompts"
        elif (sub == "instructions" and len(rel_parts) == 3
              and file.name.endswith(".instructions.md")):
            found[rel] = "instructions"
        elif sub == "skills" and file.name == "SKILL.md" and file.parent in skill_dirs:
            found[rel] = "skills"
        elif sub == "skills" and any(d in file.parents for d in skill_dirs):
            continue  # resources inside a skill folder are copied with the skill
        elif sub == "hooks" and len(rel_parts) == 3 and file.suffix == ".json":
            found[rel] = "hooks"
        elif sub == "hooks" and len(rel_parts) == 4 and rel_parts[2] == "scripts":
            found[rel] = "hooks"
        elif sub == "hooks" and len(rel_parts) > 4 and rel_parts[2] == "scripts":
            # Support packages next to hook scripts (e.g. the bundled ``i2f_core``
            # masking engine) are deployed with the scripts folder, like skill
            # resources are deployed with the skill folder; they are not primitives.
            continue
        else:
            stray.append(rel)
    return found, stray


def _placeholders(value: Any, where: str) -> list[Issue]:
    issues: list[Issue] = []
    if isinstance(value, str) and PLACEHOLDER.search(value):
        issues.append(Issue("warning", "placeholder",
                            f"{where} still has placeholder value {value!r}"))
    elif isinstance(value, dict):
        for key, inner in value.items():
            issues.extend(_placeholders(inner, f"{where}.{key}"))
    return issues


# --------------------------------------------------------------------------- checks


def _check_core(manifest: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    for key in REQUIRED_TOP_LEVEL:
        value = manifest.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            issues.append(Issue("error", "missing_field", f"apm.yml is missing '{key}'"))
    version = manifest.get("version")
    if version is not None and not SEMVER.match(str(version)):
        issues.append(Issue("error", "invalid_version",
                            f"version {version!r} is not a semantic version"))
    if "dependencies" in manifest and not isinstance(manifest["dependencies"], dict):
        issues.append(Issue("error", "invalid_field", "'dependencies' must be a mapping"))
    issues.extend(_placeholders(manifest.get("author"), "author"))
    return issues


def _check_manifest_is_minimal(manifest: dict[str, Any]) -> list[Issue]:
    """Catalog metadata belongs in catalog.yml; a stale extension block in apm.yml would
    be packed and silently ignored by the validator, so flag it."""
    stale = [k for k in (LEGACY_EXTENSION_KEY,) if k in manifest]
    return [Issue("error", "manifest_extension",
                  f"apm.yml carries extension block '{k}'; catalog metadata belongs in "
                  f"{CATALOG_NAME}", MANIFEST_NAME) for k in stale]


def _check_catalog(ext: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    if ext.get("capability") != REQUIRED_CAPABILITY:
        issues.append(Issue("error", "capability",
                            f"{CAT}:capability must be {REQUIRED_CAPABILITY!r}"))
    industry = ext.get("industry")
    industry = industry if isinstance(industry, dict) else {}
    if industry.get("applicability") != REQUIRED_APPLICABILITY:
        issues.append(Issue("error", "industry",
                            f"{CAT}:industry.applicability must be "
                            f"{REQUIRED_APPLICABILITY!r}"))
    optional = industry.get("optional")
    if not (isinstance(optional, list)
            and any(isinstance(o, str) and OPTIONAL_DOMAIN in o for o in optional)):
        issues.append(Issue("error", "industry",
                            f"{CAT}:industry.optional must list {OPTIONAL_DOMAIN}"))
    runtime = ext.get("runtime-dependencies")
    if not (isinstance(runtime, list) and runtime):
        issues.append(Issue("error", "missing_field",
                            f"{CAT}:runtime-dependencies must be a non-empty list"))
    artifacts = ext.get("artifacts")
    if not isinstance(artifacts, dict):
        issues.append(Issue("error", "missing_field",
                            f"{CAT}:artifacts must be a mapping of kind to paths"))
    else:
        for kind in REQUIRED_ARTIFACT_KINDS:
            entries = artifacts.get(kind)
            if not (isinstance(entries, list) and entries):
                issues.append(Issue("error", "missing_field",
                                    f"{CAT}:artifacts.{kind} must list at least "
                                    "one artifact"))
        for kind, entries in artifacts.items():
            if kind not in FILE_KINDS and kind != MCP_KIND:
                issues.append(Issue("error", "unknown_kind",
                                    f"{CAT}:artifacts.{kind} is not a known "
                                    "artifact kind"))
            if not isinstance(entries, list):
                issues.append(Issue("error", "invalid_field",
                                    f"{CAT}:artifacts.{kind} must be a list"))
                continue
            for entry in entries:
                if not isinstance(entry, str) or not entry.strip():
                    issues.append(Issue("error", "invalid_field",
                                        f"{CAT}:artifacts.{kind} has an empty or "
                                        "non-string entry"))
    issues.extend(_placeholders(ext.get("owner"), f"{CAT}:owner"))
    return issues


def _check_artifacts(root: Path, manifest: dict[str, Any],
                     catalog: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    declared = declared_artifacts(catalog)
    listed: set[str] = set()
    for art in declared:
        if art.kind == MCP_KIND or art.kind not in FILE_KINDS or art.path is None:
            continue
        target = _safe_relative(root, art.path)
        if target is None:
            issues.append(Issue("error", "invalid_path",
                                f"{art.kind} artifact path must be relative and inside the "
                                "package", art.path))
            continue
        listed.add(art.path)
        if not target.is_file():
            issues.append(Issue("error", "missing_artifact",
                                f"{art.kind} artifact {art.name!r} is listed in {CAT} but "
                                "absent from the package", art.path))
            continue
        if not any(art.path.endswith(s) for s in FILE_KINDS[art.kind]):
            issues.append(Issue("error", "wrong_kind",
                                f"{art.kind} artifact must end with one of "
                                f"{', '.join(FILE_KINDS[art.kind])}", art.path))

    found, stray = _primitives_on_disk(root)
    for rel, kind in found.items():
        if rel not in listed:
            issues.append(Issue("error", "unlisted_primitive",
                                f"{kind} primitive exists under .apm/ but is not listed in "
                                f"{CAT}:artifacts.{kind}", rel))
    for rel in stray:
        issues.append(Issue("warning", "stray_file",
                            "file under .apm/ is not part of any primitive and will still be "
                            "packed by 'includes: auto'", rel))

    for rel, kind in found.items():
        if kind != "skills":
            continue
        folder = Path(rel).parent.name
        fm = _frontmatter(root / rel)
        if fm is None:
            issues.append(Issue("error", "skill_frontmatter",
                                "SKILL.md has no parseable YAML frontmatter", rel))
            continue
        if fm.get("name") != folder:
            issues.append(Issue("error", "skill_name",
                                f"skill frontmatter name {fm.get('name')!r} must equal its "
                                f"folder name {folder!r}", rel))
        if not (isinstance(fm.get("description"), str) and fm["description"].strip()):
            issues.append(Issue("error", "skill_frontmatter",
                                "SKILL.md frontmatter needs a non-empty description", rel))

    listed_mcp = {a.name for a in declared if a.kind == MCP_KIND}
    declared_mcp = set(mcp_server_names(manifest))
    for name in sorted(listed_mcp - declared_mcp):
        issues.append(Issue("error", "missing_artifact",
                            f"MCP server {name!r} is listed in {CAT}:artifacts but "
                            "not declared in dependencies.mcp", f"dependencies.mcp/{name}"))
    for name in sorted(declared_mcp - listed_mcp):
        issues.append(Issue("error", "unlisted_primitive",
                            f"MCP server {name!r} is declared in dependencies.mcp but not "
                            f"listed in {CAT}:artifacts.{MCP_KIND}",
                            f"dependencies.mcp/{name}"))
    return issues


def _check_required_files(root: Path) -> list[Issue]:
    return [Issue("error", "missing_artifact", f"mandatory package file {name} is absent", name)
            for name in ("README.md", "LICENSE") if not (root / name).is_file()]


# --------------------------------------------------------------------------- entry point


def validate_package(root: Path, *, strict: bool = False,
                     scanners: Sequence[Scanner] = ()) -> ValidationReport:
    """Validate the package rooted at ``root`` and report every problem found."""
    report = ValidationReport(root=root, strict=strict)
    try:
        manifest = load_manifest(root / MANIFEST_NAME)
    except ManifestError as exc:
        report.issues.append(Issue("error", "manifest", str(exc), MANIFEST_NAME))
        report.issues.extend(_check_required_files(root))
        return report
    report.issues.extend(_check_core(manifest))
    report.issues.extend(_check_manifest_is_minimal(manifest))
    try:
        catalog = load_catalog(root / CATALOG_NAME)
    except ManifestError as exc:
        report.issues.append(Issue("error", "catalog", str(exc), CATALOG_NAME))
        catalog = None
    if catalog is not None:
        report.issues.extend(_check_catalog(catalog))
        report.issues.extend(_check_artifacts(root, manifest, catalog))
    report.issues.extend(_check_required_files(root))
    for scanner in scanners:
        report.issues.extend(scanner(root))
    return report
