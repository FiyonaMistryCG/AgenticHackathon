"""``i2f verify-install``: post-install verification for the APM_Installer (Req 1.7-1.10).

After ``apm install`` has projected the package into a workspace, every artifact declared
in ``catalog.yml`` (``artifacts``, next to ``apm.yml``) must be present in the native location of every active
harness target. The installation is reported successful only if nothing is missing;
otherwise it is reported failed with the name and expected path of each missing artifact.

Deploy locations follow the APM targets matrix
(https://microsoft.github.io/apm/reference/targets-matrix/) for the harnesses the kit
targets: GitHub Copilot, Claude Code and Kiro. Where APM's exact output file name is not
fixed by the docs (hook JSON for Copilot/Kiro, merged Claude settings, copied hook
scripts, always-on Claude instructions compiled into AGENTS.md), the check looks for
deployed content that references the artifact instead of a single file name.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .manifest import (
    CATALOG_NAME,
    MCP_KIND,
    VERIFIED_KINDS,
    DeclaredArtifact,
    ManifestError,
    catalog_path_for,
    declared_artifacts,
    load_catalog,
    load_manifest,
)

SUPPORTED_TARGETS = ("copilot", "claude", "kiro")
_SCRIPT_TOKEN = re.compile(r"[^\s\"'`]+\.(?:py|sh|ps1)\b")


class VerifyInstallError(Exception):
    """Verification could not run (bad manifest, unknown target)."""


@dataclass(frozen=True)
class MissingArtifact:
    target: str
    kind: str
    name: str
    path: str  # expected deploy path, workspace-relative

    def render(self) -> str:
        return f"[{self.target}] {self.name}  {self.path}"


@dataclass
class InstallVerification:
    workspace: Path
    targets: list[str]
    checked: int = 0
    missing: list[MissingArtifact] = field(default_factory=list)
    reason: str | None = None  # set when no check could be performed

    @property
    def success(self) -> bool:
        return self.reason is None and bool(self.targets) and self.checked > 0 and not self.missing

    def render(self) -> str:
        if self.success:
            return (f"SUCCESS: {self.checked} declared artifact checks passed for "
                    f"target(s): {', '.join(self.targets)}")
        lines = ["FAILED: installation could not be verified"]
        if self.reason:
            lines.append(f"  reason: {self.reason}")
        if self.missing:
            lines[0] = (f"FAILED: {len(self.missing)} declared artifact(s) unavailable "
                        f"for target(s): {', '.join(self.targets)}")
            lines.extend(f"  {m.render()}" for m in self.missing)
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "SUCCESS" if self.success else "FAILED",
            "workspace": str(self.workspace),
            "targets": self.targets,
            "checked": self.checked,
            "reason": self.reason,
            "missing": [m.__dict__ for m in self.missing],
        }


# --------------------------------------------------------------------------- helpers


def _rel(ws: Path, p: Path) -> str:
    try:
        return p.relative_to(ws).as_posix()
    except ValueError:
        return p.as_posix()


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _first_body_line(source: Path) -> str | None:
    """First non-empty Markdown line after the frontmatter, used to find an instruction
    that APM compiled into a combined AGENTS.md."""
    text = _read(source)
    if text.startswith("---"):
        parts = text.split("---", 2)
        text = parts[2] if len(parts) == 3 else ""
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return None


def _script_names(source_hook: Path) -> set[str]:
    """Script file names referenced by the commands of a source hook JSON file."""
    try:
        data = json.loads(_read(source_hook))
    except json.JSONDecodeError:
        return set()
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "command" and isinstance(value, str):
                    names.update(Path(t).name for t in _SCRIPT_TOKEN.findall(value))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return names


def _mcp_has(path: Path, name: str) -> bool:
    try:
        data = json.loads(_read(path))
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict):
        return False
    return any(isinstance(data.get(key), dict) and name in data[key]
               for key in ("mcpServers", "servers"))


@dataclass(frozen=True)
class _Target:
    name: str
    root: str  # deploy root, workspace-relative
    agent: Callable[[str], str]
    skill: Callable[[str], str]
    prompt: Callable[[str], str]
    instruction: Callable[[str], str]
    hook_files: Callable[[Path], list[Path]]  # deployed hook config files to inspect
    hook_display: Callable[[str, str], str]  # (package, hook name) -> displayed path
    mcp_files: tuple[str, ...]
    extra_skill: Callable[[str], str] | None = None
    instructions_compiled: bool = False  # always-on rules may live in AGENTS.md


def _glob(ws: Path, pattern: str) -> list[Path]:
    return sorted(p for p in ws.glob(pattern) if p.is_file())


TARGETS: dict[str, _Target] = {
    "copilot": _Target(
        name="copilot", root=".github",
        agent=lambda n: f".github/agents/{n}.agent.md",
        skill=lambda n: f".agents/skills/{n}/SKILL.md",
        extra_skill=lambda n: f".github/skills/{n}/SKILL.md",  # --legacy-skill-paths
        prompt=lambda n: f".github/prompts/{n}.prompt.md",
        instruction=lambda n: f".github/instructions/{n}.instructions.md",
        hook_files=lambda ws: _glob(ws, ".github/hooks/*.json"),
        hook_display=lambda pkg, n: f".github/hooks/{pkg}-{n}.json",
        mcp_files=(".mcp.json", ".vscode/mcp.json"),
    ),
    "claude": _Target(
        name="claude", root=".claude",
        agent=lambda n: f".claude/agents/{n}.md",
        skill=lambda n: f".claude/skills/{n}/SKILL.md",
        prompt=lambda n: f".claude/commands/{n}.md",
        instruction=lambda n: f".claude/rules/{n}.md",
        hook_files=lambda ws: _glob(ws, ".claude/settings.json"),
        hook_display=lambda pkg, n: ".claude/settings.json",
        mcp_files=(".mcp.json",),
        instructions_compiled=True,
    ),
    "kiro": _Target(
        name="kiro", root=".kiro",
        agent=lambda n: f".kiro/agents/{n}.md",
        skill=lambda n: f".kiro/skills/{n}/SKILL.md",
        prompt=lambda n: f".kiro/prompts/{n}.md",
        instruction=lambda n: f".kiro/steering/{n}.md",
        hook_files=lambda ws: _glob(ws, ".kiro/hooks/*.json"),
        hook_display=lambda pkg, n: f".kiro/hooks/{n}*.json",
        mcp_files=(".kiro/settings/mcp.json",),
    ),
}


def detect_targets(workspace: Path) -> list[str]:
    """Targets selected by the workspace: ``targets:`` in its own apm.yml, otherwise the
    APM filesystem detection signals."""
    own = workspace / "apm.yml"
    if own.is_file():
        try:
            data = yaml.safe_load(_read(own))
        except yaml.YAMLError:
            data = None
        declared = data.get("targets") if isinstance(data, dict) else None
        if isinstance(declared, list):
            picked = [t for t in declared if t in SUPPORTED_TARGETS]
            if picked:
                return picked
    found: list[str] = []
    github = workspace / ".github"
    if (github / "copilot-instructions.md").is_file() or any(
            (github / d).is_dir() for d in ("agents", "prompts", "instructions", "hooks")):
        found.append("copilot")
    if (workspace / ".claude").is_dir() or (workspace / "CLAUDE.md").is_file():
        found.append("claude")
    if (workspace / ".kiro").is_dir():
        found.append("kiro")
    return found


# --------------------------------------------------------------------------- per-artifact


def _check(target: _Target, art: DeclaredArtifact, ws: Path, pkg_root: Path,
           pkg_name: str) -> str | None:
    """Return the expected path if ``art`` is unavailable for ``target``, else ``None``."""
    def exists(rel: str) -> bool:
        return (ws / rel).is_file()

    if art.kind == "agents":
        rel = target.agent(art.name)
        return None if exists(rel) else rel
    if art.kind == "skills":
        rel = target.skill(art.name)
        alt = target.extra_skill(art.name) if target.extra_skill else None
        return None if exists(rel) or (alt and exists(alt)) else rel
    if art.kind == "prompts":
        rel = target.prompt(art.name)
        return None if exists(rel) else rel
    if art.kind == "instructions":
        rel = target.instruction(art.name)
        if exists(rel):
            return None
        if target.instructions_compiled and art.path:
            marker = _first_body_line(pkg_root / art.path)
            for combined in ("AGENTS.md", "CLAUDE.md"):
                if marker and marker in _read(ws / combined):
                    return None
            return f"{rel} (or compiled into AGENTS.md)"
        return rel
    if art.kind == "hooks" and art.path and not art.is_hook_script:
        deployed = target.hook_files(ws)
        scripts = _script_names(pkg_root / art.path)
        for hook in deployed:
            text = _read(hook)
            if scripts and all(s in text for s in scripts):
                return None
            # No script reference to match on: fall back to the hook's own name.
            if not scripts and (art.name in hook.name or art.name in text):
                return None
        return target.hook_display(pkg_name, art.name)
    if art.kind == "hooks" and art.path:
        script = Path(art.path).name
        root = ws / target.root
        if root.is_dir() and any(p.is_file() for p in root.rglob(script)):
            return None
        # Otherwise the deployed hook command must point at an existing copy.
        for hook in target.hook_files(ws):
            for token in _SCRIPT_TOKEN.findall(_read(hook)):
                if Path(token).name != script or "$" in token:
                    continue
                for base in (ws, hook.parent):
                    if (base / token).is_file():
                        return None
        return f"{target.root}/**/{script}"
    if art.kind == MCP_KIND:
        if any(_mcp_has(ws / f, art.name) for f in target.mcp_files):
            return None
        return f"{target.mcp_files[0]} (mcpServers.{art.name})"
    return None


# --------------------------------------------------------------------------- entry point


def verify_install(manifest_path: Path, workspace: Path,
                   targets: Sequence[str] | None = None) -> InstallVerification:
    """Check that every declared artifact is deployed for every active target."""
    try:
        manifest = load_manifest(manifest_path)
        catalog = load_catalog(catalog_path_for(manifest_path))
    except ManifestError as exc:
        raise VerifyInstallError(str(exc)) from None
    unknown = [t for t in (targets or []) if t not in SUPPORTED_TARGETS]
    if unknown:
        raise VerifyInstallError(
            f"unsupported target(s): {', '.join(unknown)} "
            f"(supported: {', '.join(SUPPORTED_TARGETS)})")
    active = list(dict.fromkeys(targets)) if targets else detect_targets(workspace)
    result = InstallVerification(workspace=workspace, targets=active)
    artifacts = [a for a in declared_artifacts(catalog) if a.kind in VERIFIED_KINDS]
    if not artifacts:
        result.reason = f"the catalog declares no artifacts ({CATALOG_NAME}: artifacts)"
        return result
    if not active:
        result.reason = ("no harness target detected in the workspace; pass --target "
                         f"({', '.join(SUPPORTED_TARGETS)})")
        return result
    pkg_root = manifest_path.parent
    pkg_name = str(manifest.get("name") or "package")
    for name in active:
        target = TARGETS[name]
        for art in artifacts:
            result.checked += 1
            expected = _check(target, art, workspace, pkg_root, pkg_name)
            if expected is not None:
                result.missing.append(MissingArtifact(name, art.kind, art.name, expected))
    return result
