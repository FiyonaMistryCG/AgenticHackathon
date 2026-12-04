"""PathScope: restrict a Draft_Fix to the affected components (Req 9.5).

Component directories come from the sample app's ``components.yaml``. Accepted shapes::

    components:
      OrderService: src/OrderService            # single directory
      FulfilmentWorker:                         # several directories
        - src/FulfilmentWorker
        - tests/FulfilmentWorker.Tests
      Shared.Contracts:
        path: src/Shared.Contracts              # or ``paths: [...]``
        tests: [tests/Shared.Contracts.Tests]   # optional test directories

A top-level mapping without the ``components:`` key is accepted too. Directories are
repository-relative (relative to the root the patch applies to).

An RCA may name a sub-component such as ``FulfilmentWorker/OrderConsumer``; it resolves
to the ``FulfilmentWorker`` directories. Unknown component names resolve to nothing, so
a patch for them is rejected (fail closed).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .patch import FilePatch, PatchError, normalise_patch_path, parse_patch

__all__ = ["PathScope", "PathScopeError", "ScopeResult"]


class PathScopeError(ValueError):
    """Raised when ``components.yaml`` is missing or malformed."""


@dataclass(frozen=True)
class ScopeResult:
    allowed: bool
    violations: tuple[str, ...] = ()
    unknown_components: tuple[str, ...] = ()
    allowed_dirs: tuple[str, ...] = field(default=())

    @property
    def reason(self) -> str | None:
        if self.allowed:
            return None
        parts = []
        if self.violations:
            parts.append("files outside affected components: " + ", ".join(self.violations))
        if self.unknown_components:
            parts.append("unknown components: " + ", ".join(self.unknown_components))
        return "; ".join(parts) or "patch touches no files"


def _norm_dir(raw: Any, component: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise PathScopeError(f"component {component!r}: directory must be a non-empty string")
    try:
        path = normalise_patch_path(raw.strip().rstrip("/\\"))
    except PatchError as exc:
        raise PathScopeError(f"component {component!r}: {exc}") from None
    if path is None:
        raise PathScopeError(f"component {component!r}: invalid directory")
    return path


def _dirs_of(component: str, value: Any) -> list[str]:
    if isinstance(value, str):
        return [_norm_dir(value, component)]
    if isinstance(value, list):
        return [_norm_dir(v, component) for v in value]
    if isinstance(value, Mapping):
        dirs: list[str] = []
        for key in ("path", "paths", "tests", "test_paths"):
            if key in value:
                dirs.extend(_dirs_of(component, value[key]))
        if not dirs:
            raise PathScopeError(f"component {component!r}: no path declared")
        return dirs
    raise PathScopeError(f"component {component!r}: unsupported value type")


def _within(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory + "/")


class PathScope:
    """Maps component names to directories and checks patches against them."""

    def __init__(self, components: Mapping[str, Iterable[str]]) -> None:
        self._components: dict[str, tuple[str, ...]] = {
            name: tuple(dict.fromkeys(_norm_dir(d, name) for d in dirs))
            for name, dirs in components.items()
        }

    @property
    def components(self) -> dict[str, tuple[str, ...]]:
        return dict(self._components)

    @classmethod
    def from_mapping(cls, doc: Any) -> PathScope:
        if not isinstance(doc, Mapping):
            raise PathScopeError("components.yaml must contain a mapping")
        body = doc.get("components", doc)
        if not isinstance(body, Mapping) or not body:
            raise PathScopeError("components.yaml declares no components")
        return cls({str(name): _dirs_of(str(name), value) for name, value in body.items()})

    @classmethod
    def from_file(cls, path: str | Path) -> PathScope:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise PathScopeError(f"cannot read {path}: {exc.strerror}") from None
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            raise PathScopeError(f"{path} is not valid YAML") from None
        return cls.from_mapping(doc)

    def resolve(self, component: str) -> tuple[str, ...]:
        """Directories for a component name, accepting ``Component/SubComponent``."""
        name = component.strip()
        if name in self._components:
            return self._components[name]
        head = name.replace("\\", "/").split("/", 1)[0]
        return self._components.get(head, ())

    def check(
        self,
        patch: str | list[FilePatch] | Iterable[str],
        affected_components: Iterable[str],
    ) -> ScopeResult:
        """Accept iff every file the patch touches lies inside an affected component.

        ``patch`` may be diff text, parsed sections, or an iterable of file paths.
        Raises :class:`PatchError` for a malformed or unsafe patch.
        """
        if isinstance(patch, str):
            files = [p for fp in parse_patch(patch) for p in fp.paths]
        else:
            items = list(patch)
            files = []
            for item in items:
                if isinstance(item, FilePatch):
                    files.extend(item.paths)
                else:
                    norm = normalise_patch_path(str(item))
                    if norm is not None:
                        files.append(norm)

        allowed_dirs: list[str] = []
        unknown: list[str] = []
        for comp in affected_components:
            dirs = self.resolve(comp)
            if not dirs:
                unknown.append(comp)
            allowed_dirs.extend(d for d in dirs if d not in allowed_dirs)

        violations = tuple(
            dict.fromkeys(f for f in files if not any(_within(f, d) for d in allowed_dirs))
        )
        ok = bool(files) and not violations
        return ScopeResult(
            allowed=ok,
            violations=violations,
            unknown_components=tuple(unknown) if not ok else (),
            allowed_dirs=tuple(allowed_dirs),
        )

