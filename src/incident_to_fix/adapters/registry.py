"""Adapter registry: selects adapter implementations by configured name (Req 14.6).

Implementations are registered per ``(kind, name)`` as factories
``factory(config: I2fConfig, **options) -> adapter``. Built-in names are registered
lazily as ``"module:attribute"`` paths so importing the registry never pulls in Azure
SDKs, and so mock (task 5.2) and real (task 18) adapters can be added without editing
callers. Switching adapters is a configuration change only.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from incident_to_fix.adapters.base import (
    ADAPTER_KINDS,
    AdapterKind,
    DeadLetterAdapter,
    PullRequestAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.config import I2fConfig

__all__ = [
    "AdapterRegistry",
    "AdapterResolutionError",
    "AdapterSet",
    "BUILTIN_ADAPTERS",
]

AdapterFactory = Callable[..., Any]

_PROTOCOLS: dict[AdapterKind, type] = {
    "telemetry": TelemetryAdapter,
    "dead_letter": DeadLetterAdapter,
    "source_control": SourceControlAdapter,
    "pull_request": PullRequestAdapter,
}

#: Built-in adapter implementations as lazy ``module:attribute`` paths.
BUILTIN_ADAPTERS: dict[tuple[AdapterKind, str], str] = {
    ("telemetry", "mock"): "incident_to_fix.adapters.mock:MockTelemetryAdapter",
    ("dead_letter", "mock"): "incident_to_fix.adapters.mock:MockDeadLetterAdapter",
    ("source_control", "mock"): "incident_to_fix.adapters.mock:MockSourceControlAdapter",
    ("pull_request", "mock"): "incident_to_fix.adapters.mock:MockPullRequestAdapter",
    ("telemetry", "appinsights"): "incident_to_fix.adapters.azure:AppInsightsTelemetryAdapter",
    ("dead_letter", "servicebus"): "incident_to_fix.adapters.azure:ServiceBusDeadLetterAdapter",
    ("source_control", "github"): "incident_to_fix.adapters.github:GitHubSourceControlAdapter",
    ("pull_request", "github"): "incident_to_fix.adapters.github:GitHubPullRequestAdapter",
    ("source_control", "azure_devops"): "incident_to_fix.adapters.azure_devops:AzureDevOpsSourceControlAdapter",
    ("pull_request", "azure_devops"): "incident_to_fix.adapters.azure_devops:AzureDevOpsPullRequestAdapter",
}


class AdapterResolutionError(LookupError):
    """A configured adapter name has no usable implementation (a configuration problem,
    distinct from :class:`AdapterError`, which is a runtime connection failure)."""


@dataclass(frozen=True)
class AdapterSet:
    """The four adapters selected for a run."""

    telemetry: TelemetryAdapter
    dead_letter: DeadLetterAdapter
    source_control: SourceControlAdapter
    pull_request: PullRequestAdapter

    def get(self, kind: AdapterKind) -> Any:
        return getattr(self, kind)


def _load_path(path: str) -> AdapterFactory:
    module_name, _, attr = path.partition(":")
    try:
        module = importlib.import_module(module_name)
        return getattr(module, attr)
    except (ImportError, AttributeError) as exc:
        raise AdapterResolutionError(f"adapter implementation '{path}' is not available") from exc


class AdapterRegistry:
    """Maps ``(kind, name)`` to adapter factories and builds :class:`AdapterSet` s."""

    def __init__(self, include_builtins: bool = True) -> None:
        self._entries: dict[tuple[AdapterKind, str], AdapterFactory | str] = {}
        if include_builtins:
            self._entries.update(BUILTIN_ADAPTERS)

    def register(self, kind: AdapterKind, name: str, factory: AdapterFactory | str) -> None:
        """Register (or replace) the implementation for ``kind`` / ``name``."""
        if kind not in ADAPTER_KINDS:
            raise ValueError(f"unknown adapter kind '{kind}'")
        if not name or not name.strip():
            raise ValueError("adapter name must be non-empty")
        self._entries[(kind, name)] = factory

    def names(self, kind: AdapterKind) -> list[str]:
        return sorted(n for (k, n) in self._entries if k == kind)

    def create(self, kind: AdapterKind, name: str, config: I2fConfig, **options: Any) -> Any:
        """Instantiate one adapter and check it implements the ``kind`` interface."""
        if kind not in ADAPTER_KINDS:
            raise AdapterResolutionError(f"unknown adapter kind '{kind}'")
        entry = self._entries.get((kind, name))
        if entry is None:
            raise AdapterResolutionError(f"no {kind} adapter registered under name '{name}'")
        factory = _load_path(entry) if isinstance(entry, str) else entry
        adapter = factory(config, **options)
        if not isinstance(adapter, _PROTOCOLS[kind]):
            raise AdapterResolutionError(
                f"{kind} adapter '{name}' does not implement {_PROTOCOLS[kind].__name__}"
            )
        return adapter

    def from_config(self, config: I2fConfig, **options: Any) -> AdapterSet:
        """Build the adapter set named in ``config.adapters`` (Req 14.6)."""
        names = config.adapters
        return AdapterSet(
            **{kind: self.create(kind, getattr(names, kind), config, **options) for kind in ADAPTER_KINDS}
        )
