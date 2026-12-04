"""incident_to_fix.adapters: pluggable data-source and target-system adapters (Req 14)."""

from incident_to_fix.adapters.base import (
    ADAPTER_KINDS,
    UNKNOWN_ADAPTER,
    UNKNOWN_REASON,
    AdapterError,
    AdapterKind,
    DeadLetterAdapter,
    DraftPrRequest,
    PrRef,
    PullRequestAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.adapters.registry import (
    BUILTIN_ADAPTERS,
    AdapterRegistry,
    AdapterResolutionError,
    AdapterSet,
)

__all__ = [
    "ADAPTER_KINDS",
    "BUILTIN_ADAPTERS",
    "UNKNOWN_ADAPTER",
    "UNKNOWN_REASON",
    "AdapterError",
    "AdapterKind",
    "AdapterRegistry",
    "AdapterResolutionError",
    "AdapterSet",
    "DeadLetterAdapter",
    "DraftPrRequest",
    "PrRef",
    "PullRequestAdapter",
    "SourceControlAdapter",
    "TelemetryAdapter",
]
