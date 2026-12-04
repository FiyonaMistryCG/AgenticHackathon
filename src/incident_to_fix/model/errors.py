"""Model gateway errors.

Error messages never contain prompt content, response bodies, headers, or credentials.
"""

from __future__ import annotations

__all__ = [
    "ModelEndpointUnavailable",
    "ModelError",
    "ModelProviderError",
    "ModelRunHalted",
    "ReplayMiss",
]


class ModelError(RuntimeError):
    """Base class for model gateway errors."""


class ModelEndpointUnavailable(ModelError):
    """The Foundation_Model endpoint cannot be reached (External_Factor, Req 16.8).

    Raised for connection, DNS, TLS and timeout errors and HTTP 502/503/504.
    """

    def __init__(self, provider: str, reason: str) -> None:
        super().__init__(f"model endpoint unavailable ({provider}): {reason}")
        self.provider = provider
        self.reason = reason


class ModelProviderError(ModelError):
    """The provider returned an unusable response (non-retryable HTTP status, bad body)."""


class ReplayMiss(ModelError):
    """The replay provider has no recorded response for a masked prompt."""

    def __init__(self, prompt_hash: str) -> None:
        super().__init__(f"no replay fixture for prompt hash {prompt_hash}")
        self.prompt_hash = prompt_hash


class ModelRunHalted(ModelError):
    """A model invocation was attempted for a halted Incident_Run (Req 8.8)."""

    def __init__(self, run_id: str) -> None:
        super().__init__(f"run {run_id} is halted; model invocation refused")
        self.run_id = run_id
