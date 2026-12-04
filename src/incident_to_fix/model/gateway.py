"""ModelGateway: the only path from the core to a Foundation_Model (Req 8.1, 8.6, 8.11, 15.3).

``invoke`` for one call:

1. refuse if the run is halted (Req 8.8);
2. mask every message with the run's :class:`Masker` (a ``MaskingError`` halts the
   run and blocks transmission, Req 8.7-8.9);
3. audit ``model_input`` with the masked messages, model ID, provider, temperature,
   max tokens and per-category ``mask_counts`` (Req 8.11, 11.1, 15.3);
4. call the provider with the masked messages only;
5. mask the response and audit ``model_output``; return the masked response.

The Vault mapping is never placed in messages or audit payloads (Req 8.6). Halting is
delegated to a ``halt`` callback (normally ``RunController.halt``); the gateway also
remembers halted runs itself so it fails closed even without a controller.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx

from ..audit import AuditTrail
from ..config import ModelConfig
from ..masking import Masker, MaskingError
from ..models import AuditKind
from .errors import ModelRunHalted
from .providers import DEFAULT_HTTP_TIMEOUT_S, build_provider
from .types import Message, ModelParams, ModelProvider, ModelResponse, prompt_hash

__all__ = ["HaltCallback", "ModelGateway"]

HaltCallback = Callable[[str, str], Any]
"""``halt(run_id, reason)``; ``reason`` never contains content."""


class ModelGateway:
    def __init__(
        self,
        provider: ModelProvider,
        params: ModelParams,
        audit: AuditTrail,
        *,
        masker: Masker | Callable[[str], Masker] | None = None,
        halt: HaltCallback | None = None,
        is_halted: Callable[[str], bool] | None = None,
    ) -> None:
        """``masker`` defaults to ``audit.masker_for`` so model inputs and audit entries
        share one per-run vault (identical tokens everywhere, Req 8.3)."""
        self.provider = provider
        self.params = params
        self.audit = audit
        self._masker = masker
        self._halt = halt
        self._is_halted = is_halted
        self._halted: set[str] = set()
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"ModelGateway(provider={getattr(self.provider, 'name', '?')!r}, model_id={self.params.model_id!r})"

    @classmethod
    def from_config(
        cls,
        config: ModelConfig,
        audit: AuditTrail,
        *,
        env: Mapping[str, str] | None = None,
        replay_dir: str | Path | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        masker: Masker | Callable[[str], Masker] | None = None,
        halt: HaltCallback | None = None,
        is_halted: Callable[[str], bool] | None = None,
    ) -> ModelGateway:
        provider = build_provider(
            config, env=env, replay_dir=replay_dir, transport=transport, timeout_s=timeout_s
        )
        params = ModelParams(
            model_id=config.model_id, temperature=config.temperature, max_tokens=config.max_tokens
        )
        return cls(provider, params, audit, masker=masker, halt=halt, is_halted=is_halted)

    # ------------------------------------------------------------------ helpers

    def masker_for(self, run_id: str) -> Masker:
        if isinstance(self._masker, Masker):
            return self._masker
        if self._masker is not None:
            return self._masker(run_id)
        return self.audit.masker_for(run_id)

    def halted(self, run_id: str) -> bool:
        with self._lock:
            if run_id in self._halted:
                return True
        return bool(self._is_halted and self._is_halted(run_id))

    def _fail(self, run_id: str, exc: MaskingError) -> None:
        """Halt the run after a masking failure. Never echoes content."""
        reason = f"masking failure: {exc}" if str(exc) else "masking failure"
        with self._lock:
            self._halted.add(run_id)
        if self._halt is not None:
            self._halt(run_id, reason)

    # ------------------------------------------------------------------ invoke

    def invoke(
        self,
        run_id: str,
        agent: str,
        messages: Sequence[Message | Mapping[str, str]],
    ) -> ModelResponse:
        """Mask, audit, call the provider, mask and audit the output.

        Raises ``MaskingError`` (after halting the run) when masking or audit masking
        fails, :class:`ModelRunHalted` for a halted run, and provider errors
        (``ModelEndpointUnavailable`` etc.) unchanged.
        """
        if self.halted(run_id):
            raise ModelRunHalted(run_id)
        msgs = [m if isinstance(m, Message) else Message.model_validate(m) for m in messages]
        masker = self.masker_for(run_id)

        # 1. mask every message; any failure blocks transmission and halts the run
        counts: Counter[str] = Counter()
        try:
            masked: list[Message] = []
            for m in msgs:
                result = masker.mask_text(m.content)
                counts.update(result.counts)
                masked.append(Message(role=m.role, content=result.text))
        except MaskingError as exc:
            self._fail(run_id, exc)
            raise

        # 2. audit the masked input before anything is transmitted
        try:
            self.audit.append(
                run_id,
                AuditKind.MODEL_INPUT,
                agent,
                {
                    "agent": agent,
                    "provider": getattr(self.provider, "name", "unknown"),
                    "model_id": self.params.model_id,
                    "temperature": self.params.temperature,
                    "max_tokens": self.params.max_tokens,
                    "prompt_hash": prompt_hash(masked),
                    "messages": [m.model_dump() for m in masked],
                    "mask_counts": dict(sorted(counts.items())),
                },
            )
        except MaskingError as exc:  # includes AuditMaskingError
            self._fail(run_id, exc)
            raise

        if self.halted(run_id):  # a concurrent halt wins over transmission
            raise ModelRunHalted(run_id)

        # 3. transmit masked content only
        response = self.provider.complete(masked, self.params)

        # 4. mask and audit the output
        try:
            out = masker.mask_text(response.content)
            safe = ModelResponse(
                content=out.text, model_id=response.model_id, finish_reason=response.finish_reason
            )
            self.audit.append(
                run_id,
                AuditKind.MODEL_OUTPUT,
                agent,
                {
                    "agent": agent,
                    "provider": getattr(self.provider, "name", "unknown"),
                    "model_id": safe.model_id,
                    "finish_reason": safe.finish_reason,
                    "content": safe.content,
                    "mask_counts": dict(sorted(out.counts.items())),
                },
            )
        except MaskingError as exc:
            self._fail(run_id, exc)
            raise
        return safe
