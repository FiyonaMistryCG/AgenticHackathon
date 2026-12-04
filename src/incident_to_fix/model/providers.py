"""Foundation_Model providers: ``azure_openai``, ``openai_compatible`` and ``replay``.

HTTP providers talk to chat-completions endpoints through ``httpx``. Credentials are
read only from environment variables (Req 14.5) and are never included in error
messages, reprs, or anything returned to the caller.

Error mapping (Req 16.8): any transport error (connection refused, DNS, TLS,
timeouts) and HTTP 502/503/504 become :class:`ModelEndpointUnavailable`. Other
non-2xx statuses and malformed bodies become :class:`ModelProviderError`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx

from ..config import ConfigError, ModelConfig
from .errors import ModelEndpointUnavailable, ModelProviderError, ReplayMiss
from .types import (
    Message,
    ModelParams,
    ModelProvider,
    ModelResponse,
    conversation_position,
    prompt_hash,
)

__all__ = [
    "API_KEY_ENV",
    "AZURE_API_VERSION_ENV",
    "DEFAULT_AZURE_API_VERSION",
    "DEFAULT_HTTP_TIMEOUT_S",
    "REPLAY_DIR_ENV",
    "UNAVAILABLE_STATUSES",
    "AzureOpenAIProvider",
    "OpenAICompatibleProvider",
    "RecordingProvider",
    "ReplayProvider",
    "build_provider",
]

API_KEY_ENV = "I2F_MODEL_API_KEY"
AZURE_API_VERSION_ENV = "I2F_AZURE_OPENAI_API_VERSION"
REPLAY_DIR_ENV = "I2F_REPLAY_DIR"
DEFAULT_AZURE_API_VERSION = "2024-10-21"
DEFAULT_HTTP_TIMEOUT_S = 120.0
UNAVAILABLE_STATUSES = frozenset({502, 503, 504})


# --------------------------------------------------------------------------- HTTP base


class _ChatCompletionsProvider:
    """Shared request/response handling for OpenAI-style chat-completions APIs."""

    name = "chat_completions"

    def __init__(
        self,
        endpoint: str,
        api_key: str | None,
        *,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not endpoint or not endpoint.strip():
            raise ConfigError(f"model.endpoint is required for provider '{self.name}'")
        self._endpoint = endpoint.rstrip("/")
        self.__api_key = api_key  # name-mangled; never exposed
        self._timeout_s = timeout_s
        self._transport = transport

    def __repr__(self) -> str:  # no endpoint secrets, no key
        return f"{type(self).__name__}()"

    # subclasses supply URL, auth headers and body shape
    def _url(self, params: ModelParams) -> str:
        raise NotImplementedError

    def _auth_headers(self, api_key: str | None) -> dict[str, str]:
        raise NotImplementedError

    def _body(self, messages: Sequence[Message], params: ModelParams) -> dict[str, Any]:
        return {
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": params.temperature,
            "max_tokens": params.max_tokens,
        }

    def complete(self, messages: Sequence[Message], params: ModelParams) -> ModelResponse:
        headers = {"Content-Type": "application/json", **self._auth_headers(self.__api_key)}
        try:
            with httpx.Client(timeout=self._timeout_s, transport=self._transport) as client:
                resp = client.post(self._url(params), headers=headers, json=self._body(messages, params))
        except httpx.TransportError as exc:  # connect, DNS, TLS, timeouts, protocol
            raise ModelEndpointUnavailable(self.name, type(exc).__name__) from None
        if resp.status_code in UNAVAILABLE_STATUSES:
            raise ModelEndpointUnavailable(self.name, f"HTTP {resp.status_code}")
        if not 200 <= resp.status_code < 300:
            raise ModelProviderError(f"{self.name}: HTTP {resp.status_code}")
        return self._parse(resp, params)

    def _parse(self, resp: httpx.Response, params: ModelParams) -> ModelResponse:
        try:
            data = resp.json()
            choice = data["choices"][0]
            content = choice["message"]["content"]
            if content is None:
                content = ""
            if not isinstance(content, str):
                raise TypeError("content is not a string")
            model_id = data.get("model") or params.model_id
            return ModelResponse(
                content=content,
                model_id=str(model_id),
                finish_reason=choice.get("finish_reason"),
            )
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ModelProviderError(f"{self.name}: malformed response ({type(exc).__name__})") from None


class OpenAICompatibleProvider(_ChatCompletionsProvider):
    """``POST {endpoint}/chat/completions`` with an optional bearer key."""

    name = "openai_compatible"

    def _url(self, params: ModelParams) -> str:
        return f"{self._endpoint}/chat/completions"

    def _auth_headers(self, api_key: str | None) -> dict[str, str]:
        return {"Authorization": f"Bearer {api_key}"} if api_key else {}

    def _body(self, messages: Sequence[Message], params: ModelParams) -> dict[str, Any]:
        return {"model": params.model_id, **super()._body(messages, params)}


class AzureOpenAIProvider(_ChatCompletionsProvider):
    """``POST {endpoint}/openai/deployments/{model_id}/chat/completions?api-version=...``."""

    name = "azure_openai"

    def __init__(
        self,
        endpoint: str,
        api_key: str | None,
        *,
        api_version: str = DEFAULT_AZURE_API_VERSION,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_key:
            raise ConfigError(f"provider 'azure_openai' requires the {API_KEY_ENV} environment variable")
        super().__init__(endpoint, api_key, timeout_s=timeout_s, transport=transport)
        self._api_version = api_version

    def _url(self, params: ModelParams) -> str:
        return (
            f"{self._endpoint}/openai/deployments/{params.model_id}/chat/completions"
            f"?api-version={self._api_version}"
        )

    def _auth_headers(self, api_key: str | None) -> dict[str, str]:
        return {"api-key": api_key or ""}


# --------------------------------------------------------------------------- replay


class ReplayProvider:
    """Deterministic offline provider: responses keyed by the hash of the masked prompt.

    Fixtures are JSON files (``<hash>.json``) or JSON Lines files, each record shaped
    ``{"prompt_hash": "<hex>", "response": {"content": ..., "model_id": ...}}``.

    Records may also carry ``"conversation_key"`` and ``"turn"`` (see
    :func:`~incident_to_fix.model.types.conversation_position`). When the exact prompt
    hash misses, the provider falls back to that position: same agent definition and
    task, same turn. This keeps a recorded conversation replayable when a tool result
    contains run-specific text such as build timings or absolute working-copy paths.
    The opening of the conversation must still match exactly, so a changed agent
    definition, task or model ID still misses (:class:`ReplayMiss`).
    """

    name = "replay"

    def __init__(self, fixtures: Mapping[str, ModelResponse] | None = None) -> None:
        self._fixtures: dict[str, ModelResponse] = dict(fixtures or {})
        self._positional: dict[tuple[str, int], ModelResponse] = {}

    def __repr__(self) -> str:
        return f"ReplayProvider(fixtures={len(self._fixtures)})"

    def __len__(self) -> int:
        return len(self._fixtures)

    @classmethod
    def from_dir(cls, path: str | Path) -> ReplayProvider:
        root = Path(path)
        if not root.is_dir():
            raise ConfigError(f"replay fixture directory not found: {root}")
        provider = cls()
        for file in sorted(root.rglob("*")):
            if file.suffix == ".json":
                provider._load_record(json.loads(file.read_text(encoding="utf-8")), file)
            elif file.suffix == ".jsonl":
                for line in file.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        provider._load_record(json.loads(line), file)
        return provider

    def _load_record(self, record: Any, source: Path) -> None:
        try:
            key = record["prompt_hash"]
            response = ModelResponse.model_validate(record["response"])
        except (KeyError, TypeError, ValueError):
            raise ConfigError(f"invalid replay fixture in {source.name}") from None
        if not isinstance(key, str) or not key:
            raise ConfigError(f"invalid replay fixture in {source.name}")
        self._fixtures[key] = response
        conv, turn = record.get("conversation_key"), record.get("turn")
        if conv is not None or turn is not None:
            if not (isinstance(conv, str) and conv and isinstance(turn, int)
                    and not isinstance(turn, bool) and turn >= 0):
                raise ConfigError(f"invalid replay fixture in {source.name}")
            self._positional[(conv, turn)] = response

    def add(self, messages: Sequence[Message], response: ModelResponse) -> str:
        key = prompt_hash(messages)
        self._fixtures[key] = response
        self._positional[conversation_position(messages)] = response
        return key

    def complete(self, messages: Sequence[Message], params: ModelParams) -> ModelResponse:
        key = prompt_hash(messages)
        found = self._fixtures.get(key) or self._positional.get(conversation_position(messages))
        if found is None:
            raise ReplayMiss(key)
        return found


class RecordingProvider:
    """Wraps a live provider and writes each (masked prompt -> response) as a fixture.

    The gateway only ever passes masked messages to providers, so recorded fixtures
    contain no original Sensitive_Data.
    """

    def __init__(self, inner: ModelProvider, fixtures_dir: str | Path) -> None:
        self._inner = inner
        self._dir = Path(fixtures_dir)
        self.name = getattr(inner, "name", "recording")

    def complete(self, messages: Sequence[Message], params: ModelParams) -> ModelResponse:
        response = self._inner.complete(messages, params)
        key = prompt_hash(messages)
        conv, turn = conversation_position(messages)
        self._dir.mkdir(parents=True, exist_ok=True)
        record = {"prompt_hash": key, "conversation_key": conv, "turn": turn,
                  "response": response.model_dump(mode="json")}
        (self._dir / f"{key}.json").write_text(
            json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return response


# --------------------------------------------------------------------------- factory


def build_provider(
    config: ModelConfig,
    *,
    env: Mapping[str, str] | None = None,
    replay_dir: str | Path | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
) -> ModelProvider:
    """Create the provider named by ``config.provider``.

    API keys come only from ``$I2F_MODEL_API_KEY``. The replay fixture directory is
    ``replay_dir``, else ``$I2F_REPLAY_DIR``, else an empty replay provider.
    """
    env = os.environ if env is None else env
    if config.provider == "replay":
        directory = replay_dir or env.get(REPLAY_DIR_ENV)
        return ReplayProvider.from_dir(directory) if directory else ReplayProvider()
    api_key = env.get(API_KEY_ENV) or None
    if config.provider == "azure_openai":
        return AzureOpenAIProvider(
            config.endpoint or "",
            api_key,
            api_version=env.get(AZURE_API_VERSION_ENV) or DEFAULT_AZURE_API_VERSION,
            timeout_s=timeout_s,
            transport=transport,
        )
    if config.provider == "openai_compatible":
        return OpenAICompatibleProvider(
            config.endpoint or "", api_key, timeout_s=timeout_s, transport=transport
        )
    raise ConfigError(f"unknown model provider: {config.provider!r}")
