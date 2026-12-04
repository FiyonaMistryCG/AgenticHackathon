"""Message, parameter and response types shared by the gateway and providers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "Message",
    "ModelParams",
    "ModelProvider",
    "ModelResponse",
    "conversation_position",
    "prompt_hash",
]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Message(_Frozen):
    role: Literal["system", "user", "assistant"]
    content: str


class ModelParams(_Frozen):
    model_id: str = Field(min_length=1)
    temperature: float = Field(ge=0.0, le=2.0)
    max_tokens: int = Field(gt=0)


class ModelResponse(_Frozen):
    content: str
    model_id: str
    finish_reason: str | None = None


@runtime_checkable
class ModelProvider(Protocol):
    name: str

    def complete(self, messages: Sequence[Message], params: ModelParams) -> ModelResponse: ...


def prompt_hash(messages: Sequence[Message]) -> str:
    """SHA-256 over the canonical JSON of the (already masked) messages.

    Used as the replay fixture key. Model parameters are deliberately excluded so a
    fixture recorded with one temperature replays under another.
    """
    doc = [{"role": m.role, "content": m.content} for m in messages]
    data = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def conversation_position(messages: Sequence[Message]) -> tuple[str, int]:
    """``(conversation key, turn)`` used as the replay fallback key.

    The conversation key hashes the opening of the conversation (the system prompt and
    the first user message, i.e. the agent definition and its task); the turn is the
    number of assistant replies already in the conversation. Unlike :func:`prompt_hash`
    it does not depend on later tool results, so a fixture still replays when a tool
    returns run-specific text (build durations, absolute working-copy paths).
    """
    head = list(messages[:2])
    turn = sum(1 for m in messages if m.role == "assistant")
    return prompt_hash(head), turn
