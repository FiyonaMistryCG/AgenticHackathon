"""incident_to_fix.model: Foundation_Model gateway and providers (Req 8.1, 8.6, 8.11, 15.1, 15.3)."""

from .errors import (
    ModelEndpointUnavailable,
    ModelError,
    ModelProviderError,
    ModelRunHalted,
    ReplayMiss,
)
from .gateway import HaltCallback, ModelGateway
from .providers import (
    API_KEY_ENV,
    AZURE_API_VERSION_ENV,
    REPLAY_DIR_ENV,
    UNAVAILABLE_STATUSES,
    AzureOpenAIProvider,
    OpenAICompatibleProvider,
    RecordingProvider,
    ReplayProvider,
    build_provider,
)
from .scripted import SCRIPTED_LABEL, SCRIPTED_MODEL_ID, ScriptedDemoProvider, load_scenarios
from .types import (
    Message,
    ModelParams,
    ModelProvider,
    ModelResponse,
    conversation_position,
    prompt_hash,
)

__all__ = [
    "SCRIPTED_LABEL",
    "SCRIPTED_MODEL_ID",
    "ScriptedDemoProvider",
    "conversation_position",
    "load_scenarios",
    "API_KEY_ENV",
    "AZURE_API_VERSION_ENV",
    "REPLAY_DIR_ENV",
    "UNAVAILABLE_STATUSES",
    "AzureOpenAIProvider",
    "HaltCallback",
    "Message",
    "ModelEndpointUnavailable",
    "ModelError",
    "ModelGateway",
    "ModelParams",
    "ModelProvider",
    "ModelProviderError",
    "ModelResponse",
    "ModelRunHalted",
    "OpenAICompatibleProvider",
    "RecordingProvider",
    "ReplayMiss",
    "ReplayProvider",
    "build_provider",
    "prompt_hash",
]
