"""Configuration loader for ``i2f.config.yaml``.

Rules enforced here (design: Data Models / Configuration):

* The schema is closed (``extra="forbid"`` at every level). There is deliberately no
  approval-related key, so no configuration can bypass the Approval_Gate (Req 10.6).
* Credential-shaped keys (``key|secret|token|password|connection string``) must not hold
  literal values. They may only hold a ``${ENV_VAR}`` reference (Req 14.5). This check
  runs on the raw document, before environment expansion, and error messages name the
  key path only, never the value.
* ``${ENV_VAR}`` references in string values are expanded from the environment.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

__all__ = [
    "AdaptersConfig",
    "ConfigError",
    "DatasetConfig",
    "FixConfig",
    "I2fConfig",
    "MaskingConfig",
    "ModelConfig",
    "PlaybookConfig",
    "ThresholdsConfig",
    "DEFAULT_CONFIG_FILENAME",
    "default_config",
    "expand_env",
    "find_literal_secrets",
    "load_config",
    "parse_config",
]

DEFAULT_CONFIG_FILENAME = "i2f.config.yaml"

SECRET_KEY_PATTERN = re.compile(r"(?i)(key|secret|token|password|connection.?string)")
"""Keys matching this pattern are treated as credential-shaped (Req 14.5)."""

# Credential-shaped key names that are known to hold non-secret numeric settings.
_NUMERIC_EXEMPT_KEYS = frozenset({"max_tokens"})

_ENV_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_ENV_REF_FULL = re.compile(rf"^\$\{{({_ENV_NAME})\}}$")
_ENV_REF_ANY = re.compile(rf"\$\{{({_ENV_NAME})\}}")


class ConfigError(ValueError):
    """Raised when a configuration document is invalid or unsafe."""


# --------------------------------------------------------------------------- models


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ModelConfig(_Strict):
    provider: Literal["azure_openai", "openai_compatible", "replay"] = "azure_openai"
    model_id: str = Field(default="gpt-4o", min_length=1)
    endpoint: str | None = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, gt=0)


class AdaptersConfig(_Strict):
    telemetry: Literal["mock", "appinsights"] = "mock"
    dead_letter: Literal["mock", "servicebus"] = "mock"
    source_control: Literal["mock", "github", "azure_devops"] = "mock"
    pull_request: Literal["mock", "github", "azure_devops"] = "mock"


class ThresholdsConfig(_Strict):
    confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    specialist_timeout_s: float = Field(default=120.0, gt=0)
    lookback_days: int = Field(default=7, ge=1)
    max_candidates: int = Field(default=5, ge=1)


class FixConfig(_Strict):
    max_revisions: int = Field(default=2, ge=0)


class MaskingConfig(_Strict):
    custom_rules: str | None = "./i2f.masking.yaml"
    vault: Literal["memory", "encrypted_file"] = "memory"


class PlaybookConfig(_Strict):
    extension: str | None = None


class DatasetConfig(_Strict):
    root: str = "./dataset"


class I2fConfig(_Strict):
    """Top-level ``i2f.config.yaml`` model. No approval-bypass key exists by design."""

    model: ModelConfig = ModelConfig()
    adapters: AdaptersConfig = AdaptersConfig()
    thresholds: ThresholdsConfig = ThresholdsConfig()
    fix: FixConfig = FixConfig()
    masking: MaskingConfig = MaskingConfig()
    playbook: PlaybookConfig = PlaybookConfig()
    dataset: DatasetConfig = DatasetConfig()


# --------------------------------------------------------------------------- helpers


def _is_env_ref(value: Any) -> bool:
    return isinstance(value, str) and _ENV_REF_FULL.match(value.strip()) is not None


def find_literal_secrets(doc: Any, _path: str = "") -> list[str]:
    """Return dotted key paths of credential-shaped keys holding literal values.

    A credential-shaped key may hold ``None``, a ``${ENV_VAR}`` reference, or a nested
    mapping/list whose leaves obey the same rule. Values themselves are never returned.
    """
    found: list[str] = []
    if isinstance(doc, Mapping):
        for raw_key, value in doc.items():
            key = str(raw_key)
            path = f"{_path}.{key}" if _path else key
            if SECRET_KEY_PATTERN.search(key) and key not in _NUMERIC_EXEMPT_KEYS:
                found.extend(_literal_leaves(value, path))
            else:
                found.extend(find_literal_secrets(value, path))
    elif isinstance(doc, list):
        for i, item in enumerate(doc):
            found.extend(find_literal_secrets(item, f"{_path}[{i}]"))
    return found


def _literal_leaves(value: Any, path: str) -> list[str]:
    """Under a credential-shaped key every leaf must be None or an env reference."""
    if value is None or _is_env_ref(value):
        return []
    if isinstance(value, Mapping):
        out: list[str] = []
        for k, v in value.items():
            out.extend(_literal_leaves(v, f"{path}.{k}"))
        return out
    if isinstance(value, list):
        out = []
        for i, v in enumerate(value):
            out.extend(_literal_leaves(v, f"{path}[{i}]"))
        return out
    return [path]


def expand_env(doc: Any, env: Mapping[str, str] | None = None, _path: str = "") -> Any:
    """Expand ``${ENV_VAR}`` references in every string value.

    A value that is exactly ``${VAR}`` becomes the variable's value, or ``None`` when the
    variable is unset (so optional settings such as an unused model endpoint can stay
    unconfigured). An embedded reference to an unset variable raises ``ConfigError``.
    """
    env = os.environ if env is None else env
    if isinstance(doc, Mapping):
        return {k: expand_env(v, env, f"{_path}.{k}" if _path else str(k)) for k, v in doc.items()}
    if isinstance(doc, list):
        return [expand_env(v, env, f"{_path}[{i}]") for i, v in enumerate(doc)]
    if isinstance(doc, str):
        full = _ENV_REF_FULL.match(doc.strip())
        if full:
            return env.get(full.group(1))

        def _sub(m: re.Match[str]) -> str:
            name = m.group(1)
            if name not in env:
                raise ConfigError(f"{_path}: environment variable '{name}' is not set")
            return env[name]

        return _ENV_REF_ANY.sub(_sub, doc)
    return doc


def _format_validation_error(exc: ValidationError) -> str:
    # Use locations and messages only; never echo input values.
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        loc = ".".join(str(p) for p in err["loc"]) or "<root>"
        parts.append(f"{loc}: {err['msg']}")
    return "invalid configuration: " + "; ".join(parts)


# --------------------------------------------------------------------------- public API


def parse_config(doc: Mapping[str, Any] | None, env: Mapping[str, str] | None = None) -> I2fConfig:
    """Validate a raw configuration mapping and return an :class:`I2fConfig`."""
    if doc is None:
        doc = {}
    if not isinstance(doc, Mapping):
        raise ConfigError("invalid configuration: top level must be a mapping")

    secrets = find_literal_secrets(doc)
    if secrets:
        raise ConfigError(
            "literal credential values are not allowed; use ${ENV_VAR} references for: "
            + ", ".join(secrets)
        )

    expanded = expand_env(doc, env)
    try:
        return I2fConfig.model_validate(expanded)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc)) from None


def load_config(path: str | Path | None = None, env: Mapping[str, str] | None = None) -> I2fConfig:
    """Load ``i2f.config.yaml`` from ``path``.

    Resolution order when ``path`` is ``None``: ``$I2F_CONFIG``, then
    ``./i2f.config.yaml``; if neither exists the built-in defaults are returned.
    """
    env_map = os.environ if env is None else env
    if path is None:
        candidate = env_map.get("I2F_CONFIG") or DEFAULT_CONFIG_FILENAME
        path = Path(candidate)
        if not path.exists():
            if env_map.get("I2F_CONFIG"):
                raise ConfigError(f"configuration file not found: {path}")
            return default_config()
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc.strerror}") from None
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        # Report position only; YAML error snippets could echo secret-bearing lines.
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        raise ConfigError(f"configuration file {path} is not valid YAML{where}") from None
    return parse_config(doc, env)


def default_config() -> I2fConfig:
    """Built-in defaults: mock adapters, confidence 0.6, timeout 120 s, look-back 7 days,
    max candidates 5, max revisions 2."""
    return I2fConfig()
