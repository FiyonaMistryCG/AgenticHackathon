"""Masking hook: defense-in-depth scan of user prompts and tool arguments (Req 8.1, 8.7).

The primary masking guarantee lives at the tool boundary (``i2f-tools`` and
``ModelGateway``). This hook is the second layer: the harness runs it on
``UserPromptSubmit`` and ``PreToolUse`` with the event JSON on stdin, and it

* exits ``0`` when the content carries no Sensitive_Data,
* exits ``2`` (block) when Sensitive_Data is detected, printing a *masked* preview and
  per-category counts to stderr so the user or agent can resend the masked version,
* exits ``2`` (fail closed) on any error: unreadable/invalid event JSON, invalid
  configuration or custom rules, detector failure, or timeout.

Nothing written to stdout or stderr ever contains unmasked content. Error messages
carry only the error class and content-free ``MaskingError``/``ConfigError`` text.

Import-light by design: this module and ``..masking`` need only the standard library.
When the full core is installed, ``i2f.config.yaml`` is loaded and validated by
``..config`` (pydantic). When it is not (the APM hook ships this module and the
masking engine as ``i2f_core`` without ``config``), :func:`_light_masking_settings`
reads just the ``masking`` block with PyYAML, and fails closed if a config or rules
file exists but PyYAML is missing.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, TextIO

from ..masking import Masker, MaskingError, build_masker

try:  # full core: validated configuration (pydantic + PyYAML)
    from ..config import ConfigError, load_config
except ImportError:  # bundled hook core (stdlib only) or pydantic not installed

    class ConfigError(ValueError):  # type: ignore[no-redef]
        """Stand-in so the error handling below is identical in both modes."""

    load_config = None  # type: ignore[assignment]

DEFAULT_CONFIG_FILENAME = "i2f.config.yaml"
DEFAULT_RULES_PATH = "./i2f.masking.yaml"
_ENV_REF = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")

__all__ = ["EXIT_ALLOW", "EXIT_BLOCK", "MODES", "HookOutcome", "evaluate_event", "main"]

EXIT_ALLOW = 0
EXIT_BLOCK = 2
MODES = ("prompt", "tool-input")
PREVIEW_LIMIT = 4000

# Fields that hold the content to scan, per mode, across harness event shapes.
_CONTENT_KEYS: dict[str, tuple[str, ...]] = {
    "prompt": ("prompt", "user_prompt", "userPrompt", "message", "input"),
    "tool-input": ("tool_input", "toolInput", "tool_args", "toolArgs", "arguments", "input"),
}
# Harness metadata that is not model content; excluded when falling back to the whole event.
_METADATA_KEYS = frozenset(
    {
        "session_id", "sessionId", "transcript_path", "transcriptPath", "cwd",
        "hook_event_name", "hookEventName", "tool_name", "toolName",
        "permission_mode", "permissionMode",
    }
)


@dataclass(frozen=True)
class HookOutcome:
    exit_code: int
    message: str = ""
    counts: dict[str, int] = field(default_factory=dict)


def _extract_content(mode: str, event: Any) -> Any:
    if not isinstance(event, Mapping):
        return event
    for key in _CONTENT_KEYS[mode]:
        if key in event:
            return event[key]
    return {k: v for k, v in event.items() if k not in _METADATA_KEYS}


def _format_counts(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{cat}={n}" for cat, n in sorted(counts.items()))


def evaluate_event(mode: str, raw: str, masker: Masker) -> HookOutcome:
    """Scan one hook event. Raises nothing: every failure maps to a blocking outcome."""
    try:
        if mode not in MODES:
            return HookOutcome(EXIT_BLOCK, f"i2f-masking: unknown hook mode; expected one of {', '.join(MODES)}")
        if not raw or not raw.strip():
            return HookOutcome(EXIT_BLOCK, "i2f-masking: blocked (fail closed): empty hook event on stdin")
        try:
            event = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            # Never echo the payload: it may hold the very values we are guarding.
            return HookOutcome(EXIT_BLOCK, "i2f-masking: blocked (fail closed): hook event is not valid JSON")

        content = _extract_content(mode, event)
        if isinstance(content, str):
            result = masker.mask_text(content)
            preview = result.text
        else:
            result = masker.mask_record(content)
            preview = json.dumps(result.masked, ensure_ascii=False, sort_keys=True)

        if result.total == 0:
            return HookOutcome(EXIT_ALLOW)

        if len(preview) > PREVIEW_LIMIT:
            preview = preview[:PREVIEW_LIMIT] + " ...[truncated]"
        what = "prompt" if mode == "prompt" else "tool input"
        message = (
            f"i2f-masking: blocked: Sensitive_Data detected in {what} "
            f"({_format_counts(result.counts)}).\n"
            "Resend using the masked version below; mask tokens keep the category and "
            "stay consistent for repeated values.\n"
            f"--- masked preview ---\n{preview}"
        )
        return HookOutcome(EXIT_BLOCK, message, dict(result.counts))
    except (MaskingError, ConfigError) as exc:
        # These messages are content-free by contract.
        return HookOutcome(EXIT_BLOCK, f"i2f-masking: blocked (fail closed): {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001 - fail closed, never echo content
        return HookOutcome(EXIT_BLOCK, f"i2f-masking: blocked (fail closed): {type(exc).__name__}")


def _light_masking_settings(env: Mapping[str, str] | None = None) -> Any:
    """``masking`` settings without pydantic: same file resolution as ``load_config``
    (``$I2F_CONFIG``, then ``./i2f.config.yaml``, else defaults). Only ``custom_rules``
    matters to the hook; the vault is always in-memory here."""
    env = os.environ if env is None else env
    explicit = env.get("I2F_CONFIG")
    path = Path(explicit or DEFAULT_CONFIG_FILENAME)
    if not path.exists():
        if explicit:
            raise ConfigError(f"configuration file not found: {path}")
        return SimpleNamespace(custom_rules=DEFAULT_RULES_PATH, vault="memory")
    try:
        import yaml
    except ImportError:
        raise ConfigError(
            f"{path.name} found but PyYAML is not installed (pip install pyyaml==6.0.4)"
        ) from None
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc.strerror}") from None
    except yaml.YAMLError:
        raise ConfigError(f"configuration file {path} is not valid YAML") from None
    if doc is None:
        doc = {}
    if not isinstance(doc, Mapping):
        raise ConfigError("invalid configuration: top level must be a mapping")
    masking = doc.get("masking")
    if masking is None:
        masking = {}
    if not isinstance(masking, Mapping):
        raise ConfigError("invalid configuration: masking must be a mapping")
    rules = masking.get("custom_rules", DEFAULT_RULES_PATH)
    if isinstance(rules, str):
        ref = _ENV_REF.match(rules.strip())
        if ref:
            rules = env.get(ref.group(1))
    if rules is not None and not isinstance(rules, str):
        raise ConfigError("invalid configuration: masking.custom_rules must be a string")
    return SimpleNamespace(custom_rules=rules, vault="memory")


def default_masker() -> Masker:
    """The hook's masker: validated config when the full core is present, else light."""
    settings = load_config().masking if load_config is not None else _light_masking_settings()
    return build_masker(settings)


def _read_stdin(stream: TextIO) -> str:
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        return buffer.read().decode("utf-8")
    return stream.read()


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stderr: TextIO | None = None,
    masker: Masker | None = None,
) -> int:
    """CLI entry: ``i2f_mask_hook.py prompt|tool-input`` with the event JSON on stdin."""
    args = sys.argv[1:] if argv is None else argv
    err = stderr if stderr is not None else sys.stderr
    try:
        mode = args[0] if args else ""
        if masker is None:
            masker = default_masker()
        raw = _read_stdin(stdin if stdin is not None else sys.stdin)
        outcome = evaluate_event(mode, raw, masker)
    except (MaskingError, ConfigError) as exc:
        outcome = HookOutcome(EXIT_BLOCK, f"i2f-masking: blocked (fail closed): {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001 - fail closed, never echo content
        outcome = HookOutcome(EXIT_BLOCK, f"i2f-masking: blocked (fail closed): {type(exc).__name__}")
    if outcome.message:
        try:
            err.write(outcome.message + "\n")
            err.flush()
        except Exception:  # noqa: BLE001 - output failure must not turn a block into an allow
            pass
    return outcome.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
