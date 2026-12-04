"""Custom masking rules from ``i2f.masking.yaml`` (Req 8.10).

File format::

    rules:                      # extra detectors, applied in addition to built-ins
      - name: customer-ref
        category: CUSTOMER_REF  # built-in or custom, [A-Z][A-Z0-9_]*
        pattern: 'CUST-\\d{6}'
        group: 0                # optional capture group holding the value
    allow_list:                 # values that are never masked
      literals: ["support@sampleshop.example.com"]
      patterns: ['noreply@.*\\.example\\.com']

Any invalid rule raises :class:`MaskingError`; the kit never runs with a partially
applied rule set.

PyYAML is imported lazily, only when a rules file actually exists, so the masking
engine (and the APM hook that bundles it) runs on the standard library alone when no
custom rules are configured. A rules file without PyYAML installed fails closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .categories import CATEGORY_NAME_RE
from .detectors import RegexDetector
from .errors import MaskingError

__all__ = ["AllowList", "CustomRules", "DEFAULT_RULES_PATH", "load_custom_rules", "parse_custom_rules"]

DEFAULT_RULES_PATH = "./i2f.masking.yaml"


@dataclass(frozen=True)
class AllowList:
    literals: frozenset[str] = frozenset()
    patterns: tuple[re.Pattern[str], ...] = ()

    def allows(self, value: str) -> bool:
        return value in self.literals or any(p.fullmatch(value) for p in self.patterns)

    def __bool__(self) -> bool:
        return bool(self.literals or self.patterns)


@dataclass(frozen=True)
class CustomRules:
    detectors: tuple[RegexDetector, ...] = ()
    allow_list: AllowList = field(default_factory=AllowList)


def _compile(pattern: Any, where: str) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise MaskingError(f"{where}: pattern must be a non-empty string")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise MaskingError(f"{where}: invalid regular expression ({exc.msg})") from None
    return compiled


def parse_custom_rules(doc: Any) -> CustomRules:
    if doc is None:
        return CustomRules()
    if not isinstance(doc, dict):
        raise MaskingError("custom masking rules: top level must be a mapping")
    unknown = set(doc) - {"rules", "allow_list"}
    if unknown:
        raise MaskingError(f"custom masking rules: unknown keys {sorted(unknown)}")

    detectors: list[RegexDetector] = []
    rules = doc.get("rules") or []
    if not isinstance(rules, list):
        raise MaskingError("custom masking rules: 'rules' must be a list")
    for i, rule in enumerate(rules):
        where = f"rules[{i}]"
        if not isinstance(rule, dict):
            raise MaskingError(f"{where}: must be a mapping")
        extra = set(rule) - {"name", "category", "pattern", "group"}
        if extra:
            raise MaskingError(f"{where}: unknown keys {sorted(extra)}")
        category = rule.get("category")
        if not isinstance(category, str) or not CATEGORY_NAME_RE.match(category):
            raise MaskingError(f"{where}: category must match [A-Z][A-Z0-9_]*")
        compiled = _compile(rule.get("pattern"), where)
        if compiled.fullmatch(""):
            raise MaskingError(f"{where}: pattern must not match the empty string")
        group = rule.get("group", 0)
        if isinstance(group, bool) or not isinstance(group, (int, str)):
            raise MaskingError(f"{where}: group must be an integer or group name")
        if isinstance(group, int) and not 0 <= group <= compiled.groups:
            raise MaskingError(f"{where}: group {group} does not exist in pattern")
        if isinstance(group, str) and group not in compiled.groupindex:
            raise MaskingError(f"{where}: named group {group!r} does not exist in pattern")
        name = rule.get("name") or f"custom_{i}"
        detectors.append(RegexDetector(category, compiled, group=group, name=str(name)))

    allow = doc.get("allow_list") or {}
    if not isinstance(allow, dict):
        raise MaskingError("custom masking rules: 'allow_list' must be a mapping")
    extra = set(allow) - {"literals", "patterns"}
    if extra:
        raise MaskingError(f"allow_list: unknown keys {sorted(extra)}")
    literals = allow.get("literals") or []
    patterns = allow.get("patterns") or []
    if not isinstance(literals, list) or not all(isinstance(x, str) and x for x in literals):
        raise MaskingError("allow_list.literals must be a list of non-empty strings")
    if not isinstance(patterns, list):
        raise MaskingError("allow_list.patterns must be a list")
    compiled_allow = tuple(_compile(p, f"allow_list.patterns[{i}]") for i, p in enumerate(patterns))
    return CustomRules(tuple(detectors), AllowList(frozenset(literals), compiled_allow))


def load_custom_rules(path: str | Path | None, *, base_dir: str | Path | None = None) -> CustomRules:
    """Load custom rules.

    ``None`` means no custom rules. A missing file at the default location
    (``./i2f.masking.yaml``) is treated as "no custom rules". A missing file at any
    other configured path is an error, so a team's explicitly configured rules can
    never be silently skipped.
    """
    if path is None:
        return CustomRules()
    p = Path(path)
    if base_dir is not None and not p.is_absolute():
        p = Path(base_dir) / p
    if not p.exists():
        if Path(str(path)) == Path(DEFAULT_RULES_PATH):
            return CustomRules()
        raise MaskingError(f"custom masking rules file not found: {path}")
    try:
        import yaml
    except ImportError:
        raise MaskingError(
            "custom masking rules need PyYAML (pip install pyyaml==6.0.4)"
        ) from None
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise MaskingError(f"cannot read custom masking rules: {exc.strerror}") from None
    except yaml.YAMLError:
        raise MaskingError(f"custom masking rules file {path} is not valid YAML") from None
    return parse_custom_rules(doc)
