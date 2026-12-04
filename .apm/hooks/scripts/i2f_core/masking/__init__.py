"""incident_to_fix.masking: Sensitive_Data detection and masking (Req 8)."""

from .categories import MASK_TOKEN_RE, SensitiveCategory, is_mask_token
from .detectors import Detector, RegexDetector, Span, builtin_detectors
from .errors import MaskingError
from .masker import (
    DEFAULT_TIMEOUT_S,
    SENSITIVE_FIELDS,
    Masker,
    MaskResult,
    build_masker,
    create_vault,
)
from .protected import PROTECTED_FIELDS, SOFT_PATTERNS, find_protected
from .rules import AllowList, CustomRules, load_custom_rules, parse_custom_rules
from .vault import VAULT_KEY_ENV, EncryptedFileVault, Vault

__all__ = [
    "AllowList",
    "CustomRules",
    "DEFAULT_TIMEOUT_S",
    "Detector",
    "EncryptedFileVault",
    "MASK_TOKEN_RE",
    "MaskResult",
    "Masker",
    "MaskingError",
    "PROTECTED_FIELDS",
    "RegexDetector",
    "SENSITIVE_FIELDS",
    "SOFT_PATTERNS",
    "SensitiveCategory",
    "Span",
    "VAULT_KEY_ENV",
    "Vault",
    "build_masker",
    "builtin_detectors",
    "create_vault",
    "find_protected",
    "is_mask_token",
    "load_custom_rules",
    "parse_custom_rules",
]
