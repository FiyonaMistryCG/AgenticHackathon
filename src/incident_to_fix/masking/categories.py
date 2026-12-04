"""Sensitive_Data categories and Mask_Token shape (Req 8.2, 8.3)."""

from __future__ import annotations

import re
from enum import StrEnum

__all__ = [
    "SensitiveCategory",
    "BUILTIN_PRIORITY",
    "CATEGORY_NAME_RE",
    "MASK_TOKEN_RE",
    "category_priority",
    "is_mask_token",
]


class SensitiveCategory(StrEnum):
    """Built-in categories from the Glossary's Sensitive_Data definition."""

    PERSON_NAME = "PERSON_NAME"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    POSTAL_ADDRESS = "POSTAL_ADDRESS"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    NATIONAL_ID = "NATIONAL_ID"
    MRN = "MRN"
    IP_ADDRESS = "IP_ADDRESS"
    CONNECTION_STRING = "CONNECTION_STRING"
    API_KEY = "API_KEY"
    BEARER_TOKEN = "BEARER_TOKEN"
    PASSWORD = "PASSWORD"


# Tie-break order when two overlapping detector spans have the same length.
# Secrets first (most harmful if leaked), then identifiers, then contact data.
BUILTIN_PRIORITY: tuple[SensitiveCategory, ...] = (
    SensitiveCategory.CONNECTION_STRING,
    SensitiveCategory.BEARER_TOKEN,
    SensitiveCategory.API_KEY,
    SensitiveCategory.PASSWORD,
    SensitiveCategory.NATIONAL_ID,
    SensitiveCategory.MRN,
    SensitiveCategory.DATE_OF_BIRTH,
    SensitiveCategory.EMAIL,
    SensitiveCategory.IP_ADDRESS,
    SensitiveCategory.PHONE,
    SensitiveCategory.POSTAL_ADDRESS,
    SensitiveCategory.PERSON_NAME,
)
_PRIORITY_INDEX = {c.value: i for i, c in enumerate(BUILTIN_PRIORITY)}

CATEGORY_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
"""Valid category names (built-in and custom). Tokens are ``<CATEGORY_N>``."""

MASK_TOKEN_RE = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>")
"""Shape of every Mask_Token. Existing tokens are always protected (idempotence)."""


def category_priority(category: str) -> int:
    """Lower is higher priority. Custom categories rank after all built-ins."""
    return _PRIORITY_INDEX.get(str(category), len(BUILTIN_PRIORITY))


def is_mask_token(text: str) -> bool:
    return MASK_TOKEN_RE.fullmatch(text) is not None
