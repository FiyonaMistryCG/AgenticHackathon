"""Protected (never-masked) identifiers and fields (Req 8.4, 8.5).

Two strengths of protection:

* **Hard**: existing Mask_Tokens. Any detector span that touches a token is dropped.
  This is what makes masking idempotent.
* **Soft**: trace/span IDs, ``traceparent``, GUIDs, git SHAs, exception type names and
  stack frames. A detector span lying entirely inside one of these is dropped. A
  detector span that extends beyond a protected region still wins, so a protected
  pattern can never be used to smuggle a sensitive value through (for example a hex
  run that happens to be the local part of an email address).

A hex run that directly follows a credential-style key label (``x-api-key=``,
``api_key:``, ``token=``, ``secret=`` ...) gets no soft protection: it is a secret, not
an identifier, and the credential detectors mask it as ``API_KEY``.
"""

from __future__ import annotations

import ipaddress
import re

from .categories import MASK_TOKEN_RE
from .detectors import CREDENTIAL_ASSIGNMENT, Span

__all__ = [
    "HARD",
    "PROTECTED_FIELDS",
    "SOFT_PATTERNS",
    "find_protected",
    "is_credential_labelled",
    "is_identifier_shaped",
    "normalise_field",
    "soft_spans",
]

HARD = "MASK_TOKEN"

SOFT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("TRACEPARENT", re.compile(r"\b[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}\b")),
    (
        "GUID",
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
    ),
    # W3C trace IDs (32 hex), span IDs (16 hex) and git SHAs (7-40 hex). Require at
    # least one digit and one a-f letter so plain digit runs (phone numbers, national
    # IDs) are not protected by accident.
    (
        "HEX_ID",
        re.compile(r"(?<![\w@.+\-])(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,40}(?![\w@\-])"),
    ),
    (
        "EXCEPTION_TYPE",
        re.compile(r"\b(?:[A-Z][A-Za-z0-9_]*\.)*[A-Z][A-Za-z0-9_]*(?:Exception|Error)\b"),
    ),
    (
        "STACK_FRAME",
        re.compile(
            r"\bat [A-Za-z_][\w.`<>+\[\],]*\([^)\n]*\)(?: in [^\n]*?:line \d+)?"
        ),
    ),
)


#: Matches when the text *ends* with a credential label assignment (``x-api-key=``,
#: ``"token": "``). Checked against a bounded window before each HEX_ID span.
_LABEL_BEFORE_RE = re.compile(rf"{CREDENTIAL_ASSIGNMENT}\Z")
_LABEL_WINDOW = 48


def is_credential_labelled(text: str, start: int) -> bool:
    """True if ``text[start:]`` is the value of a credential-style key label."""
    return _LABEL_BEFORE_RE.search(text, max(0, start - _LABEL_WINDOW), start) is not None


def soft_spans(text: str, patterns: tuple[tuple[str, re.Pattern[str]], ...] | list) -> list[Span]:
    """Soft protected spans for ``patterns``.

    A HEX_ID that directly follows a credential label (``api_key: 3f9a...``,
    ``token=...``) is a secret, not a trace/span ID or SHA, so it gets no protection.
    Field-based protection (``trace_id``, ``span_id``, ``commit`` ...) and bare hex
    runs are unaffected.
    """
    return [
        Span(m.start(), m.end(), name, m.group(0))
        for name, pattern in patterns
        for m in pattern.finditer(text)
        if not (name == "HEX_ID" and is_credential_labelled(text, m.start()))
    ]


def find_protected(text: str) -> tuple[list[Span], list[Span]]:
    """Return ``(hard, soft)`` protected spans for ``text``."""
    hard = [Span(m.start(), m.end(), HARD, m.group(0)) for m in MASK_TOKEN_RE.finditer(text)]
    return hard, soft_spans(text, SOFT_PATTERNS)


def normalise_field(name: str) -> str:
    """``customer_Name`` / ``customer-name`` / ``customerName`` -> ``customername``."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


# Structured-record fields whose identifier-shaped values are kept as-is (Req 8.4).
PROTECTED_FIELDS: frozenset[str] = frozenset(
    {
        "traceid",
        "spanid",
        "parentspanid",
        "traceparent",
        "diagnosticid",
        "correlationid",
        "commit",
        "commitid",
        "sha",
        "exceptiontype",
    }
)

_IDENTIFIER_SHAPE = re.compile(r"^[A-Za-z0-9_\-:./]{1,128}$")


def is_identifier_shaped(value: str) -> bool:
    """True for values that look like identifiers (no spaces, no ``@``, not an IP).

    A protected field whose value is *not* identifier-shaped is masked as normal text,
    so a mislabelled field cannot leak sensitive content.
    """
    if not _IDENTIFIER_SHAPE.match(value):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return False
