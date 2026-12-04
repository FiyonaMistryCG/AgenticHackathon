"""Built-in Sensitive_Data detectors (Req 8.2).

Every detector is a :class:`RegexDetector`: a compiled pattern, an optional capture
group that holds the sensitive value (so a key such as ``password=`` stays readable
and only the value is masked), and an optional validator for shapes regexes cannot
check alone (IP addresses, high-entropy keys).

National IDs are matched on shape only. The synthetic dataset deliberately uses
invalid-checksum identifiers so they are fictional by construction, and those must
still be detected, so no checksum filter is applied.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .categories import SensitiveCategory as C
from .names import FIRST_NAMES, LAST_NAMES

__all__ = [
    "CREDENTIAL_ASSIGNMENT",
    "CREDENTIAL_LABEL",
    "Detector",
    "RegexDetector",
    "Span",
    "builtin_detectors",
    "shannon_entropy",
]


@dataclass(frozen=True, order=True)
class Span:
    """A detected (or protected) region ``text[start:end]``.

    ``value`` is excluded from ``repr`` so logging a span never leaks the original.
    """

    start: int
    end: int
    category: str
    value: str = field(repr=False, compare=False)

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: "Span") -> bool:
        return self.start < other.end and other.start < self.end

    def within(self, other: "Span") -> bool:
        return other.start <= self.start and self.end <= other.end


@runtime_checkable
class Detector(Protocol):
    category: str

    def find(self, text: str) -> list[Span]: ...


class RegexDetector:
    """Regex-based detector. ``group`` selects the sensitive part of each match."""

    def __init__(
        self,
        category: str,
        pattern: str | re.Pattern[str],
        *,
        group: int | str = 0,
        validator: Callable[[str], bool] | None = None,
        name: str | None = None,
    ) -> None:
        self.category = str(category)
        self.pattern = re.compile(pattern) if isinstance(pattern, str) else pattern
        self.group = group
        self.validator = validator
        self.name = name or self.category.lower()

    def find(self, text: str) -> list[Span]:
        spans: list[Span] = []
        for m in self.pattern.finditer(text):
            start, end = m.span(self.group)
            if start < 0 or end <= start:
                continue
            value = text[start:end]
            if self.validator is not None and not self.validator(value):
                continue
            spans.append(Span(start, end, self.category, value))
        return spans

    def __repr__(self) -> str:
        return f"RegexDetector({self.name!r}, category={self.category!r})"


# --------------------------------------------------------------------------- validators


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_high_entropy_key(value: str) -> bool:
    # Mixed case and digits are required, which keeps lowercase hex identifiers (trace
    # IDs, git SHAs) and uppercase GUIDs out of this rule.
    return (
        any(ch.isupper() for ch in value)
        and any(ch.islower() for ch in value)
        and any(ch.isdigit() for ch in value)
        and shannon_entropy(value) >= 4.0
    )


# --------------------------------------------------------------------------- patterns


def _alt(words: Iterable[str]) -> str:
    return "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))


_DATE = r"(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/.\-]\d{1,2}[/.\-]\d{2,4})"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_STREET_SUFFIX = (
    r"(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Way|"
    r"Place|Pl|Terrace|Close|Crescent|Square)"
)
#: Credential-style key labels. A value assigned to one of these (``x-api-key=...``,
#: ``"token": "..."``) is a secret even when it is shaped like a protected hex
#: identifier; ``protected.find_protected`` uses the same labels to drop the HEX_ID
#: protection for such values.
CREDENTIAL_LABEL = (
    r"(?:x-api-key|api[_\-]?key|subscription[_\-]?key|access[_\-]?key|secret[_\-]?key|"
    r"private[_\-]?key|client[_\-]?secret|(?:api|auth|access|refresh|id|session)[_\-]?token|"
    r"token|secret)"
)
#: ``label`` + optional closing quote + ``:``/``=`` + optional opening quote.
CREDENTIAL_ASSIGNMENT = rf"(?i:\b{CREDENTIAL_LABEL}\b)[\"']?\s*[:=]\s*[\"']?"
_CAP = r"[A-Z][a-z]+(?:-[A-Z][a-z]+)?"
_NAME_KEYS = r"(?:customer|patient|contact|full|first|last|user|account|holder)[_ \-]?name"


def builtin_detectors() -> list[RegexDetector]:
    """A fresh list of every built-in detector (one or more per category)."""
    first = _alt(FIRST_NAMES)
    last = _alt(LAST_NAMES)
    return [
        # ---- secrets
        RegexDetector(
            C.CONNECTION_STRING,
            r"(?i)(?:Endpoint=sb://|DefaultEndpointsProtocol=|AccountName=|Server=|"
            r"Data Source=|Host=)[^\"'\n<>]*?"
            r"(?:SharedAccessKey|AccountKey|Password|Pwd)=[^;\"'\s<>]+;?",
            name="connection_string",
        ),
        RegexDetector(
            C.BEARER_TOKEN,
            r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{8,}=*)",
            group=1,
            name="bearer_header",
        ),
        RegexDetector(
            C.BEARER_TOKEN,
            r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*",
            name="jwt",
        ),
        RegexDetector(
            C.API_KEY,
            r"\b(?:sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|"
            r"xox[abprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})\b",
            name="api_key_prefix",
        ),
        RegexDetector(
            C.API_KEY,
            r"(?i)\b(?:api[_\-]?key|x-api-key|subscription[_\-]?key|access[_\-]?key|"
            r"client[_\-]?secret)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-+/=.]{8,})",
            group=1,
            name="api_key_assignment",
        ),
        RegexDetector(
            # Generic labels (``token=``, ``secret:``, ``auth_token=``, ...). The value
            # must contain a digit so prose such as "token: CancellationToken" is left
            # alone; real keys and hex secrets virtually always do.
            C.API_KEY,
            rf"{CREDENTIAL_ASSIGNMENT}([A-Za-z0-9_\-+/=.]{{7,}})",
            group=1,
            validator=lambda v: any(ch.isdigit() for ch in v),
            name="credential_assignment",
        ),
        RegexDetector(
            C.API_KEY,
            r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{32,}(?![A-Za-z0-9_\-])",
            validator=_is_high_entropy_key,
            name="api_key_entropy",
        ),
        RegexDetector(
            C.PASSWORD,
            r"(?i)\b(?:password|passwd|pwd|pass)\b[\"']?\s*[:=]\s*[\"']?([^\s;,\"'&<>]+)",
            group=1,
            name="password_assignment",
        ),
        # ---- identifiers
        RegexDetector(C.NATIONAL_ID, r"(?<![\w\-])\d{3}-\d{2}-\d{4}(?![\w\-])", name="ssn"),
        RegexDetector(
            C.NATIONAL_ID,
            # Shape only, so reserved fictional prefixes such as "QQ" are detected too.
            r"\b[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b",
            name="uk_nino",
        ),
        RegexDetector(
            C.NATIONAL_ID,
            r"(?i)\b(?:national[_ \-]?id|ssn|nino|social[_ \-]?security[_ \-]?(?:number|no))"
            r"\b[\"']?\s*[:=#]\s*[\"']?([A-Z0-9][A-Z0-9 \-]{4,18}[A-Z0-9])",
            group=1,
            name="national_id_assignment",
        ),
        RegexDetector(
            C.MRN,
            r"(?i)\b(?:mrn|medical[_ \-]?record[_ \-]?(?:number|no))\b[\"']?[\s:#=\-]*[\"']?"
            r"([A-Z0-9][A-Z0-9\-]{3,19})\b",
            group=1,
            name="mrn",
        ),
        RegexDetector(
            C.DATE_OF_BIRTH,
            rf"(?i)\b(?:dob|date[_ \-]?of[_ \-]?birth|birth[_ \-]?date|born(?:\s+on)?)\b"
            rf"[\"']?\s*[:=]?\s*[\"']?({_DATE})",
            group=1,
            name="dob",
        ),
        # ---- contact data
        RegexDetector(
            C.EMAIL,
            r"(?<![\w.+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]*@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}",
            name="email",
        ),
        RegexDetector(
            C.IP_ADDRESS,
            rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\d)(?!\.\d)",
            validator=_is_ip,
            name="ipv4",
        ),
        RegexDetector(
            C.IP_ADDRESS,
            r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
            validator=lambda v: ":" in v and _is_ip(v),
            name="ipv6",
        ),
        RegexDetector(
            C.PHONE,
            r"(?<![\w+\-])(?:\+\d{1,3}[ .\-]?)?(?:\(\d{2,4}\)[ .\-]?|\d{2,4}[ .\-])"
            r"\d{3,4}[ .\-]\d{3,4}(?![\w\-])",
            name="phone",
        ),
        RegexDetector(
            C.POSTAL_ADDRESS,
            rf"\b\d{{1,5}}\s+(?:{_CAP}\s+){{1,4}}{_STREET_SUFFIX}\b\.?"
            rf"(?:,\s*{_CAP}(?:\s+{_CAP})*)?"
            r"(?:,?\s*(?:[A-Z]{2}\s+\d{5}(?:-\d{4})?|[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}))?",
            name="postal_address",
        ),
        RegexDetector(
            C.PERSON_NAME,
            rf"\b(?:{first})\s+(?:{last}|{_CAP})\b",
            name="person_name_dictionary",
        ),
        RegexDetector(
            C.PERSON_NAME,
            rf"\b(?:Mr|Mrs|Ms|Mx|Dr)\.?\s+(?:{last})\b",
            name="person_name_title",
        ),
        RegexDetector(
            C.PERSON_NAME,
            rf"(?i:\b{_NAME_KEYS})\b[\"']?\s*[:=]\s*[\"']?({_CAP}(?:\s+{_CAP}){{1,2}})",
            group=1,
            name="person_name_field",
        ),
    ]
