"""The Masker: detection, overlap resolution, tokenisation (Req 8.1-8.6, 8.10, 8.11).

Algorithm for one text:

1. Find protected spans: hard (existing Mask_Tokens) and soft (trace/span IDs, GUIDs,
   git SHAs, exception types, stack frames). A hex run that directly follows a
   credential label (``x-api-key=``, ``token:`` ...) is not protected.
2. Run every detector (built-in then custom). Drop matches that are allow-listed,
   that touch a hard span, or that lie entirely inside a soft span.
3. Resolve overlaps greedily: longest match first, then category priority, then
   leftmost.
4. Issue tokens left to right through the per-run :class:`Vault`, replace right to
   left, and count replacements per category.
5. Rescan the output and repeat until nothing is detected (bounded). This makes the
   output scan-clean and masking idempotent even when a dropped overlapping match
   would surface after the first replacement. Not converging is a ``MaskingError``.

Every failure (detector exception, timeout, invalid rules, vault error) raises
:class:`MaskingError`. There is no unmasked fallback.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .categories import SensitiveCategory as C
from .categories import category_priority, is_mask_token
from .detectors import Detector, Span, builtin_detectors
from .errors import MaskingError
from .protected import (
    PROTECTED_FIELDS,
    SOFT_PATTERNS,
    find_protected,
    is_identifier_shaped,
    normalise_field,
    soft_spans,
)
from .rules import AllowList, load_custom_rules
from .vault import EncryptedFileVault, Vault

__all__ = [
    "DEFAULT_TIMEOUT_S",
    "MAX_PASSES",
    "MaskResult",
    "Masker",
    "SENSITIVE_FIELDS",
    "build_masker",
    "create_vault",
]

DEFAULT_TIMEOUT_S = 5.0
MAX_PASSES = 4

# Structured-record fields whose whole string value is one Sensitive_Data value.
SENSITIVE_FIELDS: dict[str, C] = {
    **dict.fromkeys(
        ["customername", "fullname", "firstname", "lastname", "patientname", "contactname",
         "accountholder", "cardholdername"],
        C.PERSON_NAME,
    ),
    **dict.fromkeys(["email", "emailaddress", "customeremail", "contactemail"], C.EMAIL),
    **dict.fromkeys(["phone", "phonenumber", "mobile", "telephone", "contactphone"], C.PHONE),
    **dict.fromkeys(
        ["address", "postaladdress", "streetaddress", "shippingaddress", "billingaddress"],
        C.POSTAL_ADDRESS,
    ),
    **dict.fromkeys(["dob", "dateofbirth", "birthdate"], C.DATE_OF_BIRTH),
    **dict.fromkeys(["ssn", "nationalid", "nino", "socialsecuritynumber"], C.NATIONAL_ID),
    **dict.fromkeys(["mrn", "medicalrecordnumber"], C.MRN),
    **dict.fromkeys(["ip", "ipaddress", "clientip", "remoteip", "sourceip"], C.IP_ADDRESS),
    **dict.fromkeys(["connectionstring"], C.CONNECTION_STRING),
    # Credential-labelled fields: the whole value is a secret even when it is shaped
    # like a hex trace/span ID or git SHA (``{"x-api-key": "3f9a..."}``).
    **dict.fromkeys(
        ["apikey", "xapikey", "subscriptionkey", "accesskey", "secretkey", "privatekey",
         "clientsecret", "secret", "token", "apitoken", "authtoken", "sessiontoken"],
        C.API_KEY,
    ),
    **dict.fromkeys(["accesstoken", "bearertoken", "idtoken", "refreshtoken"], C.BEARER_TOKEN),
    **dict.fromkeys(["password", "passwd", "pwd"], C.PASSWORD),
}

_STACK_FIELDS = frozenset({"stack", "stacktrace"})


@dataclass(frozen=True)
class MaskResult:
    """Masked content plus the number of values replaced per category (Req 8.11)."""

    masked: Any
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def text(self) -> str:
        if not isinstance(self.masked, str):
            raise TypeError("MaskResult.text is only available for text results")
        return self.masked

    @property
    def total(self) -> int:
        return sum(self.counts.values())


class Masker:
    def __init__(
        self,
        detectors: Sequence[Detector] | None = None,
        protected: Sequence[tuple[str, Any]] | None = None,
        allow_list: AllowList | None = None,
        vault: Vault | None = None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.detectors: tuple[Detector, ...] = tuple(
            builtin_detectors() if detectors is None else detectors
        )
        self.protected = tuple(SOFT_PATTERNS if protected is None else protected)
        self.allow_list = allow_list or AllowList()
        self.vault = vault if vault is not None else Vault()
        self.timeout_s = timeout_s
        self._clock = clock

    def __repr__(self) -> str:
        return f"Masker(detectors={len(self.detectors)}, vault={self.vault!r})"

    # ------------------------------------------------------------------ public API

    def scan(self, text: str) -> list[Span]:
        """Detection only (hook, evaluation). Returns resolved, non-overlapping spans."""
        return self._guard(lambda deadline: self._detect(self._require_str(text), deadline))

    def mask_text(self, text: str) -> MaskResult:
        def run(deadline: float) -> MaskResult:
            counts: Counter[str] = Counter()
            masked = self._mask(self._require_str(text), deadline, counts)
            return MaskResult(masked, dict(counts))

        return self._guard(run)

    def mask_record(self, record: Any) -> MaskResult:
        """Field-aware masking of a structured artefact (mapping/list/scalars)."""

        def run(deadline: float) -> MaskResult:
            counts: Counter[str] = Counter()
            masked = self._walk(record, (), deadline, counts)
            return MaskResult(masked, dict(counts))

        return self._guard(run)

    # ------------------------------------------------------------------ internals

    def _guard(self, fn: Callable[[float], Any]) -> Any:
        deadline = self._clock() + self.timeout_s
        try:
            return fn(deadline)
        except MaskingError:
            raise
        except Exception as exc:  # fail closed, never echo content
            raise MaskingError(f"masking failed ({type(exc).__name__})") from None

    @staticmethod
    def _require_str(text: Any) -> str:
        if not isinstance(text, str):
            raise MaskingError(f"cannot mask content of type {type(text).__name__}")
        return text

    def _check(self, deadline: float) -> None:
        if self._clock() > deadline:
            raise MaskingError(f"masking timed out after {self.timeout_s} s")

    def _detect(self, text: str, deadline: float) -> list[Span]:
        if not text:
            return []
        hard, soft = find_protected(text)
        if self.protected is not SOFT_PATTERNS:
            soft = soft_spans(text, self.protected)
        candidates: list[Span] = []
        for det in self.detectors:
            self._check(deadline)
            for span in det.find(text):
                if self.allow_list and self.allow_list.allows(span.value):
                    continue
                if any(span.overlaps(h) for h in hard):
                    continue
                if any(span.within(s) for s in soft):
                    continue
                candidates.append(span)
        self._check(deadline)
        candidates.sort(key=lambda s: (-s.length, category_priority(s.category), s.start))
        chosen: list[Span] = []
        for span in candidates:
            if not any(span.overlaps(c) for c in chosen):
                chosen.append(span)
        chosen.sort()
        return chosen

    def _mask(self, text: str, deadline: float, counts: Counter[str]) -> str:
        current = text
        for _ in range(MAX_PASSES):
            spans = self._detect(current, deadline)
            if not spans:
                return current
            for h in find_protected(current)[0]:
                self.vault.reserve(h.value)
            tokens = [self.vault.token_for(s.category, s.value) for s in spans]  # left to right
            out = current
            for span, token in sorted(zip(spans, tokens), key=lambda p: p[0].start, reverse=True):
                out = out[: span.start] + token + out[span.end :]
                counts[span.category] += 1
            current = out
        if self._detect(current, deadline):
            raise MaskingError("masking did not converge")
        return current

    def _walk(self, value: Any, path: tuple[str, ...], deadline: float, counts: Counter[str]) -> Any:
        self._check(deadline)
        if isinstance(value, Mapping):
            return {k: self._walk(v, path + (str(k),), deadline, counts) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._walk(v, path, deadline, counts) for v in value]
        if not isinstance(value, str):
            return value  # numbers, booleans, None carry no free text
        name = normalise_field(path[-1]) if path else ""
        dotted = normalise_field("".join(path[-2:])) if len(path) >= 2 else name
        if (name in PROTECTED_FIELDS or dotted in PROTECTED_FIELDS) and is_identifier_shaped(value):
            return value
        if name not in _STACK_FIELDS:
            category = SENSITIVE_FIELDS.get(name)
            if (
                category is not None
                and value.strip()
                and not is_mask_token(value)
                and not self.allow_list.allows(value)
            ):
                counts[category] += 1
                return self.vault.token_for(category, value)
        return self._mask(value, deadline, counts)


# --------------------------------------------------------------------------- factories


def create_vault(
    config: Any | None = None,
    *,
    run_id: str | None = None,
    runs_dir: str | Path = "runs",
    env: Mapping[str, str] | None = None,
) -> Vault:
    """Create the per-run vault selected by ``MaskingConfig.vault``."""
    kind = getattr(config, "vault", "memory") if config is not None else "memory"
    if kind == "memory":
        return Vault()
    if kind == "encrypted_file":
        if not run_id:
            raise MaskingError("encrypted vault requires a run_id")
        return EncryptedFileVault.from_env(Path(runs_dir) / run_id / "masking.vault", env)
    raise MaskingError(f"unknown vault kind: {kind!r}")


def build_masker(
    config: Any | None = None,
    vault: Vault | None = None,
    *,
    base_dir: str | Path | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Masker:
    """Build a Masker from ``MaskingConfig``: built-ins plus custom rules and allow-list."""
    rules_path = getattr(config, "custom_rules", None) if config is not None else None
    rules = load_custom_rules(rules_path, base_dir=base_dir)
    return Masker(
        detectors=[*builtin_detectors(), *rules.detectors],
        allow_list=rules.allow_list,
        vault=vault if vault is not None else Vault(),
        timeout_s=timeout_s,
    )
