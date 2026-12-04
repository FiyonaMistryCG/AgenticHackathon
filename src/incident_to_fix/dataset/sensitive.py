"""Fictional Sensitive_Data values for the Synthetic_Dataset (Req 13.4, 13.5).

Every value is fictional by construction and drawn from a reserved range:

* names come from the vendored lists in :mod:`incident_to_fix.masking.names`, so the
  PERSON_NAME detector recognises every injected name;
* emails use ``example.com`` / ``example.org`` / ``example.net`` (RFC 2606);
* phone numbers use the NANP fictional block ``555-0100`` to ``555-0199``;
* IP addresses use the documentation ranges ``192.0.2.0/24``, ``198.51.100.0/24`` and
  ``203.0.113.0/24`` (RFC 5737);
* national IDs are never-issued US SSNs (area ``000`` or ``666``) or UK NINOs with the
  reserved ``QQ`` prefix;
* hosts in connection strings use the ``.invalid`` TLD (RFC 2606); keys, tokens and
  passwords are random strings marked ``synthetic`` where the format allows it;
* MRNs carry a ``SYN-`` prefix, and dates of birth fall between 1950 and 2003.

:func:`is_fictional` checks these rules and is used by tests and by the generator
itself as a guard before anything is written.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import random
import re
import string
from collections.abc import Callable
from datetime import date

from incident_to_fix.masking.categories import SensitiveCategory as C
from incident_to_fix.masking.names import FIRST_NAMES, LAST_NAMES

__all__ = ["ALL_CATEGORIES", "SyntheticValues", "is_fictional"]

ALL_CATEGORIES: tuple[str, ...] = tuple(c.value for c in C)

_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")
_AREA_CODES = ("202", "312", "415", "617", "720")
_DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")
_STREETS = ("Maple", "Juniper", "Harbour", "Willow", "Elm", "Orchard", "Lantern", "Cedar")
_SUFFIXES = ("Street", "Avenue", "Road", "Lane", "Drive", "Terrace")
_CITIES = ("Riverton", "Oakridge", "Fairview", "Brookhaven", "Millbrook", "Lakeside")
_ALNUM = string.ascii_letters + string.digits
_JWT_HEADER = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"  # {"alg":"HS256","typ":"JWT"}


class SyntheticValues:
    """Seeded factory for fictional values, one method per category."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self._makers: dict[str, Callable[[], str]] = {
            C.PERSON_NAME: self.person_name,
            C.EMAIL: self.email,
            C.PHONE: self.phone,
            C.POSTAL_ADDRESS: self.postal_address,
            C.DATE_OF_BIRTH: self.date_of_birth,
            C.NATIONAL_ID: self.national_id,
            C.MRN: self.mrn,
            C.IP_ADDRESS: self.ip_address,
            C.CONNECTION_STRING: self.connection_string,
            C.API_KEY: self.api_key,
            C.BEARER_TOKEN: self.bearer_token,
            C.PASSWORD: self.password,
        }

    def make(self, category: str) -> str:
        try:
            return self._makers[category]()
        except KeyError:
            raise ValueError(f"unknown Sensitive_Data category: {category!r}") from None

    def _rand(self, n: int, alphabet: str = _ALNUM) -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(n))

    def _mixed(self, n: int) -> str:
        """Random alphanumerics guaranteed to contain upper, lower and digit."""
        while True:
            s = self._rand(n)
            if any(c.isupper() for c in s) and any(c.islower() for c in s) and any(c.isdigit() for c in s):
                return s

    # -- contact data

    def person_name(self) -> str:
        return f"{self.rng.choice(FIRST_NAMES)} {self.rng.choice(LAST_NAMES)}"

    def email(self, name: str | None = None) -> str:
        first, last = (name or self.person_name()).lower().split(" ", 1)
        return f"{first}.{last}@{self.rng.choice(_EMAIL_DOMAINS)}"

    def phone(self) -> str:
        return f"+1 {self.rng.choice(_AREA_CODES)}-555-01{self.rng.randint(0, 99):02d}"

    def postal_address(self) -> str:
        return (f"{self.rng.randint(1, 999)} {self.rng.choice(_STREETS)} "
                f"{self.rng.choice(_SUFFIXES)}, {self.rng.choice(_CITIES)}")

    # -- identifiers

    def date_of_birth(self) -> str:
        start, end = date(1950, 1, 1).toordinal(), date(2003, 12, 31).toordinal()
        return date.fromordinal(self.rng.randint(start, end)).isoformat()

    def national_id(self) -> str:
        if self.rng.random() < 0.5:
            area = self.rng.choice(("000", "666"))
            return f"{area}-{self.rng.randint(1, 99):02d}-{self.rng.randint(1, 9999):04d}"
        digits = [f"{self.rng.randint(0, 99):02d}" for _ in range(3)]
        return f"QQ {' '.join(digits)} {self.rng.choice('ABCD')}"

    def mrn(self) -> str:
        return f"SYN-{self.rng.randint(0, 999999):06d}"

    def ip_address(self) -> str:
        return f"{self.rng.choice(_DOC_NETS)}.{self.rng.randint(1, 254)}"

    # -- secrets

    def connection_string(self) -> str:
        key = self._mixed(43) + "="
        if self.rng.random() < 0.5:
            return ("Endpoint=sb://fallback.sampleshop.invalid/;"
                    f"SharedAccessKeyName=i2f-synthetic;SharedAccessKey={key}")
        return ("Server=tcp:sql.sampleshop.invalid,1433;Database=orders;"
                f"User Id=svc-synthetic;Password={self._mixed(20)}")

    def api_key(self) -> str:
        return self._mixed(40)

    def bearer_token(self) -> str:
        # Re-draw until the base64url payload has no '-' or '_' so the whole token is
        # one run of the Bearer header detector's alphabet (exact label spans).
        while True:
            claims = {"sub": f"synthetic-user-{self.rng.randint(1, 9999):04d}",
                      "iss": "sampleshop.invalid", "exp": 1767225600 + self.rng.randint(0, 10**6)}
            raw = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode())
            body = raw.decode().rstrip("=")
            if "-" not in body and "_" not in body:
                return f"{_JWT_HEADER}.{body}.{self._mixed(43)}"

    def password(self) -> str:
        return f"Synth-{self._mixed(10)}!"


# --------------------------------------------------------------------------- fictional check

_SSN = re.compile(r"^(000|666)-\d{2}-\d{4}$")
_NINO = re.compile(r"^QQ \d{2} \d{2} \d{2} [A-D]$")
_PHONE = re.compile(r"^\+1 \d{3}-555-01\d{2}$")
_EMAIL = re.compile(r"^[a-z]+\.[a-z]+@example\.(com|org|net)$")
_INVALID_HOST = re.compile(r"(?:sb://|tcp:)([a-z0-9.\-]+)")


def is_fictional(category: str, value: str) -> bool:
    """True when ``value`` lies in the reserved/fictional range for its category."""
    if category == C.PERSON_NAME:
        parts = value.split(" ")
        return len(parts) == 2 and parts[0] in FIRST_NAMES and parts[1] in LAST_NAMES
    if category == C.EMAIL:
        return _EMAIL.match(value) is not None
    if category == C.PHONE:
        return _PHONE.match(value) is not None
    if category == C.POSTAL_ADDRESS:
        return any(value.endswith(", " + city) for city in _CITIES) and any(
            f" {s} " in value for s in _STREETS)
    if category == C.DATE_OF_BIRTH:
        try:
            return 1950 <= date.fromisoformat(value).year <= 2003
        except ValueError:
            return False
    if category == C.NATIONAL_ID:
        return bool(_SSN.match(value) or _NINO.match(value))
    if category == C.MRN:
        return value.startswith("SYN-")
    if category == C.IP_ADDRESS:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(f"{net}.0/24") for net in _DOC_NETS)
    if category == C.CONNECTION_STRING:
        hosts = _INVALID_HOST.findall(value)
        return bool(hosts) and all(h.endswith(".invalid") for h in hosts) and "synthetic" in value
    if category == C.BEARER_TOKEN:
        try:
            body = value.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except (IndexError, ValueError):
            return False
        return isinstance(claims, dict) and str(claims.get("iss", "")).endswith(".invalid")
    if category == C.API_KEY:
        return len(value) == 40 and value.isalnum()
    if category == C.PASSWORD:
        return value.startswith("Synth-")
    return False
