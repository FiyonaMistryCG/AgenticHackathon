"""``i2f package scan``: pre-publish privacy and secret scan (Req 13.5, 14.5).

Scans every file that would be published and reports, per finding, ``file:line`` and a
category. Matched values are never printed: the report only says ``value redacted`` and
the value's length, so the scan output is itself safe to paste into a CI log.

What would be published
    ``git ls-files --cached --others --exclude-standard`` when ``root`` is inside a git
    work tree (tracked files plus untracked files that ``.gitignore`` does not exclude);
    otherwise a walk of ``root`` honouring ``.gitignore`` patterns. Tool and build
    directories (``.git``, ``.venv``, ``bin``/``obj``, caches) are always skipped.

Path checks
    ``runs/`` output, masking vault files and ``.env`` files that would be published
    (templates ``.env.example``/``.sample``/``.template`` are allowed, but a credential-
    shaped variable in them must be empty or a placeholder);
    private-key/keystore files; any copy of ``dataset/ground_truth/`` inside the APM
    package (``.apm/``), by path or by identical file content.

Content checks, line by line on text files
    private-key blocks, provider-prefixed tokens (AWS, GitHub, GitLab, Slack, OpenAI,
    Google, Azure SAS signatures), connection strings, JWT/bearer tokens, API-key and
    password assignments, high-entropy strings, the masking detectors' Sensitive_Data
    shapes (email, phone, IP, national ID, MRN, date of birth, postal address, named
    person fields), tenant-specific cloud endpoints and internal hosts, local machine
    paths that reveal a user or company (``C:\\Users\\<name>``, ``OneDrive - <Company>``)
    and corporate email addresses.

Fictional values pass
    A candidate is accepted when it lies in a reserved fictional range: it is a labelled
    synthetic value from ``dataset/labels/sensitive.jsonl`` (and passes
    :func:`~incident_to_fix.dataset.sensitive.is_fictional`), it passes ``is_fictional``
    for its category, or it uses a reserved range directly (RFC 2606 domains and the
    ``.invalid``/``.test``/``.example``/``.localhost`` TLDs, RFC 5737/3849 documentation
    IPs, loopback/unspecified addresses, NANP ``555-0100..0199`` and Ofcom drama numbers,
    SSN areas ``000``/``666``, ``QQ`` NINOs, ``SYN-`` MRNs). Placeholders such as
    ``<value>``, ``${VAR}`` and Mask_Tokens are not values and pass too.

Allow-list
    ``.i2f-scan-allow.yaml`` at the package root lists intentionally synthetic fixtures
    that cannot be shown fictional by value (for example a fake ``ghp_`` token used to
    test the masking detectors)::

        version: 1
        allow:
          - path: tests/test_masking.py          # glob, matched against the posix path
            categories: [secret_token, api_key]  # required; no wildcard
            reason: fake provider tokens that exercise the API_KEY detectors

    Entries need a path, at least one category and a reason; a path glob that matches
    every file (``*``, ``**``, ``**/*``) is rejected. Path-level leaks (``runs/``, vault
    files, ground-truth copies) can never be allow-listed. Entries that suppress nothing
    are reported as warnings so the list does not rot.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import re
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from incident_to_fix.dataset.sensitive import is_fictional
from incident_to_fix.masking.categories import MASK_TOKEN_RE
from incident_to_fix.masking.categories import SensitiveCategory as C
from incident_to_fix.masking.detectors import RegexDetector, builtin_detectors, shannon_entropy

from .validate import Issue

__all__ = [
    "ALLOWLIST_NAME",
    "AllowEntry",
    "Finding",
    "ScanReport",
    "publishable_files",
    "scan_issues",
    "scan_package",
]

ALLOWLIST_NAME = ".i2f-scan-allow.yaml"
LABELS_PATH = "dataset/labels/sensitive.jsonl"
GROUND_TRUTH_DIR = "dataset/ground_truth"
MAX_TEXT_BYTES = 5 * 1024 * 1024

# Directories that are never part of a publish, even when tracked by mistake they are
# tool state rather than content (``runs/`` is not here: publishing it is a finding).
SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".hypothesis", ".tox", ".nox", "bin", "obj",
})
SKIP_SUFFIXES = (".pyc", ".pyo")

# --------------------------------------------------------------------------- categories

PRIVATE_KEY = "private_key"
SECRET_TOKEN = "secret_token"
CONNECTION_STRING = "connection_string"
BEARER_TOKEN = "bearer_token"
API_KEY = "api_key"
PASSWORD = "password"
HIGH_ENTROPY = "high_entropy"
EMAIL = "email"
CORPORATE_EMAIL = "corporate_email"
PHONE = "phone"
IP_ADDRESS = "ip_address"
NATIONAL_ID = "national_id"
MRN = "mrn"
DATE_OF_BIRTH = "date_of_birth"
POSTAL_ADDRESS = "postal_address"
PERSON_NAME = "person_name"
INFRA_ENDPOINT = "infra_endpoint"
LOCAL_PATH = "local_path"
SECRET_FILE = "secret_file"
GROUND_TRUTH_LEAK = "ground_truth_leak"
RUN_ARTIFACT = "run_artifact"
VAULT_FILE = "vault_file"

CATEGORIES = frozenset({
    PRIVATE_KEY, SECRET_TOKEN, CONNECTION_STRING, BEARER_TOKEN, API_KEY, PASSWORD,
    HIGH_ENTROPY, EMAIL, CORPORATE_EMAIL, PHONE, IP_ADDRESS, NATIONAL_ID, MRN, DATE_OF_BIRTH,
    POSTAL_ADDRESS, PERSON_NAME, INFRA_ENDPOINT, LOCAL_PATH, SECRET_FILE, GROUND_TRUTH_LEAK,
    RUN_ARTIFACT, VAULT_FILE,
})
NOT_ALLOWABLE = frozenset({GROUND_TRUTH_LEAK, RUN_ARTIFACT, VAULT_FILE})

# Masking detector name -> (scan category, Sensitive_Data category for is_fictional).
_DETECTOR_MAP: dict[str, tuple[str, str]] = {
    "connection_string": (CONNECTION_STRING, C.CONNECTION_STRING),
    "jwt": (BEARER_TOKEN, C.BEARER_TOKEN),
    "bearer_header": (BEARER_TOKEN, C.BEARER_TOKEN),
    "api_key_prefix": (SECRET_TOKEN, C.API_KEY),
    "api_key_assignment": (API_KEY, C.API_KEY),
    "password_assignment": (PASSWORD, C.PASSWORD),
    "ssn": (NATIONAL_ID, C.NATIONAL_ID),
    "uk_nino": (NATIONAL_ID, C.NATIONAL_ID),
    "national_id_assignment": (NATIONAL_ID, C.NATIONAL_ID),
    "mrn": (MRN, C.MRN),
    "dob": (DATE_OF_BIRTH, C.DATE_OF_BIRTH),
    "email": (EMAIL, C.EMAIL),
    "ipv4": (IP_ADDRESS, C.IP_ADDRESS),
    "ipv6": (IP_ADDRESS, C.IP_ADDRESS),
    "phone": (PHONE, C.PHONE),
    "postal_address": (POSTAL_ADDRESS, C.POSTAL_ADDRESS),
    "person_name_field": (PERSON_NAME, C.PERSON_NAME),
    "api_key_entropy": (HIGH_ENTROPY, C.API_KEY),
}
# The dictionary/title name detectors match the vendored fictional name lists, which is
# exactly what a scan must not flag; real names are caught by the field detector.
_SKIPPED_DETECTORS = frozenset({"person_name_dictionary", "person_name_title"})

# --------------------------------------------------------------------------- reserved ranges

RESERVED_DOMAINS = ("example.com", "example.org", "example.net")
RESERVED_TLDS = (".invalid", ".test", ".example", ".localhost")
CORPORATE_DOMAINS = ("capgemini.com", "sogeti.com", "altran.com", "frog.co", "igate.com",
                     "capgeminiengineering.com")
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
# Fictional tenant names commonly used in vendor docs and in this kit's sample app.
FICTIONAL_TENANTS = frozenset({
    "sampleshop", "contoso", "fabrikam", "northwind", "adventureworks", "example", "sample",
    "myaccount", "mystorageaccount", "mynamespace", "myvault", "myserver", "myapp",
    "devstoreaccount1", "your-namespace", "your-account", "yourorg", "your-org",
})
GENERIC_USERS = frozenset({
    "user", "username", "you", "me", "runner", "runneradmin", "vsts", "public", "default",
    "all users", "example", "someone", "name", "your-name", "yourname", "jdoe", "john.doe",
    "alice", "bob", "dev", "developer", "ubuntu", "vscode", "app", "root",
})
_PLACEHOLDER_CHARS = set("<>{}$%*")
_PLACEHOLDER_WORDS = frozenset({
    "redacted", "changeme", "change-me", "placeholder", "xxx", "xxxx", "dummy", "secret",
    "password", "none", "null", "example", "your-key", "your-secret", "...", "***", "masked",
})


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    category: str
    detail: str
    length: int = 0
    level: str = "error"
    allowed_by: str | None = None

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}" if self.line else self.path

    @property
    def message(self) -> str:
        redacted = f" (value redacted, {self.length} chars)" if self.length else ""
        return f"{self.detail}{redacted}"

    def render(self) -> str:
        return f"{self.location}: {self.category}: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "category": self.category,
                "detail": self.detail, "length": self.length, "level": self.level,
                "allowed_by": self.allowed_by}


@dataclass(frozen=True)
class AllowEntry:
    path: str
    categories: frozenset[str]
    reason: str

    def matches(self, rel: str, category: str) -> bool:
        return category in self.categories and _glob_match(rel, self.path)


@dataclass
class ScanReport:
    root: Path
    files_scanned: int = 0
    skipped_binary: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "error"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "ok": self.ok,
            "files_scanned": self.files_scanned,
            "skipped_binary": self.skipped_binary,
            "findings": [f.to_dict() for f in self.findings],
            "suppressed": len(self.suppressed),
        }


# --------------------------------------------------------------------------- file selection


def _glob_match(rel: str, pattern: str) -> bool:
    """fnmatch with ``**`` spanning directories and a bare name matching at any depth."""
    pattern = pattern.strip().lstrip("/")
    if fnmatch.fnmatchcase(rel, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatchcase(rel, pattern[3:]):
        return True
    if "/" not in pattern.rstrip("/"):
        return fnmatch.fnmatchcase(PurePosixPath(rel).name, pattern)
    return False


class _GitIgnore:
    """Minimal ``.gitignore`` matcher for the no-git fallback (root file only)."""

    def __init__(self, text: str) -> None:
        self.rules: list[tuple[bool, bool, bool, str]] = []  # negate, dir_only, anchored, pat
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            line = line[1:] if negate else line
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            anchored = "/" in line
            self.rules.append((negate, dir_only, anchored, line.lstrip("/")))

    def ignored(self, rel: str) -> bool:
        parts = rel.split("/")
        result = False
        for negate, dir_only, anchored, pat in self.rules:
            hit = False
            for i in range(len(parts)):
                prefix = "/".join(parts[: i + 1])
                is_dir = i < len(parts) - 1
                if dir_only and not is_dir:
                    continue
                target = prefix if anchored else parts[i]
                if fnmatch.fnmatchcase(target, pat) or (
                        anchored and pat.startswith("**/")
                        and fnmatch.fnmatchcase(prefix, pat[3:])):
                    hit = True
                    break
                if anchored and "**" in pat and fnmatch.fnmatchcase(prefix, pat.replace("**/", "*")):
                    hit = True
                    break
            if hit:
                result = not negate
        return result


def _git_files(root: Path) -> list[str] | None:
    try:
        inside = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                                capture_output=True, text=True, timeout=30, check=False)
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return None
        out = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=off", "ls-files", "-z", "--cached",
             "--others", "--exclude-standard", "--", "."],
            capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return sorted({p for p in out.stdout.decode("utf-8", "replace").split("\0") if p})


def publishable_files(root: Path) -> list[str]:
    """Posix paths, relative to ``root``, of every file that would be published."""
    files = _git_files(root)
    if files is None:
        gi_path = root / ".gitignore"
        gi = _GitIgnore(gi_path.read_text(encoding="utf-8", errors="replace")
                        if gi_path.is_file() else "")
        files = []
        for p in root.rglob("*"):
            rel = p.relative_to(root).as_posix()
            if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
                continue
            if p.is_file() and not gi.ignored(rel):
                files.append(rel)
        files.sort()
    return [f for f in files
            if not any(part in SKIP_DIRS for part in f.split("/")[:-1])
            and not f.endswith(SKIP_SUFFIXES) and (root / f).is_file()]


# --------------------------------------------------------------------------- allow-list


def load_allowlist(root: Path) -> tuple[list[AllowEntry], list[Finding]]:
    path = root / ALLOWLIST_NAME
    if not path.is_file():
        return [], []
    problems: list[Finding] = []

    def bad(msg: str) -> None:
        problems.append(Finding(ALLOWLIST_NAME, 0, "allowlist_invalid", msg))

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        bad(f"cannot parse: {exc.__class__.__name__}")
        return [], problems
    raw = doc.get("allow") if isinstance(doc, dict) else None
    if not isinstance(raw, list):
        bad("top-level 'allow' must be a list of {path, categories, reason}")
        return [], problems
    entries: list[AllowEntry] = []
    for i, item in enumerate(raw):
        where = f"allow[{i}]"
        if not isinstance(item, dict):
            bad(f"{where} must be a mapping")
            continue
        glob, cats, reason = item.get("path"), item.get("categories"), item.get("reason")
        if not isinstance(glob, str) or not glob.strip():
            bad(f"{where}.path must be a non-empty glob")
            continue
        if glob.strip().strip("/") in {"*", "**", "**/*", "*/*", "."}:
            bad(f"{where}.path {glob!r} matches every file; list the synthetic fixtures")
            continue
        if not (isinstance(cats, list) and cats and all(isinstance(c, str) for c in cats)):
            bad(f"{where}.categories must be a non-empty list of scan categories")
            continue
        unknown = sorted(set(cats) - CATEGORIES)
        if unknown:
            bad(f"{where}.categories has unknown categories {unknown}")
            continue
        hard = sorted(set(cats) & NOT_ALLOWABLE)
        if hard:
            bad(f"{where}.categories {hard} can never be allow-listed")
            continue
        if not isinstance(reason, str) or len(reason.strip()) < 10:
            bad(f"{where}.reason must explain why the values are synthetic")
            continue
        entries.append(AllowEntry(glob.strip(), frozenset(cats), reason.strip()))
    return entries, problems


# --------------------------------------------------------------------------- value checks


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'`,;)(")
    if not v or MASK_TOKEN_RE.search(v) or _PLACEHOLDER_CHARS.intersection(v):
        return True
    low = v.lower()
    return (low in _PLACEHOLDER_WORDS or set(low) <= set("x*.-_#0")
            or low.startswith(("your-", "your_", "my-", "env:", "os.environ", "process.env")))


_FAKE_MARKER = re.compile(r"(?i)fake|synthetic|dummy|notreal|not-a-real")


def _marked_fake(value: str) -> bool:
    """Secret-shaped test values that declare themselves fake (gitleaks stopword style)."""
    return _FAKE_MARKER.search(value) is not None


def _decodes_to_text(value: str) -> bool:
    """Base64 that decodes to readable ASCII (a JWT header, an encoded 'FAKEkey...') is
    not key material: real keys are random bytes."""
    v = value.strip("=")
    try:
        raw = base64.b64decode(v + "=" * (-len(v) % 4), altchars=b"-_", validate=False)
    except ValueError:
        return False
    if len(raw) < 12:
        return False
    printable = sum(32 <= b < 127 for b in raw)
    return printable / len(raw) >= 0.95 and (_marked_fake(raw.decode("ascii", "replace"))
                                              or raw.lstrip()[:1] in (b"{", b"["))


def _looks_secret(value: str) -> bool:
    """Shape of a real credential: long enough, mixed character classes, high entropy."""
    v = value.strip("\"'`")
    if len(v) < 12 or _is_placeholder(v):
        return False
    classes = sum((any(c.islower() for c in v), any(c.isupper() for c in v),
                   any(c.isdigit() for c in v), any(not c.isalnum() for c in v)))
    if re.fullmatch(r"[0-9a-f\-]+", v):  # hex ids, git SHAs, GUIDs
        return False
    return classes >= 3 and shannon_entropy(v) >= 3.3


def _is_run_identifier(value: str) -> bool:
    """Kit run identifiers (``run_<yyyymmddThhmmssZ>_<8 hex>``), optionally prefixed with
    an incident ID as in eval work directories: generated and structured, not secrets."""
    v = value.strip("\"'`\\/")
    if re.fullmatch(r"(?:INC-\d{3}-)?run_\d{8}T\d{6}Z_[0-9a-f]{8}", v) is not None:
        return True
    # Evaluation result stems (``<yyyymmddThhmmssZ>-<model slug>[-n]``, see eval.report).
    return re.fullmatch(r"\d{8}T\d{6}Z-[A-Za-z0-9][A-Za-z0-9._-]*", v) is not None


def _identifier_like(value: str) -> bool:
    """snake/kebab/camel identifiers and paths that the entropy rule should ignore."""
    parts = [p for p in re.split(r"[_\-/.]", value) if p]
    words = [p for p in parts if re.fullmatch(r"[A-Za-z][a-z]{2,}|[A-Z]{2,}[a-z]*|\d{1,4}", p)]
    if len(parts) >= 3 and len(words) >= len(parts) - 1:
        return True
    camel = re.findall(r"[A-Z]?[a-z]{3,}", value)
    return sum(len(w) for w in camel) >= 0.7 * len(value)


def _host_reserved(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in {"localhost", "host.docker.internal"} or h.endswith(RESERVED_TLDS):
        return True
    if any(h == d or h.endswith("." + d) for d in RESERVED_DOMAINS):
        return True
    try:
        return _ip_reserved(ipaddress.ip_address(h.strip("[]")))
    except ValueError:
        return False


def _ip_reserved(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (ip.is_loopback or ip.is_unspecified or ip.is_link_local
            or any(ip in net for net in _DOC_NETS))


def _email_ok(value: str) -> tuple[bool, str]:
    local, _, domain = value.rpartition("@")
    domain = domain.lower()
    if local.lower() in {"git", "noreply", "no-reply"} or domain.endswith("users.noreply.github.com"):
        return True, EMAIL
    if any(domain == d or domain.endswith("." + d) for d in CORPORATE_DOMAINS):
        return False, CORPORATE_EMAIL
    return _host_reserved(domain), EMAIL


def _phone_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if re.search(r"55501\d\d$", digits):  # NANP fictional 555-0100..0199
        return True
    # Ofcom drama ranges (UK mobile 07700 900xxx and the London/Leeds/Manchester blocks).
    return bool(re.search(r"(?:7700900\d{3}|2079460\d{3}|1134960\d{3}|1614960\d{3})$", digits))


def _ip_ok(value: str) -> tuple[bool, str]:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True, IP_ADDRESS
    if ip.version == 4 and all(int(o) < 10 for o in value.split(".")):
        return True, IP_ADDRESS  # section/version numbers such as 3.2.2.3 or 1.0.0.0
    if ip.version == 6 and len([g for g in value.split(":") if g]) < 3:
        return True, IP_ADDRESS  # slices such as "::2" in code
    if _ip_reserved(ip) or is_fictional(C.IP_ADDRESS, value):
        return True, IP_ADDRESS
    if ip.is_private:
        return False, INFRA_ENDPOINT
    return False, IP_ADDRESS


def _jwt_ok(value: str) -> bool:
    if is_fictional(C.BEARER_TOKEN, value) or _marked_fake(value):
        return True
    segments = value.split(".")
    if len(segments) == 3 and len(segments[2]) < 32:
        return True  # too short for any real HMAC/RSA/ECDSA signature
    try:
        body = value.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (IndexError, ValueError):
        return False
    if not isinstance(claims, dict):
        return False
    iss, sub = str(claims.get("iss", "")), str(claims.get("sub", ""))
    host = re.sub(r"^\w+://", "", iss).split("/")[0]
    return (bool(host) and _host_reserved(host)) or "synthetic" in sub.lower()


_CS_HOST = re.compile(r"(?i)(?:sb://|tcp:|https?://|(?:Server|Data Source|Host|Endpoint)=)"
                      r"\s*([A-Za-z0-9.\-\[\]:]+?)(?=[,;/\s:]|$)")
_CS_SECRET = re.compile(r"(?i)(?:SharedAccessKey|AccountKey|Password|Pwd)=([^;\"'\s<>]+)")


def _connection_string_ok(value: str) -> bool:
    if is_fictional(C.CONNECTION_STRING, value):
        return True
    secrets = _CS_SECRET.findall(value)
    if secrets and all(_is_placeholder(s) or _marked_fake(s) for s in secrets):
        return True
    if "UseDevelopmentStorage=true" in value or "devstoreaccount1" in value:
        return True  # Azurite emulator: the account key is published by Microsoft
    hosts = [h for h in _CS_HOST.findall(value) if h]
    return bool(hosts) and all(_host_reserved(h) for h in hosts) and "synthetic" in value.lower()


# --------------------------------------------------------------------------- extra detectors

_HASH_KEY = re.compile(r"(?i)[\"']?(?:contentHash|integrity|checksum|digest|sha(?:1|256|384|512)"
                       r"|hash)[\"']?\s*[:=]\s*[\"']?(?:sha(?:1|256|384|512)-)?[A-Za-z0-9+/=]+"
                       r"[\"']?\s*,?\s*$")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_EXTRA_TOKENS = re.compile(
    r"\b(?:glpat-[A-Za-z0-9_\-]{20,}|github_pat_[A-Za-z0-9_]{40,}|"
    r"npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_\-]{50,}|"
    r"(?:ASIA|AKIA)[0-9A-Z]{16}|SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}|"
    r"sk_live_[A-Za-z0-9]{24,}|hf_[A-Za-z0-9]{34,})\b")
_SAS_SIG = re.compile(r"(?i)[?&]sig=([A-Za-z0-9%+/=]{20,})")
_INSTRUMENTATION_KEY = re.compile(
    r"(?i)InstrumentationKey\s*[=:]\s*[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{12})")
_SUBSCRIPTION = re.compile(
    r"(?i)/(?:subscriptions|tenants)/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{12})")
_CLOUD_SUFFIXES = (
    r"servicebus\.windows\.net|database\.windows\.net|(?:blob|queue|table|file|dfs)\.core\."
    r"windows\.net|vault\.azure\.net|azurewebsites\.net|azure-api\.net|azurecr\.io|"
    r"cloudapp\.azure\.com|cloudapp\.net|documents\.azure\.com|redis\.cache\.windows\.net|"
    r"azmk8s\.io|servicebus\.cloudapi\.de|search\.windows\.net|azure-devices\.net|"
    r"eventgrid\.azure\.net|azurefd\.net|trafficmanager\.net|amazonaws\.com|"
    r"visualstudio\.com|scm\.azurewebsites\.net"
)
_CLOUD_HOST = re.compile(
    rf"(?i)(?<![\w.\-<{{$%])((?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+?)({_CLOUD_SUFFIXES})\b")
_DEVOPS_ORG = re.compile(r"(?i)\bdev\.azure\.com/([A-Za-z0-9][A-Za-z0-9_.\-]*)")
_URL_HOST = re.compile(r"(?i)\b(?:https?|sb|amqps?|wss?|ftp|ssh|mongodb(?:\+srv)?|redis|"
                       r"postgres(?:ql)?|mysql)://(?:[^@/\s]+@)?([A-Za-z0-9.\-]+)")
_INTERNAL_TLD = re.compile(r"(?i)\.(?:internal|corp|local|lan|intranet|intra|private|home)$")
_GENERIC_CLOUD_TENANTS = frozenset({
    "dc.services", "management", "login", "api", "portal", "docs", "learn", "app.vssps",
    "vssps", "marketplace", "status", "go", "aka", "s3", "aex", "spsprodweu5",
})
_WIN_USER = re.compile(
    r"(?i)\b[A-Z]:(?:\\\\|\\|/)(?:Users|Documents and Settings)(?:\\\\|\\|/)([^\\/\s\"'<>:;,|*?]+)")
_NIX_USER = re.compile(r"(?<![\w.~\-])/(?:home|Users)/([A-Za-z0-9._\-]+)(?=/|\b)")
_ONEDRIVE = re.compile(r"(?i)\bOneDrive - ([A-Za-z0-9&][^\\/\n\"'<>]{0,60})")


def _cloud_tenant_ok(tenant: str) -> bool:
    t = tenant.lower().rstrip(".")
    if not t or t in _GENERIC_CLOUD_TENANTS or _is_placeholder(t):
        return True
    first = t.split(".")[0]
    if re.fullmatch(r"[a-z]+(?:-\d+)?(?:\.in)?", t) and t.split("-")[0].split(".")[0] in {
            "westeurope", "northeurope", "eastus", "eastus2", "westus", "westus2", "uksouth",
            "ukwest", "centralus", "francecentral", "germanywestcentral"}:
        return True  # regional ingestion endpoints are public service hosts
    return any(part in FICTIONAL_TENANTS or "synthetic" in part
               for part in (first, *t.split("."), *first.split("-")))


def _user_ok(name: str) -> bool:
    n = name.strip().strip(".").lower()
    return not n or n in GENERIC_USERS or _is_placeholder(n) or n.startswith(("$", "%"))


# --------------------------------------------------------------------------- line scanner


@dataclass
class _Ctx:
    labelled: set[str]
    detectors: list[RegexDetector]


def _load_labelled(root: Path) -> set[str]:
    path = root / LABELS_PATH
    values: set[str] = set()
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        value, cat = row.get("value"), row.get("category")
        if isinstance(value, str) and isinstance(cat, str) and is_fictional(cat, value):
            values.add(value)
    return values


def _verdict(name: str, value: str, ctx: _Ctx) -> tuple[bool, str, str]:
    """(ok, scan category, human detail) for one detector match."""
    category, sd = _DETECTOR_MAP[name]
    if value in ctx.labelled:
        return True, category, ""
    if name == "connection_string":
        return _connection_string_ok(value), category, "connection string with credentials"
    if name in {"jwt", "bearer_header"}:
        if name == "bearer_header" and not (value.startswith("eyJ") or _looks_secret(value)):
            return True, category, ""
        return _jwt_ok(value), category, "bearer/JWT token"
    if name == "api_key_prefix":
        return _is_placeholder(value) or _marked_fake(value), category, \
            "provider-prefixed access token"
    if name == "api_key_assignment":
        return (not _looks_secret(value)) or _marked_fake(value), category, \
            "API key / client secret assignment"
    if name == "password_assignment":
        return (not _looks_secret(value)) or _marked_fake(value) or is_fictional(sd, value), \
            category, "password assignment"
    if name == "api_key_entropy":
        return (_identifier_like(value) or _is_placeholder(value) or _marked_fake(value)
                or _decodes_to_text(value) or _is_run_identifier(value)), category, \
            "high-entropy string"
    if name == "email":
        ok, cat = _email_ok(value)
        return ok, cat, "corporate email address" if cat == CORPORATE_EMAIL else "email address"
    if name in {"ipv4", "ipv6"}:
        ok, cat = _ip_ok(value)
        return ok, cat, "private-network IP address" if cat == INFRA_ENDPOINT else "IP address"
    if name == "phone":
        return _phone_ok(value) or is_fictional(sd, value), category, "phone number"
    if name == "postal_address":
        return is_fictional(sd, value), category, "postal address"
    if name == "uk_nino":
        return value.replace(" ", "").startswith("QQ"), category, "UK national insurance number"
    if name == "ssn":
        return is_fictional(sd, value), category, "US social security number"
    if name == "national_id_assignment":
        v = value.strip()
        ok = is_fictional(sd, v) or v.replace(" ", "").startswith("QQ") or _is_placeholder(v) \
            or not re.search(r"\d{4}", v)
        return ok, category, "national ID assignment"
    if name == "mrn":
        return is_fictional(sd, value) or not re.search(r"\d{3}", value), category, \
            "medical record number"
    if name == "dob":
        return is_fictional(sd, value), category, "date of birth"
    if name == "person_name_field":
        return is_fictional(sd, value), category, "named person field"
    return True, category, ""


def _scan_line(line: str, ctx: _Ctx) -> Iterator[tuple[str, str, int]]:
    """Yield (category, detail, value length) for every non-fictional candidate."""
    if _PRIVATE_KEY.search(line):
        yield PRIVATE_KEY, "private key block", 0
    judged: list[tuple[int, int]] = []

    def seen(start: int, end: int) -> bool:
        return any(s <= start and end <= e for s, e in judged)

    for m in _EXTRA_TOKENS.finditer(line):
        judged.append(m.span())
        yield SECRET_TOKEN, "provider-prefixed access token", len(m.group(0))
    for m in _SAS_SIG.finditer(line):
        judged.append(m.span())
        if not _is_placeholder(m.group(1)):
            yield SECRET_TOKEN, "SAS signature", len(m.group(1))
    for rx, cat, detail in ((_INSTRUMENTATION_KEY, SECRET_TOKEN, "Application Insights key"),
                            (_SUBSCRIPTION, INFRA_ENDPOINT, "Azure subscription/tenant id")):
        for m in rx.finditer(line):
            judged.append(m.span())
            v = m.group(1)
            if v not in ctx.labelled and set(v) - set("0-") and v.lower() not in {
                    "00000000-0000-0000-0000-000000000000", "11111111-1111-1111-1111-111111111111"}:
                yield cat, detail, len(v)

    for det in ctx.detectors:
        if det.name in _SKIPPED_DETECTORS or det.name not in _DETECTOR_MAP:
            continue
        if det.name == "api_key_entropy" and _HASH_KEY.search(line):
            continue  # lock-file content hashes / integrity digests
        for span in det.find(line):
            if seen(span.start, span.end):
                continue
            ok, cat, detail = _verdict(det.name, span.value, ctx)
            judged.append((span.start, span.end))
            if not ok:
                yield cat, detail, len(span.value)

    for m in _CLOUD_HOST.finditer(line):
        if not _cloud_tenant_ok(m.group(1)):
            yield INFRA_ENDPOINT, "tenant-specific cloud endpoint", len(m.group(0))
    for m in _DEVOPS_ORG.finditer(line):
        org = m.group(1)
        if not (_is_placeholder(org) or org.lower() in FICTIONAL_TENANTS or "synthetic" in org.lower()
                or org.lower() in {"org", "organization", "organisation", "yourorg", "_apis",
                                   "unconfigured"}):
            yield INFRA_ENDPOINT, "Azure DevOps organisation URL", len(m.group(0))
    for m in _URL_HOST.finditer(line):
        host = m.group(1).rstrip(".")
        if _INTERNAL_TLD.search(host) and not _host_reserved(host):
            yield INFRA_ENDPOINT, "internal hostname", len(host)

    for m in _WIN_USER.finditer(line):
        if not _user_ok(m.group(1)):
            yield LOCAL_PATH, "local Windows user profile path", len(m.group(0))
    for m in _NIX_USER.finditer(line):
        if not _user_ok(m.group(1)):
            yield LOCAL_PATH, "local home directory path", len(m.group(0))
    for m in _ONEDRIVE.finditer(line):
        if not _is_placeholder(m.group(1)):
            yield LOCAL_PATH, "OneDrive path naming an organisation", len(m.group(0))


# --------------------------------------------------------------------------- path checks


def _path_findings(rel: str, root: Path, gt_hashes: dict[str, str]) -> Iterator[Finding]:
    parts = rel.split("/")
    name = parts[-1].lower()
    if "runs" in parts[:-1]:
        yield Finding(rel, 0, RUN_ARTIFACT, "Incident_Run output would be published")
    if (name.endswith((".vault", ".vault.json")) or "vault" in parts[:-1]
            or ".i2f-vault" in parts[:-1]):
        yield Finding(rel, 0, VAULT_FILE, "masking vault file would be published")
    if name == ".env" or (name.startswith(".env.") and not _is_env_template(name)):
        yield Finding(rel, 0, SECRET_FILE, "environment file would be published")
    if name.endswith((".pem", ".key", ".pfx", ".p12", ".jks", ".keystore", ".ppk")) or name in {
            "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".pypirc", ".netrc",
            "credentials.json"}:
        yield Finding(rel, 0, SECRET_FILE, "key, keystore or credential file would be published")
    if parts[0] == ".apm":
        if any("ground_truth" in p.lower() or "ground-truth" in p.lower() for p in parts):
            yield Finding(rel, 0, GROUND_TRUTH_LEAK, "ground-truth path inside the APM package")
        elif gt_hashes:
            digest = _sha256(root / rel)
            if digest in gt_hashes:
                yield Finding(rel, 0, GROUND_TRUTH_LEAK,
                              f"identical to ground-truth file {gt_hashes[digest]}")


ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template")
_ENV_ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_ENV_SECRET_NAME = re.compile(
    r"(?i)(?:KEY|TOKEN|PAT|SECRET|PASSWORD|PASSWD|PWD|CONNECTION_?STRING|CREDENTIALS?)$")


def _is_env_template(name: str) -> bool:
    """``.env.example`` / ``.env.sample`` / ``.env.template`` (published on purpose)."""
    return name.startswith(".env.") and name.endswith(ENV_TEMPLATE_SUFFIXES)


def _env_template_findings(rel: str, text: str) -> Iterator[Finding]:
    """A published environment template may only carry empty or placeholder values for
    credential-shaped variables; a populated one is a secret file in disguise."""
    for lineno, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        m = _ENV_ASSIGN.match(line)
        if not m or not _ENV_SECRET_NAME.search(m.group(1)):
            continue
        value = re.sub(r"(?:^|\s)#.*$", "", m.group(2)).strip().strip("\"'")
        if value and not _is_placeholder(value):
            yield Finding(rel, lineno, SECRET_FILE,
                          f"environment template sets credential {m.group(1)}", len(value))


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _ground_truth_hashes(root: Path) -> dict[str, str]:
    gt = root / GROUND_TRUTH_DIR
    hashes: dict[str, str] = {}
    if gt.is_dir():
        for p in gt.rglob("*"):
            if p.is_file() and p.stat().st_size >= 64:  # skip .gitkeep-sized noise
                hashes.setdefault(_sha256(p), p.relative_to(root).as_posix())
    return hashes


def _manifest_includes_ground_truth(root: Path) -> Iterator[Finding]:
    path = root / "apm.yml"
    if not path.is_file():
        return
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return
    inc = doc.get("includes") if isinstance(doc, dict) else None
    items = inc if isinstance(inc, list) else [inc] if isinstance(inc, str) else []
    for item in items:
        if isinstance(item, str) and ("ground_truth" in item or item.strip("/ ") in {
                "dataset", "."}):
            yield Finding("apm.yml", 0, GROUND_TRUTH_LEAK,
                          f"apm.yml includes {item!r}, which packs dataset/ground_truth")


# --------------------------------------------------------------------------- entry points


def _read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_TEXT_BYTES or b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_package(root: Path, files: Iterable[str] | None = None) -> ScanReport:
    """Scan every publishable file under ``root``; see the module docstring."""
    root = root.resolve()
    report = ScanReport(root=root)
    allow, problems = load_allowlist(root)
    report.findings.extend(problems)
    used: set[AllowEntry] = set()
    ctx = _Ctx(labelled=_load_labelled(root), detectors=builtin_detectors())
    gt_hashes = _ground_truth_hashes(root)

    raw: list[Finding] = list(_manifest_includes_ground_truth(root))
    for rel in (sorted(files) if files is not None else publishable_files(root)):
        raw.extend(_path_findings(rel, root, gt_hashes))
        text = _read_text(root / rel)
        if text is None:
            report.skipped_binary.append(rel)
            continue
        report.files_scanned += 1
        if _is_env_template(PurePosixPath(rel).name.lower()):
            raw.extend(_env_template_findings(rel, text))
        for lineno, line in enumerate(text.splitlines(), start=1):
            for category, detail, length in _scan_line(line, ctx):
                raw.append(Finding(rel, lineno, category, detail, length))

    for f in raw:
        entry = next((e for e in allow if f.category not in NOT_ALLOWABLE
                      and e.matches(f.path, f.category)), None)
        if entry is None:
            report.findings.append(f)
        else:
            used.add(entry)
            report.suppressed.append(Finding(f.path, f.line, f.category, f.detail, f.length,
                                             allowed_by=entry.path))
    for e in allow:
        if e not in used:
            report.findings.append(Finding(ALLOWLIST_NAME, 0, "allowlist_unused",
                                           f"entry {e.path!r} suppresses nothing", level="warning"))
    return report


def scan_issues(root: Path) -> list[Issue]:
    """Scanner for :func:`~incident_to_fix.packaging.validate.validate_package`."""
    return [Issue("error" if f.level == "error" else "warning", f"scan_{f.category}",
                  f.message, f.location) for f in scan_package(root).findings]
