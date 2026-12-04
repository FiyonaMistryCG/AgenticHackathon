"""Shared helpers for the i2f harness hooks (approval gate and audit log).

STANDARD LIBRARY ONLY: these scripts are deployed into consumer workspaces by
``apm install`` without the ``incident_to_fix`` Python core.

Provides: hook-event parsing, canonical JSON + SHA-256 entry hashing compatible with
``incident_to_fix.audit`` (``i2f audit verify`` logic), a cross-platform file lock,
the hash-chained ``.i2f/harness-audit.jsonl`` writer/verifier, protected-path
matching and summary masking (bundled ``i2f_core`` masker when present, else a small
regex fallback).
"""

from __future__ import annotations

import contextlib
import glob
import hashlib
import itertools
import json
import os
import posixpath
import re
import sys
from collections.abc import Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: ``prev_hash`` of the first entry; identical to ``incident_to_fix.models.GENESIS_HASH``.
GENESIS_HASH = "0" * 64
#: ``run_id`` of every harness audit entry (the trail is per workspace, not per run).
HARNESS_RUN_ID = "harness"
AUDIT_RELPATH = Path(".i2f") / "harness-audit.jsonl"
SUMMARY_LIMIT = 200
_MASK_INPUT_CAP = 4000

EXIT_ALLOW = 0
EXIT_BLOCK = 2


class EventError(ValueError):
    """The hook event JSON is unparseable or malformed."""


# --------------------------------------------------------------------------- events


def read_event(stream: Any = None) -> dict[str, Any]:
    """Parse the hook event from stdin. Empty input yields ``{}``.

    Raises :class:`EventError` for non-JSON or non-object input.
    """
    stream = stream if stream is not None else sys.stdin
    data = stream.buffer.read() if hasattr(stream, "buffer") else stream.read()
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise EventError("hook event is not valid UTF-8") from None
    else:
        text = data
    if not text.strip():
        return {}
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise EventError("hook event is not valid JSON") from None
    if not isinstance(doc, dict):
        raise EventError("hook event is not a JSON object")
    return doc


def event_name(event: Mapping[str, Any], default: str = "") -> str:
    for key in ("hook_event_name", "hookEventName", "event"):
        value = event.get(key)
        if isinstance(value, str) and value:
            return value
    return default


def tool_name(event: Mapping[str, Any]) -> str:
    for key in ("tool_name", "toolName", "tool"):
        value = event.get(key)
        if isinstance(value, str):
            return value
    return ""


def tool_input(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """The tool arguments as a dict, ``None`` when the event carries none.

    Accepts ``tool_input`` (Claude Code, Kiro, VS Code Copilot), ``toolInput`` and
    ``toolArgs`` (Copilot CLI; may be a JSON string). Raises :class:`EventError` when
    arguments are present but not an object.
    """
    for key in ("tool_input", "toolInput", "toolArgs", "tool_args"):
        if key not in event:
            continue
        value = event[key]
        if value is None or value == "" or value == {}:
            return None
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except json.JSONDecodeError:
                raise EventError(f"{key} is not valid JSON") from None
        if not isinstance(value, dict):
            raise EventError(f"{key} is not a JSON object")
        return value
    return None


def workspace_root(event: Mapping[str, Any]) -> Path:
    """Where ``.i2f/`` lives: $I2F_WORKSPACE, $CLAUDE_PROJECT_DIR, event cwd, process cwd."""
    for env in ("I2F_WORKSPACE", "CLAUDE_PROJECT_DIR"):
        value = os.environ.get(env)
        if value:
            return Path(value)
    cwd = event.get("cwd")
    if isinstance(cwd, str) and cwd:
        return Path(cwd)
    return Path.cwd()


# ------------------------------------------------------------------ canonical JSON


class CanonicalJsonError(ValueError):
    pass


def _encode(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        out.append(str(int(value)))
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, Mapping):
        keys = list(value.keys())
        if any(not isinstance(k, str) for k in keys):
            raise CanonicalJsonError("object keys must be strings")
        out.append("{")
        # RFC 8785 key order (UTF-16 code units), same as incident_to_fix.audit.canonical.
        for i, k in enumerate(sorted(keys, key=lambda s: s.encode("utf-16-be", "surrogatepass"))):
            if i:
                out.append(",")
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _encode(value[k], out)
        out.append("}")
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, v in enumerate(value):
            if i:
                out.append(",")
            _encode(v, out)
        out.append("]")
    else:  # floats are excluded exactly like the core canonicaliser
        raise CanonicalJsonError(f"type {type(value).__name__} is not canonical JSON")


def canonical_json(value: Any) -> str:
    out: list[str] = []
    _encode(value, out)
    return "".join(out)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


def digest_value(value: Any) -> str:
    """SHA-256 of any JSON value (floats allowed): content fingerprint, not an entry hash."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return sha256_hex(text)


def compute_entry_hash(fields: Mapping[str, Any]) -> str:
    body = {k: v for k, v in fields.items() if k != "entry_hash"}
    return sha256_hex(canonical_json(body))


def utc_ts(now: datetime | None = None) -> str:
    """Fixed-width UTC timestamp, identical to ``incident_to_fix.audit.canonical.format_ts``."""
    now = now or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------------------------------------------------------------------- file lock


@contextlib.contextmanager
def file_lock(path: Path) -> Iterator[None]:
    """Exclusive lock on a sidecar lock file (msvcrt on Windows, fcntl elsewhere)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "a+b")  # noqa: SIM115 - closed in finally
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            for _ in range(50):  # LK_LOCK itself retries ~10 times at 1 s; bound overall wait
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    continue
            else:
                raise OSError("could not lock the audit trail")
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


# --------------------------------------------------------------------- audit trail


def audit_path(root: Path) -> Path:
    return Path(root) / AUDIT_RELPATH


def _read_tail(path: Path) -> tuple[bytes, bool]:
    """Last non-empty line of ``path`` and whether the file ends with a newline."""
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return b"", True
        block = 4096
        pos = size
        buf = b""
        while pos > 0:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            stripped = buf.rstrip(b"\r\n")
            if b"\n" in stripped or pos == 0:
                break
        ends_nl = buf.endswith(b"\n")
        stripped = buf.rstrip(b"\r\n")
        return stripped.rsplit(b"\n", 1)[-1], ends_nl


def _count_lines(path: Path) -> int:
    with open(path, "rb") as fh:
        return sum(1 for line in fh if line.strip())


def append_entry(root: Path, kind: str, actor: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Append one hash-chained entry; returns it. Raises ``OSError``/``ValueError`` on failure.

    Entry schema matches ``incident_to_fix.models.AuditEntry`` (seq from 0, ts, run_id,
    kind, actor, payload, prev_hash, entry_hash) so the core verifier applies unchanged.
    """
    path = audit_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_name(path.name + ".lock")):
        seq, prev_hash, needs_nl = 0, GENESIS_HASH, False
        if path.exists() and path.stat().st_size > 0:
            last, ends_nl = _read_tail(path)
            needs_nl = not ends_nl
            try:
                doc = json.loads(last.decode("utf-8"))
                seq, prev_hash = int(doc["seq"]) + 1, str(doc["entry_hash"])
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                # Corrupt tail: keep appending (verification will flag the bad line).
                seq, prev_hash = _count_lines(path), sha256_hex(last)
        fields = {
            "seq": seq,
            "ts": utc_ts(),
            "run_id": HARNESS_RUN_ID,
            "kind": kind,
            "actor": actor,
            "payload": dict(payload),
            "prev_hash": prev_hash,
        }
        entry = {**fields, "entry_hash": compute_entry_hash(fields)}
        line = canonical_json(entry).encode("utf-8") + b"\n"
        with open(path, "ab") as fh:
            if needs_nl:
                fh.write(b"\n")
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        return entry


def verify_lines(lines: list[str]) -> tuple[bool, int | None, str | None]:
    """Stdlib chain verification: ``(intact, first_broken_index, reason)``."""
    prev = GENESIS_HASH
    for index, raw in enumerate(lines):
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            return False, index, f"line {index + 1} is not valid JSON"
        if not isinstance(entry, dict) or entry.get("seq") != index:
            return False, index, "seq is not contiguous from 0"
        if entry.get("prev_hash") != prev:
            return False, index, "prev_hash does not match the previous entry's hash"
        try:
            expected = compute_entry_hash(entry)
        except CanonicalJsonError as exc:
            return False, index, f"entry is not canonicalisable: {exc}"
        if entry.get("entry_hash") != expected:
            return False, index, "entry_hash does not match entry content"
        prev = expected
    return True, None, None


def verify_file(path: Path) -> tuple[bool, int, int | None, str | None]:
    """``(intact, entries_checked, first_broken_index, reason)`` for an audit file."""
    if not Path(path).exists():
        return True, 0, None, None
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    ok, idx, reason = verify_lines(lines)
    return ok, len(lines) if ok else (idx or 0) + 1, idx, reason


# ------------------------------------------------------------------ protected paths

_PROTECTED: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|/)dataset/ground_truth(?:/|$)"), "evaluation ground truth (dataset/ground_truth/**)"),
    (re.compile(r"(?:^|/)runs/(?:.*/)?audit\.jsonl$"), "a run audit trail (runs/**/audit.jsonl)"),
    (re.compile(r"(?:^|/)\.i2f/harness-audit\.jsonl(?:\.lock)?$"), "the harness audit trail (.i2f/harness-audit.jsonl)"),
    (re.compile(r"\.vault(?:\.json)?$"), "a masking vault file (*.vault, *.vault.json)"),
    (re.compile(r"(?:^|/)\.i2f-vault(?:/|$)"), "the masking vault directory (.i2f-vault/**)"),
    (re.compile(r"(?:^|/)\.env[^/]*$"), "an environment/secrets file (.env*)"),
]
_GLOB_CHARS = re.compile(r"[*?\[]")


def normalise_path(path: str) -> str:
    """Lower-case POSIX form with ``..`` resolved and Windows quirks stripped."""
    p = path.strip().strip("\"'").replace("\\", "/")
    if p.lower().startswith("file://"):
        p = p[7:]
    p = re.sub(r"/{2,}", "/", p)
    if not p:
        return ""
    p = posixpath.normpath(p)
    head, _, last = p.rpartition("/")
    # NTFS: trailing dots/spaces are ignored and ``name:stream`` addresses the same file.
    if not head and re.match(r"^[A-Za-z]:", last):  # drive-relative ``C:name``
        last = last[2:]
    if ":" in last:
        last = last.split(":", 1)[0] or last
    last = last.rstrip(". ") or last
    p = f"{head}/{last}" if head else last
    return p.lower()


def protected_reason(path: str, cwd: str | None = None) -> str | None:
    """Why ``path`` is protected, or ``None``. Checks the literal, cwd-joined and globbed forms."""
    if not isinstance(path, str) or not path.strip():
        return None
    candidates = [path]
    if cwd and not os.path.isabs(path):
        candidates.append(os.path.join(cwd, path))
    if _GLOB_CHARS.search(path):
        base = cwd or os.getcwd()
        try:
            pattern = path if os.path.isabs(path) else os.path.join(base, path)
            candidates.extend(itertools.islice(glob.iglob(pattern, recursive=True), 500))
        except (OSError, ValueError, re.error):
            pass
    for cand in candidates:
        norm = normalise_path(cand)
        for pattern, label in _PROTECTED:
            if pattern.search(norm):
                return label
    return None


# ------------------------------------------------------------------------ masking

_FALLBACK_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [SECRET]"),
    (re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{12,}"), "Basic [SECRET]"),
    (re.compile(r"://[^/\s:@\"']+:[^/\s@\"']+@"), "://[CREDENTIAL]@"),
    (re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd|sig|"
                r"ClientSecret|AccessKey)\s*=\s*[^;\s\"'&]+"), "[SECRET]"),
    (re.compile(r"(?i)\b[\w-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|access[_-]?key|"
                r"credential)s?[\w-]*\s*[:=]\s*[\"']?[^\s\"',;]{4,}"), "[SECRET]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{20,}|"
                r"xox[abprs]-[\w-]{10,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|"
                r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,})"), "[SECRET]"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "[EMAIL]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP]"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}\b"), "[IP]"),
    (re.compile(r"(?<![\w.])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])"
                r"\d{3,4}[\s.-]\d{3,4}(?![\w.])"), "[PHONE]"),
]
_LONG_KEY = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")


def _mask_long_key(m: re.Match[str]) -> str:
    s = m.group(0)
    if re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"\d", s):
        return "[SECRET]"
    return s


def fallback_mask(text: str) -> str:
    for pattern, repl in _FALLBACK_RULES:
        text = pattern.sub(repl, text)
    return _LONG_KEY.sub(_mask_long_key, text)


_BUNDLED: Any = False  # False = not probed yet, None = unavailable


def _bundled_masker() -> Any:
    """A ``str -> str`` callable from the bundled ``i2f_core`` package, else ``None``."""
    global _BUNDLED
    if _BUNDLED is not False:
        return _BUNDLED
    _BUNDLED = None
    here = str(Path(__file__).resolve().parent)
    if not (Path(here) / "i2f_core").is_dir():
        return None
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import importlib

        core = importlib.import_module("i2f_core")
    except Exception:  # noqa: BLE001 - optional dependency
        return None
    candidates: list[Any] = []
    for mod_name in ("", ".masking", ".masker"):
        try:
            mod = importlib.import_module("i2f_core" + mod_name) if mod_name else core
        except Exception:  # noqa: BLE001
            continue
        fn = getattr(mod, "mask_text", None)
        if callable(fn):
            candidates.append(fn)
        for factory in ("build_masker", "Masker"):
            make = getattr(mod, factory, None)
            if callable(make):
                try:
                    obj = make()
                except Exception:  # noqa: BLE001
                    continue
                if callable(getattr(obj, "mask_text", None)):
                    candidates.append(obj.mask_text)
    if candidates:
        _BUNDLED = candidates[0]
    return _BUNDLED


def _bundled_mask(text: str) -> str | None:
    fn = _bundled_masker()
    if fn is None:
        return None
    try:
        result = fn(text)
    except Exception:  # noqa: BLE001 - fall back to regex masking
        return None
    if isinstance(result, str):
        return result
    for attr in ("masked", "text", "content"):
        value = getattr(result, attr, None)
        if isinstance(value, str):
            return value
    return None


def mask_summary(text: str, limit: int = SUMMARY_LIMIT) -> str:
    """Mask then truncate. The regex fallback always runs as a second layer."""
    text = str(text)[:_MASK_INPUT_CAP]
    masked = _bundled_mask(text)
    masked = fallback_mask(masked if masked is not None else text)
    masked = " ".join(masked.split())
    return masked if len(masked) <= limit else masked[: limit - 3] + "..."
