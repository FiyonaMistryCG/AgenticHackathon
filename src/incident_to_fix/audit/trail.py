"""Append-only, hash-chained audit trail (Req 11.1, 11.2, 11.6, 11.7).

Storage is one JSON Lines file per run, ``<runs_dir>/<run_id>/audit.jsonl``. Each line
is the canonical JSON of one :class:`AuditEntry`. Appends take an in-process lock and
an exclusive OS file lock on ``audit.lock``, so concurrent writers (threads or
processes) cannot fork the chain. There is no update or delete API.

Before an entry is written:

1. the payload is normalised to canonical-JSON-safe values (floats become decimal
   strings, datetimes UTC strings);
2. the payload and actor go through the run's :class:`Masker` (``mask_record`` /
   ``mask_text``);
3. a leak guard rejects any credential-named field that still holds a literal value,
   any original value held by the run's vault, and the vault key itself.

If step 2 or 3 fails, the action is still recorded, with the payload replaced by a
redaction marker, and :class:`AuditMaskingError` is raised so the run halts
(Req 8.7-8.9). Unmasked content is never written.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..masking import MASK_TOKEN_RE, VAULT_KEY_ENV, Masker, MaskingError, build_masker
from ..masking.protected import normalise_field
from ..models import GENESIS_HASH, AuditEntry, AuditKind, ChainVerificationReport
from .canonical import (
    CanonicalJsonError,
    canonical_json,
    compute_entry_hash,
    entry_hash_fields,
    normalise,
)
from .errors import AuditError, AuditMaskingError
from .verify import verify_file

__all__ = ["AUDIT_FILE", "AuditTrail", "CREDENTIAL_FIELDS", "REDACTED_ACTOR"]

AUDIT_FILE = "audit.jsonl"
_LOCK_FILE = "audit.lock"
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_LOCK_TIMEOUT_S = 30.0
_MIN_LEAK_LEN = 4

REDACTED_ACTOR = "<REDACTED>"

#: Normalised field names whose values must never be literal in the audit trail.
CREDENTIAL_FIELDS: frozenset[str] = frozenset(
    {
        "password", "passwd", "pwd", "secret", "clientsecret", "apisecret",
        "apikey", "subscriptionkey", "accesskey", "secretkey", "accountkey",
        "sharedaccesskey", "primarykey", "secondarykey", "privatekey",
        "token", "accesstoken", "bearertoken", "refreshtoken", "idtoken", "sastoken",
        "pat", "authorization", "connectionstring", "credential", "credentials",
        "vaultkey", "i2fvaultkey",
    }
)
# What may remain in a credential field once every Mask_Token is removed.
_CREDENTIAL_RESIDUE_OK = frozenset({"", "bearer", "basic"})


def _utc_now() -> datetime:
    return datetime.now(UTC)


class _ExclusiveFileLock:
    """Cross-process exclusive lock on a small side file (msvcrt / fcntl)."""

    def __init__(self, path: Path, timeout_s: float = _LOCK_TIMEOUT_S) -> None:
        self._path = path
        self._timeout_s = timeout_s
        self._fh = None

    def __enter__(self) -> _ExclusiveFileLock:
        self._fh = open(self._path, "a+b")  # noqa: SIM115 - closed in __exit__
        deadline = time.monotonic() + self._timeout_s
        try:
            if os.name == "nt":
                import msvcrt

                while True:
                    try:
                        self._fh.seek(0)
                        msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.02)
            else:
                import fcntl

                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        except OSError as exc:
            self._fh.close()
            self._fh = None
            raise AuditError(f"cannot lock audit trail: {exc.strerror or exc}") from None
        return self

    def __exit__(self, *exc: object) -> None:
        fh, self._fh = self._fh, None
        if fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


class AuditTrail:
    """Per-run append-only audit trail rooted at ``runs_dir``.

    ``masker`` is either one :class:`Masker` used for every run, or a factory
    ``run_id -> Masker`` (normally the run's own masker so tokens match those in
    model inputs). When omitted, a default masker with a fresh vault is built per run.
    """

    def __init__(
        self,
        runs_dir: str | Path = "runs",
        masker: Masker | Callable[[str], Masker] | None = None,
        *,
        clock: Callable[[], datetime] = _utc_now,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.runs_dir = Path(runs_dir)
        self._masker = masker
        self._maskers: dict[str, Masker] = {}
        self._clock = clock
        self._env = env
        self._guard = threading.Lock()
        self._run_locks: dict[str, threading.Lock] = {}
        # run_id -> (file size, next seq, last entry hash); revalidated by file size.
        self._tails: dict[str, tuple[int, int, str]] = {}

    def __repr__(self) -> str:
        return f"AuditTrail(runs_dir={str(self.runs_dir)!r})"

    # ------------------------------------------------------------------ paths

    @staticmethod
    def _check_run_id(run_id: str) -> str:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id) or run_id in {".", ".."}:
            raise AuditError("invalid run id")
        return run_id

    def path_for(self, run_id: str) -> Path:
        return self.runs_dir / self._check_run_id(run_id) / AUDIT_FILE

    def masker_for(self, run_id: str) -> Masker:
        with self._guard:
            masker = self._maskers.get(run_id)
            if masker is None:
                if isinstance(self._masker, Masker):
                    masker = self._masker
                elif self._masker is not None:
                    masker = self._masker(run_id)
                else:
                    masker = build_masker()
                self._maskers[run_id] = masker
            return masker

    def _run_lock(self, run_id: str) -> threading.Lock:
        with self._guard:
            return self._run_locks.setdefault(run_id, threading.Lock())

    # ------------------------------------------------------------------ write

    def append(
        self,
        run_id: str,
        kind: AuditKind | str,
        actor: str,
        payload: Mapping[str, Any] | None = None,
    ) -> AuditEntry:
        """Mask, hash-chain and durably append one entry. Returns the written entry.

        Raises :class:`AuditMaskingError` (after writing a redacted entry) when the
        content cannot be masked safely, and :class:`AuditError` on I/O problems.
        """
        run_id = self._check_run_id(run_id)
        try:
            kind = AuditKind(kind)
        except ValueError:
            raise AuditError(f"unknown audit kind: {kind!r}") from None
        if not isinstance(actor, str) or not actor.strip():
            raise AuditError("actor must be a non-empty string")
        if payload is None:
            payload = {}
        if not isinstance(payload, Mapping):
            raise AuditError("audit payload must be a mapping")
        try:
            normalised = normalise(payload)
        except CanonicalJsonError as exc:
            raise AuditError(f"audit payload rejected: {exc}") from None

        masking_failure: str | None = None
        masker = self.masker_for(run_id)
        try:
            safe_actor = masker.mask_text(actor).text
            safe_payload = masker.mask_record(normalised).masked
            self._leak_guard(masker, safe_actor, safe_payload)
        except MaskingError as exc:
            masking_failure = str(exc) or type(exc).__name__
            safe_actor = REDACTED_ACTOR
            safe_payload = {"payload_redacted": True, "reason": masking_failure}

        entry = self._write(run_id, kind, safe_actor, safe_payload)
        if masking_failure is not None:
            raise AuditMaskingError(masking_failure, entry)
        return entry

    def _leak_guard(self, masker: Masker, actor: str, payload: Any) -> None:
        vault = getattr(masker, "vault", None)
        secrets = [
            v for v in (vault.original_values() if vault is not None else ())
            if isinstance(v, str) and len(v) >= _MIN_LEAK_LEN
        ]
        env = os.environ if self._env is None else self._env
        vault_key = env.get(VAULT_KEY_ENV)
        if vault_key:
            secrets.append(vault_key)

        def check_text(text: str) -> None:
            for secret in secrets:
                if secret in text:
                    raise MaskingError("audit payload contains an unmasked sensitive value")

        def walk(value: Any, credential: bool) -> None:
            if isinstance(value, str):
                check_text(value)
                if credential:
                    residue = MASK_TOKEN_RE.sub("", value).strip().lower()
                    if residue not in _CREDENTIAL_RESIDUE_OK:
                        raise MaskingError("audit payload contains a literal credential field")
            elif isinstance(value, Mapping):
                for k, v in value.items():
                    check_text(k)
                    if masker.scan(k):  # keys are not masked, so they must be clean
                        raise MaskingError("audit payload key contains sensitive data")
                    walk(v, credential or normalise_field(k) in CREDENTIAL_FIELDS)
            elif isinstance(value, list):
                for v in value:
                    walk(v, credential)

        check_text(actor)
        walk(payload, False)

    def _write(self, run_id: str, kind: AuditKind, actor: str, payload: dict) -> AuditEntry:
        path = self.path_for(run_id)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AuditError(f"cannot create run directory: {exc.strerror or exc}") from None
        with self._run_lock(run_id), _ExclusiveFileLock(path.parent / _LOCK_FILE):
            seq, prev_hash = self._tail(run_id, path)
            ts = self._clock()
            if ts.tzinfo is None or ts.utcoffset() is None:
                raise AuditError("audit clock must return timezone-aware datetimes")
            ts = ts.astimezone(UTC)
            fields = entry_hash_fields(
                seq=seq, ts=ts, run_id=run_id, kind=kind, actor=actor,
                payload=payload, prev_hash=prev_hash,
            )
            try:
                entry_hash = compute_entry_hash(fields)
                line = canonical_json({**fields, "entry_hash": entry_hash}).encode("utf-8") + b"\n"
            except CanonicalJsonError as exc:
                raise AuditError(f"audit entry not serialisable: {exc}") from None
            entry = AuditEntry(
                seq=seq, ts=ts, run_id=run_id, kind=kind, actor=actor,
                payload=payload, prev_hash=prev_hash, entry_hash=entry_hash,
            )
            try:
                with path.open("ab") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                size = path.stat().st_size
            except OSError as exc:
                self._tails.pop(run_id, None)
                raise AuditError(f"cannot write audit entry: {exc.strerror or exc}") from None
            self._tails[run_id] = (size, seq + 1, entry_hash)
            return entry

    def _tail(self, run_id: str, path: Path) -> tuple[int, str]:
        """Next seq and previous hash, read from the file's last line when needed."""
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            size = 0
        if size == 0:
            return 0, GENESIS_HASH
        cached = self._tails.get(run_id)
        if cached is not None and cached[0] == size:
            return cached[1], cached[2]
        last = _read_last_line(path)
        try:
            entry = AuditEntry.model_validate_json(last)
        except ValidationError:
            raise AuditError("audit trail is corrupted; refusing to append") from None
        if entry.run_id != run_id:
            raise AuditError("audit trail belongs to another run; refusing to append")
        return entry.seq + 1, entry.entry_hash

    # ------------------------------------------------------------------ read

    def entries(self, run_id: str) -> Iterator[AuditEntry]:
        """Yield the run's entries in order. Raises :class:`AuditError` on a bad line."""
        path = self.path_for(run_id)
        if not path.exists():
            return
        with path.open("rb") as fh:
            for lineno, raw in enumerate(fh, start=1):
                try:
                    yield AuditEntry.model_validate_json(raw.rstrip(b"\r\n"))
                except ValidationError:
                    raise AuditError(f"audit line {lineno} is not a valid entry") from None

    def verify(self, run_id: str) -> ChainVerificationReport:
        """Verify the run's hash chain (delegates to :func:`verify_file`)."""
        path = self.path_for(run_id)
        if not path.exists():
            raise AuditError(f"no audit trail for run {run_id}")
        return verify_file(path, run_id)

    def export_jsonl(self, run_id: str, path: str | Path) -> Path:
        """Export the run's entries as JSON Lines (one canonical JSON object per line)."""
        source = self.path_for(run_id)
        if not source.exists():
            raise AuditError(f"no audit trail for run {run_id}")
        target = Path(path)
        if target.resolve() == source.resolve():
            raise AuditError("export target must differ from the live audit trail")
        lines = [
            canonical_json(
                {
                    **entry_hash_fields(
                        seq=e.seq, ts=e.ts, run_id=e.run_id, kind=e.kind, actor=e.actor,
                        payload=e.payload, prev_hash=e.prev_hash,
                    ),
                    "entry_hash": e.entry_hash,
                }
            )
            for e in self.entries(run_id)
        ]
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".tmp")
            tmp.write_bytes("".join(line + "\n" for line in lines).encode("utf-8"))
            os.replace(tmp, target)
        except OSError as exc:
            raise AuditError(f"cannot export audit trail: {exc.strerror or exc}") from None
        return target


def _read_last_line(path: Path, chunk: int = 4096) -> bytes:
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        buf = b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            fh.seek(pos)
            buf = fh.read(step) + buf
            if b"\n" in buf.rstrip(b"\r\n"):
                break
    if not buf.endswith(b"\n"):
        raise AuditError("audit trail ends with a partial entry; refusing to append")
    return buf.rstrip(b"\r\n").rsplit(b"\n", 1)[-1]
