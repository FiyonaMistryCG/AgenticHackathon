"""Per-run token vault (Req 8.3, 8.6).

The vault maps ``(category, original value)`` to a stable ``<CATEGORY_N>`` token. The
mapping lives only in process memory (:class:`Vault`) or in a local AES-GCM encrypted
file (:class:`EncryptedFileVault`). Vault objects refuse pickling, JSON-style
serialisation helpers, and never print their contents in ``repr``, so the mapping
cannot drift into model inputs, the audit trail, RCAs, or PRs by accident.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import threading
from collections.abc import Iterator, Mapping
from pathlib import Path

from .categories import CATEGORY_NAME_RE, MASK_TOKEN_RE
from .errors import MaskingError

__all__ = ["EncryptedFileVault", "Vault", "VAULT_KEY_ENV"]

VAULT_KEY_ENV = "I2F_VAULT_KEY"
"""Environment variable holding the base64-encoded 32-byte key for file vaults."""


class Vault:
    """In-memory vault. Tokens are numbered per category from 1."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[tuple[str, str], str] = {}
        self._next: dict[str, int] = {}
        self._reserved: set[str] = set()

    # ------------------------------------------------------------------ public API

    def token_for(self, category: str, value: str) -> str:
        category = str(category)
        if not CATEGORY_NAME_RE.match(category):
            raise MaskingError(f"invalid masking category name: {category!r}")
        key = (category, value)
        with self._lock:
            token = self._tokens.get(key)
            if token is None:
                token = self._issue(category)
                self._tokens[key] = token
                self._on_new_token(category, value, token)
            return token

    def reserve(self, token: str) -> None:
        """Mark a token already present in content so it is never issued for a new
        value. Keeps distinct values mapped to distinct tokens (Req 8.3)."""
        if MASK_TOKEN_RE.fullmatch(token):
            with self._lock:
                self._reserved.add(token)

    def original_values(self) -> Iterator[str]:
        """Original values held by the vault. For local leak checks only (audit guard,
        tests); never write the result anywhere."""
        with self._lock:
            values = [v for (_, v) in self._tokens]
        return iter(values)

    def __len__(self) -> int:
        return len(self._tokens)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(entries={len(self)})"

    def __reduce__(self):  # pragma: no cover - exercised via pickle in tests
        raise TypeError("Vault objects cannot be serialised")

    # ------------------------------------------------------------------ internals

    def _issue(self, category: str) -> str:
        n = self._next.get(category, 1)
        while True:
            token = f"<{category}_{n}>"
            n += 1
            if token not in self._reserved:
                break
        self._next[category] = n
        return token

    def _on_new_token(self, category: str, value: str, token: str) -> None:
        """Hook for persistent subclasses. Called with the lock held."""


class EncryptedFileVault(Vault):
    """Vault persisted to a local AES-256-GCM encrypted file.

    The key is supplied by the caller (see :meth:`from_env`) and is never written to
    disk. The file is rewritten atomically after every new token.
    """

    def __init__(self, path: str | Path, key: bytes) -> None:
        super().__init__()
        if len(key) != 32:
            raise MaskingError("vault key must be 32 bytes (AES-256)")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:  # pragma: no cover - cryptography is a pinned dependency
            raise MaskingError("encrypted vault requires the 'cryptography' package") from None
        self._aead = AESGCM(key)
        self._path = Path(path)
        if self._path.exists():
            self._load()

    @classmethod
    def from_env(
        cls, path: str | Path, env: Mapping[str, str] | None = None
    ) -> "EncryptedFileVault":
        env = os.environ if env is None else env
        raw = env.get(VAULT_KEY_ENV)
        if not raw:
            raise MaskingError(f"encrypted vault requires ${VAULT_KEY_ENV} (base64, 32 bytes)")
        try:
            key = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            raise MaskingError(f"${VAULT_KEY_ENV} is not valid base64") from None
        return cls(path, key)

    def _on_new_token(self, category: str, value: str, token: str) -> None:
        self._save()

    def _save(self) -> None:
        doc = {
            "tokens": [[c, v, t] for (c, v), t in self._tokens.items()],
            "next": self._next,
            "reserved": sorted(self._reserved),
        }
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, json.dumps(doc).encode("utf-8"), b"i2f-vault-v1")
        blob = json.dumps(
            {"v": 1, "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode()}
        )
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            tmp.write_text(blob, encoding="utf-8")
            os.replace(tmp, self._path)
        except OSError as exc:
            raise MaskingError(f"cannot write vault file: {exc.strerror}") from None

    def _load(self) -> None:
        try:
            blob = json.loads(self._path.read_text(encoding="utf-8"))
            nonce = base64.b64decode(blob["nonce"])
            ct = base64.b64decode(blob["ct"])
            doc = json.loads(self._aead.decrypt(nonce, ct, b"i2f-vault-v1"))
        except Exception:
            raise MaskingError("cannot read vault file (corrupt or wrong key)") from None
        self._tokens = {(c, v): t for c, v, t in doc["tokens"]}
        self._next = {k: int(n) for k, n in doc["next"].items()}
        self._reserved = set(doc["reserved"])
