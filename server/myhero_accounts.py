#!/usr/bin/env python3
"""SQLite-backed account storage for the LAN-only MyHero (2013) compatibility server.

The original client never sends the password.  Its 90-byte login packet carries
the account name plus the lowercase ASCII hex MD5 of the typed password in a
32-byte slot (see ``server.myhero_gateway.parse_login_like_request``).  Storing
that MD5 would make the database a password-equivalent, so this module keeps
neither the password nor its MD5:

* ``register`` hashes the password to MD5 in memory only, then derives a
  PBKDF2-HMAC-SHA256 verifier with a fresh random 16-byte salt per account.
* ``verify_md5`` re-derives the verifier from the MD5 the client sent and
  compares it in constant time.

Because the printable password alphabet (0x21..0x7e) is identical in ASCII and
Latin-1, the in-memory MD5 matches the digest the legacy client computed.

Table layout::

    id          INTEGER PRIMARY KEY AUTOINCREMENT
    account     TEXT NOT NULL UNIQUE COLLATE NOCASE   -- canonical lowercase
    salt        BLOB NOT NULL                         -- 16 random bytes
    verifier    BLOB NOT NULL                         -- 32 bytes
    iterations  INTEGER NOT NULL                      -- PBKDF2 rounds used
    created_at  TEXT NOT NULL                         -- UTC ISO-8601

Concurrency: each operation opens and closes its own SQLite connection, so a
single ``AccountStore`` can be shared by the threads of a ``ThreadingHTTPServer``.
Duplicate registrations are rejected by the UNIQUE constraint inside the insert
transaction, not by a read-then-write check, so racing requests cannot both win.

Only the standard library is used, and the module never logs: passwords and
password digests stay out of exceptions, log records and the database file.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import re
import secrets
import sqlite3
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

ACCOUNT_MIN_LENGTH = 3
ACCOUNT_MAX_LENGTH = 15
PASSWORD_MIN_LENGTH = 6
PASSWORD_MAX_LENGTH = 32
SALT_BYTES = 16
VERIFIER_BYTES = 32
PBKDF2_ITERATIONS = 200_000
DEFAULT_BUSY_TIMEOUT_SECONDS = 5.0

_ACCOUNT_PATTERN = re.compile(r"[A-Za-z0-9_]+")
_MD5_HEX_PATTERN = re.compile(r"[0-9A-Fa-f]{32}")

# Unknown accounts still pay a full PBKDF2 pass with an impossible verifier so
# that response latency does not reveal which account names are registered.
_DUMMY_SALT = secrets.token_bytes(SALT_BYTES)
_DUMMY_VERIFIER = b"\x00" * VERIFIER_BYTES

_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account TEXT NOT NULL UNIQUE COLLATE NOCASE,
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    iterations INTEGER NOT NULL CHECK (iterations > 0),
    created_at TEXT NOT NULL
)
"""


class AccountExistsError(ValueError):
    """Raised by :meth:`AccountStore.register` when the account name is taken."""


def _checked_db_path(db_path: str | Path) -> Path:
    """Return ``db_path`` as a :class:`Path` for a real database file."""
    try:
        path = Path(db_path)
    except TypeError as error:
        raise ValueError("db_path must be a str or pathlib.Path") from error
    text = str(path)
    if text == ":memory:" or text.startswith("file:"):
        raise ValueError(
            "db_path must be a filesystem path: each operation uses its own connection, "
            "so :memory: and URI paths would not share a database"
        )
    if path.exists() and path.is_dir():
        raise ValueError(f"db_path points at a directory, not a database file: {text}")
    return path


def _canonical_account(account: object) -> str:
    """Return the canonical (lowercase) account name, or raise ``ValueError``."""
    if not isinstance(account, str) or not account.isascii():
        raise ValueError("account must be an ASCII string")
    if not ACCOUNT_MIN_LENGTH <= len(account) <= ACCOUNT_MAX_LENGTH:
        raise ValueError(
            f"account must be {ACCOUNT_MIN_LENGTH}..{ACCOUNT_MAX_LENGTH} characters long"
        )
    if _ACCOUNT_PATTERN.fullmatch(account) is None:
        raise ValueError("account may only contain ASCII letters, digits and underscores")
    return account.lower()


def _try_canonical_account(account: object) -> str | None:
    """Return the canonical account name, or ``None`` when the input is invalid."""
    try:
        return _canonical_account(account)
    except ValueError:
        return None


def _validated_password(password: object) -> str:
    """Return ``password`` unchanged, or raise ``ValueError`` without echoing it."""
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
        raise ValueError(
            f"password must be {PASSWORD_MIN_LENGTH}..{PASSWORD_MAX_LENGTH} characters long"
        )
    if any(not 0x21 <= ord(character) <= 0x7E for character in password):
        raise ValueError(
            "password must use printable ASCII characters only, without spaces or control codes"
        )
    return password


def _normalized_md5_hex(value: object) -> str | None:
    """Return the lowercase MD5 hex string, or ``None`` when the input is malformed."""
    if not isinstance(value, str) or _MD5_HEX_PATTERN.fullmatch(value) is None:
        return None
    return value.lower()


def _md5_hex(data: bytes) -> str:
    """Return the MD5 hex digest of ``data``.

    MD5 is dictated by the legacy client protocol; ``usedforsecurity=False`` keeps
    this non-security use working on FIPS-restricted Python builds.
    """
    try:
        digest = hashlib.md5(data, usedforsecurity=False)
    except TypeError:  # pragma: no cover - hashlib builds without the keyword
        digest = hashlib.md5(data)
    return digest.hexdigest()


def _derive_verifier(password_md5_hex: str, salt: bytes, iterations: int) -> bytes:
    """Derive the stored verifier from the client-style MD5 hex string."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password_md5_hex.encode("ascii"),
        salt,
        iterations,
        dklen=VERIFIER_BYTES,
    )


class AccountStore:
    """SQLite-backed account storage that is safe to share between threads."""

    def __init__(self, db_path: str | Path) -> None:
        """Open or create the database at ``db_path`` and ensure its schema exists."""
        self._path = _checked_db_path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @property
    def path(self) -> Path:
        """Filesystem path of the SQLite database this store uses."""
        return self._path

    def register(self, account: str, password: str) -> int:
        """Create ``account`` with ``password`` and return the new user id.

        Raises :class:`AccountExistsError` when the account name is already taken
        (case-insensitively) and ``ValueError`` when either input is invalid.  The
        plaintext password is only used to compute the MD5 that the verifier is
        derived from; it is never written to disk.
        """
        canonical = _canonical_account(account)
        password_text = _validated_password(password)
        password_md5 = _md5_hex(password_text.encode("ascii"))
        salt = secrets.token_bytes(SALT_BYTES)
        verifier = _derive_verifier(password_md5, salt, PBKDF2_ITERATIONS)
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            with self._connect() as connection, connection:
                cursor = connection.execute(
                    "INSERT INTO accounts (account, salt, verifier, iterations, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (canonical, salt, verifier, PBKDF2_ITERATIONS, created_at),
                )
                if cursor.lastrowid is None:
                    raise sqlite3.DatabaseError(
                        "sqlite3 did not report an id for the new account row"
                    )
                row_id = int(cursor.lastrowid)
                self._on_registered(connection, row_id, password_md5, salt)
        except sqlite3.IntegrityError as error:
            raise AccountExistsError(f"account already exists: {canonical}") from error
        return row_id

    def _on_registered(self, connection, row_id, password_md5, salt):
        """Optional profile-specific credentials share the account transaction."""

    def verify_md5(self, account: str, password_md5: str) -> bool:
        """Return ``True`` when ``password_md5`` matches ``account``'s verifier.

        ``password_md5`` is the 32-character MD5 hex string the legacy client sent.
        Malformed or unknown input returns ``False`` instead of raising; unknown
        accounts pay a dummy PBKDF2 pass so latency stays comparable.
        """
        canonical = _try_canonical_account(account)
        md5_hex = _normalized_md5_hex(password_md5)
        if canonical is None or md5_hex is None:
            return False
        stored = self._load_credentials(canonical)
        if stored is None:
            derived = _derive_verifier(md5_hex, _DUMMY_SALT, PBKDF2_ITERATIONS)
            return hmac.compare_digest(derived, _DUMMY_VERIFIER)
        salt, verifier, iterations = stored
        return hmac.compare_digest(_derive_verifier(md5_hex, salt, iterations), verifier)

    def _load_credentials(self, canonical: str) -> tuple[bytes, bytes, int] | None:
        """Fetch ``(salt, verifier, iterations)`` for a canonical account name."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT salt, verifier, iterations FROM accounts WHERE account = ?",
                (canonical,),
            ).fetchone()
        if row is None:
            return None
        salt, verifier, iterations = row
        return bytes(salt), bytes(verifier), int(iterations)

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a fresh connection and always close it afterwards."""
        connection = sqlite3.connect(self._path, timeout=DEFAULT_BUSY_TIMEOUT_SECONDS)
        try:
            yield connection
        finally:
            connection.close()

    def _initialize_schema(self) -> None:
        """Create the accounts table; safe to call repeatedly or from many threads."""
        with self._connect() as connection:
            try:
                connection.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass  # WAL only smooths concurrency; the default journal is correct too
            with connection:
                connection.execute(_SCHEMA)
