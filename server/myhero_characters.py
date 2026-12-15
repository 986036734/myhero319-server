#!/usr/bin/env python3
"""SQLite-backed character storage for the LAN-only MyHero (2013) compatibility server.

One account owns exactly one character.  The row lives in the same database file
as :mod:`server.myhero_accounts`, so a single file backs login and character
selection.  Point the store at the account database's real path::

    accounts = AccountStore("var/lib/myhero/accounts.db")
    characters = CharacterStore(accounts.path)

Table layout (the only table this module creates)::

    char_id     INTEGER PRIMARY KEY                 -- 1..0xFFFFFFFF, global
    account_id  INTEGER NOT NULL UNIQUE             -- FK -> accounts(id)
    char_name   TEXT NOT NULL COLLATE NOCASE UNIQUE -- strict GBK, 1..24 bytes
    sex         INTEGER NOT NULL                    -- 1 = male, 2 = female
    created_at  TEXT NOT NULL                       -- UTC ISO-8601

Names are limited to what the legacy client can send: strict GBK bytes, 1..24
of them, no NUL or other control characters, and no leading or trailing
whitespace.  SQLite's ``NOCASE`` collation folds ASCII only. This compatibility server uses
that explicit naming policy; it is not proof of the original server's full
Unicode name-comparison rules. The schema enforces global name uniqueness.

The store never creates accounts.  Its constructor refuses a path that has no
``accounts`` table (and refuses to touch a path with no database file at all), so
a mistyped path cannot silently invent an empty account universe.  ``accounts``
keeps its own schema and rows; this module only adds ``characters``.

Concurrency: every operation opens and closes its own connection with
``PRAGMA foreign_keys = ON`` and a busy timeout, and writes inside
``BEGIN IMMEDIATE``.  Uniqueness therefore comes from the schema constraints and
the write lock, never from a read-then-write guess, so two racing requests cannot
both create a character for one account or both claim one name.  SQLite errors
are not swallowed: an unexpected failure propagates instead of being reported as
success.
"""

from __future__ import annotations

import contextlib
import dataclasses
import sqlite3
import unicodedata
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

try:
    from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
except ModuleNotFoundError:  # Direct execution: python server/myhero_characters.py
    from myhero_accounts import (  # type: ignore[no-redef]
        DEFAULT_BUSY_TIMEOUT_SECONDS,
        _checked_db_path,
    )

CHARACTER_NAME_MIN_BYTES = 1
CHARACTER_NAME_MAX_BYTES = 24
MAX_CHARACTER_ID = 0xFFFFFFFF
SEX_MALE = 1
SEX_FEMALE = 2
DEFAULT_NAME_PREFIX = "Hero_"
DEFAULT_NAME_ATTEMPTS = 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS characters (
    char_id INTEGER PRIMARY KEY CHECK (char_id BETWEEN 1 AND 4294967295),
    account_id INTEGER NOT NULL UNIQUE REFERENCES accounts(id),
    char_name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    sex INTEGER NOT NULL CHECK (sex IN (1, 2)),
    created_at TEXT NOT NULL
)
"""


class UnknownAccountError(ValueError):
    """Raised when an account that must exist is not registered in ``accounts``."""


class CharacterNotFoundError(ValueError):
    """Raised when the account exists but has not created a character yet."""


class CharacterNameTakenError(ValueError):
    """Raised when another character already uses the requested name."""


class AccountsTableMissingError(ValueError):
    """Raised when the database has no usable ``accounts`` table to attach to."""


@dataclasses.dataclass(frozen=True, slots=True)
class CharacterProfile:
    """One account's character, as stored.  Immutable so callers cannot mutate state."""

    char_id: int
    account_id: int
    char_name: str
    sex: int


def _validated_account(account: object) -> str:
    """Return ``account`` unchanged, or raise ``ValueError`` for a non-string."""
    if not isinstance(account, str):
        raise ValueError("account must be a string")
    return account


def _validated_character_name(name: object) -> str:
    """Return ``name`` when it is a legal character name, else raise ``ValueError``.

    The rules are the ones the original client enforces: strict GBK, 1..24 bytes,
    no NUL or control characters, and no surrounding whitespace to hide padding
    from the character-list UI.
    """
    if not isinstance(name, str):
        raise ValueError("character name must be a string")
    if not name.strip() or name != name.strip():
        raise ValueError("character name must not be blank or padded with whitespace")
    try:
        encoded = name.encode("gbk")
    except UnicodeEncodeError as error:
        raise ValueError("character name must be encodable as strict GBK") from error
    if not CHARACTER_NAME_MIN_BYTES <= len(encoded) <= CHARACTER_NAME_MAX_BYTES:
        raise ValueError(
            f"character name must encode to {CHARACTER_NAME_MIN_BYTES}"
            f"..{CHARACTER_NAME_MAX_BYTES} bytes in GBK"
        )
    if any(unicodedata.category(character) == "Cc" for character in name):
        raise ValueError("character name must not contain NUL or control characters")
    try:
        try:
            from server.myhero_wave18_systems import get_default_key_filter
        except ModuleNotFoundError:
            from myhero_wave18_systems import get_default_key_filter
        key_filter = get_default_key_filter()
        if key_filter is not None and key_filter.contains_sensitive(name):
            raise ValueError("character name contains sensitive word")
    except ValueError:
        raise
    except Exception:
        pass
    return name


def _validated_sex(sex: object) -> int:
    """Return ``sex`` as ``int`` when it is 1 or 2, else raise ``ValueError``."""
    if isinstance(sex, bool) or not isinstance(sex, int):
        raise ValueError("sex must be the integer 1 (male) or 2 (female)")
    if sex not in (SEX_MALE, SEX_FEMALE):
        raise ValueError("sex must be 1 (male) or 2 (female)")
    return int(sex)


def _utc_now() -> str:
    """Return the current UTC timestamp in the same shape the accounts table uses."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _profile_from_row(row: tuple) -> CharacterProfile:
    """Build a :class:`CharacterProfile` from a ``(char_id, account_id, name, sex)`` row."""
    char_id, account_id, char_name, sex = row
    return CharacterProfile(
        char_id=int(char_id),
        account_id=int(account_id),
        char_name=str(char_name),
        sex=int(sex),
    )


def _account_id_for(connection: sqlite3.Connection, account: str) -> int:
    """Return ``accounts.id`` for ``account`` or raise :class:`UnknownAccountError`."""
    row = connection.execute(
        "SELECT id FROM accounts WHERE account = ? COLLATE NOCASE", (account,)
    ).fetchone()
    if row is None:
        raise UnknownAccountError(f"no such account: {account}")
    return int(row[0])


def _character_for_account_id(
    connection: sqlite3.Connection, account_id: int
) -> CharacterProfile | None:
    """Return the character owned by ``account_id``, if it has one."""
    row = connection.execute(
        "SELECT char_id, account_id, char_name, sex FROM characters WHERE account_id = ?",
        (account_id,),
    ).fetchone()
    return None if row is None else _profile_from_row(row)


def _character_id_for_name(
    connection: sqlite3.Connection, name: str, exclude_char_id: int | None = None
) -> int | None:
    """Return the ``char_id`` holding ``name`` case-insensitively, if any."""
    if exclude_char_id is None:
        row = connection.execute(
            "SELECT char_id FROM characters WHERE char_name = ? COLLATE NOCASE", (name,)
        ).fetchone()
    else:
        row = connection.execute(
            "SELECT char_id FROM characters"
            " WHERE char_name = ? COLLATE NOCASE AND char_id <> ?",
            (name, exclude_char_id),
        ).fetchone()
    return None if row is None else int(row[0])


def _next_character_id(connection: sqlite3.Connection) -> int:
    """Allocate a globally unique character id inside the caller's write transaction."""
    row = connection.execute(
        "SELECT COALESCE(MAX(char_id), 0) + 1 FROM characters"
    ).fetchone()
    char_id = int(row[0])
    if char_id > MAX_CHARACTER_ID:
        raise RuntimeError("character id space is exhausted")
    return char_id


def _insert_character_row(
    connection: sqlite3.Connection, account_id: int, sex: int, name: str
) -> CharacterProfile:
    """Insert one character row and return the stored profile."""
    char_id = _next_character_id(connection)
    connection.execute(
        "INSERT INTO characters (char_id, account_id, char_name, sex, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (char_id, account_id, name, sex, _utc_now()),
    )
    return CharacterProfile(char_id=char_id, account_id=account_id, char_name=name, sex=sex)


def _default_name_candidates(account_id: int) -> Iterator[str]:
    """Yield ``Hero_<account_id>`` and readable numbered fallbacks that fit the limit."""
    base = f"{DEFAULT_NAME_PREFIX}{account_id}"
    for index in range(DEFAULT_NAME_ATTEMPTS):
        candidate = base if index == 0 else f"{base}_{index + 1}"
        try:
            yield _validated_character_name(candidate)
        except ValueError:
            continue  # only reachable for absurd account ids; try a shorter suffix


class CharacterStore:
    """Account-bound character records sharing the account database file."""

    def __init__(self, db_path: str | Path) -> None:
        """Attach to the account database at ``db_path`` and ensure ``characters`` exists."""
        path = _checked_db_path(db_path)
        if not path.is_file():
            raise AccountsTableMissingError(
                f"no account database at {path}: create it with"
                " server.myhero_accounts.AccountStore and pass its .path here"
            )
        self._path = path
        self._initialize_schema()

    @property
    def path(self) -> Path:
        """Filesystem path of the SQLite database this store uses."""
        return self._path

    def get_for_account(self, account: str) -> CharacterProfile | None:
        """Return ``account``'s character, or ``None`` when it has none.

        Malformed account input (a non-string, or a name no account can hold) also
        returns ``None``: this is a lookup, not a validation entry point.
        """
        if not isinstance(account, str):
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT c.char_id, c.account_id, c.char_name, c.sex"
                " FROM characters AS c JOIN accounts AS a ON a.id = c.account_id"
                " WHERE a.account = ? COLLATE NOCASE",
                (account,),
            ).fetchone()
        return None if row is None else _profile_from_row(row)

    def create_for_account(
        self, account: str, sex: int, name: str | None = None
    ) -> CharacterProfile:
        """Create ``account``'s character and return it, or return the existing one.

        ``name=None`` builds a readable ``Hero_<account_id>`` default (with a suffix
        when another character already holds it) inside the write transaction.
        Creating twice is idempotent: the existing character is returned untouched,
        so a retried or concurrent request can never rename or regender it.

        Raises :class:`UnknownAccountError` when ``account`` is not registered (no
        account is ever created here), :class:`CharacterNameTakenError` when another
        character holds ``name``, and ``ValueError`` for an invalid name or sex.
        """
        account_text = _validated_account(account)
        sex_value = _validated_sex(sex)
        name_value = None if name is None else _validated_character_name(name)
        try:
            with self._connect() as connection:
                with self._write_transaction(connection):
                    account_id = _account_id_for(connection, account_text)
                    existing = _character_for_account_id(connection, account_id)
                    if existing is not None:
                        return existing
                    if name_value is None:
                        return self._insert_default_character(connection, account_id, sex_value)
                    if _character_id_for_name(connection, name_value) is not None:
                        raise CharacterNameTakenError(
                            f"character name already taken: {name_value}"
                        )
                    return _insert_character_row(connection, account_id, sex_value, name_value)
        except sqlite3.IntegrityError as error:
            raced = self.get_for_account(account_text)
            if raced is not None:
                return raced
            if name_value is not None and self._name_owner(name_value) is not None:
                raise CharacterNameTakenError(
                    f"character name already taken: {name_value}"
                ) from error
            raise

    def rename_for_account(self, account: str, new_name: str) -> CharacterProfile:
        """Rename ``account``'s own character to ``new_name`` and return the new profile.

        The account, not a caller-supplied id, selects the row, so a character id
        cannot be used to rename somebody else's character.  Renaming to the
        current name (or its case variants) is idempotent.

        Raises :class:`UnknownAccountError` for an unregistered account,
        :class:`CharacterNotFoundError` when the account has no character,
        :class:`CharacterNameTakenError` when another character holds the name, and
        ``ValueError`` for an invalid name.
        """
        account_text = _validated_account(account)
        name_value = _validated_character_name(new_name)
        try:
            with self._connect() as connection:
                with self._write_transaction(connection):
                    account_id = _account_id_for(connection, account_text)
                    current = _character_for_account_id(connection, account_id)
                    if current is None:
                        raise CharacterNotFoundError(
                            f"account has no character: {account_text}"
                        )
                    if current.char_name == name_value:
                        return current
                    if (
                        _character_id_for_name(
                            connection, name_value, exclude_char_id=current.char_id
                        )
                        is not None
                    ):
                        raise CharacterNameTakenError(
                            f"character name already taken: {name_value}"
                        )
                    connection.execute(
                        "UPDATE characters SET char_name = ? WHERE char_id = ? AND account_id = ?",
                        (name_value, current.char_id, account_id),
                    )
                    renamed = _character_for_account_id(connection, account_id)
                    if renamed is None:
                        raise RuntimeError("character rename did not persist")
                    return renamed
        except sqlite3.IntegrityError as error:
            if self._name_owner(name_value) is not None:
                raise CharacterNameTakenError(
                    f"character name already taken: {name_value}"
                ) from error
            raise

    def _insert_default_character(
        self, connection: sqlite3.Connection, account_id: int, sex: int
    ) -> CharacterProfile:
        """Insert a character whose generated name is free; never reuses a taken name."""
        for candidate in _default_name_candidates(account_id):
            if _character_id_for_name(connection, candidate) is not None:
                continue
            try:
                return _insert_character_row(connection, account_id, sex, candidate)
            except sqlite3.IntegrityError:
                raced = _character_for_account_id(connection, account_id)
                if raced is not None:
                    return raced
                continue
        raise RuntimeError(
            f"no unused default character name for account id {account_id}"
        )

    def _name_owner(self, name: str) -> int | None:
        """Return the ``char_id`` holding ``name``, using a fresh connection."""
        with self._connect() as connection:
            return _character_id_for_name(connection, name)

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a fresh autocommit connection with foreign keys on, then close it."""
        connection = sqlite3.connect(
            self._path,
            timeout=DEFAULT_BUSY_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(
                f"PRAGMA busy_timeout = {int(DEFAULT_BUSY_TIMEOUT_SECONDS * 1000)}"
            )
            yield connection
        finally:
            connection.close()

    @contextlib.contextmanager
    def _write_transaction(self, connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Hold the database write lock for the whole block, committing on success."""
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
        except BaseException:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass  # a failed rollback is superseded by the original error
            raise
        else:
            connection.execute("COMMIT")

    def _initialize_schema(self) -> None:
        """Verify the account table, then create ``characters``; safe to repeat."""
        with self._connect() as connection:
            try:
                connection.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass  # WAL only smooths concurrency; the default journal is correct too
            with self._write_transaction(connection):
                self._require_accounts_table(connection)
                connection.execute(_SCHEMA)

    def _require_accounts_table(self, connection: sqlite3.Connection) -> None:
        """Refuse to continue unless ``accounts`` exists with an ``id`` column."""
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'accounts'"
        ).fetchone()
        if row is None:
            raise AccountsTableMissingError(
                f"no accounts table in {self._path}: keep characters in the account"
                " database created by server.myhero_accounts.AccountStore"
            )
        columns = [info[1] for info in connection.execute("PRAGMA table_info(accounts)")]
        if "id" not in columns:
            raise AccountsTableMissingError(
                f"accounts table in {self._path} has no id column: foreign keys need it"
            )
