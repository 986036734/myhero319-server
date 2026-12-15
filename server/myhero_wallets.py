"""Persistent game currencies, owned by the account's saved character.

Names follow the original client's money events: cash (gold), bind (blue
stones), unbind (diamonds). The mapping comes from Backpack.layout and
Backpack.lua, not from the English word 'cash'. New wallets start at zero as a
local-server policy. This module does not grant the layout's sample balances.

Use only from authenticated server handlers. Never accept a client-supplied
balance or reward amount as authority. Each change has a server-generated
operation ID; retries return the original receipt without granting twice.
No live database is opened at import time.
"""
from __future__ import annotations

import contextlib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from server.myhero_characters import UnknownAccountError, CharacterNotFoundError
except ModuleNotFoundError:  # Direct gateway execution.
    from myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from myhero_characters import UnknownAccountError, CharacterNotFoundError

CURRENCIES = ("cash", "bind", "unbind")
# Storage and wire use u32. The client's %d event formatter and Lua GetMoney
# both treat that dword as signed; keep server balances non-negative in its UI.
MAX_BALANCE = 0x7FFFFFFF

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS character_wallets (
        char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
        cash INTEGER NOT NULL DEFAULT 0
            CHECK (typeof(cash)='integer' AND cash BETWEEN 0 AND 4294967295),
        bind INTEGER NOT NULL DEFAULT 0
            CHECK (typeof(bind)='integer' AND bind BETWEEN 0 AND 4294967295),
        unbind INTEGER NOT NULL DEFAULT 0
            CHECK (typeof(unbind)='integer' AND unbind BETWEEN 0 AND 4294967295),
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS wallet_operations (
        char_id INTEGER NOT NULL REFERENCES characters(char_id),
        operation_id TEXT NOT NULL,
        delta_cash INTEGER NOT NULL,
        delta_bind INTEGER NOT NULL,
        delta_unbind INTEGER NOT NULL,
        reason TEXT NOT NULL,
        cash_after INTEGER NOT NULL
            CHECK (typeof(cash_after)='integer' AND cash_after BETWEEN 0 AND 4294967295),
        bind_after INTEGER NOT NULL
            CHECK (typeof(bind_after)='integer' AND bind_after BETWEEN 0 AND 4294967295),
        unbind_after INTEGER NOT NULL
            CHECK (typeof(unbind_after)='integer' AND unbind_after BETWEEN 0 AND 4294967295),
        created_at TEXT NOT NULL,
        PRIMARY KEY (char_id, operation_id)
    )""",
)


class WalletSchemaMissingError(ValueError):
    """The existing account/character database has not been initialised."""


class InsufficientBalanceError(ValueError):
    """A debit would make at least one currency negative."""


class BalanceLimitError(ValueError):
    """A credit would exceed the client's supported balance width."""


class OperationConflictError(ValueError):
    """An operation ID was already committed with different arguments."""


@dataclass(frozen=True, slots=True)
class WalletBalance:
    char_id: int
    cash: int
    bind: int
    unbind: int


@dataclass(frozen=True, slots=True)
class WalletReceipt:
    operation_id: str
    balance: WalletBalance  # Snapshot immediately after the original operation.
    applied: bool  # False means an identical operation was already committed.


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value: object, label: str, *, ascii_only: bool = False) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise ValueError(f"{label} must contain 1..128 characters")
    if value != value.strip() or not value.isprintable():
        raise ValueError(f"{label} must be printable and not whitespace-padded")
    if ascii_only and not value.isascii():
        raise ValueError(f"{label} must be ASCII")
    return value


class WalletStore:
    def __init__(self, db_path: str | Path):
        self._path = _checked_db_path(db_path).resolve()
        if not self._path.is_file():
            raise WalletSchemaMissingError("an existing account/character database is required")
        with self._connection() as connection:
            tables = {r[0] for r in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if not {"accounts", "characters"}.issubset(tables):
                raise WalletSchemaMissingError("accounts and characters tables are required")
            connection.execute("PRAGMA journal_mode=WAL")
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                for statement in _SCHEMA:
                    connection.execute(statement)

    @property
    def path(self) -> Path:
        return self._path

    @contextlib.contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        # mode=rw also prevents recreating an empty DB if it is removed later.
        connection = sqlite3.connect(
            self._path.as_uri() + "?mode=rw", uri=True,
            timeout=DEFAULT_BUSY_TIMEOUT_SECONDS,
        )
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _character_id(connection: sqlite3.Connection, account: str) -> int:
        if not isinstance(account, str):
            raise ValueError("account must be a string")
        row = connection.execute(
            "SELECT a.id, c.char_id FROM accounts AS a LEFT JOIN characters AS c "
            "ON c.account_id=a.id WHERE a.account=? COLLATE NOCASE", (account,),
        ).fetchone()
        if row is None:
            raise UnknownAccountError("account does not exist")
        if row[1] is None:
            raise CharacterNotFoundError("account has no saved character")
        return int(row[1])

    @staticmethod
    def _ensure_wallet(connection: sqlite3.Connection, char_id: int) -> WalletBalance:
        connection.execute(
            "INSERT INTO character_wallets(char_id, updated_at) VALUES (?, ?) "
            "ON CONFLICT(char_id) DO NOTHING", (char_id, _utc_now()),
        )
        row = connection.execute(
            "SELECT char_id, cash, bind, unbind FROM character_wallets WHERE char_id=?",
            (char_id,),
        ).fetchone()
        if any(type(value) is not int or not 0 <= value <= MAX_BALANCE for value in row[1:]):
            raise BalanceLimitError('stored wallet exceeds the client display limit')
        return WalletBalance(*row)

    def get_for_account(self, account: str) -> WalletBalance:
        with self._connection() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            char_id = self._character_id(connection, account)
            return self._ensure_wallet(connection, char_id)

    def apply_for_account(self, account: str, changes: Mapping[str, int], *,
                          operation_id: str, reason: str) -> WalletReceipt:
        """Atomically apply deltas; a failed operation changes no balances or ledger.

        All currencies are checked before the write. An identical retry returns
        the original balance snapshot, not the current balance after later ops.
        A reused ID with different changes/reason raises OperationConflictError.
        """
        with self._connection() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.apply_in_transaction(connection, account, changes,
                                             operation_id=operation_id, reason=reason)

    def apply_in_transaction(self, connection: sqlite3.Connection, account: str,
                             changes: Mapping[str, int], *, operation_id: str,
                             reason: str, expected_char_id: int | None = None) -> WalletReceipt:
        """Participate in an existing transaction with progression or inventory changes."""
        if not connection.in_transaction:
            raise ValueError("wallet operation requires an open transaction")
        char_id = self._character_id(connection, account)
        if expected_char_id is not None and char_id != expected_char_id:
            raise ValueError("account does not own this character")
        operation_id = _text(operation_id, "operation_id", ascii_only=True)
        reason = _text(reason, "reason")
        if not isinstance(changes, Mapping) or any(k not in CURRENCIES for k in changes):
            raise ValueError("changes must map cash, bind and/or unbind to integer deltas")
        deltas = tuple(changes.get(name, 0) for name in CURRENCIES)
        if any(type(n) is not int or not -MAX_BALANCE <= n <= MAX_BALANCE for n in deltas):
            raise ValueError("deltas must be integers within the supported balance range")
        if not any(deltas):
            raise ValueError("at least one delta must be nonzero")
        previous = connection.execute(
            "SELECT delta_cash, delta_bind, delta_unbind, reason, "
            "cash_after, bind_after, unbind_after FROM wallet_operations "
            "WHERE char_id=? AND operation_id=?", (char_id, operation_id),
        ).fetchone()
        if previous is not None:
            if previous[:4] != (*deltas, reason):
                raise OperationConflictError("operation_id has different committed arguments")
            return WalletReceipt(operation_id, WalletBalance(char_id, *previous[4:]), False)
        current = self._ensure_wallet(connection, char_id)
        values = tuple(n + d for n, d in zip(
            (current.cash, current.bind, current.unbind), deltas,
        ))
        if any(n < 0 for n in values):
            raise InsufficientBalanceError("currency balance is insufficient")
        if any(n > MAX_BALANCE for n in values):
            raise BalanceLimitError("currency balance would overflow")
        now = _utc_now()
        connection.execute(
            "UPDATE character_wallets SET cash=?, bind=?, unbind=?, updated_at=? "
            "WHERE char_id=?", (*values, now, char_id),
        )
        connection.execute(
            "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (char_id, operation_id, *deltas, reason, *values, now),
        )
        return WalletReceipt(operation_id, WalletBalance(char_id, *values), True)
