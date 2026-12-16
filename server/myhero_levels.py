"""Account-bound character levels for the local compatibility server.

Only trusted server/admin code may set a level. The wire's u16 limit is a
storage bound; the installed client's level table supplies the gameplay cap.
Importing this module never opens or changes a database.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

try:
    from server.myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from server.myhero_characters import UnknownAccountError, CharacterNotFoundError
except ModuleNotFoundError:
    from myhero_accounts import DEFAULT_BUSY_TIMEOUT_SECONDS, _checked_db_path
    from myhero_characters import UnknownAccountError, CharacterNotFoundError


def _level(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 0xffff:
        raise ValueError('level must be an integer in 1..65535')
    return value


@dataclass(frozen=True, slots=True)
class CharacterLevel:
    char_id: int
    level: int


class LevelStore:
    def __init__(self, db_path: str | Path):
        self.path = _checked_db_path(db_path).resolve()
        if not self.path.is_file():
            raise ValueError('an existing account/character database is required')
        with self._connection() as db:
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not {'accounts', 'characters'}.issubset(tables):
                raise ValueError('accounts and characters tables are required')
            db.execute('PRAGMA journal_mode=WAL')
            with db:
                db.execute('''CREATE TABLE IF NOT EXISTS character_levels (
                    char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                    level INTEGER NOT NULL
                        CHECK (typeof(level)='integer' AND level BETWEEN 1 AND 65535),
                    updated_at TEXT NOT NULL
                )''')
                db.execute('''CREATE TABLE IF NOT EXISTS character_exp (
                    char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                    exp INTEGER NOT NULL DEFAULT 0
                        CHECK (typeof(exp)='integer' AND exp >= 0),
                    updated_at TEXT NOT NULL
                )''')

    @contextlib.contextmanager
    def _connection(self):
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                             timeout=DEFAULT_BUSY_TIMEOUT_SECONDS)
        try:
            db.execute('PRAGMA foreign_keys=ON')
            yield db
        finally:
            db.close()

    @staticmethod
    def _character_id(db: sqlite3.Connection, account: str) -> int:
        if not isinstance(account, str):
            raise ValueError('account must be a string')
        row = db.execute(
            'SELECT a.id,c.char_id FROM accounts a LEFT JOIN characters c '
            'ON c.account_id=a.id WHERE a.account=? COLLATE NOCASE', (account,),
        ).fetchone()
        if row is None:
            raise UnknownAccountError('account does not exist')
        if row[1] is None:
            raise CharacterNotFoundError('account has no saved character')
        return row[1]

    def get_for_account(self, account: str) -> CharacterLevel:
        with self._connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            char_id = self._character_id(db, account)
            db.execute('INSERT INTO character_levels VALUES (?,1,?) '
                       'ON CONFLICT(char_id) DO NOTHING',
                       (char_id, datetime.now(timezone.utc).isoformat(timespec='seconds')))
            level, = db.execute('SELECT level FROM character_levels WHERE char_id=?',
                                (char_id,)).fetchone()
            return CharacterLevel(char_id, level)

    def set_for_account(self, account: str, level: int, *, max_level: int) -> CharacterLevel:
        """Set an admin-selected level within the caller's verified client cap."""
        _level(level)
        _level(max_level)
        if level > max_level:
            raise ValueError('level exceeds this client version\'s cap')
        with self._connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            char_id = self._character_id(db, account)
            db.execute('INSERT INTO character_levels VALUES (?,?,?) '
                       'ON CONFLICT(char_id) DO UPDATE SET level=excluded.level,'
                       'updated_at=excluded.updated_at',
                       (char_id, level, datetime.now(timezone.utc).isoformat(timespec='seconds')))
            return CharacterLevel(char_id, level)

    def get_exp_for_account(self, account: str) -> int:
        """Return persisted current-level EXP carry (shared across battle settlement & cake room)."""
        with self._connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            char_id = self._character_id(db, account)
            now_iso = datetime.now(timezone.utc).isoformat(timespec='seconds')
            db.execute('INSERT INTO character_exp(char_id,exp,updated_at) VALUES (?,0,?) '
                       'ON CONFLICT(char_id) DO NOTHING', (char_id, now_iso))
            row = db.execute('SELECT exp FROM character_exp WHERE char_id=?', (char_id,)).fetchone()
            return int(row[0]) if row else 0

    @staticmethod
    def calc_total_exp(level: int, cur_exp: int, level_table: dict[int, dict]) -> int:
        """Compute cumulative total EXP (`allexp` in UserDataManager.cpp:1785-1790):
        sum(expNeeded for lv in 1..level-1) + cur_exp.
        """
        prior = sum(
            int(row.get('expNeeded', 0))
            for lv, row in level_table.items()
            if 1 <= int(lv) < int(level)
        )
        return max(0, prior + max(0, int(cur_exp)))

    def add_exp_for_account(
        self,
        account: str,
        gain_exp: int,
        level_table: dict[int, dict],
        *,
        max_level: int = 199,
    ) -> tuple[int, int, int, int, int]:
        """Atomically add EXP into the unified SQLite ledger and apply any level-ups.

        Returns `(old_level, new_level, new_exp, next_level_need_exp, total_exp)`.
        """
        _level(max_level)
        gain = max(0, int(gain_exp))
        now_iso = datetime.now(timezone.utc).isoformat(timespec='seconds')
        with self._connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            char_id = self._character_id(db, account)
            db.execute('INSERT INTO character_levels VALUES (?,1,?) '
                       'ON CONFLICT(char_id) DO NOTHING', (char_id, now_iso))
            db.execute('INSERT INTO character_exp(char_id,exp,updated_at) VALUES (?,0,?) '
                       'ON CONFLICT(char_id) DO NOTHING', (char_id, now_iso))
            old_lv = int(db.execute('SELECT level FROM character_levels WHERE char_id=?', (char_id,)).fetchone()[0])
            cur_exp = int(db.execute('SELECT exp FROM character_exp WHERE char_id=?', (char_id,)).fetchone()[0])
            new_lv = max(1, min(max_level, old_lv))
            new_exp = cur_exp + gain
            while new_lv < max_level:
                need = int(level_table.get(new_lv, {}).get('expNeeded', 99999999))
                if need <= 0 or new_exp < need:
                    break
                new_exp -= need
                new_lv += 1
            if new_lv > old_lv:
                db.execute('UPDATE character_levels SET level=?, updated_at=? WHERE char_id=?',
                           (new_lv, now_iso, char_id))
            db.execute('UPDATE character_exp SET exp=?, updated_at=? WHERE char_id=?',
                       (new_exp, now_iso, char_id))
            next_need = int(level_table.get(new_lv, {}).get('expNeeded', 99999999))
            total_exp = self.calc_total_exp(new_lv, new_exp, level_table)
            return old_lv, new_lv, new_exp, next_need, total_exp
