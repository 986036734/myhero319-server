"""Tests for server.myhero_characters against real, temporary SQLite databases.

Every test builds a synthetic account database with ``AccountStore`` in a
temporary directory, so the character store is exercised against the real
``accounts`` schema instead of a stub.  Covered here: persistence across store
instances, per-account isolation and case-insensitive account lookup, rejection of
unknown accounts, GBK byte boundaries and illegal characters, default names and
suffixes, duplicate and concurrent creation, rename conflicts that must not lose
the old value, unknown/missing character renames, SQL strings stored as plain
data, the on-disk schema, and connection cleanup.
"""

from __future__ import annotations

import dataclasses
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from server.myhero_accounts import AccountStore
from server.myhero_characters import (
    AccountsTableMissingError,
    CharacterNameTakenError,
    CharacterNotFoundError,
    CharacterProfile,
    CharacterStore,
    UnknownAccountError,
)


class CharacterStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="myhero_characters_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "accounts.db"
        self.accounts = AccountStore(self.db_path)
        self.account_id = self.accounts.register("Hero_One", "synthetic-pass-1")
        self.other_account_id = self.accounts.register("Hero_Two", "synthetic-pass-2")
        self.store = CharacterStore(self.db_path)

    def _query(self, sql: str, parameters: tuple = ()) -> list[tuple]:
        connection = sqlite3.connect(self.db_path)
        try:
            return connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()

    def _read_from(self, path: Path, sql: str) -> list[tuple]:
        connection = sqlite3.connect(path)
        try:
            return connection.execute(sql).fetchall()
        finally:
            connection.close()

    def _character_rows(self) -> list[tuple]:
        return self._query(
            "SELECT char_id, account_id, char_name, sex FROM characters ORDER BY char_id"
        )

    def _register(self, account: str) -> int:
        return self.accounts.register(account, f"pass-{account}")

    def test_create_stores_and_returns_the_profile(self) -> None:
        profile = self.store.create_for_account("Hero_One", 1, "Sword_Lord")
        self.assertIsInstance(profile, CharacterProfile)
        self.assertEqual(profile.account_id, self.account_id)
        self.assertEqual(profile.char_name, "Sword_Lord")
        self.assertEqual(profile.sex, 1)
        self.assertGreaterEqual(profile.char_id, 1)
        self.assertLessEqual(profile.char_id, 0xFFFFFFFF)
        self.assertEqual(
            self._character_rows(),
            [(profile.char_id, self.account_id, "Sword_Lord", 1)],
        )

    def test_character_survives_reopen_and_new_store_instances(self) -> None:
        created = self.store.create_for_account("Hero_One", 2, "女侠")
        reopened = CharacterStore(self.db_path)
        another = CharacterStore(self.accounts.path)
        for store in (reopened, another, self.store):
            with self.subTest(store=id(store)):
                self.assertEqual(store.get_for_account("Hero_One"), created)
                self.assertEqual(store.get_for_account("hero_one"), created)
        self.assertEqual(
            self._character_rows(), [(created.char_id, self.account_id, "女侠", 2)]
        )

    def test_accounts_are_isolated_and_lookups_fold_ascii_case(self) -> None:
        first = self.store.create_for_account("Hero_One", 1, "Alpha")
        self.assertIsNone(self.store.get_for_account("Hero_Two"))
        second = self.store.create_for_account("Hero_Two", 2, "Beta")
        self.assertNotEqual(first.char_id, second.char_id)
        self.assertEqual(self.store.get_for_account("Hero_One"), first)
        self.assertEqual(self.store.get_for_account("Hero_Two"), second)
        for spelling in ("Hero_One", "hero_one", "HERO_ONE", "hErO_oNe"):
            with self.subTest(spelling=spelling):
                self.assertEqual(self.store.get_for_account(spelling), first)
        self.assertEqual(len(self._character_rows()), 2)

    def test_get_returns_none_for_unknown_or_malformed_accounts(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        for account in (
            "Missing_One",
            "",
            "has space",
            "中文账号",
            "HERO_ONE\n",
            None,
            12345,
            b"Hero_One",
        ):
            with self.subTest(account=account):
                self.assertIsNone(self.store.get_for_account(account))  # type: ignore[arg-type]

    def test_create_rejects_unknown_account_without_creating_it(self) -> None:
        with self.assertRaises(UnknownAccountError):
            self.store.create_for_account("Ghost_User", 1, "Ghost")
        with self.assertRaises(UnknownAccountError):
            self.store.create_for_account("Ghost_User", 1)
        self.assertEqual(self._query("SELECT COUNT(*) FROM accounts"), [(2,)])
        self.assertEqual(self._character_rows(), [])

    def test_create_without_a_name_uses_the_account_bound_default(self) -> None:
        profile = self.store.create_for_account("Hero_Two", 2)
        self.assertEqual(profile.char_name, f"Hero_{self.other_account_id}")
        self.assertEqual(profile.sex, 2)
        self.assertLessEqual(len(profile.char_name.encode("gbk")), 24)

    def test_default_name_taken_by_another_character_gets_a_suffix(self) -> None:
        # ``Hero_Two``'s would-be default is pre-claimed by the other account.
        occupied = f"Hero_{self.other_account_id}"
        self.store.create_for_account("Hero_One", 1, occupied)
        defaulted = self.store.create_for_account("Hero_Two", 2)
        self.assertNotEqual(defaulted.char_name, occupied)
        self.assertTrue(defaulted.char_name.startswith(occupied + "_"))
        self.assertLessEqual(len(defaulted.char_name.encode("gbk")), 24)
        self.assertEqual(self.store.get_for_account("Hero_One").char_name, occupied)
        self.assertEqual(len(self._character_rows()), 2)

    def test_repeated_create_is_idempotent_and_never_edits_the_character(self) -> None:
        created = self.store.create_for_account("Hero_One", 1, "Keeper")
        before = self._character_rows()
        for sex, name in ((2, "Keeper"), (2, "Other"), (1, None), (2, "keeper")):
            with self.subTest(sex=sex, name=name):
                self.assertEqual(self.store.create_for_account("Hero_One", sex, name), created)
        self.assertEqual(self._character_rows(), before)

    def test_create_rejects_a_name_held_by_another_account(self) -> None:
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        for duplicate in ("Alpha", "alpha", "ALPHA"):
            with self.subTest(duplicate=duplicate):
                with self.assertRaises(CharacterNameTakenError):
                    self.store.create_for_account("Hero_Two", 2, duplicate)
        self.assertEqual(self._character_rows(), [(created.char_id, self.account_id, "Alpha", 1)])

    def test_name_byte_boundaries_are_enforced(self) -> None:
        accepted = ("A", "a" * 24, "侠" * 12, "Hero_0123456789")
        self.assertEqual([len(name.encode("gbk")) for name in accepted], [1, 24, 24, 15])
        for index, name in enumerate(accepted):
            with self.subTest(name=name):
                account = f"Bound_{index}"
                self._register(account)
                self.assertEqual(self.store.create_for_account(account, 1, name).char_name, name)
        self.assertEqual(len(self._character_rows()), len(accepted))

        too_long = ("b" * 25, "侠" * 13, "Hero_" + "0" * 20)
        for index, name in enumerate(too_long):
            with self.subTest(name=name):
                self.assertGreater(len(name.encode("gbk")), 24)
                with self.assertRaises(ValueError):
                    self.store.create_for_account(f"Bound_{index}", 2, name)
                with self.assertRaises(ValueError):
                    self.store.rename_for_account(f"Bound_{index}", name)
        self.assertEqual(len(self._character_rows()), len(accepted))

    def test_invalid_names_are_rejected(self) -> None:
        invalid = (
            "",
            " ",
            "\u3000",
            " padded",
            "padded ",
            "padded\u3000",
            "nul\x00name",
            "ctrl\x01name",
            "tab\tname",
            "line\nbreak",
            "del\x7fname",
            "emoji😀",
            "clef\U0001f3bc",
            12345,
            b"bytes_name",
            ["list"],
        )
        for name in invalid:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.store.create_for_account("Hero_One", 1, name)  # type: ignore[arg-type]
        self.assertEqual(self._character_rows(), [])

    def test_sex_must_be_the_integer_one_or_two(self) -> None:
        for sex in (0, 3, -1, 4, True, False, "1", 1.0, None):
            with self.subTest(sex=sex):
                with self.assertRaises(ValueError):
                    self.store.create_for_account("Hero_One", sex)  # type: ignore[arg-type]
        self.assertEqual(self._character_rows(), [])
        self.assertEqual(self.store.create_for_account("Hero_One", 1).sex, 1)
        self.assertEqual(self.store.create_for_account("Hero_Two", 2).sex, 2)

    def test_rename_updates_only_the_owning_accounts_character(self) -> None:
        first = self.store.create_for_account("Hero_One", 1, "Alpha")
        second = self.store.create_for_account("Hero_Two", 2, "Beta")
        renamed = self.store.rename_for_account("hero_one", "Gamma")
        self.assertEqual(renamed.char_id, first.char_id)
        self.assertEqual(renamed.account_id, first.account_id)
        self.assertEqual(renamed.sex, 1)
        self.assertEqual(renamed.char_name, "Gamma")
        self.assertEqual(self.store.get_for_account("Hero_Two"), second)
        self.assertEqual(
            self._character_rows(),
            [
                (first.char_id, self.account_id, "Gamma", 1),
                (second.char_id, self.other_account_id, "Beta", 2),
            ],
        )

    def test_rename_to_the_same_name_is_idempotent(self) -> None:
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        for name in ("Alpha", "ALPHA", "alpha"):
            with self.subTest(name=name):
                renamed = self.store.rename_for_account("Hero_One", name)
                self.assertEqual(renamed.char_id, created.char_id)
                self.assertEqual(renamed.char_name, name)
        self.assertEqual(self._character_rows()[0][2], "alpha")

    def test_rename_conflict_raises_and_keeps_the_old_name(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        self.store.create_for_account("Hero_Two", 2, "Beta")
        before = self._character_rows()
        for conflict in ("Beta", "beta", "BETA"):
            with self.subTest(conflict=conflict):
                with self.assertRaises(CharacterNameTakenError):
                    self.store.rename_for_account("Hero_One", conflict)
                self.assertEqual(self._character_rows(), before)
        self.assertEqual(self.store.get_for_account("Hero_One").char_name, "Alpha")
        self.assertEqual(self.store.get_for_account("Hero_Two").char_name, "Beta")

    def test_rename_requires_an_existing_character_and_account(self) -> None:
        with self.assertRaises(CharacterNotFoundError):
            self.store.rename_for_account("Hero_One", "Alpha")
        self.assertEqual(self._character_rows(), [])
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        with self.assertRaises(CharacterNotFoundError):
            self.store.rename_for_account("Hero_Two", "Beta")
        with self.assertRaises(UnknownAccountError):
            self.store.rename_for_account("Ghost_User", "Beta")
        self.assertEqual(self.store.get_for_account("Hero_One"), created)

    def test_invalid_rename_name_leaves_the_row_untouched(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        before = self._character_rows()
        for name in ("", " padded", "\x00boom", "b" * 40, None, 7):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.store.rename_for_account("Hero_One", name)  # type: ignore[arg-type]
        self.assertEqual(self._character_rows(), before)
        with self.assertRaises(UnknownAccountError):
            self.store.rename_for_account("Ghost_User", "Beta")

    def test_sql_strings_are_stored_only_as_data(self) -> None:
        payloads = ("x' OR 1=1 --", "Robert');--", 'q" OR "1"="1')
        for index, payload in enumerate(payloads):
            with self.subTest(payload=payload):
                account = f"Sql_{index}"
                self._register(account)
                created = self.store.create_for_account(account, 1, payload)
                self.assertEqual(created.char_name, payload)
                self.assertEqual(self.store.get_for_account(account).char_name, payload)
        self.assertEqual([row[2] for row in self._character_rows()], list(payloads))
        self.assertEqual(self._query("SELECT COUNT(*) FROM accounts"), [(2 + len(payloads),)])

    def test_injection_style_account_names_are_not_matched(self) -> None:
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        for account in ("x' OR '1'='1", "Hero_One' --", "%", "Hero_One_"):
            with self.subTest(account=account):
                self.assertIsNone(self.store.get_for_account(account))
                with self.assertRaises(UnknownAccountError):
                    self.store.create_for_account(account, 1, "New")
                with self.assertRaises(UnknownAccountError):
                    self.store.rename_for_account(account, "Other")
        self.assertEqual(self._character_rows(), [(created.char_id, self.account_id, "Alpha", 1)])

    def test_schema_adds_only_the_characters_table(self) -> None:
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        tables = {
            name
            for (name,) in self._query(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
                " AND name NOT LIKE 'sqlite_%'"
            )
        }
        self.assertEqual(tables, {"accounts", "characters"})
        self.assertEqual(
            self._query(
                "SELECT char_id, account_id, char_name, sex FROM characters WHERE account_id = ?",
                (self.account_id,),
            ),
            [(created.char_id, self.account_id, "Alpha", 1)],
        )
        self.assertEqual(
            self._query("SELECT account FROM accounts WHERE id = ?", (self.account_id,)),
            [("hero_one",)],
        )

    def test_schema_uses_wal_and_enforces_uniqueness_on_disk(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        self.assertEqual(self._query("PRAGMA journal_mode"), [("wal",)])
        foreign_keys = [
            (row[2], row[3], row[4])
            for row in self._query("PRAGMA foreign_key_list(characters)")
        ]
        self.assertEqual(foreign_keys, [("accounts", "account_id", "id")])
        unique_columns = sorted(
            tuple(info[2] for info in self._query(f"PRAGMA index_info('{name}')"))
            for name, unique in (
                (row[1], row[2]) for row in self._query("PRAGMA index_list(characters)")
            )
            if unique
        )
        self.assertEqual(unique_columns, [("account_id",), ("char_name",)])

    def test_character_table_enforces_ownership_names_ids_and_sex(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        insert = (
            "INSERT INTO characters (char_id, account_id, char_name, sex, created_at)"
            " VALUES (?, ?, ?, ?, ?)"
        )
        timestamp = "2024-01-01T00:00:00+00:00"
        rejected = (
            (99, 999_999, "Orphan", 1, timestamp),
            (100, self.other_account_id, "alpha", 1, timestamp),
            (101, self.other_account_id, "Beta", 3, timestamp),
            (0, self.other_account_id, "Gamma", 1, timestamp),
            (102, self.account_id, "Delta", 1, timestamp),
            (0x1_0000_0000, self.other_account_id, "Omega", 1, timestamp),
        )
        connection = sqlite3.connect(self.db_path)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            for parameters in rejected:
                with self.subTest(parameters=parameters):
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(insert, parameters)
            connection.rollback()
        finally:
            connection.close()
        self.assertEqual(len(self._character_rows()), 1)

    def test_character_operations_leave_accounts_untouched(self) -> None:
        accounts_schema = self._query("SELECT sql FROM sqlite_master WHERE name = 'accounts'")
        accounts_rows = self._query(
            "SELECT id, account, salt, verifier, iterations, created_at FROM accounts ORDER BY id"
        )
        created = self.store.create_for_account("Hero_One", 1, "Alpha")
        self.store.rename_for_account("Hero_One", "Gamma")
        self.store.create_for_account("Hero_Two", 2)
        self.assertEqual(
            self._query("SELECT sql FROM sqlite_master WHERE name = 'accounts'"),
            accounts_schema,
        )
        self.assertEqual(
            self._query(
                "SELECT id, account, salt, verifier, iterations, created_at"
                " FROM accounts ORDER BY id"
            ),
            accounts_rows,
        )
        self.assertEqual(self.store.get_for_account("Hero_One").char_id, created.char_id)

    def test_unknown_paths_and_missing_accounts_tables_are_rejected(self) -> None:
        missing = Path(self._tmp.name) / "absent.db"
        with self.assertRaises(AccountsTableMissingError):
            CharacterStore(missing)
        self.assertFalse(missing.exists())

        empty_db = Path(self._tmp.name) / "empty.db"
        sqlite3.connect(empty_db).close()
        with self.assertRaises(AccountsTableMissingError):
            CharacterStore(empty_db)
        self.assertEqual(self._read_from(empty_db, "SELECT name FROM sqlite_master"), [])

        for bad_path in (":memory:", "file::memory:?cache=shared", "", "."):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(ValueError):
                    CharacterStore(bad_path)

    def test_profile_is_immutable(self) -> None:
        profile = self.store.create_for_account("Hero_One", 1, "Alpha")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            profile.char_name = "Hacked"  # type: ignore[misc]
        twin = CharacterProfile(profile.char_id, self.account_id, "Alpha", 1)
        self.assertEqual(profile, twin)
        self.assertEqual(hash(profile), hash(twin))

    def test_concurrent_create_makes_exactly_one_character(self) -> None:
        thread_count = 6
        barrier = threading.Barrier(thread_count)
        lock = threading.Lock()
        profiles: list[CharacterProfile] = []
        errors: list[BaseException] = []

        def attempt(index: int) -> None:
            barrier.wait(timeout=30)
            try:
                profile = self.store.create_for_account("Hero_One", (index % 2) + 1)
            except BaseException as error:  # noqa: BLE001 - asserted below
                with lock:
                    errors.append(error)
                return
            with lock:
                profiles.append(profile)

        threads = [
            threading.Thread(target=attempt, args=(index,)) for index in range(thread_count)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(profiles), thread_count)
        self.assertEqual(len({profile.char_id for profile in profiles}), 1)
        self.assertEqual(len({profile.char_name for profile in profiles}), 1)
        self.assertEqual(len({profile.sex for profile in profiles}), 1)
        self.assertEqual(len(self._character_rows()), 1)

    def test_concurrent_create_for_one_name_lets_exactly_one_account_win(self) -> None:
        accounts = [f"Race_{index}" for index in range(4)]
        for index, account in enumerate(accounts):
            self.accounts.register(account, f"race-pass-{index}")
        barrier = threading.Barrier(len(accounts))
        lock = threading.Lock()
        winners: list[CharacterProfile] = []
        errors: list[BaseException] = []

        def attempt(account: str) -> None:
            barrier.wait(timeout=30)
            try:
                profile = self.store.create_for_account(account, 1, "Contested")
            except BaseException as error:  # noqa: BLE001 - asserted below
                with lock:
                    errors.append(error)
                return
            with lock:
                winners.append(profile)

        threads = [threading.Thread(target=attempt, args=(account,)) for account in accounts]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(errors), len(accounts) - 1)
        for error in errors:
            self.assertIsInstance(error, CharacterNameTakenError, msg=repr(error))
        self.assertEqual(
            self._character_rows(),
            [(winners[0].char_id, winners[0].account_id, "Contested", 1)],
        )

    def test_concurrent_rename_lets_one_name_win_without_losing_rows(self) -> None:
        self.store.create_for_account("Hero_One", 1, "Alpha")
        self.store.create_for_account("Hero_Two", 2, "Beta")
        barrier = threading.Barrier(2)
        lock = threading.Lock()
        results: list[CharacterProfile] = []
        errors: list[BaseException] = []

        def attempt(account: str, name: str) -> None:
            barrier.wait(timeout=30)
            try:
                result = self.store.rename_for_account(account, name)
            except BaseException as error:  # noqa: BLE001 - asserted below
                with lock:
                    errors.append(error)
                return
            with lock:
                results.append(result)

        threads = [
            threading.Thread(target=attempt, args=("Hero_One", "Shared")),
            threading.Thread(target=attempt, args=("Hero_Two", "shared")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(results), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], CharacterNameTakenError, msg=repr(errors[0]))
        stored = {row[1]: row[2] for row in self._character_rows()}
        winner = results[0]
        loser_id = (
            self.other_account_id if winner.account_id == self.account_id else self.account_id
        )
        loser_name = "Beta" if loser_id == self.other_account_id else "Alpha"
        self.assertEqual(stored[winner.account_id], winner.char_name)
        self.assertEqual(stored[loser_id], loser_name)

    def test_each_operation_closes_its_connection(self) -> None:
        opened: list[sqlite3.Connection] = []
        closed: list[sqlite3.Connection] = []
        real_connect = sqlite3.connect

        class _TrackedConnection(sqlite3.Connection):
            def close(self) -> None:
                closed.append(self)
                super().close()

        def tracking_connect(*args, **kwargs):
            kwargs.setdefault("factory", _TrackedConnection)
            connection = real_connect(*args, **kwargs)
            opened.append(connection)
            return connection

        with mock.patch.object(sqlite3, "connect", tracking_connect):
            store = CharacterStore(self.db_path)
            store.create_for_account("Hero_One", 1, "Alpha")
            store.get_for_account("Hero_One")
            store.rename_for_account("Hero_One", "Beta")
            store.create_for_account("Hero_Two", 2)
            store.get_for_account("Hero_Two")
        self.assertGreaterEqual(len(opened), 6)
        self.assertEqual(len(closed), len(opened))
        for connection in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")
        self.assertEqual(self.store.get_for_account("Hero_One").char_name, "Beta")


if __name__ == "__main__":
    unittest.main()
