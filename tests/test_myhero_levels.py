"""Real SQLite persistence and isolation of locally configured role levels."""
import contextlib
from pathlib import Path
import sqlite3
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore, UnknownAccountError, CharacterNotFoundError
from server.myhero_levels import CharacterLevel, LevelStore


class LevelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(self.database)
        for name in ('level_alice', 'level_bob', 'no_character'):
            accounts.register(name, 'LevelTest_12')
        self.characters = CharacterStore(self.database)
        self.alice = self.characters.create_for_account('level_alice', 1)
        self.bob = self.characters.create_for_account('level_bob', 2)
        self.store = LevelStore(self.database)

    def test_first_login_defaults_to_one_and_reopen_keeps_configured_level(self):
        self.assertEqual(self.store.get_for_account('level_alice'), CharacterLevel(self.alice.char_id, 1))
        configured = self.store.set_for_account('LEVEL_ALICE', 45, max_level=45)
        self.assertEqual(LevelStore(self.database).get_for_account('level_alice'), configured)
        self.assertEqual(self.store.get_for_account('level_bob').level, 1)

    def test_role_rename_keeps_level_and_repeated_set_does_not_add_levels(self):
        first = self.store.set_for_account('level_alice', 45, max_level=45)
        self.characters.rename_for_account('level_alice', 'NewName')
        self.assertEqual(self.store.set_for_account('level_alice', 45, max_level=45), first)
        self.assertEqual(self.store.get_for_account('level_alice'), first)

    def test_rejects_unsupported_or_malformed_levels_without_changing_save(self):
        self.store.set_for_account('level_alice', 3, max_level=45)
        for value in (0, -1, True, 2.0, '2', 65536, 46):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.store.set_for_account('level_alice', value, max_level=45)
        self.assertEqual(self.store.get_for_account('level_alice').level, 3)

    def test_unknown_account_or_missing_role_never_creates_one(self):
        for method in (self.store.get_for_account,
                       lambda account: self.store.set_for_account(account, 2, max_level=45)):
            with self.assertRaises(UnknownAccountError):
                method('unknown')
            with self.assertRaises(CharacterNotFoundError):
                method('no_character')
        self.assertIsNone(self.characters.get_for_account('no_character'))

    def test_missing_database_or_character_schema_is_not_silently_created(self):
        missing = Path(self.temp.name) / 'missing.sqlite3'
        with self.assertRaises(ValueError):
            LevelStore(missing)
        self.assertFalse(missing.exists())
        account_only = Path(self.temp.name) / 'account_only.sqlite3'
        AccountStore(account_only)
        with self.assertRaises(ValueError):
            LevelStore(account_only)
        with contextlib.closing(sqlite3.connect(account_only)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='character_levels'").fetchone()[0], 0)

    def test_deleted_database_is_not_recreated(self):
        self.database.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.store.get_for_account('level_alice')
        self.assertFalse(self.database.exists())
