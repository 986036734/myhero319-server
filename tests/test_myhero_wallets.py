"""Real SQLite wallet transactions and competing reward/debit requests."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
import sqlite3
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore, UnknownAccountError, CharacterNotFoundError
from server.myhero_wallets import (
    MAX_BALANCE, BalanceLimitError, InsufficientBalanceError,
    OperationConflictError, WalletBalance, WalletSchemaMissingError, WalletStore,
)


class WalletTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(self.database)
        accounts.register('wallet_alice', 'WalletTest_A1')
        accounts.register('wallet_bob', 'WalletTest_B1')
        self.characters = CharacterStore(self.database)
        self.alice = self.characters.create_for_account('wallet_alice', 1)
        self.bob = self.characters.create_for_account('wallet_bob', 2)
        self.store = WalletStore(self.database)

    def change(self, values, op='reward:1', account='wallet_alice', reason='local test'):
        return self.store.apply_for_account(account, values, operation_id=op, reason=reason)

    def rows(self, sql, args=()):
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            return connection.execute(sql, args).fetchall()

    def test_zero_initial_balance_is_persistent_and_not_layout_samples(self):
        expected = WalletBalance(self.alice.char_id, 0, 0, 0)
        self.assertEqual(self.store.get_for_account('WALLET_ALICE'), expected)
        self.assertEqual(WalletStore(self.database).get_for_account('wallet_alice'), expected)
        self.assertEqual(self.rows('SELECT count(*) FROM character_wallets'), [(1,)])

    def test_signed_client_display_boundary_and_stored_high_bit_are_not_sent(self):
        self.assertEqual(MAX_BALANCE, 0x7fffffff)
        self.change({'cash': MAX_BALANCE})
        with self.assertRaises(BalanceLimitError):
            self.change({'cash': 1}, op='overflow:ui')
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute('UPDATE character_wallets SET cash=? WHERE char_id=?',
                       (0x80000000, self.alice.char_id))
        with self.assertRaises(BalanceLimitError):
            self.store.get_for_account('wallet_alice')

    def test_balances_are_independent_and_survive_role_rename(self):
        receipt = self.change({'cash': 12, 'bind': 34, 'unbind': 56})
        self.assertTrue(receipt.applied)
        self.characters.rename_for_account('wallet_alice', 'RenamedHero')
        self.assertEqual(self.store.get_for_account('wallet_alice'), receipt.balance)
        self.assertEqual(self.store.get_for_account('wallet_bob'),
                         WalletBalance(self.bob.char_id, 0, 0, 0))

    def test_identical_retry_returns_original_receipt_without_second_credit(self):
        first = self.change({'cash': 100})
        self.change({'cash': -20}, op='spend:1')
        retry = self.change({'cash': 100})
        self.assertFalse(retry.applied)
        self.assertEqual(retry.balance, first.balance)
        self.assertEqual(self.store.get_for_account('wallet_alice').cash, 80)
        self.assertEqual(self.rows('SELECT count(*) FROM wallet_operations'), [(2,)])

    def test_reused_id_with_different_amount_or_reason_is_rejected(self):
        self.change({'cash': 100})
        for changes, reason in [({'cash': 101}, 'local test'), ({'cash': 100}, 'different')]:
            with self.assertRaises(OperationConflictError):
                self.change(changes, reason=reason)
        self.assertEqual(self.store.get_for_account('wallet_alice').cash, 100)

    def test_operation_id_is_scoped_to_character(self):
        self.change({'cash': 3})
        other = self.change({'cash': 8}, account='wallet_bob')
        self.assertTrue(other.applied)
        self.assertEqual(self.store.get_for_account('wallet_alice').cash, 3)
        self.assertEqual(self.store.get_for_account('wallet_bob').cash, 8)

    def test_insufficient_debit_rolls_back_all_currencies_and_receipt(self):
        self.change({'cash': 10, 'bind': 2})
        with self.assertRaises(InsufficientBalanceError):
            self.change({'cash': -11, 'bind': 100}, op='purchase:1')
        self.assertEqual(self.store.get_for_account('wallet_alice'),
                         WalletBalance(self.alice.char_id, 10, 2, 0))
        self.assertEqual(self.rows('SELECT count(*) FROM wallet_operations'), [(1,)])
        self.assertTrue(self.change({'cash': -10, 'bind': 1}, op='purchase:1').applied)

    def test_overflow_is_atomic_and_exact_client_display_limit_is_allowed(self):
        self.change({'unbind': MAX_BALANCE})
        with self.assertRaises(BalanceLimitError):
            self.change({'cash': 50, 'unbind': 1}, op='overflow')
        self.assertEqual(self.store.get_for_account('wallet_alice'),
                         WalletBalance(self.alice.char_id, 0, 0, MAX_BALANCE))
        self.assertEqual(self.rows('SELECT count(*) FROM wallet_operations'), [(1,)])

    def test_failed_first_debit_does_not_leave_a_wallet_row(self):
        with self.assertRaises(InsufficientBalanceError):
            self.change({'cash': -1})
        self.assertEqual(self.rows('SELECT count(*) FROM character_wallets'), [(0,)])
        self.assertEqual(self.rows('SELECT count(*) FROM wallet_operations'), [(0,)])

    def test_invalid_inputs_do_not_write(self):
        for values in [{}, {'cash': 0}, {'cash': True}, {'cash': 1.0},
                       {'cash': '2'}, {'unknown': 5}, {'cash': MAX_BALANCE + 1},
                       {'cash': -MAX_BALANCE - 1}, [('cash', 1)]]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.change(values)
        for value in ['', ' padded', 'has\nnewline', 'a' * 129, None]:
            with self.subTest(text=value), self.assertRaises(ValueError):
                self.change({'cash': 1}, op=value)
            with self.subTest(reason=value), self.assertRaises(ValueError):
                self.change({'cash': 1}, reason=value)
        self.assertEqual(self.rows('SELECT count(*) FROM character_wallets'), [(0,)])

    def test_unknown_account_and_uncreated_character_cannot_gain_assets(self):
        with self.assertRaises(UnknownAccountError):
            self.change({'cash': 1}, account='absent')
        accounts = AccountStore(self.database)
        accounts.register('uncreated', 'WalletTest_C1')
        with self.assertRaises(CharacterNotFoundError):
            self.change({'cash': 1}, account='uncreated')
        with self.assertRaises(ValueError):
            self.store.get_for_account(None)
        self.assertEqual(self.rows('SELECT count(*) FROM character_wallets'), [(0,)])

    def test_concurrent_identical_rewards_credit_exactly_once(self):
        def reward(_):
            return self.change({'cash': 7})
        with ThreadPoolExecutor(max_workers=8) as pool:
            receipts = list(pool.map(reward, range(8)))
        self.assertEqual(sum(r.applied for r in receipts), 1)
        self.assertEqual({r.balance.cash for r in receipts}, {7})
        self.assertEqual(self.store.get_for_account('wallet_alice').cash, 7)

    def test_concurrent_spending_cannot_overdraw(self):
        self.change({'cash': 10})
        def spend(i):
            try:
                self.change({'cash': -3}, op=f'spend:{i}')
                return True
            except InsufficientBalanceError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(spend, range(8)))
        self.assertEqual(sum(results), 3)
        self.assertEqual(self.store.get_for_account('wallet_alice').cash, 1)

    def test_sql_fragments_remain_parameter_values(self):
        operation = "reward'; DROP TABLE accounts;--"
        self.change({'cash': 2}, op=operation, reason="'; DROP TABLE characters;--")
        self.assertEqual(self.rows('SELECT count(*) FROM accounts'), [(2,)])
        self.assertEqual(self.rows('SELECT count(*) FROM characters'), [(2,)])
        self.assertEqual(self.rows('SELECT operation_id FROM wallet_operations'), [(operation,)])

    def test_schema_rejects_negative_real_and_orphan_balances(self):
        self.store.get_for_account('wallet_alice')
        with contextlib.closing(sqlite3.connect(self.database)) as connection:
            connection.execute('PRAGMA foreign_keys=ON')
            # The existing database schema retains its wire-width u32 bound;
            # WalletStore additionally enforces the stricter signed UI cap.
            for invalid in (-1, 1.5, 0x100000000):
                with self.subTest(value=invalid), self.assertRaises(sqlite3.IntegrityError):
                    with connection:
                        connection.execute('UPDATE character_wallets SET cash=?', (invalid,))
            with self.assertRaises(sqlite3.IntegrityError), connection:
                connection.execute("INSERT INTO character_wallets(char_id,updated_at) VALUES (999,'now')")

    def test_missing_database_and_missing_schema_are_not_invented(self):
        missing = Path(self.temp.name) / 'absent.db'
        with self.assertRaises(WalletSchemaMissingError):
            WalletStore(missing)
        self.assertFalse(missing.exists())
        blank = Path(self.temp.name) / 'blank.db'
        blank.touch()
        with self.assertRaises(WalletSchemaMissingError):
            WalletStore(blank)
        self.assertEqual(blank.stat().st_size, 0)

    def test_database_removed_later_is_not_recreated(self):
        isolated = Path(self.temp.name) / 'removed.db'
        with contextlib.closing(sqlite3.connect(self.database)) as source:
            with contextlib.closing(sqlite3.connect(isolated)) as target:
                source.backup(target)
        store = WalletStore(isolated)
        isolated.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            store.get_for_account('wallet_alice')
        self.assertFalse(isolated.exists())

    def test_snapshots_are_immutable(self):
        balance = self.store.get_for_account('wallet_alice')
        with self.assertRaises(FrozenInstanceError):
            balance.cash = 999


if __name__ == '__main__':
    unittest.main()
