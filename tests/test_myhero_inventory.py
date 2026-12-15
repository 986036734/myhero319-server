"""Real SQLite checkout persistence, all-or-nothing carts and competing buyers."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore, UnknownAccountError, CharacterNotFoundError
from server.myhero_inventory import CartLine, InventoryFullError, InventoryStore, ShopOffer
from server.myhero_wallets import InsufficientBalanceError, OperationConflictError


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(self.database)
        for account in ('shop_alice', 'shop_bob', 'empty_role'):
            accounts.register(account, 'ShopTest_123')
        characters = CharacterStore(self.database)
        self.alice = characters.create_for_account('shop_alice', 1)
        self.bob = characters.create_for_account('shop_bob', 2)
        self.store = InventoryStore(self.database)
        for account in ('shop_alice', 'shop_bob'):
            self.store.wallets.apply_for_account(account, {'cash': 100, 'bind': 20, 'unbind': 50},
                operation_id='setup', reason='synthetic test balances')
        self.offer = ShopOffer(1, 1001, 'cash', 10)

    def buy(self, lines=None, *, account='shop_alice', op='buy:1', capacity=15):
        return self.store.checkout(account, lines or (CartLine(self.offer),),
                                   operation_id=op, capacity=capacity, now=1800000000)

    def rows(self, sql, params=()):
        with contextlib.closing(sqlite3.connect(self.database)) as db:
            return db.execute(sql, params).fetchall()

    def test_checkout_persists_matching_debit_and_item_without_equipping_it(self):
        receipt = self.buy()
        self.assertTrue(receipt.applied)
        self.assertEqual(receipt.balance.cash, 90)
        item, = receipt.items
        self.assertEqual((item.char_id, item.bag_id, item.slot, item.item_id, item.quantity),
                         (self.alice.char_id, 1, 0, 1001, 1))
        reopened = InventoryStore(self.database)
        self.assertEqual(reopened.list_for_account('SHOP_ALICE'), receipt.items)
        self.assertEqual(reopened.wallets.get_for_account('shop_alice'), receipt.balance)
        self.assertEqual(reopened.list_for_account('shop_bob'), ())

    def test_identical_retry_is_not_a_second_purchase_and_returns_original_receipt(self):
        first = self.buy((CartLine(self.offer, 2),))
        self.buy(op='buy:2')
        retry = self.buy((CartLine(self.offer, 2),), capacity=1)
        self.assertFalse(retry.applied)
        self.assertEqual((retry.items, retry.balance), (first.items, first.balance))
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 70)
        self.assertEqual(len(self.store.list_for_account('shop_alice')), 3)

    def test_same_id_with_different_price_or_product_is_not_reused(self):
        self.buy()
        for offer in (replace(self.offer, unit_price=11), replace(self.offer, item_id=1002)):
            with self.assertRaises(OperationConflictError):
                self.buy((CartLine(offer),))
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 90)

    def test_mixed_currency_cart_and_stack_split_commit_as_one_order(self):
        blue = ShopOffer(2, 2002, 'bind', 3, grant_quantity=3, max_stack=5, bound=True, duration_seconds=60)
        receipt = self.buy((CartLine(self.offer, 2), CartLine(blue, 2)))
        self.assertEqual((receipt.balance.cash, receipt.balance.bind, receipt.balance.unbind), (80, 14, 50))
        self.assertEqual([item.quantity for item in receipt.items], [1, 1, 5, 1])
        self.assertEqual([item.slot for item in receipt.items], [0, 1, 2, 3])
        self.assertTrue(receipt.items[-1].bound)
        self.assertEqual(receipt.items[-1].expires_at, 1800000060)

    def test_insufficient_one_currency_rolls_back_entire_cart(self):
        costly = ShopOffer(2, 2002, 'unbind', 51)
        with self.assertRaises(InsufficientBalanceError):
            self.buy((CartLine(self.offer), CartLine(costly)))
        wallet = self.store.wallets.get_for_account('shop_alice')
        self.assertEqual((wallet.cash, wallet.unbind), (100, 50))
        self.assertEqual(self.store.list_for_account('shop_alice'), ())
        self.assertEqual(self.rows('SELECT count(*) FROM shop_orders'), [(0,)])

    def test_full_bag_does_not_charge_or_partially_deliver(self):
        self.buy(capacity=1)
        with self.assertRaises(InventoryFullError):
            self.buy(op='buy:2', capacity=1)
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 90)
        self.assertEqual(len(self.store.list_for_account('shop_alice')), 1)

    def test_inventory_write_failure_rolls_back_debit_and_journal(self):
        with contextlib.closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TRIGGER fail_item BEFORE INSERT ON character_inventory "
                       "BEGIN SELECT RAISE(ABORT,'test delivery failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.buy()
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 100)
        self.assertEqual(self.rows("SELECT count(*) FROM wallet_operations WHERE operation_id LIKE 'shop:%'"), [(0,)])
        self.assertEqual(self.store.list_for_account('shop_alice'), ())

    def test_unserializable_client_grant_does_not_commit_purchase(self):
        observed = []
        def prepare(receipt):
            observed.append(receipt.items[0].instance_id)
            raise ValueError('unsupported client item-entry encoding')
        with self.assertRaises(ValueError):
            self.store.checkout('shop_alice', (CartLine(self.offer),),
                operation_id='unserializable', capacity=15, prepare_delivery=prepare)
        self.assertEqual(len(observed), 1)
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 100)
        self.assertEqual(self.store.list_for_account('shop_alice'), ())
        self.assertEqual(self.rows('SELECT count(*) FROM shop_orders'), [(0,)])
        self.assertEqual(self.rows("SELECT count(*) FROM wallet_operations WHERE operation_id LIKE 'shop:%'"), [(0,)])

    def test_competing_identical_operation_debits_once(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            receipts = list(pool.map(lambda _: self.buy(), range(6)))
        self.assertEqual(sum(receipt.applied for receipt in receipts), 1)
        self.assertEqual(len({receipt.items[0].instance_id for receipt in receipts}), 1)
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 90)

    def test_competing_buyers_cannot_overdraw_or_share_slots(self):
        offer = replace(self.offer, unit_price=60)
        def attempt(index):
            try:
                return self.buy((CartLine(offer),), op=f'race:{index}').applied
            except InsufficientBalanceError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt, range(4))), 1)
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 40)
        self.assertEqual(len(self.store.list_for_account('shop_alice')), 1)

    def test_operation_ids_are_scoped_to_character(self):
        first = self.buy()
        second = self.buy(account='shop_bob')
        self.assertNotEqual(first.items[0].instance_id, second.items[0].instance_id)
        self.assertEqual(second.items[0].char_id, self.bob.char_id)

    def test_invalid_account_or_missing_character_cannot_create_inventory(self):
        with self.assertRaises(UnknownAccountError):
            self.buy(account='missing')
        with self.assertRaises(CharacterNotFoundError):
            self.buy(account='empty_role')
        self.assertEqual(self.rows('SELECT count(*) FROM character_inventory'), [(0,)])

    def test_selected_character_mismatch_is_rejected_inside_purchase_transaction(self):
        with self.assertRaises(ValueError):
            self.store.checkout('shop_alice', (CartLine(self.offer),),
                operation_id='wrong:character', capacity=15, expected_char_id=self.bob.char_id)
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 100)
        self.assertEqual(self.store.list_for_account('shop_alice'), ())

    def test_invalid_lines_counts_capacity_and_expiry_are_rejected(self):
        for count in (0, -1, True, 1.5, 65536):
            with self.subTest(count=count), self.assertRaises(ValueError):
                CartLine(self.offer, count)
        for capacity in (0, True, 1.5, 65537):
            with self.subTest(capacity=capacity), self.assertRaises(ValueError):
                self.buy(capacity=capacity)
        expiring = replace(self.offer, duration_seconds=0xffffffff)
        with self.assertRaises(ValueError):
            self.buy((CartLine(expiring),))
        self.assertEqual(self.store.wallets.get_for_account('shop_alice').cash, 100)
