"""Recorded native cart requests -> shipped prices -> one atomic local checkout."""
import json
from pathlib import Path
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_inventory import InventoryStore
from server.myhero_shop_catalog import ShopCatalog, UnsupportedShopItemError
from server.myhero_shop_codec import ShopCodecError

CATALOG = Path('artifacts/runtime/myhero_shop_catalog.v1.json')
SINGLE = bytes.fromhex('061b0101000201030100803a090002')
CART = bytes.fromhex('061b0104000001010100803a0900020002010100803a0900020004010100803a0900020003010100803a090002')
LIMITS = {18006: 1, 10054: 1, 10053: 1, 10055: 1, 10056: 1}


class ShopCatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = ShopCatalog.from_file(CATALOG, stack_limits=LIMITS)

    def test_real_single_capture_uses_authoritative_item_price_binding_and_duration(self):
        line, = self.catalog.plan(SINGLE).lines
        self.assertEqual((line.offer.item_id, line.offer.unit_price, line.offer.currency,
                          line.offer.duration_seconds, line.offer.bound, line.count),
                         (18006, 300, 'unbind', 604800, True, 1))
        self.assertEqual(line.offer.offer_id, 0x01020103)

    def test_mixed_page_cart_preserves_order_and_resolves_shop_one(self):
        plan = self.catalog.plan(CART)
        self.assertEqual([line.offer.item_id for line in plan.lines], [10054, 10053, 10055, 10056])
        self.assertEqual(sum(line.count * line.offer.unit_price for line in plan.lines), 1900)
        self.assertTrue(all(line.offer.offer_id >> 24 == 1 for line in plan.lines))
        self.assertEqual(self.catalog.plan(bytes.fromhex('061b010000')).lines, ())

    def test_not_yet_supported_items_are_rejected_before_any_checkout(self):
        disabled = ShopCatalog.from_file(CATALOG, stack_limits={})
        with self.assertRaises(UnsupportedShopItemError):
            disabled.plan(SINGLE)

    def test_client_cannot_choose_an_unlisted_duration_or_currency(self):
        wrong_currency = bytearray(SINGLE)
        wrong_currency[-1] = 3
        wrong_duration = bytearray(SINGLE)
        wrong_duration[10:14] = b'\x00' * 4
        for payload in (bytes(wrong_currency), bytes(wrong_duration), SINGLE[:-1]):
            with self.subTest(payload=payload.hex()), self.assertRaises(ShopCodecError):
                self.catalog.plan(payload)

    def test_catalog_rejects_lossy_numeric_coercion(self):
        data = json.loads(CATALOG.read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'catalog.json'
            for value in (True, '1', 1.5):
                data['rows'][0]['ID'] = value
                path.write_text(json.dumps(data), encoding='utf-8')
                with self.assertRaises(ValueError):
                    ShopCatalog.from_file(path, stack_limits=LIMITS)

    def test_real_cart_checkout_reopen_and_retry_keep_wallet_and_items_consistent(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / 'game.sqlite3'
            AccountStore(database).register('catalog_buyer', 'CatalogTest_12')
            CharacterStore(database).create_for_account('catalog_buyer', 1)
            store = InventoryStore(database)
            store.wallets.apply_for_account('catalog_buyer', {'cash': 17, 'unbind': 100000},
                operation_id='initial', reason='synthetic integration balance')
            plan = self.catalog.plan(CART)
            receipt = store.checkout('catalog_buyer', plan.lines,
                                    operation_id='cart:one', capacity=15, now=1800000000)
            self.assertEqual((receipt.balance.cash, receipt.balance.unbind), (17, 98100))
            self.assertEqual([item.item_id for item in receipt.items], [10054, 10053, 10055, 10056])
            self.assertTrue(all(item.bound and item.expires_at == 1800604800 for item in receipt.items))
            reopened = InventoryStore(database)
            self.assertEqual(reopened.list_for_account('catalog_buyer'), receipt.items)
            retry = reopened.checkout('catalog_buyer', plan.lines,
                                      operation_id='cart:one', capacity=15, now=1800000100)
            self.assertFalse(retry.applied)
            self.assertEqual(retry.items, receipt.items)
            self.assertEqual(reopened.wallets.get_for_account('catalog_buyer').unbind, 98100)
