"""Native cart -> authenticated TCP gateway -> persistent items and wallet wire."""
import asyncio
import logging
from pathlib import Path
import struct
import tempfile
import time
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_inventory_codec import decode_all_items_snapshot
from server.myhero_money_codec import decode_money_snapshot
from server.myhero_postauth_codec import CharListRequest, SelectCharRequest
from tests.test_myhero_gateway import make_login_payload, make_gateway_auth_payload
from tests.test_myhero_shop_catalog import SINGLE, CART

CATALOG = Path('artifacts/runtime/myhero_shop_catalog.v2.json')


class ShopGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(self.database)
        characters = CharacterStore(self.database)
        self.roles = {}
        for account in ('buyer_alice', 'buyer_bob'):
            await asyncio.to_thread(accounts.register, account, 'CheckoutTest_12')
            self.roles[account] = characters.create_for_account(account, 1)
        self.clients = []
        await self.start_gateway()
        self.gateway.wallet_store.apply_for_account('buyer_alice', {'cash': 17, 'unbind': 100000},
            operation_id='test:initial', reason='synthetic checkout balance')

    async def start_gateway(self):
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            postauth_landing='square', persistent_player_data=True, shop_catalog=CATALOG,
        ), logging.getLogger(f'myhero_shop_flow.{id(self)}'))
        await self.gateway.start()

    async def close_clients(self):
        for _, writer in self.clients:
            writer.close()
            await writer.wait_closed()
        self.clients.clear()

    async def asyncTearDown(self):
        await self.gateway.stop()
        await self.close_clients()
        self.temp.cleanup()

    async def receive(self, reader):
        header = await asyncio.wait_for(reader.readexactly(4), 3)
        length, = struct.unpack('<I', header)
        self.assertLessEqual(length, 65536)
        return await asyncio.wait_for(reader.readexactly(length), 3)

    async def send(self, client, payload, count=1):
        client[1].write(encode_frame(payload))
        await client[1].drain()
        return [await self.receive(client[0]) for _ in range(count)]

    async def connect(self, account='buyer_alice', *, selected=True):
        first = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(first)
        redirect, = await self.send(first, make_login_payload(account, 'CheckoutTest_12', command=1))
        token = redirect[20:68].split(b'\0', 1)[0].decode('ascii')
        first[1].close()
        await first[1].wait_closed()
        client = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(client)
        await self.send(client, make_gateway_auth_payload(token))
        await self.send(client, CharListRequest().encode())
        packets = []
        if selected:
            count = 5 + len(self.gateway.shop_service.snapshot(account))
            packets = await self.send(client, SelectCharRequest(self.roles[account].char_id).encode(), count)
        return client, packets

    async def assert_ignored(self, client, payload):
        await self.send(client, payload, 0)
        ping = b'\x00\x01after rejected cart'
        self.assertEqual(await self.send(client, ping), [ping])

    async def test_single_purchase_sends_real_item_and_exact_diamond_debit(self):
        client, login = await self.connect()
        self.assertIn(b'\x06\x23\x01\x0f', login)
        before = time.time()
        packets = await self.send(client, SINGLE, 2)
        self.assertEqual([p[:2] for p in packets], [b'\x06\x02', b'\x15\x03'])
        item, = decode_all_items_snapshot(packets[0])
        self.assertEqual((item.item_base_id, item.bag_type, item.slot, item.attribute.num), (18006, 1, 0, 1))
        self.assertTrue(item.attribute.bind)
        self.assertFalse(item.attribute.viewed)
        self.assertLess(abs(item.attribute.overdue_time_in_sec - before - 604800), 5)
        money = decode_money_snapshot(packets[1])
        self.assertEqual((money.cash, money.bind, money.unbind), (17, 0, 99700))
        self.assertEqual(self.gateway.shop_service.inventory.list_for_account('buyer_alice')[0].instance_id,
                         item.instance_id)

    async def test_cart_relogin_and_gateway_restart_restore_same_items_without_recharging(self):
        client, _ = await self.connect()
        packets = await self.send(client, CART, 2)
        original = decode_all_items_snapshot(packets[0])
        self.assertEqual([item.item_base_id for item in original], [10054, 10053, 10055, 10056])
        self.assertEqual(decode_money_snapshot(packets[1]).unbind, 98100)
        await self.gateway.stop()
        await self.close_clients()
        await self.start_gateway()
        _, login = await self.connect()
        restored, = [decode_all_items_snapshot(packet) for packet in login if packet[:2] == b'\x06\x02']
        self.assertEqual([item.instance_id for item in restored], [item.instance_id for item in original])
        self.assertTrue(all(item.attribute.viewed for item in restored))
        self.assertIn(b'\x06\x23\x01\x0f', login)
        self.assertEqual(decode_money_snapshot(login[-1]).unbind, 98100)

    async def test_rejected_funds_and_malformed_carts_do_not_charge_or_disconnect(self):
        self.gateway.wallet_store.apply_for_account('buyer_alice', {'unbind': -99900},
            operation_id='test:reduce', reason='insufficient balance test')
        client, _ = await self.connect()
        wrong_currency = SINGLE[:-1] + b'\x03'
        for request in (SINGLE, SINGLE[:-1], wrong_currency):
            await self.assert_ignored(client, request)
        self.assertEqual(self.gateway.wallet_store.get_for_account('buyer_alice').unbind, 100)
        self.assertEqual(self.gateway.shop_service.inventory.list_for_account('buyer_alice'), ())
        self.gateway.wallet_store.apply_for_account('buyer_alice', {'unbind': 400},
            operation_id='test:restore', reason='continue same connection')
        self.assertEqual(decode_money_snapshot((await self.send(client, SINGLE, 2))[1]).unbind, 200)

    async def test_full_bag_rejection_preserves_funds_and_items(self):
        fifteen = bytearray(SINGLE)
        fifteen[8:10] = struct.pack('<H', 15)
        self.gateway.shop_service.purchase('buyer_alice', bytes(fifteen), operation_id='fill:bag',
                                          expected_char_id=self.roles['buyer_alice'].char_id)
        client, _ = await self.connect()
        await self.assert_ignored(client, SINGLE)
        self.assertEqual(self.gateway.wallet_store.get_for_account('buyer_alice').unbind, 95500)
        self.assertEqual(len(self.gateway.shop_service.inventory.list_for_account('buyer_alice')), 15)

    async def test_unselected_and_other_account_cannot_purchase_as_alice(self):
        client, _ = await self.connect(selected=False)
        await self.assert_ignored(client, SINGLE)
        await self.assert_ignored(client, SelectCharRequest(self.roles['buyer_bob'].char_id).encode())
        bob, _ = await self.connect('buyer_bob')
        await self.assert_ignored(bob, SINGLE)
        self.assertEqual(self.gateway.wallet_store.get_for_account('buyer_alice').unbind, 100000)
        self.assertEqual(self.gateway.shop_service.inventory.list_for_account('buyer_alice'), ())

    async def test_later_identical_click_is_a_new_purchase_without_a_native_transaction_id(self):
        client, _ = await self.connect()
        first = decode_all_items_snapshot((await self.send(client, SINGLE, 2))[0])[0]
        second_packets = await self.send(client, SINGLE, 2)
        second = decode_all_items_snapshot(second_packets[0])[0]
        self.assertNotEqual(first.instance_id, second.instance_id)
        self.assertEqual((first.slot, second.slot), (0, 1))
        self.assertEqual(decode_money_snapshot(second_packets[1]).unbind, 99400)

    async def test_internal_retry_snapshot_uses_current_balance_without_duplicate_items(self):
        service = self.gateway.shop_service
        first = service.purchase('buyer_alice', SINGLE, operation_id='once')
        service.purchase('buyer_alice', SINGLE, operation_id='later')
        retry = service.purchase('buyer_alice', SINGLE, operation_id='once')
        self.assertFalse(retry.receipt.applied)
        self.assertEqual(first.receipt.balance.unbind, 99700)
        self.assertEqual(decode_money_snapshot(retry.packets[-1]).unbind, 99400)
        items = decode_all_items_snapshot(retry.packets[0])
        self.assertEqual(len(items), 2)
        self.assertTrue(all(item.attribute.viewed for item in items))
