"""Real TCP sign-in, wallet, shop and equipped-item persistence integration."""
import contextlib
from datetime import datetime
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_equipment_codec import encode_move_item_request
from server.myhero_inventory_codec import decode_all_items_snapshot
from server.myhero_money_codec import decode_money_snapshot
from server.myhero_postauth_codec import DailySignStateResponse
from server.myhero_signin_service import DEFAULT_SIGNIN_TZ, SignInValidationError
from tests import test_myhero_shop_flow as shop_fixture
from tests.test_myhero_shop_catalog import CART, SINGLE

ROOT = Path(__file__).resolve().parents[1]


class SignInGatewayTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = shop_fixture.ShopGatewayTests.asyncSetUp
    asyncTearDown = shop_fixture.ShopGatewayTests.asyncTearDown
    receive = shop_fixture.ShopGatewayTests.receive
    send = shop_fixture.ShopGatewayTests.send
    connect = shop_fixture.ShopGatewayTests.connect
    close_clients = shop_fixture.ShopGatewayTests.close_clients
    assert_ignored = shop_fixture.ShopGatewayTests.assert_ignored

    async def start_gateway(self):
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            postauth_landing='square', persistent_player_data=True,
            shop_catalog=ROOT/'artifacts/runtime/myhero_shop_catalog.v2.json',
            equipment_catalog=ROOT/'artifacts/runtime/myhero_equipment_catalog.v1.json',
            signin_catalog=ROOT/'artifacts/runtime/myhero_signin_catalog.v1.json',
        ))
        self.now = int(datetime(2026, 12, 1, 12, tzinfo=DEFAULT_SIGNIN_TZ).timestamp())
        self.gateway.signin_service._clock = lambda: self.now
        await self.gateway.start()

    async def collect(self, client, payload):
        marker = b'\x00\x01signin end marker'
        client[1].write(encode_frame(payload) + encode_frame(marker))
        await client[1].drain()
        packets = []
        for _ in range(24):
            packet = await self.receive(client[0])
            if packet == marker:
                return packets
            packets.append(packet)
        self.fail('sign-in response did not finish')

    async def ready(self, client):
        return await self.collect(client, b'\x04\x1a')

    async def test_first_query_before_scene_ack_and_claim_retry_relogin(self):
        client, _ = await self.connect()
        first = await self.collect(client, b'\x07\x60')
        self.assertEqual(first, [b'\x07\x62\x01\x00\x00'])
        await self.assert_ignored(client, b'\x07\x64')
        await self.ready(client)
        claim = await self.collect(client, b'\x07\x64')
        self.assertEqual([p[:2] for p in claim], [b'\x07\x62', b'\x15\x03', b'\x15\x04'])
        self.assertEqual(claim[0], b'\x07\x62\x01\x01\x00')
        self.assertEqual(decode_money_snapshot(claim[1]).cash, 517)
        retry = await self.collect(client, b'\x07\x64')
        self.assertEqual(retry[0], claim[0])
        self.assertEqual(decode_money_snapshot(retry[-1]).cash, 517)
        self.assertNotIn(b'\x15\x04\x03', retry)
        with contextlib.closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM character_signin_claims').fetchone()[0], 1)
        await self.gateway.stop()
        await self.close_clients()
        await self.start_gateway()
        client, login = await self.connect()
        self.assertEqual(decode_money_snapshot(login[-1]).cash, 517)
        self.assertEqual(await self.collect(client, b'\x07\x60'), [b'\x07\x62\x01\x01\x00'])
        bob, _ = await self.connect('buyer_bob')
        self.assertEqual(await self.collect(bob, b'\x07\x60'), [b'\x07\x62\x01\x00\x00'])

    async def test_seven_days_rewards_coexist_with_cosmetics_shop_and_week_claim(self):
        client, _ = await self.connect()
        await self.ready(client)
        purchase = await self.collect(client, CART)
        head = decode_all_items_snapshot(purchase[0])[0]
        await self.collect(client, encode_move_item_request(head.instance_id, 3, 0))
        for day in range(1, 8):
            result = await self.collect(client, b'\x07\x64')
            self.assertEqual(result[0], bytes((7, 0x62, day, 1, int(day == 7))))
            if day < 7:
                self.now += 86400
        week = await self.collect(client, b'\x07\x65')
        gift, = [i for p in week if p[:2] == b'\x06\x02' for i in decode_all_items_snapshot(p)]
        self.assertEqual((gift.item_base_id, gift.attribute.num), (9994, 1))
        self.assertEqual(week[0], b'\x07\x62\x07\x01\x00')
        retry = await self.collect(client, b'\x07\x65')
        restored = [i for p in retry if p[:2] == b'\x06\x02' for i in decode_all_items_snapshot(p)]
        equipped, = [i for i in restored if i.instance_id == head.instance_id]
        self.assertEqual((equipped.bag_type, equipped.slot), (3, 0))
        self.assertEqual(len([i for i in restored if i.item_base_id == 9994]), 1)
        before = decode_money_snapshot(retry[-1])
        self.assertEqual((before.cash, before.unbind), (10017, 98610))
        bought = await self.collect(client, SINGLE)
        self.assertEqual(decode_money_snapshot(bought[-1]).unbind, before.unbind - 300)
        self.assertEqual(await self.collect(client, b'\x07\x60'), [b'\x07\x62\x07\x01\x00'])
        self.now += 86400
        self.assertEqual(await self.collect(client, b'\x07\x60'), [b'\x07\x62\x01\x00\x00'])

    async def test_invalid_and_ineligible_claims_or_delivery_failure_never_credit(self):
        client, _ = await self.connect()
        await self.ready(client)
        await self.assert_ignored(client, b'\x07\x64\xff')
        self.assertEqual(await self.collect(client, b'\x07\x65'), [b'\x07\x62\x01\x00\x00'])
        before = self.gateway.wallet_store.get_for_account('buyer_alice')
        from server import myhero_gateway as gateway_module
        real_encode = gateway_module.encode_frame
        def fail_reward(packet, *args, **kwargs):
            if packet[:2] == b'\x15\x03':
                raise ValueError('synthetic transport encoding failure')
            return real_encode(packet, *args, **kwargs)
        with patch.object(gateway_module, 'encode_frame', side_effect=fail_reward):
            self.assertEqual(await self.collect(client, b'\x07\x64'), [b'\x07\x62\x01\x00\x00'])
        self.assertEqual(self.gateway.wallet_store.get_for_account('buyer_alice'), before)
        with contextlib.closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM character_signin_claims').fetchone()[0], 0)
            with self.assertRaises(SignInValidationError):
                self.gateway.signin_service.apply_daily_claim_in_tx(db, 'buyer_alice')


class SignInEntrypointTests(unittest.TestCase):
    def test_absolute_entrypoint_import_and_catalog_match_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            code = ('import sys;sys.path.insert(0,' + repr(str(ROOT/'server')) + ');'
                    'from myhero_signin_service import build_local_signin_service;print("ok")')
            result = subprocess.run([sys.executable, '-B', '-c', code], cwd=directory,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
        from server.myhero_signin_service import build_local_signin_service, load_signin_catalog_from_archive
        original = load_signin_catalog_from_archive(
            ROOT/'artifacts/myhero_original_baseline_v3/Resource.data',
            ROOT/'artifacts/myhero_original_baseline_v3/Data.index.txt')
        with tempfile.TemporaryDirectory() as directory:
            from server.myhero_accounts import AccountStore
            from server.myhero_characters import CharacterStore
            database = Path(directory)/'test.sqlite3'
            AccountStore(database)
            CharacterStore(database)
            service = build_local_signin_service(database,
                ROOT/'artifacts/runtime/myhero_signin_catalog.v1.json')
            self.assertEqual(dict(service.catalog.all_rows), {i: original.all_rows[i] for i in range(8)})


if __name__ == '__main__':
    unittest.main()
