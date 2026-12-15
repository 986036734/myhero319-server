"""Real authenticated TCP: saved level, roster level and wallet agree."""
import asyncio
import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_postauth_codec import CharListRequest, MainUserDataCommand, SelectCharRequest
from server.myhero_prepare_room_codec import decode_prepare_room
from tests.test_myhero_gateway import make_login_payload, make_gateway_auth_payload
from tests.test_myhero_room_codec import FRAME_CONN6
from tests.test_myhero_room_flow import MOVE_REQUEST


class PlayerDataGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(self.database)
        characters = CharacterStore(self.database)
        self.roles = {}
        for account in ('data_alice', 'data_bob'):
            await asyncio.to_thread(accounts.register, account, 'PlayerData_12')
            self.roles[account] = characters.create_for_account(account, 1)
        self.clients = []
        await self.start_gateway()
        # This test's synthetic cap is not a claim about the official level cap.
        self.gateway.level_store.set_for_account('data_alice', 45, max_level=45)
        self.gateway.wallet_store.apply_for_account(
            'data_alice', {'cash': 100000, 'bind': 7, 'unbind': 200000},
            operation_id='test:initial', reason='wire integration test')

    async def start_gateway(self):
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            postauth_landing='square', experimental_rooms=True, persistent_player_data=True,
        ), logging.getLogger(f'myhero_player_data.{id(self)}'))
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()
        for _, writer in self.clients:
            writer.close()
            await writer.wait_closed()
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

    async def connect(self, account='data_alice', *, selected=True):
        first = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(first)
        redirect, = await self.send(first, make_login_payload(account, 'PlayerData_12', command=1))
        token = redirect[20:68].split(b'\0', 1)[0].decode('ascii')
        first[1].close()
        await first[1].wait_closed()
        client = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(client)
        await self.send(client, make_gateway_auth_payload(token))
        await self.send(client, CharListRequest().encode())
        level = self.gateway.level_store.get_for_account(account).level
        count = 7 if level >= 10 else 6
        packets = (await self.send(client, SelectCharRequest(self.roles[account].char_id).encode(), count)
                   if selected else [])
        return client, packets

    def assert_wallet(self, payload, cash=100000, bind=7, unbind=200000):
        self.assertEqual(payload, b'\x15\x03' + struct.pack('<III', unbind, bind, cash))

    async def assert_ignored(self, client, payload):
        await self.send(client, payload, 0)
        ping = b'\x00\x01after rejected player packet'
        self.assertEqual(await self.send(client, ping), [ping])

    async def test_saved_profile_money_and_room_roster_use_same_account(self):
        client, packets = await self.connect()
        main = MainUserDataCommand.decode(packets[0])
        self.assertEqual((main.char_id, main.u16_at_27), (self.roles['data_alice'].char_id, 45))
        self.assert_wallet(packets[-1])
        self.assert_wallet((await self.send(client, b'\x04\x1a'))[0])
        room_packets = await self.send(client, FRAME_CONN6, 5)
        player, = decode_prepare_room(room_packets[2]).players
        self.assertEqual((player.player_id, player.level), (main.char_id, main.u16_at_27))
        self.assert_wallet((await self.send(client, b'\x04\x1a'))[0])
        # Movement acknowledges an action, not an entire profile or wallet.
        response, = await self.send(client, MOVE_REQUEST)
        self.assertEqual(response[:2], b'\x04\x04')

    async def test_reconnect_and_gateway_restart_preserve_values(self):
        client, first = await self.connect()
        await self.gateway.stop()
        for _, writer in self.clients:
            writer.close()
            await writer.wait_closed()
        self.clients.clear()
        await self.start_gateway()
        _, second = await self.connect()
        self.assertEqual(MainUserDataCommand.decode(second[0]), MainUserDataCommand.decode(first[0]))
        self.assertEqual(second[-1], first[-1])

    async def test_other_account_starts_at_one_with_its_own_zero_wallet(self):
        _, packets = await self.connect('data_bob')
        main = MainUserDataCommand.decode(packets[0])
        self.assertEqual((main.char_id, main.u16_at_27), (self.roles['data_bob'].char_id, 1))
        self.assert_wallet(packets[-1], 0, 0, 0)

    async def test_unselected_or_client_claimed_balances_do_not_modify_wallet(self):
        unselected, _ = await self.connect(selected=False)
        await self.assert_ignored(unselected, b'\x04\x1a')
        client, _ = await self.connect()
        await self.assert_ignored(client, b'\x15\x03' + struct.pack('<III', 999999, 999999, 999999))
        wallet = self.gateway.wallet_store.get_for_account('data_alice')
        self.assertEqual((wallet.cash, wallet.bind, wallet.unbind), (100000, 7, 200000))

    async def test_selected_id_from_another_account_cannot_receive_profile_or_wallet(self):
        client, _ = await self.connect(selected=False)
        await self.assert_ignored(client, SelectCharRequest(self.roles['data_bob'].char_id).encode())
        self.assertIsNone(self.gateway.last_game_session.selected_character_id)

    async def test_magicbox_initialization_gate_and_exact_window_requests(self):
        client, packets = await self.connect()
        initialization = bytes.fromhex('0728000600080110093000')
        self.assertIn(initialization, packets)
        self.assertEqual(await self.send(client, b'\x07\x30\x00'), [initialization])
        await self.assert_ignored(client, b'\x07\x31\x00')
        await self.assert_ignored(client, b'\x07\x30\x00\x00')
        low, low_packets = await self.connect('data_bob')
        self.assertNotIn(initialization, low_packets)
        await self.assert_ignored(low, b'\x07\x30\x00')

    async def test_magicbox_threshold_is_ten_and_no_initialization_for_nine(self):
        for level, expected_count in ((9, 0), (10, 1)):
            self.gateway.level_store.set_for_account('data_alice', level, max_level=60)
            _, packets = await self.connect()
            self.assertEqual(sum(packet[:2] == b'\x07\x28' for packet in packets), expected_count)


class PlayerDataConfigTests(unittest.TestCase):
    def test_persistent_data_requires_real_account_mode(self):
        for config in ({}, {'account_db': Path('unused.sqlite3'), 'postauth_character_name': 'Demo'}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                GatewayConfig(persistent_player_data=True, **config)
