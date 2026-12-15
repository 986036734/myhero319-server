"""Real framed TCP tests for per-account MyHero character persistence."""
import asyncio
from contextlib import closing
from dataclasses import replace
import logging
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest
from unittest.mock import patch

from server.myhero_accounts import AccountStore
from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_postauth_codec import (
    CharListRequest, CharListResponse, CreateCharRequest, CreateCharResponse,
    MainUserDataCommand, PacketDirection, ScenePlayerPosCommand, SelectCharRequest,
    SetRoleNameOp, SetRoleNameRequest, SetRoleNameResponse, decode_packet,
)
from tests.test_myhero_gateway import ListLogHandler, make_login_payload, make_gateway_auth_payload


class CharacterGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / 'game.sqlite3'
        self.accounts = AccountStore(self.database)
        await asyncio.to_thread(self.accounts.register, 'alice_hero', 'TestOnly_A1!')
        await asyncio.to_thread(self.accounts.register, 'bob_hero', 'TestOnly_B2!')
        self.logger = logging.getLogger(f'myhero_characters.{id(self)}')
        self.logger.setLevel(logging.INFO)
        self.logs = ListLogHandler()
        self.logger.addHandler(self.logs)
        self.connections = []
        await self.start_gateway()

    async def start_gateway(self, character_name=None):
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            strict_magic=True, strict_login_length=True, postauth_landing='square',
            postauth_character_name=character_name,
        ), self.logger)
        await self.gateway.start()
        self.gateway.config = replace(self.gateway.config,
            game_redirect_target=('127.0.0.1', self.gateway.bound_game_port))

    async def close_connections(self):
        for reader, writer in self.connections:
            writer.close()
            await writer.wait_closed()
        self.connections.clear()

    async def asyncTearDown(self):
        await self.close_connections()
        await self.gateway.stop()
        self.logger.removeHandler(self.logs)
        self.temp.cleanup()

    async def receive(self, reader):
        header = await asyncio.wait_for(reader.readexactly(4), 3)
        size = struct.unpack('<I', header)[0]
        self.assertLessEqual(size, 65536)
        return await asyncio.wait_for(reader.readexactly(size), 3)

    async def send(self, connection, payload, count=1):
        reader, writer = connection
        writer.write(encode_frame(payload))
        await writer.drain()
        return [await self.receive(reader) for _ in range(count)]

    async def connect_game(self, account, password):
        first = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        try:
            redirect, = await self.send(first, make_login_payload(account, password, command=1))
            self.assertEqual(redirect[:2], b'\x01\x03')
            token = redirect[20:68].split(b'\0', 1)[0].decode('ascii')
        finally:
            first[1].close()
            await first[1].wait_closed()
        connection = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.connections.append(connection)
        success, = await self.send(connection, make_gateway_auth_payload(token))
        self.assertEqual(success[:2], b'\x02\x03')
        return connection

    async def character_list(self, connection):
        raw, = await self.send(connection, CharListRequest().encode())
        return CharListResponse.decode(raw).entries

    async def create_character(self, connection, sex):
        self.assertEqual(await self.character_list(connection), ())
        raw, = await self.send(connection, CreateCharRequest(sex=sex).encode())
        self.assertEqual(CreateCharResponse.decode(raw).status, 0)
        entries = await self.character_list(connection)
        self.assertEqual(len(entries), 1)
        return entries[0]

    async def rename(self, connection, name, param=0):
        raw, = await self.send(connection, SetRoleNameRequest(
            op_type=SetRoleNameOp.RENAME_2, param=param, name=name).encode())
        return SetRoleNameResponse.decode(raw).status

    async def test_create_rename_select_and_restart_preserve_character(self):
        connection = await self.connect_game('alice_hero', 'TestOnly_A1!')
        role = await self.create_character(connection, 2)
        self.assertEqual(role.byte_36, 2)
        self.assertEqual(await self.rename(connection, '童年勇士'), 1)
        raw = await self.send(connection, SelectCharRequest(role.char_id).encode(), count=5)
        packets = [decode_packet(payload, PacketDirection.S2C) for payload in raw]
        self.assertIsInstance(packets[0], MainUserDataCommand)
        self.assertEqual((packets[0].char_id, packets[0].char_name, packets[0].sex),
                         (role.char_id, '童年勇士', 2))
        self.assertIsInstance(packets[3], ScenePlayerPosCommand)
        self.assertEqual(packets[3].char_id, role.char_id)
        self.assertEqual(raw[2], b'\x02\x05\x01')
        self.assertEqual(raw[4], b'\x02\x0d\x01')
        await self.close_connections()
        await self.gateway.stop()
        await self.start_gateway()
        connection = await self.connect_game('ALICE_HERO', 'TestOnly_A1!')
        saved, = await self.character_list(connection)
        self.assertEqual((saved.char_id, saved.char_name, saved.byte_36),
                         (role.char_id, '童年勇士', 2))

    async def test_accounts_are_isolated_and_name_conflicts_keep_old_value(self):
        alice = await self.connect_game('alice_hero', 'TestOnly_A1!')
        alice_role = await self.create_character(alice, 1)
        self.assertEqual(await self.rename(alice, 'AliceKnight'), 1)
        bob = await self.connect_game('bob_hero', 'TestOnly_B2!')
        bob_role = await self.create_character(bob, 2)
        self.assertNotEqual(alice_role.char_id, bob_role.char_id)
        self.assertEqual(await self.rename(bob, 'ALICEKNIGHT'), 3)
        before = self.gateway.character_store.get_for_account('bob_hero')
        self.assertEqual(before.char_name, bob_role.char_name)
        # The wire's unproven param is not treated as permission to rename a
        # different character; identity always comes from the consumed ticket.
        self.assertEqual(await self.rename(bob, 'BobKnight', param=alice_role.char_id), 1)
        self.assertEqual(self.gateway.character_store.get_for_account('alice_hero').char_name, 'AliceKnight')
        self.assertEqual(self.gateway.character_store.get_for_account('bob_hero').char_name, 'BobKnight')
        await self.send(bob, SelectCharRequest(alice_role.char_id).encode(), count=0)
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(bob[0].readexactly(4), .15)

    async def test_storage_failure_does_not_send_success_or_advance_state(self):
        connection = await self.connect_game('alice_hero', 'TestOnly_A1!')
        self.assertEqual(await self.character_list(connection), ())
        with patch.object(self.gateway.character_store, 'create_for_account', side_effect=sqlite3.OperationalError('test failure')):
            await self.send(connection, CreateCharRequest(1).encode(), count=0)
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(connection[0].readexactly(4), .15)
        self.assertIsNone(self.gateway.character_store.get_for_account('alice_hero'))
        raw, = await self.send(connection, CreateCharRequest(1).encode())
        self.assertEqual(CreateCharResponse.decode(raw).status, 0)
        self.assertTrue(any(row.get('event') == 'character_storage_error' for row in self.logs.records))

    async def test_temporary_diagnostic_character_is_not_persisted(self):
        await self.gateway.stop()
        await self.start_gateway(character_name='LocalHero')
        connection = await self.connect_game('alice_hero', 'TestOnly_A1!')
        role, = await self.character_list(connection)
        self.assertEqual(role.char_name, 'LocalHero')
        self.assertIsNone(self.gateway.character_store)
        with closing(sqlite3.connect(self.database)) as database:
            self.assertEqual(database.execute('SELECT count(*) FROM characters').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
