"""Real authenticated TCP checks for opt-in single-host PrepareRoom entry."""
import asyncio
from dataclasses import replace
import json
import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_postauth_codec import CharListRequest, SelectCharRequest, PostAuthPhase, ScenePlayerPosCommand
from server.myhero_prepare_room_codec import decode_prepare_room
from server.myhero_room_codec import decode_room_info
from server.myhero_room_service import LocalRoomEntryProfile
from server.myhero_rooms import RoomStateError
from server.myhero_scene_transition_codec import decode_into_scene
from tests.test_myhero_gateway import make_login_payload, make_gateway_auth_payload
from tests.test_myhero_room_codec import FRAME_CONN6

# Captured native client walking and key-release packets. No actor ID is in C2S.
MOVE_REQUEST = bytes.fromhex(
    '04030700001300c21400000700001300c218007f80224b3722a2010000')
STOP_REQUEST = bytes.fromhex(
    '04030600191300c21400000600191300c214000040f14b3722a2010000')


class RoomGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        database = Path(self.temp.name) / 'game.sqlite3'
        accounts = AccountStore(database)
        await asyncio.to_thread(accounts.register, 'room_alice', 'TestRoom_A1!')
        self.characters = CharacterStore(database)
        self.alice = self.characters.create_for_account('room_alice', 2, '\u7ae5\u5e74\u52c7\u58eb')
        self.clients = []
        self.gateway = MyHeroGateway(GatewayConfig(
            login_port=0, game_port=0, account_db=database,
            game_redirect_target=('127.0.0.1', 7003), accept_gateway_auth=True,
            postauth_landing='square', experimental_rooms=True,
        ), logging.getLogger(f'myhero_room_flow.{id(self)}'))
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()
        for _, writer in self.clients:
            writer.close()
            await writer.wait_closed()
        self.temp.cleanup()

    async def receive(self, reader):
        header = await asyncio.wait_for(reader.readexactly(4), 2)
        size, = struct.unpack('<I', header)
        self.assertLessEqual(size, 65536)
        return await asyncio.wait_for(reader.readexactly(size), 2)

    async def send(self, client, payload, count=1):
        client[1].write(encode_frame(payload))
        await client[1].drain()
        return [await self.receive(client[0]) for _ in range(count)]

    async def connect(self, authenticated=True, selected=True):
        first = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(first)
        if not authenticated:
            return first
        redirect, = await self.send(first, make_login_payload('room_alice', 'TestRoom_A1!', command=1))
        self.assertEqual(redirect[:2], b'\x01\x03')
        token = redirect[20:68].split(b'\0', 1)[0].decode('ascii')
        first[1].close()
        await first[1].wait_closed()
        client = await asyncio.open_connection('127.0.0.1', self.gateway.bound_game_port)
        self.clients.append(client)
        success, = await self.send(client, make_gateway_auth_payload(token))
        self.assertEqual(success[:2], b'\x02\x03')
        await self.send(client, CharListRequest().encode())
        if selected:
            await self.send(client, SelectCharRequest(self.alice.char_id).encode(), 5)
        return client

    async def assert_ignored(self, client, payload):
        await self.send(client, payload, 0)
        ping = b'\x00\x01after ignored packet'
        # An unexpected response cannot hide behind a timeout: it precedes ping.
        self.assertEqual(await self.send(client, ping), [ping])

    async def test_create_uses_owned_character_and_distinct_scene_match_maps(self):
        client = await self.connect()
        packets = await self.send(client, FRAME_CONN6, 5)
        self.assertEqual([p[:2] for p in packets], [b'\x0e\x03', b'\x04\x14', b'\x0e\x2a', b'\x04\x01', b'\x02\x0d'])
        room = decode_room_info(packets[0])
        self.assertEqual((room.host_char_id, room.room_type), (self.alice.char_id, 0))
        self.assertEqual(decode_into_scene(packets[1]).map_id, 201)
        snapshot = decode_prepare_room(packets[2])
        self.assertEqual(snapshot.map_id, 1)
        player, = snapshot.players
        self.assertEqual((player.player_id, player.name_raw.decode('gbk'), player.sex),
                         (self.alice.char_id, self.alice.char_name, 2))
        self.assertEqual(player.field_05, 1)  # Same SODM value as prior 07/01.
        self.assertEqual(player.field_45, 1)  # m_nCampType: Blue, shown by the roster Lua.
        self.assertEqual(snapshot.field_10, player.field_45)  # Main-player camp agrees.
        spawn = ScenePlayerPosCommand.decode(packets[3])
        self.assertEqual(spawn.char_id, player.player_id)
        self.assertEqual((spawn.f32_at_12, spawn.f32_at_1a, spawn.u32_at_1f, spawn.u32_at_23),
                         (18.0, 3.0, 100, 100))
        self.assertEqual((spawn.pos_x, spawn.pos_z), (7.0, 20.0))
        self.assertAlmostEqual(spawn.pos_y + 1.5, 18.319878139457757, places=5)
        self.assertGreater(spawn.f32_at_12, 0)  # MoveSpeed consumed by movement.
        self.assertGreater(spawn.u32_at_23, 0)  # Denominator of the native HP bar.
        self.assertLessEqual(spawn.u32_at_1f, spawn.u32_at_23)
        self.assertEqual(packets[4], b'\x02\x0d\x01')
        session = self.gateway.last_game_session
        self.assertEqual(session.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
        await self.assert_ignored(client, b'\x04\x1a')
        self.assertTrue(session.postauth_machine.scene_sync_acked)

    async def test_retry_keeps_id_and_second_session_cannot_take_over_room(self):
        first = await self.connect()
        initial = await self.send(first, FRAME_CONN6, 5)
        self.assertEqual(await self.send(first, FRAME_CONN6, 5), initial)
        second = await self.connect()
        await self.assert_ignored(second, FRAME_CONN6)
        self.assertEqual(len(self.gateway.room_service.registry.list_rooms()), 1)
        await self.send(first, b'\x02\x06', 3)  # Return to Hall releases the owner.
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())
        new = await self.send(second, FRAME_CONN6, 5)
        self.assertGreater(decode_room_info(new[0]).room_id, decode_room_info(initial[0]).room_id)

    async def test_unauthenticated_or_unselected_character_cannot_create(self):
        unauthenticated = await self.connect(authenticated=False)
        await self.assert_ignored(unauthenticated, FRAME_CONN6)
        unselected = await self.connect(selected=False)
        await self.assert_ignored(unselected, FRAME_CONN6)
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())

    async def test_invalid_request_does_not_commit_room(self):
        client = await self.connect()
        await self.assert_ignored(client, FRAME_CONN6[:-1])
        unsupported = bytearray(FRAME_CONN6)
        unsupported[2] = 1
        await self.assert_ignored(client, bytes(unsupported))
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())
        self.assertEqual(self.gateway.last_game_session.postauth_machine.phase, PostAuthPhase.SQUARE)

    async def test_disconnect_releases_transient_room_and_preserves_saved_role(self):
        client = await self.connect()
        await self.send(client, FRAME_CONN6, 5)
        await self.gateway.stop()
        self.assertEqual(await asyncio.wait_for(client[0].read(), 2), b'')
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())
        self.assertEqual(self.characters.get_for_account('room_alice'), self.alice)

    async def test_room_feature_is_opt_in(self):
        self.gateway.config = replace(self.gateway.config, experimental_rooms=False)
        client = await self.connect()
        await self.assert_ignored(client, FRAME_CONN6)
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())

    async def test_spawn_file_reloads_on_next_entry_without_restarting_gateway(self):
        from server.myhero_room_service import LocalRoomEntryService
        point = Path(self.temp.name) / 'spawn.json'
        point.write_text(json.dumps({'prepare_map_id': 201, 'x': 7, 'y': 16.82, 'z': 20}))
        self.gateway.room_service = LocalRoomEntryService(spawn_file=point)
        client = await self.connect()
        first = ScenePlayerPosCommand.decode((await self.send(client, FRAME_CONN6, 5))[3])
        self.assertEqual(first.pos_x, 7)
        # Operator changes affect only a later entry on the same TCP connection.
        await self.send(client, b'\x02\x06', 3)
        point.write_text(json.dumps({'prepare_map_id': 201, 'x': 8, 'y': 16.82, 'z': 21,
                                     'move_speed': 9}))
        second = ScenePlayerPosCommand.decode((await self.send(client, FRAME_CONN6, 5))[3])
        self.assertEqual((second.pos_x, second.pos_z), (8, 21))
        self.assertEqual((first.f32_at_12, second.f32_at_12), (18, 9))
        self.assertEqual(self.gateway.last_game_session.conn_id, 2)

    async def test_invalid_spawn_file_commits_no_room_and_recovers_after_correction(self):
        from server.myhero_room_service import LocalRoomEntryService
        point = Path(self.temp.name) / 'spawn.json'
        self.gateway.room_service = LocalRoomEntryService(spawn_file=point)
        client = await self.connect()
        for contents in ('{}', '{', 'x' * 4097,
                         '{"prepare_map_id":202,"x":7,"y":16,"z":20}',
                         '{"prepare_map_id":201,"x":NaN,"y":16,"z":20}',
                         '{"prepare_map_id":201,"x":7,"y":16,"z":20,"move_speed":0}',
                         '{"prepare_map_id":201,"x":7,"y":16,"z":20,"move_speed":true}',
                         '{"prepare_map_id":201,"x":7,"y":16,"z":20,"move_speed":1e100}'):
            point.write_text(contents)
            await self.assert_ignored(client, FRAME_CONN6)
            self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())
        point.write_text('{"prepare_map_id":201,"x":7,"y":16.82,"z":20}')
        packets = await self.send(client, FRAME_CONN6, 5)
        self.assertEqual(decode_room_info(packets[0]).room_id, 1)

    async def test_walk_and_stop_reply_for_owned_actor_preserves_native_body(self):
        client = await self.connect()
        await self.send(client, FRAME_CONN6, 5)
        await self.send(client, b'\x04\x1a', 0)
        for request in (MOVE_REQUEST, STOP_REQUEST):
            reply, = await self.send(client, request)
            self.assertEqual(len(reply), 33)
            self.assertEqual(reply[:2], b'\x04\x04')
            self.assertEqual(struct.unpack_from('<I', reply, 2)[0], self.alice.char_id)
            # Fixed-point fractions, yaw and client time are not re-quantized.
            self.assertEqual(reply[6:], request[2:])
            self.assertEqual(self.gateway.last_game_session.postauth_machine.phase,
                             PostAuthPhase.PREPARE_ROOM)

    async def test_movement_requires_scene_ack_and_is_ignored_after_leaving(self):
        client = await self.connect()
        await self.send(client, FRAME_CONN6, 5)
        await self.assert_ignored(client, MOVE_REQUEST)
        await self.send(client, b'\x04\x1a', 0)
        self.assertEqual((await self.send(client, MOVE_REQUEST))[0][:2], b'\x04\x04')
        await self.send(client, b'\x02\x06', 3)
        await self.assert_ignored(client, MOVE_REQUEST)

    async def test_other_connection_cannot_control_owned_actor_even_with_stale_phase(self):
        owner = await self.connect()
        owner_id = self.gateway.last_game_session.conn_id
        await self.send(owner, FRAME_CONN6, 5)
        self.assertTrue(self.gateway.room_service.owns_character(owner_id, self.alice.char_id))
        other = await self.connect()
        other_session = self.gateway.last_game_session
        # A stale/reconstructed process phase must not confer actor ownership.
        other_session.postauth_machine.phase = PostAuthPhase.PREPARE_ROOM
        other_session.postauth_machine.scene_sync_acked = True
        self.assertFalse(self.gateway.room_service.owns_character(other_session.conn_id, self.alice.char_id))
        await self.assert_ignored(other, MOVE_REQUEST)

    async def test_malformed_or_id_injected_movement_is_rejected_without_disconnect(self):
        client = await self.connect()
        await self.send(client, FRAME_CONN6, 5)
        await self.send(client, b'\x04\x1a', 0)
        for bad in (MOVE_REQUEST[:-1], MOVE_REQUEST + b'\x00',
                    MOVE_REQUEST[:2] + struct.pack('<I', 999) + MOVE_REQUEST[2:]):
            await self.assert_ignored(client, bad)
        self.assertEqual((await self.send(client, STOP_REQUEST))[0][:2], b'\x04\x04')


class RoomProfileTests(unittest.TestCase):
    def test_rejects_invalid_alive_player_attributes_before_room_creation(self):
        for overrides in (
            {'move_speed': 0}, {'move_speed': float('nan')},
            {'move_speed': float('inf')}, {'move_speed': True},
            {'move_speed': '18'}, {'move_speed': 1e100},
            {'jump_height': 0}, {'jump_height': -1},
            {'current_hp': 0}, {'max_hp': 0}, {'current_hp': 101},
            {'current_hp': True}, {'max_hp': 0x100000000},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(RoomStateError):
                LocalRoomEntryProfile(**overrides)

    def test_rejects_battle_map_as_prepare_scene(self):
        with self.assertRaises(ValueError):
            LocalRoomEntryProfile(prepare_map_id=1)

    def test_local_match_capacity_is_from_reviewed_map_table(self):
        for capacity in (6, 10, 24):
            LocalRoomEntryProfile(capacity=capacity)
        with self.assertRaises(RoomStateError):
            LocalRoomEntryProfile(capacity=8)


if __name__ == '__main__':
    unittest.main()
