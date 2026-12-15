"""Native ready requests must operate only on a loaded, owned room actor."""
import unittest
import time
from server.myhero_postauth_codec import ServerTimeSyncCommand

from tests import test_myhero_room_flow as fixtures

FRAME_CONN6 = fixtures.FRAME_CONN6


class PrepareActionFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = fixtures.RoomGatewayTests.asyncSetUp
    asyncTearDown = fixtures.RoomGatewayTests.asyncTearDown
    receive = fixtures.RoomGatewayTests.receive
    send = fixtures.RoomGatewayTests.send
    connect = fixtures.RoomGatewayTests.connect
    assert_ignored = fixtures.RoomGatewayTests.assert_ignored

    async def test_selected_native_clock_request_returns_current_time(self):
        client = await self.connect()
        response, = await self.send(client, b'\x02\x09')
        clock = ServerTimeSyncCommand.decode(response)
        self.assertLess(abs(clock.server_time_ms-int(time.time()*1000)), 1000)
        self.assertEqual(clock.sync_param, 0)
        await self.assert_ignored(client, b'\x02\x09\x00')

    async def test_ready_and_cancel_use_selected_actor_and_survive_ui_retry(self):
        client = await self.connect()
        await self.send(client, FRAME_CONN6, 5)
        await self.send(client, b'\x04\x1a', 0)
        for request, command, state in [(b'\x0e\x1b', 0x1f, True),
                                         (b'\x0e\x1b', 0x1f, True),
                                         (b'\x0e\x20', 0x21, False)]:
            response, = await self.send(client, request)
            self.assertEqual(response, bytes([0x0e, command]) + self.alice.char_id.to_bytes(4, 'little'))
            room = self.gateway.room_service.registry.room_for_character(self.alice.char_id)
            self.assertEqual(room.players[0].ready, state)

    async def test_ready_requires_loaded_room_and_rejects_injected_id(self):
        client = await self.connect()
        await self.assert_ignored(client, b'\x0e\x1b')
        await self.send(client, FRAME_CONN6, 5)
        await self.assert_ignored(client, b'\x0e\x1b')
        await self.send(client, b'\x04\x1a', 0)
        await self.assert_ignored(client, b'\x0e\x1b\x01\0\0\0')
        room = self.gateway.room_service.registry.room_for_character(self.alice.char_id)
        self.assertFalse(room.players[0].ready)

    async def test_other_connection_cannot_change_ready_and_leaving_releases_state(self):
        owner = await self.connect()
        await self.send(owner, FRAME_CONN6, 5)
        await self.send(owner, b'\x04\x1a', 0)
        other = await self.connect()
        await self.assert_ignored(other, b'\x0e\x1b')
        room = self.gateway.room_service.registry.room_for_character(self.alice.char_id)
        self.assertFalse(room.players[0].ready)
        await self.send(owner, b'\x02\x06', 3)
        await self.assert_ignored(owner, b'\x0e\x1b')
        self.assertEqual(self.gateway.room_service.registry.list_rooms(), ())


if __name__ == '__main__':
    unittest.main()
