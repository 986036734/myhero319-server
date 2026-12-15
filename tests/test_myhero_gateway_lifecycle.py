"""Real TCP checks for concurrent clients and explicit gateway shutdown."""
import asyncio
import logging
import struct
import unittest

from server.myhero_gateway import GatewayConfig, MyHeroGateway, encode_frame
from server.myhero_postauth_codec import PostAuthPhase
from tests.test_myhero_gateway import make_gateway_auth_payload


class GatewayLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gateway = MyHeroGateway(GatewayConfig(
            login_port=0, game_port=0, accept_gateway_auth=True,
        ), logging.getLogger(f'myhero_lifecycle.{id(self)}'))
        self.clients = []
        await self.gateway.start()

    async def connect(self, game=False):
        port = self.gateway.bound_game_port if game else self.gateway.bound_login_port
        client = await asyncio.open_connection('127.0.0.1', port)
        self.clients.append(client)
        # A response proves that the server callback has registered this socket.
        self.assertEqual(await self.exchange(client, b'\x00\x01barrier'), b'\x00\x01barrier')
        return client

    async def exchange(self, client, payload):
        reader, writer = client
        writer.write(encode_frame(payload))
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), 2)
        size, = struct.unpack('<I', header)
        return await asyncio.wait_for(reader.readexactly(size), 2)

    async def asyncTearDown(self):
        for _, writer in self.clients:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
        await self.gateway.stop()

    async def test_stop_closes_authenticated_and_partial_frame_clients(self):
        login = await self.connect()
        game = await self.connect(game=True)
        response = await self.exchange(game, make_gateway_auth_payload('synthetic'))
        self.assertEqual(response[:2], b'\x02\x03')
        session = self.gateway.last_game_session
        login[1].write(b'\x20\x00')  # The server is waiting for the remaining header.
        await login[1].drain()
        await asyncio.wait_for(self.gateway.stop(), 2)
        for reader, _ in (login, game):
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
        self.assertEqual(session.postauth_machine.phase, PostAuthPhase.DISCONNECTED)
        self.assertEqual(self.gateway._client_writers, set())
        self.assertEqual(self.gateway._client_tasks, set())

    async def test_one_client_disconnect_does_not_close_other_clients(self):
        first = await self.connect(game=True)
        second = await self.connect(game=True)
        first[1].close()
        await first[1].wait_closed()
        self.assertEqual(await asyncio.wait_for(first[0].read(), 2), b'')
        self.assertEqual(await self.exchange(second, b'\x00\x01still here'), b'\x00\x01still here')

    async def test_explicit_stop_and_restart_accepts_fresh_clients(self):
        old = await self.connect(game=True)
        await self.gateway.stop()
        self.assertEqual(await asyncio.wait_for(old[0].read(), 2), b'')
        await self.gateway.start()
        fresh = await self.connect(game=True)
        self.assertEqual(await self.exchange(fresh, b'\x00\x01restart'), b'\x00\x01restart')


if __name__ == '__main__':
    unittest.main()
