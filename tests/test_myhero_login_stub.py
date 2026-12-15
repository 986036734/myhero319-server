import asyncio
import struct
import unittest

from server.myhero_login_stub import encode_frame, handle_client


class LoginStubTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()

    async def round_trip(self, payload: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(encode_frame(payload))
        await writer.drain()
        size = struct.unpack("<I", await reader.readexactly(4))[0] & 0xFFFFFF
        response = await reader.readexactly(size)
        writer.close()
        await writer.wait_closed()
        return response

    async def test_login_success(self) -> None:
        self.assertEqual(await self.round_trip(b"\x01\x05credentials"), b"\x01\x06\x00")

    async def test_server_state_empty(self) -> None:
        self.assertEqual(await self.round_trip(b"\x01\x09"), b"\x01\x0a\x00\x00")


if __name__ == "__main__":
    unittest.main()
