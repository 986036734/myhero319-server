"""Real loopback HTTP registration + legacy framed TCP authentication, with temp DBs."""
from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import http.client
import json
import logging
from pathlib import Path
import re
import struct
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from server.myhero_accounts import AccountStore
from server.myhero_gateway import (
    GameHandshakeSession, GatewayConfig, MyHeroGateway, encode_frame,
)
from tests.test_myhero_gateway import (
    ListLogHandler, make_gateway_auth_payload, make_login_payload,
    make_select_server_payload,
)
from tools.myhero_original_probe import SERVER_LIST, make_http_server


class AccountFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "accounts.sqlite3"
        self.store = AccountStore(self.database)
        (self.root / "ServerList.txt").write_bytes(SERVER_LIST)
        self.http = make_http_server(self.root, 0, self.store)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.logger = logging.getLogger(f"myhero_account_flow.{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logs = ListLogHandler()
        self.logger.addHandler(self.logs)
        self.gateway = MyHeroGateway(GatewayConfig(
            account_db=self.database, login_port=0, game_port=0,
            game_redirect_target=("127.0.0.1", 7003), accept_gateway_auth=True,
            strict_magic=True, strict_login_length=True,
        ), self.logger)
        await self.gateway.start()
        self.gateway.config = replace(self.gateway.config,
            game_redirect_target=("127.0.0.1", self.gateway.bound_game_port))

    async def asyncTearDown(self):
        await self.gateway.stop()
        await asyncio.to_thread(self.http.shutdown)
        self.http.server_close()
        self.thread.join(2)
        self.logger.removeHandler(self.logs)
        self.temp.cleanup()

    def request(self, method, path, fields=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.http.server_port, timeout=5)
        try:
            request_headers = dict(headers or {})
            body = None
            if fields is not None:
                body = urlencode(fields).encode("utf-8")
                request_headers["Content-Type"] = "application/x-www-form-urlencoded"
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def registration(self, account="hero_one", password="LocalTest_147!", **updates):
        status, body, _ = self.request("GET", "/register")
        self.assertEqual(status, 200)
        token = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode("ascii")
        fields = dict(account=account, password=password, confirm=password, csrf=token)
        fields.update(updates)
        return self.request("POST", "/register", fields)

    async def exchange(self, port, packets):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        replies = []
        try:
            for payload in packets:
                writer.write(encode_frame(payload))
                await writer.drain()
                header = await asyncio.wait_for(reader.readexactly(4), 3)
                length = struct.unpack("<I", header)[0]
                self.assertLessEqual(length, 65536)
                replies.append(await asyncio.wait_for(reader.readexactly(length), 3))
        finally:
            writer.close()
            await writer.wait_closed()
        return replies

    async def test_register_login_and_service_restart(self):
        status, _, headers = await asyncio.to_thread(self.registration)
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/register?created=1")
        duplicate, _, _ = await asyncio.to_thread(self.registration, "HERO_ONE")
        self.assertEqual(duplicate, 409)
        replies = await self.exchange(self.gateway.bound_login_port, [
            make_login_payload("hero_one", "wrong_password"),
            make_select_server_payload(1),
            make_login_payload("hero_one", "LocalTest_147!"),
            make_select_server_payload(1),
        ])
        self.assertEqual(replies, [b"\x01\x06\x04", b"\x01\x08\x01",
                                   b"\x01\x06\x00", b"\x01\x08\x00"])
        await self.gateway.stop()
        self.gateway = MyHeroGateway(GatewayConfig(account_db=self.database,
                                     login_port=0, strict_magic=True, strict_login_length=True), self.logger)
        await self.gateway.start()
        self.assertEqual(await self.exchange(self.gateway.bound_login_port,
                         [make_login_payload("HERO_ONE", "LocalTest_147!")]), [b"\x01\x06\x00"])
        text = json.dumps(self.logs.records) + (self.root / "original_http_requests.jsonl").read_text()
        self.assertNotIn("LocalTest_147!", text)
        self.assertNotIn(hashlib.md5(b"LocalTest_147!").hexdigest(), text)

    async def test_game_auth_ticket_and_replay_rejection(self):
        await asyncio.to_thread(self.store.register, "hero_two", "LocalTest_246!")
        direct = GameHandshakeSession(1, ("127.0.0.1", 1000), self.gateway.config, self.logger)
        self.assertEqual(direct.handle_packet(2, 0, b"\x03\x0a"), [])
        port = self.gateway.bound_game_port
        self.assertEqual(await self.exchange(port, [make_gateway_auth_payload("hero_two")]), [b"\x02\x02\x04"])
        self.assertEqual(await self.exchange(port, [make_login_payload("hero_two", "bad_password", command=1)]), [b"\x01\x02\x04"])
        redirect, = await self.exchange(port, [make_login_payload("hero_two", "LocalTest_246!", command=1)])
        self.assertEqual(redirect[:2], b"\x01\x03")
        token = redirect[20:68].split(b"\0", 1)[0].decode("ascii")
        self.assertEqual(len(token), 32)
        self.assertNotEqual(token, "hero_two")
        response, = await self.exchange(port, [make_gateway_auth_payload(token)])
        self.assertEqual(response[:2], b"\x02\x03")
        self.assertEqual(len(response), 10)
        self.assertEqual(await self.exchange(port, [make_gateway_auth_payload(token)]), [b"\x02\x02\x04"])
        self.assertNotIn(token, json.dumps(self.logs.records))

    async def test_passwordless_installed_launcher_cannot_bypass_auth(self):
        await asyncio.to_thread(self.store.register, "hero_three", "LocalTest_357!")
        # Exact observed Sina launcher shape: header + char[48] account + 16 zero bytes.
        payload = struct.pack("<BBIHH", 1, 5, 0x77DE8089, 0, 0)
        payload += b"hero_three\0".ljust(48, b"\0") + b"\0" * 16
        self.assertEqual(len(payload), 74)
        replies = await self.exchange(self.gateway.bound_login_port, [
            payload, make_select_server_payload(1),
            make_login_payload("hero_three", "LocalTest_357!"),
        ])
        self.assertEqual(replies, [b"\x01\x06\x02", b"\x01\x08\x01", b"\x01\x06\x00"])
        shapes = [r for r in self.logs.records if r.get("event") == "unrecognized_login_shape"]
        self.assertTrue(shapes[-1]["trailing16_all_zero"])

    async def test_registration_validation_and_unrecovered_files(self):
        status, _, _ = await asyncio.to_thread(self.registration, confirm="different")
        self.assertEqual(status, 400)
        status, _, _ = await asyncio.to_thread(self.registration, csrf="invalid")
        self.assertEqual(status, 403)
        status, _, _ = await asyncio.to_thread(self.registration, "invalid name")
        self.assertEqual(status, 400)
        status, _, _ = self.request("POST", "/register", {"csrf": "x"}, {"Origin": "http://example.invalid"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/cp5/Data.index.txt")
        self.assertEqual(status, 404)
        self.assertFalse(self.store.verify_md5("hero_one", hashlib.md5(b"LocalTest_147!").hexdigest()))


if __name__ == "__main__":
    unittest.main()
