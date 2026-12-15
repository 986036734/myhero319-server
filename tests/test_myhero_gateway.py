"""Unit and synthetic-TCP integration tests for server/myhero_gateway.py.

Never executes MyHeroes.exe or EngineCore.dll and never connects outside 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import argparse
import hashlib
import json
import logging
import struct
import unittest
from pathlib import Path

from server.myhero_gateway import (
    CMD_GAME_AUTH_REDIRECT,
    CMD_GAME_AUTH_REQUEST,
    CMD_GATEWAY_AUTH_REQUEST,
    CMD_LAUNCHER_LOGIN_REQUEST,
    CMD_LAUNCHER_LOGIN_RESPONSE,
    CMD_SELECT_SERVER_REQUEST,
    CMD_SELECT_SERVER_RESPONSE,
    CMD_SERVER_STATE_REQUEST,
    CMD_SERVER_STATE_RESPONSE,
    CMD_SYSTEM_PING_ECHO,
    EXPECTED_GATEWAY_MAGIC,
    EXPECTED_LOGIN_MAGIC,
    FRAME_FLAG_COMPRESSED_BATCH,
    PROTOCOL_FAMILY_GATEWAY,
    PROTOCOL_FAMILY_LOGIN,
    PROTOCOL_FAMILY_SYSTEM,
    ConnectionState,
    FrameError,
    GatewayConfig,
    LoginStatus,
    MyHeroGateway,
    SelectServerStatus,
    ServerEntry,
    build_gateway_auth_response,
    build_game_redirect_response,
    build_arg_parser,
    build_server_state_response,
    encode_frame,
    load_server_list,
    parse_gateway_auth_request,
    parse_login_like_request,
    parse_host_port,
    parse_select_server_request,
)
from server.myhero_postauth_codec import (
    CharListRequest,
    CharListResponse,
    GatewayLoginSuccessResponse,
    PacketDirection,
    PostAuthPhase,
    SelectCharRequest,
    decode_packet,
)


def make_login_payload(
    account: str,
    password: str,
    *,
    command: int = CMD_LAUNCHER_LOGIN_REQUEST,
    magic: int = EXPECTED_LOGIN_MAGIC,
    field_06: int = 0,
    field_08: int = 0,
    account_tail_fill: bytes = b"\x00",
) -> bytes:
    """Build exact 90-byte 0x01/0x05 or 0x01/0x01 payload matching static analysis."""
    acct_bytes = account.encode("latin1") + b"\x00"
    assert len(acct_bytes) <= 48
    pad_len = 48 - len(acct_bytes)
    pad = (account_tail_fill * ((pad_len // len(account_tail_fill)) + 1))[:pad_len]
    md5_hex = hashlib.md5(password.encode("latin1")).hexdigest().encode("ascii")
    assert len(md5_hex) == 32
    payload = (
        struct.pack("<BBIHH", PROTOCOL_FAMILY_LOGIN, command, magic, field_06, field_08)
        + acct_bytes
        + pad
        + md5_hex
    )
    assert len(payload) == 0x5A
    return payload


def make_select_server_payload(server_index: int, field_02: int = 0) -> bytes:
    """Build exact 6-byte 0x01/0x07 payload matching MyHeroes.exe!0x0040ef0d."""
    return struct.pack(
        "<BBHH",
        PROTOCOL_FAMILY_LOGIN,
        CMD_SELECT_SERVER_REQUEST,
        field_02,
        server_index,
    )


def make_gateway_auth_payload(
    account_or_token: str,
    *,
    magic: int = EXPECTED_GATEWAY_MAGIC,
) -> bytes:
    """Build exact 54-byte 0x02/0x01 payload matching EngineCore.dll!0x100d2647."""
    raw = account_or_token.encode("latin1") + b"\x00"
    assert len(raw) <= 48
    slot = raw + b"\x00" * (48 - len(raw))
    payload = struct.pack("<BBI", PROTOCOL_FAMILY_GATEWAY, CMD_GATEWAY_AUTH_REQUEST, magic) + slot
    assert len(payload) == 0x36
    return payload


class ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict] = []

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.records.append(json.loads(record.getMessage()))
        except json.JSONDecodeError:
            self.records.append({"raw": record.getMessage()})


class ProtocolUnitTests(unittest.TestCase):
    def test_game_redirect_cli_option(self) -> None:
        self.assertEqual(parse_host_port("127.0.0.1:7003"), ("127.0.0.1", 7003))
        args = build_arg_parser().parse_args(
            [
                "--game-port",
                "7003",
                "--game-redirect-target",
                "127.0.0.1:7003",
                "--accept-gateway-auth",
                "--local-character-name",
                "OldHero",
                "--postauth-landing",
                "hall",
            ]
        )
        self.assertEqual(args.game_redirect_target, ("127.0.0.1", 7003))
        self.assertTrue(args.accept_gateway_auth)
        self.assertEqual(args.local_character_name, "OldHero")
        self.assertEqual(args.postauth_landing, "hall")
        for invalid in ("127.0.0.1", ":7003", "127.0.0.1:0", "127.0.0.1:not-a-port"):
            with self.assertRaises(argparse.ArgumentTypeError):
                parse_host_port(invalid)

    def test_encode_frame_24bit_limit(self) -> None:
        frame = encode_frame(b"\x01\x06\x00")
        self.assertEqual(frame, b"\x03\x00\x00\x00\x01\x06\x00")
        with self.assertRaises(FrameError):
            encode_frame(b"x" * (0xFFFFFF + 1))

    def test_parse_login_request_with_uninitialized_stack_tail(self) -> None:
        payload = make_login_payload(
            "hero01",
            "secret123",
            field_06=0x1122,
            field_08=0x3344,
            account_tail_fill=b"\xcc",
        )
        parsed = parse_login_like_request(payload)
        self.assertTrue(parsed.exact_layout)
        self.assertEqual(parsed.family, PROTOCOL_FAMILY_LOGIN)
        self.assertEqual(parsed.command, CMD_LAUNCHER_LOGIN_REQUEST)
        self.assertEqual(parsed.magic, EXPECTED_LOGIN_MAGIC)
        self.assertEqual(parsed.field_06_u16, 0x1122)
        self.assertEqual(parsed.field_08_u16, 0x3344)
        self.assertEqual(parsed.account, "hero01")
        self.assertEqual(parsed.account_trailing_hex, "cc" * (48 - len("hero01") - 1))
        self.assertEqual(parsed.password_md5, hashlib.md5(b"secret123").hexdigest())
        self.assertTrue(parsed.password_md5_is_lower_hex)

    def test_parse_select_server_and_gateway_auth(self) -> None:
        sel = parse_select_server_request(make_select_server_payload(server_index=7, field_02=0))
        self.assertTrue(sel.exact_layout)
        self.assertEqual(sel.field_02_u16, 0)
        self.assertEqual(sel.server_index, 7)

        gw = parse_gateway_auth_request(make_gateway_auth_payload("hero01"))
        self.assertTrue(gw.exact_layout)
        self.assertEqual(gw.magic, EXPECTED_GATEWAY_MAGIC)
        self.assertEqual(gw.account_or_token, "hero01")

    def test_build_server_state_response_layout(self) -> None:
        servers = (
            ServerEntry(index=1, name="S1", ip="127.0.0.1", port=7003, state=0),
            ServerEntry(index=5, name="S5", ip="127.0.0.1", port=7004, state=2),
        )
        raw = build_server_state_response(servers)
        self.assertEqual(len(raw), 4 + 3 * 2)
        self.assertEqual(raw, struct.pack("<BBHHBHB", 0x01, 0x0A, 2, 1, 0, 5, 2))

    def test_build_gateway_auth_response_layout(self) -> None:
        self.assertEqual(build_gateway_auth_response(), b"\x02\x03" + b"\x00" * 8)
        self.assertEqual(build_gateway_auth_response(7), b"\x02\x03\x07" + b"\x00" * 7)

    def test_load_gateway_server_list_template(self) -> None:
        template = Path(__file__).resolve().parent.parent / "config_templates" / "ServerList.gateway.txt"
        login_ip, login_port, servers = load_server_list(template)
        self.assertEqual(login_ip, "127.0.0.1")
        self.assertEqual(login_port, 7002)
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0].index, 1)
        self.assertEqual(servers[0].ip, "127.0.0.1")
        self.assertEqual(servers[0].port, 7003)
        self.assertEqual(servers[0].state, 1)  # Online rather than the gray maintenance frame.


class GatewayIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def _start_gateway(self, **overrides) -> tuple[MyHeroGateway, ListLogHandler]:
        handler = ListLogHandler()
        logger = logging.getLogger(f"test_myhero_gateway.{self.id()}.{id(handler)}")
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(handler)
        cfg = GatewayConfig(
            login_host="127.0.0.1",
            login_port=0,
            game_host="127.0.0.1",
            game_port=overrides.pop("game_port", None),
            max_frame_size=overrides.pop("max_frame_size", 4096),
            servers=overrides.pop(
                "servers",
                (
                    ServerEntry(index=1, name="LAN 1", ip="127.0.0.1", port=7003, state=0),
                    ServerEntry(index=2, name="LAN 2", ip="127.0.0.1", port=7004, state=1),
                ),
            ),
            **overrides,
        )
        gw = MyHeroGateway(cfg, logger=logger)
        await gw.start()
        self.addAsyncCleanup(gw.stop)
        return gw, handler

    async def _recv_frame(self, reader: asyncio.StreamReader) -> bytes:
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
        size = struct.unpack("<I", hdr)[0] & 0xFFFFFF
        return await asyncio.wait_for(reader.readexactly(size), timeout=2.0)

    async def test_fragmented_frames_and_coalesced_frames(self) -> None:
        gw, _ = await self._start_gateway()
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        self.addAsyncCleanup(self._close_writer, writer)

        login_frame = encode_frame(make_login_payload("frag_user", "frag_pass"))
        # Send header and payload 1 byte at a time (extreme TCP fragmentation).
        for idx in range(len(login_frame)):
            writer.write(login_frame[idx : idx + 1])
            await writer.drain()
            await asyncio.sleep(0)

        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_LAUNCHER_LOGIN_RESPONSE, LoginStatus.SUCCESS)),
        )

        # Send two frames coalesced in one write: 0x01/0x09 + 0x01/0x07.
        coalesced = encode_frame(bytes((PROTOCOL_FAMILY_LOGIN, CMD_SERVER_STATE_REQUEST))) + encode_frame(
            make_select_server_payload(1)
        )
        writer.write(coalesced)
        await writer.drain()

        state_resp = await self._recv_frame(reader)
        self.assertEqual(
            state_resp,
            struct.pack("<BBHHBHB", 0x01, 0x0A, 2, 1, 0, 2, 1),
        )
        select_resp = await self._recv_frame(reader)
        self.assertEqual(
            select_resp,
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_SELECT_SERVER_RESPONSE, SelectServerStatus.SUCCESS)),
        )

    async def test_oversized_and_invalid_frames_rejected(self) -> None:
        gw, handler = await self._start_gateway(max_frame_size=256)

        # 1. Payload size > max_frame_size (e.g. 257)
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        writer.write(struct.pack("<I", 257))
        await writer.drain()
        eof = await asyncio.wait_for(reader.read(16), timeout=2.0)
        self.assertEqual(eof, b"")
        await self._close_writer(writer)

        # 2. Maximum 24-bit size 0xFFFFFF rejected immediately
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        writer2.write(struct.pack("<I", 0x00FFFFFF))
        await writer2.drain()
        eof2 = await asyncio.wait_for(reader2.read(16), timeout=2.0)
        self.assertEqual(eof2, b"")
        await self._close_writer(writer2)

        # 3. Zero-length frame rejected
        reader3, writer3 = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        writer3.write(struct.pack("<I", 0))
        await writer3.drain()
        eof3 = await asyncio.wait_for(reader3.read(16), timeout=2.0)
        self.assertEqual(eof3, b"")
        await self._close_writer(writer3)

        # 4. Compressed-batch flag bit 30 rejected conservatively from client
        reader4, writer4 = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        writer4.write(struct.pack("<I", FRAME_FLAG_COMPRESSED_BATCH | 4) + b"\x00\x00\x00\x00")
        await writer4.drain()
        eof4 = await asyncio.wait_for(reader4.read(16), timeout=2.0)
        self.assertEqual(eof4, b"")
        await self._close_writer(writer4)

        errors = [r for r in handler.records if r.get("event") == "client_protocol_error"]
        self.assertGreaterEqual(len(errors), 4)

    async def test_login_success_state_machine_and_structured_logs(self) -> None:
        gw, handler = await self._start_gateway(strict_magic=True, strict_login_length=True)
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        self.addAsyncCleanup(self._close_writer, writer)

        # Select server before login must be rejected by state machine
        writer.write(encode_frame(make_select_server_payload(1)))
        await writer.drain()
        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_SELECT_SERVER_RESPONSE, SelectServerStatus.SERVER_OFFLINE_1)),
        )

        # Wrong magic must return status 2 (版本错误) when strict_magic=True
        writer.write(encode_frame(make_login_payload("alice", "pw", magic=0x11223344)))
        await writer.drain()
        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_LAUNCHER_LOGIN_RESPONSE, LoginStatus.VERSION_MISMATCH)),
        )

        # Valid 90-byte login succeeds
        writer.write(encode_frame(make_login_payload("alice", "pw", account_tail_fill=b"\xaa")))
        await writer.drain()
        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_LAUNCHER_LOGIN_RESPONSE, LoginStatus.SUCCESS)),
        )
        assert gw.last_login_session is not None
        self.assertEqual(gw.last_login_session.state, ConnectionState.AUTHENTICATED)
        self.assertEqual(gw.last_login_session.account, "alice")

        # Unknown server index rejected with status 1
        writer.write(encode_frame(make_select_server_payload(999)))
        await writer.drain()
        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_SELECT_SERVER_RESPONSE, SelectServerStatus.SERVER_OFFLINE_1)),
        )

        # Known server index succeeds and transitions to SERVER_SELECTED
        writer.write(encode_frame(make_select_server_payload(2)))
        await writer.drain()
        self.assertEqual(
            await self._recv_frame(reader),
            bytes((PROTOCOL_FAMILY_LOGIN, CMD_SELECT_SERVER_RESPONSE, SelectServerStatus.SUCCESS)),
        )
        self.assertEqual(gw.last_login_session.state, ConnectionState.SERVER_SELECTED)

        # Parsed account metadata remains useful; unused stack bytes and digests stay private.
        parsed_events = [r for r in handler.records if r.get("event") == "parsed_login_request"]
        self.assertEqual(len(parsed_events), 2)
        self.assertEqual(parsed_events[-1]["account"], "alice")
        self.assertEqual(parsed_events[-1]["magic_hex"], "0x77de8089")
        self.assertNotIn("account_trailing_hex", parsed_events[-1]["unverified_fields"])
        self.assertNotIn("password_md5", parsed_events[-1])

    async def test_push_server_state_after_login_mode(self) -> None:
        gw, _ = await self._start_gateway(push_server_state_on_login=True,
                                        servers=GatewayConfig().servers)
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        self.addAsyncCleanup(self._close_writer, writer)

        writer.write(encode_frame(make_login_payload("bob", "pass")))
        await writer.drain()
        login_resp = await self._recv_frame(reader)
        pushed_state = await self._recv_frame(reader)
        self.assertEqual(login_resp, b"\x01\x06\x00")
        self.assertEqual(pushed_state, b"\x01\x0a\x01\x00\x01\x00\x01")

    async def test_unknown_command_does_not_crash_and_keeps_connection_alive(self) -> None:
        gw, handler = await self._start_gateway()
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_login_port)
        self.addAsyncCleanup(self._close_writer, writer)

        # Send unknown protocol family, unknown command in family 0x01, and 1-byte packet
        writer.write(encode_frame(b"\x99\x01\xde\xad\xbe\xef"))
        writer.write(encode_frame(b"\x01\xfe\x12\x34"))
        writer.write(encode_frame(b"\x7f"))
        # Follow immediately with valid 0x00/0x01 ping echo and 0x01/0x09 state query
        ping = bytes((PROTOCOL_FAMILY_SYSTEM, CMD_SYSTEM_PING_ECHO)) + b"\x11\x22\x33\x44"
        writer.write(encode_frame(ping))
        writer.write(encode_frame(bytes((PROTOCOL_FAMILY_LOGIN, CMD_SERVER_STATE_REQUEST))))
        await writer.drain()

        self.assertEqual(await self._recv_frame(reader), ping)
        self.assertEqual(
            await self._recv_frame(reader),
            struct.pack("<BBHHBHB", 0x01, 0x0A, 2, 1, 0, 2, 1),
        )

        unknown_events = [
            r
            for r in handler.records
            if r.get("event") in ("unknown_packet", "unknown_login_command", "short_packet_ignored")
        ]
        self.assertEqual(len(unknown_events), 3)

    async def test_enginecore_game_handshake_conservative_and_redirect(self) -> None:
        # 1. Conservative default (no game_redirect_target): logs 0x01/0x01, sends no fabricated reply
        gw, handler = await self._start_gateway(game_port=0)
        assert gw.bound_game_port is not None
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
        self.addAsyncCleanup(self._close_writer, writer)

        game_auth = make_login_payload(
            "engine_user",
            "engine_pw",
            command=CMD_GAME_AUTH_REQUEST,
            field_08=1,
        )
        writer.write(encode_frame(game_auth))
        # Also send ping right after so we can synchronize and prove no fabricated reply preceded it
        ping = b"\x00\x01ok"
        writer.write(encode_frame(ping))
        await writer.drain()
        self.assertEqual(await self._recv_frame(reader), ping)

        assert gw.last_game_session is not None
        assert gw.last_game_session.last_game_auth is not None
        self.assertEqual(gw.last_game_session.last_game_auth.account, "engine_user")
        self.assertEqual(gw.last_game_session.last_game_auth.field_08_u16, 1)
        self.assertEqual(gw.last_game_session.last_game_auth.magic, EXPECTED_LOGIN_MAGIC)

        # 2. Explicit redirect mode: emits proven 68-byte 0x01/0x03 and parses 54-byte 0x02/0x01
        gw2, _ = await self._start_gateway(
            game_port=0,
            game_redirect_target=("127.0.0.1", 7004),
            accept_gateway_auth=True,
        )
        assert gw2.bound_game_port is not None
        r2, w2 = await asyncio.open_connection("127.0.0.1", gw2.bound_game_port)
        self.addAsyncCleanup(self._close_writer, w2)

        w2.write(encode_frame(game_auth))
        await w2.drain()
        redir = await self._recv_frame(r2)
        self.assertEqual(len(redir), 68)
        self.assertEqual(redir, build_game_redirect_response("127.0.0.1", 7004, "engine_user"))
        self.assertEqual(redir[0], PROTOCOL_FAMILY_LOGIN)
        self.assertEqual(redir[1], CMD_GAME_AUTH_REDIRECT)
        self.assertEqual(struct.unpack_from("<H", redir, 2)[0], 7004)

        w2.write(encode_frame(make_gateway_auth_payload("engine_user")))
        await w2.drain()
        gateway_ok = await self._recv_frame(r2)
        decoded_gateway_ok = GatewayLoginSuccessResponse.decode(gateway_ok)
        self.assertGreater(decoded_gateway_ok.server_time_ms, 0)
        w2.write(encode_frame(ping))
        await w2.drain()
        self.assertEqual(await self._recv_frame(r2), ping)
        assert gw2.last_game_session is not None
        assert gw2.last_game_session.last_gateway_auth is not None
        self.assertEqual(gw2.last_game_session.last_gateway_auth.account_or_token, "engine_user")
        self.assertEqual(gw2.last_game_session.last_gateway_auth.magic, EXPECTED_GATEWAY_MAGIC)
        assert gw2.last_game_session.postauth_machine is not None
        self.assertEqual(
            gw2.last_game_session.postauth_machine.phase,
            PostAuthPhase.AWAITING_CHAR_LIST,
        )

    async def test_postauth_existing_character_reaches_hall(self) -> None:
        gw, handler = await self._start_gateway(
            game_port=0,
            accept_gateway_auth=True,
            postauth_character_name="OldHero",
            postauth_character_id=777,
            postauth_landing="hall",
        )
        assert gw.bound_game_port is not None
        reader, writer = await asyncio.open_connection("127.0.0.1", gw.bound_game_port)
        self.addAsyncCleanup(self._close_writer, writer)

        writer.write(encode_frame(make_gateway_auth_payload("engine_user")))
        await writer.drain()
        GatewayLoginSuccessResponse.decode(await self._recv_frame(reader))

        writer.write(encode_frame(CharListRequest().encode()))
        await writer.drain()
        char_list_raw = await self._recv_frame(reader)
        char_list = CharListResponse.decode(char_list_raw)
        self.assertEqual(len(char_list.entries), 1)
        self.assertEqual(char_list.entries[0].char_id, 777)
        self.assertEqual(char_list.entries[0].char_name, "OldHero")

        writer.write(encode_frame(SelectCharRequest(char_id=777).encode()))
        await writer.drain()
        landing = [await self._recv_frame(reader) for _ in range(5)]
        self.assertEqual(
            [(payload[0], payload[1]) for payload in landing],
            [(0x07, 0x01), (0x07, 0x03), (0x02, 0x07), (0x0E, 0x06), (0x02, 0x0D)],
        )
        for payload in landing:
            decode_packet(payload, PacketDirection.S2C)

        assert gw.last_game_session is not None
        assert gw.last_game_session.postauth_machine is not None
        self.assertEqual(gw.last_game_session.postauth_machine.phase, PostAuthPhase.HALL)
        transitions = [r for r in handler.records if r.get("event") == "postauth_transition"]
        self.assertEqual(transitions[-1]["phase_after"], "HALL")

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


if __name__ == "__main__":
    unittest.main()
