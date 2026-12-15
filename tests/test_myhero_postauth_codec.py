"""Unit tests for server.myhero_postauth_codec.

Covers framing, endianness, exact wire lengths, command bytes, boundary errors,
safe unknown/skeleton logging without fabrication, and complete synthetic
post-auth state sequences (both no-char -> CharCreate -> CharSelect -> Square
and existing-char -> CharSelect -> Hall).
"""

from __future__ import annotations

import logging
import struct
import unittest
import zlib

from server.myhero_postauth_codec import (
    CHAR_LIST_ENTRY_SIZE,
    CharListEntry,
    CharListRequest,
    CharListResponse,
    CharacterRecord,
    CreateCharRequest,
    CreateCharResponse,
    CreateCharStatus,
    CreateRoomErrorResponse,
    DailySignStateResponse,
    DisconnectNotifyRequest,
    EmptyRoomListResponse,
    EnterHallCommand,
    EnterHallRequest,
    EnterRoomErrorResponse,
    EnterRoomRequest,
    EnterSquareCommand,
    EnterSquareRequest,
    FAMILY_DISPATCH_TABLE,
    FRAME_FLAG_ZLIB,
    FastSelectRoomRequest,
    FrameStreamDecoder,
    GATEWAY_LOGIN_MAGIC,
    GameProcType,
    GatewayLoginErrorCode,
    GatewayLoginErrorResponse,
    GatewayLoginRequest,
    GatewayLoginSuccessResponse,
    MainUserDataCommand,
    PacketDirection,
    PostAuthPhase,
    PostAuthSessionMachine,
    ProtocolDecodeError,
    ProtocolEncodeError,
    QueryDailySignRequest,
    ReturnToLoginRequest,
    SceneLoadDataType,
    ScenePlayerPosCommand,
    SceneSyncAckRequest,
    SceneSyncFinishCommand,
    SelectCharRequest,
    ServerTimeSyncCommand,
    SetRoleNameOp,
    SetRoleNameRequest,
    SetRoleNameResponse,
    SexType,
    UnknownPostAuthPacket,
    UserCombatStatsCommand,
    decode_frame,
    decode_packet,
    encode_frame,
)


class _ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class TestFraming(unittest.TestCase):
    def test_uncompressed_and_zlib_roundtrip(self) -> None:
        payload = GatewayLoginSuccessResponse(server_time_ms=0x0102030405060708).encode()
        raw_frame = encode_frame(payload, compress=False)
        self.assertEqual(raw_frame[:4], struct.pack("<I", len(payload)))
        decoded, consumed, was_compressed = decode_frame(raw_frame)
        self.assertEqual(decoded, payload)
        self.assertEqual(consumed, 4 + len(payload))
        self.assertFalse(was_compressed)

        z_frame = encode_frame(payload, compress=True)
        header = struct.unpack_from("<I", z_frame, 0)[0]
        self.assertTrue(header & FRAME_FLAG_ZLIB)
        self.assertEqual(header & 0x00FFFFFF, len(z_frame) - 4)
        decoded_z, consumed_z, was_z = decode_frame(z_frame)
        self.assertEqual(decoded_z, payload)
        self.assertEqual(consumed_z, len(z_frame))
        self.assertTrue(was_z)

    def test_stream_decoder_partial_and_coalesced_frames(self) -> None:
        p1 = CharListRequest().encode()
        p2 = SelectCharRequest(char_id=0x11223344).encode()
        wire = encode_frame(p1) + encode_frame(p2, compress=True)

        dec = FrameStreamDecoder()
        self.assertEqual(dec.feed(wire[:3]), [])
        self.assertEqual(dec.buffered_bytes, 3)
        self.assertEqual(dec.feed(wire[3:7]), [p1])
        self.assertEqual(dec.feed(wire[7:]), [p2])
        self.assertEqual(dec.buffered_bytes, 0)

    def test_framing_boundaries_and_corrupt_zlib(self) -> None:
        with self.assertRaises(ProtocolDecodeError):
            decode_frame(b"\x02\x00\x00")
        with self.assertRaises(ProtocolDecodeError):
            decode_frame(struct.pack("<I", 10) + b"\x00" * 5)
        with self.assertRaises(ProtocolDecodeError):
            decode_frame(struct.pack("<I", 0x200000), max_payload_size=0x1000)
        corrupt_z = struct.pack("<I", 4 | FRAME_FLAG_ZLIB) + b"\xde\xad\xbe\xef"
        with self.assertRaises(ProtocolDecodeError):
            decode_frame(corrupt_z)
        # Decompressed bomb capped by max_payload_size
        big_z = zlib.compress(b"A" * 4096)
        with self.assertRaises(ProtocolDecodeError):
            decode_frame(
                struct.pack("<I", len(big_z) | FRAME_FLAG_ZLIB) + big_z,
                max_payload_size=1024,
            )


class TestClosedPacketLayouts(unittest.TestCase):
    def test_dispatch_table_baseline_correction(self) -> None:
        # Family 0x02 -> 0xC6F (+0x14), Family 0x03 -> 0xC6E (+0x10)
        self.assertEqual(FAMILY_DISPATCH_TABLE[0x02], (0xC6F, 0x14))
        self.assertEqual(FAMILY_DISPATCH_TABLE[0x03], (0xC6E, 0x10))

    def test_family_02_exact_lengths_and_endianness(self) -> None:
        req = GatewayLoginRequest(ticket=b"TICKET_12345")
        raw = req.encode()
        self.assertEqual(len(raw), 54)
        self.assertEqual(raw[:2], b"\x02\x01")
        self.assertEqual(struct.unpack_from("<I", raw, 2)[0], GATEWAY_LOGIN_MAGIC)
        self.assertEqual(raw[6:18], b"TICKET_12345")
        self.assertEqual(raw[18:], b"\x00" * 36)
        dec_req = decode_packet(raw, PacketDirection.C2S)
        self.assertIsInstance(dec_req, GatewayLoginRequest)
        assert isinstance(dec_req, GatewayLoginRequest)
        self.assertEqual(dec_req.ticket_cstring, "TICKET_12345")

        err = GatewayLoginErrorResponse(error_code=GatewayLoginErrorCode.ERR_2_UI_1B)
        self.assertEqual(err.encode(), b"\x02\x02\x02")
        self.assertEqual(decode_packet(b"\x02\x02\x02", PacketDirection.S2C), err)

        ok = GatewayLoginSuccessResponse(server_time_ms=0x1122334455667788)
        ok_raw = ok.encode()
        self.assertEqual(len(ok_raw), 10)
        self.assertEqual(ok_raw, b"\x02\x03\x88\x77\x66\x55\x44\x33\x22\x11")
        self.assertEqual(decode_packet(ok_raw, PacketDirection.S2C), ok)

        self.assertEqual(EnterSquareRequest().encode(), b"\x02\x04")
        self.assertEqual(EnterSquareCommand(init_flag=1).encode(), b"\x02\x05\x01")
        self.assertEqual(EnterHallRequest().encode(), b"\x02\x06")
        self.assertEqual(EnterHallCommand().encode(), b"\x02\x07")
        self.assertEqual(ReturnToLoginRequest().encode(), b"\x02\x08")
        self.assertEqual(DisconnectNotifyRequest().encode(), b"\x02\x0e")

        ts = ServerTimeSyncCommand(server_time_ms=1700000000123, sync_param=0x01020304)
        ts_raw = ts.encode()
        self.assertEqual(len(ts_raw), 14)
        self.assertEqual(ts_raw[:2], b"\x02\x0a")
        self.assertEqual(struct.unpack_from("<QI", ts_raw, 2), (1700000000123, 0x01020304))
        self.assertEqual(decode_packet(ts_raw, PacketDirection.S2C), ts)

        sync_hall = SceneSyncFinishCommand(load_data_type=SceneLoadDataType.HALL)
        self.assertEqual(sync_hall.encode(), b"\x02\x0d\x00")
        sync_sq = SceneSyncFinishCommand(load_data_type=SceneLoadDataType.SQUARE_OR_SCENE)
        self.assertEqual(sync_sq.encode(), b"\x02\x0d\x01")

    def test_family_03_character_packets(self) -> None:
        self.assertEqual(CharListRequest().encode(), b"\x03\x0a")

        empty_list = CharListResponse(entries=())
        self.assertEqual(empty_list.encode(), b"\x03\x01\x00")
        self.assertEqual(decode_packet(b"\x03\x01\x00", PacketDirection.S2C), empty_list)

        entry = CharListEntry(char_id=0x000186A1, char_name="勇士A", byte_36=SexType.FEMALE)
        one_list = CharListResponse(entries=(entry,))
        raw = one_list.encode()
        self.assertEqual(len(raw), 3 + CHAR_LIST_ENTRY_SIZE)
        self.assertEqual(len(raw), 40)
        self.assertEqual(raw[:3], b"\x03\x01\x01")
        self.assertEqual(struct.unpack_from("<I", raw, 3)[0], 0x000186A1)
        self.assertEqual(raw[39], SexType.FEMALE)
        self.assertEqual(decode_packet(raw, PacketDirection.S2C), one_list)

        # Two entries -> 3 + 74 = 77 bytes
        two_list = CharListResponse(
            entries=(
                CharListEntry(char_id=1, char_name="Alpha", byte_36=1),
                CharListEntry(char_id=2, char_name="Beta", byte_36=2),
            )
        )
        self.assertEqual(len(two_list.encode()), 77)
        self.assertEqual(decode_packet(two_list.encode(), PacketDirection.S2C), two_list)

        c_req = CreateCharRequest(sex=SexType.FEMALE)
        self.assertEqual(c_req.encode(), b"\x03\x02\x02")
        self.assertEqual(decode_packet(b"\x03\x02\x02", PacketDirection.C2S), c_req)

        c_rsp = CreateCharResponse(status=CreateCharStatus.OK)
        self.assertEqual(c_rsp.encode(), b"\x03\x03\x00")
        self.assertEqual(decode_packet(b"\x03\x03\x00", PacketDirection.S2C), c_rsp)

        s_req = SelectCharRequest(char_id=0x12345678)
        self.assertEqual(s_req.encode(), b"\x03\x06\x78\x56\x34\x12")
        self.assertEqual(decode_packet(s_req.encode(), PacketDirection.C2S), s_req)

    def test_family_04_and_07_and_0e_packets(self) -> None:
        pos = ScenePlayerPosCommand(
            char_id=10001,
            pos_x=1.5,
            pos_y=2.25,
            pos_z=-3.75,
            f32_at_12=0.5,
            u32_at_16=7,
            f32_at_1a=1.0,
            u8_at_1e=2,
            u32_at_1f=0xAA,
            u32_at_23=0xBB,
        )
        pos_raw = pos.encode()
        self.assertEqual(len(pos_raw), 39)
        self.assertEqual(pos_raw[:2], b"\x04\x01")
        self.assertEqual(decode_packet(pos_raw, PacketDirection.S2C), pos)
        self.assertEqual(SceneSyncAckRequest().encode(), b"\x04\x1a")

        user = MainUserDataCommand(
            char_id=10001,
            char_name="疯狂勇士",
            sex=SexType.MALE,
            u16_at_27=12,
            u16_at_29=34,
            u32_at_2b=500,
            u32_at_2f=600,
            anti_addiction_flag=1,
            u32_at_34=700,
            u32_at_38=800,
        )
        user_raw = user.encode()
        self.assertEqual(len(user_raw), 60)
        self.assertEqual(user_raw[:2], b"\x07\x01")
        self.assertEqual(user_raw[0x26], SexType.MALE)
        self.assertEqual(struct.unpack_from("<H", user_raw, 0x27)[0], 12)
        self.assertEqual(user_raw[0x33], 1)
        self.assertEqual(struct.unpack_from("<I", user_raw, 0x38)[0], 800)
        self.assertEqual(decode_packet(user_raw, PacketDirection.S2C), user)

        stats = UserCombatStatsCommand(10, 5, 3, 20, 40, 1, 2)
        stats_raw = stats.encode()
        self.assertEqual(len(stats_raw), 30)
        self.assertEqual(stats_raw[:2], b"\x07\x03")
        self.assertEqual(decode_packet(stats_raw, PacketDirection.S2C), stats)

        name_req = SetRoleNameRequest(op_type=SetRoleNameOp.LOGIN_CREATE, param=0, name="Hero01")
        name_raw = name_req.encode()
        self.assertEqual(len(name_raw), 39)
        self.assertEqual(name_raw[:7], b"\x07\x22\x01\x00\x00\x00\x00")
        self.assertEqual(decode_packet(name_raw, PacketDirection.C2S), name_req)

        name_rsp = SetRoleNameResponse(op_type=SetRoleNameOp.RENAME_2, status=1)
        self.assertEqual(name_rsp.encode(), b"\x07\x23\x02\x01")
        self.assertEqual(decode_packet(b"\x07\x23\x02\x01", PacketDirection.S2C), name_rsp)

        self.assertEqual(QueryDailySignRequest().encode(), b"\x07\x60")
        sign_rsp = DailySignStateResponse(sign_days=3, signed_today=1, u8_at_04=0)
        self.assertEqual(sign_rsp.encode(), b"\x07\x62\x03\x01\x00")
        self.assertEqual(decode_packet(b"\x07\x62\x03\x01\x00", PacketDirection.S2C), sign_rsp)

        self.assertEqual(CreateRoomErrorResponse(error_code=5).encode(), b"\x0e\x01\x05")
        er_no_pw = EnterRoomRequest(room_id=42, password=b"")
        self.assertEqual(er_no_pw.encode(), b"\x0e\x02\x2a\x00\x00\x00\x00")
        self.assertEqual(decode_packet(er_no_pw.encode(), PacketDirection.C2S), er_no_pw)

        er_pw = EnterRoomRequest(room_id=42, password=b"1234")
        self.assertEqual(er_pw.encode(), b"\x0e\x02\x2a\x00\x00\x00\x041234")
        self.assertEqual(decode_packet(er_pw.encode(), PacketDirection.C2S), er_pw)

        er_err = EnterRoomErrorResponse(room_id=42, error_code=3)
        self.assertEqual(er_err.encode(), b"\x0e\x04\x2a\x00\x00\x00\x03")
        self.assertEqual(decode_packet(er_err.encode(), PacketDirection.S2C), er_err)

        empty_rooms = EmptyRoomListResponse(game_mode=2, append_flag=0)
        self.assertEqual(empty_rooms.encode(), b"\x0e\x06\x02\x00\x00\x00")
        self.assertEqual(decode_packet(b"\x0e\x06\x02\x00\x00\x00", PacketDirection.S2C), empty_rooms)
        self.assertEqual(FastSelectRoomRequest().encode(), b"\x0e\x0e")

    def test_boundaries_and_validation_errors(self) -> None:
        # Payload shorter than 2 bytes
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x02", PacketDirection.S2C)

        # Truncated and trailing-byte variants of closed packets
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x02\x03\x00\x00", PacketDirection.S2C)
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x03\x0a\x00", PacketDirection.C2S)
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x03\x01\x01" + b"\x00" * 36, PacketDirection.S2C)
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x07\x01" + b"\x00" * 57, PacketDirection.S2C)
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x0e\x02\x01\x00\x00\x00\x03ab", PacketDirection.C2S)

        # Invalid sex in 03 02 / 07 01
        with self.assertRaises(ProtocolEncodeError):
            CreateCharRequest(sex=0).encode()
        with self.assertRaises(ProtocolDecodeError):
            decode_packet(b"\x03\x02\x03", PacketDirection.C2S)
        with self.assertRaises(ProtocolEncodeError):
            MainUserDataCommand(char_id=1, char_name="A", sex=0).encode()

        # Oversize name / ticket / integer range
        with self.assertRaises(ProtocolEncodeError):
            CharListEntry(char_id=1, char_name="A" * 32).encode()
        with self.assertRaises(ProtocolEncodeError):
            GatewayLoginRequest(ticket=b"X" * 49).encode()
        with self.assertRaises(ProtocolEncodeError):
            SelectCharRequest(char_id=-1).encode()

    def test_unknown_and_skeleton_packets_logged_without_fabrication(self) -> None:
        logger = logging.getLogger("test.postauth.unknown")
        handler = _ListLogHandler()
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        try:
            # Legacy mistaken S2C 02 01 00 is flagged explicitly as unclosed/ignored
            legacy = decode_packet(b"\x02\x01\x00", PacketDirection.S2C, logger=logger)
            self.assertIsInstance(legacy, UnknownPostAuthPacket)
            assert isinstance(legacy, UnknownPostAuthPacket)
            self.assertEqual(legacy.note, "baseline_invalid_02_01_ignored_by_client")

            # Partially analyzed IntoScene 04 14 returns skeleton metadata
            into_scene = decode_packet(b"\x04\x14\x01\x00\x03", PacketDirection.S2C, logger=logger)
            self.assertIsInstance(into_scene, UnknownPostAuthPacket)
            assert isinstance(into_scene, UnknownPostAuthPacket)
            self.assertIsNotNone(into_scene.skeleton_spec)
            assert into_scene.skeleton_spec is not None
            self.assertEqual(into_scene.skeleton_spec.handler_va, "0x1008245e")

            # Non-empty S2C 0e 06 (count=1) is NOT fabricated; routed to skeleton
            non_empty_rooms = decode_packet(
                b"\x0e\x06\x00\x00\x01\x00" + b"\x00" * 0x33,
                PacketDirection.S2C,
                logger=logger,
            )
            self.assertIsInstance(non_empty_rooms, UnknownPostAuthPacket)
            assert isinstance(non_empty_rooms, UnknownPostAuthPacket)
            self.assertIn("non_empty_room_list_unclosed", non_empty_rooms.note)

            # C2S 0e 00 CreateRoom (81B) is routed to skeleton
            create_room = decode_packet(
                b"\x0e\x00" + b"\x00" * 79,
                PacketDirection.C2S,
                logger=logger,
            )
            self.assertIsInstance(create_room, UnknownPostAuthPacket)
            self.assertEqual(len(handler.messages), 4)
        finally:
            logger.removeHandler(handler)


class TestSyntheticPostAuthSequences(unittest.TestCase):
    def test_no_char_create_to_square_and_switch_to_hall_sequence(self) -> None:
        """Full synthetic sequence: 02 01 -> 02 03 -> 03 0a -> 03 01(0) -> 03 02 ->
        03 03(0) -> 03 0a -> 03 01(1) -> 03 06 -> 07 01 + 07 03 + 02 05 01 + 04 01 + 02 0d 01
        -> 07 60 -> 07 62 -> 04 1a -> 02 06 -> 02 07 + 0e 06(0) + 02 0d 00 -> 02 08.
        """
        machine = PostAuthSessionMachine(
            target_landing=GameProcType.SQUARE,
            character=None,
            default_char_id=20002,
            default_char_name="NewHero",
            server_time_ms=1700001234567,
        )

        # Step 1: Client sends Stage-2 GatewayLogin (02 01)
        out = machine.handle_c2s_payload(GatewayLoginRequest(ticket=b"SESS_OK").encode())
        self.assertEqual(out, [GatewayLoginSuccessResponse(server_time_ms=1700001234567)])
        self.assertEqual(machine.phase, PostAuthPhase.AWAITING_CHAR_LIST)

        # Step 2: Client auto-sends CharListRequest (03 0a); account has no char -> 03 01 00
        out = machine.handle_c2s_payload(CharListRequest().encode())
        self.assertEqual(out, [CharListResponse(entries=())])
        self.assertEqual(machine.phase, PostAuthPhase.CHAR_CREATE)

        # Step 3: Client in GamePro_CharCreate confirms Female -> C2S 03 02 02 -> S2C 03 03 00
        out = machine.handle_c2s_payload(CreateCharRequest(sex=SexType.FEMALE).encode())
        self.assertEqual(out, [CreateCharResponse(status=CreateCharStatus.OK)])
        self.assertEqual(machine.phase, PostAuthPhase.AWAITING_CHAR_LIST)

        # Step 4: Client auto-sends 03 0a after 03 03 00 -> S2C 03 01 (num=1, 40B)
        out = machine.handle_c2s_payload(CharListRequest().encode())
        self.assertEqual(len(out), 1)
        self.assertIsInstance(out[0], CharListResponse)
        assert isinstance(out[0], CharListResponse)
        self.assertEqual(len(out[0].encode()), 40)
        self.assertEqual(out[0].entries[0].char_id, 20002)
        self.assertEqual(out[0].entries[0].byte_36, SexType.FEMALE)
        self.assertEqual(machine.phase, PostAuthPhase.CHAR_SELECT)

        # Step 5: GamePro_CharSelect auto-sends SelectCharRequest (03 06)
        out = machine.handle_c2s_payload(SelectCharRequest(char_id=20002).encode())
        self.assertEqual(
            [type(p) for p in out],
            [
                MainUserDataCommand,
                UserCombatStatsCommand,
                EnterSquareCommand,
                ScenePlayerPosCommand,
                SceneSyncFinishCommand,
            ],
        )
        assert isinstance(out[0], MainUserDataCommand)
        assert isinstance(out[2], EnterSquareCommand)
        assert isinstance(out[4], SceneSyncFinishCommand)
        self.assertEqual(out[0].sex, SexType.FEMALE)
        self.assertEqual(out[2].init_flag, 1)
        self.assertEqual(out[4].load_data_type, SceneLoadDataType.SQUARE_OR_SCENE)
        self.assertEqual(machine.phase, PostAuthPhase.SQUARE)

        # Step 6: First GamePro_Square::Enter auto-sends 07 60; 02 0d 01 auto-sends 04 1a
        self.assertEqual(
            machine.handle_c2s_payload(QueryDailySignRequest().encode()),
            [DailySignStateResponse(sign_days=0, signed_today=0, u8_at_04=0)],
        )
        self.assertEqual(machine.handle_c2s_payload(SceneSyncAckRequest().encode()), [])
        self.assertTrue(machine.scene_sync_acked)

        # Step 7: Client switches Square -> Hall (02 06)
        out = machine.handle_c2s_payload(EnterHallRequest().encode())
        self.assertEqual(
            out,
            [
                EnterHallCommand(),
                EmptyRoomListResponse(game_mode=0, append_flag=0),
                SceneSyncFinishCommand(load_data_type=SceneLoadDataType.HALL),
            ],
        )
        self.assertEqual(machine.phase, PostAuthPhase.HALL)

        # Step 8: Unclosed C2S 0e 00 CreateRoom is safely recorded without forging packets
        self.assertEqual(machine.handle_c2s_payload(b"\x0e\x00" + b"\x00" * 79), [])
        self.assertEqual(len(machine.unknown_packets), 1)
        self.assertEqual((machine.unknown_packets[0].family, machine.unknown_packets[0].command), (0x0E, 0x00))

        # Step 9: Clean logout via 02 08
        self.assertEqual(machine.handle_c2s_payload(ReturnToLoginRequest().encode()), [])
        self.assertEqual(machine.phase, PostAuthPhase.DISCONNECTED)

    def test_existing_char_framed_wire_direct_to_hall(self) -> None:
        """Wire-level framed test: 02 01 -> 03 0a -> 03 06 -> Hall in one TCP stream."""
        machine = PostAuthSessionMachine(
            target_landing=GameProcType.HALL,
            character=CharacterRecord(char_id=777, char_name="OldHero", sex=SexType.MALE),
            send_combat_stats=False,
        )
        c2s_wire = (
            encode_frame(GatewayLoginRequest(ticket=b"EXISTING_TICKET").encode())
            + encode_frame(CharListRequest().encode())
            + encode_frame(SelectCharRequest(char_id=777).encode())
        )
        s2c_wire = machine.handle_c2s_frames(c2s_wire)
        payloads = FrameStreamDecoder().feed(s2c_wire)
        decoded = [decode_packet(p, PacketDirection.S2C) for p in payloads]

        self.assertEqual(
            [type(p) for p in decoded],
            [
                GatewayLoginSuccessResponse,
                CharListResponse,
                MainUserDataCommand,
                EnterHallCommand,
                EmptyRoomListResponse,
                SceneSyncFinishCommand,
            ],
        )
        self.assertEqual(machine.phase, PostAuthPhase.HALL)

    def test_bad_magic_and_naming_and_hall_to_square_and_unclosed_room_join(self) -> None:
        """Exercises 02 02 auth error, 07 22/07 23 naming, 02 04 Hall->Square, and safe 0e 02 handling."""
        machine = PostAuthSessionMachine(target_landing=GameProcType.HALL)

        # Bad magic in 02 01 -> S2C 02 02 error (3B), stays in AWAITING_GATEWAY_LOGIN
        err_out = machine.handle_c2s_payload(
            GatewayLoginRequest(ticket=b"BAD", magic=0x12345678).encode()
        )
        self.assertEqual(
            err_out,
            [GatewayLoginErrorResponse(error_code=GatewayLoginErrorCode.ERR_0_UI_1A)],
        )
        self.assertEqual(machine.phase, PostAuthPhase.AWAITING_GATEWAY_LOGIN)

        # Valid login -> no char -> 07 22 LoginCreate name -> 03 02 sex -> 03 0a -> 03 06 -> Hall
        machine.handle_c2s_payload(GatewayLoginRequest(ticket=b"GOOD").encode())
        machine.handle_c2s_payload(CharListRequest().encode())
        self.assertEqual(machine.phase, PostAuthPhase.CHAR_CREATE)

        name_out = machine.handle_c2s_payload(
            SetRoleNameRequest(op_type=SetRoleNameOp.LOGIN_CREATE, param=0, name="勇士测试").encode()
        )
        self.assertEqual(name_out, [SetRoleNameResponse(op_type=SetRoleNameOp.LOGIN_CREATE, status=1)])
        machine.handle_c2s_payload(CreateCharRequest(sex=SexType.MALE).encode())
        char_list = machine.handle_c2s_payload(CharListRequest().encode())
        assert isinstance(char_list[0], CharListResponse)
        self.assertEqual(char_list[0].entries[0].char_name, "勇士测试")

        machine.handle_c2s_payload(SelectCharRequest(char_id=machine.default_char_id).encode())
        self.assertEqual(machine.phase, PostAuthPhase.HALL)

        # Closed C2S 0e 02 EnterRoom does NOT fabricate unclosed IntoScene/PrepareRoom packets
        self.assertEqual(
            machine.handle_c2s_payload(EnterRoomRequest(room_id=9, password=b"").encode()),
            [],
        )
        self.assertEqual(len(machine.unknown_packets), 1)
        self.assertEqual(
            machine.unknown_packets[0].note,
            "closed_request_but_downstream_room_transition_unclosed",
        )

        # Hall -> Square switch via C2S 02 04
        sq_out = machine.handle_c2s_payload(EnterSquareRequest().encode())
        self.assertEqual(
            [type(p) for p in sq_out],
            [EnterSquareCommand, ScenePlayerPosCommand, SceneSyncFinishCommand],
        )
        self.assertEqual(machine.phase, PostAuthPhase.SQUARE)

        # Disconnect notify 02 0e
        self.assertEqual(machine.handle_c2s_payload(DisconnectNotifyRequest().encode()), [])
        self.assertEqual(machine.phase, PostAuthPhase.DISCONNECTED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
