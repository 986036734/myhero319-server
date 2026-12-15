"""Unit tests for MyHero Hall room list (S2C 0e/06, 0e/45, 0e/46) and room join
(C2S 0e/02 & S2C 0e/04) codec and legacy EngineCore.dll byte anchors.
"""

from __future__ import annotations

from pathlib import Path
import struct
import unittest

from server import myhero_postauth_codec as postauth
from server.myhero_room_list_codec import (
    ENTER_ROOM_ERROR_CATALOG,
    EmptyRoomListResponse,
    EnterRoomErrorCode,
    EnterRoomErrorResponse,
    EnterRoomRequest,
    GameChannelType,
    MAX_ENTER_ROOM_PASSWORD_BYTES,
    ProtocolDecodeError,
    ProtocolEncodeError,
    ROOM_LIST_ENTRY_SIZE,
    ROOM_LIST_HEADER_SIZE,
    ROOM_LIST_PAGE_SIZE,
    RoomListEntry,
    RoomListRemoveCommand,
    RoomListResponse,
    RoomListUpsertCommand,
    RoomState,
    build_enter_room_error,
    decode_enter_room_password_utf8,
    decode_enter_room_request,
    decode_utf8_fixed_room_name,
    describe_enter_room_error,
    encode_enter_room_request,
    encode_utf8_fixed_room_name,
    paginate_room_list,
)
from tools.recover_myhero_room_list import (
    DEFAULT_DLL,
    DEFAULT_V3_DIR,
    recover_v3_tables_and_roomlist_lua,
    verify_binary_evidence,
)


class TestRoomList0e06Codec(unittest.TestCase):
    def test_empty_list_matches_postauth_empty_room_list_response(self) -> None:
        for ch in (GameChannelType.NONE, GameChannelType.NEWER, GameChannelType.PRIMER):
            for append in (0, 1):
                new_wire = RoomListResponse(
                    channel_type=ch, entries=(), append_flag=append
                ).encode()
                old_wire = EmptyRoomListResponse(
                    game_mode=int(ch), append_flag=append
                ).encode()
                self.assertEqual(new_wire, old_wire)
                self.assertEqual(len(new_wire), ROOM_LIST_HEADER_SIZE)
                decoded = RoomListResponse.decode(new_wire)
                self.assertEqual(decoded.channel_type, int(ch))
                self.assertEqual(decoded.append_flag, append)
                self.assertEqual(decoded.entries, ())

    def test_no_implicit_enum0_defaults(self) -> None:
        with self.assertRaises(TypeError):
            RoomListResponse()  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            RoomListEntry(  # type: ignore[call-arg]
                room_id=1,
                room_name="Room",
                map_id=1,
                has_password=False,
                cur_players=1,
                max_players=8,
            )

    def test_exact_single_entry_offsets_and_utf8_name(self) -> None:
        entry = RoomListEntry(
            room_id=0x11223344,
            room_name="乐斗乐斗！",
            map_id=101,
            has_password=True,
            cur_players=3,
            max_players=8,
            room_state=RoomState.WAITING,
            room_label_item_id=0x5566,
            unread_u8_at_24=0xAA,
            unread_bytes_at_2b=b"\x11\x22\x33\x44\x55",
            unread_u8_at_32=0xBB,
        )
        pkt = RoomListResponse(
            channel_type=GameChannelType.NEWER,
            entries=(entry,),
            append_flag=0,
        )
        wire = pkt.encode()
        self.assertEqual(len(wire), ROOM_LIST_HEADER_SIZE + ROOM_LIST_ENTRY_SIZE)
        # Header checks
        self.assertEqual(wire[0:6], struct.pack("<BBBBH", 0x0E, 0x06, 2, 0, 1))
        # Entry slice checks (exact offsets relative to entry base = wire[6:])
        ent = wire[6:]
        self.assertEqual(len(ent), 0x33)
        self.assertEqual(struct.unpack_from("<I", ent, 0x00)[0], 0x11223344)
        expected_name = "乐斗乐斗！".encode("utf-8")
        self.assertEqual(ent[0x04 : 0x04 + len(expected_name)], expected_name)
        self.assertEqual(ent[0x04 + len(expected_name) : 0x24], b"\x00" * (32 - len(expected_name)))
        self.assertEqual(ent[0x24], 0xAA)
        self.assertEqual(struct.unpack_from("<H", ent, 0x25)[0], 101)
        self.assertEqual(ent[0x27], 1)
        self.assertEqual(ent[0x28], 3)
        self.assertEqual(ent[0x29], 8)
        self.assertEqual(ent[0x2A], 0)
        self.assertEqual(ent[0x2B:0x30], b"\x11\x22\x33\x44\x55")
        self.assertEqual(struct.unpack_from("<H", ent, 0x30)[0], 0x5566)
        self.assertEqual(ent[0x32], 0xBB)

        decoded = RoomListResponse.decode(wire)
        self.assertEqual(decoded, pkt)

    def test_multi_entry_and_client_side_pagination(self) -> None:
        # 17 rooms -> 3 pages (8 + 8 + 1), supplied out of room_id order
        entries = tuple(
            RoomListEntry(
                room_id=200 - i,
                room_name=f"房间{i:02d}",
                map_id=1 if i % 2 == 0 else 501,
                has_password=(i % 3 == 0),
                cur_players=(i % 4) + 1,
                max_players=8,
                room_state=RoomState.WAITING if i % 2 == 0 else RoomState.FIGHTING,
            )
            for i in range(17)
        )
        pkt = RoomListResponse(
            channel_type=GameChannelType.PRIMER,
            entries=entries,
            append_flag=1,
        )
        wire = pkt.encode()
        self.assertEqual(len(wire), 6 + 17 * 51)
        decoded = RoomListResponse.decode(wire)
        self.assertEqual(decoded.channel_type, GameChannelType.PRIMER)
        self.assertEqual(decoded.append_flag, 1)
        self.assertEqual(len(decoded.entries), 17)
        self.assertEqual(decoded.entries, entries)

        # Client sorts ascending by room_id and slices 8 per page
        p0, eff0 = paginate_room_list(decoded.entries, 0)
        p1, eff1 = paginate_room_list(decoded.entries, 1)
        p2, eff2 = paginate_room_list(decoded.entries, 2)
        p_wrap, eff_wrap = paginate_room_list(decoded.entries, 3)
        p_neg, eff_neg = paginate_room_list(decoded.entries, -1)

        self.assertEqual((len(p0), eff0), (ROOM_LIST_PAGE_SIZE, 0))
        self.assertEqual((len(p1), eff1), (ROOM_LIST_PAGE_SIZE, 1))
        self.assertEqual((len(p2), eff2), (1, 2))
        self.assertEqual([e.room_id for e in p0], list(range(184, 192)))
        self.assertEqual([e.room_id for e in p2], [200])
        self.assertEqual((eff_wrap, p_wrap), (0, p0))
        self.assertEqual((eff_neg, p_neg), (2, p2))

    def test_utf8_name_boundaries_truncation_and_full_32b_decode(self) -> None:
        # 31 ASCII bytes + NUL fits
        buf31 = encode_utf8_fixed_room_name("A" * 31)
        self.assertEqual(len(buf31), 32)
        self.assertEqual(buf31[31], 0)
        self.assertEqual(decode_utf8_fixed_room_name(buf31), "A" * 31)

        # 32 ASCII bytes rejected by default (require_nul=True)
        with self.assertRaises(ProtocolEncodeError):
            encode_utf8_fixed_room_name("A" * 32)

        # 32 bytes without NUL accepted on decode (MultiByteToWideChar uses explicit cb=0x20)
        raw32 = b"B" * 32
        self.assertEqual(decode_utf8_fixed_room_name(raw32), "B" * 32)

        # Safe UTF-8 codepoint truncation (11 Chinese chars = 33B -> 10 chars = 30B + 2 NULs)
        truncated = encode_utf8_fixed_room_name("由" * 11, allow_truncate=True)
        self.assertEqual(len(truncated), 32)
        self.assertEqual(decode_utf8_fixed_room_name(truncated), "由" * 10)
        self.assertEqual(truncated[30:], b"\x00\x00")

        # Embedded NUL rejected on encode
        with self.assertRaises(ProtocolEncodeError):
            encode_utf8_fixed_room_name("abc\x00def")

        # Invalid UTF-8 rejected on decode
        with self.assertRaises(ProtocolDecodeError):
            decode_utf8_fixed_room_name(b"\xff\xfe\x00" + b"\x00" * 29)

        # Non-zero byte at +0x27 (e.g. 0x05) decodes as has_password=True (cmp != 0)
        base_entry = RoomListEntry(
            room_id=7,
            room_name="PassTest",
            map_id=1,
            has_password=False,
            cur_players=1,
            max_players=4,
            room_state=RoomState.PREPARE_PK,
        ).encode()
        mutated = bytearray(base_entry)
        mutated[0x27] = 0x05
        self.assertTrue(RoomListEntry.decode(bytes(mutated)).has_password)

    def test_decode_error_boundaries_and_trailing_opt_in(self) -> None:
        # Truncated header
        with self.assertRaises(ProtocolDecodeError):
            RoomListResponse.decode(b"\x0e\x06\x02\x00\x00")
        # Header mismatch
        with self.assertRaises(ProtocolDecodeError):
            RoomListResponse.decode(b"\x0e\x05\x02\x00\x00\x00")
        # Count says 2, only 1 entry present
        one = RoomListEntry(
            room_id=1,
            room_name="R1",
            map_id=1,
            has_password=False,
            cur_players=1,
            max_players=8,
            room_state=RoomState.WAITING,
        ).encode()
        with self.assertRaises(ProtocolDecodeError):
            RoomListResponse.decode(struct.pack("<BBBBH", 0x0E, 0x06, 2, 0, 2) + one)
        # Extra trailing byte rejected by default, kept when opted in
        valid_one = struct.pack("<BBBBH", 0x0E, 0x06, 2, 0, 1) + one
        with self.assertRaises(ProtocolDecodeError):
            RoomListResponse.decode(valid_one + b"\x99")
        kept = RoomListResponse.decode(valid_one + b"\x99", allow_trailing=True)
        self.assertEqual(kept.trailing, b"\x99")
        with self.assertRaises(ProtocolEncodeError):
            kept.encode()

    def test_gateway_validation_preconditions(self) -> None:
        good = RoomListEntry(
            room_id=1,
            room_name="HeroRoom",
            map_id=1,
            has_password=False,
            cur_players=1,
            max_players=8,
            room_state=RoomState.WAITING,
        )
        good.validate_for_gateway(valid_hall_map_ids={1, 101, 501})

        # PrepareRoom map 201 rejected when validating against Hall match maps
        bad_map = RoomListEntry(
            room_id=1,
            room_name="HeroRoom",
            map_id=201,
            has_password=False,
            cur_players=1,
            max_players=8,
            room_state=RoomState.WAITING,
        )
        with self.assertRaises(ProtocolEncodeError):
            bad_map.validate_for_gateway(valid_hall_map_ids={1, 101, 501})

        # Nonzero label item rejected unless explicitly allowed
        labeled = RoomListEntry(
            room_id=1,
            room_name="HeroRoom",
            map_id=1,
            has_password=False,
            cur_players=1,
            max_players=8,
            room_state=RoomState.WAITING,
            room_label_item_id=1001,
        )
        with self.assertRaises(ProtocolEncodeError):
            labeled.validate_for_gateway(valid_hall_map_ids={1})
        labeled.validate_for_gateway(valid_hall_map_ids={1}, allow_nonzero_label_item=True)

        # cur_players > max_players rejected
        overfull = RoomListEntry(
            room_id=1,
            room_name="HeroRoom",
            map_id=1,
            has_password=False,
            cur_players=9,
            max_players=8,
            room_state=RoomState.WAITING,
        )
        with self.assertRaises(ProtocolEncodeError):
            overfull.validate_for_gateway()

    def test_live_upsert_0e45_and_remove_0e46(self) -> None:
        entry = RoomListEntry(
            room_id=42,
            room_name="战吧，少年！",
            map_id=501,
            has_password=False,
            cur_players=2,
            max_players=8,
            room_state=RoomState.WAITING,
        )
        upsert = RoomListUpsertCommand(channel_type=GameChannelType.NEWER, entry=entry)
        wire = upsert.encode()
        self.assertEqual(len(wire), 54)
        self.assertEqual(wire[0:3], bytes((0x0E, 0x45, 2)))
        self.assertEqual(RoomListUpsertCommand.decode(wire), upsert)

        with self.assertRaises(ProtocolDecodeError):
            RoomListUpsertCommand.decode(wire[:-1])

        rem = RoomListRemoveCommand(room_id=42)
        rwire = rem.encode()
        self.assertEqual(rwire, struct.pack("<BBI", 0x0E, 0x46, 42))
        self.assertEqual(RoomListRemoveCommand.decode(rwire), rem)
        with self.assertRaises(ProtocolDecodeError):
            RoomListRemoveCommand.decode(rwire + b"\x00")


class TestEnterRoom0e02And0e04Reuse(unittest.TestCase):
    def test_reuses_exact_postauth_classes_without_duplication(self) -> None:
        self.assertIs(EnterRoomRequest, postauth.EnterRoomRequest)
        self.assertIs(EnterRoomErrorResponse, postauth.EnterRoomErrorResponse)
        self.assertIs(EmptyRoomListResponse, postauth.EmptyRoomListResponse)

    def test_enter_room_0e02_no_password_and_password_boundaries(self) -> None:
        # 7B no-password request (Sites 1, 3, 4)
        w0 = encode_enter_room_request(99)
        self.assertEqual(w0, struct.pack("<BBIB", 0x0E, 0x02, 99, 0))
        d0 = decode_enter_room_request(w0)
        self.assertEqual(d0, EnterRoomRequest(room_id=99, password=b""))
        self.assertEqual(decode_enter_room_password_utf8(d0), "")

        # 10B max ASCII password (Site 2: 0x100d26b5 mov edx, 0xa)
        w10 = encode_enter_room_request(99, "1234567890")
        self.assertEqual(len(w10), 17)
        d10 = decode_enter_room_request(w10)
        self.assertEqual(d10.password, b"1234567890")
        self.assertEqual(decode_enter_room_password_utf8(d10), "1234567890")

        # 11B password rejected when client cap is enforced
        with self.assertRaises(ProtocolEncodeError):
            encode_enter_room_request(99, "1" * (MAX_ENTER_ROOM_PASSWORD_BYTES + 1))

        # Client quirk: >10B CP_ACP len with zero-padded trailing bytes after byte 10
        quirky = struct.pack("<BBIB", 0x0E, 0x02, 99, 12) + b"abcdefghij\x00\x00"
        dq = decode_enter_room_request(quirky)
        self.assertEqual(len(dq.password), 12)
        self.assertEqual(decode_enter_room_password_utf8(dq), "abcdefghij")

    def test_enter_room_error_0e04_all_codes_and_swap_8_9(self) -> None:
        self.assertEqual(set(ENTER_ROOM_ERROR_CATALOG.keys()), {1, 2, 3, 4, 5, 6, 7, 8, 9, 14})
        # Verify the proven non-sequential 8 <-> 9 swap!
        self.assertEqual(describe_enter_room_error(8).source_key, "Program_Num_39")
        self.assertEqual(describe_enter_room_error(8).localized_text, "已经结束战斗")
        self.assertEqual(describe_enter_room_error(9).source_key, "Program_Num_38")
        self.assertEqual(describe_enter_room_error(9).localized_text, "正在进行抢宝箱")
        self.assertEqual(describe_enter_room_error(3).ui_action, "open_password_dialog_0x111c_return_0xc80")
        self.assertEqual(describe_enter_room_error(14).source_key, "tableSystemMessageStringInfo[211]")

        for default_code in (0, 10, 11, 12, 13, 15, 255):
            info = describe_enter_room_error(default_code)
            self.assertEqual(info.handler_va, "0x100c2ae4")
            self.assertEqual(info.source_key, "Program_Num_40")

        err_pkt = build_enter_room_error(77, EnterRoomErrorCode.PASSWORD_REQUIRED)
        wire = err_pkt.encode()
        self.assertEqual(wire, struct.pack("<BBIB", 0x0E, 0x04, 77, 3))
        self.assertEqual(EnterRoomErrorResponse.decode(wire), err_pkt)


class TestRealBinaryAnchors(unittest.TestCase):
    def test_legacy_engine_core_dll_binary_anchors_pass(self) -> None:
        if not DEFAULT_DLL.exists():
            self.skipTest(f"legacy EngineCore.dll not present at {DEFAULT_DLL}")
        ev = verify_binary_evidence(DEFAULT_DLL)
        self.assertTrue(ev["matches_expected_legacy_sha256"])
        self.assertEqual(ev["failures"], 0)
        self.assertTrue(ev["dispatch_verification"]["ok"])
        self.assertTrue(ev["iat_checks"]["ok"])
        # Prove only offsets 0x00, 0x04, 0x25, 0x27, 0x28, 0x29, 0x2a, 0x30 are touched on ebp
        ebp_insns = [x["insn"] for x in ev["dispatch_verification"]["trans_room_data_wire_ebp_accesses"]]
        self.assertTrue(any("[ebp]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 4]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x25]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x27]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x28]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x29]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x2a]" in s for s in ebp_insns))
        self.assertTrue(any("[ebp + 0x30]" in s for s in ebp_insns))
        for forbidden in ("+ 0x24]", "+ 0x2b]", "+ 0x2c]", "+ 0x2d]", "+ 0x2e]", "+ 0x2f]", "+ 0x32]"):
            self.assertFalse(any(forbidden in s for s in ebp_insns), f"unexpected read at {forbidden}")

    def test_v3_targeted_tables_and_roomlist_lua(self) -> None:
        if not (DEFAULT_V3_DIR / "Resource.data").exists():
            self.skipTest(f"v3 resources not present at {DEFAULT_V3_DIR}")
        tbl = recover_v3_tables_and_roomlist_lua(DEFAULT_V3_DIR)
        self.assertEqual(tbl["records_decompressed_count"], 5)
        self.assertFalse(tbl["game_mode_table"]["has_mode_type_3"])
        self.assertGreater(tbl["game_map_table"]["hall_match_maps_count"], 0)
        self.assertEqual(tbl["program_num_tags_28_to_40"]["Program_Num_32"], "房间不存在")
        self.assertEqual(tbl["program_num_tags_28_to_40"]["Program_Num_38"], "正在进行抢宝箱")
        self.assertEqual(tbl["program_num_tags_28_to_40"]["Program_Num_39"], "已经结束战斗")
        self.assertEqual(tbl["system_message_strings"]["211"], "该房间不在此频道内，不能进入")


if __name__ == "__main__":
    unittest.main()
