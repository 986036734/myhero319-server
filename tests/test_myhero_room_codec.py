"""Tests for the MyHero room family (0x0e) codec.

The three 81 byte request frames are verbatim captures from
artifacts/runtime/myhero_gateway.character_probe.stderr.log (conn 6 and conn 9),
so the decoder is pinned against real client output, not against hand built data.
"""

from __future__ import annotations

import unittest

from server.myhero_room_codec import (
    CREATE_ROOM_LENGTH,
    ROOM_INFO_LENGTH,
    ROOM_TYPE_PREPARE,
    CreateRoomRequest,
    RoomCodecError,
    RoomInfo,
    UnknownRoomPacket,
    decode_create_room_request,
    decode_room_frame,
    decode_room_info,
    encode_cstring,
    encode_room_info,
)

# conn 6, first 0e/00: name is "\u4e50\u6597\u4e50\u6597\uff01", 15 UTF-8 bytes
FRAME_CONN6 = bytes.fromhex(
    "0e0000e4b990e69697e4b990e69697efbc81001dd8ee19000000000077a01f3670ba6c00"
    "ced06811000028120000000000b990e69697e4b990e69697efbc81000000000100b00400"
    "001800000001000000"
)
# conn 9, first 0e/00: name is "\u6218\u5427\uff0c\u5c11\u5e74\uff01"
FRAME_CONN9 = bytes.fromhex(
    "0e0000e68898e590a7efbc8ce5b091e5b9b4efbc81001900000000007ef8661ba0b73400"
    "ced03111000023120000000000f4c237bef9661ba007b9111c379a110000000100b00400"
    "001800000001000000"
)
# conn 9, second 0e/00: name is 24 UTF-8 bytes, the longest name seen on the wire
FRAME_CONN9_B = bytes.fromhex(
    "0e0000e794b1e8a1b7e59cb0e6b182e8b982e8ba8fefbc81efbc81007ef8661ba0b73400"
    "ced031110000231200000000000da537bef9661ba007b9111c379a110000000100b00400"
    "001800000001000000"
)
# conn 6/9 repeat the same tail; conn 3 never sent create-room but shares the constants
REAL_FRAMES = (FRAME_CONN6, FRAME_CONN9, FRAME_CONN9_B, FRAME_CONN6, FRAME_CONN9, FRAME_CONN9_B)


class TestCreateRoomRequestLayout(unittest.TestCase):
    def test_real_frames_have_exact_length_and_family_prefix(self) -> None:
        for frame in REAL_FRAMES:
            self.assertEqual(len(frame), CREATE_ROOM_LENGTH)
            self.assertEqual(frame[0], 0x0E)
            self.assertEqual(frame[1], 0x00)

    def test_real_frame_field_offsets(self) -> None:
        request = decode_create_room_request(FRAME_CONN6)
        self.assertIsInstance(request, CreateRoomRequest)
        self.assertEqual(request.raw, FRAME_CONN6)
        self.assertEqual(request.game_mode, FRAME_CONN6[2])
        self.assertEqual(request.room_name, "\u4e50\u6597\u4e50\u6597\uff01")
        # name occupies 0x03..0x22 and is NUL terminated right after its bytes
        self.assertEqual(
            FRAME_CONN6[3 : 3 + len(request.room_name.encode("utf-8"))],
            request.room_name.encode("utf-8"),
        )
        self.assertEqual(FRAME_CONN6[3 + len(request.room_name.encode("utf-8"))], 0x00)

    def test_tail_field_widths_and_endianness(self) -> None:
        request = decode_create_room_request(FRAME_CONN6)
        self.assertEqual(request.tail_raw, bytes.fromhex("0100b00400001800000001000000"))
        self.assertEqual(len(request.tail_raw), 14)
        self.assertEqual(request.u16_at_0x43, 1)
        self.assertEqual(request.u16_at_0x43.to_bytes(2, "little"), FRAME_CONN6[0x43:0x45])
        self.assertEqual(request.team_life_u32, 1200)
        self.assertEqual(request.team_life_u32.to_bytes(4, "little"), FRAME_CONN6[0x45:0x49])
        self.assertEqual(request.round_count_u32, 24)
        self.assertEqual(request.round_count_u32.to_bytes(4, "little"), FRAME_CONN6[0x49:0x4D])
        self.assertEqual(request.u8_at_0x4d, 1)
        self.assertEqual(request.u8_at_0x4e, 0)
        self.assertEqual(request.u16_at_0x4f, 0)
        self.assertEqual(request.u16_at_0x4f.to_bytes(2, "little"), FRAME_CONN6[0x4F:0x51])

    def test_tail_is_identical_across_all_six_real_frames(self) -> None:
        tails = {decode_create_room_request(frame).tail_raw for frame in REAL_FRAMES}
        self.assertEqual(tails, {bytes.fromhex("0100b00400001800000001000000")})

    def test_stack_residue_is_tolerated_and_preserved(self) -> None:
        # 0x24..0x42 is never written by 0x100c0c00 for these frames (the second
        # sprintf_s only stores a NUL), so it carries previous stack contents.
        request = decode_create_room_request(FRAME_CONN6)
        self.assertEqual(request.text_field_b_raw, FRAME_CONN6[0x23:0x43])
        self.assertEqual(request.text_field_b, "")
        self.assertNotEqual(request.text_field_b_raw[1:], b"\x00" * 31)
        self.assertEqual(request.to_dict()["text_field_b_raw_hex"], FRAME_CONN6[0x23:0x43].hex())
        # a residue byte that happens to be a copy of the name must not be decoded
        self.assertIn(b"\xe4\xb9\x90", request.text_field_b_raw)

    def test_all_three_names_decode_as_utf8(self) -> None:
        names = [decode_create_room_request(frame).room_name for frame in (FRAME_CONN6, FRAME_CONN9, FRAME_CONN9_B)]
        self.assertEqual(
            names,
            [
                "\u4e50\u6597\u4e50\u6597\uff01",
                "\u6218\u5427\uff0c\u5c11\u5e74\uff01",
                "\u7531\u8877\u5730\u6c42\u8e42\u8e8f\uff01\uff01",
            ],
        )


class TestCreateRoomRejectsUnprovenShapes(unittest.TestCase):
    def test_length_must_be_81(self) -> None:
        for length in (0, 1, 2, 80, 82):
            with self.subTest(length=length):
                with self.assertRaises(RoomCodecError):
                    decode_create_room_request(bytes(length or 1) if length == 0 else bytes(length))

    def test_family_and_command_must_match(self) -> None:
        wrong_family = bytearray(FRAME_CONN6)
        wrong_family[0] = 0x07
        with self.assertRaises(RoomCodecError):
            decode_create_room_request(bytes(wrong_family))
        wrong_command = bytearray(FRAME_CONN6)
        wrong_command[1] = 0x03
        with self.assertRaises(RoomCodecError):
            decode_create_room_request(bytes(wrong_command))

    def test_unterminated_or_empty_name_is_rejected(self) -> None:
        unterminated = bytearray(FRAME_CONN6)
        unterminated[3:0x23] = b"A" * 32
        with self.assertRaises(RoomCodecError):
            decode_create_room_request(bytes(unterminated))
        empty = bytearray(FRAME_CONN6)
        empty[3] = 0x00
        with self.assertRaises(RoomCodecError):
            decode_create_room_request(bytes(empty))

    def test_invalid_utf8_name_is_rejected_not_guessed(self) -> None:
        broken = bytearray(FRAME_CONN6)
        broken[3:5] = b"\xff\xfe"
        with self.assertRaises(RoomCodecError):
            decode_create_room_request(bytes(broken))


class TestRoomInfoLayout(unittest.TestCase):
    def test_encode_is_43_bytes_with_documented_offsets(self) -> None:
        frame = encode_room_info(0x11223344, 0x0000AABB, "room", 0)
        self.assertEqual(len(frame), ROOM_INFO_LENGTH)
        self.assertEqual(frame[0], 0x0E)
        self.assertEqual(frame[1], 0x03)
        self.assertEqual(frame[2:6], bytes.fromhex("44332211"))
        self.assertEqual(frame[6:10], bytes.fromhex("bbaa0000"))
        self.assertEqual(frame[0x0A:0x2A], b"room" + b"\x00" * 28)
        self.assertEqual(frame[0x2A], 0)
        self.assertEqual(len(frame), 0x2B)

    def test_roundtrip_with_utf8_name_and_prepare_type(self) -> None:
        name = "\u6218\u5427\uff0c\u5c11\u5e74\uff01"
        frame = encode_room_info(7, 10001, name, ROOM_TYPE_PREPARE)
        self.assertEqual(frame[0x2A], 3)
        info = decode_room_info(frame)
        self.assertIsInstance(info, RoomInfo)
        self.assertEqual((info.room_id, info.host_char_id, info.room_name, info.room_type), (7, 10001, name, 3))
        self.assertEqual(info.trailing, b"")
        self.assertEqual(info.raw, frame)

    def test_name_field_limit_is_31_bytes(self) -> None:
        # 31 ASCII characters fit, 32 do not
        self.assertEqual(len(encode_cstring("a" * 31, 32)), 32)
        with self.assertRaises(RoomCodecError):
            encode_cstring("a" * 32, 32)
        # 10 CJK characters are 30 bytes and fit, 11 are 33 and must not be cut mid glyph
        self.assertEqual(len(encode_cstring("\u6218" * 10, 32)), 32)
        with self.assertRaises(RoomCodecError):
            encode_cstring("\u6218" * 11, 32)
        truncated = encode_cstring("\u6218" * 11, 32, allow_truncate=True)
        self.assertEqual(truncated, "\u6218".encode("utf-8") * 10 + b"\x00\x00")
        self.assertEqual(len(truncated), 32)

    def test_length_boundaries(self) -> None:
        frame = encode_room_info(1, 2, "x", 0)
        with self.assertRaises(RoomCodecError):
            decode_room_info(frame[:42])
        with self.assertRaises(RoomCodecError):
            decode_room_info(frame + b"\x00")
        longer = decode_room_info(frame + b"\xde\xad", allow_longer=True)
        self.assertEqual(longer.trailing, b"\xde\xad")
        self.assertEqual(longer.room_name, "x")

    def test_header_bytes_are_validated(self) -> None:
        frame = bytearray(encode_room_info(1, 2, "x", 0))
        frame[1] = 0x2A
        with self.assertRaises(RoomCodecError):
            decode_room_info(bytes(frame))
        frame[1] = 0x03
        frame[0] = 0x0E
        frame[0] = 0x00
        with self.assertRaises(RoomCodecError):
            decode_room_info(bytes(frame))

    def test_unterminated_name_still_decodes_full_field(self) -> None:
        frame = bytearray(encode_room_info(1, 2, "x", 0))
        frame[0x0A:0x2A] = b"y" * 32
        info = decode_room_info(bytes(frame))
        self.assertEqual(info.room_name, "y" * 32)

    def test_ranges_are_enforced(self) -> None:
        with self.assertRaises(RoomCodecError):
            encode_room_info(1 << 32, 0, "x")
        with self.assertRaises(RoomCodecError):
            encode_room_info(0, -1, "x")
        with self.assertRaises(RoomCodecError):
            encode_room_info(0, 0, "x", 256)


class TestRoomDispatch(unittest.TestCase):
    def test_unknown_commands_are_preserved_verbatim(self) -> None:
        for command in (0x0E, 0x47):
            frame = bytes((0x0E, command))
            packet = decode_room_frame(frame)
            self.assertIsInstance(packet, UnknownRoomPacket)
            self.assertEqual(packet.command, command)
            self.assertEqual(packet.payload, b"")
            self.assertEqual(packet.raw, frame)
            self.assertFalse(packet.to_dict()["recognized"])

    def test_unknown_command_with_payload_keeps_bytes(self) -> None:
        frame = bytes.fromhex("0e0e0102ff")
        packet = decode_room_frame(frame)
        self.assertIsInstance(packet, UnknownRoomPacket)
        self.assertEqual(packet.payload, bytes.fromhex("0102ff"))

    def test_dispatch_routes_known_commands(self) -> None:
        self.assertIsInstance(decode_room_frame(FRAME_CONN6), CreateRoomRequest)
        info = encode_room_info(5, 6, "r", 0)
        self.assertIsInstance(decode_room_frame(info), RoomInfo)

    def test_dispatch_rejects_non_room_family_and_short_frames(self) -> None:
        with self.assertRaises(RoomCodecError):
            decode_room_frame(b"\x07\x00")
        with self.assertRaises(RoomCodecError):
            decode_room_frame(b"\x0e")
        with self.assertRaises(RoomCodecError):
            decode_room_frame(b"")




class TestCStringBoundaryRegression(unittest.TestCase):
    def test_truncation_keeps_a_complete_multibyte_character_at_limit(self):
        from server.myhero_room_codec import encode_cstring
        first = "\u52c7"
        self.assertEqual(encode_cstring(first + "\u58eb", 4, allow_truncate=True), first.encode("utf8") + b"\0")
        self.assertEqual(encode_cstring(first + "A", 4, allow_truncate=True), first.encode("utf8") + b"\0")
        self.assertEqual(encode_cstring(first, 3, allow_truncate=True), b"\0" * 3)

if __name__ == "__main__":
    unittest.main()
