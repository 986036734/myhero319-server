"""Tests for the MyHero S2C 0x0e/0x2a prepare-room codec.

Every offset asserted here comes from static disassembly of the shipped
EngineCore.dll (both SceneObjectDataManager::vtable+0x18 at 0x101e0fd0 and the
0x4d9 ege_PrepareRoom_AddUser EventParm marshaller at 0x10117780..0x101178aa,
plus UserDataManager::vtable+0x0c at 0x10264da0) and PrepareRoomPlayerList.lua
(resource key bf687254/775f4544).

Neutral fields (field_05, field_41..45, unknown_07, field_10) are pinned for
backward compatibility with deployed callers such as server/myhero_room_service.py,
while semantic read-only properties, explicit factory aliases (with conflict
rejection), tightened 36-byte name bounds (0x09..0x2c), 20-byte statistics
round-trip (0x2d..0x40), and camp/sex range + mirror rules are all verified.
"""

from __future__ import annotations

import struct
import unittest

from server.myhero_prepare_room_codec import (
    ACTIVE_CAMP_VALUES,
    CAMP_BLUE,
    CAMP_NONE,
    CAMP_RED,
    E_CAMP,
    E_FLAGS,
    E_LABEL_ID,
    E_LEVEL,
    E_LOSE_TIME,
    E_NAME,
    E_NAME_COLOUR,
    E_RESERVED_35,
    E_RUNOUT_DENOMINATOR,
    E_RUNOUT_NUMERATOR,
    E_SEX,
    E_VIP_LEVEL,
    E_VIP_TYPE,
    E_WIN_TIME,
    FLAG_AVOID_KICK,
    FLAG_HIDE_NAME,
    FLAG_REVERSE_KICK,
    H_FIELD_10,
    H_MAIN_CAMP,
    H_ROOM_LOCKED,
    HEADER_LENGTH,
    MAX_NAME_BYTES,
    NAME_CAPACITY,
    PLAYER_ENTRY_LENGTH,
    PROVEN_CAMP_VALUES,
    SEX_FEMALE,
    SEX_MALE,
    PreparePlayer,
    PrepareRoom,
    PrepareRoomCodecError,
    decode_prepare_room,
    encode_prepare_room,
)

# A frame with one player, laid out by hand from the proven offsets across
# both SceneObjectDataManager (+0x18) and the 0x4d9 UI EventParm marshaller.
# Unread bytes (header[0x0c] = 0xAB, name slack in 0x09..0x2c, entry[0x35..0x38])
# are non-zero on purpose to prove byte-exact preservation.
HAND_BUILT_ONE_PLAYER = (
    bytes.fromhex(
        "0e2a"  # 0x00 family, 0x01 command
        "e903"  # 0x02 map_id = 1001
        "b0040000"  # 0x04 u32 = 1200
        "18000000"  # 0x08 u32 = 24
        "ab"  # 0x0c unread by 0x0e/2a handler
        "01"  # 0x0d u8 = 1
        "b004"  # 0x0e team_life = 1200
        "01"  # 0x10 main_camp = 1 (eCampType_Blue)
        "01"  # 0x11 room_locked = 1
        "01"  # 0x12 player_count = 1
    )
    + bytes.fromhex(
        "d1070000"  # 0x00 player_id = 2001
        "02"  # 0x04 sex = 2 (female)
        "6400"  # 0x05 level (field_05) = 100
        "3412"  # 0x07 label_id (unknown_07) = 0x1234 (4660)
    )
    + "房主".encode("gbk")  # 0x09..0x0c name_raw (4 bytes)
    + b"\x00"  # 0x0d NUL terminator
    + b"\x00" * (36 - 4 - 1)  # 0x0e..0x2c name slack (31 zero bytes -> total 36B)
    + bytes.fromhex(
        "15000000"  # 0x2d win_time = 21
        "09000000"  # 0x31 lose_time = 9
        "efbeadde"  # 0x35 reserved_35 = 0xdeadbeef (unread)
        "03000000"  # 0x39 runout_numerator = 3
        "1e000000"  # 0x3d runout_denominator = 30
        "05"  # 0x41 flags = bit0(HideName) | bit2(ReverseKick)
        "02"  # 0x42 name_colour = 2
        "09"  # 0x43 vip_level = 9
        "0a"  # 0x44 vip_type = 10
        "01"  # 0x45 camp = 1 (eCampType_Blue)
    )
)


class TestLengths(unittest.TestCase):
    def test_header_is_nineteen_bytes(self) -> None:
        self.assertEqual(HEADER_LENGTH, 19)

    def test_entry_is_seventy_bytes(self) -> None:
        self.assertEqual(PLAYER_ENTRY_LENGTH, 70)

    def test_name_region_is_36_bytes_wide(self) -> None:
        self.assertEqual(NAME_CAPACITY, 36)
        self.assertEqual(MAX_NAME_BYTES, 35)
        self.assertEqual(E_WIN_TIME - E_NAME, 36)

    def test_zero_players_is_exactly_nineteen_bytes(self) -> None:
        frame = encode_prepare_room(map_id=1, players=[])
        self.assertEqual(len(frame), 19)
        self.assertEqual(frame.hex(), "0e2a0100000000000000000000000000000000")

    def test_one_player_is_exactly_eighty_nine_bytes(self) -> None:
        self.assertEqual(len(HAND_BUILT_ONE_PLAYER), 89)
        self.assertEqual(len(HAND_BUILT_ONE_PLAYER), HEADER_LENGTH + PLAYER_ENTRY_LENGTH)

    def test_hand_built_frame_prefix(self) -> None:
        self.assertEqual(HAND_BUILT_ONE_PLAYER[0], 0x0E)
        self.assertEqual(HAND_BUILT_ONE_PLAYER[1], 0x2A)
        self.assertEqual(HAND_BUILT_ONE_PLAYER[0x12], 1)

    def test_player_count_never_disagrees_with_the_body(self) -> None:
        for count in (0, 1, 2, 5):
            players = [
                PreparePlayer(player_id=index, name_raw=b"x", field_45=CAMP_BLUE)
                for index in range(count)
            ]
            frame = encode_prepare_room(
                map_id=7,
                players=players,
                field_10=CAMP_BLUE if count else CAMP_NONE,
            )
            self.assertEqual(frame[0x12], count)
            self.assertEqual(len(frame), HEADER_LENGTH + count * PLAYER_ENTRY_LENGTH)


class TestHeaderFields(unittest.TestCase):
    def setUp(self) -> None:
        self.room = decode_prepare_room(HAND_BUILT_ONE_PLAYER)

    def test_family_and_command(self) -> None:
        self.assertEqual(HAND_BUILT_ONE_PLAYER[0:2], b"\x0e\x2a")

    def test_map_id_is_u16_le_at_0x02(self) -> None:
        self.assertEqual(HAND_BUILT_ONE_PLAYER[2:4].hex(), "e903")
        self.assertEqual(self.room.map_id, 1001)

    def test_u32_at_0x04(self) -> None:
        self.assertEqual(self.room.field_04, 1200)
        self.assertEqual(
            self.room.field_04.to_bytes(4, "little"), HAND_BUILT_ONE_PLAYER[0x04:0x08]
        )

    def test_u32_at_0x08(self) -> None:
        self.assertEqual(self.room.field_08, 24)
        self.assertEqual(
            self.room.field_08.to_bytes(4, "little"), HAND_BUILT_ONE_PLAYER[0x08:0x0C]
        )

    def test_unread_byte_at_0x0c_is_preserved_not_normalised(self) -> None:
        self.assertEqual(HAND_BUILT_ONE_PLAYER[0x0C], 0xAB)
        self.assertEqual(self.room.field_0c, 0xAB)

    def test_u8_at_0x0d(self) -> None:
        self.assertEqual(self.room.field_0d, 1)

    def test_team_life_is_u16_at_0x0e(self) -> None:
        self.assertEqual(HAND_BUILT_ONE_PLAYER[0x0E:0x10].hex(), "b004")
        self.assertEqual(self.room.team_life, 1200)

    def test_main_camp_and_room_lock_at_0x10_and_0x11(self) -> None:
        self.assertEqual(H_MAIN_CAMP, H_FIELD_10)
        self.assertEqual(self.room.field_10, CAMP_BLUE)
        self.assertEqual(self.room.main_camp, CAMP_BLUE)
        self.assertEqual(self.room.room_locked, 1)
        self.assertTrue(self.room.is_room_locked)

    def test_room_lock_is_any_non_zero_byte(self) -> None:
        frame = encode_prepare_room(map_id=1, room_locked=7, players=[])
        decoded = decode_prepare_room(frame)
        self.assertEqual(decoded.room_locked, 7)
        self.assertTrue(decoded.is_room_locked)
        self.assertEqual(encode_prepare_room(**decoded.to_kwargs()), frame)
        self.assertFalse(
            decode_prepare_room(encode_prepare_room(map_id=1, players=[])).is_room_locked
        )

    def test_player_count_at_0x12(self) -> None:
        self.assertEqual(self.room.player_count, 1)
        self.assertEqual(self.room.players[0].player_id, 2001)


class TestPlayerEntryFields(unittest.TestCase):
    def setUp(self) -> None:
        self.room = decode_prepare_room(HAND_BUILT_ONE_PLAYER)
        self.entry = HAND_BUILT_ONE_PLAYER[HEADER_LENGTH:]
        self.player = self.room.players[0]

    def test_entry_starts_at_0x13(self) -> None:
        self.assertEqual(len(self.entry), 70)
        self.assertEqual(self.entry[0:4], b"\xd1\x07\x00\x00")

    def test_player_id_is_u32_le_at_0x00(self) -> None:
        self.assertEqual(self.player.player_id, 2001)
        self.assertEqual(struct.pack("<I", self.player.player_id), self.entry[0x00:0x04])

    def test_sex_is_u8_at_0x04(self) -> None:
        self.assertEqual(self.entry[E_SEX], SEX_FEMALE)
        self.assertEqual(self.player.sex, SEX_FEMALE)

    def test_level_is_u16_le_at_0x05_with_no_guessed_ui_cap(self) -> None:
        self.assertEqual(E_LEVEL, 0x05)
        self.assertEqual(self.player.field_05, 100)
        self.assertEqual(self.player.level, 100)
        self.assertEqual(struct.pack("<H", self.player.level), self.entry[0x05:0x07])
        # Codec must not invent an upper cap on level: full u16 (0..65535) survives.
        high_level = PreparePlayer.from_raw(1, b"hi", level=0xFFFF, camp=CAMP_BLUE)
        frame = encode_prepare_room(map_id=1, players=[high_level], main_camp=CAMP_BLUE)
        decoded = decode_prepare_room(frame).players[0]
        self.assertEqual(decoded.level, 0xFFFF)
        self.assertEqual(decoded.field_05, 0xFFFF)

    def test_label_id_is_u16_le_at_0x07_and_preserves_unknown_07(self) -> None:
        self.assertEqual(E_LABEL_ID, 0x07)
        self.assertEqual(self.entry[0x07:0x09], b"\x34\x12")
        self.assertEqual(self.player.unknown_07, b"\x34\x12")
        self.assertEqual(self.player.label_id, 0x1234)

    def test_name_starts_at_0x09_and_ends_at_first_nul_within_36_bytes(self) -> None:
        self.assertEqual(self.entry[0x09:0x0D], "房主".encode("gbk"))
        self.assertEqual(self.entry[0x0D], 0x00)
        self.assertEqual(self.player.name_raw, "房主".encode("gbk"))
        self.assertEqual(self.player.name_text("gbk"), "房主")
        self.assertEqual(len(self.entry[E_NAME:E_WIN_TIME]), 36)
        self.assertEqual(len(self.player.name_padding), 31)

    def test_name_not_decoded_as_utf8_by_default(self) -> None:
        with self.assertRaises(UnicodeDecodeError):
            self.player.name_text("utf-8")

    def test_statistics_and_reserved_u32_at_0x2d_to_0x40(self) -> None:
        self.assertEqual(
            (E_WIN_TIME, E_LOSE_TIME, E_RESERVED_35, E_RUNOUT_NUMERATOR, E_RUNOUT_DENOMINATOR),
            (0x2D, 0x31, 0x35, 0x39, 0x3D),
        )
        self.assertEqual(self.player.win_time, 21)
        self.assertEqual(self.player.lose_time, 9)
        self.assertEqual(self.player.reserved_35, 0xDEADBEEF)
        self.assertEqual(self.player.runout_numerator, 3)
        self.assertEqual(self.player.runout_denominator, 30)
        self.assertEqual(struct.pack("<I", 21), self.entry[0x2D:0x31])
        self.assertEqual(struct.pack("<I", 9), self.entry[0x31:0x35])
        self.assertEqual(struct.pack("<I", 0xDEADBEEF), self.entry[0x35:0x39])
        self.assertEqual(struct.pack("<I", 3), self.entry[0x39:0x3D])
        self.assertEqual(struct.pack("<I", 30), self.entry[0x3D:0x41])

    def test_trailing_semantic_fields_0x41_to_0x45(self) -> None:
        self.assertEqual(
            (E_FLAGS, E_NAME_COLOUR, E_VIP_LEVEL, E_VIP_TYPE, E_CAMP),
            (0x41, 0x42, 0x43, 0x44, 0x45),
        )
        self.assertEqual(self.player.field_41, 0x05)
        self.assertEqual(self.player.flags, 0x05)
        self.assertTrue(self.player.hide_name)
        self.assertFalse(self.player.avoid_kick)
        self.assertTrue(self.player.reverse_kick)
        self.assertEqual(self.player.field_42, 0x02)
        self.assertEqual(self.player.name_colour, 0x02)
        self.assertEqual(self.player.field_43, 0x09)
        self.assertEqual(self.player.vip_level, 0x09)
        self.assertEqual(self.player.field_44, 0x0A)
        self.assertEqual(self.player.vip_type, 0x0A)
        self.assertEqual(self.player.field_45, CAMP_BLUE)
        self.assertEqual(self.player.camp, CAMP_BLUE)


class TestRoundTrip(unittest.TestCase):
    def test_hand_built_frame_round_trips_byte_for_byte(self) -> None:
        room = decode_prepare_room(HAND_BUILT_ONE_PLAYER)
        self.assertEqual(encode_prepare_room(**room.to_kwargs()), HAND_BUILT_ONE_PLAYER)

    def test_nonzero_stats_trailing_spaces_padding_and_reserved_round_trip(self) -> None:
        player = PreparePlayer.from_raw(
            player_id=0x12345678,
            name_raw=b"hero   ",  # trailing spaces must survive verbatim
            sex=SEX_FEMALE,
            level=777,
            label_id=0xCAFE,
            name_padding=b"\xee\xdd\xcc",  # slack inside 0x09..0x2c
            win_time=0x11223344,
            lose_time=0x55667788,
            reserved_35=0x99AABBCC,
            runout_numerator=0x00000007,
            runout_denominator=0xFFFFFFFF,
            flags=0xA7,  # all 3 proven bits + upper bits 5 & 7
            name_colour=4,
            vip_level=6,
            vip_type=2,
            camp=CAMP_RED,
        )
        frame = encode_prepare_room(
            map_id=1001,
            players=[player],
            field_0c=0xAB,
            main_camp=CAMP_RED,
            room_locked=1,
        )
        decoded = decode_prepare_room(frame)
        rebuilt = encode_prepare_room(**decoded.to_kwargs())
        self.assertEqual(rebuilt, frame)
        p = decoded.players[0]
        self.assertEqual(p.name_raw, b"hero   ")
        self.assertEqual(p.name_padding[:3], b"\xee\xdd\xcc")
        self.assertEqual(len(p.name_padding), NAME_CAPACITY - len(b"hero   ") - 1)
        self.assertEqual(p.label_id, 0xCAFE)
        self.assertEqual(p.unknown_07, b"\xfe\xca")
        self.assertEqual(p.win_time, 0x11223344)
        self.assertEqual(p.lose_time, 0x55667788)
        self.assertEqual(p.reserved_35, 0x99AABBCC)
        self.assertEqual(p.runout_numerator, 7)
        self.assertEqual(p.runout_denominator, 0xFFFFFFFF)
        self.assertEqual(p.flags, 0xA7)
        self.assertTrue((p.hide_name, p.avoid_kick, p.reverse_kick) == (True, True, True))
        self.assertEqual((p.name_colour, p.vip_level, p.vip_type, p.camp), (4, 6, 2, CAMP_RED))

    def test_empty_frame_round_trips(self) -> None:
        room = decode_prepare_room(encode_prepare_room(map_id=0, players=[]))
        self.assertEqual(room.player_count, 0)
        self.assertEqual(room.main_camp, CAMP_NONE)
        self.assertEqual(encode_prepare_room(**room.to_kwargs())[0:2], b"\x0e\x2a")

    def test_two_players_blue_and_red_round_trip(self) -> None:
        players = [
            PreparePlayer.from_text(
                player_id=1,
                name="蓝方一号",
                encoding="gbk",
                level=12,
                label_id=3,
                camp=CAMP_BLUE,
                name_colour=1,
                win_time=10,
                lose_time=5,
            ),
            PreparePlayer.from_text(
                player_id=0xFFFFFFFF,
                name="",
                encoding="gbk",
                sex=SEX_FEMALE,
                level=1,
                camp=CAMP_RED,
                avoid_kick=True,
            ),
        ]
        frame = encode_prepare_room(
            map_id=0xFFFF,
            team_life=1200,
            main_camp=CAMP_BLUE,
            players=players,
        )
        self.assertEqual(len(frame), 19 + 140)
        room = decode_prepare_room(frame)
        self.assertEqual([player.player_id for player in room.players], [1, 0xFFFFFFFF])
        self.assertEqual([player.camp for player in room.players], [CAMP_BLUE, CAMP_RED])
        self.assertEqual(room.main_camp, CAMP_BLUE)
        self.assertEqual(encode_prepare_room(**room.to_kwargs()), frame)

    def test_decode_accepts_bytearray(self) -> None:
        self.assertEqual(
            decode_prepare_room(bytearray(HAND_BUILT_ONE_PLAYER)).player_count, 1
        )


class TestUnsignedRange(unittest.TestCase):
    def test_player_id_and_stats_use_full_u32_range(self) -> None:
        player = PreparePlayer(
            player_id=0xFFFFFFFF,
            name_raw=b"x",
            field_45=CAMP_BLUE,
            win_time=0xFFFFFFFF,
            lose_time=0x80000000,
            reserved_35=0x7FFFFFFF,
            runout_numerator=0xFFFFFFFF,
            runout_denominator=0xFFFFFFFF,
        )
        frame = encode_prepare_room(map_id=0, players=[player], field_10=CAMP_BLUE)
        self.assertEqual(frame[19:23], b"\xff\xff\xff\xff")
        decoded = decode_prepare_room(frame).players[0]
        self.assertEqual(decoded.player_id, 0xFFFFFFFF)
        self.assertEqual(decoded.win_time, 0xFFFFFFFF)
        self.assertEqual(decoded.lose_time, 0x80000000)
        self.assertEqual(decoded.reserved_35, 0x7FFFFFFF)
        self.assertEqual(decoded.runout_numerator, 0xFFFFFFFF)
        self.assertEqual(decoded.runout_denominator, 0xFFFFFFFF)

    def test_header_u32_fields_use_the_full_range(self) -> None:
        frame = encode_prepare_room(
            map_id=0xFFFF, field_04=0xFFFFFFFF, field_08=0x80000000, players=[]
        )
        room = decode_prepare_room(frame)
        self.assertEqual(room.field_04, 0xFFFFFFFF)
        self.assertEqual(room.field_08, 0x80000000)
        self.assertEqual(room.map_id, 0xFFFF)

    def test_rejects_out_of_range_player_and_stat_values(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=0x100000000, name_raw=b"x")
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=-1, name_raw=b"x")
        for stat in ("win_time", "lose_time", "reserved_35", "runout_numerator", "runout_denominator"):
            with self.assertRaises(PrepareRoomCodecError):
                PreparePlayer(player_id=1, name_raw=b"x", **{stat: -1})
            with self.assertRaises(PrepareRoomCodecError):
                PreparePlayer(player_id=1, name_raw=b"x", **{stat: 0x100000000})

    def test_rejects_out_of_range_header_values(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0x10000, players=[])
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0, field_04=0x100000000, players=[])
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0, team_life=-1, players=[])
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0, field_0c=256, players=[])

    def test_rejects_bool_where_a_number_belongs(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=True, players=[])
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=1, name_raw=b"x", win_time=True)


class TestRejections(unittest.TestCase):
    def test_rejects_truncated_header(self) -> None:
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            decode_prepare_room(HAND_BUILT_ONE_PLAYER[:18])
        self.assertIn("at least 19", str(ctx.exception))

    def test_rejects_declared_count_larger_than_body(self) -> None:
        frame = bytearray(HAND_BUILT_ONE_PLAYER)
        frame[0x12] = 2
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            decode_prepare_room(bytes(frame))
        self.assertIn("declared player_count 2", str(ctx.exception))

    def test_rejects_declared_count_smaller_than_body(self) -> None:
        frame = bytearray(HAND_BUILT_ONE_PLAYER)
        frame[0x12] = 0
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            decode_prepare_room(bytes(frame))
        self.assertIn("frame has 89", str(ctx.exception))

    def test_rejects_single_trailing_byte(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            decode_prepare_room(HAND_BUILT_ONE_PLAYER + b"\x00")

    def test_rejects_wrong_family_or_command(self) -> None:
        wrong_family = bytearray(HAND_BUILT_ONE_PLAYER)
        wrong_family[0] = 0x0F
        with self.assertRaises(PrepareRoomCodecError):
            decode_prepare_room(bytes(wrong_family))
        wrong_command = bytearray(HAND_BUILT_ONE_PLAYER)
        wrong_command[1] = 0x29
        with self.assertRaises(PrepareRoomCodecError):
            decode_prepare_room(bytes(wrong_command))

    def test_rejects_name_without_a_nul_in_0x09_to_0x2c(self) -> None:
        # Even if entry[0x2d] (win_time) is 0x00000000, a 36-byte non-NUL name
        # overflows into entry+0x2d and must be rejected.
        frame = bytearray(HAND_BUILT_ONE_PLAYER)
        frame[HEADER_LENGTH + 0x09 : HEADER_LENGTH + 0x2D] = b"A" * 36
        frame[HEADER_LENGTH + 0x2D : HEADER_LENGTH + 0x31] = b"\x00\x00\x00\x00"
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            decode_prepare_room(bytes(frame))
        self.assertIn("no NUL terminator", str(ctx.exception))

    def test_rejects_36_byte_name_and_accepts_35_byte_name(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=1, name_raw=b"A" * 36, field_45=CAMP_BLUE)
        player = PreparePlayer(
            player_id=1,
            name_raw=b"A" * 35,
            field_45=CAMP_BLUE,
            win_time=42,
        )
        frame = encode_prepare_room(map_id=0, players=[player], field_10=CAMP_BLUE)
        entry = frame[HEADER_LENGTH:]
        self.assertEqual(entry[0x09:0x2D], b"A" * 35 + b"\x00")
        self.assertEqual(struct.unpack_from("<I", entry, 0x2D)[0], 42)
        decoded = decode_prepare_room(frame)
        self.assertEqual(decoded.players[0].name_raw, b"A" * 35)
        self.assertEqual(decoded.players[0].name_padding, b"")
        self.assertEqual(decoded.players[0].win_time, 42)

    def test_rejects_embedded_nul_in_name(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=1, name_raw=b"a\x00b")

    def test_rejects_text_name_without_an_encoding(self) -> None:
        with self.assertRaises(TypeError):
            PreparePlayer.from_text(player_id=1, name="房主")  # type: ignore[call-arg]

    def test_rejects_wrong_unknown_region_width(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(player_id=1, name_raw=b"x", unknown_07=b"\x00")

    def test_rejects_non_player_in_the_list(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0, players=[{"player_id": 1}], main_camp=CAMP_BLUE)  # type: ignore[list-item]

    def test_rejects_more_than_255_players(self) -> None:
        players = [
            PreparePlayer(player_id=index, name_raw=b"x", field_45=CAMP_BLUE)
            for index in range(256)
        ]
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=0, players=players, main_camp=CAMP_BLUE)


class TestCampAndSexRules(unittest.TestCase):
    def test_sex_default_is_male_not_zero(self) -> None:
        player = PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_BLUE)
        self.assertEqual(player.sex, SEX_MALE)
        frame = encode_prepare_room(map_id=1, players=[player], field_10=CAMP_BLUE)
        self.assertEqual(frame[HEADER_LENGTH + E_SEX], 1)

    def test_rejects_unproven_sex_on_encode(self) -> None:
        for value in (0, 3, 255):
            player = PreparePlayer(player_id=1, name_raw=b"x", sex=value, field_45=CAMP_BLUE)
            with self.assertRaises(PrepareRoomCodecError) as ctx:
                encode_prepare_room(map_id=1, players=[player], field_10=CAMP_BLUE)
            self.assertIn("sex must be 1 or 2", str(ctx.exception))

    def test_mirroring_unproven_sex_needs_flag(self) -> None:
        player = PreparePlayer(player_id=1, name_raw=b"x", sex=0, field_45=CAMP_BLUE)
        frame = encode_prepare_room(
            map_id=1, players=[player], field_10=CAMP_BLUE, allow_invalid_sex=True
        )
        self.assertEqual(frame[HEADER_LENGTH + E_SEX], 0)

    def test_decode_preserves_any_sex_and_camp_bytes(self) -> None:
        hand = bytearray(HAND_BUILT_ONE_PLAYER)
        hand[H_FIELD_10] = 0x00
        hand[HEADER_LENGTH + E_SEX] = 0x7F
        hand[HEADER_LENGTH + E_CAMP] = 0x99
        decoded = decode_prepare_room(bytes(hand))
        self.assertEqual(decoded.field_10, 0x00)
        self.assertEqual(decoded.main_camp, 0x00)
        self.assertEqual(decoded.players[0].sex, 0x7F)
        self.assertEqual(decoded.players[0].field_45, 0x99)
        self.assertEqual(decoded.players[0].camp, 0x99)
        self.assertTrue(decoded.has_unproven_sex)
        self.assertTrue(decoded.has_invalid_camp)
        self.assertEqual(encode_prepare_room(**decoded.to_kwargs()), bytes(hand))

    def test_proven_sex_values_match_postauth_codec(self) -> None:
        from server.myhero_postauth_codec import SexType

        self.assertEqual(SEX_MALE, SexType.MALE)
        self.assertEqual(SEX_FEMALE, SexType.FEMALE)

    def test_camp_constants(self) -> None:
        self.assertEqual((CAMP_NONE, CAMP_BLUE, CAMP_RED), (0, 1, 2))
        self.assertEqual(ACTIVE_CAMP_VALUES, (1, 2))
        self.assertEqual(PROVEN_CAMP_VALUES, (0, 1, 2))

    def test_active_player_rejects_camp_none_and_out_of_range_unless_mirrored(self) -> None:
        for bad_camp in (0, 3, 255):
            player = PreparePlayer(player_id=1, name_raw=b"x", field_45=bad_camp)
            with self.assertRaises(PrepareRoomCodecError) as ctx:
                encode_prepare_room(map_id=1, players=[player], main_camp=CAMP_BLUE)
            self.assertIn("camp (field_45) must be 1 (Blue) or 2 (Red)", str(ctx.exception))
            mirrored = encode_prepare_room(
                map_id=1, players=[player], main_camp=CAMP_BLUE, allow_invalid_camp=True
            )
            self.assertEqual(mirrored[HEADER_LENGTH + E_CAMP], bad_camp)

    def test_nonempty_room_rejects_main_camp_none_unless_mirrored(self) -> None:
        player = PreparePlayer(player_id=1, name_raw=b"x", field_45=CAMP_BLUE)
        for bad_main in (0, 3, 255):
            with self.assertRaises(PrepareRoomCodecError) as ctx:
                encode_prepare_room(map_id=1, players=[player], field_10=bad_main)
            self.assertIn("main_camp (header[0x10]/field_10)", str(ctx.exception))
            mirrored = encode_prepare_room(
                map_id=1, players=[player], field_10=bad_main, allow_invalid_camp=True
            )
            self.assertEqual(mirrored[H_FIELD_10], bad_main)

    def test_empty_room_allows_camp_0_1_2_and_rejects_3_plus(self) -> None:
        for ok_camp in (CAMP_NONE, CAMP_BLUE, CAMP_RED):
            frame = encode_prepare_room(map_id=1, players=[], main_camp=ok_camp)
            self.assertEqual(frame[H_FIELD_10], ok_camp)
            self.assertFalse(decode_prepare_room(frame).has_invalid_camp)
        with self.assertRaises(PrepareRoomCodecError):
            encode_prepare_room(map_id=1, players=[], main_camp=3)
        mirrored = encode_prepare_room(
            map_id=1, players=[], main_camp=5, allow_invalid_camp=True
        )
        decoded = decode_prepare_room(mirrored)
        self.assertTrue(decoded.has_invalid_camp)
        self.assertEqual(encode_prepare_room(**decoded.to_kwargs()), mirrored)


class TestSemanticAliasesAndCompatibility(unittest.TestCase):
    def test_room_service_neutral_call_pattern_remains_compatible(self) -> None:
        # Matches server/myhero_room_service.py without touching that file.
        player = PreparePlayer.from_text(
            1001,
            "童年勇士",
            encoding="gbk",
            sex=SEX_FEMALE,
            field_05=1,
            field_45=1,
        )
        frame = encode_prepare_room(
            map_id=1,
            players=(player,),
            field_04=1200,
            field_08=6,
            field_0d=24,
            team_life=1200,
            field_10=1,
            room_locked=0,
        )
        room = decode_prepare_room(frame)
        self.assertEqual(room.field_10, 1)
        self.assertEqual(room.main_camp, 1)
        self.assertEqual(room.players[0].field_05, 1)
        self.assertEqual(room.players[0].level, 1)
        self.assertEqual(room.players[0].field_45, 1)
        self.assertEqual(room.players[0].camp, 1)

    def test_factory_semantic_aliases_work_and_match_neutral_fields(self) -> None:
        player = PreparePlayer.from_text(
            42,
            "队长",
            encoding="gbk",
            sex=SEX_MALE,
            level=35,
            label_id=502,
            hide_name=True,
            avoid_kick=True,
            reverse_kick=False,
            name_colour=3,
            vip_level=5,
            vip_type=2,
            camp=CAMP_RED,
            win_time=100,
            lose_time=25,
            reserved_35=7,
            runout_numerator=1,
            runout_denominator=50,
        )
        self.assertEqual(player.field_05, 35)
        self.assertEqual(player.level, 35)
        self.assertEqual(player.label_id, 502)
        self.assertEqual(player.unknown_07, struct.pack("<H", 502))
        self.assertEqual(player.field_41, FLAG_HIDE_NAME | FLAG_AVOID_KICK)
        self.assertEqual(player.flags, 0x03)
        self.assertTrue(player.hide_name)
        self.assertTrue(player.avoid_kick)
        self.assertFalse(player.reverse_kick)
        self.assertEqual(player.field_42, 3)
        self.assertEqual(player.name_colour, 3)
        self.assertEqual(player.field_43, 5)
        self.assertEqual(player.vip_level, 5)
        self.assertEqual(player.field_44, 2)
        self.assertEqual(player.vip_type, 2)
        self.assertEqual(player.field_45, CAMP_RED)
        self.assertEqual(player.camp, CAMP_RED)

    def test_factory_rejects_conflicting_neutral_and_semantic_aliases(self) -> None:
        conflicts = (
            {"field_05": 1, "level": 2},
            {"unknown_07": b"\x01\x00", "label_id": 2},
            {"field_41": 1, "flags": 2},
            {"field_41": 0, "hide_name": True},
            {"field_41": FLAG_HIDE_NAME, "hide_name": False},
            {"flags": FLAG_AVOID_KICK, "reverse_kick": True},
            {"field_42": 1, "name_colour": 2},
            {"field_43": 1, "vip_level": 2},
            {"field_44": 1, "vip_type": 2},
            {"field_45": CAMP_BLUE, "camp": CAMP_RED},
        )
        for kwargs in conflicts:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(PrepareRoomCodecError) as ctx:
                    PreparePlayer.from_raw(1, b"x", **kwargs)
                self.assertIn("conflicting", str(ctx.exception))

    def test_factory_allows_consistent_neutral_and_semantic_aliases(self) -> None:
        player = PreparePlayer.from_raw(
            1,
            b"x",
            field_05=10,
            level=10,
            unknown_07=b"\x05\x00",
            label_id=5,
            field_41=0x05,
            flags=0x05,
            hide_name=True,
            avoid_kick=False,
            reverse_kick=True,
            field_42=2,
            name_colour=2,
            field_43=3,
            vip_level=3,
            field_44=4,
            vip_type=4,
            field_45=CAMP_BLUE,
            camp=CAMP_BLUE,
        )
        self.assertEqual(player.level, 10)
        self.assertEqual(player.label_id, 5)
        self.assertEqual(player.flags, 0x05)
        self.assertEqual(player.camp, CAMP_BLUE)

    def test_encode_rejects_conflicting_field_10_and_main_camp(self) -> None:
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            encode_prepare_room(map_id=1, players=[], field_10=CAMP_BLUE, main_camp=CAMP_RED)
        self.assertIn("conflicting", str(ctx.exception))
        frame = encode_prepare_room(
            map_id=1, players=[], field_10=CAMP_BLUE, main_camp=CAMP_BLUE
        )
        self.assertEqual(frame[H_FIELD_10], CAMP_BLUE)

    def test_model_exposes_proven_semantics_and_not_unproven_fields(self) -> None:
        for proven in (
            "sex",
            "level",
            "label_id",
            "win_time",
            "lose_time",
            "reserved_35",
            "runout_numerator",
            "runout_denominator",
            "flags",
            "hide_name",
            "avoid_kick",
            "reverse_kick",
            "name_colour",
            "vip_level",
            "vip_type",
            "camp",
        ):
            self.assertTrue(hasattr(PreparePlayer, proven), proven)
        self.assertTrue(hasattr(PrepareRoom, "room_locked"))
        self.assertTrue(hasattr(PrepareRoom, "main_camp"))
        for unproven in ("ready", "seat", "slot", "guild"):
            self.assertFalse(hasattr(PreparePlayer, unproven), unproven)
            self.assertFalse(hasattr(PrepareRoom, unproven), unproven)

    def test_to_dict_reports_both_neutral_and_semantic_keys(self) -> None:
        payload = decode_prepare_room(HAND_BUILT_ONE_PLAYER).to_dict()
        self.assertEqual(payload["player_count"], 1)
        self.assertEqual(payload["field_10"], CAMP_BLUE)
        self.assertEqual(payload["main_camp"], CAMP_BLUE)
        self.assertEqual(payload["room_locked"], 1)
        self.assertTrue(payload["is_room_locked"])
        p = payload["players"][0]
        self.assertEqual(p["name_raw_hex"], "b7bfd6f7")
        self.assertEqual(p["unknown_07_hex"], "3412")
        self.assertEqual(p["label_id"], 0x1234)
        self.assertEqual(p["level"], 100)
        self.assertEqual(p["win_time"], 21)
        self.assertEqual(p["lose_time"], 9)
        self.assertEqual(p["reserved_35"], 0xDEADBEEF)
        self.assertEqual(p["runout_numerator"], 3)
        self.assertEqual(p["runout_denominator"], 30)
        self.assertEqual(p["camp"], CAMP_BLUE)
        self.assertTrue(p["hide_name"])
        self.assertFalse(p["avoid_kick"])
        self.assertTrue(p["reverse_kick"])
        for neutral in ("field_05", "field_41", "field_42", "field_43", "field_44", "field_45"):
            self.assertIn(neutral, p)


class TestNameAndOpaqueBytes(unittest.TestCase):
    def test_name_text_requires_explicit_encoding(self) -> None:
        player = PreparePlayer(player_id=1, name_raw="房主".encode("gbk"), field_45=CAMP_BLUE)
        with self.assertRaises(TypeError):
            player.name_text()  # type: ignore[call-arg]

    def test_name_is_opaque_bytes_not_a_charset(self) -> None:
        gbk = PreparePlayer.from_text(player_id=1, name="房主", encoding="gbk", camp=CAMP_BLUE)
        utf8 = PreparePlayer.from_text(player_id=1, name="房主", encoding="utf-8", camp=CAMP_BLUE)
        self.assertNotEqual(gbk.name_raw, utf8.name_raw)
        for player in (gbk, utf8):
            frame = encode_prepare_room(map_id=1, players=[player], main_camp=CAMP_BLUE)
            self.assertEqual(decode_prepare_room(frame).players[0].name_raw, player.name_raw)

    def test_padding_after_nul_stops_at_0x2c_and_does_not_swallow_stats(self) -> None:
        # 4 GBK bytes at 0x09..0x0c, NUL at 0x0d, slack at 0x0e..0x2c (31 bytes).
        # Bytes 0x2d..0x40 are the 5 u32 stats fields and must stay separate.
        entry = bytearray(HAND_BUILT_ONE_PLAYER)
        entry[HEADER_LENGTH + 0x0E : HEADER_LENGTH + 0x2D] = b"\xee" * (0x2D - 0x0E)
        room = decode_prepare_room(bytes(entry))
        p = room.players[0]
        self.assertEqual(p.name_padding, b"\xee" * (0x2D - 0x0E))
        self.assertEqual(p.win_time, 21)
        self.assertEqual(p.lose_time, 9)
        self.assertEqual(p.reserved_35, 0xDEADBEEF)
        self.assertEqual(p.runout_numerator, 3)
        self.assertEqual(p.runout_denominator, 30)
        self.assertEqual(encode_prepare_room(**room.to_kwargs()), bytes(entry))

    def test_padding_that_does_not_fit_36_bytes_is_rejected(self) -> None:
        with self.assertRaises(PrepareRoomCodecError):
            PreparePlayer(
                player_id=1,
                name_raw=b"A" * MAX_NAME_BYTES,
                name_padding=b"\x00",
                field_45=CAMP_BLUE,
            )
        self.assertEqual(NAME_CAPACITY, 36)
        self.assertEqual(MAX_NAME_BYTES, 35)


class TestEntryBoundaries(unittest.TestCase):
    def test_second_entry_starts_at_0x59(self) -> None:
        players = [
            PreparePlayer(player_id=0x11111111, name_raw=b"a", field_45=CAMP_BLUE),
            PreparePlayer(player_id=0x22222222, name_raw=b"b", field_45=CAMP_RED),
        ]
        frame = encode_prepare_room(map_id=1, players=players, main_camp=CAMP_BLUE)
        first = HEADER_LENGTH
        second = HEADER_LENGTH + PLAYER_ENTRY_LENGTH
        self.assertEqual(first, 0x13)
        self.assertEqual(second, 0x59)
        self.assertEqual(struct.unpack_from("<I", frame, first)[0], 0x11111111)
        self.assertEqual(struct.unpack_from("<I", frame, second)[0], 0x22222222)
        self.assertEqual(frame[first + E_SEX], SEX_MALE)
        self.assertEqual(frame[second + E_SEX], SEX_MALE)
        self.assertEqual(frame[first + E_CAMP], CAMP_BLUE)
        self.assertEqual(frame[second + E_CAMP], CAMP_RED)

    def test_zero_one_two_players_match_the_wire_length(self) -> None:
        for count, length in ((0, 19), (1, 89), (2, 159)):
            players = [
                PreparePlayer(player_id=index, name_raw=b"x", field_45=CAMP_BLUE)
                for index in range(count)
            ]
            frame = encode_prepare_room(
                map_id=1001,
                players=players,
                main_camp=CAMP_BLUE if count else CAMP_NONE,
            )
            self.assertEqual(len(frame), length)
            self.assertEqual(frame[0x12], count)
            decoded = decode_prepare_room(frame)
            self.assertEqual(decoded.player_count, count)
            self.assertEqual(decoded.expected_length, length)

    def test_max_255_players_fits_the_u8_count(self) -> None:
        players = [
            PreparePlayer(
                player_id=index,
                name_raw=b"x",
                field_45=CAMP_BLUE if index % 2 == 0 else CAMP_RED,
            )
            for index in range(255)
        ]
        frame = encode_prepare_room(map_id=1, players=players, main_camp=CAMP_BLUE)
        self.assertEqual(frame[0x12], 0xFF)
        self.assertEqual(len(frame), HEADER_LENGTH + 255 * PLAYER_ENTRY_LENGTH)
        decoded = decode_prepare_room(frame)
        self.assertEqual(decoded.player_count, 255)
        self.assertEqual(encode_prepare_room(**decoded.to_kwargs()), frame)

    def test_empty_name_is_a_single_nul(self) -> None:
        player = PreparePlayer(player_id=1, name_raw=b"", field_45=CAMP_BLUE)
        frame = encode_prepare_room(map_id=1, players=[player], main_camp=CAMP_BLUE)
        self.assertEqual(frame[HEADER_LENGTH + 0x09], 0x00)
        self.assertEqual(decode_prepare_room(frame).players[0].name_raw, b"")

    def test_truncated_body_of_two_players_is_rejected(self) -> None:
        players = [
            PreparePlayer(player_id=index, name_raw=b"x", field_45=CAMP_BLUE)
            for index in range(2)
        ]
        frame = encode_prepare_room(map_id=1, players=players, main_camp=CAMP_BLUE)
        with self.assertRaises(PrepareRoomCodecError) as ctx:
            decode_prepare_room(frame[:-1])
        self.assertIn("declared player_count 2", str(ctx.exception))

    def test_declared_count_zero_with_a_body_is_rejected(self) -> None:
        frame = bytearray(HAND_BUILT_ONE_PLAYER)
        frame[0x12] = 0
        with self.assertRaises(PrepareRoomCodecError):
            decode_prepare_room(bytes(frame))

    def test_header_only_with_a_declared_body_is_rejected(self) -> None:
        frame = bytearray(encode_prepare_room(map_id=1, players=[]))
        frame[0x12] = 1
        with self.assertRaises(PrepareRoomCodecError):
            decode_prepare_room(bytes(frame))


if __name__ == "__main__":
    unittest.main()
