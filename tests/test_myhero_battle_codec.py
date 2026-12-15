"""Unit tests for server/myhero_battle_codec.py and binary evidence anchors."""

from __future__ import annotations

import math
from pathlib import Path
import struct
import unittest

from server import myhero_battle_codec as bc
from server.myhero_prepare_room_codec import CAMP_BLUE, CAMP_RED, SEX_FEMALE, SEX_MALE, PreparePlayer
from tools import recover_myhero_battle_protocol as recovery


class TestBattleCodecPackets(unittest.TestCase):
    def test_c2s_start_cancel_and_acks_roundtrip(self) -> None:
        start = bc.StartBattleRequest()
        self.assertEqual(start.encode(), b"\x0e\x17")
        self.assertEqual(bc.decode_c2s_battle_control(b"\x0e\x17"), start)

        cancel = bc.CancelStartBattleRequest()
        self.assertEqual(cancel.encode(), b"\x0e\x19")
        self.assertEqual(bc.decode_c2s_battle_control(b"\x0e\x19"), cancel)

        ack_load = bc.BattleMapLoadedAck(map_id=501)
        wire = ack_load.encode()
        self.assertEqual(len(wire), 4)
        self.assertEqual(wire, b"\x0e\x37\xf5\x01")
        self.assertEqual(bc.decode_c2s_battle_control(wire).map_id, 501)

        ack_sync = bc.SceneSyncAck()
        self.assertEqual(ack_sync.encode(), b"\x04\x1a")
        self.assertEqual(bc.decode_c2s_battle_control(b"\x04\x1a"), ack_sync)

    def test_c2s_rejects_bad_lengths_and_opcodes(self) -> None:
        for bad in (b"", b"\x0e", b"\x0e\x17\x00", b"\x0e\x37\x01", b"\x0e\x37\x01\x00\x00", b"\x04\x1a\x00", b"\x04\x99"):
            with self.assertRaises(bc.BattleCodecError):
                bc.decode_c2s_battle_control(bad)

    def test_s2c_0e31_and_0e41_exact_2_bytes(self) -> None:
        wire_31 = bc.encode_battle_start_load()
        self.assertEqual(wire_31, b"\x0e\x31")
        dec_31 = bc.decode_battle_start_load(wire_31)
        self.assertEqual(dec_31.trailing, b"")
        with self.assertRaises(bc.BattleCodecError):
            bc.decode_battle_start_load(b"\x0e\x31\x00")
        dec_31_long = bc.decode_battle_start_load(b"\x0e\x31\xaa", allow_longer=True)
        self.assertEqual(dec_31_long.trailing, b"\xaa")

        wire_41 = bc.encode_battle_preload_notify()
        self.assertEqual(wire_41, b"\x0e\x41")
        self.assertEqual(bc.BattlePreloadNotifyCommand.decode(wire_41).trailing, b"")

    def test_s2c_0e33_direct_load_roundtrip_and_map_guard(self) -> None:
        wire = bc.encode_battle_direct_load(
            map_id=1, user_num=2, max_user_num=6, field_08=0, flag_0a=1,
            require_verified_battle_map=True,
        )
        self.assertEqual(len(wire), 11)
        self.assertEqual(wire[:4], b"\x0e\x33\x01\x00")
        dec = bc.decode_battle_direct_load(wire)
        self.assertEqual((dec.map_id, dec.user_num, dec.max_user_num, dec.field_08, dec.flag_0a), (1, 2, 6, 0, 1))

        # PrepareRoom map 201 and missing-OSM map 904 must be rejected as battle maps
        for bad_map in (201, 202, 904, 9999):
            with self.assertRaises(bc.BattleCodecError):
                bc.require_battle_map(bad_map)
        # Map 1, 501, 800 all verified miwusenlin.osm battle maps
        for good_map in bc.MIWUSENLIN_BATTLE_MAP_IDS:
            entry = bc.require_battle_map(good_map)
            self.assertEqual(entry.file_name, "miwusenlin.osm")

    def test_s2c_0e44_load_progress(self) -> None:
        wire = bc.encode_battle_load_progress(char_id=9001, percent=100)
        self.assertEqual(len(wire), 7)
        dec = bc.BattleLoadProgressCommand.decode(wire)
        self.assertEqual(dec.char_id, 9001)
        self.assertEqual(dec.percent, 100)
        with self.assertRaises(bc.BattleCodecError):
            bc.encode_battle_load_progress(char_id=True, percent=50)  # type: ignore[arg-type]

    def test_s2c_0e29_add_battle_player_for_ephemeral_bot(self) -> None:
        bot = PreparePlayer.from_text(
            player_id=900001,
            name="人机1号",
            encoding="gbk",
            sex=SEX_FEMALE,
            level=5,
            camp=CAMP_RED,
        )
        wire = bc.encode_add_battle_player(bot)
        self.assertEqual(len(wire), 72)
        self.assertEqual(wire[:2], b"\x0e\x29")
        dec = bc.decode_add_battle_player(wire)
        self.assertEqual(dec.player.player_id, 900001)
        self.assertEqual(dec.player.sex, SEX_FEMALE)
        self.assertEqual(dec.player.camp, CAMP_RED)
        self.assertEqual(dec.player.name_text("gbk"), "人机1号")
        with self.assertRaises(bc.BattleCodecError):
            bc.decode_add_battle_player(wire[:-1])

    def test_s2c_0435_and_0436_time_sync(self) -> None:
        wire35 = bc.encode_battle_time_sync(
            end_time_sec=1700000600, ready_end_time_sec=1700000000, round_index=1, total_rounds=3
        )
        self.assertEqual(len(wire35), 12)
        dec35 = bc.decode_battle_time_sync(wire35)
        self.assertEqual(dec35.end_time_sec, 1700000600)
        self.assertEqual(dec35.ready_end_time_sec, 1700000000)
        self.assertEqual((dec35.round_index, dec35.total_rounds), (1, 3))

        pkt36 = bc.BattleTimeSyncWithFloatCommand(
            f32_at_02=30.5, end_time_sec=1700000600, ready_end_time_sec=1700000000
        )
        wire36 = pkt36.encode()
        self.assertEqual(len(wire36), 14)
        dec36 = bc.BattleTimeSyncWithFloatCommand.decode(wire36)
        self.assertAlmostEqual(dec36.f32_at_02, 30.5, places=5)
        self.assertEqual(dec36.end_time_sec, 1700000600)
        with self.assertRaises(bc.BattleCodecError):
            bc.BattleTimeSyncWithFloatCommand(f32_at_02=math.nan, end_time_sec=1, ready_end_time_sec=1)


class TestWireYAndCullingAndSequence(unittest.TestCase):
    def test_wire_y_offset_semantics(self) -> None:
        gy = bc.MIWUSENLIN_GROUND_Y_AT_TEST_POINTS
        wy = bc.wire_y_from_ground_y(gy)
        self.assertAlmostEqual(wy, gy - 1.5, places=6)
        self.assertAlmostEqual(bc.ground_y_from_wire_y(wy), gy, places=6)
        with self.assertRaises(bc.BattleCodecError):
            bc.ground_y_from_wire_y(bc.RAYCAST_SENTINEL_Y)
        with self.assertRaises(bc.BattleCodecError):
            bc.wire_y_from_ground_y(float("inf"))

    def test_remote_culling_geometry_matches_sodm_constants(self) -> None:
        # Blue (-40, 0) vs Red (+40, 0): view center is (-40, -10), dist = hypot(80, 10) ~= 80.62m > 44m
        dist_far = bc.remote_view_distance_xz((-40.0, 0.0), (40.0, 0.0))
        self.assertAlmostEqual(dist_far, math.hypot(80.0, 10.0), places=5)
        self.assertFalse(bc.is_within_remote_spawn_range((-40.0, 0.0), (40.0, 0.0)))

        # Bot at (-25, 0): view center (-40, -10), dist = hypot(15, 10) ~= 18.03m <= 44m -> spawns immediately
        self.assertTrue(bc.is_within_remote_spawn_range((-40.0, 0.0), (-25.0, 0.0)))

    def test_sequence_validator_accepts_minimal_player_plus_bot_chain(self) -> None:
        steps = [
            bc.BattleInitStep("C2S", "0e/17"),
            bc.BattleInitStep("S2C", "0e/31"),
            bc.BattleInitStep("C2S", "0e/37", map_id=501),
            bc.BattleInitStep("S2C", "04/14", map_id=501),
            bc.BattleInitStep("S2C", "0e/29", char_id=900001),
            bc.BattleInitStep("S2C", "04/01", char_id=1),
            bc.BattleInitStep("S2C", "04/01", char_id=900001),
            bc.BattleInitStep("S2C", "02/0d", load_data_type=1),
            bc.BattleInitStep("C2S", "04/1a"),
            bc.BattleInitStep("S2C", "04/35"),
        ]
        ok, errors = bc.validate_battle_init_sequence(
            steps, main_char_id=1, preexisting_sodm_char_ids=(1,)
        )
        self.assertTrue(ok, msg=f"unexpected errors: {errors}")

    def test_sequence_validator_catches_missing_0e31_and_missing_bot_sodm(self) -> None:
        # Missing 0e/31 before 04/14 AND missing 0e/29 for bot 900001
        bad_steps = [
            bc.BattleInitStep("S2C", "04/14", map_id=1),
            bc.BattleInitStep("S2C", "04/01", char_id=1),
            bc.BattleInitStep("S2C", "04/01", char_id=900001),
            bc.BattleInitStep("S2C", "02/0d", load_data_type=1),
        ]
        ok, errors = bc.validate_battle_init_sequence(
            bad_steps, main_char_id=1, preexisting_sodm_char_ids=(1,)
        )
        self.assertFalse(ok)
        joined = "\n".join(errors)
        self.assertIn("0e/31", joined)
        self.assertIn("900001", joined)


class TestBinaryAnchors(unittest.TestCase):
    def test_all_engine_core_anchors_pass(self) -> None:
        if not recovery.DEFAULT_DLL.exists():
            self.skipTest("EngineCore.dll not present in workspace")
        report = recovery.build_report(recovery.DEFAULT_DLL)
        self.assertTrue(report["all_checks_passed"], msg=report["dll_verification"])


if __name__ == "__main__":
    unittest.main()
