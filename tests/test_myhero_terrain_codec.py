"""Unit tests for server/myhero_terrain_codec.py and the water-speed recovery tool."""

from __future__ import annotations

import struct
import unittest
from pathlib import Path

from server.myhero_terrain_codec import (
    BATTLE_LOCAL_SOD_SUBCOMMANDS,
    BATTLE_ROUTED_SOD_SUBCOMMANDS,
    PROCEDURE_ROUTED_SOD_SUBCOMMANDS,
    SOD_ATTRIBUTE_FRAME_LENGTH,
    SOD_FLOAT_FIELD_BY_COMMAND,
    SOD_MOVE_SPEED_FIELD_OFFSET,
    STATUS_ID_WATER,
    SceneObjectFloatUpdate,
    TerrainCodecError,
    WadingPolicy,
    WadingTracker,
    WaterSurface,
    decode_sod_float_update,
    encode_sod_float_update,
    plan_wading_transition,
    status_add_frame,
    status_remove_frame,
)
from tools import recover_myhero_terrain_speed as recovery

REPO_ROOT = Path(__file__).resolve().parents[1]


def quad(y: float = 5.0, half: float = 2.0):
    """Two triangles forming an axis-aligned square sheet at ``y``."""
    a = (-half, y, -half)
    b = (half, y, -half)
    c = (half, y, half)
    d = (-half, y, half)
    return [(a, b, c), (a, c, d)]


class RoutingConstantTests(unittest.TestCase):
    def test_battle_local_cases_are_distinguished_from_base_fallback(self) -> None:
        self.assertEqual(
            sorted(BATTLE_LOCAL_SOD_SUBCOMMANDS),
            [0x02, 0x09, 0x0B, 0x0C, 0x0D, 0x1E, 0x1F, 0x20, 0x46, 0x55],
        )

    def test_procedure_dispatch_has_54_of_the_105_possible_subcommands(self) -> None:
        self.assertEqual(len(PROCEDURE_ROUTED_SOD_SUBCOMMANDS), 54)
        self.assertTrue(PROCEDURE_ROUTED_SOD_SUBCOMMANDS < set(range(0x01, 0x6A)))

    def test_speed_command_reaches_base_fallback_in_battle(self) -> None:
        self.assertIn(0x08, PROCEDURE_ROUTED_SOD_SUBCOMMANDS)
        self.assertNotIn(0x08, BATTLE_LOCAL_SOD_SUBCOMMANDS)
        self.assertIn(0x08, BATTLE_ROUTED_SOD_SUBCOMMANDS)
        self.assertIn(0x0D, BATTLE_ROUTED_SOD_SUBCOMMANDS)
        self.assertNotIn(0x0D, PROCEDURE_ROUTED_SOD_SUBCOMMANDS)

    def test_only_command_08_targets_the_field_the_speed_getter_reads(self) -> None:
        self.assertEqual(SOD_FLOAT_FIELD_BY_COMMAND[0x08], SOD_MOVE_SPEED_FIELD_OFFSET)
        self.assertEqual(SOD_MOVE_SPEED_FIELD_OFFSET, 0x60)
        self.assertEqual(SOD_FLOAT_FIELD_BY_COMMAND[0x0D], 0x68)


class FrameTests(unittest.TestCase):
    def test_speed_frame_is_ten_bytes_in_the_recovered_order(self) -> None:
        frame = SceneObjectFloatUpdate(char_id=0x01020304, command=0x08, value=2.5)
        self.assertEqual(frame.encode(), struct.pack("<BBIf", 0x07, 0x08, 0x01020304, 2.5))
        self.assertEqual(len(frame.encode()), SOD_ATTRIBUTE_FRAME_LENGTH)
        self.assertEqual(frame.encode().hex(), "07080403020100002040")

    def test_the_second_float_command_reuses_the_same_shape(self) -> None:
        frame = encode_sod_float_update(7, 1.25, command=0x0D)
        self.assertEqual(frame, struct.pack("<BBIf", 0x07, 0x0D, 7, 1.25))
        self.assertEqual(decode_sod_float_update(frame).field_offset, 0x68)

    def test_round_trip_preserves_every_field(self) -> None:
        original = SceneObjectFloatUpdate(char_id=0xFFFFFFFF, command=0x08, value=0.5)
        again = decode_sod_float_update(original.encode())
        self.assertEqual(again, original)
        self.assertEqual(again.encode(), original.encode())
        self.assertTrue(again.routed_in_procedure)
        self.assertTrue(again.routed_in_battle)

    def test_a_float_round_trip_keeps_the_float32_value(self) -> None:
        again = decode_sod_float_update(encode_sod_float_update(3, 0.001))
        self.assertAlmostEqual(again.value, 0.001, places=6)

    def test_malformed_frames_are_rejected(self) -> None:
        good = encode_sod_float_update(9, 3.0)
        with self.assertRaises(TerrainCodecError):
            decode_sod_float_update(good[:-1])
        with self.assertRaises(TerrainCodecError):
            decode_sod_float_update(good + b"\x00")
        with self.assertRaises(TerrainCodecError):
            decode_sod_float_update(b"\x06" + good[1:])
        with self.assertRaises(TerrainCodecError):
            decode_sod_float_update("not bytes")
        with self.assertRaises(TerrainCodecError):
            decode_sod_float_update(struct.pack("<BBIf", 0x07, 0x08, 9, float("inf")))

    def test_invalid_commands_ids_and_speeds_are_rejected(self) -> None:
        with self.assertRaises(TerrainCodecError):
            encode_sod_float_update(1, 3.0, command=0x09)  # u32 command, not a float
        for bad in (0, -1, 0x1_0000_0000, True, 1.0):
            with self.assertRaises(TerrainCodecError):
                encode_sod_float_update(bad, 3.0)
        for bad in (0.0, -1.0, 1001.0, float("nan"), float("inf"), "3"):
            with self.assertRaises(TerrainCodecError):
                encode_sod_float_update(1, bad)


class StatusFrameTests(unittest.TestCase):
    def test_water_status_add_is_the_16_byte_0812_frame(self) -> None:
        frame = status_add_frame(0x01020304)
        self.assertEqual(len(frame), 16)
        self.assertEqual(frame[:2], b"\x08\x12")
        self.assertEqual(struct.unpack_from("<I", frame, 2)[0], 0x01020304)
        self.assertEqual(frame[6], 1)
        self.assertEqual(struct.unpack_from("<H", frame, 7)[0], STATUS_ID_WATER)
        self.assertEqual(struct.unpack_from("<I", frame, 9)[0], 0x01020304)

    def test_water_status_remove_is_the_10_byte_0809_frame(self) -> None:
        frame = status_remove_frame(0x01020304)
        self.assertEqual(len(frame), 10)
        self.assertEqual(frame[:2], b"\x08\x09")
        self.assertEqual(struct.unpack_from("<H", frame, 7)[0], STATUS_ID_WATER)
        self.assertEqual(frame[9], 0)

    def test_status_frames_reject_invalid_ids(self) -> None:
        for bad in (0, -2, 0x1_0000_0000, True):
            with self.assertRaises(ValueError):
                status_add_frame(bad)


class WaterSurfaceTests(unittest.TestCase):
    def test_a_flat_sheet_projects_to_points_inside_and_outside(self) -> None:
        surface = WaterSurface.from_triangles(quad())
        self.assertAlmostEqual(surface.plane_y, 5.0)
        self.assertTrue(surface.contains_xz(0.0, 0.0))
        self.assertTrue(surface.contains_xz(1.5, 1.5))
        self.assertFalse(surface.contains_xz(2.5, 0.0))
        self.assertFalse(surface.contains_xz(0.0, -2.5))
        self.assertEqual(surface.bounds, (-2.0, 2.0, -2.0, 2.0))

    def test_depth_is_positive_below_the_sheet_and_negative_above_it(self) -> None:
        surface = WaterSurface.from_triangles(quad(y=8.9))
        self.assertAlmostEqual(surface.depth_at(7.5), 1.4)
        self.assertAlmostEqual(surface.depth_at(9.0), -0.1)

    def test_a_sloped_or_degenerate_sheet_is_rejected(self) -> None:
        first, second = quad()
        sloped = [first, (second[0], second[1], (second[2][0], second[2][1] + 3.0, second[2][2]))]
        with self.assertRaises(TerrainCodecError):
            WaterSurface.from_triangles(sloped)
        flat_line = [((0, 1, 0), (1, 1, 0), (2, 1, 0))]
        with self.assertRaises(TerrainCodecError):
            WaterSurface.from_triangles(flat_line)
        with self.assertRaises(TerrainCodecError):
            WaterSurface.from_triangles([((0, 1, 0), (1, 1, 0), (0, float("nan"), 1))])
        with self.assertRaises(TerrainCodecError):
            WaterSurface.from_triangles([((0, 1, 0), (1, 1, 0))])


class WadingTrackerTests(unittest.TestCase):
    def tracker(self, **policy_kwargs):
        surface = WaterSurface.from_triangles(quad(y=10.0, half=2.0))
        return WadingTracker(surface, clearance=1.44, policy=WadingPolicy(**policy_kwargs))

    def test_entering_needs_both_the_footprint_and_the_depth_gate(self) -> None:
        tracker = self.tracker()
        outside = tracker.observe((5.0, 12.0, 0.0))
        self.assertEqual(outside.transition, "none")
        self.assertFalse(tracker.inside)
        entered = tracker.observe((0.0, 10.0, 0.0))  # foot 8.56 -> 1.44 m deep
        self.assertEqual(entered.transition, "enter")
        self.assertTrue(tracker.inside)

    def test_a_dry_footprint_does_not_enter(self) -> None:
        tracker = self.tracker()
        state = tracker.observe((0.0, 11.44, 0.0))  # foot exactly on the sheet
        self.assertEqual(state.transition, "none")
        self.assertFalse(tracker.inside)

    def test_exit_depth_gives_hysteresis_between_the_two_gates(self) -> None:
        # surface y = 10, clearance 1.44 -> depth = 11.44 - root_y
        tracker = self.tracker(enter_depth_m=0.5, exit_depth_m=0.2)
        self.assertEqual(tracker.observe((0.0, 10.0, 0.0)).transition, "enter")  # 1.44 m
        shallow = tracker.observe((0.0, 11.14, 0.0))  # 0.30 m: inside the gap
        self.assertEqual(shallow.transition, "stay")
        self.assertTrue(tracker.inside)
        self.assertEqual(tracker.observe((0.0, 11.34, 0.0)).transition, "exit")  # 0.10 m
        self.assertFalse(tracker.inside)

    def test_leaving_the_footprint_exits_even_when_still_deep(self) -> None:
        tracker = self.tracker()
        tracker.observe((0.0, 10.0, 0.0))
        self.assertEqual(tracker.observe((9.0, 10.0, 0.0)).transition, "exit")

    def test_invalid_inputs_are_rejected(self) -> None:
        tracker = self.tracker()
        with self.assertRaises(TerrainCodecError):
            tracker.observe((0.0, 10.0))
        with self.assertRaises(TerrainCodecError):
            tracker.observe((0.0, float("nan"), 0.0))
        with self.assertRaises(TerrainCodecError):
            WadingTracker(WaterSurface.from_triangles(quad()), clearance=-1.0)


class PolicyTests(unittest.TestCase):
    def test_multiplier_is_a_clamped_product_with_no_other_term(self) -> None:
        policy = WadingPolicy(speed_multiplier=0.5, minimum_speed=0.25, maximum_speed=10.0)
        self.assertAlmostEqual(policy.effective_speed(4.0), 2.0)
        self.assertAlmostEqual(policy.effective_speed(0.1), 0.25)  # clamped up
        self.assertAlmostEqual(policy.effective_speed(100.0), 10.0)  # clamped down

    def test_invalid_policies_are_rejected(self) -> None:
        for kwargs in (
            {"speed_multiplier": 0.0},
            {"speed_multiplier": 1.5},
            {"enter_depth_m": 0.1, "exit_depth_m": 0.1},
            {"minimum_speed": 5.0, "maximum_speed": 1.0},
            {"enter_depth_m": -1.0},
        ):
            with self.assertRaises(TerrainCodecError):
                WadingPolicy(**kwargs)


class SequenceTests(unittest.TestCase):
    def test_entry_sends_status_before_the_slowed_value(self) -> None:
        frames = plan_wading_transition(42, entering=True, base_speed=4.0)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0][:2], b"\x08\x12")
        self.assertEqual(frames[1][:2], b"\x07\x08")
        self.assertAlmostEqual(decode_sod_float_update(frames[1]).value, 2.4, places=5)

    def test_exit_removes_status_before_restoring_the_value(self) -> None:
        frames = plan_wading_transition(42, entering=False, base_speed=4.0)
        self.assertEqual(frames[0][:2], b"\x08\x09")
        self.assertAlmostEqual(decode_sod_float_update(frames[1]).value, 4.0)

    def test_the_speed_frame_can_be_left_out_when_the_consumer_is_unknown(self) -> None:
        self.assertEqual(
            len(plan_wading_transition(1, entering=True, base_speed=3.0, include_speed_frame=False)), 1
        )
        self.assertEqual(
            len(plan_wading_transition(1, entering=False, base_speed=3.0, include_speed_frame=False)), 1
        )

    def test_invalid_base_speed_is_rejected(self) -> None:
        with self.assertRaises(TerrainCodecError):
            plan_wading_transition(1, entering=True, base_speed=0.0)


class RecoveryToolTests(unittest.TestCase):
    """Re-derive the report numbers from the shipped bytes, when they are present."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.dll = recovery.DEFAULT_DLL
        cls.client = recovery.DEFAULT_CLIENT
        cls.collision = recovery.DEFAULT_COLLISION
        if not (cls.dll.is_file() and (cls.client / "Resource.data").is_file()
                and cls.collision.is_file()):
            raise unittest.SkipTest("shipped client artifacts are not present")

    def test_the_engine_core_hash_matches_the_recovered_symbolication(self) -> None:
        self.assertEqual(recovery.sha256_file(self.dll), recovery.EXPECTED_DLL_SHA256)

    def test_every_instruction_anchor_is_present(self) -> None:
        from tools.recover_myhero_prepare_room import PeImage

        anchors, failures = recovery.verify_anchors(PeImage(self.dll))
        self.assertEqual(failures, [])
        self.assertGreaterEqual(len(anchors), 60)
        self.assertTrue(all(anchor["verified"] for anchor in anchors))

    def test_real_binary_battle_default_forwards_speed_command(self) -> None:
        from tools.recover_myhero_prepare_room import PeImage

        tables = recovery.dispatch_tables(PeImage(self.dll))
        self.assertNotIn(0x08, tables["battle"]["locally_routed"])
        self.assertIn(0x08, tables["battle"]["routed"])
        self.assertIn(0x08, tables["procedure"]["routed"])
        self.assertTrue(tables["battle"]["matches_codec"])
        self.assertTrue(tables["procedure"]["matches_codec"])

    def test_the_water_sheet_sits_above_the_authored_floor(self) -> None:
        geometry = recovery.water_geometry(self.client, self.collision)
        self.assertEqual(geometry["mesh"], recovery.WATER_MESH)
        self.assertEqual(geometry["material"], recovery.WATER_MATERIAL)
        self.assertEqual(geometry["triangle_count"], 211)
        self.assertEqual(geometry["vertex_count"], 234)
        self.assertAlmostEqual(geometry["plane_y"], 8.899823, places=5)
        self.assertLess(geometry["plane_span_m"], 0.01)
        self.assertGreater(geometry["depth_min_m"], 0.5)
        self.assertTrue(geometry["depth_positive_everywhere"])

    def test_the_recovered_sheet_classifies_a_real_river_point(self) -> None:
        geometry = recovery.water_geometry(self.client, self.collision)
        sample = geometry["samples"][0]
        from tools.probe_myhero_scene_assets import PairedArchive
        from tools.preview_myhero_square_scene import mesh as parse_ogre_mesh

        archive = PairedArchive(self.client / "Resource.data", self.client / "Data.index.txt")
        try:
            _record, _entry, data = archive.read_by_name(recovery.WATER_MESH)
        finally:
            archive.close()
        positions = parse_ogre_mesh(data)[0]["geometry"]["position"]
        index = parse_ogre_mesh(data)[0]["indices"]
        triangles = [
            tuple(tuple(float(v) for v in positions[index[3 * i + k]]) for k in range(3))
            for i in range(len(index) // 3)
        ]
        surface = WaterSurface.from_triangles(triangles)
        self.assertTrue(surface.contains_xz(sample["x"], sample["z"]))
        self.assertAlmostEqual(surface.depth_at(sample["foot_y"]), sample["depth_m"], places=3)


if __name__ == "__main__":
    unittest.main()
