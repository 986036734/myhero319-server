"""Unit tests for tools/recover_myhero_npc_dispatch_ground_review.py.

The tests pin the three corrections this review exists for:

* the NPC HP family is ``0x09`` and its chain (family byte -> event 0xC78 ->
  ``GamePro_Main`` slot ``+0x38`` -> ``0x100b8b90`` -> SODM slots) still
  resolves against the shipped ``EngineCore.dll``;
* the three sub-command frames keep their field offsets, widths and tail names,
  and ``09/03`` keeps dispatching nothing;
* ``07/08`` still lands on the generic handler through the family-0x07 default,
  and the first ``0x04/0x05`` placement is still the template placement in
  ``0x101e5a30`` rather than a wire ``(x, z, 1)`` call.

The report is built once (``build_report`` is cached) so the suite stays a
single read of the binary.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.recover_myhero_npc_dispatch_ground_review import (  # noqa: E402
    DEFAULT_DLL,
    DEFAULT_REPORT,
    EXPECTED_DLL_SHA256,
    NPC_FRAME_WIDTHS,
    ReviewError,
    build_report,
    decode_npc_frame,
    encode_npc_flag,
    encode_npc_hp,
    encode_npc_value_f32,
    resolve_npc_dispatch,
    resolve_speed_default,
    verify_dll,
    verify_ground_path,
)

REPORT: dict | None = None


def report() -> dict:
    global REPORT
    if REPORT is None:
        REPORT = build_report(DEFAULT_DLL)
    return REPORT


class TestDllFingerprint(unittest.TestCase):
    def test_sha256_matches_the_expected_build(self) -> None:
        self.assertEqual(
            hashlib.sha256(DEFAULT_DLL.read_bytes()).hexdigest(), EXPECTED_DLL_SHA256
        )

    def test_every_anchor_and_table_entry_matches(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        self.assertEqual(result["failures"], [], json.dumps(result["failures"][:3], indent=2))
        self.assertTrue(result["ok"])

    def test_the_review_adds_new_anchors_instead_of_replaying_the_old_set(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        anchors = result["instruction_anchors"]
        self.assertGreaterEqual(anchors["new"], 70)
        self.assertLessEqual(anchors["reused"], 5)
        self.assertGreaterEqual(anchors["total"], anchors["new"] + anchors["reused"])

    def test_no_anchor_targets_the_old_0x07_name_for_the_npc_head(self) -> None:
        """The head is family 0x09; a 0x07 claim must not sneak back in."""
        for item in report()["evidence"]["instruction_anchors"]:
            self.assertNotIn("fam07", item["claim"])
        self.assertEqual(report()["npc_dispatch"]["family"], "0x09")
        self.assertEqual(report()["npc_dispatch"]["head"], "0x100b8b90")


class TestNpcDispatchChain(unittest.TestCase):
    def setUp(self) -> None:
        self.dispatch = resolve_npc_dispatch(DEFAULT_DLL)

    def test_chain_is_byte_closed(self) -> None:
        self.assertEqual(self.dispatch["problems"], [])
        self.assertTrue(self.dispatch["ok"])

    def test_family_table_entry_pushes_event_0xc78(self) -> None:
        self.assertEqual(self.dispatch["family"], "0x09")
        self.assertEqual(self.dispatch["family_handler"], "0x100d2bdb")
        self.assertEqual(self.dispatch["family_event"], "0x0c78")

    def test_event_switch_reaches_game_pro_slot_0x38(self) -> None:
        self.assertEqual(self.dispatch["event_index"], "0x0b")
        self.assertEqual(self.dispatch["event_jump_target"], "0x100236fd")
        self.assertEqual(self.dispatch["game_pro_slot"], "0x38")
        self.assertEqual(self.dispatch["head"], "0x100b8b90")

    def test_subcommands_map_to_the_expected_sodm_slots(self) -> None:
        subs = self.dispatch["sub_commands"]
        self.assertEqual(subs["0x00"]["slot"], "0x5c")
        self.assertEqual(subs["0x00"]["handler"], "0x101e6b40")
        self.assertEqual(subs["0x01"]["slot"], "0x74")
        self.assertEqual(subs["0x01"]["handler"], "0x101e6c10")
        self.assertEqual(subs["0x02"]["slot"], "0x6c")
        self.assertEqual(subs["0x02"]["handler"], "0x101e6cd0")
        self.assertEqual(subs["0x04"]["slot"], "0x58")

    def test_command_3_reaches_the_tail_but_dispatches_nothing(self) -> None:
        subs = self.dispatch["sub_commands"]
        self.assertFalse(subs["0x03"]["dispatches"])
        self.assertIsNone(subs["0x03"]["slot"])


class TestNpcFrames(unittest.TestCase):
    def test_hp_frame_layout(self) -> None:
        frame = encode_npc_hp(npc_id=0x11223344, hp=0x000004B0)
        self.assertEqual(len(frame), 10)
        self.assertEqual(frame[:2], b"\x09\x00")
        self.assertEqual(frame[2:6], struct.pack("<I", 0x11223344))
        self.assertEqual(frame[6:10], struct.pack("<I", 0x000004B0))
        decoded = decode_npc_frame(frame)
        self.assertEqual(decoded["npc_id"], 0x11223344)
        self.assertEqual(decoded["hp"], 0x000004B0)
        self.assertEqual(decoded["minimum_width"], 10)

    def test_flag_frame_is_eight_bytes_and_u16(self) -> None:
        frame = encode_npc_flag(npc_id=7, flag=0xFFFF)
        self.assertEqual(len(frame), 8)
        self.assertEqual(frame[6:8], b"\xff\xff")
        self.assertEqual(decode_npc_frame(frame)["flag"], 0xFFFF)
        self.assertEqual(NPC_FRAME_WIDTHS["09/01"], 8)

    def test_f32_frame_is_ten_bytes(self) -> None:
        frame = encode_npc_value_f32(npc_id=7, value=1.5)
        self.assertEqual(len(frame), 10)
        self.assertEqual(struct.unpack_from("<f", frame, 6)[0], 1.5)
        self.assertEqual(decode_npc_frame(frame)["value_f32"], 1.5)

    def test_short_frames_are_rejected(self) -> None:
        with self.assertRaises(ReviewError):
            decode_npc_frame(b"\x09\x00" + b"\x00" * 7)
        with self.assertRaises(ReviewError):
            decode_npc_frame(b"\x09\x01" + b"\x00" * 5)
        with self.assertRaises(ReviewError):
            decode_npc_frame(b"\x09\x00\x01")

    def test_wrong_family_is_rejected(self) -> None:
        with self.assertRaises(ReviewError):
            decode_npc_frame(b"\x07\x00" + b"\x00" * 8)

    def test_overflow_is_rejected(self) -> None:
        with self.assertRaises(ReviewError):
            encode_npc_flag(npc_id=1, flag=0x10000)
        with self.assertRaises(ReviewError):
            encode_npc_hp(npc_id=-1, hp=1)


class TestSpeedDefault(unittest.TestCase):
    def test_07_08_falls_through_to_the_generic_handler(self) -> None:
        speed = resolve_speed_default(DEFAULT_DLL)
        self.assertEqual(speed["problems"], [])
        self.assertEqual(speed["family_event"], "0x0c73")
        self.assertEqual(speed["head"], "0x100b5bf0")
        self.assertEqual(speed["bucket"], "0x0a")
        self.assertEqual(speed["default"], "0x100b6052")
        self.assertEqual(speed["generic_handler"], "0x100811b0")


class TestGroundReview(unittest.TestCase):
    def setUp(self) -> None:
        self.ground = verify_ground_path(DEFAULT_DLL)

    def test_no_structural_problem(self) -> None:
        self.assertEqual(self.ground["problems"], [])
        self.assertTrue(self.ground["ok"])

    def test_wire_has_no_y_and_xz_is_not_the_first_placement(self) -> None:
        self.assertIn("never present on the wire", self.ground["create_stores"]["y"])
        self.assertFalse(self.ground["first_placement"]["wire_xz_used"])
        self.assertEqual(self.ground["first_placement"]["entry"].split(" -> ")[0][:10], "0x101e4d50")

    def test_event_146b_is_outbound(self) -> None:
        self.assertEqual(self.ground["event_0x146b"]["direction"], "outbound")
        self.assertIn("0x101e2eb0", self.ground["event_0x146b"]["anchors"])

    def test_the_old_report_error_is_not_repeated(self) -> None:
        """The review must keep the object layer open instead of declaring it absent."""
        text = json.dumps(self.ground["unknowns"])
        self.assertIn("resolved at run time", text)
        self.assertIn("does not prove the object layer lacks one", text)
        self.assertNotIn("no terrain projection exists", text)

    def test_y_is_observed_on_the_record_not_from_the_player_offset(self) -> None:
        rule = self.ground["y_materialisation"]["observation_rule"]
        self.assertIn("record+0x50", rule)
        self.assertIn("1.44", rule)


class TestReportShape(unittest.TestCase):
    def test_report_is_complete_and_passing(self) -> None:
        data = report()
        self.assertTrue(data["all_checks_passed"], json.dumps(data["checks"], indent=2))
        for key in (
            "scope",
            "corrections",
            "npc_dispatch",
            "npc_frames",
            "speed_default",
            "ground_review",
            "evidence",
            "proven_unknowns",
        ):
            self.assertIn(key, data)
        self.assertEqual(data["scope"]["dll_sha256"], EXPECTED_DLL_SHA256)
        self.assertFalse(data["scope"]["network_used"])

    def test_no_frame_section_still_calls_the_family_07(self) -> None:
        data = report()
        text = json.dumps(data["npc_frames"])
        self.assertNotIn("0x07/0x00", text)
        self.assertIn("0x101e6b40", text)

    def test_committed_report_matches_the_tool(self) -> None:
        if not DEFAULT_REPORT.exists():
            self.skipTest("report not generated yet")
        stored = json.loads(DEFAULT_REPORT.read_text(encoding="utf-8"))
        fresh = report()
        for key in ("npc_dispatch", "npc_frames", "speed_default", "ground_review"):
            self.assertEqual(stored[key], fresh[key], key)
        for item in stored["evidence"]["instruction_anchors"]:
            self.assertTrue(item["ok"], item["va"])


if __name__ == "__main__":
    unittest.main()
