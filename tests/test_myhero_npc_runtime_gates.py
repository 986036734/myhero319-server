"""Unit tests for tools/recover_myhero_npc_runtime_gates.py.

The tests pin three things:

* the byte-exact anchors / vtable slots / jump tables still resolve against the
  shipped ``EngineCore.dll`` (a repack or a different build fails loudly);
* the field census really shows that ``+0x74`` and ``+0x10`` have no consumer
  and that ``+0x24`` can only ever be cleared, which is what makes the
  "no packet can force visibility" claim checkable instead of asserted;
* the sample frames built here agree byte for byte with the closed-loop codec in
  ``server/myhero_scene_npc_codec.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import myhero_scene_npc_codec as snc  # noqa: E402
from tools.recover_myhero_npc_runtime_gates import (  # noqa: E402
    ADD_SCENE_NPC_LENGTH,
    DEFAULT_DLL,
    DEFAULT_REPORT,
    EXPECTED_DLL_SHA256,
    GateError,
    build_report,
    decode_npc_hp,
    encode_add_scene_npc,
    encode_npc_flag,
    encode_npc_hp,
    encode_npc_rotation,
    encode_remove_scene_npc,
    verify_divide_safety,
    verify_dll,
    verify_field_census,
    _image,
)

REPORT = None


def report() -> dict:
    global REPORT
    if REPORT is None:
        REPORT = build_report(DEFAULT_DLL)
    return REPORT


class TestDllFingerprint(unittest.TestCase):
    def test_sha256_matches_the_expected_build(self) -> None:
        import hashlib

        self.assertEqual(hashlib.sha256(DEFAULT_DLL.read_bytes()).hexdigest(), EXPECTED_DLL_SHA256)

    def test_image_base_is_0x10000000(self) -> None:
        self.assertEqual(_image().image_base, 0x10000000)


class TestStaticAnchors(unittest.TestCase):
    def test_every_instruction_anchor_is_byte_exact(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        failed = [item for item in result["instruction_anchors"]["items"] if not item["ok"]]
        self.assertEqual(failed, [], json.dumps(failed[:3], indent=2))
        self.assertGreaterEqual(result["instruction_anchors"]["total"], 95)

    def test_every_vtable_slot_resolves(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        self.assertEqual(result["vtable_checks"]["failed"], 0, json.dumps(result["vtable_checks"], indent=2))

    def test_every_jump_table_entry_resolves(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        self.assertEqual(result["switch_tables"]["failed"], 0, json.dumps(result["switch_tables"], indent=2))

    def test_rtti_names_identify_the_record_classes(self) -> None:
        result = verify_dll(DEFAULT_DLL)
        self.assertEqual(result["rtti_checks"]["failed"], 0, json.dumps(result["rtti_checks"], indent=2))
        names = {item["vtable"]: item["actual"] for item in result["rtti_checks"]["items"]}
        self.assertIn("stNpcData", names["0x1087e650"])
        self.assertIn("SceneObjectDataManager", names["0x1087e664"])
        self.assertIn("SceneObjectManager", names["0x1087e894"])

    def test_fam07_routes_to_the_sodm_slots_that_write_the_record(self) -> None:
        report_data = report()
        # 0x07/0x00 must be the kind-2 writer of +0x70, not 0x07/0x02.
        anchors = {
            item["va"]: item["insn"]
            for item in report_data["dll_verification"]["instruction_anchors"]["items"]
        }
        self.assertEqual(anchors["0x101e6b49"], "push 2")
        self.assertEqual(anchors["0x101e6b7d"], "mov dword ptr [ecx + 0x70], eax")
        self.assertEqual(anchors["0x101e6259"], "push 1")
        self.assertEqual(anchors["0x101e6bf8"], "mov edx, dword ptr [eax + 0x210]")


class TestFieldCensus(unittest.TestCase):
    def setUp(self) -> None:
        self.census = verify_field_census(_image())
        self.rows = self.census["fields"]

    def test_no_census_problem(self) -> None:
        self.assertEqual(self.census["problems"], [])

    def test_position_pair_is_read_but_the_disputed_fields_are_write_only(self) -> None:
        for offset in ("+0x6c", "+0x70", "+0x74", "+0x7c"):
            row = self.rows[offset]
            self.assertEqual(row["unexpected_readers"], [], offset)
            self.assertGreater(row["writer_count"], 0, offset)
        self.assertEqual(self.rows["+0x6c"]["reader_count"], 0)
        self.assertEqual(self.rows["+0x70"]["reader_count"], 0)
        self.assertEqual(self.rows["+0x74"]["reader_count"], 0)
        self.assertEqual(self.rows["+0x7c"]["reader_count"], 0)

    def test_the_only_plus_0x10_readers_are_sodm_radius_floats(self) -> None:
        row = self.rows["+0x10"]
        self.assertEqual(row["unexpected_readers"], [])
        self.assertEqual(
            sorted(item["va"] for item in row["readers"]), ["0x101e43b6", "0x101e4419"]
        )
        # Both are fadd, i.e. they read SODM's own float, and the anchors prove the base reload.
        for item in row["readers"]:
            self.assertTrue(item["insn"].startswith("fadd"), item)

    def test_plus_0x24_has_one_reader_and_only_clearing_writers(self) -> None:
        row = self.rows["+0x24"]
        self.assertEqual(row["reader_count"], 1)
        self.assertEqual(row["readers"][0]["va"], "0x101e41de")
        self.assertTrue(row["readers"][0]["insn"].startswith("movzx eax, byte ptr"))
        self.assertGreaterEqual(row["writer_count"], 3)
        for writer in row["writers"]:
            self.assertTrue(writer["insn"].endswith(", 0"), writer)

    def test_no_packet_can_write_the_visibility_gate(self) -> None:
        # Every writer sits in a ctor or in the range pass, never in a frame handler.
        row = self.rows["+0x24"]
        sites = sorted(writer["va"] for writer in row["writers"])
        for site in sites:
            self.assertTrue(
                site.startswith("0x101df") or site.startswith("0x101e39") or site.startswith("0x101e3a"),
                site,
            )


class TestDivideSafety(unittest.TestCase):
    def test_no_divide_takes_a_record_field_as_divisor(self) -> None:
        result = verify_divide_safety(_image())
        self.assertTrue(result["safe"], json.dumps(result["hits_inside_accessor_windows"], indent=2))
        self.assertEqual(result["hits_inside_accessor_windows"], [])


class TestFrames(unittest.TestCase):
    def test_create_frame_length_and_offsets(self) -> None:
        frame = encode_add_scene_npc(npc_id=0x60000001, base_id=11000, camp_type=1, x=-57.0, z=-6.0)
        self.assertEqual(len(frame), 34)
        self.assertEqual(len(frame), ADD_SCENE_NPC_LENGTH)
        self.assertEqual(frame[0], 0x04)
        self.assertEqual(frame[1], 0x05)
        self.assertEqual(frame[2], 0)
        self.assertEqual(struct.unpack_from("<I", frame, 3)[0], 0x60000001)
        self.assertEqual(struct.unpack_from("<H", frame, 7)[0], 11000)
        self.assertEqual(frame[9], 1)
        self.assertEqual(struct.unpack_from("<f", frame, 10)[0], -57.0)
        self.assertEqual(struct.unpack_from("<f", frame, 14)[0], -6.0)
        self.assertEqual(struct.unpack_from("<f", frame, 18)[0], 0.0)
        self.assertEqual(struct.unpack_from("<I", frame, 22)[0], 0)
        self.assertEqual(struct.unpack_from("<I", frame, 26)[0], 0)
        self.assertEqual(struct.unpack_from("<I", frame, 30)[0], 0)

    def test_create_frame_agrees_with_the_closed_loop_codec(self) -> None:
        frame = encode_add_scene_npc(
            npc_id=0x60000015, base_id=12000, camp_type=2, x=57.0, z=-6.0,
            unknown_f32_12=0.5, unknown_u32_16=7, unknown_u32_1a=11, unknown_u32_1e=13,
        )
        packet = snc.decode_add_scene_npc(frame)
        self.assertEqual(packet.npc_id, 0x60000015)
        self.assertEqual(packet.base_id, 12000)
        self.assertEqual(packet.camp_type, 2)
        self.assertEqual(packet.x, 57.0)
        self.assertEqual(packet.z, -6.0)
        self.assertEqual(packet.unknown_f32_12, 0.5)
        self.assertEqual(packet.unknown_u32_16, 7)
        self.assertEqual(packet.unknown_u32_1a, 11)
        self.assertEqual(packet.unknown_u32_1e, 13)
        # and the codec re-encodes to exactly the same bytes
        self.assertEqual(
            snc.encode_add_scene_npc(
                npc_id=0x60000015, base_id=12000, camp_type=2, x=57.0, z=-6.0,
                unknown_f32_12=0.5, unknown_u32_16=7, unknown_u32_1a=11, unknown_u32_1e=13,
            ),
            frame,
        )

    def test_remove_frame_agrees_with_the_closed_loop_codec(self) -> None:
        frame = encode_remove_scene_npc(npc_id=0x60000001)
        self.assertEqual(len(frame), 7)
        packet = snc.decode_remove_scene_npc(frame)
        self.assertEqual(packet.npc_id, 0x60000001)
        self.assertEqual(frame, snc.encode_remove_scene_npc(npc_id=0x60000001, flag_06=0))

    def test_hp_frame_round_trip(self) -> None:
        frame = encode_npc_hp(npc_id=0x60000021, hp=1)
        self.assertEqual(len(frame), 10)
        self.assertEqual(frame[:2], bytes((0x07, 0x00)))
        self.assertEqual(decode_npc_hp(frame), {"npc_id": 0x60000021, "hp": 1})

    def test_flag_frame_is_eight_bytes(self) -> None:
        frame = encode_npc_flag(npc_id=0x60000015, value=0xFFFF)
        self.assertEqual(len(frame), 8)
        self.assertEqual(struct.unpack_from("<H", frame, 6)[0], 0xFFFF)

    def test_rotation_frame_carries_a_float(self) -> None:
        frame = encode_npc_rotation(npc_id=0x60000001, radians=3.141592653589793)
        self.assertEqual(len(frame), 10)
        self.assertAlmostEqual(struct.unpack_from("<f", frame, 6)[0], 3.141592653589793, places=6)


class TestRejections(unittest.TestCase):
    def test_zero_npc_id_is_rejected(self) -> None:
        with self.assertRaises(GateError):
            encode_add_scene_npc(npc_id=0, base_id=11000, camp_type=1, x=0.0, z=0.0)

    def test_base_id_must_fit_a_u16(self) -> None:
        with self.assertRaises(GateError):
            encode_add_scene_npc(npc_id=1, base_id=0x10000, camp_type=1, x=0.0, z=0.0)

    def test_nan_coordinates_are_rejected(self) -> None:
        with self.assertRaises(GateError):
            encode_add_scene_npc(npc_id=1, base_id=11000, camp_type=1, x=float("nan"), z=0.0)

    def test_infinite_rotation_is_rejected(self) -> None:
        with self.assertRaises(GateError):
            encode_npc_rotation(npc_id=1, radians=float("inf"))

    def test_short_hp_frame_is_rejected(self) -> None:
        with self.assertRaises(GateError):
            decode_npc_hp(bytes((0x07, 0x00, 1, 0, 0, 0, 1, 0)))


class TestLayoutCrosswalk(unittest.TestCase):
    def test_every_candidate_object_has_a_known_base_row(self) -> None:
        crosswalk = report()["layout_crosswalk"]
        self.assertEqual(crosswalk["status"], "ok", crosswalk)
        self.assertEqual(crosswalk["object_count"], 40)
        self.assertEqual(crosswalk["unknown_base_ids"], [])
        self.assertEqual(crosswalk["distinct_base_ids"],
                         [11000, 11001, 11002, 11003, 11004, 11005, 11006, 11007, 11008, 11009,
                          12000, 20000, 20002])

    def test_the_layout_cannot_be_validated_by_transmitting_it(self) -> None:
        crosswalk = report()["layout_crosswalk"]
        self.assertIn("position.y", crosswalk["not_transmittable_fields"])
        self.assertIn("max_hp", crosswalk["not_transmittable_fields"])
        self.assertIn("attackable", crosswalk["not_transmittable_fields"])
        self.assertEqual(
            crosswalk["transmittable_fields"],
            ["instance_id", "base_npc_id", "camp", "position.x", "position.z"],
        )
        for row in crosswalk["objects"]:
            self.assertNotEqual(row["y_not_on_the_wire"], 0.0, row["instance_id"])


class TestReport(unittest.TestCase):
    def test_report_is_json_serialisable_and_all_green(self) -> None:
        data = report()
        json.dumps(data)
        self.assertTrue(data["all_checks_passed"])
        self.assertFalse(data["scope"]["launched_anything"])
        self.assertFalse(data["scope"]["network_used"])

    def test_report_records_the_npc_hp_correction(self) -> None:
        block = report()["point_4_npc_hp"]
        self.assertIn("0x00", block["correction"])
        self.assertIn("kind 1", block["correction"])
        chain = [step["va"] for step in block["chain"]]
        self.assertEqual(chain[0], "0x100b8b95")
        self.assertIn("0x101e6b40", chain)

    def test_report_does_not_claim_a_terrain_projection(self) -> None:
        ground = report()["point_3_ground"]
        self.assertIn("no terrain projection", ground["answer"])
        self.assertIn("record+0x50", ground["where_y_actually_lands"])
        self.assertTrue(ground["not_found"])

    def test_report_lists_the_minimum_safe_values(self) -> None:
        values = report()["minimum_safe_initial_values"]
        self.assertEqual(values["hp_frame"]["suggested"], 1)
        self.assertIn("wire[0x12] -> +0x6c", values["create_frame"])
        self.assertIn("wire[0x1a] -> +0x70", values["create_frame"])

    def test_review_findings_keep_the_blocker_and_the_kind_1_correction(self) -> None:
        findings = {item["severity"] + ":" + item["finding"][:24]: item for item in report()["review_findings"]}
        self.assertEqual(len(report()["review_findings"]), 8)
        severities = [item["severity"] for item in report()["review_findings"]]
        self.assertEqual(severities[0], "blocker")
        self.assertIn("high", severities)
        blob = json.dumps(report()["review_findings"], ensure_ascii=False)
        self.assertIn("kind 1", blob)
        self.assertIn("+0x50", blob)
        self.assertTrue(findings)

    def test_checked_in_report_matches_the_tool(self) -> None:
        if not DEFAULT_REPORT.is_file():
            self.skipTest("report not generated in this checkout")
        on_disk = json.loads(DEFAULT_REPORT.read_text(encoding="utf-8"))
        fresh = report()
        for key in ("all_checks_passed", "point_1_field_semantics", "point_4_npc_hp", "packet_samples"):
            self.assertEqual(on_disk[key], fresh[key], key)


if __name__ == "__main__":
    unittest.main()
