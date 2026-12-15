"""Unit tests for server/myhero_scene_npc_codec.py and its static evidence recovery."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

from server.myhero_scene_npc_codec import (
    ADD_SCENE_NPC_COMMAND,
    ADD_SCENE_NPC_LENGTH,
    ADD_SCENE_NPC_MIN_LENGTH,
    CAMP_TYPE_CASES,
    NPC_BASE_CATALOG,
    NPC_BASE_COLUMN_OFFSETS,
    NPC_BASE_RECORD_ID,
    NPC_BASE_ROW_SIZE,
    OBJECT_KEY_KIND_NPC,
    REMOVE_SCENE_NPC_COMMAND,
    REMOVE_SCENE_NPC_LENGTH,
    SCENE_FAMILY,
    SPAWN_CAMP_POINT_SUBTYPE,
    SPAWN_ON_RECEIVE_SUBTYPES,
    SPAWN_REGISTERED_DEFERRED_SUBTYPE,
    AddSceneNpcPacket,
    NpcBaseRow,
    RemoveSceneNpcPacket,
    SceneNpcCodecError,
    classify_scene_command,
    decode_add_scene_npc,
    decode_remove_scene_npc,
    decode_scene_object_frame,
    encode_add_scene_npc,
    encode_remove_scene_npc,
    get_npc_base,
    is_known_npc_base,
    plan_scene_npc_model,
    require_npc_base,
    spawn_strategy,
)
from tools.recover_myhero_scene_npc_protocol import (
    DEFAULT_DLL,
    DEFAULT_V3_DIR,
    SWITCH_TABLES,
    build_report,
    verify_dll,
    verify_npc_base_table,
)

ROOT = Path(__file__).resolve().parent.parent


class TestAddSceneNpcCodec(unittest.TestCase):
    """Wire layout of S2C 0x04/0x05 (34 bytes, byte exact)."""

    def test_canonical_frame_is_34_bytes_with_exact_offsets(self) -> None:
        frame = encode_add_scene_npc(9001, 11000, 1, -40.0, 12.5)
        self.assertEqual(len(frame), ADD_SCENE_NPC_LENGTH)
        self.assertEqual(frame[0], SCENE_FAMILY)
        self.assertEqual(frame[1], ADD_SCENE_NPC_COMMAND)
        self.assertEqual(frame[2], 0)
        self.assertEqual(struct.unpack_from("<I", frame, 3)[0], 9001)
        self.assertEqual(struct.unpack_from("<H", frame, 7)[0], 11000)
        self.assertEqual(frame[9], 1)
        self.assertEqual(struct.unpack_from("<f", frame, 10)[0], -40.0)
        self.assertEqual(struct.unpack_from("<f", frame, 14)[0], 12.5)
        self.assertEqual(frame[18:34], bytes(16))
        self.assertEqual(
            frame.hex(),
            "04050029230000f82a01000020c200004841" "00000000000000000000000000000000",
        )

    def test_unknown_trailing_fields_are_preserved_verbatim(self) -> None:
        frame = encode_add_scene_npc(
            7,
            12000,
            2,
            1.5,
            -3.25,
            unknown_byte_02=0x5A,
            unknown_f32_12=0.75,
            unknown_u32_16=0x11223344,
            unknown_u32_1a=0x55667788,
            unknown_u32_1e=0x99AABBCC,
        )
        packet = decode_add_scene_npc(frame)
        self.assertEqual(packet.unknown_byte_02, 0x5A)
        self.assertAlmostEqual(packet.unknown_f32_12, 0.75, places=6)
        self.assertEqual(packet.unknown_u32_16, 0x11223344)
        self.assertEqual(packet.unknown_u32_1a, 0x55667788)
        self.assertEqual(packet.unknown_u32_1e, 0x99AABBCC)
        self.assertEqual(len(packet.raw), ADD_SCENE_NPC_LENGTH)

    def test_round_trip_keeps_identity_of_base_row(self) -> None:
        for base_id in sorted(NPC_BASE_CATALOG):
            packet = decode_add_scene_npc(encode_add_scene_npc(1, base_id, 3, 0.0, 0.0))
            self.assertIs(packet.base, NPC_BASE_CATALOG[base_id])

    def test_short_frame_is_rejected(self) -> None:
        with self.assertRaises(SceneNpcCodecError) as ctx:
            decode_add_scene_npc(b"\x04\x05" + bytes(ADD_SCENE_NPC_MIN_LENGTH - 3))
        self.assertIn("at least", str(ctx.exception))

    def test_long_frame_requires_allow_longer(self) -> None:
        frame = encode_add_scene_npc(5, 12000, 1, 0.0, 0.0) + b"\xaa\xbb"
        with self.assertRaises(SceneNpcCodecError):
            decode_add_scene_npc(frame)
        self.assertEqual(decode_add_scene_npc(frame, allow_longer=True).unknown_u32_1e, 0)

    def test_wrong_family_and_command_are_rejected(self) -> None:
        good = encode_add_scene_npc(5, 12000, 1, 0.0, 0.0)
        with self.assertRaises(SceneNpcCodecError):
            decode_add_scene_npc(bytes([0x06]) + good[1:])
        with self.assertRaises(SceneNpcCodecError):
            decode_add_scene_npc(good[:1] + bytes([0x06]) + good[2:])

    def test_zero_npc_id_is_rejected(self) -> None:
        # 0x101e2bae rejects npc_id == 0 and logs 'Npc id:%u,baseId:%u  !'.
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(0, 12000, 1, 0.0, 0.0)
        frame = encode_add_scene_npc(1, 12000, 1, 0.0, 0.0)
        with self.assertRaises(SceneNpcCodecError):
            decode_add_scene_npc(frame[:3] + bytes(4) + frame[7:])

    def test_require_known_base_enforces_the_table_lookup(self) -> None:
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(1, 9999, 1, 0.0, 0.0, require_known_base=True)
        # Without the flag the frame is still byte-legal; the client drops it.
        frame = encode_add_scene_npc(1, 9999, 1, 0.0, 0.0)
        self.assertIsNone(decode_add_scene_npc(frame).base)

    def test_non_finite_and_out_of_range_values_are_rejected(self) -> None:
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(1, 12000, 1, float("nan"), 0.0)
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(1, 12000, 1, 0.0, 1e39)
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(1, 12000, 256, 0.0, 0.0)
        with self.assertRaises(SceneNpcCodecError):
            encode_add_scene_npc(1, 65536, 1, 0.0, 0.0)

    def test_to_dict_marks_unproven_fields(self) -> None:
        payload = decode_add_scene_npc(encode_add_scene_npc(9001, 11000, 1, -40.0, 12.5)).to_dict()
        self.assertTrue(payload["npc_base_known"])
        self.assertEqual(payload["objfile"], "caijizhe.jbo")
        self.assertEqual(payload["osmfile"], "cj_use_caijizhe.osm")
        self.assertEqual(payload["spawn_strategy"], "deferred")
        self.assertFalse(payload["can_be_attack"])
        for key in (
            "unknown_byte_02",
            "unknown_f32_12",
            "unknown_u32_16",
            "unknown_u32_1a",
            "unknown_u32_1e",
        ):
            self.assertIn(key, payload)


class TestRemoveSceneNpcCodec(unittest.TestCase):
    """Wire layout of S2C 0x04/0x06 (7 bytes, byte exact)."""

    def test_canonical_frame(self) -> None:
        frame = encode_remove_scene_npc(9001)
        self.assertEqual(frame.hex(), "04062923000000")
        self.assertEqual(len(frame), REMOVE_SCENE_NPC_LENGTH)
        packet = decode_remove_scene_npc(frame)
        self.assertEqual(packet.npc_id, 9001)
        self.assertEqual(packet.flag_06, 0)
        self.assertEqual(packet.to_dict()["object_key_kind"], OBJECT_KEY_KIND_NPC)

    def test_flag_byte_round_trips(self) -> None:
        packet = decode_remove_scene_npc(encode_remove_scene_npc(4242, 1))
        self.assertEqual((packet.npc_id, packet.flag_06), (4242, 1))

    def test_validation(self) -> None:
        with self.assertRaises(SceneNpcCodecError):
            encode_remove_scene_npc(0)
        with self.assertRaises(SceneNpcCodecError):
            decode_remove_scene_npc(b"\x04\x06" + bytes(3))
        with self.assertRaises(SceneNpcCodecError):
            decode_remove_scene_npc(b"\x04\x05" + bytes(5))


class TestFrameDispatch(unittest.TestCase):
    def test_classify(self) -> None:
        self.assertEqual(classify_scene_command(encode_add_scene_npc(1, 12000, 1, 0, 0)), 0x05)
        self.assertEqual(classify_scene_command(encode_remove_scene_npc(1)), 0x06)
        with self.assertRaises(SceneNpcCodecError):
            classify_scene_command(b"\x05\x05")
        with self.assertRaises(SceneNpcCodecError):
            classify_scene_command(b"\x04")

    def test_decode_scene_object_frame(self) -> None:
        self.assertIsInstance(
            decode_scene_object_frame(encode_add_scene_npc(1, 12000, 1, 0, 0)), AddSceneNpcPacket
        )
        self.assertIsInstance(decode_scene_object_frame(encode_remove_scene_npc(1)), RemoveSceneNpcPacket)
        with self.assertRaises(SceneNpcCodecError) as ctx:
            decode_scene_object_frame(bytes([0x04, 0x01]) + bytes(37))
        self.assertIn("not modelled", str(ctx.exception))


class TestNpcBaseCatalog(unittest.TestCase):
    def test_catalog_shape(self) -> None:
        self.assertEqual(len(NPC_BASE_CATALOG), 93)
        self.assertEqual(len({row.id for row in NPC_BASE_CATALOG.values()}), 93)
        self.assertEqual(NPC_BASE_RECORD_ID, 4371)
        self.assertEqual(NPC_BASE_ROW_SIZE, 28)
        self.assertEqual(sorted(NPC_BASE_COLUMN_OFFSETS.values()), [0, 4, 8, 9, 10, 14, 18, 22, 26, 27])

    def test_every_row_is_usable_geometry(self) -> None:
        for row in NPC_BASE_CATALOG.values():
            self.assertIsInstance(row, NpcBaseRow)
            self.assertTrue(row.objfile.endswith(".jbo"), row.id)
            self.assertTrue(row.osmfile.endswith(".osm"), row.id)
            self.assertTrue(1 <= row.type <= 2, row.id)
            self.assertIn(row.subtype, range(0, 0x26), row.id)

    def test_documented_examples(self) -> None:
        worker = require_npc_base(11000)
        self.assertEqual(
            (worker.objfile, worker.osmfile, worker.type, worker.subtype),
            ("caijizhe.jbo", "cj_use_caijizhe.osm", 1, 3),
        )
        self.assertEqual(worker.mat_list_names, ("cj_use_caijizhe_R", "cj_use_caijizhe_B"))
        self.assertEqual(get_npc_base(11001).objfile, "baopozhuanjia.jbo")
        self.assertEqual(get_npc_base(11002).objfile, "dayuansushi.jbo")
        tower = require_npc_base(12000)
        self.assertEqual((tower.name, tower.objfile, tower.subtype), ("塔哨", "tashao.jbo", 2))
        self.assertFalse(tower.can_be_attack)
        self.assertTrue(require_npc_base(20002).can_be_attack)
        self.assertEqual(require_npc_base(20002).obj_list_names, ())
        self.assertEqual(require_npc_base(17007).obj_list_names, ("66-zuodamenB.jbo", "33-zuodamenC.jbo"))

    def test_lookup_helpers(self) -> None:
        self.assertTrue(is_known_npc_base(11000))
        self.assertFalse(is_known_npc_base(11010))
        self.assertIsNone(get_npc_base(11010))
        self.assertIsNone(get_npc_base(True))
        with self.assertRaises(SceneNpcCodecError):
            require_npc_base(11010)

    def test_spawn_strategy_matches_the_subtype_switch(self) -> None:
        self.assertEqual(SPAWN_ON_RECEIVE_SUBTYPES, frozenset({0x0F, 0x13, 0x18, 0x22, 0x25}))
        for subtype in SPAWN_ON_RECEIVE_SUBTYPES:
            self.assertEqual(spawn_strategy(subtype), "create_on_receive")
        self.assertEqual(spawn_strategy(SPAWN_REGISTERED_DEFERRED_SUBTYPE), "register_then_create")
        self.assertEqual(spawn_strategy(SPAWN_CAMP_POINT_SUBTYPE), "camp_spawn_point_only")
        for subtype in (0, 2, 3, 0x0E, 0x10, 0x26):
            self.assertEqual(spawn_strategy(subtype), "deferred")
        self.assertEqual(CAMP_TYPE_CASES, (1, 2))

    def test_known_rows_per_strategy(self) -> None:
        princess = require_npc_base(13000)
        self.assertEqual(princess.spawn_strategy, "camp_spawn_point_only")
        self.assertEqual(require_npc_base(18003).spawn_strategy, "register_then_create")
        self.assertEqual(require_npc_base(19002).spawn_strategy, "create_on_receive")


class TestModelPlan(unittest.TestCase):
    def test_plan_for_worker_building(self) -> None:
        plan = plan_scene_npc_model(encode_add_scene_npc(9001, 11000, 1, -40.0, 12.5))
        self.assertIsNotNone(plan)
        payload = plan.to_dict()
        self.assertEqual(payload["objfile"], "caijizhe.jbo")
        self.assertEqual(payload["osmfile"], "cj_use_caijizhe.osm")
        self.assertFalse(payload["can_be_attack"])
        self.assertFalse(payload["is_temp_mesh"])

    def test_plan_rejects_unknown_base_unless_lenient(self) -> None:
        frame = encode_add_scene_npc(9001, 9999, 1, 0.0, 0.0)
        with self.assertRaises(SceneNpcCodecError):
            plan_scene_npc_model(frame)
        self.assertIsNone(plan_scene_npc_model(frame, strict=False))

    def test_plan_accepts_a_decoded_packet(self) -> None:
        packet = decode_add_scene_npc(encode_add_scene_npc(1, 12001, 2, 1.0, 2.0))
        plan = plan_scene_npc_model(packet)
        self.assertEqual(plan.objfile, "diaobao.jbo")
        self.assertEqual(plan.base.subtype, 7)


class TestScriptEntrypoints(unittest.TestCase):
    def test_module_has_no_relative_imports(self) -> None:
        path = ROOT / "server" / "myhero_scene_npc_codec.py"
        spec = importlib.util.spec_from_file_location("myhero_scene_npc_codec_direct", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(spec.name, None)
        self.assertEqual(module.ADD_SCENE_NPC_LENGTH, ADD_SCENE_NPC_LENGTH)
        self.assertEqual(len(module.NPC_BASE_CATALOG), len(NPC_BASE_CATALOG))

    def test_self_check_helper(self) -> None:
        from server import myhero_scene_npc_codec as snc

        summary = snc._self_check()
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["rows"], 93)


@unittest.skipUnless(DEFAULT_DLL.is_file(), "original legacy EngineCore.dll not present")
class TestEngineCoreEvidence(unittest.TestCase):
    def test_byte_anchors_vtables_and_switches(self) -> None:
        ev = verify_dll(DEFAULT_DLL)
        self.assertTrue(ev["sha256_matches_expected"])
        self.assertEqual(ev["instruction_anchors"]["failed"], 0, "instruction anchor drift")
        self.assertEqual(ev["string_anchors"]["failed"], 0, "string anchor drift")
        self.assertEqual(ev["vtable_checks"]["failed"], 0, "vtable slot drift")
        self.assertEqual(ev["switch_tables"]["failed"], 0, "switch table drift")

    def test_cmd05_reaches_the_create_consumer(self) -> None:
        ev = verify_dll(DEFAULT_DLL)
        fam04 = ev["switch_tables"]["items"][0]
        self.assertEqual(fam04["byte_table"], "0x100827a8")
        self.assertEqual(fam04["jump_table"], "0x10082748")
        groups = fam04["groups"]
        self.assertIn(5, groups["0x1008241a"])
        self.assertIn(6, groups["0x1008242d"])
        self.assertIn(1, groups["0x1008244a"])

    def test_subtype_switch_groups(self) -> None:
        ev = verify_dll(DEFAULT_DLL)
        spawn = ev["switch_tables"]["items"][1]
        self.assertEqual(spawn["byte_table"], "0x101e32c8")
        groups = spawn["groups"]
        self.assertEqual(sorted(groups["0x101e31ae"]), [0x0F, 0x13, 0x18, 0x22, 0x25])
        self.assertEqual(groups["0x101e314d"], [0x24])
        self.assertEqual(groups["0x101e31e3"], [0x01])

    def test_switch_table_metadata_is_stable(self) -> None:
        self.assertEqual(len(SWITCH_TABLES), 2)
        self.assertEqual(SWITCH_TABLES[0][2], 0x80)
        self.assertEqual(SWITCH_TABLES[1][2], 0x25)

    def test_report_is_json_serialisable(self) -> None:
        report = build_report(DEFAULT_DLL, DEFAULT_V3_DIR, skip_table=True)
        self.assertTrue(report["all_checks_passed"])
        self.assertEqual(report["minimal_frames"]["s2c_add_scene_npc"]["length"], ADD_SCENE_NPC_LENGTH)
        self.assertEqual(
            report["minimal_frames"]["s2c_remove_scene_npc"]["length"], REMOVE_SCENE_NPC_LENGTH
        )
        json.dumps(report, ensure_ascii=False)
        proven = [
            field["name"]
            for field in report["minimal_frames"]["s2c_add_scene_npc"]["fields"]
            if field["proven"]
        ]
        self.assertEqual(proven, ["family", "command", "npc_id", "base_id", "camp_type", "x", "z"])


@unittest.skipUnless(
    (DEFAULT_V3_DIR / "Resource.data").is_file() and (DEFAULT_V3_DIR / "Data.index.txt").is_file(),
    "v3 Resource.data / Data.index.txt not present",
)
class TestNpcBaseArchive(unittest.TestCase):
    def test_codec_catalog_matches_v3_record_4371(self) -> None:
        result = verify_npc_base_table(DEFAULT_V3_DIR)
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["record_id"], NPC_BASE_RECORD_ID)
        self.assertEqual(result["row_count"], 93)
        self.assertEqual(result["codec_row_count"], 93)
        self.assertEqual(result["mismatched"], [])
        self.assertEqual(result["missing_in_codec"], [])
        self.assertEqual(result["extra_in_codec"], [])

    def test_model_assets_resolve_in_the_same_archive(self) -> None:
        result = verify_npc_base_table(DEFAULT_V3_DIR)
        assets = result["asset_lookup"]
        self.assertIn(assets["status"], ("ok", "partial"), assets)
        # The rows the battle maps actually use must all ship geometry.
        missing = set(assets["missing_ids"])
        for base_id in (11000, 11001, 11002, 11003, 11004, 11005, 11006, 11007, 11008, 11009,
                        12000, 12001, 20002, 20003, 20004, 20005, 17007, 17008,
                        13000, 13001, 13002, 13003):
            self.assertNotIn(base_id, missing)


if __name__ == "__main__":
    unittest.main()
