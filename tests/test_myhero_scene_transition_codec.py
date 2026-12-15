"""Unit tests for server/myhero_scene_transition_codec.py and static evidence recovery."""

from __future__ import annotations

import unittest
from pathlib import Path

from server.myhero_scene_transition_codec import (
    EVENT_ENTER_MAIN_BATTLE,
    EVENT_ENTER_PREPARE_ROOM,
    INTO_SCENE_COMMAND,
    INTO_SCENE_LENGTH,
    INTO_SCENE_MIN_LENGTH,
    MODE_TYPE_PREPARE_ROOM,
    NON_PREPARE_ROOM_MAPS,
    PREPARE_ROOM_MAP_CATALOG,
    PREPARE_ROOM_MAP_IDS,
    ROOM_INFO_TYPE_SKIP_HOST_INIT,
    SCENE_FAMILY,
    IntoScenePacket,
    PrepareRoomTransitionStep,
    SceneTransitionCodecError,
    decode_into_scene,
    encode_into_scene,
    encode_prepare_room_into_scene,
    get_prepare_room_map,
    list_prepare_room_maps,
    require_prepare_room_map,
    validate_prepare_room_transition_order,
)
from tools.recover_myhero_scene_transition import (
    DEFAULT_DLL,
    DEFAULT_V3_DIR,
    recover_gamemap_and_prepare_osms,
    verify_binary_evidence,
)


class TestIntoSceneCodec(unittest.TestCase):
    def test_encode_decode_canonical_5_bytes(self) -> None:
        raw = encode_into_scene(201, 0)
        self.assertEqual(len(raw), INTO_SCENE_LENGTH)
        self.assertEqual(raw, bytes.fromhex("0414c90000"))

        pkt = decode_into_scene(raw)
        self.assertIsInstance(pkt, IntoScenePacket)
        self.assertEqual(pkt.map_id, 201)
        self.assertEqual(pkt.scene_type, 0)
        self.assertEqual(pkt.trailing, b"")
        self.assertEqual(pkt.target_event, EVENT_ENTER_PREPARE_ROOM)
        self.assertIsNotNone(pkt.prepare_room_map)
        self.assertEqual(pkt.prepare_room_map.file_name, "ready_leyuan.osm")

    def test_encode_decode_little_endian_and_scene_type_u8(self) -> None:
        raw = encode_prepare_room_into_scene(202, 7)
        self.assertEqual(raw, bytes.fromhex("0414ca0007"))
        pkt = decode_into_scene(raw)
        self.assertEqual(pkt.map_id, 202)
        self.assertEqual(pkt.scene_type, 7)
        self.assertEqual(pkt.prepare_room_map.file_name, "ready2_leyuan.osm")
        d = pkt.to_dict()
        self.assertEqual(d["family"], SCENE_FAMILY)
        self.assertEqual(d["command"], INTO_SCENE_COMMAND)
        self.assertEqual(d["target_event"], "0x04b2")
        self.assertTrue(d["is_prepare_room_map"])
        self.assertEqual(d["prepare_room_osm"], "ready2_leyuan.osm")

    def test_allow_longer_preserves_opaque_trailing_bytes(self) -> None:
        frame = encode_into_scene(201, 3, trailing=b"\xaa\xbb\xcc")
        self.assertEqual(len(frame), 8)
        with self.assertRaises(SceneTransitionCodecError):
            decode_into_scene(frame)
        pkt = decode_into_scene(frame, allow_longer=True)
        self.assertEqual(pkt.map_id, 201)
        self.assertEqual(pkt.scene_type, 3)
        self.assertEqual(pkt.trailing, b"\xaa\xbb\xcc")
        self.assertEqual(pkt.to_dict()["trailing_hex"], "aabbcc")

    def test_rejects_short_wrong_header_and_out_of_range(self) -> None:
        for bad in (b"", b"\x04", b"\x04\x14\xc9\x00"):
            with self.assertRaises(SceneTransitionCodecError):
                decode_into_scene(bad)
        with self.assertRaises(SceneTransitionCodecError):
            decode_into_scene(b"\x0e\x14\xc9\x00\x00")
        with self.assertRaises(SceneTransitionCodecError):
            decode_into_scene(b"\x04\x15\xc9\x00\x00")
        for bad_map in (-1, 0x10000, True):
            with self.assertRaises(SceneTransitionCodecError):
                encode_into_scene(bad_map, 0)
        for bad_type in (-1, 256, False):
            with self.assertRaises(SceneTransitionCodecError):
                encode_into_scene(201, bad_type)

    def test_battle_map_id_1_rejected_for_prepare_room(self) -> None:
        # Map ID 1 is ModeType=1 (miwusenlin.osm) -> 0x4B3 GamePro_Main battle!
        with self.assertRaises(SceneTransitionCodecError) as ctx:
            encode_prepare_room_into_scene(1)
        self.assertIn("0x4B3", str(ctx.exception))
        self.assertIn("ModeType=1", str(ctx.exception))

        # Generic encode_into_scene still encodes raw wire bytes when not restricted,
        # and decode accurately identifies target_event=0x4B3, is_prepare_room_map=False.
        raw_battle = encode_into_scene(1, 0)
        pkt = decode_into_scene(raw_battle)
        self.assertEqual(pkt.target_event, EVENT_ENTER_MAIN_BATTLE)
        self.assertIsNone(pkt.prepare_room_map)
        self.assertFalse(pkt.to_dict()["is_prepare_room_map"])

    def test_unknown_map_id_rejected_for_prepare_room(self) -> None:
        with self.assertRaises(SceneTransitionCodecError):
            require_prepare_room_map(9999)
        self.assertIsNone(get_prepare_room_map(1))
        self.assertIsNone(get_prepare_room_map(True))

    def test_prepare_room_catalog_contents(self) -> None:
        self.assertEqual(PREPARE_ROOM_MAP_IDS, (201, 202))
        maps = list_prepare_room_maps()
        self.assertEqual([m.map_id for m in maps], [201, 202])
        for entry in maps:
            self.assertEqual(entry.mode_type, MODE_TYPE_PREPARE_ROOM)
            self.assertTrue(entry.is_prepare_room)
            self.assertTrue(entry.osm_present_in_v3)
            self.assertTrue(entry.bgm_present_in_v3)
            self.assertEqual(entry.dispatch_event, EVENT_ENTER_PREPARE_ROOM)
        self.assertEqual(len(PREPARE_ROOM_MAP_CATALOG) + len(NON_PREPARE_ROOM_MAPS), 29)
        self.assertFalse(NON_PREPARE_ROOM_MAPS[904].osm_present_in_v3)


class TestPrepareRoomTransitionOrdering(unittest.TestCase):
    def test_valid_minimal_order(self) -> None:
        ok, errs = validate_prepare_room_transition_order(
            [
                PrepareRoomTransitionStep("0e/03", room_type=0),
                PrepareRoomTransitionStep("04/14", map_id=201),
                PrepareRoomTransitionStep("0e/2a", map_id=1),
            ]
        )
        self.assertTrue(ok, errs)
        self.assertEqual(errs, [])

    def test_rejects_0e03_room_type_3_only(self) -> None:
        ok, errs = validate_prepare_room_transition_order(
            [
                PrepareRoomTransitionStep("0e/03", room_type=ROOM_INFO_TYPE_SKIP_HOST_INIT),
                PrepareRoomTransitionStep("04/14", map_id=201),
                PrepareRoomTransitionStep("0e/2a", map_id=1),
            ]
        )
        self.assertFalse(ok)
        self.assertTrue(any("room_type==3" in e for e in errs))

    def test_rejects_0414_before_0e03(self) -> None:
        ok, errs = validate_prepare_room_transition_order(
            [
                PrepareRoomTransitionStep("04/14", map_id=201),
                PrepareRoomTransitionStep("0e/03", room_type=0),
                PrepareRoomTransitionStep("0e/2a", map_id=1),
            ]
        )
        self.assertFalse(ok)
        self.assertTrue(any("must precede S2C 04/14" in e for e in errs))

    def test_rejects_0e2a_before_0414(self) -> None:
        ok, errs = validate_prepare_room_transition_order(
            [
                PrepareRoomTransitionStep("0e/03", room_type=0),
                PrepareRoomTransitionStep("0e/2a", map_id=1),
                PrepareRoomTransitionStep("04/14", map_id=201),
            ]
        )
        self.assertFalse(ok)
        self.assertTrue(any("must follow S2C 04/14" in e for e in errs))

    def test_rejects_battle_map_1_in_0414(self) -> None:
        ok, errs = validate_prepare_room_transition_order(
            [
                PrepareRoomTransitionStep("0e/03", room_type=0),
                PrepareRoomTransitionStep("04/14", map_id=1),
                PrepareRoomTransitionStep("0e/2a", map_id=1),
            ]
        )
        self.assertFalse(ok)
        self.assertTrue(any("ModeType=1" in e for e in errs))


class TestLiveStaticEvidenceAndGameMap(unittest.TestCase):
    @unittest.skipUnless(DEFAULT_DLL.is_file(), "original legacy EngineCore.dll not present")
    def test_enginecore_byte_anchors_and_listeners(self) -> None:
        ev = verify_binary_evidence(DEFAULT_DLL)
        self.assertTrue(ev["matches_expected_legacy_sha256"])
        self.assertEqual(ev["failures"], 0)
        self.assertTrue(ev["dispatch_verification"]["ok"])
        # Confirm zero reads at offset >= 5 in 04/14 handler and MainLogicService 0x4B2/0x4B3
        for item in ev["dispatch_verification"]["handler_0414_edi_accesses"]:
            self.assertNotIn("+ 5", item["insn"])
            self.assertNotIn("+ 6", item["insn"])
        for item in ev["dispatch_verification"]["listeners_0x4b2_0x4b3"]["MainLogicService"][
            "pParam_reads_0x4b2"
        ]:
            self.assertIn("[ebx + 2]", item["insn"])

    @unittest.skipUnless(
        (DEFAULT_V3_DIR / "Resource.data").is_file()
        and (DEFAULT_V3_DIR / "Data.index.txt").is_file(),
        "v3 Resource.data / Data.index.txt not present",
    )
    def test_gamemap_tbl32_and_prepare_osms_match_codec(self) -> None:
        gm = recover_gamemap_and_prepare_osms(DEFAULT_V3_DIR)
        self.assertTrue(gm["catalog_matches_codec"], gm["catalog_mismatches"])
        self.assertEqual(gm["decompressed_records_count"], 3)
        self.assertEqual(gm["gamemap_tbl32"]["row_count"], 29)
        prep = gm["prepare_room_maps_mode_type_3"]
        self.assertEqual([m["ID"] for m in prep], [201, 202])
        for m in prep:
            self.assertTrue(m["osm_audit"]["strict_xml_ok"])
            self.assertEqual(m["osm_audit"]["root_tag"], "oe_scene")
            self.assertEqual(m["osm_audit"]["missing_meshes"], [])


if __name__ == "__main__":
    unittest.main()
