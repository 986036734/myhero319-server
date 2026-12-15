#!/usr/bin/env python3
"""Unit and integration tests for tools/analyze_myhero_battle_water.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from tools import analyze_myhero_battle_water as audit
from tools import probe_myhero_scene_assets as psa
from tools.preview_myhero_square_scene import mesh as parse_ogre_mesh

REAL_DLL = audit.DEFAULT_DLL
REAL_V3 = audit.DEFAULT_V3


def _synthetic_mesh(submesh_material: str = "effect_scene_ld_shuimian_miwu") -> bytes:
    """Minimal Ogre mesh: endian marker, version, M_MESH, one M_SUBMESH, zero tail."""
    version = b"[MeshSerializer_v1.40]\n"
    name = submesh_material.encode("utf-8") + b"\n"
    submesh_payload = name + b"\x00" * 8
    submesh = struct.pack("<HI", 0x4000, 6 + len(submesh_payload)) + submesh_payload
    mesh_payload = b"\x00" + submesh
    return b"\x00\x10" + version + struct.pack("<HI", 0x3000, 6 + len(mesh_payload)) + mesh_payload


class TypeTableTests(unittest.TestCase):
    def test_water_state_is_a_six_entry_enum_in_the_documented_order(self) -> None:
        self.assertEqual(
            audit.TYPE_TABLE,
            ("sky", "water", "rockmagma", "scenecollision", "removed", ""),
        )

    def test_type_lookup_is_case_insensitive_because_the_editor_writes_mixed_case(self) -> None:
        self.assertEqual(audit.type_dispatch_index("Water"), 1)
        self.assertEqual(audit.type_dispatch_index("water"), 1)
        self.assertEqual(audit.type_dispatch_index("Sky"), 0)
        self.assertEqual(audit.type_dispatch_index("ROCKMAGMA"), 2)
        self.assertEqual(audit.type_dispatch_index(" SceneCollision "), 3)

    def test_absent_and_unknown_types_collapse_to_the_documented_defaults(self) -> None:
        # No Type property -> the local string stays empty -> it matches the "" entry.
        self.assertEqual(audit.type_dispatch_index(None), 5)
        self.assertEqual(audit.type_dispatch_index(""), 5)
        # An unmatchable name leaves the loop's default 0 in place, which is "sky".
        self.assertEqual(audit.type_dispatch_index("not-a-type"), 0)

    def test_only_sky_and_unmatched_reach_the_merge_path(self) -> None:
        participating = [index for index in range(len(audit.TYPE_TABLE)) if audit.merge_participates(index)]
        self.assertEqual(participating, [0, 5])
        for index in (1, 2, 3, 4):
            self.assertFalse(audit.merge_participates(index), audit.TYPE_TABLE[index])


class FlagTests(unittest.TestCase):
    def test_atoi_matches_the_client_helper(self) -> None:
        self.assertEqual(audit.atoi_like("1"), 1)
        self.assertEqual(audit.atoi_like(" 12abc"), 12)
        self.assertEqual(audit.atoi_like("-3"), -3)
        self.assertEqual(audit.atoi_like("false"), 0)
        self.assertEqual(audit.atoi_like(""), 0)

    def test_name_prefix_sets_the_base_flag(self) -> None:
        self.assertEqual(audit.object_flags("dx_001_dixing_A", {})["object_flag"], 0x004)
        self.assertEqual(audit.object_flags("cj_mx_shuimian3", {})["object_flag"], 0x008)
        self.assertEqual(audit.object_flags("Line1", {})["object_flag"], 0x001)

    def test_property_flags_override_in_the_order_the_binary_tests_them(self) -> None:
        # The three writes at 0x101753b9 / 0x101753de / 0x10175403 run in this order and the
        # last hit wins, so Underwater outranks FakeWater which outranks NoBombProject.
        flags = audit.object_flags(
            "cj_mx_shuimian3",
            {"NoBombProject": "1", "FakeWater": "1", "Underwater": "1"},
        )
        self.assertEqual(flags["object_flag"], 0x200)
        self.assertEqual([item["property"] for item in flags["property_overrides"]], ["NoBombProject", "FakeWater", "Underwater"])

        fake = audit.object_flags("dx_001_shuimian_C", {"FakeWater": "1"})
        self.assertEqual(fake["object_flag"], 0x010)

    def test_zero_valued_properties_do_not_override(self) -> None:
        flags = audit.object_flags("cj_mx_shuimian3", {"FakeWater": "0", "Underwater": "false"})
        self.assertEqual(flags["object_flag"], 0x008)
        self.assertEqual(flags["property_overrides"], [])

    def test_a_property_only_applies_when_the_entity_has_properties(self) -> None:
        # 0x1017538e skips the whole property block when the vector is empty.
        self.assertEqual(audit.object_flags("cj_mx_shuimian3", {})["object_flag"], 0x008)


class SubTypeGateTests(unittest.TestCase):
    def test_absent_key_returns_false_and_flags_the_lower_case_alias(self) -> None:
        gate = audit.water_element_gate({"Type": "Water", "subtype": "Server"})
        self.assertFalse(gate["accepted"])
        self.assertFalse(gate["key_present"])
        self.assertTrue(gate["lower_case_alias_present"])
        self.assertIn("0x1018440d", gate["reason"])

    def test_server_value_is_rejected(self) -> None:
        gate = audit.water_element_gate({"SubType": "Server"})
        self.assertTrue(gate["key_present"])
        self.assertFalse(gate["accepted"])

    def test_client_value_is_accepted(self) -> None:
        self.assertTrue(audit.water_element_gate({"SubType": "Client"})["accepted"])

    def test_the_comparison_is_a_six_character_prefix_not_equality(self) -> None:
        # 0x10184374 pushes 6 and 0x10184396 compares with std::string::compare(0, "Client", 6).
        self.assertTrue(audit.water_element_gate({"SubType": "Client_Lobby"})["accepted"])
        self.assertEqual(audit.water_element_gate({"SubType": "Client_Lobby"})["compared_prefix"], "Client")

    def test_lower_case_value_is_rejected(self) -> None:
        self.assertFalse(audit.water_element_gate({"SubType": "client"})["accepted"])


class MaterialScriptTests(unittest.TestCase):
    SCRIPT = """
material dx_mx_heliu03
{
    technique
    {
        scheme withoutshadow
        pass
        {
            lighting off
            depth_check off
            depth_write off
            colour_write off
        }
    }
}

material effect_scene_ld_shuimian_miwu
{
    technique
    {
        pass
        {
            scene_blend src_alpha src_alpha
            depth_write off
            cull_hardware none
            texture_unit
            {
                anim_texture sm_00.dds sm_01.dds sm_00.dds 3
                max_anisotropy 7
            }
        }
    }
}

material effect_scene_ld_shuimian_miwu
{
    technique
    {
        pass
        {
            texture_unit
            {
                texture sm_00.dds
            }
        }
    }
}
"""

    def test_water_material_cannot_paint_colour(self) -> None:
        block = audit.parse_material_blocks(self.SCRIPT, "dx_mx_heliu03")
        self.assertEqual(len(block), 1)
        self.assertEqual(block[0]["techniques"][0]["scheme"], "withoutshadow")
        self.assertFalse(block[0]["techniques"][0]["scheme_is_default"])
        visibility = audit.block_is_visible(block[0])
        self.assertFalse(visibility["can_paint_colour"])
        self.assertIn("colour_write", visibility["reason"])

    def test_visible_water_material_is_scheme_less_and_blended(self) -> None:
        block = audit.parse_material_blocks(self.SCRIPT, "effect_scene_ld_shuimian_miwu")
        self.assertEqual(len(block), 2, "duplicate headers must stay visible in the report")
        self.assertTrue(audit.block_is_visible(block[0])["can_paint_colour"])
        technique = block[0]["techniques"][0]
        self.assertTrue(technique["scheme_is_default"])
        self.assertEqual(technique["scene_blend"], "src_alpha src_alpha")
        self.assertEqual(technique["depth_write"], "off")

    def test_anim_texture_frames_drop_the_trailing_rate(self) -> None:
        block = audit.parse_material_blocks(self.SCRIPT, "effect_scene_ld_shuimian_miwu")
        frames = block[0]["techniques"][0]["anim_texture_frames"]
        self.assertEqual(frames, ["sm_00.dds", "sm_01.dds", "sm_00.dds"])
        self.assertEqual(block[0]["techniques"][0]["anim_texture_frame_count"], 3)

    def test_unknown_material_is_reported_as_not_defined(self) -> None:
        entry = audit.material_dependency(self.SCRIPT, 249, "does_not_exist")
        self.assertFalse(entry["defined"])
        self.assertIn("no 'material", entry["reason"])

    def test_brace_matching_survives_nesting(self) -> None:
        body, unclosed = audit.brace_block("material m { technique { pass { } } }", 11)
        self.assertEqual(unclosed, 0)
        self.assertNotIn("material m", body)
        self.assertIn("pass", body)


class MeshScanTests(unittest.TestCase):
    def test_material_name_is_read_without_the_strict_walker(self) -> None:
        self.assertEqual(audit.scan_submesh_material(_synthetic_mesh()), "effect_scene_ld_shuimian_miwu")

    def test_non_mesh_bytes_are_rejected(self) -> None:
        self.assertIsNone(audit.scan_submesh_material(b"DDS " + b"\x00" * 64))

    def test_synthetic_mesh_parses_with_the_reference_walker(self) -> None:
        # Guards the fixture: if the reference parser changes shape, this test says so first.
        parts = parse_ogre_mesh(_synthetic_mesh())
        self.assertIsInstance(parts, list)


class SceneParsingTests(unittest.TestCase):
    SCENE = b"""<?xml version="1.0"?>
<oe_scene>
  <entities>
    <entity name="cj_mx_shuimian3" filename="miwusenlincj_mx_shuimian3.mesh" hidden="false">
      <position x="0" y="0" z="-0" />
      <properties>
        <property Type="Water" />
        <property ReversePlay="false" />
        <property AniCount="0" />
        <property subtype="Server" />
      </properties>
    </entity>
    <entity name="dx_001_dixing_A" filename="miwusenlindx_001_dixing_A.mesh" hidden="false">
      <position x="0" y="0" z="-0" />
      <properties>
        <property Type="Sky" />
        <property Underwater="1" />
      </properties>
    </entity>
  </entities>
</oe_scene>
"""

    def test_property_attributes_become_a_flat_name_map(self) -> None:
        entities = audit.scene_entities(self.SCENE)
        self.assertEqual(len(entities), 2)
        water = entities[0]
        self.assertEqual(water["properties"]["Type"], "Water")
        self.assertEqual(water["properties"]["subtype"], "Server")
        self.assertEqual(water["position"], {"x": 0.0, "y": 0.0, "z": 0.0})

    def test_water_entity_classification_matches_the_native_dispatch(self) -> None:
        water = audit.classify_entity(audit.scene_entities(self.SCENE)[0])
        self.assertEqual(water["type_index"], 1)
        self.assertEqual(water["type_name"], "water")
        self.assertFalse(water["merge_participates"])
        self.assertTrue(water["water_dispatch_branch"])
        self.assertFalse(water["water_element_gate"]["accepted"])
        self.assertEqual(water["object_flag"], 0x008)

    def test_underwater_terrain_entity_keeps_its_own_flag(self) -> None:
        ground = audit.classify_entity(audit.scene_entities(self.SCENE)[1])
        self.assertEqual(ground["type_index"], 0)
        self.assertTrue(ground["merge_participates"])
        self.assertFalse(ground["water_dispatch_branch"])
        self.assertEqual(ground["object_flag"], 0x200)


class RealAssetTests(unittest.TestCase):
    """Integration checks. Skipped when the pinned binary or archive is absent."""

    @classmethod
    def setUpClass(cls) -> None:
        if not REAL_DLL.exists() or not (REAL_V3 / "Resource.data").exists():
            raise unittest.SkipTest("pinned EngineCore.dll or v3 archive not present")
        cls.report = audit.build_report(REAL_DLL, REAL_V3, parse_ogre_mesh)

    def test_every_byte_anchor_still_matches(self) -> None:
        binary = self.report["binary_evidence"]
        self.assertEqual(binary["anchor_failures"], [])
        self.assertEqual(binary["anchor_count"], len(audit.ANCHORS))
        self.assertGreaterEqual(binary["anchor_count"], 60)

    def test_pinned_binary_hash_is_confirmed(self) -> None:
        self.assertEqual(self.report["scope"]["dll_sha256"], audit.EXPECTED_DLL_SHA256)

    def test_scene_type_array_round_trips_through_the_pointer_table(self) -> None:
        entries = self.report["binary_evidence"]["type_table"]["entries"]
        self.assertEqual([entry["name"] for entry in entries], list(audit.TYPE_TABLE))

    def test_dispatch_table_matches_the_documented_targets(self) -> None:
        targets = [entry["target_va"] for entry in self.report["binary_evidence"]["type_dispatch_table"]["entries"]]
        self.assertEqual(
            targets,
            ["0x1016e862", "0x1016e868", "0x1016e8ab", "0x1016e8c2", "0x1016e8cb", "0x1016e986"],
        )

    def test_editor_only_property_names_really_are_absent_from_the_binary(self) -> None:
        presence = self.report["binary_evidence"]["symbol_presence"]
        self.assertFalse(presence["ReversePlay"]["present"])
        self.assertFalse(presence["WaterManager_rtti"]["present"])
        self.assertTrue(presence["withoutshadow_scheme"]["present"])

    def test_property_name_window_contains_only_the_case_the_binary_compares(self) -> None:
        window = self.report["binary_evidence"]["property_name_window"]
        present = window["present"]
        self.assertTrue(present["SubType"])
        self.assertFalse(present["subtype"])
        self.assertFalse(present["ReversePlay"])
        self.assertTrue(present["AniCount"])
        self.assertTrue(present["AniTime%d"])
        self.assertNotIn("SubType", window["absent"])

    def test_the_only_water_entity_fails_the_subtype_gate(self) -> None:
        water = [
            item
            for item in self.report["mesh_material_texture_chain"]
            if item["entity"]["water_dispatch_branch"]
        ]
        self.assertEqual(len(water), 1)
        gate = water[0]["entity"]["water_element_gate"]
        self.assertFalse(gate["accepted"])
        self.assertTrue(gate["lower_case_alias_present"])

    def test_water_entity_skips_the_merge_path(self) -> None:
        water = [
            item
            for item in self.report["mesh_material_texture_chain"]
            if item["entity"]["water_dispatch_branch"]
        ][0]
        self.assertFalse(water["entity"]["merge_participates"])
        self.assertEqual(water["entity"]["type_index"], 1)

    def test_water_mesh_record_is_exactly_the_declared_length(self) -> None:
        water = [
            item
            for item in self.report["mesh_material_texture_chain"]
            if item["entity"]["water_dispatch_branch"]
        ][0]
        self.assertTrue(water["mesh"]["logical_size_matches"])
        self.assertEqual(water["mesh"]["submeshes"][0]["material"], "dx_mx_heliu03")
        self.assertTrue(water["mesh"]["submeshes"][0]["has_uv"])

    def test_river_material_never_writes_colour(self) -> None:
        water = [
            item
            for item in self.report["mesh_material_texture_chain"]
            if item["entity"]["water_dispatch_branch"]
        ][0]
        material = water["materials"][0]
        self.assertTrue(material["defined"])
        self.assertFalse(material["can_paint_colour"])

    def test_visible_water_material_has_every_animation_frame(self) -> None:
        materials = {
            material["material"]: material
            for item in self.report["mesh_material_texture_chain"]
            for material in item["materials"]
        }
        animated = materials["effect_scene_ld_shuimian_miwu"]
        state = animated["animated_texture_state"]
        self.assertTrue(animated["can_paint_colour"])
        self.assertGreaterEqual(state["frames_distinct"], 40)
        self.assertEqual(state["frames_missing"], [])
        self.assertEqual(state["frames_with_anomalies"], [])
        self.assertEqual(state["frames_present"], state["frames_referenced"])

    def test_status_table_has_no_speed_column_and_exposes_the_water_state(self) -> None:
        status = self.report["slowdown"]["status_table"]
        self.assertTrue(status["present"])
        self.assertFalse(status["has_speed_column"])
        rows = {row["ID"]: row for row in status["rows_of_interest"]}
        self.assertEqual(rows[3]["BuffLoopEffect"], "buff_rushui")
        self.assertIn("水域", rows[3060]["BuffExplain"])

    def test_water_uv_gaps_are_reported_not_silently_dropped(self) -> None:
        gaps = self.report["scene"]["uv_gaps"]
        self.assertTrue(gaps, "the corpus has a water submesh without texture coordinates")
        for gap in gaps:
            self.assertIn("mesh", gap)
            self.assertIn("material", gap)

    def test_fix_parameters_cover_the_render_and_the_slowdown_halves(self) -> None:
        parameters = {entry["id"]: entry for entry in self.report["minimal_fix_parameters"]}
        self.assertIn("W1-water-volume-subtype", parameters)
        self.assertIn("W3-water-mesh-uv", parameters)
        self.assertIn("S1-water-status-round-trip", parameters)
        for entry in parameters.values():
            self.assertTrue(entry["single_variable"], entry["id"])
            self.assertIn("observable", entry)
            self.assertIn("risk", entry)

    def test_report_is_serialisable_and_never_overclaims(self) -> None:
        self.assertTrue(self.report["static_only"])
        self.assertFalse(self.report["runtime_verified"])
        self.assertEqual(self.report["evidence_class"], "static")
        self.assertEqual(self.report["problems"], [])
        json.dumps(self.report, ensure_ascii=False)

    def test_report_round_trips_through_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            audit.main(
                ["--dll", str(REAL_DLL), "--v3", str(REAL_V3), "--json-out", str(target), "--quiet"]
            )
            reloaded = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["schema_version"], self.report["schema_version"])
        self.assertEqual(
            [entry["name"] for entry in reloaded["binary_evidence"]["type_table"]["entries"]],
            list(audit.TYPE_TABLE),
        )


if __name__ == "__main__":
    unittest.main()
