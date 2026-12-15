#!/usr/bin/env python3
"""Tests for tools/audit_myhero_all_maps.py.

The audit is read-only and takes a few seconds, so the report is built once for
the whole module instead of once per test.  Assertions pin the counts that were
established by the earlier verified inventory, and check that the ledger never
promotes a guessed name, a playable claim or a placement that the scenes do not
carry.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import tempfile
import unittest
from pathlib import Path

from tools import audit_myhero_all_maps as audit

REPORT: dict | None = None


def build() -> dict:
    """Build the audit report once and share it with every test."""
    global REPORT
    if REPORT is None:
        REPORT = audit.build_report()
    return REPORT


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class BaselineTests(unittest.TestCase):
    def test_source_pair_is_the_declared_baseline(self) -> None:
        source = build()["source"]
        self.assertEqual(source["resource_data_sha256"], audit.EXPECTED_RESOURCE_SHA256)
        self.assertEqual(source["data_index_sha256"], audit.EXPECTED_DATA_INDEX_SHA256)
        self.assertTrue(source["baseline_verified"])

    def test_reused_inventory_is_hashed_from_the_file_on_disk(self) -> None:
        reused = build()["reused_inputs"]["inventory_report"]
        self.assertTrue(reused["sha_pair_matches_baseline"])
        self.assertEqual(reused["sha256"], sha256(audit.DEFAULT_INVENTORY))


class ReusedInventoryTests(unittest.TestCase):
    def test_reused_counts_are_the_verified_client_numbers(self) -> None:
        reused = build()["reused_inputs"]["inventory_report"]
        self.assertEqual(reused["record_count"], 6426)
        self.assertEqual(reused["disk_crc_verified"], 6426)
        self.assertEqual(reused["decoded_text_records"], 1223)
        self.assertEqual(reused["tables"], 60)
        self.assertEqual(reused["verified_resource_names"], 5482)

    def test_scene_and_template_records_add_up_to_the_scene_count(self) -> None:
        coverage = build()["coverage"]
        self.assertEqual(coverage["oe_scene_records"], 168)
        self.assertEqual(
            coverage["oe_scene_used_by_game_map"] + coverage["oe_scene_templates_not_in_game_map"],
            coverage["oe_scene_records"],
        )
        self.assertEqual(len(build()["scene_templates_not_in_game_map"]),
                         coverage["oe_scene_templates_not_in_game_map"])


class LedgerTests(unittest.TestCase):
    def test_every_record_appears_once_with_one_status(self) -> None:
        records = build()["archive_usage"]["records"]
        self.assertEqual([row["record_id"] for row in records], list(range(6426)))
        self.assertEqual({row["status"] for row in records}, set(audit.USAGE_STATUSES))
        coverage = build()["coverage"]
        self.assertEqual(
            coverage["records_statically_referenced"]
            + coverage["records_named_without_static_reference"]
            + coverage["records_unnamed_unlocated"],
            6426,
        )

    def test_name_basis_is_dual_crc_derived_or_absent_never_guessed(self) -> None:
        records = build()["archive_usage"]["records"]
        self.assertEqual(
            {row["name_basis"] for row in records},
            {audit.NAME_SOURCE_DUAL_CRC, audit.NAME_SOURCE_DERIVED,
             audit.NAME_SOURCE_MATERIAL_LIBRARY, audit.NAME_SOURCE_NONE},
        )
        coverage = build()["coverage"]
        self.assertEqual(
            coverage["records_with_dual_crc_name"]
            + coverage["records_with_derived_name_only"]
            + coverage["records_without_any_name"],
            6426,
        )
        for row in records:
            if row["name_basis"] == audit.NAME_SOURCE_DUAL_CRC:
                self.assertTrue(row["names"])
            elif row["name_basis"] in (audit.NAME_SOURCE_DERIVED,
                                       audit.NAME_SOURCE_MATERIAL_LIBRARY):
                self.assertEqual(row["names"], [])
                self.assertTrue(row["derived_names"])
                self.assertEqual(row["status"], audit.STATUS_REFERENCED)

    def test_referenced_rows_cite_a_source_and_unlocated_rows_carry_none(self) -> None:
        for row in build()["archive_usage"]["records"]:
            if row["status"] == audit.STATUS_REFERENCED:
                self.assertTrue(row["references"])
                self.assertGreaterEqual(row["reference_count"], len(row["references"]))
                for reference in row["references"]:
                    self.assertTrue(reference["src"])
                    self.assertTrue(reference["value"])
                    self.assertIsInstance(reference["candidate"], bool)
            elif row["status"] == audit.STATUS_NAMED_ONLY:
                self.assertTrue(row["names"])
                self.assertEqual(row["references"], [])
            else:
                self.assertEqual(row["names"], [])
                self.assertEqual(row["references"], [])

    def test_effect_template_names_and_filenames_stay_separate(self) -> None:
        internal = 0
        for row in build()["archive_usage"]["records"]:
            for reference in row["references"]:
                if reference["basis"] == "internal_effect_declaration_matches_template":
                    internal += 1
                    self.assertFalse(reference["candidate"])
                    self.assertTrue(reference["value"].endswith(".effect"))
                    self.assertTrue(row["internal_declaration"]["template_names"])
                if reference["basis"] == "effect_suffix_dual_crc_unconfirmed":
                    self.assertTrue(reference["candidate"])
        self.assertGreater(internal, 0)


class MapManifestTests(unittest.TestCase):
    def test_game_map_rows_and_the_one_missing_scene_file(self) -> None:
        coverage = build()["coverage"]
        self.assertEqual(coverage["game_map_rows"], 29)
        self.assertEqual(coverage["game_map_distinct_osm"], 19)
        self.assertEqual(coverage["game_map_osm_present"], 18)
        self.assertEqual(coverage["game_map_osm_missing"], ["miwusenlinceshi.osm"])
        self.assertEqual([entry["map_id"] for entry in build()["maps"]],
                         [1, 2, 3, 4, 5, 6, 7, 8, 101, 102, 103, 201, 202, 206, 301, 401,
                          501, 502, 503, 504, 505, 506, 507, 508, 509, 800, 801, 802, 904])

    def test_scene_reuse_groups_match_the_map_rows(self) -> None:
        maps = build()["maps"]
        groups = {group["osm"]: group for group in build()["map_reuse_groups"]}
        by_osm: dict[str, list[int]] = {}
        for entry in maps:
            by_osm.setdefault(entry["osm"]["name"], []).append(entry["map_id"])
        self.assertEqual(set(groups), set(by_osm))
        for osm, map_ids in by_osm.items():
            self.assertEqual(groups[osm]["map_ids"], sorted(map_ids))
            self.assertEqual(groups[osm]["map_count"], len(map_ids))
        for entry in maps:
            self.assertEqual(entry["scene_reuse"]["map_ids"], sorted(by_osm[entry["osm"]["name"]]))

    def test_one_scene_file_is_shared_by_several_modes(self) -> None:
        groups = {group["osm"]: group for group in build()["map_reuse_groups"]}
        shared = groups["miwusenlin.osm"]
        self.assertEqual(shared["map_ids"], [1, 501, 800])
        self.assertEqual(shared["mode_types"], [1, 8])
        self.assertTrue(any(group["map_count"] > 1 for group in groups.values()))

    def test_every_map_lists_the_open_server_items_and_never_claims_playability(self) -> None:
        for entry in build()["maps"]:
            acceptance = entry["server_acceptance"]
            self.assertFalse(acceptance["playable_claim"])
            self.assertEqual([item["item"] for item in acceptance["items"]],
                             list(audit.SERVER_ITEM_ORDER))
            for item in acceptance["items"]:
                self.assertIn(item["status"],
                              {"not_accepted", "static_evidence_only", "user_accepted"})
                self.assertTrue(item["blocker"])
            accepted = {item["item"] for item in acceptance["items"]
                        if item["status"] == "user_accepted"}
            self.assertLessEqual(accepted, {"native_rendering"})
            if entry["map_id"] == 501:
                self.assertTrue(acceptance["accepted_items"])
                self.assertIn("native_rendering", accepted)
            else:
                self.assertEqual(acceptance["accepted_items"], [])
                self.assertEqual(accepted, set())

    def test_absent_scene_is_reported_instead_of_rendering_nothing(self) -> None:
        absent = [entry for entry in build()["maps"] if entry["map_id"] == 904][0]
        self.assertFalse(absent["osm"]["present"])
        self.assertIsNone(absent["scene_stats"])
        self.assertEqual([item["kind"] for item in absent["direct_dependencies_missing"]],
                         ["scene_document"])
        self.assertEqual({item["status"] for item in absent["server_acceptance"]["items"]},
                         {"not_accepted"})

    def test_present_scenes_parse_and_failures_are_kept_as_errors(self) -> None:
        for entry in build()["maps"]:
            self.assertEqual(
                entry["osm"]["strict_xml_ok"],
                entry["osm"]["strict_xml_error"] is None and entry["scene_stats"] is not None,
            )
        for entry in build()["scene_templates_not_in_game_map"]:
            self.assertEqual(entry["strict_xml_ok"], entry["strict_xml_error"] is None)
        self.assertEqual(build()["unresolved_document_errors"], [])


class RegistrarTests(unittest.TestCase):
    def test_effect_and_skill_staging_are_reported_as_different_layers(self) -> None:
        scripts = build()["registrar"]["scripts"]
        self.assertEqual(scripts["effect_script_records"], 325)
        self.assertEqual(scripts["skill_script_records"], 188)
        self.assertEqual(scripts["staged_effect_files_in_client"], 324)
        self.assertEqual(scripts["staged_skill_files_in_client"], 188)
        self.assertEqual(scripts["candidate_effect_files"], 324)
        self.assertEqual(scripts["candidate_skill_files"], 188)
        self.assertTrue(scripts["candidates_installed_in_client"])

    def test_registration_layers_rise_from_archive_to_accepted_runtime(self) -> None:
        layers = build()["registration_layers"]
        coverage = build()["coverage"]
        self.assertEqual(layers["L1_present_in_archive"], 6426)
        self.assertEqual(layers["L2_name_resolved_by_dual_crc"],
                         coverage["records_with_dual_crc_name"])
        self.assertEqual(layers["L3_static_reference_found"],
                         coverage["records_statically_referenced"])
        self.assertEqual(layers["L4_loose_file_in_registered_directory"]["skill"], 188)
        self.assertEqual(layers["L6_runtime_accepted"]["map_entry"], [501])
        self.assertEqual(layers["L6_runtime_accepted"]["bot_movement"], [501])

    def test_staged_counts_match_the_files_on_disk(self) -> None:
        staged = audit.DEFAULT_CLIENT / "resource" / "Effect" / "effect"
        self.assertEqual(len(list(staged.glob("*.effect"))), 324)
        self.assertEqual(len(list(staged.glob("*.skill"))), 0)
        candidates = audit.DEFAULT_CANDIDATES / "resource" / "Effect" / "effect"
        self.assertEqual(len(list(candidates.glob("*.effect"))), 324)
        self.assertEqual(len(list(candidates.glob("*.skill"))), 188)


class UiSkinTests(unittest.TestCase):
    def test_skin_ids_are_layout_declarations_with_real_texture_files(self) -> None:
        for entry in build()["maps"]:
            for skin in (entry["mini_map_skin"], entry["map_image_button"]):
                self.assertEqual(skin["kind"], "mygui_resource_skin")
                self.assertTrue(skin["declared_by"])
        textures = build()["coverage"]["ui_skin_texture_files"]
        self.assertEqual(textures["declared"], textures["present"])
        self.assertEqual(textures["missing"], [])
        self.assertLessEqual(set(textures["by_extension"]), {"dds", "png", "tga"})

    def test_each_declared_texture_resolves_to_an_archive_record(self) -> None:
        for entry in build()["maps"]:
            for skin in (entry["mini_map_skin"], entry["map_image_button"]):
                for texture in skin["textures"]:
                    self.assertIsInstance(texture["record_id"], int)
                    self.assertGreater(texture["logical_bytes"], 0)


class NpcEvidenceTests(unittest.TestCase):
    def test_no_game_map_scene_carries_an_npc_placement(self) -> None:
        evidence = build()["npc_placement_evidence"]
        self.assertEqual(evidence["map_scene_npc_property_nodes"], 0)
        self.assertEqual(evidence["map_scenes_with_npc_property_nodes"], [])
        self.assertEqual(evidence["map_scene_npc_ids"], [])
        self.assertEqual(evidence["npc_base_osmfile_used_by_game_map"], 0)

    def test_npc_base_fragments_are_templates_not_placements(self) -> None:
        evidence = build()["npc_placement_evidence"]
        self.assertEqual(evidence["npc_base_osmfile_resolved"],
                         evidence["npc_base_osmfile_scene_records"])
        self.assertEqual(evidence["template_npc_tagged_nodes"],
                         evidence["template_scenes_with_npc_nodes"])
        self.assertLess(evidence["template_npc_max_abs_coordinate"], 1.0)
        self.assertIn("no original NPC coordinate was recovered", evidence["conclusion"])


class HelperTests(unittest.TestCase):
    def test_material_declarations_are_read_verbatim(self) -> None:
        text = "material Foo\r\n{\r\n  technique { pass {} }\r\n}\r\nmaterial Bar\n{"
        self.assertEqual(audit.material_declarations(text), ["Bar", "Foo"])

    def test_mygui_resource_keeps_type_name_and_texture(self) -> None:
        text = '<Resource type="Texture" name="img_Heisenlin" texture="heisenlin.png"/>'
        self.assertEqual(
            audit.mygui_resources(text),
            [{"type": "Texture", "name": "img_Heisenlin", "texture": "heisenlin.png"}],
        )

    def test_reference_split_drops_fragments_shorter_than_four_characters(self) -> None:
        self.assertEqual(audit.split_reference_tokens("a.mesh; b.mesh|ccc"), ["a.mesh", "b.mesh"])

    def test_duplicate_filesystem_locations_are_reported(self) -> None:
        parsed = audit.parse_resources_cfg(
            "[General]\nFileSystem=./resource\nFileSystem=./resource\n"
        )
        self.assertEqual(parsed["duplicate_locations"], {"General": {"./resource": 2}})
        self.assertEqual(parsed["filesystem_count"], {"General": 2})

    def test_map_category_override_keeps_its_evidence(self) -> None:
        classified = audit.classify_map({"ID": 904, "ModeType": 1, "strName": "test scene"}, [])
        self.assertEqual(classified["category"], "test")
        self.assertTrue(classified["derived"])
        self.assertTrue(any("miwusenlinceshi.osm" in line for line in classified["basis"]))


class OverwriteTests(unittest.TestCase):
    def test_existing_report_is_not_replaced_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.json"
            target.write_text("{}", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    audit.main(["--output", str(target)])
            self.assertNotEqual(caught.exception.code, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
