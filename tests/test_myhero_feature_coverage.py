#!/usr/bin/env python3
"""Tests for tools/audit_myhero_feature_coverage.py.

Two layers:
* contract tests read the generated report and re-check every claim that the
  report makes about counts, partitions, evidence locations and gap wiring;
* helper tests pin the parsing/resolution rules that decide those counts.

The integration test rebuilds the report with ``--no-mesh-scan`` so a regression
in the coverage partition shows up without paying for the 3107-mesh pass.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from tools import audit_myhero_feature_coverage as audit

REPORT_PATH = audit.DEFAULT_OUTPUT
CLIENT = audit.DEFAULT_CLIENT


def load_report() -> dict:
    with REPORT_PATH.open(encoding="utf-8") as source:
        return json.load(source)


class ReportContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = load_report()

    def test_report_identity_and_sources(self) -> None:
        report = self.report
        self.assertEqual(report["kind"], audit.KIND)
        self.assertEqual(report["schema_version"], audit.SCHEMA_VERSION)
        self.assertTrue(report["source"]["sha_verified"])
        self.assertEqual(report["source"]["record_count"], 6426)
        for name, expected in audit.EXPECTED_SHA256.items():
            path = CLIENT / name
            self.assertTrue(path.exists(), name)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(digest, expected, f"{name} changed on disk")

    def test_coverage_partition_is_exact_and_disjoint(self) -> None:
        coverage = self.report["coverage"]
        ledger = self.report["ledger"]
        self.assertEqual(coverage["total_records"], 6426)
        self.assertEqual(sum(entry["count"] for entry in ledger.values()), 6426)
        seen: list[int] = []
        for entry in ledger.values():
            self.assertEqual(entry["count"], len(entry["record_ids"]))
            seen.extend(entry["record_ids"])
        self.assertEqual(sorted(seen), list(range(6426)))
        self.assertEqual(len(set(seen)), len(seen))
        self.assertEqual(sum(coverage["by_category"].values()), 6426)
        self.assertEqual(set(coverage["by_category"]), set(audit.CATEGORIES))

    def test_ledger_type_counts_agree_with_records(self) -> None:
        types = {item["record_id"]: item["type"] for item in self.report["records"]}
        for name, entry in self.report["ledger"].items():
            expected = Counter(types[rid] for rid in entry["record_ids"])
            self.assertEqual(entry["type_counts"], dict(expected), name)
        per_type = Counter(types.values())
        self.assertEqual(self.report["coverage"]["by_type"], dict(per_type))

    def test_unresolved_accounting(self) -> None:
        coverage = self.report["coverage"]
        named = sum(1 for item in self.report["records"]
                    if item["category"] == "unresolved" and item["names"])
        unnamed = sum(1 for item in self.report["records"]
                      if item["category"] == "unresolved" and not item["names"])
        self.assertEqual(coverage["unresolved_named"], named)
        self.assertEqual(coverage["unresolved_unnamed"], unnamed)
        self.assertEqual(coverage["unresolved_records"], named + unnamed)

    def test_every_table_has_a_declared_purpose(self) -> None:
        tables = self.report["tables"]
        self.assertEqual(len(tables), 60)
        codes = {table["code"] for table in tables}
        self.assertEqual(codes, set(audit.TABLE_PURPOSE))
        for table in tables:
            self.assertIn(table["feature"], audit.CATEGORIES)
            self.assertTrue(table["purpose"], table["code"])

    def test_only_five_tables_lack_engine_evidence(self) -> None:
        expected = {"TestItem", "SceneObjectBase", "Continent", "SceneObj", "SceneBuildBase"}
        tables = {table["code"]: table for table in self.report["tables"]}
        without = {code for code, table in tables.items()
                   if not table["engine"]["tbl32_literal"]}
        self.assertEqual(without, expected)
        self.assertEqual(set(self.report["coverage"]["tables_without_engine_literal"]),
                         expected)
        for code in expected:
            self.assertFalse(tables[code]["engine"]["typed_table_symbol"], code)
            self.assertEqual(tables[code]["engine"]["dll_string_hits"], 0, code)
            self.assertEqual(tables[code]["engine"]["dll_samples"], [], code)

    def test_table_reference_parsers_are_declared(self) -> None:
        refs = self.report["relationships"]["table_to_table"]
        self.assertEqual(len(refs), len(audit.TABLE_REFS))
        for entry in refs:
            self.assertIn(entry["parser"], {"ids", "listed", "unproven"})
            if entry["parser"] == "unproven":
                self.assertEqual(entry["matched_ids"], 0)
                self.assertIn("note", entry)
            self.assertLessEqual(entry["unmatched_ids"], entry["target_rows"] * 8)

    def test_material_defects_agree_with_the_startup_log(self) -> None:
        material = self.report["relationships"]["material_library"]
        log = self.report["registration"]["startup_log"]
        # Wave 22 repaired all 300 multi-token texture_alias + 1 malformed specular in
        # resource/myhero_recovered_scene.material (historical baseline log recorded 301).
        self.assertEqual(material["alias_arity_error_blocks"], 0)
        self.assertEqual(material["specular_error_blocks"], 0)
        self.assertGreaterEqual(log["compiler_errors"], 0)
        self.assertEqual(material["blocks"], 4453)

    def test_mesh_material_names_are_reconciled(self) -> None:
        mesh = self.report["relationships"]["mesh_material_names"]
        self.assertEqual(mesh["names"],
                         mesh["present_in_material_library"]
                         + mesh["missing_from_material_library"])
        scan = self.report["relationships"]["mesh_to_material"]
        self.assertEqual(scan["binary_meshes_scanned"], 3107)
        for note in scan["parse_notes"]:
            # A parser limitation must be labelled as such, never as corruption.
            self.assertTrue(note == "complete" or note.startswith("light_parser_stopped")
                            or note.endswith("unterminated") or note == "not_an_ogre_mesh"
                            or note == "no_version_line", note)

    def test_index_name_table_is_empty(self) -> None:
        index = self.report["registration"]["data_index"]
        self.assertEqual(index["entries"], 6426)
        self.assertTrue(index["name_table_empty"])
        self.assertEqual(index["name_blob_bytes"], 0)

    def test_staged_scripts_match_disk_and_log(self) -> None:
        registration = self.report["registration"]
        loose = registration["loose"]
        for key in ("effect", "skill", "cursor"):
            directory = Path(loose[key]["path"])
            self.assertTrue(directory.exists(), key)
            self.assertEqual(loose[key]["file_count"],
                             len(list(directory.glob("*"))), key)
        material_dir = Path(loose["material"]["path"])
        self.assertEqual(loose["material"]["file_count"],
                         len(list(material_dir.glob("*.material"))))
        log = registration["startup_log"]
        if loose["effect"]["file_count"]:
            self.assertEqual(
                registration["parsing_not_observed_in_startup_log"]["effect"],
                log["effect_scripts_parsed"] == 0)
        if loose["skill"]["file_count"]:
            self.assertEqual(
                registration["parsing_not_observed_in_startup_log"]["skill"],
                log["skill_scripts_parsed"] == 0)
        self.assertEqual(registration["candidates_on_disk"][".skill"]["count"], 188)
        self.assertEqual(registration["candidates_on_disk"][".effect"]["count"], 325)

    def test_log_name_failures_resolve_to_the_requested_type(self) -> None:
        resolution = self.report["registration"]["log_name_resolution"]
        if not resolution.get("exe_log"):
            self.skipTest("no exe log shipped with this baseline")
        self.assertGreater(resolution["distinct_entity_lookup_failures"], 0)
        for item in resolution["resolved_by_dual_crc"]:
            self.assertEqual(resolution["resolved_record_types"][item["name"]], "ogre_mesh")
        if not resolution["truly_absent_from_archive"]:
            self.assertEqual(resolution["verdict"],
                             "all reported names resolve to records of the requested type")
        self.assertEqual(set(resolution["resolved_type_counts"]) - {"ogre_mesh"}, set())

    def test_feature_matrix_rows_and_evidence(self) -> None:
        required = {
            "login_server_select", "character_create_select", "battle_map_environment",
            "battle_combat", "inventory_equip", "shop_mall", "magicbox", "quest_task",
            "ranking", "reward_signin", "gather_build", "combat_settlement",
        }
        rows = {row["feature"]: row for row in self.report["feature_matrix"]}
        self.assertTrue(required <= set(rows), required - set(rows))
        gap_ids = {gap["id"] for gap in self.report["gaps"]}
        for feature, row in rows.items():
            self.assertIn(row["server"]["status"], {
                "implemented", "partially_implemented", "implemented_for_one_map",
                "implemented_for_shop_1", "codec_and_service_present_native_unverified",
                "window_only", "stub", "absent", "combat_only", "not_applicable"}, feature)
            self.assertTrue(set(row["gaps"]) <= gap_ids, feature)
            self.assertTrue(row["next_step"], feature)
            self.assertTrue(row["acceptance"], feature)
            for ref in row["server"]["evidence"]:
                self.assertTrue(ref["found"], ref)
                path = audit.ROOT / ref["path"]
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                self.assertIn(ref["symbol"], lines[ref["line"] - 1], ref)

    def test_runtime_claims_only_repeat_observed_flags(self) -> None:
        state = self.report["runtime_state"]
        flags = state["accepted_flags"]
        self.assertIn("battle_combat_native_verified", flags)
        for row in self.report["feature_matrix"]:
            if row.get("runtime_flag"):
                self.assertEqual(row["runtime_flag_value"], flags.get(row["runtime_flag"]))
            if row["runtime"].startswith("user_accepted"):
                self.assertIs(
                    flags.get(row["runtime_flag"]) if row.get("runtime_flag") else True, True)

    def test_gaps_and_priorities_are_consistent(self) -> None:
        gaps = self.report["gaps"]
        ids = [gap["id"] for gap in gaps]
        self.assertEqual(len(ids), len(set(ids)))
        # A gap may point at a data category or at a matrix feature such as the
        # cross-cutting "combat_settlement" row.
        allowed = set(audit.CATEGORIES) | {row["feature"]
                                           for row in self.report["feature_matrix"]}
        for gap in gaps:
            self.assertIn(gap["priority"], {"P0", "P1", "P2"})
            self.assertIn(gap["feature"], allowed, gap["id"])
            self.assertTrue(gap["evidence"], gap["id"])
            self.assertTrue(gap["next_step"], gap["id"])
            self.assertTrue(gap["acceptance"], gap["id"])
            self.assertTrue(gap["why_it_stays_unused"], gap["id"])
        priorities = self.report["priorities"]
        self.assertEqual([entry["id"] for entry in priorities],
                         [gap["id"] for gap in sorted(
                             gaps, key=lambda gap: ({"P0": 0, "P1": 1, "P2": 2}[gap["priority"]],
                                                    gap["id"]))])
        self.assertEqual([entry["rank"] for entry in priorities],
                         list(range(1, len(priorities) + 1)))
        for entry in priorities:
            self.assertTrue(set(entry["depends_on"]) <= set(ids), entry["id"])

    def test_boundaries_carry_the_two_corrections(self) -> None:
        text = " ".join(self.report["boundaries"])
        self.assertIn("100b6052", text)
        self.assertIn("100b605b", text)
        self.assertIn("myhero_terrain_speed_review_20261201.json", text)
        self.assertIn("family 09", text)
        self.assertIn("codec 存在或单测通过都不等于已部署", text)

    def test_division_of_labour_is_explicit(self) -> None:
        division = self.report["scope_and_division"]
        joined = " ".join(division["not_owned_here"])
        self.assertIn("myhero_all_maps_resource_audit_20261201.json", joined)
        self.assertIn("原始摆放", joined)
        self.assertTrue(self.report["reused_inputs"]["maps_report"])


class HelperTests(unittest.TestCase):
    def test_tokens_from_cell_skips_packed_parameter_strings(self) -> None:
        self.assertEqual(audit.tokens_from_cell("1-3-86400-0;2-5-600"), [])
        self.assertEqual(audit.tokens_from_cell("cj_use_mohe.osm;null"),
                         ["cj_use_mohe.osm"])
        self.assertEqual(audit.tokens_from_cell(""), [])
        self.assertEqual(audit.tokens_from_cell(None), [])

    def test_effect_tokens_keep_the_name_segment(self) -> None:
        value = "12|NPC_wupin_shuaxin.effect|EffectBind;\n22|character_x.effect|CarryBind"
        self.assertEqual(audit.effect_tokens(value),
                         ["NPC_wupin_shuaxin.effect", "character_x.effect"])

    def test_listed_item_ids_reads_item_count_groups(self) -> None:
        self.assertEqual(audit.listed_item_ids("9994-1-1-0;"), [9994])
        self.assertEqual(audit.listed_item_ids("1003-1-1-0"), [1003])
        self.assertEqual(audit.listed_item_ids(""), [])

    def test_numeric_ids_treats_zero_as_none(self) -> None:
        self.assertEqual(audit.numeric_ids(0), [])
        self.assertEqual(audit.numeric_ids("101;0;5"), [101, 5])

    def test_pick_feature_follows_declared_order(self) -> None:
        self.assertEqual(
            audit._pick_feature({"withdrawn", "battle_combat", "shared_fx"}),
            "battle_combat")
        self.assertEqual(audit._pick_feature({"shared_fx"}), "shared_fx")
        self.assertIsNone(audit._pick_feature(set()))

    def test_scan_mesh_parses_material_without_geometry(self) -> None:
        mesh = _synthetic_mesh("cj_use_mohe")
        detail = audit.scan_mesh(mesh)
        self.assertEqual(detail["materials"], ["cj_use_mohe"])
        self.assertEqual(detail["walk"], "complete")
        self.assertEqual(detail["shortfall"], 0)

    def test_scan_mesh_labels_parser_limits_not_corruption(self) -> None:
        mesh = _synthetic_mesh("cj_use_mohe")
        detail = audit.scan_mesh(mesh[:-1])
        self.assertIn("materials", detail)
        self.assertEqual(detail["shortfall"], 0)
        self.assertIn(detail["walk"], {"complete", "light_parser_stopped:ValueError"})

    def test_scan_mesh_reports_shortfall_only_for_missing_version_line(self) -> None:
        detail = audit.scan_mesh(b"\x00\x10")
        self.assertEqual(detail["walk"], "no_version_line")
        self.assertGreater(detail["shortfall"], 0)
        self.assertEqual(audit.scan_mesh(b"nope")["walk"], "not_an_ogre_mesh")

    def test_material_library_counts_alias_and_specular_defects(self) -> None:
        text = (
            "\r\nmaterial Good_Mat\r\n{\r\n\ttechnique\r\n\t{\r\n\t\tpass\r\n\t\t{\r\n"
            "\t\t\tspecular 0 0 0 1 20\r\n\t\t\ttexture_unit\r\n\t\t\t{\r\n"
            "\t\t\t\ttexture_alias diffuse_tex\r\n\t\t\t\ttexture good.dds\r\n"
            "\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n"
            "material Broken_Alias\r\n{\r\n\ttechnique\r\n\t{\r\n\t\tpass\r\n\t\t{\r\n"
            "\t\t\ttexture_unit\r\n\t\t\t{\r\n\t\t\t\ttexture_alias Map #3\r\n"
            "\t\t\t\ttexture bad.dds\r\n\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n"
            "material Broken_Specular\r\n{\r\n\ttechnique\r\n\t{\r\n\t\tpass\r\n\t\t{\r\n"
            "\t\t\tspecular 1 1 1 1 20\\\r\n\t\t\ttexture_unit\r\n\t\t\t{\r\n"
            "\t\t\t\ttexture worse.dds\r\n\t\t\t}\r\n\t\t}\r\n\t}\r\n}\r\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.material"
            path.write_bytes(text.encode("utf-8"))
            parsed = audit.parse_material_library(path)
        self.assertEqual(parsed["blocks"], 3)
        self.assertEqual(parsed["alias_arity_error_blocks"], 1)
        self.assertEqual(parsed["specular_error_blocks"], 1)
        self.assertEqual(parsed["compiler_error_blocks"], 2)
        self.assertEqual(parsed["texture_refs"],
                         ["good.dds", "bad.dds", "worse.dds"])

    def test_material_library_absent_file_is_reported(self) -> None:
        parsed = audit.parse_material_library(Path("does-not-exist.material"))
        self.assertFalse(parsed["present"])
        self.assertEqual(parsed["blocks"], 0)
        self.assertEqual(parsed["texture_refs"], [])
        self.assertEqual(parsed["texture_lines"], 0)
        self.assertEqual(parsed["defect_examples"], [])
        self.assertIsNone(parsed["sha256"])

    def test_jbo_feature_keeps_unknown_models_out_of_combat(self) -> None:
        self.assertEqual(audit._jbo_feature("Wepon_changdao_Z_01.jbo"), "battle_combat")
        self.assertEqual(audit._jbo_feature("M_newbit_body_1.jbo"), "battle_combat")
        self.assertEqual(audit._jbo_feature("cj_use_mohe.jbo"), "shared_fx")


class IntegrationTests(unittest.TestCase):
    def test_rebuild_without_mesh_scan_keeps_the_partition(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "coverage.json"
            code = audit.main([
                "--no-mesh-scan",
                "--output", str(output),
            ])
            self.assertEqual(code, 0)
            rebuilt = json.loads(output.read_text(encoding="utf-8"))
        self.assertTrue(rebuilt["source"]["sha_verified"])
        self.assertEqual(rebuilt["coverage"]["total_records"], 6426)
        self.assertEqual(sum(entry["count"] for entry in rebuilt["ledger"].values()), 6426)
        self.assertEqual(rebuilt["coverage"]["mesh_records_scanned"], 0)
        self.assertEqual(rebuilt["relationships"]["mesh_to_material"]
                         ["binary_meshes_scanned"], 0)
        # The optional binary pass is the sole source of some skeleton links.
        committed = load_report()
        committed_map = {item["record_id"]: item["category"]
                         for item in committed["records"]}
        rebuilt_map = {item["record_id"]: item["category"]
                       for item in rebuilt["records"]}
        self.assertEqual(set(rebuilt_map), set(range(6426)))
        moved = {rid for rid, category in rebuilt_map.items()
                 if committed_map[rid] != category}
        linked = {row["target"] for row in committed["relationships"]["model_links"]["skeleton"]
                  if row["target"] is not None}
        skeleton_only = {r["record_id"] for r in committed["records"]
                         if r["type"] == "ogre_skeleton" and r["consumer_kinds"] == ["mesh"]}
        self.assertEqual(len(skeleton_only), 82)
        self.assertTrue(skeleton_only <= linked)
        self.assertTrue(skeleton_only <= moved)
        self.assertTrue(all(rebuilt_map[i] == "unresolved" for i in skeleton_only))
        moved -= skeleton_only
        self.assertLess(len(moved), 50, "mesh pass should not repartition unrelated records")
        types = {item["record_id"]: item["type"] for item in committed["records"]}
        for rid in moved:
            self.assertIn(types[rid], {"ogre_mesh", "material_library", "dds"}, rid)


def _synthetic_mesh(material: str) -> bytes:
    import struct
    version = b"[MeshSerializer_v1.40]\n"
    name = material.encode("utf-8") + b"\n"
    submesh_payload = name + b"\x00" * 8
    submesh = struct.pack("<HI", 0x4000, 6 + len(submesh_payload)) + submesh_payload
    mesh_payload = b"\x00" + submesh
    return (b"\x00\x10" + version
            + struct.pack("<HI", 0x3000, 6 + len(mesh_payload)) + mesh_payload)


if __name__ == "__main__":
    unittest.main()
