#!/usr/bin/env python3
"""Unit and behaviour tests for tools/stage_myhero_effect_scripts.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools import build_myhero_data_index as bdi
from tools import extract_myhero_resources as emr
from tools import stage_myhero_effect_scripts as stage

EFFECT_A = b"\r\neffect alpha_scene\r\n{\r\n\telement Particle\r\n\t{\r\n\t\tStartTime\t0\r\n\t}\r\n}\r\n"
EFFECT_B = b"effect beta_scene\r\n{\r\n\telement BillboardSet\r\n\t{\r\n\t\tLifeTime\t1\r\n\t}\r\n}\r\n"
EFFECT_MULTI = (
    b"\r\neffect first_member\r\n{\r\n\telement Particle\r\n\t{\r\n\t\tStartTime\t0\r\n\t}\r\n}\r\n"
    b"\r\neffect second_member\r\n{\r\n\telement Particle\r\n\t{\r\n\t\tStartTime\t0\r\n\t}\r\n}\r\n"
)
SKILL_ONE = b"\r\nskill NPC_alpha\r\n{\r\n\tAnimation stand\r\n}\r\n"
EFFECT_SPACED_NAME = (
    b"\r\neffect Tussle_zhuangzhi _hit\r\n{\r\n\telement Particle\r\n\t{\r\n"
    b"\t\tStartTime\t0\r\n\t}\r\n}\r\n"
)


def _write_synthetic_pair(out_dir: Path, specs: list[tuple[tuple[int, int], bytes, bool]]) -> None:
    """Create a self-consistent PF01 Resource.data + Data.index.txt pair in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    blocks = bytearray()
    pf01_rows: list[bytes] = []
    entries: list[bdi.DataIndexEntry] = []
    offset = 0
    for (c0, c1), logical, compress in sorted(specs, key=lambda item: item[0][0]):
        c3 = len(logical)
        stored = bdi.compress_lzma1_raw(logical) if compress else logical
        if len(stored) >= c3:  # the container only marks c4 < c3 as compressed
            stored = logical
        c4 = len(stored)
        disk = stored[: c4 - 4]
        tail4 = struct.unpack("<I", stored[c4 - 4 : c4])[0]
        c2 = zlib.crc32(disk) & 0xFFFFFFFF
        c5 = offset + emr.BLOCK_HEADER_SIZE
        blocks.extend(
            emr.HEADER_STRUCT.pack(
                emr.BLOCK_MARKER,
                c0 ^ emr.BLOCK_C0_XOR,
                c1 ^ emr.BLOCK_C1_XOR,
                c2 ^ emr.BLOCK_C2_XOR,
            )
        )
        blocks.extend(disk)
        offset += emr.BLOCK_HEADER_SIZE + len(disk)
        pf01_rows.append(emr.RECORD_STRUCT.pack(c0, c1, c2, c3, c4, c5, 0))
        entries.append(
            bdi.DataIndexEntry(
                c0=c0,
                c1=c1,
                c2=c2,
                c3=c3,
                c4=c4,
                c5=c5,
                c6=0,
                tail4=tail4,
                chunk_meta=(0,) * bdi.expected_chunk_count(c4),
                group_id=0,
                flag_a=0,
                flag_b=0,
            )
        )

    index_raw = struct.pack("<I", len(pf01_rows)) + b"".join(pf01_rows) + struct.pack("<I", 0) + b"\x00\x00"
    res_blob = bytearray(blocks)
    res_blob.extend(
        emr.INDEX_HDR_STRUCT.pack(
            len(index_raw) ^ emr.INDEX_UNCOMP_XOR,
            len(index_raw) ^ emr.INDEX_COMP_XOR,
        )
    )
    res_blob.extend(index_raw)
    res_blob.extend(
        emr.FOOTER_STRUCT.pack(
            offset ^ emr.INDEX_OFFSET_XOR,
            zlib.crc32(index_raw) & 0xFFFFFFFF,
            0,
            emr.FOOTER_MAGIC,
        )
    )
    (out_dir / "Resource.data").write_bytes(bytes(res_blob))

    doc = bdi.DataIndexDocument(entries=tuple(entries))
    di_blob, _ = bdi.encode_data_index(doc, compress=True)
    (out_dir / "Data.index.txt").write_bytes(di_blob)


def _key(name: str) -> tuple[int, int]:
    return stage.dual_crc(name)


class DeclarationParserTests(unittest.TestCase):
    def test_reads_single_top_level_effect(self) -> None:
        self.assertEqual(stage.extract_top_level_declarations(EFFECT_A), ["effect alpha_scene"])

    def test_reads_every_top_level_member(self) -> None:
        self.assertEqual(
            stage.extract_top_level_declarations(EFFECT_MULTI),
            ["effect first_member", "effect second_member"],
        )

    def test_ignores_nested_and_commented_tokens(self) -> None:
        blob = (
            b"effect outer\r\n{\r\n"
            b"\t// effect not_a_member\r\n"
            b"\telement Particle\r\n\t{\r\n"
            b'\t\tName "effect quoted"\r\n'
            b"\t\teffect inner_looking\r\n"
            b"\t}\r\n}\r\n"
        )
        self.assertEqual(stage.extract_top_level_declarations(blob), ["effect outer"])

    def test_returns_empty_for_bodyless_keyword(self) -> None:
        self.assertEqual(stage.extract_top_level_declarations(b"effect\r\nelement Particle\r\n"), [])


class DualCrcTests(unittest.TestCase):
    def test_matches_lower_and_upper_crc(self) -> None:
        lower, upper = stage.dual_crc("alpha_scene.effect")
        raw = b"alpha_scene.effect"
        self.assertEqual(lower, zlib.crc32(raw.lower()) & 0xFFFFFFFF)
        self.assertEqual(upper, zlib.crc32(raw.upper()) & 0xFFFFFFFF)

    def test_pair_is_case_insensitive_but_order_sensitive(self) -> None:
        self.assertEqual(stage.dual_crc("Alpha.EFFECT"), stage.dual_crc("alpha.effect"))


class ClassifyTests(unittest.TestCase):
    def test_balanced_script_is_complete(self) -> None:
        info = stage.classify_script(EFFECT_A)
        self.assertEqual(info["brace_balance"], 0)
        self.assertTrue(info["endswith_close_brace_after_ws"])

    def test_unclosed_script_is_flagged(self) -> None:
        info = stage.classify_script(EFFECT_A.rstrip()[:-1])
        self.assertEqual(info["brace_balance"], 1)

    def test_unbalanced_closing_brace_is_detected(self) -> None:
        info = stage.classify_script(EFFECT_A.rstrip() + b"}\r\n")
        self.assertLess(info["brace_balance"], 0)


class StagePlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.archive_dir = self.root / "pair"
        self.effect_key = _key("alpha_scene.effect")
        self.stray_key = (0x11111111, 0x22222222)
        _write_synthetic_pair(
            self.archive_dir,
            [
                (self.effect_key, EFFECT_A, True),
                (self.stray_key, EFFECT_B, False),
                (_key("NPC_alpha.skill"), SKILL_ONE, True),
                ((0x33333333, 0x44444444), b"DDS " + b"\x00" * 124, False),
            ],
        )
        self.archive = self.archive_dir / "Resource.data"
        self.index = self.archive_dir / "Data.index.txt"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_plan_verifies_name_from_internal_declaration(self) -> None:
        plan = stage.build_plan(self.archive, self.index)
        self.assertEqual(len(plan.entries), 2)
        verified = plan.verified_entries
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0].output_name, "alpha_scene.effect")
        self.assertEqual(verified[0].name_basis, "internal_name_dual_crc")

    def test_plan_derives_name_when_key_disagrees(self) -> None:
        plan = stage.build_plan(self.archive, self.index)
        derived = plan.derived_entries
        self.assertEqual(len(derived), 1)
        entry = derived[0]
        self.assertEqual(entry.derived_reason, "dual_crc_mismatch")
        self.assertTrue(entry.output_name.startswith("derived_"))
        self.assertTrue(entry.output_name.endswith(".effect"))
        self.assertTrue(any("dual CRC" in warning for warning in entry.warnings))

    def test_plan_preserves_payload_and_records_both_hashes(self) -> None:
        plan = stage.build_plan(self.archive, self.index)
        for entry in plan.entries:
            self.assertEqual(len(entry.record.payload), entry.record.c3_uncompressed_size)
            self.assertEqual(entry.to_manifest_dict()["source_sha256"], entry.to_manifest_dict()["out_sha256"])

    def test_skill_records_are_opt_in(self) -> None:
        plan = stage.build_plan(self.archive, self.index, include_skill=True)
        names = {entry.record.templates[0] for entry in plan.entries}
        self.assertIn("NPC_alpha", names)
        self.assertEqual(len(plan.entries), 3)
        entry = next(e for e in plan.entries if e.record.templates[0] == 'NPC_alpha')
        self.assertEqual(entry.output_name, 'NPC_alpha.skill')

    def test_effect_and_skill_with_same_template_name_keep_separate_loaders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp)/'pair'
            skill = b'skill alpha_scene\n{\n Animation stand\n}\n'
            _write_synthetic_pair(pair, [(_key('alpha_scene.effect'), EFFECT_A, True),
                                        (_key('alpha_scene.skill'), skill, True)])
            plan = stage.build_plan(pair/'Resource.data', pair/'Data.index.txt', include_skill=True)
            self.assertEqual({e.output_name for e in plan.entries},
                             {'alpha_scene.effect', 'alpha_scene.skill'})
            self.assertTrue(all(e.name_basis == 'internal_name_dual_crc' for e in plan.entries))

    def test_derived_skill_filename_preserves_skill_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp)/'pair'
            _write_synthetic_pair(pair, [((0x11111111, 0x22222222), SKILL_ONE, True)])
            plan = stage.build_plan(pair/'Resource.data', pair/'Data.index.txt', include_skill=True)
            self.assertEqual(plan.entries[0].derived_reason, 'dual_crc_mismatch')
            self.assertTrue(plan.entries[0].output_name.endswith('.skill'))

    def test_multi_member_file_is_reported_not_split(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pair = Path(tmp) / "pair"
            _write_synthetic_pair(pair, [(_key("first_member.effect"), EFFECT_MULTI, True)])
            plan = stage.build_plan(pair / "Resource.data", pair / "Data.index.txt")
            self.assertEqual(len(plan.entries), 1)
            self.assertEqual(len(plan.entries[0].record.templates), 2)
            self.assertIn("multiple_templates_in_one_file", plan.entries[0].warnings)


class QuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pair = self.root / "pair"
        _write_synthetic_pair(
            self.pair,
            [
                (_key("alpha_scene.effect"), EFFECT_A, True),
                ((0x7A7A7A7A, 0x01020304), EFFECT_SPACED_NAME, True),
            ],
        )
        self.candidate_root = self.root / "candidates"
        self.manifest = self.candidate_root / "manifest.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _argv(self, *extra: str) -> list[str]:
        return [
            "--archive",
            str(self.pair / "Resource.data"),
            "--index",
            str(self.pair / "Data.index.txt"),
            "--candidate-root",
            str(self.candidate_root),
            "--quiet",
            *extra,
        ]

    def test_spaced_declaration_is_not_guessed(self) -> None:
        plan = stage.build_plan(self.pair / "Resource.data", self.pair / "Data.index.txt")
        spaced = [entry for entry in plan.entries if entry.record.ambiguous_declarations]
        self.assertEqual(len(spaced), 1)
        entry = spaced[0]
        self.assertEqual(entry.record.templates, ())
        self.assertEqual(entry.record.ambiguous_declarations, ("effect Tussle_zhuangzhi _hit",))
        self.assertEqual(entry.derived_reason, "ambiguous_internal_name")
        self.assertTrue(entry.quarantined)
        self.assertTrue(entry.output_name.startswith("derived_"))

    def test_quarantined_file_is_written_outside_mount_dir(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_OK)
        mount = self.candidate_root / stage.SCRIPT_SUBDIR
        quarantine = self.candidate_root / stage.QUARANTINE_SUBDIR
        self.assertEqual(sorted(path.name for path in mount.iterdir()), ["alpha_scene.effect"])
        self.assertEqual(len(list(quarantine.iterdir())), 1)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(manifest["counts"]["mountable"], 1)
        self.assertEqual(manifest["counts"]["quarantined"], 1)
        self.assertEqual(manifest["quarantine"][0]["reason"], "ambiguous_internal_name")

    def test_include_quarantined_mounts_it(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply", "--include-quarantined")), stage.EXIT_OK)
        mount = self.candidate_root / stage.SCRIPT_SUBDIR
        self.assertEqual(len(list(mount.iterdir())), 2)
        self.assertFalse((self.candidate_root / stage.QUARANTINE_SUBDIR).exists())


class CommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pair = self.root / "pair"
        _write_synthetic_pair(
            self.pair,
            [
                (_key("alpha_scene.effect"), EFFECT_A, True),
                ((0x11111111, 0x22222222), EFFECT_B, False),
            ],
        )
        self.candidate_root = self.root / "candidates"
        self.manifest = self.candidate_root / "manifest.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _argv(self, *extra: str) -> list[str]:
        return [
            "--archive",
            str(self.pair / "Resource.data"),
            "--index",
            str(self.pair / "Data.index.txt"),
            "--candidate-root",
            str(self.candidate_root),
            "--quiet",
            *extra,
        ]

    def test_dry_run_writes_nothing(self) -> None:
        self.assertEqual(stage.main(self._argv()), stage.EXIT_OK)
        self.assertFalse(self.candidate_root.exists())

    def test_apply_writes_verbatim_payloads_and_manifest(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_OK)
        script_dir = self.candidate_root / stage.SCRIPT_SUBDIR
        written = sorted(path.name for path in script_dir.iterdir())
        self.assertEqual(len(written), 2)
        alpha = script_dir / "alpha_scene.effect"
        self.assertEqual(alpha.read_bytes(), EFFECT_A)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], stage.SCHEMA_VERSION)
        self.assertTrue(manifest["applied"])
        self.assertEqual(manifest["counts"]["scripts"], 2)
        first = manifest["scripts"][0]
        for field in ("record_id", "key", "source_sha256", "out_sha256", "logical_length", "output_relpath"):
            self.assertIn(field, first)
        self.assertEqual(manifest["policy"]["script_execution"], "never")

    def test_apply_refuses_to_overwrite(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_OK)
        before = (self.candidate_root / stage.SCRIPT_SUBDIR / "alpha_scene.effect").read_bytes()
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_REFUSED)
        after = (self.candidate_root / stage.SCRIPT_SUBDIR / "alpha_scene.effect").read_bytes()
        self.assertEqual(before, after)

    def test_verify_detects_tampering(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_OK)
        result = stage.verify_candidate_tree(self.manifest)
        self.assertTrue(result["ok"])
        target = self.candidate_root / stage.SCRIPT_SUBDIR / "alpha_scene.effect"
        target.write_bytes(target.read_bytes().replace(b"Particle", b"Billboard"))
        result = stage.verify_candidate_tree(self.manifest)
        self.assertFalse(result["ok"])
        self.assertTrue(any("hash mismatch" in problem for problem in result["problems"]))

    def test_verify_cli_reports_status(self) -> None:
        self.assertEqual(stage.main(self._argv("--apply")), stage.EXIT_OK)
        self.assertEqual(stage.main(["--verify", str(self.manifest), "--quiet"]), stage.EXIT_OK)

    def test_missing_archive_exits_with_input_code(self) -> None:
        argv = self._argv()
        argv[1] = str(self.root / "absent" / "Resource.data")
        self.assertEqual(stage.main(argv), stage.EXIT_MISSING_INPUT)

    def test_module_has_no_process_execution_surface(self) -> None:
        for forbidden in ("subprocess", "os"):
            self.assertNotIn(forbidden, vars(stage))


if __name__ == "__main__":
    unittest.main()
