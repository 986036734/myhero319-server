#!/usr/bin/env python3
"""Unit and real-archive regression tests for tools/audit_myhero_lua_tails.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools import audit_myhero_lua_tails as lat
from tools import build_myhero_data_index as bdi
from tools import extract_myhero_resources as emr


def _write_synthetic_pf01_archive(
    archive_path: Path,
    records_spec: list[tuple[int, int, bytes, int, bool]],
) -> None:
    """Create a minimal PF01 archive with exact c3 and optional truncation (c4-4 on disk).

    Each item is ``(c0, c1, full_logical_bytes, drop_stored_tail_bytes, compress)``.
    For uncompressed stored records, PF01 stores ``c4 - 4`` bytes on disk (always dropping 4).
    """
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    blocks = bytearray()
    pf01_rows: list[bytes] = []
    offset = 0

    for c0, c1, logical, _drop, compress in sorted(records_spec, key=lambda x: x[0]):
        c3 = len(logical)
        stored = bdi.compress_lzma1_raw(logical) if compress else logical
        c4 = len(stored)
        disk = stored[: c4 - 4]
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

    index_raw = struct.pack("<I", len(pf01_rows)) + b"".join(pf01_rows) + struct.pack("<I", 0) + b"\x00\x00"
    blob = bytearray(blocks)
    blob.extend(
        emr.INDEX_HDR_STRUCT.pack(
            len(index_raw) ^ emr.INDEX_UNCOMP_XOR,
            len(index_raw) ^ emr.INDEX_COMP_XOR,
        )
    )
    blob.extend(index_raw)
    blob.extend(
        emr.FOOTER_STRUCT.pack(
            offset ^ emr.INDEX_OFFSET_XOR,
            zlib.crc32(index_raw) & 0xFFFFFFFF,
            0,
            emr.FOOTER_MAGIC,
        )
    )
    archive_path.write_bytes(bytes(blob))


class Lua51ParserAndClassifierUnitTests(unittest.TestCase):
    def test_lua51_parser_accepts_valid_constructs_bom_comments_and_cr_only(self) -> None:
        script = (
            b"\xef\xbb\xbf-- header comment\r"
            b"local t = { a = 1, [2] = 'ok', [==[long]==] };\r\n"
            b"function Foo:Bar(x, ...)\r\n"
            b"\tif not x or x ~= 0 then\r\n"
            b"\t\tfor i = 1, #t do\r\n"
            b"\t\t\t--[[block comment]]\r\n"
            b"\t\t\treturn x .. tostring(i)\r\n"
            b"\t\tend\r\n"
            b"\tend\r\n"
            b"end\r\n"
        )
        res = lat.parse_lua51_syntax(script)
        self.assertEqual(res.status, "ok")
        self.assertTrue(res.has_utf8_bom)
        self.assertEqual(res.open_blocks, ())
        self.assertEqual(res.open_delims, ())

    def test_lua51_parser_diagnoses_exact_eof_and_lex_errors(self) -> None:
        # Shield-style truncated arg inside parens
        shield_prefix = (
            b"function Shield_OnEvent(event)\r\n"
            b"\tif ( event == ege_UI_LockScreen ) then\r\n"
            b"\t\tif(not this:IsVisible()) then\r\n"
            b"\t\t\tthis:SetLayoutWidgetModal(tru"
        )
        r1 = lat.parse_lua51_syntax(shield_prefix)
        self.assertEqual(r1.status, "parse_error_eof")
        self.assertEqual(r1.error_message, "')' expected near '<eof>'")
        self.assertEqual(len(r1.open_blocks), 3)
        self.assertEqual(len(r1.open_delims), 1)

        # CreateRole-style truncated statement identifier
        cr_prefix = b"function CreateRole_ResetUIPos(value)\r\n\tx = 1\r\n\tCreateRole_Name"
        r2 = lat.parse_lua51_syntax(cr_prefix)
        self.assertEqual(r2.status, "parse_error_eof")
        self.assertEqual(r2.error_message, "'=' expected near '<eof>'")

        # Unterminated string literal
        str_prefix = b'function f()\r\n\tPassword:SetText( "*'
        r3 = lat.parse_lua51_syntax(str_prefix)
        self.assertEqual(r3.status, "lex_error")
        self.assertEqual(r3.lex_error_kind, "unterminated_short_string")

        # Unterminated long comment
        lc_prefix = b"function f()\r\n\t--[[if a then\r\n\tend]"
        r4 = lat.parse_lua51_syntax(lc_prefix)
        self.assertEqual(r4.status, "lex_error")
        self.assertEqual(r4.lex_error_kind, "unterminated_long_comment")

    def test_classifier_distinguishes_structural_vs_missing_statements_and_guards_truncated_ident(self) -> None:
        # 1. Pure tight `end` closing (10B shortfall)
        pure_end = b"function F(e)\r\n\tif e == 1 then\r\n\t\tA:Show()\r\n\t"
        pr_end = lat.parse_lua51_syntax(pure_end)
        cls_end = lat.classify_lua_tail("Demo.lua", pure_end, len(pure_end) + 10, pr_end)
        self.assertEqual(cls_end["category"], "structural_close_only_ends_or_comment")
        self.assertTrue(cls_end["can_structurally_close"])
        self.assertFalse(cls_end["likely_missing_statements_or_semantics"])

        # 2. Same open block, but 60B shortfall -> missing statements behind open block!
        cls_big = lat.classify_lua_tail("DemoBig.lua", pure_end, len(pure_end) + 60, pr_end)
        self.assertEqual(cls_big["category"], "missing_statements_behind_open_block")
        self.assertFalse(cls_big["can_structurally_close"])
        self.assertTrue(cls_big["likely_missing_statements_or_semantics"])

        # 3. Truncated identifier `value.m_l` inside `(` MUST NOT be closed as structural-only!
        trunc_ident = b"function S(value)\r\n\tBox:SetBackImage(1, value.m_l"
        pr_ti = lat.parse_lua51_syntax(trunc_ident)
        cls_ti = lat.classify_lua_tail("SendPresent.lua", trunc_ident, len(trunc_ident) + 13, pr_ti)
        self.assertEqual(cls_ti["category"], "missing_statement_or_expression")
        self.assertFalse(cls_ti["can_structurally_close"])

        # 4. Complete previously-defined identifier `name` inside `(` with tight budget -> structural close
        complete_ident = b'function S()\r\n\tif a then\r\n\t\tname = "x"\r\n\t\tName:SetText(name'
        pr_ci = lat.parse_lua51_syntax(complete_ident)
        cls_ci = lat.classify_lua_tail("SelectRole.lua", complete_ident, len(complete_ident) + 15, pr_ci)
        self.assertEqual(cls_ci["category"], "structural_close_only_delims_and_ends")
        self.assertTrue(cls_ci["can_structurally_close"])

    def test_broad_lua_detector_catches_bom_and_global_assignment_scripts(self) -> None:
        bom_global = b"\xef\xbb\xbfg_Config = 1\r\nfunction Init()\r\n\tthis:Show()\r\nend\r\n"
        ok, reason = lat.is_lua_candidate(bom_global, "text", [])
        self.assertTrue(ok)
        self.assertEqual(reason, "body_lua_marker_heuristic")

        xml_blob = b'<?xml version="1.0"?><MyGUI/>'
        ok_xml, _ = lat.is_lua_candidate(xml_blob, "xml", [])
        self.assertFalse(ok_xml)

    def test_dual_crc32_key_matches_verified_lua_filenames(self) -> None:
        self.assertEqual(lat.dual_crc32_key("Shield.lua"), lat.SHIELD_KEY)
        self.assertEqual(lat.dual_crc32_key("CreateRole.lua"), lat.CREATEROLE_KEY)
        self.assertEqual(lat.dual_crc32_key("SelectRole.lua"), (0x1B9F1B84, 0x5085CE87))
        self.assertEqual(lat.dual_crc32_key("NewsAttention.lua"), (0x2A919474, 0xD0D2366E))

    def test_synthetic_end_to_end_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arc = Path(tmp) / "Resource.data"
            layout_xml = (
                b'<?xml version="1.0" encoding="UTF-8"?>\r\n'
                b"<LayoutLoadList>\r\n"
                b'\t<Layout Name="Alpha" MutexType="0"/>\r\n'
                b'\t<Layout Name="Beta" MutexType="0"/>\r\n'
                b"</LayoutLoadList>\r\n"
            )
            alpha_lua = (
                b"function Alpha_PreLoad()\r\n\tthis:RegisterEventProc(1)\r\nend\r\n"
                b"function Alpha_OnEvent(e)\r\n\tif e == 1 then\r\n\t\tthis:Show()\r\n\tend\r\nend\r\n"
            )
            beta_lua = (
                b"function Beta_OnEvent(e)\r\n\tlocal a = 1\r\n\tlocal b = 2\r\n"
                b"\tBeta_Widget:SetPosition(a + 10, b + 20)\r\nend\r\n"
            )
            k_alpha = lat.dual_crc32_key("Alpha.lua")
            k_beta = lat.dual_crc32_key("Beta.lua")
            _write_synthetic_pf01_archive(
                arc,
                [
                    (0x00001000, 0x00002000, layout_xml, 4, False),
                    (k_alpha[0], k_alpha[1], alpha_lua, 4, False),
                    (k_beta[0], k_beta[1], beta_lua, 4, True),
                ],
            )
            rep = lat.audit_lua_tails(arc, include_all_records=True)
            sa = rep["sina_archive_audit"]
            self.assertEqual(sa["lua_total"], 2)
            self.assertEqual(sa["crc32_verified_filename_count"], 2)
            self.assertTrue(rep["layout_load_list_manifest"]["found"])
            self.assertEqual([r["filename"] for r in sa["records"]], ["Alpha.lua", "Beta.lua"])
            self.assertFalse(rep["audit_scope"]["syntax_pass_proves_original_logic_recovery"])
            self.assertTrue(json.dumps(rep))


class RealArchiveLuaTailRegressionTests(unittest.TestCase):
    SINA_ARCHIVE = lat._REPO_ROOT / lat.DEFAULT_SINA_ARCHIVE
    LEGACY_ARCHIVE = lat._REPO_ROOT / lat.DEFAULT_LEGACY_ARCHIVE
    V4_REPACK_DIR = lat._REPO_ROOT / lat.DEFAULT_V4_REPACK_DIR
    SINA_DLL = lat._REPO_ROOT / lat.DEFAULT_SINA_DLL

    @unittest.skipUnless(
        (lat._REPO_ROOT / lat.DEFAULT_SINA_ARCHIVE).is_file(),
        "Original Sina Resource.data not present",
    )
    def test_full_sina_legacy_v4_lua_audit_invariants_and_read_only(self) -> None:
        watched = [self.SINA_ARCHIVE]
        if self.LEGACY_ARCHIVE.is_file():
            watched.append(self.LEGACY_ARCHIVE)
        if (self.V4_REPACK_DIR / "Resource.data").is_file():
            watched.append(self.V4_REPACK_DIR / "Resource.data")
        before = [(p.stat().st_mtime_ns, p.stat().st_size) for p in watched]

        rep = lat.audit_lua_tails(
            self.SINA_ARCHIVE,
            legacy_archive=self.LEGACY_ARCHIVE if self.LEGACY_ARCHIVE.is_file() else None,
            v4_repack_dir=self.V4_REPACK_DIR if self.V4_REPACK_DIR.is_dir() else None,
            sina_dll=self.SINA_DLL if self.SINA_DLL.is_file() else None,
            include_all_records=False,
        )

        after = [(p.stat().st_mtime_ns, p.stat().st_size) for p in watched]
        self.assertEqual(before, after)

        # Scope safety assertions
        self.assertTrue(rep["audit_scope"]["read_only"])
        self.assertTrue(rep["audit_scope"]["stdlib_only"])
        self.assertFalse(rep["audit_scope"]["executed_target_lua"])
        self.assertFalse(rep["audit_scope"]["executed_native_pe"])
        self.assertFalse(rep["audit_scope"]["syntax_pass_proves_original_logic_recovery"])

        # LayoutLoadList manifest
        lm = rep["layout_load_list_manifest"]
        self.assertTrue(lm["found"])
        self.assertEqual(lm["record_id"], 1332)
        self.assertEqual(lm["active_entries_total"], 98)
        self.assertEqual(lm["unique_active_layouts"], 97)
        self.assertEqual(lm["all_entries_including_commented"], 101)
        self.assertEqual(lm["first_20_active_layouts"][:3], ["Shield", "CreateRole", "SelectRole"])

        # Sina full statistics
        sa = rep["sina_archive_audit"]
        self.assertEqual(sa["total_archive_records"], 6426)
        self.assertEqual(sa["lua_total"], 101)
        self.assertEqual(sa["crc32_verified_filename_count"], 101)
        self.assertEqual(sa["raw_lua51_status_counts"], {"parse_error_eof": 93, "ok": 4, "lex_error": 4})
        self.assertEqual(sa["shortfall_stats"]["min"], 8)
        self.assertEqual(sa["shortfall_stats"]["median"], 17)
        self.assertEqual(sa["shortfall_stats"]["max"], 221)
        self.assertEqual(sa["shortfall_stats"]["sum_missing_bytes"], 2652)

        # Exact Shield.lua witness (Sina rec 2898 & Legacy rec 2614)
        sh = rep["known_witnesses"]["shield_lua"]
        self.assertEqual(sh["sina"]["record_id"], 2898)
        self.assertEqual(sh["sina"]["key"], "753c851b/de91371a")
        self.assertEqual(sh["sina"]["c3_uncompressed_size"], 473)
        self.assertEqual(sh["sina"]["c4_logical_stored_size"], 213)
        self.assertEqual(sh["sina"]["recovered_prefix_len"], 451)
        self.assertEqual(sh["sina"]["shortfall_bytes"], 22)
        self.assertEqual(sh["sina"]["prefix_sha256"], lat.SHIELD_PREFIX_SHA256)
        self.assertEqual(sh["sina"]["classification"]["category"], "context_constrained_single_token_inferred")
        self.assertEqual(
            sh["sina"]["classification"]["context_candidate"]["suffix_repr"],
            repr(lat.SHIELD_CANDIDATE_SUFFIX),
        )

        # Exact CreateRole.lua witness (current v5 fatal, UI load #2)
        cr = rep["known_witnesses"]["createrole_lua"]
        self.assertEqual(cr["sina"]["record_id"], 5819)
        self.assertEqual(cr["sina"]["key"], "e7e002da/acfad7d9")
        self.assertEqual(cr["sina"]["ui_load_order"], 2)
        self.assertEqual(cr["sina"]["c3_uncompressed_size"], 6104)
        self.assertEqual(cr["sina"]["recovered_prefix_len"], 6041)
        self.assertEqual(cr["sina"]["shortfall_bytes"], 63)
        self.assertEqual(cr["sina"]["raw_lua51"]["error_message"], "'=' expected near '<eof>'")
        self.assertEqual(cr["sina"]["classification"]["category"], "missing_statement_or_expression")
        self.assertFalse(cr["sina"]["classification"]["can_structurally_close"])

        # Legacy cross-check & v4 damage verification
        if self.LEGACY_ARCHIVE.is_file():
            self.assertEqual(sh["legacy"]["record_id"], 2614)
            self.assertTrue(sh["sina_and_legacy_identical"])
            self.assertEqual(cr["legacy"]["record_id"], 5240)
            self.assertTrue(cr["sina_and_legacy_identical"])
            la = rep["legacy_archive_audit"]
            self.assertEqual(la["lua_total"], 102)
            self.assertEqual(la["crc32_verified_filename_count"], 102)
            cmp_d = rep["sina_vs_legacy_comparison"]
            self.assertEqual(cmp_d["shared_keys"], 101)
            self.assertEqual(cmp_d["identical_shared_count"], 86)
            self.assertEqual(cmp_d["different_shared_count"], 15)
            self.assertEqual(len(cmp_d["legacy_only"]), 1)
            self.assertEqual(cmp_d["legacy_only"][0]["filename"], "NewsAttention.lua")
            self.assertEqual(len(cmp_d["cross_tail_witnesses"]), 3)

        if self.V4_REPACK_DIR.is_dir():
            self.assertEqual(
                sa["v4_behavior_counts"],
                {"space_padded_exact_prefix": 95, "trimmed_prefix_brace_heuristic_damage": 6},
            )
            damaged_names = sorted(d["filename"] for d in sa["v4_damaged_lua_records"])
            self.assertEqual(
                damaged_names,
                [
                    "Alssailt_statistical.lua",
                    "Friend.lua",
                    "Ranking.lua",
                    "RescueThePrincess_statistical.lua",
                    "Shop.lua",
                    "WriteMail.lua",
                ],
            )

        # At least 10 representative samples & JSON serializability
        self.assertGreaterEqual(len(rep["representative_samples"]), 10)
        self.assertTrue(json.dumps(rep))
        self.assertIn("Shield.lua", lat.format_summary(rep))
        self.assertIn("CreateRole.lua", lat.format_summary(rep))


if __name__ == "__main__":
    unittest.main()
