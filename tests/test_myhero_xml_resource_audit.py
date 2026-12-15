#!/usr/bin/env python3
"""Unit and regression tests for tools/audit_myhero_xml_resources.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools import audit_myhero_xml_resources as xml_audit
from tools import build_myhero_data_index as bdi
from tools import extract_myhero_resources as emr


def _make_tblx_blob(code: str, field_code: str, *, pad_bytes: bytes | None = None) -> tuple[bytes, bytes]:
    """Build a synthetic TBLX container (full logical bytes, original truncated prefix)."""
    data_sec = b"\x01\x00\x00\x00\x02\x00\x00\x00"
    str_sec = b"hello\x00"
    xml_full = (
        f'<?xml version="1.0" encoding="utf-16"?>'
        f'<output code="{code}"><field column="id" code="{field_code}" type="uint32" /></output>'
    ).encode("utf-8")
    header = xml_audit.TBLX_HEADER_STRUCT.pack(
        b"tblx", 1, 65001, len(data_sec), len(str_sec), len(xml_full)
    )
    full = header + data_sec + str_sec + xml_full
    if pad_bytes is None:
        return full, full[:-7]
    prefix = full[: len(full) - len(pad_bytes)]
    return prefix + pad_bytes, prefix


def _write_synthetic_repack_pair(
    out_dir: Path,
    records_spec: list[tuple[int, int, bytes, bool]],
) -> None:
    """Create a minimal self-consistent PF01 Resource.data + Data.index.txt in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    blocks = bytearray()
    pf01_rows: list[bytes] = []
    di_entries: list[bdi.DataIndexEntry] = []
    offset = 0

    for c0, c1, logical, compress in records_spec:
        c3 = len(logical)
        stored = bdi.compress_lzma1_raw(logical) if compress else logical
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
        di_entries.append(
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

    doc = bdi.DataIndexDocument(entries=tuple(di_entries))
    di_blob, _ = bdi.encode_data_index(doc, compress=True)
    (out_dir / "Data.index.txt").write_bytes(di_blob)


class XmlAuditUnitTests(unittest.TestCase):
    def test_parse_xml_strict_separates_encoding_metadata_from_syntax_errors(self) -> None:
        # 1. Valid UTF-8 XML
        ok_out = xml_audit.parse_xml_strict(b'<?xml version="1.0" encoding="UTF-8"?><Root><A/></Root>')
        self.assertTrue(ok_out.raw_et_ok)
        self.assertTrue(ok_out.strict_et_ok)
        self.assertFalse(ok_out.encoding_mismatch)
        self.assertIsNone(ok_out.failure_category)

        # 2. TBLX-style UTF-8 bytes declaring utf-16 -> syntactically valid, encoding_mismatch=True
        utf16_decl_utf8_bytes = (
            '<?xml version="1.0" encoding="utf-16"?><output code="Demo">'
            '<field column="攻击类型" code="attackType" type="uint8" /></output>'
        ).encode("utf-8")
        mismatch_out = xml_audit.parse_xml_strict(utf16_decl_utf8_bytes, is_embedded_tblx=True)
        self.assertFalse(mismatch_out.raw_et_ok)
        self.assertTrue(mismatch_out.strict_et_ok)
        self.assertTrue(mismatch_out.encoding_mismatch)
        self.assertEqual(mismatch_out.declared_encoding, "utf-16")
        self.assertEqual(mismatch_out.actual_decode_encoding, "utf-8")
        self.assertIsNone(mismatch_out.failure_category)

        # 3. GB2312-declared GB18030 XML -> syntactically valid after Unicode decode
        gb_bytes = '<?xml version="1.0" encoding="GB2312"?><ScoreShow name="分数"/>'.encode("gb18030")
        gb_out = xml_audit.parse_xml_strict(gb_bytes)
        self.assertFalse(gb_out.raw_et_ok)
        self.assertTrue(gb_out.strict_et_ok)
        self.assertFalse(gb_out.encoding_mismatch)
        self.assertEqual(gb_out.declared_encoding, "GB2312")
        self.assertEqual(gb_out.actual_decode_encoding, "gb18030")

    def test_parse_xml_strict_classifies_repack_and_source_failures(self) -> None:
        # Short space-padded <shapes
        shapes_out = xml_audit.parse_xml_strict(b"<shapes     ", source_prefix=b"<shapes ")
        self.assertFalse(shapes_out.strict_et_ok)
        self.assertEqual(shapes_out.failure_category, "repack_header_check_failed_short_shapes_space_padded")

        # Prolog comment before <?xml + truncated </MyGUI   tail
        donghua_src = b"\xef\xbb\xbf<!--" + b"a" * 160 + b"-->\r\n<?xml version=\"1.0\"?>\r\n<MyGUI></MyGUI"
        donghua_v2 = donghua_src + b"   "
        donghua_out = xml_audit.parse_xml_strict(donghua_v2, source_prefix=donghua_src)
        self.assertFalse(donghua_out.strict_et_ok)
        self.assertEqual(
            donghua_out.failure_category,
            "repack_header_check_failed_truncated_close_and_original_prolog_comment",
        )

        # Mid-file original duplicate attribute
        dup_src = b'<Object>\r\n<Locator qx="1" qx="0"/>\r\n<Tail/>\r\n</Obj'
        dup_v2 = b'<Object>\r\n<Locator qx="1" qx="0"/>\r\n<Tail/></Object>   '
        dup_out = xml_audit.parse_xml_strict(dup_v2, source_prefix=dup_src)
        self.assertFalse(dup_out.strict_et_ok)
        self.assertEqual(dup_out.failure_category, "original_source_duplicate_attribute")

    def test_parse_tblx_container_verifies_7_and_8_byte_suffix_restoration(self) -> None:
        for missing_len, expected_suf in ((7, b"output>"), (8, b"/output>")):
            with self.subTest(missing_len=missing_len):
                v2_blob, src_prefix = _make_tblx_blob(
                    "SkillBase", "attackType", pad_bytes=b"\x00" * missing_len
                )
                info = xml_audit.parse_tblx_container(v2_blob, src_prefix)
                self.assertTrue(info["valid_tblx_header"])
                self.assertTrue(info["layout_exact"])
                self.assertEqual(info["table_code"], "SkillBase")
                self.assertFalse(info["v2_xml_outcome"]["strict_et_ok"])
                self.assertEqual(
                    info["v2_xml_outcome"]["failure_category"],
                    "tblx_embedded_xml_truncated_closing_tag_zero_padded",
                )
                self.assertTrue(info["v2_xml_outcome"]["encoding_mismatch"])

                suf = info["suffix_restoration_check"]
                self.assertEqual(suf["shortfall_bytes"], missing_len)
                self.assertEqual(suf["expected_suffix_repr"], repr(expected_suf))
                self.assertTrue(suf["exact_closing_output_suffix_match"])
                self.assertTrue(suf["restored_preserves_all_prefix_bytes"])
                self.assertTrue(suf["restored_et_utf8_direct_ok"])
                self.assertEqual(suf["restored_root_tag"], "output")

    def test_v2_repair_xml_tail_regex_hazards_on_comments_cdata_and_attrs(self) -> None:
        # Closed comment / CDATA with <fake> are skipped by alternation order
        closed_prefix = b"<Root><!-- <fake> --><![CDATA[<ghost>]]><Item/></"
        d_closed = xml_audit.inspect_v2_repair_xml_tail_behavior(closed_prefix, len(closed_prefix) + 16)
        self.assertTrue(d_closed["comment_contains_angle_tag_like"])
        self.assertTrue(d_closed["cdata_contains_angle_tag_like"])
        self.assertEqual(d_closed["v2_stack_at_end"], ["Root"])

        # Unclosed comment truncated after <fake> causes V2 regex to push "fake" onto stack!
        unclosed_comment = b"<Root><!-- truncated <fake> more"
        d_unclosed_c = xml_audit.inspect_v2_repair_xml_tail_behavior(
            unclosed_comment, len(unclosed_comment) + 32
        )
        self.assertTrue(d_unclosed_c["unclosed_comment_in_prefix"])
        self.assertEqual(d_unclosed_c["v2_stack_at_end"], ["Root", "fake"])

        # Unclosed CDATA truncated after <ghost> causes V2 regex to push "ghost" onto stack!
        unclosed_cdata = b"<Root><![CDATA[ <ghost> tail"
        d_unclosed_cd = xml_audit.inspect_v2_repair_xml_tail_behavior(
            unclosed_cdata, len(unclosed_cdata) + 32
        )
        self.assertTrue(d_unclosed_cd["unclosed_cdata_in_prefix"])
        self.assertEqual(d_unclosed_cd["v2_stack_at_end"], ["Root", "ghost"])

        # '>' inside attribute value confuses [^>]*? in V2_REPACK_XML_TOKEN_RE so self-closing tag pushes onto stack
        attr_gt = b'<Root><Check expr="a>b"/></'
        d_attr = xml_audit.inspect_v2_repair_xml_tail_behavior(attr_gt, len(attr_gt) + 32)
        self.assertTrue(d_attr["attr_value_contains_gt"])
        self.assertEqual(d_attr["v2_stack_at_end"], ["Root", "Check"])

        # Long comment (>120B) before <?xml triggers header_check_failed -> returns None
        long_comment = b"\xef\xbb\xbf<!--" + b"x" * 140 + b"-->\r\n<?xml version=\"1.0\"?>\r\n<MyGUI></MyGUI"
        d_long = xml_audit.inspect_v2_repair_xml_tail_behavior(long_comment, len(long_comment) + 3)
        self.assertTrue(d_long["v2_repair_returned_none"])
        self.assertEqual(d_long["v2_repair_none_reason"], "header_check_failed")

    def test_dual_crc32_key_matches_verified_myhero_filenames(self) -> None:
        self.assertEqual(xml_audit.dual_crc32_key("ScoreShow.xml"), (0xD66CD75D, 0x50127A86))
        self.assertEqual(xml_audit.dual_crc32_key("DonghuaResource.xml"), (0x36C4E8C8, 0xB74584F6))
        self.assertEqual(xml_audit.dual_crc32_key("CP5_ListBox.xml"), (0x0E3FDD77, 0x66AFA6E7))
        self.assertEqual(xml_audit.dual_crc32_key("AllSmallTextures.120336759"), (0x9B8CEC0C, 0x77C3D9AC))

    def test_synthetic_end_to_end_audit_repack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repack_dir = Path(tmp) / "repack"
            tblx_v2, _ = _make_tblx_blob("SkillBase", "attackType", pad_bytes=b"\x00" * 7)
            valid_xml = b'<?xml version="1.0" encoding="UTF-8"?><MyGUI><Item/></MyGUI>'
            broken_shapes = b"<shapes     "
            binary_blob = b"\x00\x10[MeshSerializer_v1.40]\x00\x01\x02\x03"

            _write_synthetic_repack_pair(
                repack_dir,
                [
                    (0x00000100, 0x11111111, valid_xml, False),
                    (0x00000200, 0x22222222, broken_shapes, False),
                    (0x00000300, 0x33333333, tblx_v2, True),
                    (0x00000400, 0x44444444, binary_blob, False),
                ],
            )
            report = xml_audit.audit_repack(repack_dir)
            self.assertEqual(report["archive_verification"]["reconstructed_ok"], 4)
            self.assertEqual(report["standalone_xml"]["total_candidates"], 2)
            self.assertEqual(report["standalone_xml"]["strict_et_unicode_ok"], 1)
            self.assertEqual(report["standalone_xml"]["strict_et_failed"], 1)
            self.assertEqual(report["tblx_embedded_xml"]["total_records"], 1)
            self.assertEqual(report["tblx_embedded_xml"]["v2_strict_et_failed"], 1)
            self.assertEqual(report["other_embedded_xml"]["total_hits"], 0)
            self.assertFalse(report["audit_scope"]["claims_xml_semantic_completeness"])
            self.assertFalse(report["audit_scope"]["claims_client_playability"])


class RealV2ArchiveAuditRegressionTests(unittest.TestCase):
    REPACK_DIR = xml_audit._REPO_ROOT / xml_audit.DEFAULT_REPACK_DIR
    SOURCE_ARCHIVE = xml_audit._REPO_ROOT / xml_audit.DEFAULT_SOURCE_ARCHIVE
    NAMES_DIR = xml_audit._REPO_ROOT / xml_audit.DEFAULT_NAMES_DIR
    SINA_DLL = xml_audit._REPO_ROOT / xml_audit.DEFAULT_SINA_DLL

    @unittest.skipUnless(
        (xml_audit._REPO_ROOT / xml_audit.DEFAULT_REPACK_DIR / "Resource.data").is_file(),
        "Real v2 repack archive not present",
    )
    def test_full_6426_v2_audit_invariants_and_read_only_guarantee(self) -> None:
        res_path = self.REPACK_DIR / "Resource.data"
        di_path = self.REPACK_DIR / "Data.index.txt"
        before_stats = (res_path.stat().st_mtime_ns, res_path.stat().st_size, di_path.stat().st_mtime_ns, di_path.stat().st_size)

        report = xml_audit.audit_repack(
            self.REPACK_DIR,
            source_archive=self.SOURCE_ARCHIVE if self.SOURCE_ARCHIVE.is_file() else None,
            names_dir=self.NAMES_DIR if self.NAMES_DIR.is_dir() else None,
            sina_dll=self.SINA_DLL if self.SINA_DLL.is_file() else None,
        )

        after_stats = (res_path.stat().st_mtime_ns, res_path.stat().st_size, di_path.stat().st_mtime_ns, di_path.stat().st_size)
        self.assertEqual(before_stats, after_stats)

        # Static Sina EngineCore.dll rapidxml anchors
        ea = report["engine_static_anchors"]
        self.assertIsNotNone(ea)
        self.assertTrue(ea["matches_sina_sha256"])
        self.assertTrue(ea["cmp_gt_starts_with_cmp_edi_3e"])
        self.assertTrue(ea["throw_call_is_e8_rel32"])
        self.assertTrue(ea["msg_matches_expected_gt"])

        # Full 6,426 archive reconstruction
        av = report["archive_verification"]
        self.assertEqual(av["pf01_records"], 6426)
        self.assertEqual(av["reconstructed_ok"], 6426)
        self.assertEqual(av["reconstruct_failures"], [])
        self.assertTrue(av["pf01_index_crc32_ok"])
        self.assertTrue(av["pf01_layout_contiguous"])

        # All 60 TBLX tables independently verified
        tx = report["tblx_embedded_xml"]
        self.assertEqual(tx["total_records"], 60)
        self.assertEqual(tx["layout_exact_count"], 60)
        self.assertEqual(tx["v2_strict_et_ok"], 0)
        self.assertEqual(tx["v2_strict_et_failed"], 60)
        self.assertEqual(tx["encoding_mismatch_count"], 60)
        self.assertEqual(tx["shortfall_histogram"], {"7": 35, "8": 25})
        self.assertEqual(tx["exact_closing_output_suffix_restorable_and_et_ok"], 60)

        rec1697 = next(row for row in tx["failures"] if row["record_id"] == 1697)
        self.assertEqual(rec1697["key"], "45165d98:8fbd1867")
        self.assertEqual(rec1697["table_code"], "SkillBase")
        self.assertEqual(rec1697["version"], 1)
        self.assertEqual(rec1697["codepage"], 65001)
        self.assertEqual(rec1697["data_size"], 11536)
        self.assertEqual(rec1697["string_size"], 3954)
        self.assertEqual(rec1697["xml_size"], 2330)
        self.assertEqual(rec1697["schema_offset"], 15514)
        self.assertEqual(rec1697["c3"], 17844)
        self.assertEqual(rec1697["suffix_restoration_check"]["src_prefix_len"], 17837)
        self.assertEqual(rec1697["suffix_restoration_check"]["shortfall_bytes"], 7)
        self.assertTrue(rec1697["suffix_restoration_check"]["restored_et_utf8_direct_ok"])

        # Standalone XML full corpus
        sx = report["standalone_xml"]
        self.assertEqual(sx["total_candidates"], 539)
        self.assertEqual(sx["strict_et_unicode_ok"], 522)
        self.assertEqual(sx["raw_et_bytes_ok"], 519)
        self.assertEqual(sx["strict_et_failed"], 17)
        self.assertEqual(sx["encoding_metadata_notes_count"], 3)
        self.assertEqual(
            sx["failure_categories"],
            {
                "original_source_midfile_invalid_token": 8,
                "repack_header_check_failed_truncated_close_and_original_prolog_comment": 1,
                "repack_header_check_failed_short_shapes_space_padded": 7,
                "original_source_duplicate_attribute": 1,
            },
        )
        self.assertEqual(report["other_embedded_xml"]["total_hits"], 0)
        # Ensure JSON serializability and non-overclaiming flags
        self.assertTrue(json.dumps(report))
        self.assertFalse(report["audit_scope"]["claims_xml_semantic_completeness"])
        self.assertFalse(report["audit_scope"]["claims_client_playability"])


if __name__ == "__main__":
    unittest.main()
