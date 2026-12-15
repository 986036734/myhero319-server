"""Unit and real-archive analysis tests for tools/build_myhero_data_index.py.

Strictly static and pure-Python: never executes any PE, never accesses the network,
never writes to artifacts/myhero_local_client, and cleans up all temporary files.
"""

from __future__ import annotations

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tools.build_myhero_data_index import (
    DATA_INDEX_DECODED_SIZE_XOR,
    DATA_INDEX_MIN_EMPTY_CONTAINER_SIZE,
    DATA_INDEX_MIN_EMPTY_PAYLOAD_SIZE,
    DATA_INDEX_STORED_SIZE_XOR,
    SENTINEL_FLAG_A,
    SENTINEL_FLAG_B,
    SENTINEL_GROUP_ID,
    DataIndexDocument,
    DataIndexEntry,
    DataIndexFormatError,
    MissingMetadataError,
    OptionalMapEntry,
    ResourceIndexRecord,
    UnsafeOutputPathError,
    analyze_resource_for_data_index,
    build_from_resource_and_metadata,
    build_unsafe_diagnostic_document,
    compute_file_crc32,
    decode_lzma1_props,
    encode_data_index,
    encode_lzma1_props,
    expected_chunk_count,
    main,
    parse_data_index,
    read_resource_archive_index,
    validate_output_path,
    write_bytes_safely,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
RESOURCE_V1_5787 = WORKSPACE_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "Resource.data"
RESOURCE_V2_6426 = WORKSPACE_ROOT / "artifacts" / "myhero_official_sina_extracted" / "app" / "Resource.data"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _make_synthetic_pf01_archive(records: list[ResourceIndexRecord], path: Path) -> None:
    """Create a tiny synthetic PF01 Resource.data archive for unit tests."""
    payload_parts: list[bytes] = []
    fixed_records: list[tuple[int, int, int, int, int, int, int]] = []
    offset = 0
    for rec in records:
        disk_len = max(0, rec.c4 - 4)
        # Keep synthetic disk payload compact: store 16B eyuq header + zeros
        body = b"\x00" * disk_len
        crc = compute_file_crc32(body)
        hdr = struct.pack(
            "<4I",
            0x71757965,
            rec.c0 ^ 0x71757965,
            rec.c1 ^ 0x31303240,
            crc ^ 0x746F6D2E,
        )
        payload_offset = offset + 16
        payload_parts.append(hdr + body)
        offset += 16 + disk_len
        fixed_records.append((rec.c0, rec.c1, crc, rec.c3, rec.c4, payload_offset, rec.c6))

    index_raw = (
        struct.pack("<I", len(fixed_records))
        + b"".join(struct.pack("<7I", *r) for r in fixed_records)
        + struct.pack("<I", 0)
        + b"\x00\x00"
    )
    index_offset = offset
    # Store uncompressed index (u == c)
    idx_hdr = struct.pack("<2I", len(index_raw) ^ 0x2685, len(index_raw) ^ 0x2382)
    idx_crc = compute_file_crc32(index_raw)
    footer = struct.pack("<4I", index_offset ^ 0x0D3D, idx_crc, 0, 0x46503031)
    path.write_bytes(b"".join(payload_parts) + idx_hdr + index_raw + footer)


class TestDataIndexContainerFormat(unittest.TestCase):
    def test_expected_chunk_count_boundaries(self) -> None:
        self.assertEqual(expected_chunk_count(0), 0)
        self.assertEqual(expected_chunk_count(65535), 0)
        self.assertEqual(expected_chunk_count(65536), 0)
        self.assertEqual(expected_chunk_count(65537), 2)
        self.assertEqual(expected_chunk_count(131072), 2)
        self.assertEqual(expected_chunk_count(131073), 3)
        self.assertEqual(expected_chunk_count(2679889), 41)

    def test_lzma_props_encoding_and_dict_clamping(self) -> None:
        props = encode_lzma1_props(lc=3, lp=0, pb=2, dict_size=65536)
        self.assertEqual(props, bytes.fromhex("5d00000100"))
        decoded = decode_lzma1_props(props)
        self.assertEqual(decoded["lc"], 3)
        self.assertEqual(decoded["lp"], 0)
        self.assertEqual(decoded["pb"], 2)
        self.assertEqual(decoded["dict_size"], 65536)

        # Matches FUN_10019670 @ 0x10019690 clamping dict_size < 0x1000 up to 0x1000
        small_props = struct.pack("<BI", 0x5D, 128)
        clamped = decode_lzma1_props(small_props)
        self.assertEqual(clamped["raw_dict_size"], 128)
        self.assertEqual(clamped["dict_size"], 0x1000)

        with self.assertRaises(DataIndexFormatError):
            decode_lzma1_props(struct.pack("<BI", 0xE1, 65536))

    def test_empty_shell_exact_25_bytes_omits_name_blob_size(self) -> None:
        # Proves 0x100109d6 (je 0x10010adf): when name_count == 0, u16 name_blob_size is NOT read.
        doc = DataIndexDocument()
        blob, info = encode_data_index(doc, compress=False)
        self.assertEqual(len(blob), DATA_INDEX_MIN_EMPTY_CONTAINER_SIZE)
        self.assertEqual(len(blob), 25)
        self.assertEqual(info["decoded_size"], DATA_INDEX_MIN_EMPTY_PAYLOAD_SIZE)
        self.assertEqual(info["decoded_size"], 13)
        self.assertFalse(info["is_compressed"])

        h0, h1, h2 = struct.unpack_from("<3I", blob, 0)
        self.assertEqual(h0, 0)
        self.assertEqual(h1 ^ DATA_INDEX_DECODED_SIZE_XOR, 13)
        self.assertEqual(h2 ^ DATA_INDEX_STORED_SIZE_XOR, 13)
        self.assertEqual(blob[12:], b"\x00" * 13)

        parsed = parse_data_index(blob)
        self.assertEqual(parsed.document, doc)
        self.assertIsNone(parsed.name_blob_size)
        self.assertEqual(parsed.file_crc32, compute_file_crc32(blob))
        expected_crc = compute_file_crc32(blob)
        self.assertEqual(info["file_crc32_u32"], expected_crc)
        self.assertEqual(info["server_list_version_crc_decimal"], str(expected_crc))
        self.assertEqual(
            info["server_list_version_section"],
            f"[Version]\nCRC={expected_crc}\n",
        )

    def test_roundtrip_uncompressed_and_lzma_with_chunks_names_and_optional_map(self) -> None:
        doc = DataIndexDocument(
            header_unknown_u32=0x11223344,
            payload_reserved_u32=0x55667788,
            entries=(
                DataIndexEntry(
                    c0=0x00001000,
                    c1=0xAABBCCDD,
                    c2=0x12345678,
                    c3=2048,
                    c4=1024,
                    c5=16,
                    c6=0,
                    tail4=0xDEADBEEF,
                    chunk_meta=(),
                    group_id=0,
                    flag_a=1,
                    flag_b=41,
                ),
                DataIndexEntry(
                    c0=0x00002000,
                    c1=0x01020304,
                    c2=0x87654321,
                    c3=200000,
                    c4=131073,  # > 65536 -> ceil(131073/65536) == 3 chunk_meta u32s
                    c5=1052,
                    c6=0,
                    tail4=0xCAFEBABE,
                    chunk_meta=(0x11111111, 0x22222222, 0x33333333),
                    group_id=1,
                    flag_a=2,
                    flag_b=50,
                ),
                DataIndexEntry(
                    c0=0x00003000,
                    c1=0x05060708,
                    c2=0x99887766,
                    c3=65536,
                    c4=65536,  # exact 65536 boundary -> 0 chunk_meta
                    c5=132137,
                    c6=0,
                    tail4=0x0F1E2D3C,
                    chunk_meta=(),
                    group_id=0,
                    flag_a=0,
                    flag_b=0,
                ),
            ),
            names=("base_pack", "ui_textures", "audio_pack"),
            optional_section_present=True,
            optional_map=(
                OptionalMapEntry(entry_index=1, values=(7, 8, 9), resolved_key=(0x00002000, 0x01020304)),
                OptionalMapEntry(entry_index=0, values=(), resolved_key=(0x00001000, 0xAABBCCDD)),
            ),
        )

        # Uncompressed round-trip
        raw_blob, raw_info = encode_data_index(doc, compress=False)
        self.assertFalse(raw_info["is_compressed"])
        parsed_raw = parse_data_index(raw_blob)
        self.assertEqual(parsed_raw.document, doc)
        self.assertEqual(parsed_raw.name_blob_size, len(b"base_pack\x00ui_textures\x00audio_pack\x00"))

        # LZMA compressed round-trip (repeat enough entries or check compression when payload shrinks)
        big_entries = tuple(
            DataIndexEntry(
                c0=0x00010000 + i,
                c1=0x00020000 + i,
                c2=0x00030000,
                c3=1000,
                c4=500,
                c5=16 + i * 512,
                c6=0,
                tail4=0x10203040,
                chunk_meta=(),
                group_id=0,
                flag_a=1,
                flag_b=42,
            )
            for i in range(64)
        )
        big_doc = DataIndexDocument(
            header_unknown_u32=1,
            payload_reserved_u32=2,
            entries=big_entries,
            names=("pack_a", "pack_b"),
            optional_section_present=True,
            optional_map=(
                OptionalMapEntry(entry_index=5, values=(10, 20), resolved_key=(0x00010005, 0x00020005)),
            ),
        )
        lzma_blob, lzma_info = encode_data_index(big_doc, compress=True)
        self.assertTrue(lzma_info["is_compressed"])
        self.assertEqual(lzma_info["lzma_props_hex"], "5d00000100")
        self.assertLess(lzma_info["stored_size"], lzma_info["decoded_size"])
        parsed_lzma = parse_data_index(lzma_blob)
        self.assertTrue(parsed_lzma.is_compressed)
        self.assertEqual(parsed_lzma.document, big_doc)

    def test_rejects_out_of_bounds_optional_map_and_bad_chunk_count(self) -> None:
        bad_chunk_doc = DataIndexDocument(
            entries=(
                DataIndexEntry(0, 1, 2, 70000, 70000, 16, 0, tail4=1, chunk_meta=(1,)),  # needs 2
            )
        )
        with self.assertRaises(DataIndexFormatError):
            encode_data_index(bad_chunk_doc, compress=False)

        bad_opt_doc = DataIndexDocument(
            entries=(DataIndexEntry(0, 1, 2, 100, 100, 16, 0, tail4=1),),
            optional_section_present=True,
            optional_map=(OptionalMapEntry(entry_index=1, values=(1,)),),  # >= entry_count (1)
        )
        with self.assertRaises(DataIndexFormatError):
            encode_data_index(bad_opt_doc, compress=False)


class TestSafetyGuardsAndRefusals(unittest.TestCase):
    def test_refuses_to_overwrite_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "existing_data_index.bin"
            original_content = b"DO_NOT_OVERWRITE_ME"
            target.write_bytes(original_content)

            with self.assertRaises(FileExistsError):
                validate_output_path(target)
            with self.assertRaises(FileExistsError):
                write_bytes_safely(target, b"NEW_DATA")
            self.assertEqual(target.read_bytes(), original_content)

            # Also verify via CLI with --allow-unsafe-diagnostic
            syn_archive = Path(tmp) / "Resource.data"
            _make_synthetic_pf01_archive(
                [ResourceIndexRecord(0, 0x10, 0x20, 0, 100, 100, 16, 0)], syn_archive
            )
            rc, _out, err = _run_cli(
                [str(syn_archive), "--output", str(target), "--allow-unsafe-diagnostic"]
            )
            self.assertEqual(rc, 1)
            self.assertIn("Refusing to overwrite", err)
            self.assertEqual(target.read_bytes(), original_content)

    def test_refuses_to_touch_artifacts_myhero_local_client(self) -> None:
        forbidden_direct = WORKSPACE_ROOT / "artifacts" / "myhero_local_client" / "Data.index.txt"
        forbidden_nested = WORKSPACE_ROOT / "artifacts" / "myhero_local_client" / "sub" / "test.bin"
        forbidden_traversal = (
            WORKSPACE_ROOT / "artifacts" / "reports" / ".." / "myhero_local_client" / "new_file.bin"
        )
        for p in (forbidden_direct, forbidden_nested, forbidden_traversal):
            with self.assertRaises(UnsafeOutputPathError):
                validate_output_path(p, workspace_root=WORKSPACE_ROOT)
            with self.assertRaises(UnsafeOutputPathError):
                write_bytes_safely(p, b"test", workspace_root=WORKSPACE_ROOT)

        # CLI must also refuse even when --allow-unsafe-diagnostic is set
        with tempfile.TemporaryDirectory() as tmp:
            syn_archive = Path(tmp) / "Resource.data"
            _make_synthetic_pf01_archive(
                [ResourceIndexRecord(0, 0x10, 0x20, 0, 100, 100, 16, 0)], syn_archive
            )
            rc, _out, err = _run_cli(
                [
                    str(syn_archive),
                    "--output",
                    str(forbidden_nested),
                    "--allow-unsafe-diagnostic",
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("myhero_local_client", err)
            self.assertFalse(forbidden_nested.exists())

    def test_refuses_fabrication_when_unknown_fields_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            syn_archive = Path(tmp) / "Resource.data"
            out_path = Path(tmp) / "out.index.bin"
            recs = [
                ResourceIndexRecord(0, 0x100, 0x200, 0, 100, 100, 16, 0),
                ResourceIndexRecord(1, 0x300, 0x400, 0, 70000, 70000, 128, 0),
            ]
            _make_synthetic_pf01_archive(recs, syn_archive)

            # 1) --output without --metadata and without --allow-unsafe-diagnostic -> refused (rc=2)
            rc, _out, err = _run_cli([str(syn_archive), "--output", str(out_path)])
            self.assertEqual(rc, 2)
            self.assertIn("Cannot build a playable Data.index.txt", err)
            self.assertFalse(out_path.exists())

            # 2) Partial metadata missing tail4 and chunk_meta -> refused (rc=2)
            partial_meta = Path(tmp) / "partial.json"
            partial_meta.write_text(
                json.dumps(
                    {
                        "entries": {
                            "00000100:00000200": {"group_id": 0, "flag_a": 0, "flag_b": 0},
                            "00000300:00000400": {
                                "tail4": "0x11223344",
                                "group_id": 0,
                                "flag_a": 0,
                                "flag_b": 0,
                                # missing chunk_meta (needs 2 u32s for c4=70000)
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            rc2, _out2, err2 = _run_cli(
                [str(syn_archive), "--output", str(out_path), "--metadata", str(partial_meta)]
            )
            self.assertEqual(rc2, 2)
            self.assertIn("missing_tail4=1", err2)
            self.assertIn("missing_chunk_meta_entries=1", err2)
            self.assertFalse(out_path.exists())

            # 3) Direct API check
            _, parsed_recs, _ = read_resource_archive_index(syn_archive)
            with self.assertRaises(MissingMetadataError) as ctx:
                build_from_resource_and_metadata(parsed_recs, {"entries": {}})
            self.assertEqual(ctx.exception.missing_summary["missing_tail4"], 2)
            self.assertEqual(ctx.exception.missing_summary["missing_chunk_meta_entries"], 1)

            # 4) Complete metadata succeeds and parses back cleanly
            complete_meta = Path(tmp) / "complete.json"
            complete_meta.write_text(
                json.dumps(
                    {
                        "header_unknown_u32": "0x01020304",
                        "payload_reserved_u32": 0,
                        "names": ["group0"],
                        "optional_section_present": True,
                        "optional_map": [{"entry_index": 1, "values": [42, 43]}],
                        "entries": {
                            "00000100:00000200": {
                                "tail4": "0xAABBCCDD",
                                "group_id": 0,
                                "flag_a": 1,
                                "flag_b": 2,
                            },
                            "00000300:00000400": {
                                "tail4": "0x11223344",
                                "chunk_meta": ["0x00000001", "0x00000002"],
                                "group_id": 0,
                                "flag_a": 3,
                                "flag_b": 4,
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            rc3, out3, _err3 = _run_cli(
                [
                    str(syn_archive),
                    "--output",
                    str(out_path),
                    "--metadata",
                    str(complete_meta),
                    "--json",
                ]
            )
            self.assertEqual(rc3, 0)
            payload3 = json.loads(out3)
            self.assertTrue(payload3["written"])
            self.assertTrue(payload3["roundtrip_verified"])
            self.assertFalse(payload3["unsafe_diagnostic"])

            # Verify --parse CLI on the newly written file
            rc4, out4, _err4 = _run_cli(["--parse", str(out_path), "--json"])
            self.assertEqual(rc4, 0)
            parsed4 = json.loads(out4)
            self.assertEqual(parsed4["entry_count"], 2)
            self.assertEqual(parsed4["entries_with_chunk_meta"], 1)
            self.assertEqual(parsed4["total_chunk_meta_u32s"], 2)
            self.assertEqual(parsed4["name_count"], 1)
            self.assertEqual(parsed4["optional_map_entry_count"], 1)

    def test_unsafe_diagnostic_modes_marked_non_playable_and_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            syn_archive = Path(tmp) / "Resource.data"
            recs = [
                ResourceIndexRecord(0, 0x10, 0x20, 0, 100, 80, 16, 0),
                ResourceIndexRecord(1, 0x30, 0x40, 0, 150000, 140000, 108, 0),
            ]
            _make_synthetic_pf01_archive(recs, syn_archive)

            # Empty shell
            shell_path = Path(tmp) / "diag_empty.bin"
            rc, out, _err = _run_cli(
                [
                    str(syn_archive),
                    "--output",
                    str(shell_path),
                    "--allow-unsafe-diagnostic",
                    "--diagnostic-mode",
                    "empty-shell",
                    "--compression",
                    "none",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0)
            res = json.loads(out)
            self.assertTrue(res["written"])
            self.assertTrue(res["unsafe_diagnostic"])
            self.assertIs(res["playable"], False)
            self.assertIn("UNSAFE_DIAGNOSTIC_NOT_PLAYABLE", res["diagnostic_info"]["warning"])
            self.assertEqual(shell_path.stat().st_size, 25)
            parsed_shell = parse_data_index(shell_path.read_bytes())
            self.assertEqual(len(parsed_shell.document.entries), 0)

            # Placeholder entries
            ph_path = Path(tmp) / "diag_placeholder.bin"
            rc2, out2, _err2 = _run_cli(
                [
                    str(syn_archive),
                    "--output",
                    str(ph_path),
                    "--allow-unsafe-diagnostic",
                    "--diagnostic-mode",
                    "placeholder-entries",
                    "--json",
                ]
            )
            self.assertEqual(rc2, 0)
            res2 = json.loads(out2)
            self.assertTrue(res2["written"])
            self.assertTrue(res2["unsafe_diagnostic"])
            self.assertIs(res2["playable"], False)
            self.assertTrue(res2["roundtrip_verified"])
            parsed_ph = parse_data_index(ph_path.read_bytes())
            self.assertEqual(len(parsed_ph.document.entries), 2)
            self.assertEqual(parsed_ph.document.entries[0].group_id, SENTINEL_GROUP_ID)
            self.assertEqual(parsed_ph.document.entries[0].flag_a, SENTINEL_FLAG_A)
            self.assertEqual(parsed_ph.document.entries[0].flag_b, SENTINEL_FLAG_B)
            self.assertEqual(len(parsed_ph.document.entries[1].chunk_meta), 3)


class TestRealResourceArchivesAnalysis(unittest.TestCase):
    @unittest.skipUnless(RESOURCE_V1_5787.is_file(), "5787-record Resource.data not present")
    def test_analyze_v1_5787_and_diagnostic_roundtrip(self) -> None:
        report = analyze_resource_for_data_index(RESOURCE_V1_5787)
        self.assertEqual(report["resource_archive"]["primary_count"], 5787)
        self.assertTrue(report["resource_archive"]["index_crc32_ok"])
        self.assertTrue(report["resource_archive"]["layout_contiguous"])
        self.assertEqual(report["copyable_from_resource_data"]["entries_requiring_chunk_meta"], 279)
        self.assertEqual(report["copyable_from_resource_data"]["total_chunk_meta_u32s"], 1173)
        self.assertEqual(report["unknown_or_missing_fields"]["tail4_per_entry"]["count"], 5787)
        self.assertIs(report["can_build_playable_data_index"], False)

        # Default CLI mode is read-only analysis (writes nothing, exits 0)
        rc, out, _err = _run_cli([str(RESOURCE_V1_5787), "--json"])
        self.assertEqual(rc, 0)
        cli_report = json.loads(out)
        self.assertEqual(cli_report["copyable_from_resource_data"]["entry_count"], 5787)
        self.assertIs(cli_report["can_build_playable_data_index"], False)

        # Diagnostic placeholder-entries LZMA round-trip in memory (NOT playable, parser test only)
        _, recs, _ = read_resource_archive_index(RESOURCE_V1_5787)
        diag_doc, diag_meta = build_unsafe_diagnostic_document(recs, mode="placeholder-entries")
        self.assertTrue(diag_meta["unsafe_diagnostic"])
        self.assertIs(diag_meta["playable"], False)
        blob, enc_info = encode_data_index(diag_doc, compress=True)
        self.assertTrue(enc_info["is_compressed"])
        self.assertLess(enc_info["stored_size"], enc_info["decoded_size"])
        parsed = parse_data_index(blob)
        self.assertEqual(len(parsed.document.entries), 5787)
        self.assertEqual(parsed.document, diag_doc)

    @unittest.skipUnless(RESOURCE_V2_6426.is_file(), "6426-record Resource.data not present")
    def test_analyze_v2_6426_and_diagnostic_roundtrip(self) -> None:
        report = analyze_resource_for_data_index(RESOURCE_V2_6426)
        self.assertEqual(report["resource_archive"]["primary_count"], 6426)
        self.assertTrue(report["resource_archive"]["index_crc32_ok"])
        self.assertTrue(report["resource_archive"]["layout_contiguous"])
        self.assertEqual(report["copyable_from_resource_data"]["entries_requiring_chunk_meta"], 280)
        self.assertEqual(report["copyable_from_resource_data"]["total_chunk_meta_u32s"], 1169)
        self.assertEqual(report["unknown_or_missing_fields"]["tail4_per_entry"]["count"], 6426)
        self.assertIs(report["can_build_playable_data_index"], False)

        # Default CLI refuses to write fabricated table without explicit unsafe flag
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "refused_6426.bin"
            rc, _out, err = _run_cli([str(RESOURCE_V2_6426), "--output", str(target)])
            self.assertEqual(rc, 2)
            self.assertIn("6426 tail4 values", err)
            self.assertFalse(target.exists())

            # Explicit unsafe diagnostic empty-shell write + --parse round-trip
            rc2, out2, _err2 = _run_cli(
                [
                    str(RESOURCE_V2_6426),
                    "--output",
                    str(target),
                    "--allow-unsafe-diagnostic",
                    "--diagnostic-mode",
                    "placeholder-entries",
                    "--json",
                ]
            )
            self.assertEqual(rc2, 0)
            res2 = json.loads(out2)
            self.assertTrue(res2["written"])
            self.assertTrue(res2["unsafe_diagnostic"])
            self.assertIs(res2["playable"], False)
            self.assertTrue(res2["roundtrip_verified"])

            rc3, out3, _err3 = _run_cli(["--parse", str(target), "--json"])
            self.assertEqual(rc3, 0)
            parsed3 = json.loads(out3)
            self.assertEqual(parsed3["entry_count"], 6426)
            self.assertEqual(parsed3["entries_with_chunk_meta"], 280)
            self.assertEqual(parsed3["total_chunk_meta_u32s"], 1169)


if __name__ == "__main__":
    unittest.main()
