#!/usr/bin/env python3
"""Unit tests for tools/repack_myhero_resources.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools import repack_myhero_resources as repacker
from tools.build_myhero_data_index import (
    compute_file_crc32,
    compress_lzma1_raw,
    expected_chunk_count,
    parse_data_index,
)
from tools.extract_myhero_resources import (
    BLOCK_C0_XOR,
    BLOCK_C1_XOR,
    BLOCK_C2_XOR,
    BLOCK_HEADER_SIZE,
    BLOCK_MARKER,
    FOOTER_MAGIC,
    FOOTER_STRUCT,
    HEADER_STRUCT,
    INDEX_COMP_XOR,
    INDEX_HDR_STRUCT,
    INDEX_OFFSET_XOR,
    INDEX_UNCOMP_XOR,
    RECORD_STRUCT,
)


def _make_minimal_png() -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    raw_scanline = zlib.compress(b"\x00\xff\x00\x00")
    idat_crc = zlib.crc32(b"IDAT" + raw_scanline) & 0xFFFFFFFF
    idat = struct.pack(">I", len(raw_scanline)) + b"IDAT" + raw_scanline + struct.pack(">I", idat_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return repacker.PNG_SIGNATURE + ihdr + idat + iend


def _write_synthetic_pf01(path: Path, entries: list[tuple[int, int, bytes, bool]]) -> None:
    """Build a synthetic PF01 archive with 4-byte-short physical payloads."""
    blocks = bytearray()
    index_records: list[bytes] = []
    offset = 0
    for c0, c1, logical, compress in entries:
        c3 = len(logical)
        if compress:
            stored = compress_lzma1_raw(logical, lc=3, lp=0, pb=2, dict_size=65536)
            assert len(stored) < c3
        else:
            stored = logical
        c4 = len(stored)
        disk = stored[: c4 - 4]
        c2 = compute_file_crc32(disk)
        c5 = offset + BLOCK_HEADER_SIZE
        blocks.extend(
            HEADER_STRUCT.pack(
                BLOCK_MARKER,
                c0 ^ BLOCK_C0_XOR,
                c1 ^ BLOCK_C1_XOR,
                c2 ^ BLOCK_C2_XOR,
            )
        )
        blocks.extend(disk)
        offset += BLOCK_HEADER_SIZE + len(disk)
        index_records.append(RECORD_STRUCT.pack(c0, c1, c2, c3, c4, c5, 0))

    index_raw = (
        struct.pack("<I", len(index_records))
        + b"".join(index_records)
        + struct.pack("<I", 0)
        + repacker.PF01_INDEX_TRAILER
    )
    out = bytearray(blocks)
    out.extend(
        INDEX_HDR_STRUCT.pack(
            len(index_raw) ^ INDEX_UNCOMP_XOR,
            len(index_raw) ^ INDEX_COMP_XOR,
        )
    )
    out.extend(index_raw)
    out.extend(
        FOOTER_STRUCT.pack(
            offset ^ INDEX_OFFSET_XOR,
            compute_file_crc32(index_raw),
            0,
            FOOTER_MAGIC,
        )
    )
    path.write_bytes(bytes(out))


class RepackerTests(unittest.TestCase):
    def test_plan_write_verify_roundtrip_with_png_lzma_and_chunked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "Resource.data"
            out_dir = root / "repacked_v1"

            png_bytes = _make_minimal_png()
            raw_blob = b"RAW_DATA_BLOCK_12345678"
            lzma_small = (b"Hello MyHero resource payload! " * 80) + b"TAIL"
            big_stored = bytes(range(256)) * 300  # 76,800 B (> 65536 -> 2 chunk_meta u32s)

            _write_synthetic_pf01(
                src,
                [
                    (0x1000, 0xA001, png_bytes, False),
                    (0x2000, 0xA002, raw_blob, False),
                    (0x3000, 0xA003, lzma_small, True),
                    (0x4000, 0xA004, big_stored, False),
                ],
            )

            plan = repacker.plan_archive(src)
            plan_dict = plan.to_dict()
            self.assertFalse(plan_dict["writes_performed"])
            self.assertFalse(plan_dict["playable"])
            self.assertEqual(plan_dict["source"]["records_selected"], 4)
            self.assertEqual(plan_dict["padding"]["png_iend_crc_records"], 1)
            self.assertFalse(out_dir.exists())

            manifest = repacker.repack_archive(src, out_dir, workspace_root=root)
            self.assertTrue(manifest["experimental_repack"])
            self.assertFalse(manifest["playable"])
            self.assertFalse(manifest["playable_proven"])
            self.assertEqual(manifest["verification"]["records"], 4)
            self.assertEqual(manifest["verification"]["tail4_matched"], 4)
            self.assertEqual(manifest["padding"]["png_iend_crc_records"], 1)
            self.assertEqual(manifest["record_statistics"]["png_chain_valid"], 1)

            di_path = out_dir / repacker.DATA_INDEX_NAME
            parsed = parse_data_index(di_path.read_bytes(), strict_exact_length=True)
            self.assertEqual(parsed.document.names, ())
            self.assertFalse(parsed.document.optional_section_present)
            self.assertEqual(len(parsed.document.entries), 4)
            for entry in parsed.document.entries:
                self.assertEqual((entry.group_id, entry.flag_a, entry.flag_b), (0, 0, 0))
                self.assertEqual(len(entry.chunk_meta), expected_chunk_count(entry.c4))
                self.assertTrue(all(v == 0 for v in entry.chunk_meta))
            self.assertEqual(len(parsed.document.entries[3].chunk_meta), 2)

            verified = repacker.verify_repacked_package(
                out_dir / repacker.RESOURCE_DATA_NAME,
                di_path,
                expected_record_count=4,
            )
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["data_index_file_crc32_u32"], parsed.file_crc32)

    def test_refuses_existing_and_protected_output_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "already_exists"
            existing.mkdir()
            with self.assertRaises(repacker.OutputPathExistsError):
                repacker.validate_new_output_dir(existing, workspace_root=root)

            for forbidden in (
                root / "artifacts" / "myhero_local_client" / "sub",
                root / "MyHeroes" / "out",
            ):
                with self.assertRaises(repacker.ProtectedOutputPathError):
                    repacker.validate_new_output_dir(forbidden, workspace_root=root)

    def test_corrupt_source_archive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "Resource.data"
            _write_synthetic_pf01(src, [(0x1000, 0x2000, b"1234567890", False)])
            corrupted = bytearray(src.read_bytes())
            # Flip a byte in the footer index CRC32
            corrupted[-12] ^= 0xFF
            src.write_bytes(bytes(corrupted))
            with self.assertRaises(repacker.RepackFormatError):
                repacker.plan_archive(src)
            with self.assertRaises(repacker.RepackFormatError):
                repacker.repack_archive(src, root / "out", workspace_root=root)

    def test_cli_verify_mode_returns_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "Resource.data"
            out_dir = root / "pkg"
            _write_synthetic_pf01(src, [(0x100, 0x200, b"ABCDEFGH" * 16, True)])
            repacker.repack_archive(src, out_dir, workspace_root=root)

            rc = repacker.main(
                ["--verify", "--package-dir", str(out_dir), "--expected-records", "1"]
            )
            self.assertEqual(rc, repacker.EXIT_OK)
            manifest = json.loads((out_dir / repacker.MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(manifest["data_index"]["names"], [])


if __name__ == "__main__":
    unittest.main()
