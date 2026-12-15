"""Offline audit tests. All synthetic payloads stay in memory."""

from __future__ import annotations

import hashlib
import io
import struct
import unittest
import zlib
from dataclasses import replace
from pathlib import Path

from tools import audit_myhero_data_index_runtime as audit
from tools import build_myhero_data_index as index_format


class RuntimeAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sina = audit.ROOT / audit.APP_DIRS["sina"] / "EngineCore.dll"
        cls.installed = Path(r"D:\MyHeroes\EngineCore.dll")
        cls.baseline = audit.audit(audit.ROOT, cls.sina)

    def test_reference_dll_versions_and_hashes(self):
        for name, expected, size in (
            ("sina", "90a79ae9c5ea9755aee2cdf766ea77cc01f5a18c4c140b26456a2536f8965984", 10755208),
            ("legacy", "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00", 10770568),
        ):
            with self.subTest(name=name):
                row = self.baseline["dlls"][name]
                self.assertEqual((row["version"], row["sha256"], row["size"]), (name, expected, size))

    @unittest.skipUnless(Path(r"D:\MyHeroes\EngineCore.dll").is_file(), "Installed DLL is unavailable")
    def test_installed_dll_is_the_sina_build(self):
        self.assertEqual(audit.inspect_dll(self.installed), self.baseline["dlls"]["sina"])

    def test_unrecognized_hash_cannot_claim_version_specific_evidence(self):
        path = Path(__file__)
        result = audit.inspect_dll(path)
        self.assertEqual(result["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertIsNone(result["version"])
        self.assertEqual(result["evidence"], {})

    def test_key_va_and_disk_offsets(self):
        cases = (
            ("sina", 0x10001B7D, 0x10010720, 70),
            ("legacy", 0x10001B6D, 0x10010610, 42),
        )
        for version, call_va, parser_va, count in cases:
            with self.subTest(version=version):
                binary = self.baseline["dlls"][version]
                self.assertEqual(binary["image_base"], "0x10000000")
                evidence = binary["evidence"]
                self.assertEqual(len(evidence), count)
                self.assertTrue(all(site["matches"] for site in evidence.values()))
                site = evidence["parse_call"]
                self.assertEqual(int(site["va"], 16), call_va)
                raw_call = bytes.fromhex(site["bytes"])
                self.assertEqual(raw_call[0], 0xE8)
                self.assertEqual(call_va + 5 + struct.unpack_from("<i", raw_call, 1)[0], parser_va)
                path = audit.ROOT / audit.APP_DIRS[version] / "EngineCore.dll"
                with path.open("rb") as binary_file:
                    binary_file.seek(site["file_offset"])
                    self.assertEqual(binary_file.read(len(raw_call)), raw_call)
                self.assertEqual(evidence["raw_read_tail4"]["bytes"], "8b511c")
                self.assertEqual(evidence["subpackage_group"]["bytes"], "0fb77b38")
                self.assertEqual(evidence["subpackage_flag_b"]["bytes"], "807b3b28")
                self.assertEqual(evidence["check_optional_map"]["bytes"], "8db700010000")

    def test_entry_and_manager_offsets(self):
        self.assertEqual(self.baseline["entry_offsets"], {
            "entry_size": 60, "tail4": 28, "chunk_vector": 32, "chunk_vector_end": 56,
            "group_id": 56, "flag_a": 58, "flag_b": 59,
        })
        self.assertEqual(self.baseline["manager_offsets"], {
            "entries": 0xA0, "names": 0xE8, "optional_map": 0x100,
        })

    def test_decisive_branch_targets(self):
        evidence = self.baseline["dlls"]["sina"]["evidence"]
        for label, target in {
            "parse_call": "0x10010720",
            "parse_empty_names_jump": "0x10010bef",
            "parse_no_optional_map_jump": "0x10010dab",
            "valid_archive_fast_path": "0x100022ce",
            "merge_hit_branch": "0x1000278d",
            "merge_equal_branch": "0x10002ad7",
            "prefetch_map_miss_branch": "0x10002e2e",
            "check_map_miss_branch": "0x100043dd",
            "subpackage_group_bounds": "0x1000d412",
            "download_commit_write_call": "0x10010410",
        }.items():
            with self.subTest(label=label):
                self.assertEqual(evidence[label]["relative_target"], target)
        self.assertNotIn("relative_target", evidence["resource_init_vtable_slot"])

    def test_excluded_paths_are_rejected_without_opening(self):
        for name in ("myhero_experimental_repack_6426_v99", "repack_myhero_resources.py",
                     "test_myhero_resource_repacker.py"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "excluded"):
                audit.checked_path(audit.ROOT / name)

    def test_pe_parser_rejects_truncation_and_non_file_backed_ranges(self):
        for data in (b"", b"MZ" + bytes(62), b"MZ" + bytes(58) + struct.pack("<I", 0xffffffff)):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                audit.pe32_layout(data)
        sections = ((0x1000, 0x20, 0x200),)
        self.assertEqual(audit.pe_file_offset(0x1000101f, 1, 0x10000000, sections), 0x21f)
        for va, size in ((0x1000101f, 2), (0x10000fff, 1), (0x10001000, -1)):
            with self.assertRaises(ValueError):
                audit.pe_file_offset(va, size, 0x10000000, sections)

    def test_report_archive_statistics(self):
        cases = (
            ("sina", (111911383, 111782415, 6426, 6169, 280, 1169, 236025), (3852, 1699380, 997660)),
            ("legacy", (109313050, 109194123, 5787, 5528, 279, 1173, 213037), (3475, 1702178, 1004163)),
        )
        for version, values, texture in cases:
            with self.subTest(version=version):
                row = self.baseline["archives"][version]
                fields = (
                    "bytes", "index_offset", "entries", "compressed", "chunked_entries",
                    "chunk_words", "empty_tables_payload_bytes",
                )
                self.assertEqual(tuple(row[field] for field in fields), values)
                self.assertTrue(row["index_crc32_ok"])
                self.assertTrue(row["strict_c0_order"])
                self.assertTrue(row["contiguous_blocks"])
                self.assertEqual(row["short_stored_entries"], 0)
                self.assertEqual(row["max_chunk_words"], 41)
                self.assertEqual(row["startup_texture"]["key"], ["9b8cec0c", "77c3d9ac"])
                self.assertEqual(
                    tuple(row["startup_texture"][field] for field in ("record_id", "c3", "c4")),
                    texture,
                )

    def test_check_block_crc_and_full_compressed_stream(self):
        decoded = b"AllSmallTextures" * 4096
        stored = index_format.compress_lzma1_raw(decoded)
        prefix, tail4 = stored[:-4], int.from_bytes(stored[-4:], "little")
        row = index_format.ResourceIndexRecord(
            0, 17, 23, zlib.crc32(prefix), len(decoded), len(stored), 16, 0
        )
        header = struct.pack("<4I", 0x71757965, 17 ^ 0x71757965, 23 ^ 0x31303240, row.c2 ^ 0x746F6D2E)
        audit.check_block(io.BytesIO(header + prefix), row, tail4)
        with self.assertRaisesRegex(ValueError, "stored prefix length or CRC32 mismatch"):
            audit.check_block(io.BytesIO(header + prefix[:-1]), row, tail4)
        with self.assertRaisesRegex(index_format.DataIndexError, "decoded size mismatch"):
            audit.check_block(io.BytesIO(header + prefix), replace(row, c3=row.c3 + 1), tail4)

    def test_pair_comparison_covers_fields_not_used_by_merge(self):
        row = index_format.ResourceIndexRecord(0, 1, 2, 3, 16, 16, 16, 7)
        entry = index_format.DataIndexEntry(*audit.record_fields(row), tail4=0)
        self.assertTrue(audit.records_equal([row], [entry]))
        self.assertFalse(audit.records_equal([row], []))
        self.assertFalse(audit.records_equal([row], [replace(entry, c5=20)]))
        self.assertFalse(audit.records_equal([row], [replace(entry, c6=8)]))

    def test_raw_tail_is_not_authenticated_by_prefix_crc(self):
        # This limitation must remain explicit in candidate acceptance guidance.
        prefix = b"raw-prefix"
        row = index_format.ResourceIndexRecord(0, 1, 2, zlib.crc32(prefix), len(prefix) + 4,
                                                len(prefix) + 4, 16, 0)
        header = struct.pack("<4I", 0x71757965, 1 ^ 0x71757965, 2 ^ 0x31303240,
                             row.c2 ^ 0x746f6d2e)
        for tail in (0, 0xffffffff):
            audit.check_block(io.BytesIO(header + prefix), row, tail)

    def test_chunk_count_is_derived_from_size(self):
        self.assertEqual(index_format.expected_chunk_count(0x10000), 0)
        self.assertEqual(index_format.expected_chunk_count(0x10001), 2)
        self.assertEqual(index_format.expected_chunk_count(0x30000), 3)


if __name__ == "__main__":
    unittest.main()
