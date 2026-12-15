"""Regression for the observed SkillBase TBLX rapidxml 'expected >' failure."""
import struct
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools.extract_myhero_resources import parse_archive_index, read_and_inspect_record
from tools.repack_myhero_resources import repair_tblx_tail


class TblxTailRepairTests(unittest.TestCase):
    def test_preserves_binary_rows_strings_and_completes_only_closing_suffix(self):
        data = b"\x00\xff\x01\x02"
        strings = b"row\x00"
        schema = b'<?xml version="1.0" encoding="utf-16"?><output code="SkillBase"><field code="attackType" /></output>'
        full = b"tblx" + struct.pack("<5I", 1, 65001, len(data), len(strings), len(schema)) + data + strings + schema
        for missing in (4, 7, 8):
            with self.subTest(missing=missing):
                prefix = full[:-missing]
                self.assertEqual(repair_tblx_tail(prefix, len(full)), full)
                self.assertTrue(full.startswith(prefix))

    def test_refuses_invalid_lengths_codes_schema_and_non_overlapping_suffix(self):
        schema = b'<output><field code="attackType" /></output>'
        header = b"tblx" + struct.pack("<5I", 1, 65001, 0, 0, len(schema))
        full = header + schema
        self.assertIsNone(repair_tblx_tail(full[:-7], len(full) + 1))
        self.assertIsNone(repair_tblx_tail(full[:-9], len(full)))
        self.assertIsNone(repair_tblx_tail(full[:-7] + b"?", len(full)))
        self.assertIsNone(repair_tblx_tail(full[:8] + struct.pack("<I", 1200) + full[12:-7], len(full)))
        broken = header + schema.replace(b"field", b"fi<ld")
        self.assertIsNone(repair_tblx_tail(broken[:-7], len(broken)))

    def test_real_skillbase_schema_matches_runtime_failure(self):
        source = Path(__file__).resolve().parents[1] / "artifacts/myhero_official_sina_extracted/app/Resource.data"
        if not source.is_file():
            self.skipTest("Sina source archive is unavailable")
        with source.open("rb") as fh:
            info, records, _ = parse_archive_index(fh, source)
            rec = records[1697]
            self.assertEqual((rec.c0_key_hi, rec.c1_key_lo), (0x45165D98, 0x8FBD1867))
            _, prefix, _ = read_and_inspect_record(fh, rec, info.index_offset)
        self.assertIsNotNone(prefix)
        self.assertTrue(prefix.endswith(b'type="uint8" /></'))
        fixed = repair_tblx_tail(prefix, rec.c3_uncompressed_size)
        self.assertEqual(fixed, prefix + b"output>")
        _, _, data_len, strings_len, schema_len = struct.unpack_from("<5I", fixed, 4)
        schema = fixed[24 + data_len + strings_len:]
        self.assertEqual(len(schema), schema_len)
        root = ET.fromstring(schema.decode("utf-8"))
        self.assertEqual(root.attrib["code"], "SkillBase")
        self.assertEqual(root[-1].attrib["code"], "attackType")


if __name__ == "__main__":
    unittest.main()
