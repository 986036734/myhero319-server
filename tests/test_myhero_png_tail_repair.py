"""Regression for FreeImage's corrupted-PNG failure after TBLX startup repair."""
import io
import unittest
from pathlib import Path

from tools.extract_myhero_resources import parse_archive_index, read_and_inspect_record
from tools.repack_myhero_resources import repair_png_iend_tail, png_chunk_chain_valid
from tests.test_myhero_resource_repacker import _make_minimal_png


class PngTailRepairTests(unittest.TestCase):
    def test_all_partial_iend_suffixes_preserve_every_known_byte(self):
        full = _make_minimal_png()
        for missing in range(1, 12):
            with self.subTest(missing=missing):
                self.assertEqual(repair_png_iend_tail(full[:-missing], len(full)), full)

    def test_rejects_wrong_crc_or_missing_image_data(self):
        full = _make_minimal_png()
        corrupt = bytearray(full)
        corrupt[20] ^= 1
        self.assertIsNone(repair_png_iend_tail(bytes(corrupt[:-4]), len(full)))
        self.assertIsNone(repair_png_iend_tail(full[:-13], len(full)))
        self.assertIsNone(repair_png_iend_tail(full[:-4]+b'?', len(full)))

    def test_real_lzma_png_with_five_missing_bytes_decodes_pixels(self):
        source = Path(__file__).resolve().parents[1] / 'artifacts/myhero_official_sina_extracted/app/Resource.data'
        if not source.is_file():
            self.skipTest('Sina source archive unavailable')
        with source.open('rb') as fh:
            info, records, _ = parse_archive_index(fh, source)
            rec = records[4181]
            _, prefix, _ = read_and_inspect_record(fh, rec, info.index_offset)
        self.assertTrue(prefix.endswith(b'\0\0\0\0IEN'))
        fixed = repair_png_iend_tail(prefix, rec.c3_uncompressed_size)
        self.assertEqual(fixed, prefix + b'D\xae\x42\x60\x82')
        self.assertTrue(png_chunk_chain_valid(fixed))
        try:
            from PIL import Image
        except ImportError:
            return  # Pillow is an additional decoder check, not a repacker dependency.
        image = Image.open(io.BytesIO(fixed))
        image.load()
        self.assertGreater(image.width * image.height, 0)


if __name__ == '__main__':
    unittest.main()
