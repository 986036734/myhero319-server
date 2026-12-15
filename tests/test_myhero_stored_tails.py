"""Tests for the stored-record 4-byte tail recovery (PNG IEND CRC, Ogg page CRC solve)."""

import hashlib
import json
import random
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools.recover_myhero_stored_tails import (
    METHOD_LOOSE,
    METHOD_OGG_PAGE,
    METHOD_PNG_IEND,
    STATUS_RECOVERED,
    STATUS_REJECTED,
    STATUS_UNRESOLVED,
    ogg_crc,
    recover_stored_tail,
    run_audit,
    solve_ogg_tail4,
)

IEND_CRC32 = 0xAE426082


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    body = chunk_type + payload
    return (
        struct.pack(">I", len(payload))
        + body
        + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    )


def _png_chunks(blob: bytes) -> list[tuple[bytes, bytes]]:
    """Return (type, data) pairs for every complete chunk in a PNG blob."""
    chunks = []
    pos = 8
    while pos + 8 <= len(blob):
        length = struct.unpack_from(">I", blob, pos)[0]
        if pos + 12 + length > len(blob):
            break
        chunks.append((blob[pos + 4 : pos + 8], blob[pos + 8 : pos + 8 + length]))
        pos += 12 + length
    return chunks


def _png_idat(blob: bytes) -> bytes:
    return b"".join(data for kind, data in _png_chunks(blob) if kind == b"IDAT")


def _make_png(width: int = 2, height: int = 2) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes([7, 8, 9]) * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw, 9))
        + _png_chunk(b"IEND", b"")
    )


def _ogg_page(
    *,
    flags: int,
    granule: int,
    serial: int,
    sequence: int,
    lacing: bytes,
    body: bytes,
) -> bytes:
    header = (
        b"OggS"
        + bytes([0, flags])
        + struct.pack("<q", granule)
        + struct.pack("<I", serial)
        + struct.pack("<I", sequence)
        + b"\x00\x00\x00\x00"
        + bytes([len(lacing)])
        + lacing
    )
    page = bytearray(header + body)
    crc = ogg_crc(bytes(page))
    page[22:26] = struct.pack("<I", crc)
    return bytes(page)


def _lacing_for(body_len: int) -> bytes:
    segments = bytes([255] * (body_len // 255))
    remainder = body_len % 255
    return segments + bytes([remainder]) if body_len else b""


def _make_ogg_stream(payloads, serial: int = 0x1234) -> bytes:
    """Build an Ogg stream: one page per payload, last page flagged EOS."""
    stream = b""
    granule = 0
    for index, payload in enumerate(payloads):
        flags = 0x04 if index == len(payloads) - 1 else 0x00
        granule += len(payload)
        stream += _ogg_page(
            flags=flags,
            granule=granule,
            serial=serial,
            sequence=index,
            lacing=_lacing_for(len(payload)),
            body=payload,
        )
    return stream


class OggCrcAlgorithmTests(unittest.TestCase):
    def test_non_reflected_ogg_crc_differs_from_zlib(self):
        sample = b"OggS" + b"\x00" * 20
        self.assertNotEqual(ogg_crc(sample), zlib.crc32(sample) & 0xFFFFFFFF)
        self.assertEqual(ogg_crc(b""), 0)

    def test_paged_stream_round_trips_through_scan(self):
        stream = _make_ogg_stream([bytes(range(60)), b"\xff" * 40])
        tail4 = stream[-4:]
        result = recover_stored_tail(stream[:-4], len(stream))
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["method"], METHOD_OGG_PAGE)
        self.assertEqual(result["tail4_hex"], tail4.hex())
        self.assertEqual(result["evidence"]["ogg"]["linear_system_rank"], 32)


class PngTailRecoveryTests(unittest.TestCase):
    def test_bare_iend_crc_is_derived_exactly(self):
        full = _make_png()
        prefix = full[:-4]
        result = recover_stored_tail(prefix, len(full))
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["method"], METHOD_PNG_IEND)
        self.assertEqual(result["tail4_hex"], "ae426082")
        self.assertEqual(struct.unpack(">I", bytes.fromhex(result["tail4_hex"]))[0], IEND_CRC32)
        self.assertEqual(result["full_size"], len(full))
        self.assertEqual(result["full_sha256"], hashlib.sha256(full).hexdigest())
        recovered = prefix + bytes.fromhex(result["tail4_hex"])
        self.assertEqual(recovered, full)
        self.assertEqual(_png_chunks(recovered), _png_chunks(full))
        self.assertGreater(len(zlib.decompress(_png_idat(recovered))), 0)
        self.assertTrue(all(check["ok"] for check in result["checks"]))

    def test_corrupt_existing_chunk_crc_is_rejected(self):
        full = bytearray(_make_png())
        full[12 + 13 + 4 + 3] ^= 0x01  # inside IDAT payload, keeps the stored CRC stale
        result = recover_stored_tail(bytes(full)[:-4], len(full))
        self.assertEqual(result["status"], STATUS_REJECTED)
        self.assertEqual(result["unresolved_reason"], "png_existing_chunk_crc_mismatch")
        self.assertIsNone(result["tail4_hex"])

    def test_gap_inside_idat_is_not_the_iend_crc(self):
        full = _make_png()
        idat_length = struct.unpack_from(">I", full, 33)[0]
        prefix = full[: 33 + 12 + idat_length - 4]  # cut 4 bytes out of IDAT data
        result = recover_stored_tail(prefix, len(prefix) + 4)
        self.assertEqual(result["status"], STATUS_UNRESOLVED)
        self.assertEqual(result["unresolved_reason"], "png_tail_gap_is_not_a_bare_iend_crc")
        self.assertIsNone(result["tail4_hex"])

    def test_complete_png_with_trailing_gap_stays_unresolved(self):
        full = _make_png()
        result = recover_stored_tail(full, len(full) + 4)
        self.assertEqual(result["status"], STATUS_UNRESOLVED)
        self.assertEqual(result["unresolved_reason"], "png_missing_bytes_are_not_the_iend_crc")
        self.assertIsNone(result["tail4_hex"])

    def test_non_four_gap_is_rejected(self):
        full = _make_png()
        for missing in (2, 3, 5, 9):
            with self.subTest(missing=missing):
                result = recover_stored_tail(full[:-missing], len(full))
                self.assertEqual(result["status"], STATUS_REJECTED)
                self.assertEqual(result["unresolved_reason"], f"tail_gap_is_{missing}_bytes_not_4")


class OggTailRecoveryTests(unittest.TestCase):
    def test_single_page_exact_recovery(self):
        body = b"\x00" * 12
        page = _ogg_page(flags=0x04, granule=12, serial=7, sequence=0, lacing=b"\x0c", body=body)
        result = recover_stored_tail(page[:-4], len(page))
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["method"], METHOD_OGG_PAGE)
        self.assertEqual(result["tail4_hex"], body[-4:].hex())
        self.assertEqual(result["evidence"]["ogg"]["complete_page_count"], 0)
        self.assertEqual(result["evidence"]["ogg"]["truncated_page"]["shortfall"], 4)

    def test_multi_page_exact_recovery_for_many_payloads(self):
        rng = random.Random(20261128)
        payloads = [
            b"\x00" * 64,
            b"\xff" * 64,
            b"\x00" * 255,
            b"\xff" * 300,
            bytes(rng.randrange(256) for _ in range(17)),
            bytes(rng.randrange(256) for _ in range(255)),
            bytes(rng.randrange(256) for _ in range(600)),
            bytes(rng.randrange(256) for _ in range(1024)),
        ]
        for index, payload in enumerate(payloads):
            with self.subTest(case=index, size=len(payload)):
                stream = _make_ogg_stream([b"\x01" * 33, payload])
                expected_tail = stream[-4:]
                result = recover_stored_tail(stream[:-4], len(stream))
                self.assertEqual(result["status"], STATUS_RECOVERED)
                self.assertEqual(result["tail4_hex"], expected_tail.hex())
                self.assertEqual(result["full_sha256"], hashlib.sha256(stream).hexdigest())
                self.assertTrue(all(check["ok"] for check in result["checks"]))

    def test_three_page_stream_recovery(self):
        stream = _make_ogg_stream([bytes(range(80)), b"\xaa" * 200, b"\x55" * 40])
        result = recover_stored_tail(stream[:-4], len(stream))
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["tail4_hex"], stream[-4:].hex())
        self.assertEqual(result["evidence"]["ogg"]["complete_page_count"], 2)

    def test_solver_zero_target_returns_zero_tail(self):
        solved = solve_ogg_tail4(0, 0)
        self.assertTrue(solved["ok"])
        self.assertEqual(solved["rank"], 32)
        self.assertEqual(solved["tail"], b"\x00\x00\x00\x00")
        self.assertEqual(ogg_crc(solved["tail"]), 0)

    def test_gap_across_two_segments_recovers(self):
        # 4 of the last 6 body bytes are gone, so the gap straddles two lacing segments.
        body = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        page = _ogg_page(flags=0x04, granule=6, serial=5, sequence=0, lacing=b"\x04\x02", body=body)
        result = recover_stored_tail(page[:-4], len(page))
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["tail4_hex"], body[-4:].hex())

    def test_prior_page_crc_mismatch_is_rejected(self):
        stream = bytearray(_make_ogg_stream([b"\x02" * 50, b"\x03" * 50]))
        stream[40] ^= 0xFF  # inside first page body, CRC no longer matches
        result = recover_stored_tail(bytes(stream)[:-4], len(stream))
        self.assertEqual(result["status"], STATUS_REJECTED)
        self.assertEqual(result["unresolved_reason"], "ogg_prior_page_crc_mismatch")

    def test_illegal_lacing_table_extension_is_rejected(self):
        header = (
            b"OggS"
            + bytes([0, 0x04])
            + struct.pack("<q", 0)
            + struct.pack("<I", 9)
            + struct.pack("<I", 0)
            + b"\x00\x00\x00\x00"
            + bytes([8])
            + b"\x02\x02"  # only 2 of 8 lacing bytes present
        )
        result = recover_stored_tail(header, len(header) + 4)
        self.assertEqual(result["status"], STATUS_REJECTED)
        self.assertEqual(result["unresolved_reason"], "ogg_last_page_header_incomplete_crc_field_missing")

    def test_unterminated_final_segment_is_rejected(self):
        page = _ogg_page(flags=0x04, granule=510, serial=3, sequence=0, lacing=b"\xff\xff", body=b"\x00" * 510)
        result = recover_stored_tail(page[:-4], len(page))
        self.assertEqual(result["status"], STATUS_REJECTED)
        self.assertEqual(result["unresolved_reason"], "ogg_final_segment_continues_past_eos_page")

    def test_missing_eos_flag_is_rejected(self):
        page = _ogg_page(flags=0x00, granule=8, serial=3, sequence=0, lacing=b"\x08", body=b"\x00" * 8)
        result = recover_stored_tail(page[:-4], len(page))
        self.assertEqual(result["status"], STATUS_REJECTED)
        self.assertEqual(result["unresolved_reason"], "ogg_last_page_missing_end_of_stream_flag")

    def test_non_four_gap_is_rejected(self):
        stream = _make_ogg_stream([b"\x04" * 40])
        for missing in (1, 3, 5, 8):
            with self.subTest(missing=missing):
                result = recover_stored_tail(stream[:-missing], len(stream))
                self.assertEqual(result["status"], STATUS_REJECTED)
                self.assertEqual(result["unresolved_reason"], f"tail_gap_is_{missing}_bytes_not_4")

    def test_complete_last_page_leaves_gap_unresolved(self):
        page = _ogg_page(flags=0x04, granule=0, serial=1, sequence=0, lacing=b"", body=b"")
        result = recover_stored_tail(page, len(page) + 4)
        self.assertEqual(result["status"], STATUS_UNRESOLVED)
        self.assertEqual(result["unresolved_reason"], "ogg_missing_bytes_are_outside_the_last_page_body")
        self.assertIsNone(result["tail4_hex"])


class UnsupportedAndGuardTests(unittest.TestCase):
    def test_unsupported_types_stay_unresolved_without_fabrication(self):
        cases = {
            "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x02\x01",
            "xml": b"<shapes ",
            "ogre_skeleton": b"\x00\x10[Serializer_v1.10]\n\x00 $",
        }
        for kind, prefix in cases.items():
            with self.subTest(kind=kind, gap=4):
                payload = prefix + b"-suffix"
                result = recover_stored_tail(payload, len(payload) + 4)
                self.assertEqual(result["status"], STATUS_UNRESOLVED)
                self.assertEqual(result["detected_type"], kind)
                self.assertEqual(result["unresolved_reason"], "no_in_page_checksum_constraint")
                self.assertIsNone(result["tail4_hex"])
                self.assertIsNone(result["full_sha256"])
                self.assertIsNone(result["full_size"])
            with self.subTest(kind=kind, gap=8):
                payload = prefix + b"-suffix"
                result = recover_stored_tail(payload, len(payload) + 8)
                self.assertEqual(result["status"], STATUS_REJECTED)
                self.assertEqual(result["unresolved_reason"], "tail_gap_is_8_bytes_not_4")

    def test_no_gap_and_short_expected_size_are_rejected(self):
        png = _make_png()
        no_gap = recover_stored_tail(png, len(png))
        self.assertEqual(no_gap["status"], STATUS_REJECTED)
        self.assertEqual(no_gap["unresolved_reason"], "no_missing_tail_bytes")
        short = recover_stored_tail(png, len(png) - 8)
        self.assertEqual(short["status"], STATUS_REJECTED)
        self.assertEqual(short["unresolved_reason"], "expected_size_smaller_than_prefix")

    def test_result_field_contract(self):
        result = recover_stored_tail(_make_png()[:-4], len(_make_png()))
        self.assertEqual(
            sorted(result),
            sorted(
                [
                    "status",
                    "method",
                    "detected_type",
                    "expected_size",
                    "prefix_size",
                    "prefix_sha256",
                    "missing_bytes",
                    "tail4_hex",
                    "full_size",
                    "full_sha256",
                    "checks",
                    "evidence",
                    "unresolved_reason",
                ]
            ),
        )
        self.assertEqual(result["missing_bytes"], 4)
        self.assertEqual(result["prefix_size"], len(_make_png()) - 4)
        self.assertEqual(result["prefix_sha256"], hashlib.sha256(_make_png()[:-4]).hexdigest())
        json.dumps(result)

    def test_loose_exact_original_recovers_and_conflicts_are_reported(self):
        body = bytes(range(64))
        original = b"OggS-not-really" + body
        result = recover_stored_tail(original[:-4], len(original), loose_candidate=original)
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["method"], METHOD_LOOSE)
        self.assertEqual(result["tail4_hex"], original[-4:].hex())

        png = _make_png()
        conflicting = png[:-4] + b"\x00\x00\x00\x00"
        conflict = recover_stored_tail(png[:-4], len(png), loose_candidate=conflicting)
        self.assertEqual(conflict["status"], STATUS_UNRESOLVED)
        self.assertEqual(conflict["unresolved_reason"], "constraint_and_loose_candidate_disagree")
        self.assertIsNone(conflict["tail4_hex"])

    def test_existing_output_directory_and_file_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "already_there"
            existing.mkdir()
            archive = Path("D:/MyHeroes/Resource.data")
            if not archive.is_file():
                self.skipTest("original archive unavailable")
            with self.assertRaises(FileExistsError):
                run_audit(archive, existing, record_id=360, loose_root=None)


class RealArchiveTests(unittest.TestCase):
    ARCHIVE = Path("D:/MyHeroes/Resource.data")

    def setUp(self):
        if not self.ARCHIVE.is_file():
            self.skipTest("original archive unavailable")

    def _prefix(self, record_id: int) -> tuple[bytes, int]:
        from tools.extract_myhero_resources import parse_archive_index

        with self.ARCHIVE.open("rb") as fh:
            info, records, _ = parse_archive_index(fh, self.ARCHIVE)
            record = records[record_id]
            self.assertEqual(record.c4_logical_stored_size, record.c3_uncompressed_size)
            fh.seek(record.c5_payload_offset)
            return fh.read(record.disk_payload_size), record.c3_uncompressed_size

    def test_real_png_record_recovers_iend_crc(self):
        prefix, expected = self._prefix(360)
        result = recover_stored_tail(prefix, expected)
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["tail4_hex"], "ae426082")
        self.assertEqual(result["full_size"], expected)
        recovered = prefix + b"\xae\x42\x60\x82"
        self.assertEqual(result["full_sha256"], hashlib.sha256(recovered).hexdigest())
        self.assertGreater(len(zlib.decompress(_png_idat(recovered))), 0)

    def test_real_ogg_record_pages_validate_and_recover(self):
        prefix, expected = self._prefix(123)
        result = recover_stored_tail(prefix, expected)
        self.assertEqual(result["status"], STATUS_RECOVERED)
        self.assertEqual(result["method"], METHOD_OGG_PAGE)
        self.assertEqual(result["evidence"]["ogg"]["linear_system_rank"], 32)
        self.assertTrue(result["evidence"]["ogg"]["complete_page_count"] >= 9)
        self.assertEqual(result["evidence"]["ogg"]["truncated_page"]["shortfall"], 4)
        self.assertEqual(
            result["full_sha256"],
            hashlib.sha256(prefix + bytes.fromhex(result["tail4_hex"])).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
