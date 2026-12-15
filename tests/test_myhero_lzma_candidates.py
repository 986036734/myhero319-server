"""Unit and integration tests for tools/recover_myhero_lzma_candidates.py."""

from __future__ import annotations

import hashlib
import json
import lzma
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from tools import extract_myhero_resources as emr
from tools import probe_myhero_lzma_tail as probe
from tools import recover_myhero_lzma_candidates as rec_api

SINA_ARCHIVE = Path(r"D:\MyHeroes\Resource.data")
LOOSE_ROOT = Path(r"D:\MyHeroes")


def _encode_no_eos_lzma1(plain: bytes, flt: dict[str, int] | None = None) -> tuple[bytes, bytes, bytes]:
    """Produce a real no-EOS LZMA1 stream (props5, disk_raw, true_tail4) matching MyHero's encoder.

    `lzma.compress(..., FORMAT_ALONE)` in Python stdlib writes unknown size (0xFF..FF) plus an EOS
    marker. To synthesize an exact no-EOS stream with `RangeDec.Code == 0` at `outPos == len(plain)`,
    we locate the exact no-EOS stream length `N` where `reenc_raw[:N]` (with 0 or -1 carry reversal)
    decodes to `plain`, then binary-search down to the exact `Code == 0` flush value `true_tail4`.
    """
    enc_flt = dict(probe.PROVEN_ENCODER_FILTER) if flt is None else dict(flt)
    alone = lzma.compress(plain, format=lzma.FORMAT_ALONE, filters=[enc_flt])
    props5 = alone[:5]
    reenc_raw = alone[13:]
    dec_flt = emr.parse_lzma1_props(props5)
    c3 = len(plain)

    # EOS overhead in LZMA1 is 4..8 bytes (typically 5-6 bytes); find the exact no-EOS length N.
    for overhead in range(4, 9):
        n_full = len(reenc_raw) - overhead
        if n_full < 5:
            continue
        prefix_cand = reenc_raw[: n_full - 4]
        t_eos = int.from_bytes(reenc_raw[n_full - 4 : n_full], "big")

        # Try no-carry (carry=0) and carry-reversal (carry=1)
        variants: list[tuple[bytes, int, int]] = [(prefix_cand, 0, t_eos)]
        # Reversing a +1 carry subtracts 1 from prefix_cand (as big-endian integer)
        p_int = int.from_bytes(prefix_cand, "big")
        if p_int > 0:
            variants.append(((p_int - 1).to_bytes(len(prefix_cand), "big"), 1, 0xFFFFFFFF))

        for disk_raw, carry, seed_hi in variants:
            if probe.decode_raw_fixed(dec_flt, disk_raw + seed_hi.to_bytes(4, "big"), c3) != plain:
                continue
            lo = max(0, seed_hi - (1 << 25))
            hi = seed_hi
            while lo > 0 and probe.decode_raw_fixed(dec_flt, disk_raw + lo.to_bytes(4, "big"), c3) == plain:
                lo = max(0, lo - (1 << 25))
            while lo < hi:
                mid = (lo + hi) // 2
                if probe.decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3) == plain:
                    hi = mid
                else:
                    lo = mid + 1
            cand_t4 = lo.to_bytes(4, "big")
            if probe.decode_alone_strict(props5, disk_raw + cand_t4, c3) == plain:
                return props5, disk_raw, cand_t4

    raise AssertionError("Failed to synthesize no-EOS LZMA1 stream for test input")


def _build_synthetic_pf01_archive(
    path: Path,
    entries: list[tuple[int, int, int, bytes, bool]],
    *,
    corrupt_crc_idx: int | None = None,
    corrupt_header_idx: int | None = None,
) -> None:
    """Build a valid (or intentionally corrupted) minimal PF01 archive for testing.

    Each entry is (c0, c1, c3_uncomp_size, disk_payload, is_compressed).
    c4 is set to len(disk_payload) + 4 (matching MyHero's stripped tail4 convention).
    """
    buf = bytearray()
    index_records: list[tuple[int, int, int, int, int, int, int]] = []

    for idx, (c0, c1, c3, disk_payload, is_comp) in enumerate(entries):
        c4 = len(disk_payload) + 4
        if is_comp:
            assert c4 < c3
        else:
            assert c4 == c3
        crc = zlib.crc32(disk_payload) & 0xFFFFFFFF
        stored_crc = (crc ^ 0x12345678) if corrupt_crc_idx == idx else crc

        marker = emr.BLOCK_MARKER if corrupt_header_idx != idx else 0xDEADBEEF
        hdr = emr.HEADER_STRUCT.pack(
            marker,
            c0 ^ emr.BLOCK_C0_XOR,
            c1 ^ emr.BLOCK_C1_XOR,
            stored_crc ^ emr.BLOCK_C2_XOR,
        )
        buf.extend(hdr)
        c5 = len(buf)
        buf.extend(disk_payload)
        index_records.append((c0, c1, stored_crc, c3, c4, c5, 0))

    index_offset = len(buf)
    idx_plain = bytearray()
    idx_plain.extend(struct.pack("<I", len(index_records)))
    for r in index_records:
        idx_plain.extend(emr.RECORD_STRUCT.pack(*r))
    idx_plain.extend(struct.pack("<I", 0))  # secondary_count = 0
    idx_plain.extend(b"\x00\x00")

    idx_props, idx_disk_raw, idx_tail4 = _encode_no_eos_lzma1(bytes(idx_plain))
    idx_comp = idx_props + idx_disk_raw + idx_tail4
    idx_crc = zlib.crc32(idx_comp) & 0xFFFFFFFF

    buf.extend(
        emr.INDEX_HDR_STRUCT.pack(
            len(idx_plain) ^ emr.INDEX_UNCOMP_XOR,
            len(idx_comp) ^ emr.INDEX_COMP_XOR,
        )
    )
    buf.extend(idx_comp)
    buf.extend(
        emr.FOOTER_STRUCT.pack(
            index_offset ^ emr.INDEX_OFFSET_XOR,
            idx_crc,
            0,
            emr.FOOTER_MAGIC,
        )
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))


class MyHeroLzmaCandidatesSyntheticTests(unittest.TestCase):
    def test_synthetic_normal_roundtrip_and_redecode(self):
        # Synthetic normal case 1: structured Lua-like text with stripped tail4
        plain1 = (
            b"function Synthetic_Test(x, y)\r\n"
            b"\tlocal sum = 0\r\n"
            b"\tfor i = 1, 40 do\r\n"
            b"\t\tsum = sum + i * x + y\r\n"
            b"\tend\r\n"
            b"\treturn sum\r\n"
            b"end\r\n"
        ) * 3
        props5, disk_raw, true_tail4 = _encode_no_eos_lzma1(plain1)
        res = rec_api.enumerate_candidates(props5, disk_raw, len(plain1))

        self.assertGreaterEqual(res["alone_valid_distinct_plains"], 1)
        self.assertGreaterEqual(res["encoder_model_match_distinct_plains"], 1)
        hit = [c for c in res["candidates"] if c["tail4_hex"] == true_tail4.hex()]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["payload"], plain1)
        self.assertEqual(hit[0]["plain_sha256"], hashlib.sha256(plain1).hexdigest())
        self.assertTrue(hit[0]["encoder_model_match"])
        # Re-decode from archive bytes + tail4_hex
        self.assertEqual(
            rec_api.redecode_candidate(props5, disk_raw, len(plain1), true_tail4.hex()),
            plain1,
        )

        # Synthetic normal case 2: binary pattern with repeated blocks and non-trivial tail
        plain2 = bytes((i * 37 + (i >> 3)) & 0xFF for i in range(1024)) + b"END_MARKER_1234567890"
        props5_2, disk_raw_2, true_tail4_2 = _encode_no_eos_lzma1(plain2)
        res2 = rec_api.enumerate_candidates(props5_2, disk_raw_2, len(plain2))
        hit2 = [c for c in res2["candidates"] if c["tail4_hex"] == true_tail4_2.hex()]
        self.assertEqual(len(hit2), 1)
        self.assertEqual(hit2[0]["payload"], plain2)
        self.assertTrue(hit2[0]["encoder_model_match"])
        self.assertTrue(
            plain2.startswith(hit2[0]["payload"][: res2["alone_common_prefix_len"]])
        )

    def test_synthetic_abnormal_inputs_and_corrupt_streams(self):
        # Abnormal case 1: invalid API arguments rejected cleanly
        valid_props = bytes.fromhex("5d00000100")
        with self.assertRaises(ValueError):
            rec_api.enumerate_candidates(b"\x5d\x00", b"\x00\x01", 10)
        with self.assertRaises(ValueError):
            rec_api.enumerate_candidates(b"\xff\x00\x00\x01\x00", b"\x00\x01", 10)
        with self.assertRaises(ValueError):
            rec_api.enumerate_candidates(valid_props, b"", 10)
        with self.assertRaises(ValueError):
            rec_api.enumerate_candidates(valid_props, b"\x00\x01", 0)
        with self.assertRaises(ValueError):
            rec_api.enumerate_candidates(valid_props, b"\x00\x01", -5)
        with self.assertRaises(TypeError):
            rec_api.enumerate_candidates(valid_props, b"\x00\x01", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            rec_api.redecode_candidate(valid_props, b"\x00\x01", 10, "zzzzzzzz")

        # Abnormal case 2: corrupt LZMA1 stream (first raw byte != 0x00) yields 0 candidates without crash
        corrupt_res = rec_api.enumerate_candidates(valid_props, b"\xff\xaa\xbb\xcc\xdd\xee", 64)
        self.assertEqual(corrupt_res["alone_valid_candidate_count"], 0)
        self.assertEqual(corrupt_res["alone_valid_distinct_plains"], 0)
        self.assertEqual(corrupt_res["encoder_model_match_distinct_plains"], 0)
        self.assertFalse(corrupt_res["alone_unique"])
        self.assertFalse(corrupt_res["encoder_model_unique"])
        self.assertEqual(corrupt_res["classification"], "unresolved_lzma_zero_candidates")
        self.assertEqual(corrupt_res["candidates"], [])

    def test_batch_no_overwrite_resume_mismatch_integrity_and_deadline(self):
        plain_lua = (b"function TestA()\r\n\treturn 42\r\nend\r\n") * 8
        plain_xml = (b'<?xml version="1.0"?><root><item id="1" name="alpha"/></root>\r\n') * 6
        stored_ogg = b"OggS" + b"\x01\x02\x03\x04" * 20

        p_lua, raw_lua, _ = _encode_no_eos_lzma1(plain_lua)
        p_xml, raw_xml, _ = _encode_no_eos_lzma1(plain_xml)

        entries = [
            (0x10000001, 0x20000001, len(plain_lua), p_lua + raw_lua, True),
            (0x20000002, 0x30000002, len(plain_xml), p_xml + raw_xml, True),
            (0x30000003, 0x40000003, len(stored_ogg) + 4, stored_ogg, False),
        ]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arc_ok = root / "src" / "Resource.data"
            _build_synthetic_pf01_archive(arc_ok, entries)
            out_dir = root / "out_batch"

            # Refuse writing into archive's own directory
            with self.assertRaises(ValueError):
                rec_api.recover_archive_batch(arc_ok, arc_ok.parent, process_all=True)

            # Normal run on all 3 records (2 LZMA + 1 stored OGG)
            summary = rec_api.recover_archive_batch(arc_ok, out_dir, process_all=True)
            self.assertEqual(summary["run_progress"]["selected_records"], 3)
            self.assertEqual(summary["run_progress"]["newly_processed_records"], 3)
            self.assertEqual(summary["selection_summary"]["lzma_records"], 2)
            self.assertEqual(summary["selection_summary"]["stored_records"], 1)
            self.assertEqual(summary["selection_summary"]["unresolved_count"], 1)

            # Verify no raw payloads written to disk and no leftover .tmp files
            rec_files = sorted((out_dir / "records").glob("*.json"))
            self.assertEqual(len(rec_files), 3)
            self.assertEqual(list((out_dir / "records").glob("*.tmp*")), [])
            for rf in rec_files:
                doc = json.loads(rf.read_text(encoding="utf-8"))
                for c in doc["candidates"]:
                    self.assertNotIn("payload", c)

            # Refuse overwrite without --resume
            with self.assertRaises(FileExistsError):
                rec_api.recover_archive_batch(arc_ok, out_dir, process_all=True, resume=False)

            # Explicit --resume succeeds and reuses all 3 records
            summary_resumed = rec_api.recover_archive_batch(
                arc_ok, out_dir, process_all=True, resume=True
            )
            self.assertEqual(summary_resumed["run_progress"]["resumed_records"], 3)
            self.assertEqual(summary_resumed["run_progress"]["newly_processed_records"], 0)

            # Tamper with an existing record's input_disk_payload_sha256 -> --resume MUST reject
            first_rec = rec_files[0]
            tampered = json.loads(first_rec.read_text(encoding="utf-8"))
            tampered["input_disk_payload_sha256"] = "0" * 64
            first_rec.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(rec_api.ResumeMismatchError):
                rec_api.recover_archive_batch(arc_ok, out_dir, process_all=True, resume=True)

            # Soft deadline test: tiny deadline stops cleanly after partial progress,
            # then --resume finishes remaining records without re-running completed ones.
            out_deadline = root / "out_deadline"
            s_part = rec_api.recover_archive_batch(
                arc_ok, out_deadline, process_all=True, max_seconds=1e-9
            )
            self.assertTrue(s_part["run_progress"]["stopped_due_to_deadline"])
            self.assertEqual(s_part["run_progress"]["completed_in_selection"], 0)
            self.assertEqual(s_part["run_progress"]["remaining_unprocessed_records"], 3)

            # Now process 1 record via CLI main() and resume the remaining 2 via CLI main()
            out_cli = root / "out_cli"
            rc1 = rec_api.main(
                ["--archive", str(arc_ok), "--output-dir", str(out_cli), "--records", "0"]
            )
            self.assertEqual(rc1, 0)
            rc_dup = rec_api.main(
                ["--archive", str(arc_ok), "--output-dir", str(out_cli), "--records", "0"]
            )
            self.assertEqual(rc_dup, 2)  # refuses overwrite without --resume
            rc2 = rec_api.main(
                [
                    "--archive",
                    str(arc_ok),
                    "--output-dir",
                    str(out_cli),
                    "--all",
                    "--resume",
                    "--max-seconds",
                    "60",
                ]
            )
            self.assertEqual(rc2, 0)
            cli_summary = json.loads((out_cli / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(cli_summary["run_progress"]["resumed_records"], 1)
            self.assertEqual(cli_summary["run_progress"]["newly_processed_records"], 2)
            self.assertFalse(cli_summary["run_progress"]["stopped_due_to_deadline"])

            # Integrity check failure BEFORE scanning: corrupt CRC32 and corrupt block header
            arc_bad_crc = root / "src_bad_crc" / "Resource.data"
            _build_synthetic_pf01_archive(arc_bad_crc, entries, corrupt_crc_idx=0)
            with self.assertRaises(rec_api.ArchiveIntegrityError):
                rec_api.recover_archive_batch(
                    arc_bad_crc, root / "out_bad_crc", record_ids={0}
                )

            arc_bad_hdr = root / "src_bad_hdr" / "Resource.data"
            _build_synthetic_pf01_archive(arc_bad_hdr, entries, corrupt_header_idx=1)
            with self.assertRaises(rec_api.ArchiveIntegrityError):
                rec_api.recover_archive_batch(
                    arc_bad_hdr, root / "out_bad_hdr", record_ids={1}
                )


class MyHeroLzmaCandidatesRealArchiveTests(unittest.TestCase):
    @unittest.skipUnless(SINA_ARCHIVE.is_file(), "D:\\MyHeroes\\Resource.data unavailable")
    def test_complete_index_artificially_stripped_hits_true_tail4(self):
        with SINA_ARCHIVE.open("rb") as fh:
            info, _, _ = emr.parse_archive_index(fh, SINA_ARCHIVE)
            fh.seek(info.index_offset + 8)
            idx_comp = fh.read(info.index_compressed_size)

        props5 = idx_comp[:5]
        orig_raw = idx_comp[5:]
        true_tail4 = orig_raw[-4:]
        disk_raw_sim = orig_raw[:-4]
        true_plain = emr.decompress_lzma1_alone_known_size(idx_comp, info.index_uncompressed_size)

        res = rec_api.enumerate_candidates(props5, disk_raw_sim, info.index_uncompressed_size)
        self.assertEqual(res["alone_valid_distinct_plains"], 1)
        self.assertEqual(res["encoder_model_match_distinct_plains"], 1)
        self.assertTrue(res["alone_unique"])
        self.assertTrue(res["encoder_model_unique"])
        self.assertEqual(res["candidates"][0]["tail4_hex"], true_tail4.hex())
        self.assertEqual(res["candidates"][0]["payload"], true_plain)
        self.assertTrue(res["candidates"][0]["encoder_model_match"])

    @unittest.skipUnless(
        SINA_ARCHIVE.is_file()
        and (LOOSE_ROOT / r"resource\Cursor\Normal.ani").is_file()
        and (LOOSE_ROOT / r"resource\Cursor\Enemy.ani").is_file()
        and (LOOSE_ROOT / r"resource\Cursor\trade.ani").is_file(),
        "Real archive or local loose cursor assets unavailable",
    )
    def test_local_loose_assets_ground_truth_hit(self):
        # Verify 3 local loose assets (Normal.ani unique, Enemy.ani 2-way, trade.ani 21 alone / 10 encoder)
        targets = [
            ("Normal.ani", LOOSE_ROOT / r"resource\Cursor\Normal.ani"),
            ("Enemy.ani", LOOSE_ROOT / r"resource\Cursor\Enemy.ani"),
            ("trade.ani", LOOSE_ROOT / r"resource\Cursor\trade.ani"),
        ]
        with SINA_ARCHIVE.open("rb") as fh:
            info, recs, _ = emr.parse_archive_index(fh, SINA_ARCHIVE)
            by_key = {(r.c0_key_hi, r.c1_key_lo): r for r in recs}

            for basename, fpath in targets:
                with self.subTest(asset=basename):
                    true_plain = fpath.read_bytes()
                    rec = by_key[probe.dual_crc32_key(basename)]
                    insp, _, disk_payload = emr.read_and_inspect_record(
                        fh, rec, info.index_offset, decode_payload=True
                    )
                    self.assertTrue(insp.crc32_ok and insp.block_header_ok)

                    res = rec_api.enumerate_candidates(
                        disk_payload[:5], disk_payload[5:], rec.c3_uncompressed_size
                    )
                    true_sha = hashlib.sha256(true_plain).hexdigest()
                    hits = [c for c in res["candidates"] if c["plain_sha256"] == true_sha]
                    self.assertGreaterEqual(len(hits), 1)
                    self.assertEqual(hits[0]["payload"], true_plain)
                    self.assertTrue(hits[0]["encoder_model_match"])
                    # Verify redecode_candidate reconstructs exact ground truth
                    self.assertEqual(
                        rec_api.redecode_candidate(
                            disk_payload[:5],
                            disk_payload[5:],
                            rec.c3_uncompressed_size,
                            hits[0]["tail4_hex"],
                        ),
                        true_plain,
                    )

    @unittest.skipUnless(SINA_ARCHIVE.is_file(), "D:\\MyHeroes\\Resource.data unavailable")
    def test_createrole_fastchat_and_relive_preserve_all_alone_candidates(self):
        with SINA_ARCHIVE.open("rb") as fh:
            info, recs, _ = emr.parse_archive_index(fh, SINA_ARCHIVE)
            by_key = {(r.c0_key_hi, r.c1_key_lo): r for r in recs}

            # CreateRole.lua: 2 candidates retained (569e1e00 ends 'end', ffc42600 ends 'ene')
            cr_rec = by_key[probe.dual_crc32_key("CreateRole.lua")]
            _, _, cr_disk = emr.read_and_inspect_record(
                fh, cr_rec, info.index_offset, decode_payload=False
            )
            cr_res = rec_api.enumerate_candidates(
                cr_disk[:5], cr_disk[5:], cr_rec.c3_uncompressed_size
            )
            self.assertEqual(cr_res["alone_valid_distinct_plains"], 2)
            self.assertEqual(cr_res["encoder_model_match_distinct_plains"], 2)
            self.assertFalse(cr_res["alone_unique"])
            self.assertFalse(cr_res["encoder_model_unique"])
            by_t4 = {c["tail4_hex"]: c for c in cr_res["candidates"]}
            self.assertIn("569e1e00", by_t4)
            self.assertIn("ffc42600", by_t4)
            self.assertTrue(by_t4["569e1e00"]["payload"].endswith(b"end"))
            self.assertTrue(by_t4["ffc42600"]["payload"].endswith(b"ene"))
            self.assertTrue(by_t4["569e1e00"]["encoder_model_match"])
            self.assertTrue(by_t4["ffc42600"]["encoder_model_match"])

            # FastChat.lua: alone_valid=14, encoder_model_match=1 — all 14 MUST be retained!
            fc_rec = by_key[probe.dual_crc32_key("FastChat.lua")]
            _, _, fc_disk = emr.read_and_inspect_record(
                fh, fc_rec, info.index_offset, decode_payload=False
            )
            fc_res = rec_api.enumerate_candidates(
                fc_disk[:5], fc_disk[5:], fc_rec.c3_uncompressed_size
            )
            self.assertEqual(fc_res["alone_valid_distinct_plains"], 14)
            self.assertEqual(len(fc_res["candidates"]), 14)
            self.assertEqual(fc_res["encoder_model_match_distinct_plains"], 1)
            self.assertFalse(fc_res["alone_unique"])
            self.assertTrue(fc_res["encoder_model_unique"])
            self.assertEqual(fc_res["classification"], "alone_multi_encoder_unique")
            matched = [c for c in fc_res["candidates"] if c["encoder_model_match"]]
            unmatched = [c for c in fc_res["candidates"] if not c["encoder_model_match"]]
            self.assertEqual(len(matched), 1)
            self.assertEqual(len(unmatched), 13)
            self.assertEqual(matched[0]["tail4_hex"], "f6a88d88")

            # Relive.lua: alone_valid=2, encoder_model_match=1 — both retained!
            rl_rec = by_key[probe.dual_crc32_key("Relive.lua")]
            _, _, rl_disk = emr.read_and_inspect_record(
                fh, rl_rec, info.index_offset, decode_payload=False
            )
            rl_res = rec_api.enumerate_candidates(
                rl_disk[:5], rl_disk[5:], rl_rec.c3_uncompressed_size
            )
            self.assertEqual(rl_res["alone_valid_distinct_plains"], 2)
            self.assertEqual(rl_res["encoder_model_match_distinct_plains"], 1)
            self.assertFalse(rl_res["alone_unique"])
            self.assertTrue(rl_res["encoder_model_unique"])
            self.assertEqual(rl_res["classification"], "alone_multi_encoder_unique")


if __name__ == "__main__":
    unittest.main()
