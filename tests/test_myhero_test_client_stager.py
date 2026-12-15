"""Synthetic unit tests for tools/stage_myhero_test_client.py.

Strictly isolated and pure-Python:
  - Uses ONLY temporary directories and minimal synthetic PF01/Data.index/PE fixtures.
  - Does NOT depend on D:\\MyHeroes or any unfinished DeepSeek outputs.
  - Never executes or loads any PE, never touches the network, and never writes to
    any protected client directory.
"""

from __future__ import annotations

import ast
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tools.build_myhero_data_index import (
    DataIndexDocument,
    DataIndexEntry,
    ResourceIndexRecord,
    compute_file_crc32,
    encode_data_index,
    expected_chunk_count,
)
from tools.stage_myhero_test_client import (
    LOCAL_DISABLED_URL,
    PathSafetyError,
    hash_file_streaming,
    main,
    run_stage_or_dry_run,
    validate_staging_paths,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
STAGER_SOURCE_PATH = WORKSPACE_ROOT / "tools" / "stage_myhero_test_client.py"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _make_minimal_pe_bytes(*, signed_table: bool = False, extra_trailer: bytes = b"") -> bytes:
    """Create a minimal synthetic PE32 byte sequence (data only; never executed)."""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)  # e_lfanew = 0x40

    pe_sig = b"PE\x00\x00"
    # COFF header (20 bytes): Machine=0x14c, NumberOfSections=0, ..., SizeOfOptionalHeader=224
    coff = struct.pack("<HHIIIHH", 0x014C, 0, 0, 0, 0, 224, 0x0102)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x010B)  # PE32 magic
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    cert_blob = b"\x08\x00\x00\x00\x00\x02\x02\x00" if signed_table else b""
    prefix_len = len(dos) + len(pe_sig) + len(coff) + len(opt) + len(extra_trailer)
    if signed_table:
        struct.pack_into("<2I", opt, 128, prefix_len, len(cert_blob))

    return bytes(dos) + pe_sig + coff + bytes(opt) + extra_trailer + cert_blob


def _make_synthetic_pf01_and_data_index(
    out_resource: Path,
    out_data_index: Path,
    *,
    specs: list[tuple[int, int, int, int]] | None = None,
    compress_index_container: bool = True,
) -> list[ResourceIndexRecord]:
    """Create a tiny self-consistent synthetic PF01 Resource.data + Data.index.txt pair.

    specs: list of (c0, c1, c3_uncomp_size, c4_logical_stored_size)
    """
    if specs is None:
        specs = [
            (0x00001000, 0xAABB0001, 64, 64),
            (0x00002000, 0xAABB0002, 128, 80),
            (0x00003000, 0xAABB0003, 70000, 66000),  # > 65536 triggers 2 chunk_meta u32s
        ]

    payload_parts: list[bytes] = []
    final_records: list[ResourceIndexRecord] = []
    offset = 0
    for idx, (c0, c1, c3, c4) in enumerate(specs):
        disk_len = c4 - 4
        # Deterministic non-empty payload
        body = (bytes([idx % 251]) * min(disk_len, 16)) + (b"\x00" * max(0, disk_len - 16))
        crc = compute_file_crc32(body)
        hdr = struct.pack(
            "<4I",
            0x71757965,
            c0 ^ 0x71757965,
            c1 ^ 0x31303240,
            crc ^ 0x746F6D2E,
        )
        payload_offset = offset + 16
        payload_parts.append(hdr + body)
        offset += 16 + disk_len
        final_records.append(ResourceIndexRecord(idx, c0, c1, crc, c3, c4, payload_offset, 0))

    index_raw = (
        struct.pack("<I", len(final_records))
        + b"".join(
            struct.pack("<7I", r.c0, r.c1, r.c2, r.c3, r.c4, r.c5, r.c6)
            for r in final_records
        )
        + struct.pack("<I", 0)
        + b"\x00\x00"
    )
    index_offset = offset
    idx_hdr = struct.pack("<2I", len(index_raw) ^ 0x2685, len(index_raw) ^ 0x2382)
    idx_crc = compute_file_crc32(index_raw)
    footer = struct.pack("<4I", index_offset ^ 0x0D3D, idx_crc, 0, 0x46503031)
    out_resource.write_bytes(b"".join(payload_parts) + idx_hdr + index_raw + footer)

    entries = tuple(
        DataIndexEntry(
            c0=r.c0,
            c1=r.c1,
            c2=r.c2,
            c3=r.c3,
            c4=r.c4,
            c5=r.c5,
            c6=r.c6,
            tail4=0x11223344 + r.record_id,
            chunk_meta=tuple(range(1, expected_chunk_count(r.c4) + 1)),
            group_id=0,
            flag_a=1,
            flag_b=2,
        )
        for r in final_records
    )
    doc = DataIndexDocument(
        header_unknown_u32=1,
        payload_reserved_u32=0,
        entries=entries,
        names=("synthetic_pack",),
        optional_section_present=False,
        optional_map=(),
    )
    blob, _info = encode_data_index(doc, compress=compress_index_container)
    out_data_index.write_bytes(blob)
    return final_records


def _make_synthetic_base_client(base_dir: Path) -> None:
    """Create a minimal synthetic baseline client mirroring D:\\MyHeroes layout."""
    base_dir.mkdir(parents=True, exist_ok=True)
    (base_dir / "resource" / "Cursor").mkdir(parents=True, exist_ok=True)

    # Unsigned MyHeroes.exe with historical public URL embedded in PE data (must NOT be modified)
    pe_unsigned = _make_minimal_pe_bytes(
        signed_table=False,
        extra_trailer=b"HISTORICAL_PE_STRING=http://www.fat33.com/\x00http://res.ddt.cy2009.com/\x00",
    )
    (base_dir / "MyHeroes.exe").write_bytes(pe_unsigned)
    (base_dir / "MyHeroes.exe.bin").write_bytes(pe_unsigned)

    # Signed-table EngineCore.dll with historical URL string (must NOT be modified)
    pe_signed = _make_minimal_pe_bytes(
        signed_table=True,
        extra_trailer=b"ENGINE_URL=http://game.cy2009.com/\x00",
    )
    (base_dir / "EngineCore.dll").write_bytes(pe_signed)

    # Baseline core.ini with legacy public IP & URL
    (base_dir / "core.ini").write_bytes(
        (
            "[dump]\r\n"
            "ip = 115.238.129.105\r\n"
            "url = /upload.php\r\n"
            "[launch]\r\n"
            "exename = MyHeroes.exe\r\n"
            "[downloadserver]\r\n"
            "url = http://res.ddt.cy2009.com/s9/ClientRes/cp5/\r\n"
        ).encode("utf-8")
    )

    # Baseline config.ini encoded in GB18030 (matching D:\MyHeroes\config.ini)
    config_text = (
        "[network]\r\n"
        "zoneindex = -1\r\n"
        "; 中文注释必须原样保留\r\n"
        "[player]\r\n"
        "title = 疯狂勇士测试\r\n"
        "[launch]\r\n"
        "url = http://res.ddt.cy2009.com/s9/ClientRes/logonweb/index.html\r\n"
        "web_left = 251\r\n"
        "website = http://www.fat33.com/\r\n"
        "charge = http://www.fat33.com/\r\n"
        "bbs = http://bbs.fat33.com/\r\n"
        "gm = http://www.fat33.com/\r\n"
        "register = http://www.fat33.com/zhc/\r\n"
        "ad_swf = http://res.ddt.cy2009.com/s9/ClientRes/logonweb/ad.swf\r\n"
        "forgot = http://www.fat33.com/\r\n"
        "ad_time = 5000\r\n"
        "debug = 0\r\n"
    )
    (base_dir / "config.ini").write_bytes(config_text.encode("gb18030"))

    (base_dir / "GameWave.url").write_bytes(
        b"[InternetShortcut]\r\nURL=http://www.fat33.com\r\n"
    )
    (base_dir / "resources.cfg").write_bytes(
        "[Bootstrap]\r\ndat=./resource/core.dat\r\n[General]\r\nFileSystem=./resource/特效\r\n".encode(
            "gb18030"
        )
    )
    (base_dir / "version.ini").write_bytes(
        b"[Version]\r\nmainversion = 65\r\nsubversion = 0\r\n"
    )
    (base_dir / "resource" / "core.dat").write_bytes(b"\xa1\xba\xf2\xf5SYNTHETIC_CORE_DAT")
    (base_dir / "resource" / "Cursor" / "Normal.ani").write_bytes(b"RIFF\x10\x00\x00\x00ACONTEST")

    # Baseline Resource.data (different from candidate to verify replacement happens only in output_dir)
    _dummy_idx = base_dir / "_tmp_unused.idx"
    _make_synthetic_pf01_and_data_index(
        base_dir / "Resource.data",
        _dummy_idx,
        specs=[(0x00000100, 0x00000200, 32, 32)],
    )
    _dummy_idx.unlink()


class TestMyHeroTestClientStager(unittest.TestCase):
    def test_dry_run_default_is_strictly_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_dir = root / "candidates"
            out_dir = root / "isolated_out_v1"
            cand_dir.mkdir()
            _make_synthetic_base_client(base_dir)
            _make_synthetic_pf01_and_data_index(
                cand_dir / "Resource.data", cand_dir / "Data.index.txt"
            )

            before_core = (base_dir / "core.ini").read_bytes()
            before_cfg = (base_dir / "config.ini").read_bytes()

            # Omit --stage (defaults to --dry-run)
            rc, stdout, stderr = _run_cli(
                [
                    "--base-dir",
                    str(base_dir),
                    "--candidate-dir",
                    str(cand_dir),
                    "--output-dir",
                    str(out_dir),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertFalse(out_dir.exists(), "dry-run must NOT create output_dir")
            self.assertEqual((base_dir / "core.ini").read_bytes(), before_core)
            self.assertEqual((base_dir / "config.ini").read_bytes(), before_cfg)

            report = json.loads(stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["mode"], "dry_run")
            self.assertIs(report["static_stage_ok"], False)
            self.assertIs(report["playable_claim"], False)
            self.assertIn("静态装配通过 != 可以进入游戏", report["playability_notice"])
            self.assertTrue(report["checks"]["base_client_files"]["myheroes_exe_unsigned_copy"])
            self.assertTrue(report["checks"]["candidate_cross_check"]["c0_to_c6_exact_match"])
            self.assertTrue(report["checks"]["residual_public_network_scan"]["ok"])
            self.assertGreaterEqual(len(report["sanitizations"]), 11)
            self.assertTrue(all(s["applied"] is False for s in report["sanitizations"]))

    def test_stage_success_sanitization_hashes_ads_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_dir = root / "candidates"
            out_dir = root / "myhero_isolated_test_client_v1"
            cand_dir.mkdir()
            _make_synthetic_base_client(base_dir)
            _make_synthetic_pf01_and_data_index(
                cand_dir / "Resource.data", cand_dir / "Data.index.txt"
            )

            # Attach a real NTFS Zone.Identifier ADS to a baseline file on Windows to verify stripping
            ads_attached = False
            if os.name == "nt":
                ads_src = f"{os.fspath(base_dir / 'version.ini')}:Zone.Identifier"
                try:
                    with open(ads_src, "wb") as fh:
                        fh.write(b"[ZoneTransfer]\r\nZoneId=3\r\n")
                    ads_attached = os.path.exists(ads_src)
                except OSError:
                    ads_attached = False

            base_res_hash = hash_file_streaming(base_dir / "Resource.data")["sha256"]
            base_exe_hash = hash_file_streaming(base_dir / "MyHeroes.exe")["sha256"]
            base_dll_hash = hash_file_streaming(base_dir / "EngineCore.dll")["sha256"]
            base_core_before = (base_dir / "core.ini").read_bytes()
            base_cfg_before = (base_dir / "config.ini").read_bytes()
            base_gw_before = (base_dir / "GameWave.url").read_bytes()

            cand_res_hash = hash_file_streaming(cand_dir / "Resource.data")
            cand_idx_hash = hash_file_streaming(cand_dir / "Data.index.txt")

            rc, stdout, stderr = _run_cli(
                [
                    "--base-dir",
                    str(base_dir),
                    "--candidate-resource",
                    str(cand_dir / "Resource.data"),
                    "--candidate-data-index",
                    str(cand_dir / "Data.index.txt"),
                    "--output-dir",
                    str(out_dir),
                    "--stage",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, msg=stderr)
            self.assertTrue(out_dir.is_dir())

            # Baseline directory remained strictly untouched
            self.assertEqual(hash_file_streaming(base_dir / "Resource.data")["sha256"], base_res_hash)
            self.assertEqual((base_dir / "core.ini").read_bytes(), base_core_before)
            self.assertEqual((base_dir / "config.ini").read_bytes(), base_cfg_before)
            self.assertEqual((base_dir / "GameWave.url").read_bytes(), base_gw_before)
            self.assertFalse((base_dir / "Data.index.txt").exists())
            self.assertFalse((base_dir / "ServerList.txt").exists())

            # Staged candidates replaced ONLY in output_dir, PE binaries untouched
            self.assertEqual(
                hash_file_streaming(out_dir / "Resource.data")["sha256"], cand_res_hash["sha256"]
            )
            self.assertEqual(
                hash_file_streaming(out_dir / "Data.index.txt")["sha256"], cand_idx_hash["sha256"]
            )
            self.assertEqual(hash_file_streaming(out_dir / "MyHeroes.exe")["sha256"], base_exe_hash)
            self.assertEqual(hash_file_streaming(out_dir / "EngineCore.dll")["sha256"], base_dll_hash)
            self.assertTrue((out_dir / "resource" / "core.dat").is_file())

            # Zone.Identifier ADS must NOT be copied to staged file
            if ads_attached:
                self.assertFalse(
                    os.path.exists(f"{os.fspath(out_dir / 'version.ini')}:Zone.Identifier")
                )

            # Verify ServerList.txt points only to 127.0.0.1 and includes candidate Data.index CRC32 (base-16 hex)
            sl_text = (out_dir / "ServerList.txt").read_text(encoding="utf-8")
            self.assertIn(f"CRC={cand_idx_hash['crc32_u32']:08x}", sl_text)
            self.assertIn("ip1=127.0.0.1", sl_text)
            self.assertIn("ip=127.0.0.1", sl_text)

            # Verify core.ini, config.ini (GB18030 preserved!), GameWave.url sanitized
            core_text = (out_dir / "core.ini").read_text(encoding="utf-8")
            self.assertIn("ip = 127.0.0.1", core_text)
            self.assertNotIn("115.238.129.105", core_text)
            self.assertNotIn("cy2009.com", core_text)
            self.assertIn(LOCAL_DISABLED_URL, core_text)
            self.assertIn("exename = MyHeroes.exe", core_text)

            cfg_text = (out_dir / "config.ini").read_bytes().decode("gb18030")
            self.assertIn("疯狂勇士测试", cfg_text)
            self.assertIn("中文注释必须原样保留", cfg_text)
            self.assertIn("web_left = 251", cfg_text)
            self.assertNotIn("fat33.com", cfg_text)
            self.assertNotIn("cy2009.com", cfg_text)
            self.assertGreaterEqual(cfg_text.count(LOCAL_DISABLED_URL), 8)

            gw_text = (out_dir / "GameWave.url").read_text(encoding="utf-8")
            self.assertEqual(gw_text.strip(), f"[InternetShortcut]\nURL={LOCAL_DISABLED_URL}")

            # Verify validation_report.json on disk matches required schema
            report_path = out_dir / "validation_report.json"
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report, json.loads(stdout))
            for key in (
                "ok",
                "static_stage_ok",
                "playable_claim",
                "base_dir",
                "candidate_resource_path",
                "candidate_data_index_path",
                "output_dir",
                "checks",
                "hashes",
                "sanitizations",
                "warnings",
                "timestamp",
            ):
                self.assertIn(key, report)
            self.assertTrue(report["ok"])
            self.assertTrue(report["static_stage_ok"])
            self.assertIs(report["playable_claim"], False)
            self.assertIn("静态装配通过 != 可以进入游戏", report["playability_notice"])
            self.assertTrue(report["checks"]["base_client_files"]["myheroes_exe_unsigned_copy"])
            self.assertTrue(report["checks"]["ads_clean"]["ok"])
            self.assertTrue(report["checks"]["staged_output_integrity"]["pe_binaries_unmodified"])

    def test_refuses_overwrite_forbidden_paths_and_nesting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_dir = root / "candidates"
            cand_dir.mkdir()
            _make_synthetic_base_client(base_dir)
            _make_synthetic_pf01_and_data_index(
                cand_dir / "Resource.data", cand_dir / "Data.index.txt"
            )
            cand_res = cand_dir / "Resource.data"
            cand_idx = cand_dir / "Data.index.txt"

            # 1. Existing directory refused (and untouched)
            existing_dir = root / "already_exists"
            existing_dir.mkdir()
            sentinel = existing_dir / "keep.txt"
            sentinel.write_text("KEEP_ME", encoding="utf-8")
            report = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=cand_res,
                candidate_data_index=cand_idx,
                output_dir=existing_dir,
                stage=True,
            )
            self.assertFalse(report["ok"])
            self.assertFalse(report["static_stage_ok"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME")

            # 2. Protected directories and subdirs unconditionally refused
            forbidden_outputs = [
                Path(r"D:\MyHeroes"),
                Path(r"D:\MyHeroes\nested_test"),
                WORKSPACE_ROOT / "artifacts" / "myhero_client_extracted",
                WORKSPACE_ROOT / "artifacts" / "myhero_client_extracted" / "sub",
                WORKSPACE_ROOT / "artifacts" / "myhero_official_sina_extracted",
                WORKSPACE_ROOT / "artifacts" / "myhero_official_sina_extracted" / "sub",
                WORKSPACE_ROOT / "artifacts" / "myhero_local_client",
                WORKSPACE_ROOT / "artifacts" / "myhero_local_client" / "sub",
                WORKSPACE_ROOT / "artifacts" / "reports" / ".." / "myhero_local_client" / "sub2",
                WORKSPACE_ROOT / "launcher_host" / "staged",
                WORKSPACE_ROOT / "server" / "staged",
            ]
            for bad_out in forbidden_outputs:
                with self.assertRaises(PathSafetyError, msg=f"Should reject {bad_out}"):
                    validate_staging_paths(
                        base_dir=base_dir,
                        candidate_resource=cand_res,
                        candidate_data_index=cand_idx,
                        output_dir=bad_out,
                        workspace_root=WORKSPACE_ROOT,
                    )

            # Brand-new isolated output directory under workspace artifacts IS allowed by path check
            safe_isolated = WORKSPACE_ROOT / "artifacts" / "myhero_isolated_test_client_v999_not_created"
            path_res = validate_staging_paths(
                base_dir=base_dir,
                candidate_resource=cand_res,
                candidate_data_index=cand_idx,
                output_dir=safe_isolated,
                workspace_root=WORKSPACE_ROOT,
            )
            self.assertTrue(path_res["ok"])
            self.assertFalse(safe_isolated.exists())

            # 3. Path nesting / overlap cases refused
            nested_cases = [
                (base_dir, cand_res, cand_idx, base_dir / "nested_out"),  # output inside base
                (base_dir, cand_res, cand_idx, cand_dir / "nested_out"),  # output inside candidate dir
                (base_dir, base_dir / "Resource.data", cand_idx, root / "ok_out"),  # candidate inside base
                (base_dir, cand_res, cand_res, root / "ok_out"),  # resource == data_index
            ]
            for b, r, i, o in nested_cases:
                with self.assertRaises(PathSafetyError):
                    validate_staging_paths(
                        base_dir=b,
                        candidate_resource=r,
                        candidate_data_index=i,
                        output_dir=o,
                        candidate_dir=cand_dir if o.parent == cand_dir else None,
                    )

    def test_residual_public_url_or_ip_rejected_and_cleans_up_output_dir(self) -> None:
        cases = [
            ("extra_remote.ini", "[remote]\r\nurl = http://evil.example.com/patch\r\n", False),
            ("extra_ip.cfg", "telemetry_ip = 203.0.113.42\r\n", False),
            ("spoof_host.ini", "[x]\r\nurl = http://127.0.0.1.evil.com/a\r\n", False),
            ("spoof_userinfo.ini", "[x]\r\nurl = http://127.0.0.1@evil.com/a\r\n", False),
            ("bare_www.txt", "visit www.legacy-game.org for updates\r\n", False),
            ("config.ini", "\r\n[unhandled_remote]\r\nendpoint = http://198.51.100.7/api\r\n", True),
        ]
        for fname, content, append_mode in cases:
            with self.subTest(case=fname):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    base_dir = root / "base_client"
                    cand_dir = root / "candidates"
                    out_dir = root / "staged_should_cleanup"
                    cand_dir.mkdir()
                    _make_synthetic_base_client(base_dir)
                    _make_synthetic_pf01_and_data_index(
                        cand_dir / "Resource.data", cand_dir / "Data.index.txt"
                    )
                    target_cfg = base_dir / fname
                    if append_mode:
                        target_cfg.write_bytes(target_cfg.read_bytes() + content.encode("gb18030"))
                    else:
                        target_cfg.write_text(content, encoding="utf-8")

                    report = run_stage_or_dry_run(
                        base_dir=base_dir,
                        candidate_resource=cand_dir / "Resource.data",
                        candidate_data_index=cand_dir / "Data.index.txt",
                        output_dir=out_dir,
                        stage=True,
                    )
                    self.assertFalse(report["ok"])
                    self.assertFalse(report["static_stage_ok"])
                    self.assertIs(report["playable_claim"], False)
                    self.assertTrue(report["cleanup_performed"])
                    self.assertFalse(out_dir.exists(), f"Incomplete dir must be cleaned up for {fname}")
                    self.assertFalse(report["checks"]["residual_public_network_scan"]["ok"])
                    self.assertGreaterEqual(
                        report["checks"]["residual_public_network_scan"]["finding_count"], 1
                    )

    def test_corrupt_candidate_resource_and_data_index_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_dir = root / "candidates"
            cand_dir.mkdir()
            _make_synthetic_base_client(base_dir)
            _make_synthetic_pf01_and_data_index(
                cand_dir / "Resource.data", cand_dir / "Data.index.txt"
            )
            good_res = (cand_dir / "Resource.data").read_bytes()
            good_idx = (cand_dir / "Data.index.txt").read_bytes()

            # 1. Corrupt PF01 footer magic
            bad_magic = cand_dir / "bad_magic.data"
            bad_magic.write_bytes(good_res[:-4] + b"XXXX")
            out1 = root / "out_bad_magic"
            rep1 = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=bad_magic,
                candidate_data_index=cand_dir / "Data.index.txt",
                output_dir=out1,
                stage=True,
            )
            self.assertFalse(rep1["ok"])
            self.assertFalse(out1.exists())

            # 2. Corrupt PF01 index CRC32 (flip a bit in footer[1])
            bad_crc_buf = bytearray(good_res)
            bad_crc_buf[-12] ^= 0xFF
            bad_crc = cand_dir / "bad_crc.data"
            bad_crc.write_bytes(bytes(bad_crc_buf))
            out2 = root / "out_bad_crc"
            rep2 = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=bad_crc,
                candidate_data_index=cand_dir / "Data.index.txt",
                output_dir=out2,
                stage=True,
            )
            self.assertFalse(rep2["ok"])
            self.assertFalse(out2.exists())
            self.assertTrue(any("CRC32" in e for e in rep2["errors"]))

            # 3. Corrupt eyuq block header
            bad_hdr_buf = bytearray(good_res)
            bad_hdr_buf[0:4] = b"NOPE"
            bad_hdr = cand_dir / "bad_hdr.data"
            bad_hdr.write_bytes(bytes(bad_hdr_buf))
            out3 = root / "out_bad_hdr"
            rep3 = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=bad_hdr,
                candidate_data_index=cand_dir / "Data.index.txt",
                output_dir=out3,
                stage=True,
            )
            self.assertFalse(rep3["ok"])
            self.assertFalse(out3.exists())
            self.assertTrue(any("eyuq" in e for e in rep3["errors"]))

            # 4. Corrupt Data.index.txt (truncated / trailing garbage)
            bad_idx = cand_dir / "bad_data_index.txt"
            bad_idx.write_bytes(good_idx + b"\x99\x88")
            out4 = root / "out_bad_idx"
            rep4 = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=cand_dir / "Resource.data",
                candidate_data_index=bad_idx,
                output_dir=out4,
                stage=True,
            )
            self.assertFalse(rep4["ok"])
            self.assertFalse(out4.exists())

    def test_record_count_and_c0_c6_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_a = root / "cand_a"
            cand_b = root / "cand_b"
            cand_c = root / "cand_c"
            for d in (cand_a, cand_b, cand_c):
                d.mkdir()
            _make_synthetic_base_client(base_dir)

            _make_synthetic_pf01_and_data_index(
                cand_a / "Resource.data",
                cand_a / "Data.index.txt",
                specs=[(0x1000, 0x2000, 64, 64), (0x3000, 0x4000, 100, 80)],
            )
            # Different record count (1 vs 2)
            _make_synthetic_pf01_and_data_index(
                cand_b / "Resource.data",
                cand_b / "Data.index.txt",
                specs=[(0x1000, 0x2000, 64, 64)],
            )
            # Same count (2) but different c1 on record 1
            _make_synthetic_pf01_and_data_index(
                cand_c / "Resource.data",
                cand_c / "Data.index.txt",
                specs=[(0x1000, 0x2000, 64, 64), (0x3000, 0x9999, 100, 80)],
            )

            out_cnt = root / "out_count_mismatch"
            rep_cnt = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=cand_a / "Resource.data",
                candidate_data_index=cand_b / "Data.index.txt",
                output_dir=out_cnt,
                stage=True,
            )
            self.assertFalse(rep_cnt["ok"])
            self.assertFalse(out_cnt.exists())
            self.assertTrue(any("count mismatch" in e for e in rep_cnt["errors"]))

            out_field = root / "out_c0_c6_mismatch"
            rep_field = run_stage_or_dry_run(
                base_dir=base_dir,
                candidate_resource=cand_a / "Resource.data",
                candidate_data_index=cand_c / "Data.index.txt",
                output_dir=out_field,
                stage=True,
            )
            self.assertFalse(rep_field["ok"])
            self.assertFalse(out_field.exists())
            self.assertTrue(any("c0..c6 mismatch" in e for e in rep_field["errors"]))

    def test_mid_stage_io_failure_cleans_up_partial_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_dir = root / "base_client"
            cand_dir = root / "candidates"
            out_dir = root / "staged_partial_fail"
            cand_dir.mkdir()
            _make_synthetic_base_client(base_dir)
            _make_synthetic_pf01_and_data_index(
                cand_dir / "Resource.data", cand_dir / "Data.index.txt"
            )

            # Inject failure AFTER output_dir has been created and files copied
            with mock.patch(
                "tools.stage_myhero_test_client.verify_no_zone_identifier_ads",
                side_effect=OSError("simulated mid-stage I/O failure"),
            ):
                report = run_stage_or_dry_run(
                    base_dir=base_dir,
                    candidate_resource=cand_dir / "Resource.data",
                    candidate_data_index=cand_dir / "Data.index.txt",
                    output_dir=out_dir,
                    stage=True,
                )

            self.assertFalse(report["ok"])
            self.assertFalse(report["static_stage_ok"])
            self.assertTrue(report["cleanup_performed"])
            self.assertFalse(out_dir.exists(), "Partially created output_dir must be removed on failure")

    def test_source_code_static_safety_no_pe_exec_network_or_autorun(self) -> None:
        source = STAGER_SOURCE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(STAGER_SOURCE_PATH))

        forbidden_imports = {
            "subprocess",
            "ctypes",
            "winreg",
            "socket",
            "http",
            "ftplib",
            "smtplib",
            "ssl",
            "webbrowser",
            "multiprocessing",
            "urllib.request",
        }
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
                    imported_modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
                imported_modules.add(node.module.split(".")[0])

        self.assertEqual(
            imported_modules & forbidden_imports,
            set(),
            f"Forbidden modules imported: {imported_modules & forbidden_imports}",
        )

        forbidden_calls = {
            "system",
            "popen",
            "startfile",
            "execv",
            "execve",
            "execl",
            "spawnv",
            "spawnl",
            "WinDLL",
            "CDLL",
            "LoadLibrary",
            "eval",
            "exec",
            "__import__",
        }
        found_calls: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    found_calls.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    found_calls.add(node.func.attr)

        self.assertEqual(
            found_calls & forbidden_calls,
            set(),
            f"Forbidden execution/dynamic calls found: {found_calls & forbidden_calls}",
        )

        # Ensure no Windows persistence/firewall/process-creation command literals exist
        import re

        lower_src = source.lower()
        for pattern in (
            r"\bschtasks\b",
            r"\bnetsh\b",
            r"\breg\s+add\b",
            r"currentversion\\run",
            r"\bcreateprocess\b",
            r"\bshellexecute\b",
        ):
            self.assertIsNone(
                re.search(pattern, lower_src),
                f"Forbidden system-modification pattern found: {pattern}",
            )


if __name__ == "__main__":
    unittest.main()
