#!/usr/bin/env python3
"""Isolated test-client stager and static validator for MyHero ("疯狂勇士").

Copies a read-only baseline installation (default: D:\\MyHeroes) into a brand-new
isolated workspace directory, substitutes candidate Resource.data + Data.index.txt
ONLY inside the staged copy, rewrites all configurable text files to loopback-only
(127.0.0.1), verifies zero residual public URLs/IPs, and emits validation_report.json.

Safety & non-execution guarantees:
  - Pure Python 3 standard library only (reuses pure parsing helpers from
    tools/build_myhero_data_index.py with zero side effects).
  - Default mode is strictly read-only (--dry-run); --stage is required to create
    the brand-new target directory.
  - Refuses to overwrite existing targets, refuses protected directories
    (D:\\MyHeroes, artifacts/myhero_client_extracted,
    artifacts/myhero_official_sina_extracted, artifacts/myhero_local_client and
    their subdirectories), and refuses overlapping/nested source/candidate/output paths.
  - Cleans up any newly created incomplete target directory on failure.
  - Copies primary file streams only (never copies NTFS Alternate Data Streams such
    as Zone.Identifier).
  - Never loads or executes any PE binary, never modifies PE binaries, never touches
    the network, and never creates autorun/registry/scheduled-task/firewall entries.
  - Static staging success NEVER claims runtime playability (playable_claim=false).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import struct
import sys
import zlib
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_TOOLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TOOLS_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tools.build_myhero_data_index import (  # noqa: E402
    PF01_BLOCK_HEADER_SIZE,
    PF01_FOOTER_SIZE,
    DataIndexError,
    ParsedDataIndex,
    ResourceArchiveSummary,
    ResourceIndexRecord,
    compute_file_crc32,
    parse_data_index,
    read_resource_archive_index,
)

# ---------------------------------------------------------------------------
# Constants & policy definitions
# ---------------------------------------------------------------------------

REPORT_SCHEMA = "myhero.isolated_test_client_validation.v1"
PLAYABILITY_NOTICE = (
    "静态装配通过 != 可以进入游戏 (static_stage_ok only certifies offline static "
    "validation, archive/index consistency, and loopback-only config sanitization; "
    "the client is NEVER executed and runtime playability is NOT proven)."
)

DEFAULT_BASE_DIR = Path(r"D:\MyHeroes")
DEFAULT_LOGIN_PORT = 7002
DEFAULT_GAME_PORT = 7003
DEFAULT_SERVER_NAME = "MyHero Local Isolated"

LOCAL_LOOPBACK_IP = "127.0.0.1"
LOCAL_DISABLED_URL = "http://127.0.0.1/disabled/"
ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# PF01 per-block header constants (matching tools/extract_myhero_resources.py)
PF01_BLOCK_MARKER = 0x71757965  # ASCII "eyuq"
PF01_BLOCK_C0_XOR = 0x71757965
PF01_BLOCK_C1_XOR = 0x31303240
PF01_BLOCK_C2_XOR = 0x746F6D2E
PF01_BLOCK_HEADER_STRUCT = struct.Struct("<4I")

# Protected directory names & absolute roots that MUST NEVER be used as output_dir
FORBIDDEN_WORKSPACE_ARTIFACT_DIRS = (
    "myhero_client_extracted",
    "myhero_official_sina_extracted",
    "myhero_local_client",
)
FORBIDDEN_DIR_COMPONENTS = frozenset(FORBIDDEN_WORKSPACE_ARTIFACT_DIRS)
FORBIDDEN_ABSOLUTE_ROOTS = (Path(r"D:\MyHeroes"),)
FORBIDDEN_WORKSPACE_SUBDIRS = (
    "launcher_host",
    "server",
    "tools",
    "tests",
)

# Baseline files required to exist in base_dir (read-only inventory)
REQUIRED_BASE_FILES: tuple[str, ...] = (
    "MyHeroes.exe",
    "EngineCore.dll",
    "core.ini",
    "config.ini",
    "resources.cfg",
    "version.ini",
    "Resource.data",
    "resource/core.dat",
)

# Additional baseline files tracked in hashes when present
OPTIONAL_TRACKED_BASE_FILES: tuple[str, ...] = (
    "MyHeroes.exe.bin",
    "GameWave.url",
    "cg.dll",
    "D3DCompiler_43.dll",
    "D3DX9_43.dll",
    "dbghelp.dll",
    "fmod.dll",
    "launch.swf",
    "loading.swf",
)

# Files replaced or freshly generated in output_dir instead of copied from base_dir
REPLACED_STAGE_FILENAMES = frozenset({"resource.data", "data.index.txt", "serverlist.txt"})

# Config keys explicitly rewritten in output_dir copies
CONFIG_INI_LAUNCH_URL_KEYS = frozenset(
    {"url", "website", "charge", "bbs", "gm", "register", "ad_swf", "forgot"}
)
CORE_INI_DUMP_SECTIONS = frozenset({"dump"})
CORE_INI_DOWNLOAD_SECTIONS = frozenset({"downloadserver", "download"})

# Extensions scanned by the post-rewrite configurable-text scanner
CONFIGURABLE_TEXT_EXTENSIONS = frozenset(
    {
        ".ini",
        ".cfg",
        ".txt",
        ".url",
        ".xml",
        ".json",
        ".conf",
        ".config",
        ".properties",
        ".yaml",
        ".yml",
        ".toml",
        ".inf",
        ".bat",
        ".cmd",
        ".ps1",
        ".html",
        ".htm",
        ".js",
        ".css",
        ".lua",
    }
)
# Binary files that happen to carry a text-like extension (never text-scanned)
BINARY_TEXT_EXTENSION_EXCLUSIONS = frozenset({"data.index.txt", "validation_report.json"})

# Regexes for public URL / IP detection
URL_PATTERN = re.compile(r"(?i)\b(?:https?|ftp|ws|wss)://[^\s\"'<>\]\)]+")
BARE_WWW_PATTERN = re.compile(r"(?i)(?<![A-Za-z0-9._/-])www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
IPV4_PATTERN = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")

STREAM_CHUNK_SIZE = 1024 * 1024  # 1 MiB


# ---------------------------------------------------------------------------
# Exceptions & dataclasses
# ---------------------------------------------------------------------------


class StagerError(Exception):
    """Base error for test client staging and validation."""


class PathSafetyError(StagerError):
    """Raised when paths violate non-overwrite, forbidden-dir, or non-nesting rules."""


class CandidateValidationError(StagerError):
    """Raised when candidate Resource.data or Data.index.txt fails static validation."""


class SanitizationError(StagerError):
    """Raised when config sanitization fails or residual public URLs/IPs remain."""


@dataclass(frozen=True)
class SanitizationRecord:
    file: str
    section: str
    key: str
    line: int
    old_value: str
    new_value: str
    applied: bool


@dataclass(frozen=True)
class ResidualNetworkFinding:
    file: str
    line: int
    kind: str
    match: str
    excerpt: str


# ---------------------------------------------------------------------------
# Path normalization & safety guards
# ---------------------------------------------------------------------------


def _default_workspace_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _norm_path(path: Path) -> Path:
    """Resolve symlinks / '..' segments without requiring existence."""
    return Path(os.path.normpath(os.path.realpath(os.fspath(path))))


def _norm_case_key(path: Path) -> str:
    return os.path.normcase(os.fspath(_norm_path(path)))


def _is_same_or_inside(child: Path, parent: Path) -> bool:
    """Return True if child == parent or child is a descendant of parent (case-safe on Windows)."""
    c = _norm_case_key(child)
    p = _norm_case_key(parent)
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        # Different drives on Windows (e.g., C:\ vs D:\) cannot overlap
        return False


def _paths_overlap(a: Path, b: Path) -> bool:
    """Return True if a and b are equal or either is nested inside the other."""
    return _is_same_or_inside(a, b) or _is_same_or_inside(b, a)


def validate_staging_paths(
    *,
    base_dir: Path,
    candidate_resource: Path,
    candidate_data_index: Path,
    output_dir: Path,
    candidate_dir: Path | None = None,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Enforce all path safety invariants before any read or write occurs."""
    ws_root = _norm_path(workspace_root or _default_workspace_root())

    # Reject ADS syntax in any supplied path string (allow drive letter 'C:'/'D:' only)
    for label, p in (
        ("base_dir", base_dir),
        ("candidate_resource", candidate_resource),
        ("candidate_data_index", candidate_data_index),
        ("output_dir", output_dir),
    ):
        raw_str = os.fspath(p)
        tail = raw_str[2:] if len(raw_str) >= 2 and raw_str[1] == ":" else raw_str
        if ":" in tail:
            raise PathSafetyError(f"Refusing path containing ':' / ADS syntax for {label}: {p}")

    base_resolved = _norm_path(base_dir)
    res_resolved = _norm_path(candidate_resource)
    idx_resolved = _norm_path(candidate_data_index)
    out_resolved = _norm_path(output_dir)
    cand_dir_resolved = _norm_path(candidate_dir) if candidate_dir is not None else None

    # 1. Check forbidden output_dir locations (both raw parts and resolved paths)
    raw_out_parts_lower = [part.lower() for part in output_dir.parts]
    res_out_parts_lower = [part.lower() for part in out_resolved.parts]
    for comp in FORBIDDEN_DIR_COMPONENTS:
        if comp in raw_out_parts_lower or comp in res_out_parts_lower:
            raise PathSafetyError(
                f"Refusing output_dir inside protected directory component '{comp}': {output_dir}"
            )

    forbidden_roots: list[Path] = list(FORBIDDEN_ABSOLUTE_ROOTS)
    for name in FORBIDDEN_WORKSPACE_ARTIFACT_DIRS:
        forbidden_roots.append(ws_root / "artifacts" / name)
    for subdir in FORBIDDEN_WORKSPACE_SUBDIRS:
        forbidden_roots.append(ws_root / subdir)

    for forbidden in forbidden_roots:
        if _is_same_or_inside(out_resolved, forbidden):
            raise PathSafetyError(
                f"Refusing output_dir targeting protected directory {forbidden}: {out_resolved}"
            )

    if _norm_case_key(out_resolved) == _norm_case_key(ws_root) or _norm_case_key(
        out_resolved
    ) == _norm_case_key(ws_root / "artifacts"):
        raise PathSafetyError(
            f"Refusing output_dir targeting workspace/artifacts root directly: {out_resolved}"
        )

    # 2. Refuse overwriting any existing output_dir (dir, file, symlink, junction)
    if output_dir.exists() or output_dir.is_symlink() or out_resolved.exists() or out_resolved.is_symlink():
        raise PathSafetyError(f"Refusing to overwrite existing output_dir: {output_dir}")

    # 3. Validate input existence
    if not base_resolved.is_dir():
        raise PathSafetyError(f"Baseline client directory does not exist or is not a directory: {base_dir}")
    if not res_resolved.is_file():
        raise PathSafetyError(f"Candidate Resource.data does not exist or is not a file: {candidate_resource}")
    if not idx_resolved.is_file():
        raise PathSafetyError(f"Candidate Data.index.txt does not exist or is not a file: {candidate_data_index}")

    # 4. Enforce mutual non-containment / non-nesting across source, candidates, and output
    if _norm_case_key(res_resolved) == _norm_case_key(idx_resolved):
        raise PathSafetyError(
            f"Candidate Resource.data and Data.index.txt must be distinct files: {res_resolved}"
        )

    overlap_pairs: list[tuple[str, Path, str, Path]] = [
        ("output_dir", out_resolved, "base_dir", base_resolved),
        ("output_dir", out_resolved, "candidate_resource", res_resolved),
        ("output_dir", out_resolved, "candidate_data_index", idx_resolved),
        ("base_dir", base_resolved, "candidate_resource", res_resolved),
        ("base_dir", base_resolved, "candidate_data_index", idx_resolved),
    ]
    if cand_dir_resolved is not None:
        overlap_pairs.extend(
            [
                ("output_dir", out_resolved, "candidate_dir", cand_dir_resolved),
                ("base_dir", base_resolved, "candidate_dir", cand_dir_resolved),
            ]
        )

    for name_a, path_a, name_b, path_b in overlap_pairs:
        if _paths_overlap(path_a, path_b):
            raise PathSafetyError(
                f"Paths must be mutually non-overlapping/non-nested: {name_a}={path_a} vs {name_b}={path_b}"
            )

    # Also ensure output_dir is not an ancestor/equal of candidate parent dirs if they live inside output_dir
    if _is_same_or_inside(res_resolved.parent, out_resolved) or _is_same_or_inside(
        idx_resolved.parent, out_resolved
    ):
        raise PathSafetyError(f"output_dir ({out_resolved}) must not contain candidate directory")

    return {
        "ok": True,
        "base_dir_resolved": str(base_resolved),
        "candidate_resource_resolved": str(res_resolved),
        "candidate_data_index_resolved": str(idx_resolved),
        "output_dir_resolved": str(out_resolved),
        "non_overlapping": True,
        "target_preexisting": False,
    }


# ---------------------------------------------------------------------------
# Pure-Python hashing & static PE Authenticode inspection (zero execution)
# ---------------------------------------------------------------------------


def hash_file_streaming(path: Path) -> dict[str, Any]:
    """Compute file size, IEEE CRC32, and SHA256 strictly via read-only streaming."""
    sha = hashlib.sha256()
    crc = 0
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            sha.update(chunk)
            crc = zlib.crc32(chunk, crc)
    crc_u32 = crc & 0xFFFFFFFF
    return {
        "size": total,
        "crc32_u32": crc_u32,
        "crc32_hex": f"0x{crc_u32:08x}",
        "crc32_decimal": str(crc_u32),
        "sha256": sha.hexdigest(),
    }


def inspect_pe_authenticode_directory(path: Path) -> dict[str, Any]:
    """Inspect ONLY static PE header bytes for Authenticode Security Data Directory.

    NEVER loads or executes the PE binary. Presence or absence of a certificate table
    is recorded purely for provenance and is NEVER treated as proof of playability.
    """
    with open(path, "rb") as fh:
        dos_hdr = fh.read(0x40)
        if len(dos_hdr) < 0x40 or dos_hdr[:2] != b"MZ":
            return {
                "is_pe": False,
                "authenticode_table_present": False,
                "security_dir_offset": 0,
                "security_dir_size": 0,
            }
        pe_off = struct.unpack_from("<I", dos_hdr, 0x3C)[0]
        fh.seek(0, os.SEEK_END)
        file_size = fh.tell()
        if pe_off + 24 + 152 > file_size:
            # Handle minimal valid PE headers that may be smaller than 152 optional bytes
            if pe_off + 24 > file_size:
                return {
                    "is_pe": False,
                    "authenticode_table_present": False,
                    "security_dir_offset": 0,
                    "security_dir_size": 0,
                }
        fh.seek(pe_off)
        pe_sig = fh.read(4)
        if pe_sig != b"PE\x00\x00":
            return {
                "is_pe": False,
                "authenticode_table_present": False,
                "security_dir_offset": 0,
                "security_dir_size": 0,
            }
        coff_hdr = fh.read(20)
        if len(coff_hdr) < 20:
            return {
                "is_pe": False,
                "authenticode_table_present": False,
                "security_dir_offset": 0,
                "security_dir_size": 0,
            }
        size_of_opt = struct.unpack_from("<H", coff_hdr, 16)[0]
        opt_hdr = fh.read(size_of_opt)
        if len(opt_hdr) < 2:
            return {
                "is_pe": True,
                "pe_magic": None,
                "authenticode_table_present": False,
                "security_dir_offset": 0,
                "security_dir_size": 0,
            }
        opt_magic = struct.unpack_from("<H", opt_hdr, 0)[0]
        # DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY):
        #   PE32  (0x10b): offset 96 + 4*8 = 128
        #   PE32+ (0x20b): offset 112 + 4*8 = 144
        if opt_magic == 0x10B:
            dd_off = 128
        elif opt_magic == 0x20B:
            dd_off = 144
        else:
            return {
                "is_pe": True,
                "pe_magic": f"0x{opt_magic:04x}",
                "authenticode_table_present": False,
                "security_dir_offset": 0,
                "security_dir_size": 0,
            }
        if len(opt_hdr) < dd_off + 8:
            sec_off, sec_size = 0, 0
        else:
            sec_off, sec_size = struct.unpack_from("<2I", opt_hdr, dd_off)
        present = bool(sec_off != 0 and sec_size > 0 and (sec_off + sec_size) <= file_size)
        return {
            "is_pe": True,
            "pe_magic": f"0x{opt_magic:04x}",
            "authenticode_table_present": present,
            "security_dir_offset": sec_off,
            "security_dir_size": sec_size,
        }


# ---------------------------------------------------------------------------
# Baseline client inspection (strictly read-only)
# ---------------------------------------------------------------------------


def inspect_base_client(base_dir: Path) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    """Verify critical baseline files exist, record hashes, and statically inspect PE headers."""
    missing_required: list[str] = []
    present_required: list[str] = []
    hashes: dict[str, Any] = {}
    warnings: list[str] = []

    for rel in REQUIRED_BASE_FILES:
        p = base_dir / Path(rel)
        if not p.is_file():
            missing_required.append(rel)
            continue
        present_required.append(rel)
        entry = hash_file_streaming(p)
        if p.suffix.lower() in {".exe", ".dll"}:
            entry["pe_static_header"] = inspect_pe_authenticode_directory(p)
        hashes[rel] = entry

    present_optional: list[str] = []
    missing_optional: list[str] = []
    for rel in OPTIONAL_TRACKED_BASE_FILES:
        p = base_dir / Path(rel)
        if not p.is_file():
            missing_optional.append(rel)
            continue
        present_optional.append(rel)
        entry = hash_file_streaming(p)
        if p.suffix.lower() in {".exe", ".dll"} or rel.lower().endswith(".exe.bin"):
            entry["pe_static_header"] = inspect_pe_authenticode_directory(p)
        hashes[rel] = entry

    myheroes_unsigned: bool | None = None
    myheroes_matches_bin: bool | None = None
    if "MyHeroes.exe" in hashes:
        pe_info = hashes["MyHeroes.exe"].get("pe_static_header", {})
        myheroes_unsigned = not bool(pe_info.get("authenticode_table_present", False))
        if myheroes_unsigned:
            warnings.append(
                "Installed baseline MyHeroes.exe is an UNSIGNED PE copy (no Authenticode "
                "security directory); signature presence/absence is recorded for inventory "
                "only and MUST NOT be treated as proof of playability or authenticity."
            )
        else:
            warnings.append(
                "MyHeroes.exe contains an Authenticode certificate table (not dynamically "
                "verified; signature presence is NEVER treated as proof of playability)."
            )
        if "MyHeroes.exe.bin" in hashes:
            myheroes_matches_bin = (
                hashes["MyHeroes.exe"]["sha256"] == hashes["MyHeroes.exe.bin"]["sha256"]
            )

    check = {
        "ok": len(missing_required) == 0,
        "required_present": present_required,
        "required_missing": missing_required,
        "optional_present": present_optional,
        "optional_missing": missing_optional,
        "myheroes_exe_unsigned_copy": myheroes_unsigned,
        "myheroes_exe_matches_exe_bin": myheroes_matches_bin,
        "signature_is_not_playability_proof": True,
    }
    return check, hashes, warnings


# ---------------------------------------------------------------------------
# Candidate Resource.data & Data.index.txt static validation
# ---------------------------------------------------------------------------


def validate_candidate_resource_data(
    archive_path: Path,
) -> tuple[dict[str, Any], dict[str, Any], ResourceArchiveSummary, list[ResourceIndexRecord]]:
    """Statically validate PF01 footer/index bounds, index CRC32, block headers & counts."""
    file_hashes = hash_file_streaming(archive_path)
    try:
        summary, records, _secondary = read_resource_archive_index(archive_path)
    except (DataIndexError, OSError, struct.error, ValueError) as exc:
        raise CandidateValidationError(f"Candidate Resource.data parse error: {exc}") from exc

    errors: list[str] = []
    if not summary.index_crc32_ok:
        errors.append("Resource.data index CRC32 mismatch")

    expected_footer_start = summary.file_size - PF01_FOOTER_SIZE
    index_end = summary.index_offset + 8 + summary.index_compressed_size
    if index_end != expected_footer_start:
        errors.append(
            f"Resource.data index/footer boundary mismatch: index_end={index_end} "
            f"!= footer_start={expected_footer_start}"
        )

    if summary.primary_count != len(records):
        errors.append(
            f"Resource.data primary_count ({summary.primary_count}) != parsed records ({len(records)})"
        )
    if summary.primary_count <= 0:
        errors.append("Resource.data has zero records (primary_count <= 0)")
    if summary.layout_overlap_count != 0:
        errors.append(f"Resource.data has {summary.layout_overlap_count} overlapping block(s)")
    if not summary.final_block_end_matches_index:
        errors.append("Resource.data final block end does not match index_offset")

    # Verify every record's disk bounds and 16-byte 'eyuq' block framing header
    bad_bounds = 0
    bad_headers = 0
    first_block_errors: list[str] = []
    with open(archive_path, "rb") as fh:
        for rec in records:
            disk_len = rec.c4 - 4
            if rec.c4 < 4 or rec.c4 > rec.c3 or rec.c5 < PF01_BLOCK_HEADER_SIZE or (
                rec.c5 + disk_len > summary.index_offset
            ):
                bad_bounds += 1
                if len(first_block_errors) < 5:
                    first_block_errors.append(
                        f"rec[{rec.record_id}] invalid bounds (c3={rec.c3}, c4={rec.c4}, c5={rec.c5}, index_offset={summary.index_offset})"
                    )
                continue
            fh.seek(rec.c5 - PF01_BLOCK_HEADER_SIZE)
            hdr_raw = fh.read(PF01_BLOCK_HEADER_SIZE)
            if len(hdr_raw) != PF01_BLOCK_HEADER_SIZE:
                bad_headers += 1
                if len(first_block_errors) < 5:
                    first_block_errors.append(f"rec[{rec.record_id}] truncated 16B block header")
                continue
            marker, h0, h1, h2 = PF01_BLOCK_HEADER_STRUCT.unpack(hdr_raw)
            if not (
                marker == PF01_BLOCK_MARKER
                and (h0 ^ PF01_BLOCK_C0_XOR) == rec.c0
                and (h1 ^ PF01_BLOCK_C1_XOR) == rec.c1
                and (h2 ^ PF01_BLOCK_C2_XOR) == rec.c2
            ):
                bad_headers += 1
                if len(first_block_errors) < 5:
                    first_block_errors.append(
                        f"rec[{rec.record_id}] invalid eyuq header (marker=0x{marker:08x})"
                    )

    if bad_bounds:
        errors.append(f"Resource.data has {bad_bounds} record(s) with invalid block bounds")
    if bad_headers:
        errors.append(f"Resource.data has {bad_headers} record(s) with invalid eyuq block headers")

    check = {
        "ok": len(errors) == 0,
        "path": str(archive_path),
        "file_size": file_hashes["size"],
        "crc32_u32": file_hashes["crc32_u32"],
        "crc32_hex": file_hashes["crc32_hex"],
        "sha256": file_hashes["sha256"],
        "index_offset": summary.index_offset,
        "index_uncompressed_size": summary.index_uncompressed_size,
        "index_compressed_size": summary.index_compressed_size,
        "index_crc32_ok": summary.index_crc32_ok,
        "index_footer_exact_boundary": index_end == expected_footer_start,
        "primary_count": summary.primary_count,
        "secondary_count": summary.secondary_count,
        "c0_strictly_ascending": summary.c0_strictly_ascending,
        "layout_contiguous": summary.layout_contiguous,
        "layout_overlap_count": summary.layout_overlap_count,
        "layout_nonstandard_gap_count": summary.layout_nonstandard_gap_count,
        "final_block_end_matches_index": summary.final_block_end_matches_index,
        "blocks_checked": len(records),
        "bad_block_bounds": bad_bounds,
        "bad_block_headers": bad_headers,
        "first_block_errors": first_block_errors,
        "errors": errors,
    }
    if errors:
        raise CandidateValidationError("; ".join(errors))
    return check, file_hashes, summary, records


def validate_candidate_data_index(
    data_index_path: Path,
) -> tuple[dict[str, Any], dict[str, Any], ParsedDataIndex]:
    """Strictly parse candidate Data.index.txt via build_myhero_data_index.parse_data_index."""
    try:
        raw = data_index_path.read_bytes()
    except OSError as exc:
        raise CandidateValidationError(f"Failed to read candidate Data.index.txt: {exc}") from exc

    crc_u32 = compute_file_crc32(raw)
    sha256_hex = hashlib.sha256(raw).hexdigest()
    file_hashes = {
        "size": len(raw),
        "crc32_u32": crc_u32,
        "crc32_hex": f"0x{crc_u32:08x}",
        "crc32_decimal": str(crc_u32),
        "sha256": sha256_hex,
    }

    try:
        parsed = parse_data_index(raw, strict_exact_length=True)
    except (DataIndexError, struct.error, ValueError) as exc:
        raise CandidateValidationError(f"Candidate Data.index.txt strict parse error: {exc}") from exc

    summary = parsed.to_summary_dict()
    check = {
        "ok": True,
        "path": str(data_index_path),
        "file_size": file_hashes["size"],
        "crc32_u32": file_hashes["crc32_u32"],
        "crc32_hex": file_hashes["crc32_hex"],
        "crc32_decimal": file_hashes["crc32_decimal"],
        "sha256": file_hashes["sha256"],
        "parsed_summary": summary,
    }
    return check, file_hashes, parsed


def cross_check_candidates(
    resource_records: list[ResourceIndexRecord],
    parsed_data_index: ParsedDataIndex,
) -> dict[str, Any]:
    """Verify Resource.data records and Data.index.txt entries match in count and all c0..c6 fields."""
    idx_entries = parsed_data_index.document.entries
    res_count = len(resource_records)
    idx_count = len(idx_entries)

    if res_count != idx_count:
        raise CandidateValidationError(
            f"Candidate record count mismatch: Resource.data has {res_count} records, "
            f"Data.index.txt has {idx_count} entries"
        )

    mismatch_count = 0
    first_mismatches: list[dict[str, Any]] = []
    for i, (r, e) in enumerate(zip(resource_records, idx_entries)):
        r_tuple = (r.c0, r.c1, r.c2, r.c3, r.c4, r.c5, r.c6)
        e_tuple = (e.c0, e.c1, e.c2, e.c3, e.c4, e.c5, e.c6)
        if r_tuple != e_tuple:
            mismatch_count += 1
            if len(first_mismatches) < 10:
                diff_fields = {
                    f"c{k}": {"resource": r_tuple[k], "data_index": e_tuple[k]}
                    for k in range(7)
                    if r_tuple[k] != e_tuple[k]
                }
                first_mismatches.append({"index": i, "diffs": diff_fields})

    result = {
        "ok": mismatch_count == 0,
        "resource_record_count": res_count,
        "data_index_entry_count": idx_count,
        "c0_to_c6_exact_match": mismatch_count == 0,
        "mismatch_count": mismatch_count,
        "first_mismatches": first_mismatches,
    }
    if mismatch_count > 0:
        raise CandidateValidationError(
            f"Candidate c0..c6 mismatch between Resource.data and Data.index.txt across "
            f"{mismatch_count} record(s); first mismatch at index {first_mismatches[0]['index']}"
        )
    return result


# ---------------------------------------------------------------------------
# Text encoding, config sanitization, ServerList generation & residual scanner
# ---------------------------------------------------------------------------


def _decode_text_preserve_encoding(raw: bytes) -> tuple[str, str]:
    """Decode config text while preserving UTF-8-SIG, UTF-8, or GB18030 encoding."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("gb18030"), "gb18030"


def _is_local_ip_token(token: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(token)
    except ValueError:
        return False
    return str(ip) == LOCAL_LOOPBACK_IP


def _is_valid_ipv4(token: str) -> bool:
    try:
        ipaddress.IPv4Address(token)
        return True
    except ValueError:
        return False


def _url_is_local(url: str) -> bool:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower()
    return host in ALLOWED_LOCAL_HOSTS


def _value_contains_nonlocal_network(val: str) -> bool:
    for m in URL_PATTERN.finditer(val):
        if not _url_is_local(m.group(0)):
            return True
    if BARE_WWW_PATTERN.search(val):
        return True
    for m in IPV4_PATTERN.finditer(val):
        ip_str = m.group(1)
        if _is_valid_ipv4(ip_str) and not _is_local_ip_token(ip_str):
            return True
    return False


def _split_line_ending(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    if line.endswith("\r"):
        return line[:-1], "\r"
    return line, ""


def _rewrite_ini_lines(
    rel_name: str,
    raw: bytes,
    *,
    mode: str,
    applied: bool,
) -> tuple[bytes, list[SanitizationRecord]]:
    """Deterministically rewrite targeted INI/URL keys without disturbing encoding or unrelated sections."""
    text, encoding = _decode_text_preserve_encoding(raw)
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    records: list[SanitizationRecord] = []

    current_section = ""
    for line_no, full_line in enumerate(lines, start=1):
        body, eol = _split_line_ending(full_line)
        stripped = body.strip()
        if not stripped or stripped.startswith(";") or stripped.startswith("#"):
            out_lines.append(full_line)
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped[1:-1].strip().lower()
            out_lines.append(full_line)
            continue
        if "=" not in body:
            out_lines.append(full_line)
            continue

        eq_idx = body.index("=")
        lhs = body[:eq_idx]
        rhs = body[eq_idx + 1 :]
        key_name = lhs.strip()
        key_lower = key_name.lower()
        old_val = rhs.strip()

        # Preserve whitespace immediately after '='
        leading_ws_len = len(rhs) - len(rhs.lstrip(" \t"))
        leading_ws = rhs[:leading_ws_len]

        new_val: str | None = None
        if mode == "core_ini":
            if current_section in CORE_INI_DUMP_SECTIONS:
                if key_lower in {"ip", "host", "server", "addr", "address"}:
                    if old_val != LOCAL_LOOPBACK_IP:
                        new_val = LOCAL_LOOPBACK_IP
                elif key_lower == "url":
                    if old_val != LOCAL_DISABLED_URL:
                        new_val = LOCAL_DISABLED_URL
                elif _value_contains_nonlocal_network(old_val):
                    new_val = (
                        LOCAL_DISABLED_URL
                        if ("://" in old_val or "www." in old_val.lower())
                        else LOCAL_LOOPBACK_IP
                    )
            elif current_section in CORE_INI_DOWNLOAD_SECTIONS:
                if key_lower in {"url", "server", "host"} or _value_contains_nonlocal_network(old_val):
                    if old_val != LOCAL_DISABLED_URL:
                        new_val = LOCAL_DISABLED_URL
        elif mode == "config_ini":
            if current_section == "launch":
                if key_lower in CONFIG_INI_LAUNCH_URL_KEYS or _value_contains_nonlocal_network(old_val):
                    if old_val != LOCAL_DISABLED_URL:
                        new_val = LOCAL_DISABLED_URL
        elif mode == "gamewave_url":
            if current_section == "internetshortcut" and key_lower == "url":
                if old_val != LOCAL_DISABLED_URL:
                    new_val = LOCAL_DISABLED_URL
        else:
            raise SanitizationError(f"Unknown sanitization mode: {mode!r}")

        if new_val is not None:
            records.append(
                SanitizationRecord(
                    file=rel_name,
                    section=current_section,
                    key=key_name,
                    line=line_no,
                    old_value=old_val,
                    new_value=new_val,
                    applied=applied,
                )
            )
            out_lines.append(f"{lhs}={leading_ws}{new_val}{eol}")
        else:
            out_lines.append(full_line)

    new_bytes = "".join(out_lines).encode(encoding)
    return new_bytes, records


def build_local_server_list_bytes(
    *,
    data_index_crc32_u32: int,
    login_port: int = DEFAULT_LOGIN_PORT,
    game_port: int = DEFAULT_GAME_PORT,
    server_name: str = DEFAULT_SERVER_NAME,
) -> bytes:
    """Generate a loopback-only (127.0.0.1) ServerList.txt including [Version] CRC."""
    if not (1 <= login_port <= 65535):
        raise SanitizationError(f"Invalid login_port: {login_port}")
    if not (1 <= game_port <= 65535):
        raise SanitizationError(f"Invalid game_port: {game_port}")
    if _value_contains_nonlocal_network(server_name):
        raise SanitizationError(
            f"Refusing server_name containing non-local URL/IP token: {server_name!r}"
        )
    if "\n" in server_name or "\r" in server_name:
        raise SanitizationError("server_name must not contain newline characters")

    content = (
        "[Version]\r\n"
        f"CRC={data_index_crc32_u32:08x}\r\n"
        "\r\n"
        "[ServerList]\r\n"
        "count=1\r\n"
        f"name1={server_name}\r\n"
        "index1=1\r\n"
        f"ip1={LOCAL_LOOPBACK_IP}\r\n"
        f"port1={game_port}\r\n"
        "\r\n"
        "[recommendserver]\r\n"
        f"name={server_name}\r\n"
        "\r\n"
        "[loginserver]\r\n"
        f"ip={LOCAL_LOOPBACK_IP}\r\n"
        f"port={login_port}\r\n"
    )
    return content.encode("utf-8")


def _is_configurable_text_candidate(rel_path: str, raw: bytes) -> bool:
    """Return True if the file should be scanned by the residual public network scanner."""
    name_lower = Path(rel_path).name.lower()
    if name_lower in BINARY_TEXT_EXTENSION_EXCLUSIONS:
        return False
    suffix_lower = Path(rel_path).suffix.lower()
    if suffix_lower not in CONFIGURABLE_TEXT_EXTENSIONS:
        return False
    # Skip genuinely binary files containing NUL bytes (never rewrite or mis-scan binaries)
    if b"\x00" in raw:
        return False
    return True


def scan_text_bytes_for_public_network(rel_path: str, raw: bytes) -> list[ResidualNetworkFinding]:
    """Scan configurable text bytes for any non-local URL, bare www domain, or non-loopback IPv4."""
    text, _encoding = _decode_text_preserve_encoding(raw)
    findings: list[ResidualNetworkFinding] = []

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        url_spans: list[tuple[int, int]] = []
        for m in URL_PATTERN.finditer(line):
            url_str = m.group(0)
            url_spans.append((m.start(), m.end()))
            if not _url_is_local(url_str):
                findings.append(
                    ResidualNetworkFinding(
                        file=rel_path,
                        line=line_no,
                        kind="non_local_url",
                        match=url_str,
                        excerpt=stripped[:160],
                    )
                )

        def _inside_url(start: int, end: int) -> bool:
            return any(u0 <= start and end <= u1 for u0, u1 in url_spans)

        for m in BARE_WWW_PATTERN.finditer(line):
            if _inside_url(m.start(), m.end()):
                continue
            findings.append(
                ResidualNetworkFinding(
                    file=rel_path,
                    line=line_no,
                    kind="bare_public_domain",
                    match=m.group(0),
                    excerpt=stripped[:160],
                )
            )

        for m in IPV4_PATTERN.finditer(line):
            if _inside_url(m.start(), m.end()):
                continue
            ip_str = m.group(1)
            if _is_valid_ipv4(ip_str) and not _is_local_ip_token(ip_str):
                findings.append(
                    ResidualNetworkFinding(
                        file=rel_path,
                        line=line_no,
                        kind="non_local_ipv4",
                        match=ip_str,
                        excerpt=stripped[:160],
                    )
                )

    return findings


def scan_directory_configurable_texts(
    root_dir: Path,
    *,
    overrides: dict[str, bytes] | None = None,
) -> tuple[list[str], list[ResidualNetworkFinding]]:
    """Recursively scan all configurable text files under root_dir for residual public URLs/IPs.

    `overrides` maps normalized POSIX relpaths (lowercase keys) to in-memory byte buffers
    (used for dry-run simulation without writing to disk).
    """
    override_map = {k.replace("\\", "/").lower(): v for k, v in (overrides or {}).items()}
    seen_override_keys: set[str] = set()
    scanned_files: list[str] = []
    findings: list[ResidualNetworkFinding] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            full_path = Path(dirpath) / fname
            if full_path.is_symlink():
                continue
            rel_posix = full_path.relative_to(root_dir).as_posix()
            rel_key = rel_posix.lower()
            if rel_key in override_map:
                raw = override_map[rel_key]
                seen_override_keys.add(rel_key)
            else:
                raw = full_path.read_bytes()
            if not _is_configurable_text_candidate(rel_posix, raw):
                continue
            scanned_files.append(rel_posix)
            findings.extend(scan_text_bytes_for_public_network(rel_posix, raw))

    # Also scan any virtual files in overrides that do not exist in root_dir yet (e.g., ServerList.txt in dry-run)
    for orig_rel, raw in sorted((overrides or {}).items()):
        norm_rel = orig_rel.replace("\\", "/")
        if norm_rel.lower() in seen_override_keys:
            continue
        if not _is_configurable_text_candidate(norm_rel, raw):
            continue
        scanned_files.append(norm_rel)
        findings.extend(scan_text_bytes_for_public_network(norm_rel, raw))

    return scanned_files, findings


# ---------------------------------------------------------------------------
# Primary-stream-only file copy & ADS verification (never copies Zone.Identifier)
# ---------------------------------------------------------------------------


def copy_primary_stream_no_overwrite(src: Path, dst: Path) -> dict[str, Any]:
    """Copy ONLY the primary file stream (::$DATA) via raw open('rb')->open('xb').

    Because standard file open on the bare path reads only the primary stream and
    writes a brand-new file with 'xb', NTFS Alternate Data Streams such as
    ':Zone.Identifier' are NEVER copied or preserved.
    """
    if src.is_symlink():
        raise StagerError(f"Refusing to copy symlink from baseline/candidate: {src}")
    if ":" in dst.name:
        raise PathSafetyError(f"Refusing ADS filename in destination: {dst}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256()
    crc = 0
    total = 0
    with open(src, "rb") as sf, open(dst, "xb") as df:
        while True:
            chunk = sf.read(STREAM_CHUNK_SIZE)
            if not chunk:
                break
            df.write(chunk)
            total += len(chunk)
            sha.update(chunk)
            crc = zlib.crc32(chunk, crc)
    crc_u32 = crc & 0xFFFFFFFF
    return {
        "size": total,
        "crc32_u32": crc_u32,
        "crc32_hex": f"0x{crc_u32:08x}",
        "crc32_decimal": str(crc_u32),
        "sha256": sha.hexdigest(),
    }


def verify_no_zone_identifier_ads(root_dir: Path) -> dict[str, Any]:
    """Verify no staged file carries a Zone.Identifier ADS (best-effort on Windows NTFS)."""
    checked = 0
    detected: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            full_path = Path(dirpath) / fname
            checked += 1
            if os.name == "nt":
                ads_probe = f"{os.fspath(full_path)}:Zone.Identifier"
                try:
                    if os.path.exists(ads_probe):
                        detected.append(full_path.relative_to(root_dir).as_posix())
                except OSError:
                    pass
    return {
        "ok": len(detected) == 0,
        "platform": os.name,
        "checked_files": checked,
        "ads_detected": detected,
    }


def _prepare_sanitized_configs(
    base_dir: Path,
    *,
    data_index_crc32_u32: int,
    login_port: int,
    game_port: int,
    server_name: str,
    applied: bool,
) -> tuple[dict[str, bytes], list[SanitizationRecord], dict[str, Any]]:
    """Build sanitized bytes for core.ini, config.ini, GameWave.url (if present), and ServerList.txt."""
    rewritten: dict[str, bytes] = {}
    all_records: list[SanitizationRecord] = []

    core_path = base_dir / "core.ini"
    core_new, core_recs = _rewrite_ini_lines(
        "core.ini", core_path.read_bytes(), mode="core_ini", applied=applied
    )
    rewritten["core.ini"] = core_new
    all_records.extend(core_recs)

    cfg_path = base_dir / "config.ini"
    cfg_new, cfg_recs = _rewrite_ini_lines(
        "config.ini", cfg_path.read_bytes(), mode="config_ini", applied=applied
    )
    rewritten["config.ini"] = cfg_new
    all_records.extend(cfg_recs)

    gw_path = base_dir / "GameWave.url"
    gw_present = gw_path.is_file()
    if gw_present:
        gw_new, gw_recs = _rewrite_ini_lines(
            "GameWave.url", gw_path.read_bytes(), mode="gamewave_url", applied=applied
        )
        rewritten["GameWave.url"] = gw_new
        all_records.extend(gw_recs)

    server_list_bytes = build_local_server_list_bytes(
        data_index_crc32_u32=data_index_crc32_u32,
        login_port=login_port,
        game_port=game_port,
        server_name=server_name,
    )
    rewritten["ServerList.txt"] = server_list_bytes

    meta = {
        "ok": True,
        "sanitized_files": [k for k in ("core.ini", "config.ini", "GameWave.url") if k in rewritten],
        "gamewave_url_present": gw_present,
        "server_list_generated": True,
        "server_list_loopback_only": True,
        "server_list_login_port": login_port,
        "server_list_game_port": game_port,
        "server_list_version_crc_decimal": str(data_index_crc32_u32),
        "rewrite_count": len(all_records),
        "applied": applied,
    }
    return rewritten, all_records, meta


# ---------------------------------------------------------------------------
# Main orchestrator: dry-run & isolated staging with failure cleanup
# ---------------------------------------------------------------------------


def _cleanup_created_dir(output_dir: Path) -> bool:
    """Remove a newly created incomplete staging directory on failure."""
    if output_dir.exists():
        shutil.rmtree(output_dir)
        return not output_dir.exists()
    return True


def run_stage_or_dry_run(
    *,
    base_dir: Path,
    candidate_resource: Path,
    candidate_data_index: Path,
    output_dir: Path,
    stage: bool = False,
    candidate_dir: Path | None = None,
    workspace_root: Path | None = None,
    login_port: int = DEFAULT_LOGIN_PORT,
    game_port: int = DEFAULT_GAME_PORT,
    server_name: str = DEFAULT_SERVER_NAME,
) -> dict[str, Any]:
    """Run static validation (default read-only dry-run) or isolated staging (--stage)."""
    timestamp = datetime.now(timezone.utc).isoformat()
    warnings: list[str] = [PLAYABILITY_NOTICE]
    errors: list[str] = []
    checks: dict[str, Any] = {}
    hashes: dict[str, Any] = {
        "base_client": {},
        "candidates": {},
        "staged_key_files": {},
    }
    sanitizations: list[dict[str, Any]] = []
    created_output_dir = False
    cleanup_performed = False

    def _build_report(*, ok: bool, static_stage_ok: bool) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "mode": "stage" if stage else "dry_run",
            "ok": ok,
            "static_stage_ok": static_stage_ok,
            "playable_claim": False,
            "playability_notice": PLAYABILITY_NOTICE,
            "timestamp": timestamp,
            "base_dir": str(base_dir),
            "candidate_resource_path": str(candidate_resource),
            "candidate_data_index_path": str(candidate_data_index),
            "candidates": {
                "resource_data": str(candidate_resource),
                "data_index": str(candidate_data_index),
            },
            "output_dir": str(output_dir),
            "checks": checks,
            "hashes": hashes,
            "sanitizations": sanitizations,
            "warnings": warnings,
            "errors": errors,
            "cleanup_performed": cleanup_performed,
        }

    try:
        # Step 1: Path safety guards (non-overwrite, forbidden dirs, non-nesting)
        path_check = validate_staging_paths(
            base_dir=base_dir,
            candidate_resource=candidate_resource,
            candidate_data_index=candidate_data_index,
            output_dir=output_dir,
            candidate_dir=candidate_dir,
            workspace_root=workspace_root,
        )
        checks["path_safety"] = path_check

        # Step 2: Baseline client read-only inventory & static PE header check
        base_check, base_hashes, base_warnings = inspect_base_client(base_dir)
        checks["base_client_files"] = base_check
        hashes["base_client"] = base_hashes
        warnings.extend(base_warnings)
        if not base_check["ok"]:
            raise StagerError(
                f"Baseline directory {base_dir} is missing required file(s): "
                + ", ".join(base_check["required_missing"])
            )

        # Step 3: Candidate Resource.data static validation
        res_check, res_hashes, _res_summary, res_records = validate_candidate_resource_data(
            candidate_resource
        )
        checks["candidate_resource_data"] = res_check
        hashes["candidates"]["Resource.data"] = res_hashes

        # Step 4: Candidate Data.index.txt strict parsing via build_myhero_data_index.py
        idx_check, idx_hashes, parsed_idx = validate_candidate_data_index(candidate_data_index)
        checks["candidate_data_index"] = idx_check
        hashes["candidates"]["Data.index.txt"] = idx_hashes

        # Step 5: Cross-check candidate record count and c0..c6 exact equality
        xcheck = cross_check_candidates(res_records, parsed_idx)
        checks["candidate_cross_check"] = xcheck

        # Step 6: Prepare sanitized config payloads in memory
        rewritten_configs, san_records, san_meta = _prepare_sanitized_configs(
            base_dir,
            data_index_crc32_u32=idx_hashes["crc32_u32"],
            login_port=login_port,
            game_port=game_port,
            server_name=server_name,
            applied=stage,
        )
        sanitizations.extend(asdict(r) for r in san_records)
        checks["config_sanitization"] = san_meta

        # Dry-run mode: simulate residual public network scan in memory, write NOTHING to disk
        if not stage:
            scanned_files, findings = scan_directory_configurable_texts(
                base_dir, overrides=rewritten_configs
            )
            checks["residual_public_network_scan"] = {
                "ok": len(findings) == 0,
                "simulated_in_memory": True,
                "scanned_file_count": len(scanned_files),
                "scanned_files": scanned_files,
                "finding_count": len(findings),
                "findings": [asdict(f) for f in findings],
            }
            if findings:
                raise SanitizationError(
                    f"Residual non-local URL/IP detected in {len(findings)} location(s) during dry-run: "
                    f"{findings[0].file}:{findings[0].line} ({findings[0].kind}: {findings[0].match})"
                )
            checks["dry_run_read_only"] = {
                "ok": True,
                "writes_performed": 0,
                "note": "No directory or file was created (--dry-run).",
            }
            return _build_report(ok=True, static_stage_ok=False)

        # Step 7 (--stage): Create brand-new output_dir atomically and copy isolated baseline
        output_dir.parent.mkdir(parents=True, exist_ok=True)
        os.mkdir(output_dir)
        created_output_dir = True

        copied_base_files = 0
        rewritten_lower = {k.lower(): k for k in rewritten_configs}

        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames.sort()
            filenames.sort()
            cur_dir = Path(dirpath)
            rel_dir = cur_dir.relative_to(base_dir)
            if rel_dir != Path("."):
                (output_dir / rel_dir).mkdir(parents=True, exist_ok=True)
            for fname in filenames:
                src_file = cur_dir / fname
                rel_posix = src_file.relative_to(base_dir).as_posix()
                rel_lower = rel_posix.lower()

                # Skip baseline Resource.data / Data.index.txt / ServerList.txt (supplied by candidates / generator)
                if rel_dir == Path(".") and fname.lower() in REPLACED_STAGE_FILENAMES:
                    continue
                # Skip files that will be written directly from sanitized buffers
                if rel_lower in rewritten_lower:
                    continue

                dst_file = output_dir / rel_dir / fname
                copy_primary_stream_no_overwrite(src_file, dst_file)
                copied_base_files += 1

        # Step 8: Write sanitized text configs & loopback-only ServerList.txt (atomic 'xb')
        for rel_name, payload_bytes in rewritten_configs.items():
            dst_cfg = output_dir / rel_name
            dst_cfg.parent.mkdir(parents=True, exist_ok=True)
            with open(dst_cfg, "xb") as fh:
                fh.write(payload_bytes)

        # Step 9: Copy candidate Resource.data and Data.index.txt into output_dir (primary stream only)
        staged_res_hash = copy_primary_stream_no_overwrite(
            candidate_resource, output_dir / "Resource.data"
        )
        staged_idx_hash = copy_primary_stream_no_overwrite(
            candidate_data_index, output_dir / "Data.index.txt"
        )

        # Step 10: Verify zero Zone.Identifier ADS on staged files
        ads_check = verify_no_zone_identifier_ads(output_dir)
        checks["ads_clean"] = ads_check
        if not ads_check["ok"]:
            raise StagerError(
                "NTFS Zone.Identifier ADS detected on staged file(s): "
                + ", ".join(ads_check["ads_detected"])
            )

        # Step 11: Post-rewrite recursive scan of ALL configurable text files in output_dir
        scanned_files, findings = scan_directory_configurable_texts(output_dir)
        checks["residual_public_network_scan"] = {
            "ok": len(findings) == 0,
            "simulated_in_memory": False,
            "scanned_file_count": len(scanned_files),
            "scanned_files": scanned_files,
            "finding_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        if findings:
            raise SanitizationError(
                f"Residual non-local URL/IP detected after rewrite in {len(findings)} location(s): "
                f"{findings[0].file}:{findings[0].line} ({findings[0].kind}: {findings[0].match})"
            )

        # Step 12: Verify staged output integrity (candidates match + PE binaries untouched)
        staged_myheroes_hash = hash_file_streaming(output_dir / "MyHeroes.exe")
        staged_engine_hash = hash_file_streaming(output_dir / "EngineCore.dll")
        staged_server_list_hash = hash_file_streaming(output_dir / "ServerList.txt")
        staged_core_hash = hash_file_streaming(output_dir / "core.ini")
        staged_config_hash = hash_file_streaming(output_dir / "config.ini")

        hashes["staged_key_files"] = {
            "Resource.data": staged_res_hash,
            "Data.index.txt": staged_idx_hash,
            "MyHeroes.exe": staged_myheroes_hash,
            "EngineCore.dll": staged_engine_hash,
            "ServerList.txt": staged_server_list_hash,
            "core.ini": staged_core_hash,
            "config.ini": staged_config_hash,
        }
        if (output_dir / "GameWave.url").is_file():
            hashes["staged_key_files"]["GameWave.url"] = hash_file_streaming(
                output_dir / "GameWave.url"
            )

        integrity_ok = (
            staged_res_hash["sha256"] == res_hashes["sha256"]
            and staged_idx_hash["sha256"] == idx_hashes["sha256"]
            and staged_myheroes_hash["sha256"] == base_hashes["MyHeroes.exe"]["sha256"]
            and staged_engine_hash["sha256"] == base_hashes["EngineCore.dll"]["sha256"]
        )
        checks["staged_output_integrity"] = {
            "ok": integrity_ok,
            "copied_base_file_count": copied_base_files,
            "candidate_resource_sha256_match": staged_res_hash["sha256"] == res_hashes["sha256"],
            "candidate_data_index_sha256_match": staged_idx_hash["sha256"] == idx_hashes["sha256"],
            "pe_binaries_unmodified": (
                staged_myheroes_hash["sha256"] == base_hashes["MyHeroes.exe"]["sha256"]
                and staged_engine_hash["sha256"] == base_hashes["EngineCore.dll"]["sha256"]
            ),
        }
        if not integrity_ok:
            raise StagerError("Post-stage SHA256 integrity verification failed")

        # Step 13: Write validation_report.json atomically inside output_dir
        report = _build_report(ok=True, static_stage_ok=True)
        report_path = output_dir / "validation_report.json"
        report_bytes = (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        with open(report_path, "xb") as fh:
            fh.write(report_bytes)
        return report

    except Exception as exc:
        errors.append(f"{type(exc).__name__}: {exc}")
        if created_output_dir:
            try:
                cleanup_performed = _cleanup_created_dir(output_dir)
            except OSError as cleanup_exc:
                errors.append(f"CleanupError: {cleanup_exc}")
        return _build_report(ok=False, static_stage_ok=False)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Isolated test-client stager and static validator for MyHero ('疯狂勇士'). "
            "Defaults to strictly read-only --dry-run; pass --stage to create a new isolated directory."
        )
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=DEFAULT_BASE_DIR,
        help=f"Read-only baseline installation directory (default: {DEFAULT_BASE_DIR}).",
    )
    parser.add_argument(
        "--candidate-dir",
        type=Path,
        default=None,
        help="Optional directory containing candidate Resource.data and Data.index.txt.",
    )
    parser.add_argument(
        "--candidate-resource",
        type=Path,
        default=None,
        help="Path to candidate Resource.data (overrides --candidate-dir/Resource.data).",
    )
    parser.add_argument(
        "--candidate-data-index",
        type=Path,
        default=None,
        help="Path to candidate Data.index.txt (overrides --candidate-dir/Data.index.txt).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help=(
            "Brand-new isolated output directory (e.g. artifacts/myhero_isolated_test_client_v1). "
            "Must not exist and must not target any protected directory."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Read-only validation and planned sanitization report (default).",
    )
    mode.add_argument(
        "--stage",
        action="store_true",
        help="Explicit opt-in to create output-dir, stage isolated copy, sanitize configs, and write validation_report.json.",
    )
    parser.add_argument(
        "--login-port",
        type=int,
        default=DEFAULT_LOGIN_PORT,
        help=f"Loopback loginserver port for generated ServerList.txt (default: {DEFAULT_LOGIN_PORT}).",
    )
    parser.add_argument(
        "--game-port",
        type=int,
        default=DEFAULT_GAME_PORT,
        help=f"Loopback gameserver port for generated ServerList.txt (default: {DEFAULT_GAME_PORT}).",
    )
    parser.add_argument(
        "--server-name",
        default=DEFAULT_SERVER_NAME,
        help=f"Server display name for generated ServerList.txt (default: {DEFAULT_SERVER_NAME!r}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full machine-readable validation_report JSON to stdout.",
    )
    return parser


def _format_human_summary(report: dict[str, Any]) -> str:
    lines = [
        f"MyHero Isolated Test Client Stager [{report['mode']}]",
        f"  ok                  : {report['ok']}",
        f"  static_stage_ok     : {report['static_stage_ok']}",
        f"  playable_claim      : {report['playable_claim']}",
        f"  notice              : {report['playability_notice']}",
        f"  base_dir            : {report['base_dir']}",
        f"  candidate_resource  : {report['candidate_resource_path']}",
        f"  candidate_data_index: {report['candidate_data_index_path']}",
        f"  output_dir          : {report['output_dir']}",
        f"  sanitizations       : {len(report['sanitizations'])}",
        f"  cleanup_performed   : {report['cleanup_performed']}",
    ]
    cand_res = report["checks"].get("candidate_resource_data")
    if cand_res:
        lines.append(
            f"  Resource.data       : size={cand_res['file_size']:,} crc32={cand_res['crc32_hex']} "
            f"records={cand_res['primary_count']} sha256={cand_res['sha256'][:16]}..."
        )
    cand_idx = report["checks"].get("candidate_data_index")
    if cand_idx:
        lines.append(
            f"  Data.index.txt      : size={cand_idx['file_size']:,} crc32={cand_idx['crc32_hex']} "
            f"(dec={cand_idx['crc32_decimal']}) sha256={cand_idx['sha256'][:16]}..."
        )
    if report["warnings"]:
        lines.append("  warnings:")
        for w in report["warnings"]:
            lines.append(f"    - {w}")
    if report["errors"]:
        lines.append("  errors:")
        for e in report["errors"]:
            lines.append(f"    - {e}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    candidate_resource = args.candidate_resource
    candidate_data_index = args.candidate_data_index
    if args.candidate_dir is not None:
        if candidate_resource is None:
            candidate_resource = args.candidate_dir / "Resource.data"
        if candidate_data_index is None:
            candidate_data_index = args.candidate_dir / "Data.index.txt"

    if candidate_resource is None or candidate_data_index is None:
        parser.error(
            "Provide --candidate-dir OR both --candidate-resource and --candidate-data-index."
        )

    report = run_stage_or_dry_run(
        base_dir=args.base_dir,
        candidate_resource=candidate_resource,
        candidate_data_index=candidate_data_index,
        output_dir=args.output_dir,
        stage=bool(args.stage),
        candidate_dir=args.candidate_dir,
        login_port=args.login_port,
        game_port=args.game_port,
        server_name=args.server_name,
    )

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(_format_human_summary(report))
        if not report["ok"]:
            for err in report["errors"]:
                print(f"Error: {err}", file=sys.stderr)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
