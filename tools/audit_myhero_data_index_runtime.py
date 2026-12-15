#!/usr/bin/env python3
"""Offline, read-only byte evidence and PF01/Data.index checks for two MyHero builds.

Byte matches establish artifact identity and instruction anchors, not execution or
complete reachability. Candidate success still requires independent payload/tail
provenance; LZMA output length and the stored-prefix CRC do not authenticate tail4.
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from . import build_myhero_data_index as index_format
else:
    import build_myhero_data_index as index_format


ROOT = Path(__file__).resolve().parents[1]
APP_DIRS = {
    "sina": Path("artifacts/myhero_official_sina_extracted/app"),
    "legacy": Path("artifacts/myhero_client_extracted/app"),
}
DLL_HASHES = {
    "sina": "90a79ae9c5ea9755aee2cdf766ea77cc01f5a18c4c140b26456a2536f8965984",
    "legacy": "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00",
}
VERSION_BY_HASH = {digest: version for version, digest in DLL_HASHES.items()}
ENTRY_FIELDS = {
    "entry_size": 0x3C,
    "tail4": 0x1C,
    "chunk_vector": 0x20,
    "chunk_vector_end": 0x38,
    "group_id": 0x38,
    "flag_a": 0x3A,
    "flag_b": 0x3B,
}
MANAGER_FIELDS = {"entries": 0xA0, "names": 0xE8, "optional_map": 0x100}
PRIMARY_COUNT = 6426
STARTUP_TEXTURE = b"AllSmallTextures.120336759"
STARTUP_TEXTURE_KEY = (zlib.crc32(STARTUP_TEXTURE.lower()), zlib.crc32(STARTUP_TEXTURE.upper()))

# Exact, file-backed instruction spans. The Sina vtable slot is a data dword.
# The Chinese audit report records instruction semantics and control flow.
EVIDENCE = {
    "sina": {
        "handoff_start_slot": (0x10329df9, "c74604109a3210"),
        "handoff_login_slot": (0x10329e00, "c74608f0903210"),
        "init_calls_setup": (0x10329ed2, "e8d9f3ffff"),
        "setup_loads_resource_init_slot": (0x1032946d, "8b02"),
        "resource_init_vtable_slot": (0x10851ff4, "b0170010"),
        "read_expected_crc": (0x10001a2e, "ff15e0e07c10"),
        "compare_index_crc": (0x10001ac4, "3b45ec"),
        "entry_vector_argument": (0x10001b69, "8db7a0000000"),
        "optional_map_argument": (0x10001b70, "8d9700010000"),
        "name_table_argument": (0x10001b76, "8d8fe8000000"),
        "parse_call": (0x10001b7d, "e89eeb0000"),
        "open_archive_call": (0x10001c1f, "e86c050000"),
        "merge_call": (0x10001c46, "e805080000"),
        "startup_texture_load": (0x10001c6b, "e8c0be0000"),
        "startup_texture_resource_read": (0x1000db5e, "e86d5dffff"),
        "parse_tail4": (0x10010974, "8b443e1c"),
        "parse_chunk_threshold": (0x10010989, "3d00000100"),
        "parse_chunk_store": (0x100109e7, "890a"),
        "parse_group": (0x10010a3b, "66898c2488000000"),
        "parse_flag_a": (0x10010a47, "8894248a000000"),
        "parse_flag_b": (0x10010a55, "88842493000000"),
        "parse_entry_push": (0x10010a5d, "e8ae0a0000"),
        "parse_empty_names_jump": (0x10010ae6, "0f8403010000"),
        "parse_no_optional_map_jump": (0x10010bf5, "0f84b0010000"),
        "parse_optional_map_values": (0x10010d58, "e8430b0000"),
        "valid_archive_fast_path": (0x1000227c, "7450"),
        "recovery_scan_call": (0x100022fe, "e8bdeb0000"),
        "recovery_write_call": (0x1000232a, "e8e1e00000"),
        "create_archive_write_call": (0x10002168, "e8a3e20000"),
        "merge_external_lookup": (0x1000264b, "e8b0560000"),
        "merge_hit_branch": (0x10002689, "0f85fe000000"),
        "merge_erase_internal": (0x1000276d, "834710e4"),
        "merge_internal_lookup": (0x100028a4, "e8e7540000"),
        "merge_compare_c3": (0x10002906, "3b480c"),
        "merge_compare_c4": (0x1000290e, "3b5010"),
        "merge_compare_c2": (0x10002916, "3b4808"),
        "merge_equal_branch": (0x10002919, "0f84b8010000"),
        "queue_flag_b": (0x100029aa, "0fb6433b"),
        "queue_flag_a": (0x100029ae, "0fb64b3a"),
        "queue_chunk_vector": (0x10002a1f, "8d4320"),
        "queue_tail4": (0x10002a48, "8b431c"),
        "queue_submit": (0x10002a7b, "ffd2"),
        "merge_free_list_cleanup": (0x10002bce, "e80d0b0000"),
        "download_complete_commit": (0x1000343a, "e811020000"),
        "download_commit_write_call": (0x100036c9, "e842cd0000"),
        "download_commit_count_branch": (0x100036bb, "7514"),
        "local_read_hit_branch": (0x10003a5e, "0f85bc000000"),
        "subpackage_fallback": (0x10003a99, "e842990000"),
        "missing_resource_download": (0x10003b06, "e845e4ffff"),
        "compressed_read_tail4": (0x10003b69, "8b481c"),
        "local_lzma_call": (0x10003b93, "e828c10000"),
        "raw_read_tail4": (0x10003c16, "8b511c"),
        "short_raw_read_tail4": (0x10003c27, "83c01c"),
        "subpackage_group": (0x1000d3fc, "0fb77b38"),
        "subpackage_group_bounds": (0x1000d407, "7209"),
        "subpackage_flag_b": (0x1000d412, "807b3b28"),
        "subpackage_name_lookup": (0x1000d423, "e8687effff"),
        "sync_download_chunk_vector": (0x1000204c, "8d5620"),
        "sync_download_tail4": (0x10002064, "8b461c"),
        "prefetch_optional_map": (0x10002d4b, "8db700010000"),
        "prefetch_map_miss_branch": (0x10002d78, "0f84b0000000"),
        "prefetch_dependency_ordinal": (0x10002db4, "8b3cb2"),
        "check_optional_map": (0x1000438b, "8db700010000"),
        "check_map_miss_branch": (0x100043b9, "7422"),
        "check_primary_resource": (0x100043e8, "e853feffff"),
        "check_dependency_ordinal": (0x10004410, "8b3499"),
        "group_enumeration_names": (0x1000458f, "8b8ef8000000"),
        "group_enumeration_empty_branch": (0x100045b3, "0f849d000000"),
        "group_enumeration_group_id": (0x100046df, "0fb7541838"),
        "archive_set_end_of_file": (0x100106a5, "ff1518e17c10"),
    },
    "legacy": {
        "setup_calls_resource_init_slot": (0x1032a3cf, "ffd0"),
        "entry_vector_argument": (0x10001b59, "8db7a0000000"),
        "optional_map_argument": (0x10001b60, "8d9700010000"),
        "name_table_argument": (0x10001b66, "8d8fe8000000"),
        "parse_call": (0x10001b6d, "e89eea0000"),
        "open_archive_call": (0x10001c0f, "e86c050000"),
        "merge_call": (0x10001c36, "e805080000"),
        "startup_texture_load": (0x10001c5b, "e840bd0000"),
        "parse_tail4": (0x10010864, "8b443e1c"),
        "parse_chunk_threshold": (0x10010879, "3d00000100"),
        "parse_chunk_store": (0x100108d7, "890a"),
        "parse_group": (0x1001092b, "66898c2488000000"),
        "parse_flag_a": (0x10010937, "8894248a000000"),
        "parse_flag_b": (0x10010945, "88842493000000"),
        "parse_empty_names_jump": (0x100109d6, "0f8403010000"),
        "parse_no_optional_map_jump": (0x10010ae5, "0f84b0010000"),
        "parse_optional_map_values": (0x10010c48, "e8430b0000"),
        "recovery_scan_call": (0x100022ee, "e8bdea0000"),
        "recovery_write_call": (0x1000231a, "e8e1df0000"),
        "merge_hit_branch": (0x10002679, "0f85fe000000"),
        "merge_erase_internal": (0x1000275d, "834710e4"),
        "merge_compare_c3": (0x100028f6, "3b480c"),
        "merge_compare_c4": (0x100028fe, "3b5010"),
        "merge_compare_c2": (0x10002906, "3b4808"),
        "merge_equal_branch": (0x10002909, "0f84b8010000"),
        "queue_flag_b": (0x1000299a, "0fb6433b"),
        "queue_flag_a": (0x1000299e, "0fb64b3a"),
        "queue_chunk_vector": (0x10002a0f, "8d4320"),
        "queue_tail4": (0x10002a38, "8b431c"),
        "download_commit_write_call": (0x100036a9, "e852cc0000"),
        "subpackage_fallback": (0x10003a79, "e8b2970000"),
        "compressed_read_tail4": (0x10003b49, "8b481c"),
        "raw_read_tail4": (0x10003bf6, "8b511c"),
        "subpackage_group": (0x1000d24c, "0fb77b38"),
        "subpackage_flag_b": (0x1000d262, "807b3b28"),
        "subpackage_name_lookup": (0x1000d273, "e81880ffff"),
        "prefetch_optional_map": (0x10002d3b, "8db700010000"),
        "prefetch_dependency_ordinal": (0x10002da4, "8b3cb2"),
        "check_optional_map": (0x1000436b, "8db700010000"),
        "check_dependency_ordinal": (0x100043f0, "8b3499"),
        "group_enumeration_names": (0x1000456f, "8b8ef8000000"),
        "group_enumeration_group_id": (0x100046bf, "0fb7541838"),
    },
}


def checked_path(path: Path) -> Path:
    resolved = path.resolve()
    for name in (*path.parts, *resolved.parts):
        name = name.casefold()
        if name.startswith("myhero_experimental_repack_6426_v") or name in {
            "repack_myhero_resources.py",
            "test_myhero_resource_repacker.py",
        }:
            raise ValueError(f"Path is excluded from this audit: {path}")
    return resolved


def pe32_layout(data: bytes) -> tuple[int, tuple[tuple[int, int, int], ...]]:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Expected an MZ header")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset < 64 or pe_offset + 24 > len(data):
        raise ValueError("Truncated or invalid PE header")
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("Expected a PE signature")
    machine, count = struct.unpack_from("<HH", data, pe_offset + 4)
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    optional = pe_offset + 24
    if optional + optional_size > len(data):
        raise ValueError("Truncated optional header")
    if machine != 0x14C or optional_size < 32 or struct.unpack_from("<H", data, optional)[0] != 0x10B:
        raise ValueError("Expected an x86 PE32 image")
    image_base = struct.unpack_from("<I", data, optional + 28)[0]
    section_table = optional + optional_size
    if section_table + count * 40 > len(data):
        raise ValueError("Truncated section table")
    sections = []
    for index in range(count):
        _, rva, raw_size, raw_offset = struct.unpack_from("<4I", data, section_table + index * 40 + 8)
        if raw_size and raw_offset + raw_size > len(data):
            raise ValueError("Truncated raw section")
        sections.append((rva, raw_size, raw_offset))
    return image_base, tuple(sections)


def pe_file_offset(va: int, size: int, image_base: int, sections: tuple) -> int:
    if size <= 0:
        raise ValueError("VA span must have a positive size")
    for rva, raw_size, raw_offset in sections:
        delta = va - image_base - rva
        if 0 <= delta and delta + size <= raw_size:
            return raw_offset + delta
    raise ValueError(f"VA range {va:#010x}+{size} is not backed by a PE section")


def inspect_dll(path: Path) -> dict:
    data = checked_path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    version = VERSION_BY_HASH.get(digest)
    result = {"sha256": digest, "size": len(data), "version": version, "evidence": {}}
    if version is None:
        return result
    image_base, sections = pe32_layout(data)
    result["image_base"] = f"{image_base:#010x}"
    for label, (va, expected) in EVIDENCE[version].items():
        length = len(expected) // 2
        offset = pe_file_offset(va, length, image_base, sections)
        actual = data[offset:offset + length].hex()
        result["evidence"][label] = {
            "va": f"{va:#010x}",
            "file_offset": offset,
            "bytes": actual,
            "matches": actual == expected,
        }
        raw = bytes.fromhex(actual)
        # Decode only closed rel32/rel8 forms; never execute or load the DLL.
        displacement = None
        if len(raw) == 5 and raw[0] in (0xE8, 0xE9):
            displacement = struct.unpack_from("<i", raw, 1)[0]
        elif len(raw) == 6 and raw[0] == 0x0F and 0x80 <= raw[1] <= 0x8F:
            displacement = struct.unpack_from("<i", raw, 2)[0]
        elif len(raw) == 2 and (0x70 <= raw[0] <= 0x7F or raw[0] == 0xEB):
            displacement = struct.unpack_from("<b", raw, 1)[0]
        if displacement is not None:
            result["evidence"][label]["relative_target"] = f"{va + len(raw) + displacement:#010x}"
    return result


def archive_stats(summary, records) -> dict:
    chunks = [index_format.expected_chunk_count(row.c4) for row in records]
    texture = next(
        (row for row in records if (row.c0, row.c1) == STARTUP_TEXTURE_KEY), None
    )
    return {
        "bytes": summary.file_size,
        "index_offset": summary.index_offset,
        "index_crc32_ok": summary.index_crc32_ok,
        "contiguous_blocks": summary.layout_contiguous,
        "strict_c0_order": summary.c0_strictly_ascending,
        "entries": len(records),
        "compressed": sum(row.is_compressed for row in records),
        "short_stored_entries": sum(row.c4 <= 4 for row in records),
        "chunked_entries": sum(count > 0 for count in chunks),
        "chunk_words": sum(chunks),
        "max_chunk_words": max(chunks, default=0),
        "empty_tables_payload_bytes": 13 + 36 * len(records) + 4 * sum(chunks),
        "startup_texture": None if texture is None else {
            "key": [f"{texture.c0:08x}", f"{texture.c1:08x}"],
            "record_id": texture.record_id,
            "c3": texture.c3,
            "c4": texture.c4,
        },
    }


def audit(workspace: Path, installed_dll: Path) -> dict:
    installed = inspect_dll(installed_dll)
    dlls = {"installed": installed}
    archives = {}
    for version, app in APP_DIRS.items():
        dlls[version] = inspect_dll(workspace / app / "EngineCore.dll")
        summary, records, _ = index_format.read_resource_archive_index(
            checked_path(workspace / app / "Resource.data")
        )
        archives[version] = archive_stats(summary, records)
    return {
        "dlls": dlls,
        "installed_equals_sina": installed["sha256"] == dlls["sina"]["sha256"],
        "entry_offsets": ENTRY_FIELDS,
        "manager_offsets": MANAGER_FIELDS,
        "archives": archives,
    }


def records_equal(internal, external) -> bool:
    # Includes c5 and c6 even though the merge's equality test is c2/c3/c4 after key lookup.
    return len(internal) == len(external) and all(
        record_fields(left) == record_fields(right) for left, right in zip(internal, external)
    )


def record_fields(row) -> tuple[int, ...]:
    return row.c0, row.c1, row.c2, row.c3, row.c4, row.c5, row.c6


def check_block(stream, row, tail4: int) -> None:
    if not (4 <= row.c4 <= row.c3) or row.c5 < 16:
        raise ValueError("invalid c3/c4/c5")
    stream.seek(row.c5 - 16)
    header = stream.read(16)
    expected_header = struct.pack(
        "<4I", 0x71757965, row.c0 ^ 0x71757965, row.c1 ^ 0x31303240, row.c2 ^ 0x746F6D2E
    )
    if header != expected_header:
        raise ValueError("block header disagrees with the index")
    prefix = stream.read(row.c4 - 4)
    if len(prefix) != row.c4 - 4 or zlib.crc32(prefix) != row.c2:
        raise ValueError("stored prefix length or CRC32 mismatch")
    if row.c4 < row.c3:
        index_format.decompress_lzma1_known_size(prefix + struct.pack("<I", tail4), row.c3)


def verify_candidate(directory: Path, workspace: Path) -> dict:
    directory = checked_path(directory)
    dll = inspect_dll(directory / "EngineCore.dll")
    primary = checked_path(directory / "Resource.data")
    summary, records, secondary = index_format.read_resource_archive_index(primary)
    parsed = index_format.parse_data_index(checked_path(directory / "Data.index.txt").read_bytes())
    doc = parsed.document
    reference_path = checked_path(workspace / APP_DIRS["sina"] / "Resource.data")
    _, reference, _ = index_format.read_resource_archive_index(reference_path)

    server_list_path = checked_path(directory / "ServerList.txt")
    ini = configparser.ConfigParser(interpolation=None, strict=True)
    ini.read_string(server_list_path.read_bytes().decode("latin-1"))
    crc = ini.get("Version", "CRC", fallback="").strip()

    checks = {
        "sina_dll": dll["version"] == "sina",
        "expected_count": len(records) == len(doc.entries) == PRIMARY_COUNT,
        "startup_texture_present": any((row.c0, row.c1) == STARTUP_TEXTURE_KEY for row in records),
        "original_sina_keys_in_order": (
            [(row.c0, row.c1) for row in records] == [(row.c0, row.c1) for row in reference]
        ),
        "strict_key_order": summary.c0_strictly_ascending,
        "paired_c0_through_c6": records_equal(records, doc.entries),
        "pf01_index_crc32": summary.index_crc32_ok,
        "pf01_index_meets_footer": (
            summary.index_offset + 8 + summary.index_compressed_size + 16 == summary.file_size
        ),
        "contiguous_pf01_layout": summary.layout_contiguous,
        "empty_pf01_free_list": not secondary,
        "matching_server_list_crc": (
            bool(crc)
            and len(crc) <= 8
            and all(ch in "0123456789abcdefABCDEF" for ch in crc)
            and int(crc, 16) == parsed.file_crc32
        ),
        "exact_data_index_length": not (parsed.trailing_file_bytes or parsed.trailing_payload_bytes),
        "empty_names_and_map": not doc.names and not doc.optional_section_present,
        "zero_groups_flags_chunks": all(
            not (row.group_id or row.flag_a or row.flag_b or any(row.chunk_meta))
            for row in doc.entries
        ),
        "exact_chunk_counts": all(
            len(row.chunk_meta) == index_format.expected_chunk_count(row.c4) for row in doc.entries
        ),
        "fresh_archive_sidecars": not any(
            checked_path(directory / name).exists() for name in ("HeaderBackup.hb", "Data.data.txt")
        ),
    }
    block_failures = []
    if checks["paired_c0_through_c6"] and checks["contiguous_pf01_layout"]:
        with primary.open("rb") as stream:
            for row, entry in zip(records, doc.entries):
                try:
                    check_block(stream, row, entry.tail4)
                except (ValueError, index_format.DataIndexError) as error:
                    block_failures.append({"record_id": row.record_id, "reason": str(error)})
        checks["block_headers_crc_and_lzma_size"] = not block_failures
    else:
        checks["block_headers_crc_and_lzma_size"] = False

    return {
        "checks": checks,
        "archive": archive_stats(summary, records),
        "data_index_crc32": parsed.file_crc32,
        "nonzero_tail_words": sum(bool(entry.tail4) for entry in doc.entries),
        "block_failure_count": len(block_failures),
        "first_block_failures": block_failures[:10],
        "static_checks_pass": all(checks.values()),
        "requires_payload_provenance_check": True,
        "playability_proven": False,
        "scope": "static invariants only; no target execution or full call-graph proof",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=ROOT)
    parser.add_argument("--installed-dll", type=Path, default=Path(r"D:\MyHeroes\EngineCore.dll"))
    parser.add_argument("--candidate", type=Path, help="A handed-off, separately staged Sina app directory")
    args = parser.parse_args(argv)

    try:
        result = audit(args.workspace, args.installed_dll)
        if args.candidate:
            result["candidate"] = verify_candidate(args.candidate, args.workspace)
    except (OSError, ValueError, struct.error, configparser.Error, index_format.DataIndexError) as error:
        parser.exit(1, f"{error}\n")

    print(json.dumps(result, indent=2))
    expected_versions = {"installed": "sina", "sina": "sina", "legacy": "legacy"}
    binaries_ok = all(
        result["dlls"][label]["version"] == version
        and all(mark["matches"] for mark in result["dlls"][label]["evidence"].values())
        for label, version in expected_versions.items()
    )
    candidate_ok = not args.candidate or result["candidate"]["static_checks_pass"]
    return 0 if binaries_ok and candidate_ok else 1


if __name__ == "__main__":
    sys.exit(main())
