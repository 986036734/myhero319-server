#!/usr/bin/env python3
"""Static analyzer, strict container parser, and guarded builder for MyHero Data.index.txt.

Exact container specification recovered from EngineCore.dll static disassembly:
  - Client build: FUN_10010610 @ 0x10010610..0x10010da8 (called by FUN_100017a0 @ 0x10001b6d)
  - Sina build:   FUN_10010720 @ 0x10010720..0x10010eb8 (550 instructions, 0 mnemonic diffs)
  - LZMA decode:  FUN_10019790 @ 0x10019790..0x10019896, props decoder FUN_10019670 @ 0x10019670
  - File CRC32:   FUN_10014fb0 @ 0x10014fb0..0x10015024 (standard IEEE CRC32 over full file)

Outer container layout (12-byte header + stored payload):
  +0x00  u32  header_unknown_u32        (read at 0x1001067b into local, not referenced again)
  +0x04  u32  decoded_size ^ 0x131B     (0x10010692, 0x100106aa)
  +0x08  u32  stored_size  ^ 0x07D1     (0x100106a1, 0x100106b2)
  +0x0c  u8[stored_size] stored_payload (0x100106fd)
         - If stored_size < decoded_size (0x10010709..0x1001070d):
             stored_payload[:5]  = 5-byte LZMA1 properties (props[0] < 225, dict_size u32 LE)
             stored_payload[5:]  = raw LZMA1 stream (length stored_size - 5 >= 5, 0x100197cc)
             decompressed to exactly decoded_size bytes via LzmaDecode(LZMA_FINISH_END=1).
         - Else (stored_size >= decoded_size):
             stored_payload is used directly as decoded payload (uncompressed).

Decoded payload layout:
  +0x00  u32  entry_count               (0x100107f1)
  +0x04  u32  payload_reserved_u32      (skipped by 0x100107f3: mov esi, 8)
  +0x08  Entry[entry_count]:            (0x10010804..0x10010995)
           u32 c0, c1, c2, c3, c4, c5, c6          (28 bytes copied from +0x00..+0x1b)
           u32 tail4                               (runtime +0x1c; absent from Resource.data)
           if c4 > 0x10000 (65536):                (0x10010879..0x1001091a)
               u32 chunk_meta[ceil(c4 / 65536)]    (stored in runtime +0x20 std::vector<u32>)
           u16 group_id                            (runtime +0x38; index into names vector)
           u8  flag_a                              (runtime +0x3a)
           u8  flag_b                              (runtime +0x3b)
  then   u32  name_count                (0x100109ce..0x100109d6)
         if name_count > 0:             (IMPORTANT: when name_count == 0, jumps directly to opt!)
           u16 name_offsets[name_count] (0x100109ff..0x10010a19)
           u16 name_blob_size           (0x10010a1b..0x10010a23)
           u8  name_blob[name_blob_size](NUL-terminated C strings indexed by name_offsets[i])
  then   u8   optional_section_present  (0x10010adf..0x10010ae5)
         if optional_section_present != 0:
           u32 map_entry_count          (0x10010aeb..0x10010af3)
           repeat map_entry_count:      (0x10010afd..0x10010c95)
             u32 entry_index            (must be < entry_count, checked at 0x10010c01)
             u32 value_count
             u32 values[value_count]

Safety guarantees:
  - Pure Python 3 standard library; never loads or executes any PE; never accesses network.
  - Default mode is strictly read-only (--analyze / --dry-run).
  - Refuses to fabricate an unplayable Data.index.txt from Resource.data alone unless the user
    explicitly supplies complete external metadata OR explicitly opts into
    --allow-unsafe-diagnostic (which clearly marks the output as UNSAFE / DIAGNOSTIC ONLY).
  - Never overwrites existing files (atomic exclusive file creation).
  - Unconditionally refuses to write anywhere inside artifacts/myhero_local_client.
"""

from __future__ import annotations

import argparse
import json
import lzma
import os
import struct
import sys
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

# ---------------------------------------------------------------------------
# Resource.data (PF01) constants (matching tools/extract_myhero_resources.py)
# ---------------------------------------------------------------------------
PF01_FOOTER_MAGIC = 0x46503031  # ASCII "10PF"
PF01_FOOTER_SIZE = 16
PF01_INDEX_OFFSET_XOR = 0x0D3D
PF01_INDEX_UNCOMP_XOR = 0x2685
PF01_INDEX_COMP_XOR = 0x2382
PF01_BLOCK_HEADER_SIZE = 16
PF01_RECORD_STRUCT = struct.Struct("<7I")
PF01_FOOTER_STRUCT = struct.Struct("<4I")
PF01_INDEX_HDR_STRUCT = struct.Struct("<2I")
PF01_SECONDARY_ENTRY_STRUCT = struct.Struct("<2I")

# ---------------------------------------------------------------------------
# Data.index.txt container constants (from EngineCore.dll FUN_10010610)
# ---------------------------------------------------------------------------
DATA_INDEX_HEADER_SIZE = 12
DATA_INDEX_HEADER_STRUCT = struct.Struct("<3I")
DATA_INDEX_DECODED_SIZE_XOR = 0x131B  # 0x100106aa
DATA_INDEX_STORED_SIZE_XOR = 0x07D1  # 0x100106b2
DATA_INDEX_MIN_COMPRESSED_STORED_SIZE = 10  # 5B props + >=5B raw LZMA stream (0x100197cc)
DATA_INDEX_PAYLOAD_HEADER_SIZE = 8  # u32 entry_count + u32 skipped/reserved (0x100107f1..0x100107f3)
DATA_INDEX_ENTRY_FIXED_HEAD_STRUCT = struct.Struct("<8I")  # c0..c6 + tail4 (32 bytes)
DATA_INDEX_ENTRY_TAIL_STRUCT = struct.Struct("<HBB")  # group_id, flag_a, flag_b (4 bytes)
DATA_INDEX_CHUNK_THRESHOLD = 0x10000  # 65536 (0x10010879)
DATA_INDEX_CHUNK_UNIT = 0x10000  # 65536 (0x10010889)
DATA_INDEX_MAX_NAME_BLOB_SIZE = 0xFFFF  # u16 name_blob_size (0x10010a1b)
DATA_INDEX_MIN_EMPTY_PAYLOAD_SIZE = 13  # u32(0) + u32(0) + u32(0) + u8(0)
DATA_INDEX_MIN_EMPTY_CONTAINER_SIZE = DATA_INDEX_HEADER_SIZE + DATA_INDEX_MIN_EMPTY_PAYLOAD_SIZE  # 25

# Runtime constructor defaults before per-entry reads (0x1001082c..0x10010845)
SENTINEL_GROUP_ID = 0xFFFF
SENTINEL_FLAG_A = 0xFE
SENTINEL_FLAG_B = 0xFE

# Default LZMA1 parameters observed across all Resource.data streams (5d 00 00 01 00)
DEFAULT_LZMA_LC = 3
DEFAULT_LZMA_LP = 0
DEFAULT_LZMA_PB = 2
DEFAULT_LZMA_DICT_SIZE = 0x10000  # 65536
MIN_LZMA_DICT_SIZE = 0x1000  # 4096 (FUN_10019670 @ 0x10019690 clamps below 0x1000)

FORBIDDEN_CLIENT_DIR_COMPONENT = "myhero_local_client"
UNSAFE_DIAGNOSTIC_WARNING = (
    "UNSAFE_DIAGNOSTIC_NOT_PLAYABLE: This container uses fabricated/placeholder values "
    "for fields physically absent from Resource.data (tail4, chunk_meta, group_id, flags, "
    "name table, optional map, and expected outer CRC32). For parser round-trip and "
    "format diagnostics ONLY — NOT playable and MUST NOT be installed into any client."
)


class DataIndexError(Exception):
    """Base error for Data.index.txt analysis, parsing, or building."""


class DataIndexFormatError(DataIndexError, ValueError):
    """Raised when a Resource.data or Data.index.txt binary violates format invariants."""


class MissingMetadataError(DataIndexError):
    """Raised when required unknown Data.index.txt fields are missing and unsafe mode is off."""

    def __init__(self, message: str, missing_summary: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.missing_summary = missing_summary or {}


class UnsafeOutputPathError(DataIndexError):
    """Raised when an output path targets a protected client directory."""


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ResourceIndexRecord:
    record_id: int
    c0: int
    c1: int
    c2: int
    c3: int
    c4: int
    c5: int
    c6: int

    @property
    def key_hex(self) -> str:
        return f"{self.c0:08x}:{self.c1:08x}"

    @property
    def is_compressed(self) -> bool:
        return self.c4 < self.c3

    @property
    def disk_payload_size(self) -> int:
        return max(0, self.c4 - 4)

    @property
    def expected_chunk_meta_count(self) -> int:
        return expected_chunk_count(self.c4)


@dataclass(frozen=True)
class ResourceArchiveSummary:
    archive_path: str
    file_size: int
    index_offset: int
    index_uncompressed_size: int
    index_compressed_size: int
    index_crc32_ok: bool
    index_lzma_props_hex: str
    primary_count: int
    secondary_count: int
    index_trailing_hex: str
    c0_strictly_ascending: bool
    layout_contiguous: bool
    layout_overlap_count: int
    layout_nonstandard_gap_count: int
    final_block_end_matches_index: bool


@dataclass(frozen=True)
class DataIndexEntry:
    c0: int
    c1: int
    c2: int
    c3: int
    c4: int
    c5: int
    c6: int
    tail4: int
    chunk_meta: tuple[int, ...] = ()
    group_id: int = SENTINEL_GROUP_ID
    flag_a: int = SENTINEL_FLAG_A
    flag_b: int = SENTINEL_FLAG_B


@dataclass(frozen=True)
class OptionalMapEntry:
    entry_index: int
    values: tuple[int, ...]
    resolved_key: tuple[int, int] | None = field(default=None, compare=False)


@dataclass(frozen=True)
class DataIndexDocument:
    header_unknown_u32: int = 0
    payload_reserved_u32: int = 0
    entries: tuple[DataIndexEntry, ...] = ()
    names: tuple[str, ...] = ()
    optional_section_present: bool = False
    optional_map: tuple[OptionalMapEntry, ...] = ()


@dataclass(frozen=True)
class ParsedDataIndex:
    file_size: int
    file_crc32: int
    header_unknown_u32: int
    decoded_size: int
    stored_size: int
    is_compressed: bool
    lzma_props_hex: str
    lzma_params: dict[str, int] | None
    trailing_file_bytes: int
    trailing_payload_bytes: int
    name_blob_size: int | None
    document: DataIndexDocument

    def to_summary_dict(self) -> dict[str, Any]:
        doc = self.document
        entries_with_chunks = sum(1 for e in doc.entries if e.chunk_meta)
        total_chunk_u32s = sum(len(e.chunk_meta) for e in doc.entries)
        total_opt_values = sum(len(m.values) for m in doc.optional_map)
        return {
            "file_size": self.file_size,
            "file_crc32": f"0x{self.file_crc32:08x}",
            "header_unknown_u32": f"0x{self.header_unknown_u32:08x}",
            "decoded_size": self.decoded_size,
            "stored_size": self.stored_size,
            "is_compressed": self.is_compressed,
            "lzma_props_hex": self.lzma_props_hex,
            "lzma_params": self.lzma_params,
            "trailing_file_bytes": self.trailing_file_bytes,
            "trailing_payload_bytes": self.trailing_payload_bytes,
            "payload_reserved_u32": f"0x{doc.payload_reserved_u32:08x}",
            "entry_count": len(doc.entries),
            "entries_with_chunk_meta": entries_with_chunks,
            "total_chunk_meta_u32s": total_chunk_u32s,
            "name_count": len(doc.names),
            "name_blob_size": self.name_blob_size,
            "optional_section_present": doc.optional_section_present,
            "optional_map_entry_count": len(doc.optional_map),
            "optional_map_total_values": total_opt_values,
        }


# ---------------------------------------------------------------------------
# Low-level format helpers
# ---------------------------------------------------------------------------


def expected_chunk_count(c4: int) -> int:
    """Return number of u32 chunk_meta items required by FUN_10010610 @ 0x10010879..0x10010891."""
    if c4 < 0 or c4 > 0xFFFFFFFF:
        raise DataIndexFormatError(f"c4 out of uint32 range: {c4}")
    if c4 <= DATA_INDEX_CHUNK_THRESHOLD:
        return 0
    chunks = c4 >> 16
    if (c4 & 0xFFFF) != 0:
        chunks += 1
    return chunks


def encode_lzma1_props(
    *,
    lc: int = DEFAULT_LZMA_LC,
    lp: int = DEFAULT_LZMA_LP,
    pb: int = DEFAULT_LZMA_PB,
    dict_size: int = DEFAULT_LZMA_DICT_SIZE,
) -> bytes:
    """Encode 5-byte LZMA1 properties header accepted by FUN_10019670."""
    if not (0 <= lc <= 8):
        raise DataIndexFormatError(f"Invalid LZMA lc={lc} (expected 0..8)")
    if not (0 <= lp <= 4):
        raise DataIndexFormatError(f"Invalid LZMA lp={lp} (expected 0..4)")
    if not (0 <= pb <= 4):
        raise DataIndexFormatError(f"Invalid LZMA pb={pb} (expected 0..4)")
    if not (MIN_LZMA_DICT_SIZE <= dict_size <= 0xFFFFFFFF):
        raise DataIndexFormatError(
            f"Invalid LZMA dict_size={dict_size} (expected {MIN_LZMA_DICT_SIZE}..0xFFFFFFFF)"
        )
    prop0 = (pb * 5 + lp) * 9 + lc
    return struct.pack("<BI", prop0, dict_size)


def decode_lzma1_props(props: bytes) -> dict[str, int]:
    """Decode 5-byte LZMA1 properties matching FUN_10019670 @ 0x10019670..0x100196ce."""
    if len(props) != 5:
        raise DataIndexFormatError(f"Expected 5-byte LZMA properties, got {len(props)} bytes")
    prop0 = props[0]
    if prop0 >= 0xE1:  # 225 = 9 * 5 * 5 (0x100196a1: cmp dl, 0xe1)
        raise DataIndexFormatError(f"Invalid LZMA property byte 0x{prop0:02x} (>= 0xe1)")
    lc = prop0 % 9
    rem = prop0 // 9
    lp = rem % 5
    pb = rem // 5
    raw_dict_size = struct.unpack_from("<I", props, 1)[0]
    # 0x10019690: cmp eax, 0x1000; jae ...; mov eax, 0x1000
    effective_dict_size = max(raw_dict_size, MIN_LZMA_DICT_SIZE)
    return {
        "lc": lc,
        "lp": lp,
        "pb": pb,
        "raw_dict_size": raw_dict_size,
        "dict_size": effective_dict_size,
    }


def decompress_lzma1_known_size(stored_payload: bytes, decoded_size: int) -> tuple[bytes, dict[str, int]]:
    """Decompress 5B-props + raw LZMA1 payload matching FUN_10019790 @ 0x10019790..0x10019896.

    Handles both non-EOS streams (as written by the original LZMA SDK tool) and
    EOS-terminated streams (as written by Python stdlib liblzma).
    """
    if len(stored_payload) < DATA_INDEX_MIN_COMPRESSED_STORED_SIZE:
        raise DataIndexFormatError(
            f"Compressed payload too short ({len(stored_payload)} bytes); "
            f"FUN_10019790 requires >= {DATA_INDEX_MIN_COMPRESSED_STORED_SIZE} bytes "
            f"(5B props + >=5B LZMA stream)"
        )
    params = decode_lzma1_props(stored_payload[:5])
    filt = {
        "id": lzma.FILTER_LZMA1,
        "lc": params["lc"],
        "lp": params["lp"],
        "pb": params["pb"],
        "dict_size": params["dict_size"],
    }
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filt])
    try:
        out = decompressor.decompress(stored_payload[5:], max_length=decoded_size)
    except lzma.LZMAError as exc:
        raise DataIndexFormatError(f"LZMA1 decompression failed: {exc}") from exc
    if len(out) != decoded_size:
        raise DataIndexFormatError(
            f"LZMA1 decoded size mismatch: got {len(out)} bytes, expected {decoded_size}"
        )
    return out, params


def compress_lzma1_raw(
    raw_payload: bytes,
    *,
    lc: int = DEFAULT_LZMA_LC,
    lp: int = DEFAULT_LZMA_LP,
    pb: int = DEFAULT_LZMA_PB,
    dict_size: int = DEFAULT_LZMA_DICT_SIZE,
) -> bytes:
    """Compress raw payload into 5B LZMA1 props + raw LZMA1 stream."""
    props = encode_lzma1_props(lc=lc, lp=lp, pb=pb, dict_size=dict_size)
    filt = {
        "id": lzma.FILTER_LZMA1,
        "lc": lc,
        "lp": lp,
        "pb": pb,
        "dict_size": dict_size,
    }
    compressed_stream = lzma.compress(raw_payload, format=lzma.FORMAT_RAW, filters=[filt])
    return props + compressed_stream


def compute_file_crc32(data: bytes) -> int:
    """Compute IEEE CRC32 matching FUN_10014fb0 @ 0x10014fb0..0x10015024."""
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Read-only Resource.data (PF01) index reader
# ---------------------------------------------------------------------------


def read_resource_archive_index(
    archive_path: Path,
) -> tuple[ResourceArchiveSummary, list[ResourceIndexRecord], list[tuple[int, int]]]:
    """Read and validate the internal index of a PF01 Resource.data file (read-only)."""
    with open(archive_path, "rb") as fh:
        return parse_resource_archive_stream(fh, archive_path)


def parse_resource_archive_stream(
    fh: BinaryIO, archive_path: Path
) -> tuple[ResourceArchiveSummary, list[ResourceIndexRecord], list[tuple[int, int]]]:
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    if file_size < PF01_FOOTER_SIZE + 8:
        raise DataIndexFormatError(
            f"File too small to be a PF01 Resource.data archive: {file_size} bytes ({archive_path})"
        )

    fh.seek(file_size - PF01_FOOTER_SIZE)
    f0, f1_crc, _f2_res, f3_magic = PF01_FOOTER_STRUCT.unpack(fh.read(PF01_FOOTER_SIZE))
    if f3_magic != PF01_FOOTER_MAGIC:
        raise DataIndexFormatError(
            f"Invalid PF01 footer magic: 0x{f3_magic:08x} (expected 0x{PF01_FOOTER_MAGIC:08x})"
        )

    index_offset = f0 ^ PF01_INDEX_OFFSET_XOR
    if index_offset + 8 > file_size - PF01_FOOTER_SIZE:
        raise DataIndexFormatError(
            f"Decoded index_offset {index_offset} out of bounds for file size {file_size}"
        )

    fh.seek(index_offset)
    u0, u1 = PF01_INDEX_HDR_STRUCT.unpack(fh.read(8))
    index_uncomp_size = u0 ^ PF01_INDEX_UNCOMP_XOR
    index_comp_size = u1 ^ PF01_INDEX_COMP_XOR
    if index_offset + 8 + index_comp_size > file_size - PF01_FOOTER_SIZE:
        raise DataIndexFormatError(
            f"Index payload [{index_offset + 8}..{index_offset + 8 + index_comp_size}) "
            f"exceeds footer start {file_size - PF01_FOOTER_SIZE}"
        )

    index_payload = fh.read(index_comp_size)
    if len(index_payload) != index_comp_size:
        raise DataIndexFormatError("Truncated Resource.data index payload")

    actual_crc = compute_file_crc32(index_payload)
    index_crc_ok = actual_crc == f1_crc

    if index_comp_size < index_uncomp_size:
        props_hex = index_payload[:5].hex()
        index_raw, _ = decompress_lzma1_known_size(index_payload, index_uncomp_size)
    elif index_comp_size == index_uncomp_size:
        props_hex = ""
        index_raw = index_payload
    else:
        raise DataIndexFormatError(
            f"Resource.data index compressed size ({index_comp_size}) > uncompressed ({index_uncomp_size})"
        )

    if len(index_raw) < 8:
        raise DataIndexFormatError(f"Decompressed Resource.data index too short: {len(index_raw)} bytes")

    primary_count = struct.unpack_from("<I", index_raw, 0)[0]
    primary_end = 4 + primary_count * PF01_RECORD_STRUCT.size
    if primary_end + 4 > len(index_raw):
        raise DataIndexFormatError(
            f"Primary table ({primary_count} records) exceeds index size {len(index_raw)}"
        )

    records: list[ResourceIndexRecord] = []
    for i in range(primary_count):
        c0, c1, c2, c3, c4, c5, c6 = PF01_RECORD_STRUCT.unpack_from(
            index_raw, 4 + i * PF01_RECORD_STRUCT.size
        )
        records.append(ResourceIndexRecord(i, c0, c1, c2, c3, c4, c5, c6))

    secondary_count = struct.unpack_from("<I", index_raw, primary_end)[0]
    secondary_start = primary_end + 4
    secondary_end = secondary_start + secondary_count * PF01_SECONDARY_ENTRY_STRUCT.size
    if secondary_end > len(index_raw):
        raise DataIndexFormatError(
            f"Secondary table ({secondary_count} entries) exceeds index size {len(index_raw)}"
        )
    secondary_entries = [
        PF01_SECONDARY_ENTRY_STRUCT.unpack_from(
            index_raw, secondary_start + j * PF01_SECONDARY_ENTRY_STRUCT.size
        )
        for j in range(secondary_count)
    ]
    trailing_bytes = index_raw[secondary_end:]

    c0_strict_asc = all(records[i].c0 < records[i + 1].c0 for i in range(len(records) - 1))
    by_offset = sorted(records, key=lambda r: r.c5)
    overlaps = 0
    nonstd_gaps = 0
    for k in range(len(by_offset) - 1):
        cur = by_offset[k]
        nxt = by_offset[k + 1]
        cur_end = cur.c5 + cur.disk_payload_size
        nxt_hdr = nxt.c5 - PF01_BLOCK_HEADER_SIZE
        if nxt_hdr < cur_end:
            overlaps += 1
        elif nxt_hdr != cur_end:
            nonstd_gaps += 1

    final_eq = bool(by_offset) and (by_offset[-1].c5 + by_offset[-1].disk_payload_size == index_offset)
    contiguous = (
        bool(by_offset)
        and by_offset[0].c5 == PF01_BLOCK_HEADER_SIZE
        and overlaps == 0
        and nonstd_gaps == 0
        and final_eq
    )

    summary = ResourceArchiveSummary(
        archive_path=str(archive_path),
        file_size=file_size,
        index_offset=index_offset,
        index_uncompressed_size=index_uncomp_size,
        index_compressed_size=index_comp_size,
        index_crc32_ok=index_crc_ok,
        index_lzma_props_hex=props_hex,
        primary_count=primary_count,
        secondary_count=secondary_count,
        index_trailing_hex=trailing_bytes.hex(),
        c0_strictly_ascending=c0_strict_asc,
        layout_contiguous=contiguous,
        layout_overlap_count=overlaps,
        layout_nonstandard_gap_count=nonstd_gaps,
        final_block_end_matches_index=final_eq,
    )
    return summary, records, secondary_entries


# ---------------------------------------------------------------------------
# Resource.data -> Data.index.txt gap analysis
# ---------------------------------------------------------------------------


def analyze_resource_for_data_index(archive_path: Path) -> dict[str, Any]:
    """Analyze a Resource.data archive and honestly separate copyable vs missing Data.index.txt fields."""
    summary, records, _secondary = read_resource_archive_index(archive_path)

    compressed_count = sum(1 for r in records if r.is_compressed)
    stored_count = len(records) - compressed_count
    chunked_records = [r for r in records if r.c4 > DATA_INDEX_CHUNK_THRESHOLD]
    total_chunk_meta_u32s = sum(r.expected_chunk_meta_count for r in chunked_records)
    max_chunks_single_entry = max((r.expected_chunk_meta_count for r in chunked_records), default=0)
    max_c3 = max((r.c3 for r in records), default=0)
    max_c4 = max((r.c4 for r in records), default=0)
    lt5_count = sum(1 for r in records if r.c3 < 5)
    c6_unique = sorted({r.c6 for r in records})

    entry_wire_bytes = len(records) * 36 + total_chunk_meta_u32s * 4
    # Decoded payload size if name_count==0 and optional_section_present==0:
    # 8B payload header + entry_wire_bytes + 4B name_count(0) + 1B optional_section(0)
    projected_min_decoded_payload_bytes = DATA_INDEX_PAYLOAD_HEADER_SIZE + entry_wire_bytes + 4 + 1

    return {
        "resource_archive": asdict(summary),
        "copyable_from_resource_data": {
            "entry_count": len(records),
            "compressed_entries": compressed_count,
            "stored_entries": stored_count,
            "c0_to_c6_bytes": len(records) * 28,
            "entries_requiring_chunk_meta": len(chunked_records),
            "total_chunk_meta_u32s": total_chunk_meta_u32s,
            "max_chunk_meta_per_entry": max_chunks_single_entry,
            "entries_with_c3_lt_5": lt5_count,
            "max_c3": max_c3,
            "max_c4": max_c4,
            "c6_unique_values": c6_unique,
            "entry_section_wire_bytes": entry_wire_bytes,
            "projected_min_decoded_payload_bytes_without_names_or_opt": projected_min_decoded_payload_bytes,
            "empty_shell_min_decoded_payload_bytes": DATA_INDEX_MIN_EMPTY_PAYLOAD_SIZE,
            "empty_shell_min_container_bytes": DATA_INDEX_MIN_EMPTY_CONTAINER_SIZE,
        },
        "unknown_or_missing_fields": {
            "header_unknown_u32": {
                "status": "unknown",
                "count": 1,
                "bytes": 4,
                "evidence": "Read at 0x1001067b into local variable, never read again in FUN_10010610.",
            },
            "payload_reserved_u32": {
                "status": "unknown",
                "count": 1,
                "bytes": 4,
                "evidence": "Skipped by 0x100107f3 (mov esi, 8) after reading entry_count at payload +0x00.",
            },
            "tail4_per_entry": {
                "status": "missing_physically_absent",
                "count": len(records),
                "bytes": len(records) * 4,
                "evidence": (
                    "Runtime entry +0x1c (0x10010864). Resource.data stores strictly c4-4 payload "
                    "bytes per block with zero slack before index_offset; tail4 is absent from Resource.data."
                ),
            },
            "chunk_meta_u32s": {
                "status": "missing",
                "affected_entries": len(chunked_records),
                "count": total_chunk_meta_u32s,
                "bytes": total_chunk_meta_u32s * 4,
                "evidence": (
                    "Read at 0x10010879..0x1001091a for entries with c4 > 0x10000 "
                    "(ceil(c4/65536) u32s stored into runtime entry +0x20 std::vector<u32>)."
                ),
            },
            "group_id_u16": {
                "status": "missing",
                "count": len(records),
                "bytes": len(records) * 2,
                "evidence": (
                    "Runtime entry +0x38 (0x1001091c). Used as index into names vector [edi+0xe8] "
                    "in FUN_1000d230 @ 0x1000d24c..0x1000d273 and group filter in FUN_10004680 @ 0x100046bf."
                ),
            },
            "flag_a_u8": {
                "status": "missing",
                "count": len(records),
                "bytes": len(records),
                "evidence": "Runtime entry +0x3a (0x10010920); initialized to 0xFE before read.",
            },
            "flag_b_u8": {
                "status": "missing",
                "count": len(records),
                "bytes": len(records),
                "evidence": (
                    "Runtime entry +0x3b (0x10010927); initialized to 0xFE before read; "
                    "compared against 0x28 in FUN_1000d230 @ 0x1000d262."
                ),
            },
            "name_table": {
                "status": "missing",
                "evidence": (
                    "Parsed at 0x100109ce..0x10010add into [edi+0xe8] std::vector<std::string>. "
                    "When name_count == 0, u16 name_blob_size is NOT read (0x100109d6 -> 0x10010adf). "
                    "When name_count > 0, u16 offsets + u16 name_blob_size (max 65535B) + NUL strings."
                ),
            },
            "optional_section": {
                "status": "missing",
                "evidence": (
                    "Parsed at 0x10010adf..0x10010c95 into [edi+0x100] std::map<u64, std::vector<u32>> "
                    "keyed by entries[entry_index].(c0, c1)."
                ),
            },
            "expected_file_crc32": {
                "status": "derived_after_build",
                "server_list_section": "Version",
                "server_list_key": "CRC",
                "evidence": (
                    "FUN_10014fb0 @ 0x10014fb0..0x10015024 computes IEEE CRC32 over entire Data.index.txt "
                    "and FUN_100017a0 @ 0x10001983..0x10001a36 reads decimal [Version] CRC from "
                    "the sibling ServerList.txt before comparing it at 0x10001ab4."
                ),
            },
        },
        "can_build_playable_data_index": False,
        "refusal_reason": (
            f"Cannot build a playable Data.index.txt from {archive_path.name} alone: "
            f"{len(records)} tail4 values ({len(records) * 4} bytes), "
            f"{total_chunk_meta_u32s} chunk_meta u32s across {len(chunked_records)} large entries, "
            f"{len(records)} (group_id, flag_a, flag_b) tuples, the name table, and optional map "
            f"are absent from Resource.data. The outer file CRC32 is derivable after encoding."
        ),
    }


# ---------------------------------------------------------------------------
# Strict Data.index.txt encoder & parser (exact FUN_10010610 mirror)
# ---------------------------------------------------------------------------


def _check_u32(name: str, val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 0xFFFFFFFF):
        raise DataIndexFormatError(f"{name} must be uint32 (0..0xFFFFFFFF), got {val!r}")
    return val


def _check_u16(name: str, val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 0xFFFF):
        raise DataIndexFormatError(f"{name} must be uint16 (0..0xFFFF), got {val!r}")
    return val


def _check_u8(name: str, val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 0xFF):
        raise DataIndexFormatError(f"{name} must be uint8 (0..0xFF), got {val!r}")
    return val


def serialize_data_index_payload(doc: DataIndexDocument) -> tuple[bytes, int | None]:
    """Serialize decoded payload bytes strictly matching FUN_10010610 @ 0x100107f1..0x10010c95."""
    _check_u32("header_unknown_u32", doc.header_unknown_u32)
    _check_u32("payload_reserved_u32", doc.payload_reserved_u32)

    entry_count = len(doc.entries)
    _check_u32("entry_count", entry_count)

    parts: list[bytes] = [struct.pack("<2I", entry_count, doc.payload_reserved_u32)]

    for idx, entry in enumerate(doc.entries):
        c0 = _check_u32(f"entries[{idx}].c0", entry.c0)
        c1 = _check_u32(f"entries[{idx}].c1", entry.c1)
        c2 = _check_u32(f"entries[{idx}].c2", entry.c2)
        c3 = _check_u32(f"entries[{idx}].c3", entry.c3)
        c4 = _check_u32(f"entries[{idx}].c4", entry.c4)
        c5 = _check_u32(f"entries[{idx}].c5", entry.c5)
        c6 = _check_u32(f"entries[{idx}].c6", entry.c6)
        tail4 = _check_u32(f"entries[{idx}].tail4", entry.tail4)
        group_id = _check_u16(f"entries[{idx}].group_id", entry.group_id)
        flag_a = _check_u8(f"entries[{idx}].flag_a", entry.flag_a)
        flag_b = _check_u8(f"entries[{idx}].flag_b", entry.flag_b)

        req_chunks = expected_chunk_count(c4)
        if len(entry.chunk_meta) != req_chunks:
            raise DataIndexFormatError(
                f"entries[{idx}] (c4={c4}): expected {req_chunks} chunk_meta u32s, "
                f"got {len(entry.chunk_meta)}"
            )

        parts.append(DATA_INDEX_ENTRY_FIXED_HEAD_STRUCT.pack(c0, c1, c2, c3, c4, c5, c6, tail4))
        if req_chunks:
            checked_chunks = [
                _check_u32(f"entries[{idx}].chunk_meta[{k}]", v)
                for k, v in enumerate(entry.chunk_meta)
            ]
            parts.append(struct.pack(f"<{req_chunks}I", *checked_chunks))
        parts.append(DATA_INDEX_ENTRY_TAIL_STRUCT.pack(group_id, flag_a, flag_b))

    # Name table section (0x100109ce..0x10010add)
    name_count = len(doc.names)
    _check_u32("name_count", name_count)
    parts.append(struct.pack("<I", name_count))

    name_blob_size: int | None = None
    if name_count > 0:
        offsets: list[int] = []
        blob_parts: list[bytes] = []
        cursor = 0
        for idx, name in enumerate(doc.names):
            if not isinstance(name, str):
                raise DataIndexFormatError(f"names[{idx}] must be str, got {type(name).__name__}")
            encoded = name.encode("utf-8")
            if b"\x00" in encoded:
                raise DataIndexFormatError(f"names[{idx}] contains embedded NUL byte")
            if cursor > DATA_INDEX_MAX_NAME_BLOB_SIZE:
                raise DataIndexFormatError(
                    f"names[{idx}] offset {cursor} exceeds u16 limit ({DATA_INDEX_MAX_NAME_BLOB_SIZE})"
                )
            offsets.append(cursor)
            chunk = encoded + b"\x00"
            blob_parts.append(chunk)
            cursor += len(chunk)
        if cursor > DATA_INDEX_MAX_NAME_BLOB_SIZE:
            raise DataIndexFormatError(
                f"name_blob size {cursor} exceeds u16 limit ({DATA_INDEX_MAX_NAME_BLOB_SIZE})"
            )
        name_blob_size = cursor
        parts.append(struct.pack(f"<{name_count}H", *offsets))
        parts.append(struct.pack("<H", name_blob_size))
        parts.extend(blob_parts)

    # Optional map section (0x10010adf..0x10010c95)
    if not doc.optional_section_present:
        if doc.optional_map:
            raise DataIndexFormatError(
                "optional_map is non-empty while optional_section_present is False"
            )
        parts.append(b"\x00")
    else:
        parts.append(b"\x01")
        map_count = len(doc.optional_map)
        _check_u32("optional_map_count", map_count)
        parts.append(struct.pack("<I", map_count))
        for m_idx, item in enumerate(doc.optional_map):
            entry_index = _check_u32(f"optional_map[{m_idx}].entry_index", item.entry_index)
            if entry_index >= entry_count:
                raise DataIndexFormatError(
                    f"optional_map[{m_idx}].entry_index={entry_index} >= entry_count={entry_count} "
                    f"(out-of-bounds abort at 0x10010c01)"
                )
            val_count = len(item.values)
            _check_u32(f"optional_map[{m_idx}].value_count", val_count)
            checked_vals = [
                _check_u32(f"optional_map[{m_idx}].values[{j}]", v)
                for j, v in enumerate(item.values)
            ]
            parts.append(struct.pack("<2I", entry_index, val_count))
            if val_count:
                parts.append(struct.pack(f"<{val_count}I", *checked_vals))

    return b"".join(parts), name_blob_size


def encode_data_index(
    doc: DataIndexDocument,
    *,
    compress: bool = True,
    lc: int = DEFAULT_LZMA_LC,
    lp: int = DEFAULT_LZMA_LP,
    pb: int = DEFAULT_LZMA_PB,
    dict_size: int = DEFAULT_LZMA_DICT_SIZE,
) -> tuple[bytes, dict[str, Any]]:
    """Encode a DataIndexDocument into the exact Data.index.txt container accepted by FUN_10010610."""
    raw_payload, name_blob_size = serialize_data_index_payload(doc)
    decoded_size = len(raw_payload)
    _check_u32("decoded_size", decoded_size)

    actually_compressed = False
    lzma_props_hex = ""
    stored_payload = raw_payload

    if compress:
        candidate = compress_lzma1_raw(
            raw_payload, lc=lc, lp=lp, pb=pb, dict_size=dict_size
        )
        # FUN_10010610 only enters LZMA branch when stored_size < decoded_size (0x10010709)
        # AND FUN_10019790 requires stored_size - 5 >= 5 (stored_size >= 10, 0x100197cc).
        if DATA_INDEX_MIN_COMPRESSED_STORED_SIZE <= len(candidate) < decoded_size:
            stored_payload = candidate
            actually_compressed = True
            lzma_props_hex = candidate[:5].hex()

    stored_size = len(stored_payload)
    _check_u32("stored_size", stored_size)

    header = DATA_INDEX_HEADER_STRUCT.pack(
        doc.header_unknown_u32,
        decoded_size ^ DATA_INDEX_DECODED_SIZE_XOR,
        stored_size ^ DATA_INDEX_STORED_SIZE_XOR,
    )
    container = header + stored_payload
    file_crc32 = compute_file_crc32(container)
    info = {
        "file_size": len(container),
        "file_crc32": f"0x{file_crc32:08x}",
        "file_crc32_u32": file_crc32,
        "server_list_version_crc_decimal": str(file_crc32),
        "server_list_version_section": f"[Version]\nCRC={file_crc32}\n",
        "decoded_size": decoded_size,
        "stored_size": stored_size,
        "is_compressed": actually_compressed,
        "compression_requested": compress,
        "lzma_props_hex": lzma_props_hex,
        "name_blob_size": name_blob_size,
    }
    return container, info


def parse_data_index(blob: bytes, *, strict_exact_length: bool = True) -> ParsedDataIndex:
    """Strictly parse a Data.index.txt binary container matching FUN_10010610 instruction-for-instruction."""
    file_size = len(blob)
    if file_size < DATA_INDEX_HEADER_SIZE:
        raise DataIndexFormatError(
            f"Data.index.txt too small for 12-byte header: {file_size} bytes"
        )

    header_unknown_u32, decoded_xor, stored_xor = DATA_INDEX_HEADER_STRUCT.unpack_from(blob, 0)
    decoded_size = decoded_xor ^ DATA_INDEX_DECODED_SIZE_XOR
    stored_size = stored_xor ^ DATA_INDEX_STORED_SIZE_XOR

    if DATA_INDEX_HEADER_SIZE + stored_size > file_size:
        raise DataIndexFormatError(
            f"Truncated container: header declares stored_size={stored_size} "
            f"(need {DATA_INDEX_HEADER_SIZE + stored_size} bytes), file has {file_size} bytes"
        )

    trailing_file_bytes = file_size - (DATA_INDEX_HEADER_SIZE + stored_size)
    if strict_exact_length and trailing_file_bytes != 0:
        raise DataIndexFormatError(
            f"Container has {trailing_file_bytes} unexpected trailing bytes after stored payload"
        )

    stored_payload = blob[DATA_INDEX_HEADER_SIZE : DATA_INDEX_HEADER_SIZE + stored_size]

    # 0x10010709: cmp stored_size, decoded_size; jae uncompressed
    if stored_size < decoded_size:
        is_compressed = True
        lzma_props_hex = stored_payload[:5].hex() if len(stored_payload) >= 5 else stored_payload.hex()
        decoded_payload, lzma_params = decompress_lzma1_known_size(stored_payload, decoded_size)
    else:
        is_compressed = False
        lzma_props_hex = ""
        lzma_params = None
        decoded_payload = stored_payload

    payload_len = len(decoded_payload)
    if payload_len < DATA_INDEX_PAYLOAD_HEADER_SIZE:
        raise DataIndexFormatError(
            f"Decoded payload too short for 8-byte header: {payload_len} bytes"
        )

    # 0x100107f1: mov eax, [edi]; 0x100107f3: mov esi, 8
    entry_count, payload_reserved_u32 = struct.unpack_from("<2I", decoded_payload, 0)
    cursor = DATA_INDEX_PAYLOAD_HEADER_SIZE

    entries: list[DataIndexEntry] = []
    for idx in range(entry_count):
        if cursor + 32 > payload_len:
            raise DataIndexFormatError(
                f"Truncated entry {idx} head at payload offset {cursor} (len={payload_len})"
            )
        c0, c1, c2, c3, c4, c5, c6, tail4 = DATA_INDEX_ENTRY_FIXED_HEAD_STRUCT.unpack_from(
            decoded_payload, cursor
        )
        cursor += 32

        req_chunks = expected_chunk_count(c4)
        chunk_meta: tuple[int, ...] = ()
        if req_chunks:
            chunk_bytes = req_chunks * 4
            if cursor + chunk_bytes > payload_len:
                raise DataIndexFormatError(
                    f"Truncated entry {idx} chunk_meta ({req_chunks} u32s) at payload offset {cursor}"
                )
            chunk_meta = struct.unpack_from(f"<{req_chunks}I", decoded_payload, cursor)
            cursor += chunk_bytes

        if cursor + 4 > payload_len:
            raise DataIndexFormatError(
                f"Truncated entry {idx} group/flags at payload offset {cursor} (len={payload_len})"
            )
        group_id, flag_a, flag_b = DATA_INDEX_ENTRY_TAIL_STRUCT.unpack_from(decoded_payload, cursor)
        cursor += 4

        entries.append(
            DataIndexEntry(
                c0=c0,
                c1=c1,
                c2=c2,
                c3=c3,
                c4=c4,
                c5=c5,
                c6=c6,
                tail4=tail4,
                chunk_meta=chunk_meta,
                group_id=group_id,
                flag_a=flag_a,
                flag_b=flag_b,
            )
        )

    # Name table section (0x100109ce..0x10010add)
    if cursor + 4 > payload_len:
        raise DataIndexFormatError(
            f"Truncated name_count at payload offset {cursor} (len={payload_len})"
        )
    name_count = struct.unpack_from("<I", decoded_payload, cursor)[0]
    cursor += 4

    names: list[str] = []
    name_blob_size: int | None = None
    if name_count > 0:
        offsets_bytes = name_count * 2
        if cursor + offsets_bytes + 2 > payload_len:
            raise DataIndexFormatError(
                f"Truncated name_offsets/name_blob_size at payload offset {cursor} "
                f"(name_count={name_count}, len={payload_len})"
            )
        name_offsets = struct.unpack_from(f"<{name_count}H", decoded_payload, cursor)
        cursor += offsets_bytes
        name_blob_size = struct.unpack_from("<H", decoded_payload, cursor)[0]
        cursor += 2
        if cursor + name_blob_size > payload_len:
            raise DataIndexFormatError(
                f"Truncated name_blob ({name_blob_size} bytes) at payload offset {cursor} (len={payload_len})"
            )
        name_blob = decoded_payload[cursor : cursor + name_blob_size]
        for n_idx, off in enumerate(name_offsets):
            if off >= name_blob_size:
                raise DataIndexFormatError(
                    f"name_offsets[{n_idx}]={off} out of bounds for name_blob_size={name_blob_size}"
                )
            nul_pos = name_blob.find(b"\x00", off)
            if nul_pos == -1:
                raise DataIndexFormatError(
                    f"Unterminated C string for names[{n_idx}] starting at name_blob+{off}"
                )
            raw_name = name_blob[off:nul_pos]
            try:
                names.append(raw_name.decode("utf-8"))
            except UnicodeDecodeError:
                names.append(raw_name.decode("latin1"))
        cursor += name_blob_size

    # Optional map section (0x10010adf..0x10010c95)
    if cursor + 1 > payload_len:
        raise DataIndexFormatError(
            f"Truncated optional_section_present flag at payload offset {cursor} (len={payload_len})"
        )
    opt_flag = decoded_payload[cursor]
    cursor += 1
    optional_section_present = opt_flag != 0

    optional_map: list[OptionalMapEntry] = []
    if optional_section_present:
        if cursor + 4 > payload_len:
            raise DataIndexFormatError(
                f"Truncated optional map_entry_count at payload offset {cursor} (len={payload_len})"
            )
        map_entry_count = struct.unpack_from("<I", decoded_payload, cursor)[0]
        cursor += 4
        for m_idx in range(map_entry_count):
            if cursor + 8 > payload_len:
                raise DataIndexFormatError(
                    f"Truncated optional_map[{m_idx}] header at payload offset {cursor}"
                )
            entry_index, value_count = struct.unpack_from("<2I", decoded_payload, cursor)
            cursor += 8
            val_bytes = value_count * 4
            if cursor + val_bytes > payload_len:
                raise DataIndexFormatError(
                    f"Truncated optional_map[{m_idx}] values ({value_count} u32s) at payload offset {cursor}"
                )
            values = (
                struct.unpack_from(f"<{value_count}I", decoded_payload, cursor)
                if value_count
                else ()
            )
            cursor += val_bytes
            if entry_index >= entry_count:
                raise DataIndexFormatError(
                    f"optional_map[{m_idx}].entry_index={entry_index} >= entry_count={entry_count}"
                )
            ref = entries[entry_index]
            optional_map.append(
                OptionalMapEntry(
                    entry_index=entry_index,
                    values=values,
                    resolved_key=(ref.c0, ref.c1),
                )
            )

    trailing_payload_bytes = payload_len - cursor
    if strict_exact_length and trailing_payload_bytes != 0:
        raise DataIndexFormatError(
            f"Decoded payload has {trailing_payload_bytes} unconsumed trailing bytes "
            f"(consumed {cursor} of {payload_len})"
        )

    doc = DataIndexDocument(
        header_unknown_u32=header_unknown_u32,
        payload_reserved_u32=payload_reserved_u32,
        entries=tuple(entries),
        names=tuple(names),
        optional_section_present=optional_section_present,
        optional_map=tuple(optional_map),
    )
    return ParsedDataIndex(
        file_size=file_size,
        file_crc32=compute_file_crc32(blob),
        header_unknown_u32=header_unknown_u32,
        decoded_size=decoded_size,
        stored_size=stored_size,
        is_compressed=is_compressed,
        lzma_props_hex=lzma_props_hex,
        lzma_params=lzma_params,
        trailing_file_bytes=trailing_file_bytes,
        trailing_payload_bytes=trailing_payload_bytes,
        name_blob_size=name_blob_size,
        document=doc,
    )


# ---------------------------------------------------------------------------
# Builders: strict complete-metadata builder vs explicit unsafe diagnostic builder
# ---------------------------------------------------------------------------


def _parse_int_field(val: Any, field_name: str) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        return int(val, 0)
    raise DataIndexFormatError(f"Expected integer or hex string for {field_name}, got {val!r}")


def build_from_resource_and_metadata(
    records: list[ResourceIndexRecord], metadata: dict[str, Any]
) -> DataIndexDocument:
    """Build a DataIndexDocument by copying c0..c6 from Resource.data and requiring ALL unknown fields.

    Raises MissingMetadataError if any entry lacks tail4, required chunk_meta, group_id,
    flag_a, or flag_b.
    """
    if not isinstance(metadata, dict):
        raise MissingMetadataError("External metadata must be a JSON object.")

    entries_meta = metadata.get("entries")
    if not isinstance(entries_meta, dict):
        raise MissingMetadataError(
            "External metadata is missing required 'entries' mapping keyed by '<c0_hex>:<c1_hex>' or record_id.",
            missing_summary={"missing_entries_section": True, "required_entries": len(records)},
        )

    missing_entries = 0
    missing_tail4 = 0
    missing_chunk_meta = 0
    missing_group_id = 0
    missing_flag_a = 0
    missing_flag_b = 0
    built_entries: list[DataIndexEntry] = []

    for rec in records:
        item = entries_meta.get(rec.key_hex)
        if item is None:
            item = entries_meta.get(str(rec.record_id))
        if not isinstance(item, dict):
            missing_entries += 1
            missing_tail4 += 1
            if rec.expected_chunk_meta_count > 0:
                missing_chunk_meta += 1
            missing_group_id += 1
            missing_flag_a += 1
            missing_flag_b += 1
            continue

        entry_ok = True
        if "tail4" not in item or item["tail4"] is None:
            missing_tail4 += 1
            entry_ok = False
        if "group_id" not in item or item["group_id"] is None:
            missing_group_id += 1
            entry_ok = False
        if "flag_a" not in item or item["flag_a"] is None:
            missing_flag_a += 1
            entry_ok = False
        if "flag_b" not in item or item["flag_b"] is None:
            missing_flag_b += 1
            entry_ok = False

        req_chunks = rec.expected_chunk_meta_count
        raw_chunks = item.get("chunk_meta")
        if req_chunks > 0:
            if not isinstance(raw_chunks, list) or len(raw_chunks) != req_chunks:
                missing_chunk_meta += 1
                entry_ok = False
        elif raw_chunks is not None and raw_chunks != []:
            raise DataIndexFormatError(
                f"Record {rec.record_id} ({rec.key_hex}) has c4={rec.c4} <= 65536 and must not have chunk_meta"
            )

        if not entry_ok:
            continue

        chunk_tuple = (
            tuple(_parse_int_field(v, f"entries[{rec.key_hex}].chunk_meta[{k}]") for k, v in enumerate(raw_chunks))
            if req_chunks > 0
            else ()
        )
        built_entries.append(
            DataIndexEntry(
                c0=rec.c0,
                c1=rec.c1,
                c2=rec.c2,
                c3=rec.c3,
                c4=rec.c4,
                c5=rec.c5,
                c6=rec.c6,
                tail4=_parse_int_field(item["tail4"], f"entries[{rec.key_hex}].tail4"),
                chunk_meta=chunk_tuple,
                group_id=_parse_int_field(item["group_id"], f"entries[{rec.key_hex}].group_id"),
                flag_a=_parse_int_field(item["flag_a"], f"entries[{rec.key_hex}].flag_a"),
                flag_b=_parse_int_field(item["flag_b"], f"entries[{rec.key_hex}].flag_b"),
            )
        )

    if any((missing_entries, missing_tail4, missing_chunk_meta, missing_group_id, missing_flag_a, missing_flag_b)):
        summary = {
            "total_records": len(records),
            "missing_entries": missing_entries,
            "missing_tail4": missing_tail4,
            "missing_chunk_meta_entries": missing_chunk_meta,
            "missing_group_id": missing_group_id,
            "missing_flag_a": missing_flag_a,
            "missing_flag_b": missing_flag_b,
        }
        raise MissingMetadataError(
            "Refusing to build Data.index.txt with incomplete external metadata: "
            + ", ".join(f"{k}={v}" for k, v in summary.items() if v),
            missing_summary=summary,
        )

    header_unknown_u32 = _parse_int_field(metadata.get("header_unknown_u32", 0), "header_unknown_u32")
    payload_reserved_u32 = _parse_int_field(metadata.get("payload_reserved_u32", 0), "payload_reserved_u32")
    raw_names = metadata.get("names", [])
    if not isinstance(raw_names, list) or not all(isinstance(n, str) for n in raw_names):
        raise DataIndexFormatError("metadata.names must be a list of strings")

    opt_present = bool(metadata.get("optional_section_present", False))
    raw_opt_map = metadata.get("optional_map", [])
    if not isinstance(raw_opt_map, list):
        raise DataIndexFormatError("metadata.optional_map must be a list")
    opt_entries: list[OptionalMapEntry] = []
    for idx, item in enumerate(raw_opt_map):
        if not isinstance(item, dict) or "entry_index" not in item or "values" not in item:
            raise DataIndexFormatError(f"metadata.optional_map[{idx}] must have entry_index and values")
        vals = item["values"]
        if not isinstance(vals, list):
            raise DataIndexFormatError(f"metadata.optional_map[{idx}].values must be a list")
        entry_idx = _parse_int_field(item["entry_index"], f"optional_map[{idx}].entry_index")
        resolved_key = (
            (built_entries[entry_idx].c0, built_entries[entry_idx].c1)
            if 0 <= entry_idx < len(built_entries)
            else None
        )
        opt_entries.append(
            OptionalMapEntry(
                entry_index=entry_idx,
                values=tuple(_parse_int_field(v, f"optional_map[{idx}].values[{j}]") for j, v in enumerate(vals)),
                resolved_key=resolved_key,
            )
        )

    return DataIndexDocument(
        header_unknown_u32=header_unknown_u32,
        payload_reserved_u32=payload_reserved_u32,
        entries=tuple(built_entries),
        names=tuple(raw_names),
        optional_section_present=opt_present,
        optional_map=tuple(opt_entries),
    )


def build_unsafe_diagnostic_document(
    records: list[ResourceIndexRecord],
    *,
    mode: str = "empty-shell",
    placeholder_style: str = "sentinel",
) -> tuple[DataIndexDocument, dict[str, Any]]:
    """Construct a structurally valid UNSAFE / DIAGNOSTIC ONLY document for parser round-trip testing.

    NEVER produces a playable Data.index.txt.
    """
    if mode not in ("empty-shell", "placeholder-entries"):
        raise ValueError(f"Unsupported diagnostic mode: {mode!r}")
    if placeholder_style not in ("sentinel", "zero"):
        raise ValueError(f"Unsupported placeholder style: {placeholder_style!r}")

    if mode == "empty-shell":
        doc = DataIndexDocument(
            header_unknown_u32=0,
            payload_reserved_u32=0,
            entries=(),
            names=(),
            optional_section_present=False,
            optional_map=(),
        )
        diag_meta = {
            "unsafe_diagnostic": True,
            "playable": False,
            "diagnostic_mode": mode,
            "warning": UNSAFE_DIAGNOSTIC_WARNING,
            "copied_resource_records": 0,
            "omitted_resource_records": len(records),
            "fabricated_fields": [
                "header_unknown_u32=0",
                "payload_reserved_u32=0",
                "entry_count=0",
                "name_count=0",
                "optional_section_present=0",
            ],
        }
        return doc, diag_meta

    group_val = SENTINEL_GROUP_ID if placeholder_style == "sentinel" else 0
    flag_a_val = SENTINEL_FLAG_A if placeholder_style == "sentinel" else 0
    flag_b_val = SENTINEL_FLAG_B if placeholder_style == "sentinel" else 0

    entries: list[DataIndexEntry] = []
    total_chunk_u32s = 0
    chunked_entries = 0
    for rec in records:
        k = rec.expected_chunk_meta_count
        if k > 0:
            chunked_entries += 1
            total_chunk_u32s += k
        entries.append(
            DataIndexEntry(
                c0=rec.c0,
                c1=rec.c1,
                c2=rec.c2,
                c3=rec.c3,
                c4=rec.c4,
                c5=rec.c5,
                c6=rec.c6,
                tail4=0,
                chunk_meta=(0,) * k,
                group_id=group_val,
                flag_a=flag_a_val,
                flag_b=flag_b_val,
            )
        )

    doc = DataIndexDocument(
        header_unknown_u32=0,
        payload_reserved_u32=0,
        entries=tuple(entries),
        names=(),
        optional_section_present=False,
        optional_map=(),
    )
    diag_meta = {
        "unsafe_diagnostic": True,
        "playable": False,
        "diagnostic_mode": mode,
        "placeholder_style": placeholder_style,
        "warning": UNSAFE_DIAGNOSTIC_WARNING,
        "copied_resource_records": len(records),
        "fabricated_tail4_count": len(records),
        "fabricated_chunk_meta_entries": chunked_entries,
        "fabricated_chunk_meta_u32s": total_chunk_u32s,
        "fabricated_group_and_flags_count": len(records),
        "name_count": 0,
        "optional_section_present": False,
    }
    return doc, diag_meta


# ---------------------------------------------------------------------------
# Output path safety guards (no-overwrite + forbid artifacts/myhero_local_client)
# ---------------------------------------------------------------------------


def _default_workspace_root() -> Path:
    return Path(__file__).resolve().parent.parent


def validate_output_path(output_path: Path, *, workspace_root: Path | None = None) -> Path:
    """Validate that output_path does not touch artifacts/myhero_local_client and does not exist."""
    raw_parts_lower = [p.lower() for p in output_path.parts]
    if FORBIDDEN_CLIENT_DIR_COMPONENT in raw_parts_lower:
        raise UnsafeOutputPathError(
            f"Refusing to touch protected client directory ({FORBIDDEN_CLIENT_DIR_COMPONENT}): {output_path}"
        )

    resolved = output_path.resolve(strict=False)
    resolved_parts_lower = [p.lower() for p in resolved.parts]
    if FORBIDDEN_CLIENT_DIR_COMPONENT in resolved_parts_lower:
        raise UnsafeOutputPathError(
            f"Refusing to touch protected client directory ({FORBIDDEN_CLIENT_DIR_COMPONENT}): {resolved}"
        )

    ws_root = (workspace_root or _default_workspace_root()).resolve(strict=False)
    forbidden_dir = (ws_root / "artifacts" / FORBIDDEN_CLIENT_DIR_COMPONENT).resolve(strict=False)
    try:
        resolved.relative_to(forbidden_dir)
    except ValueError:
        pass
    else:
        raise UnsafeOutputPathError(
            f"Refusing to write inside protected client directory {forbidden_dir}: {resolved}"
        )

    if output_path.exists() or output_path.is_symlink() or resolved.exists() or resolved.is_symlink():
        raise FileExistsError(f"Refusing to overwrite existing output file: {output_path}")

    return resolved


def write_bytes_safely(
    output_path: Path, data: bytes, *, workspace_root: Path | None = None
) -> Path:
    """Atomically write bytes to a brand-new path after enforcing all safety guards."""
    resolved = validate_output_path(output_path, workspace_root=workspace_root)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(resolved, "xb") as out_f:
            out_f.write(data)
    except FileExistsError as exc:
        raise FileExistsError(f"Refusing to overwrite existing output file: {resolved}") from exc
    return resolved


# ---------------------------------------------------------------------------
# Human-readable formatting & CLI
# ---------------------------------------------------------------------------


def format_analysis_report(report: dict[str, Any]) -> str:
    arc = report["resource_archive"]
    copyable = report["copyable_from_resource_data"]
    missing = report["unknown_or_missing_fields"]
    lines = [
        f"Resource.data Analysis: {arc['archive_path']}",
        f"  File size / records     : {arc['file_size']:,} bytes | primary={arc['primary_count']} secondary={arc['secondary_count']}",
        f"  Internal index checks   : crc32_ok={arc['index_crc32_ok']} c0_asc={arc['c0_strictly_ascending']} "
        f"contiguous={arc['layout_contiguous']} props={arc['index_lzma_props_hex'] or 'none'}",
        "Copyable from Resource.data (exact):",
        f"  c0..c6 (28B x N)        : {copyable['entry_count']:,} records ({copyable['c0_to_c6_bytes']:,} bytes) "
        f"[lzma={copyable['compressed_entries']}, stored={copyable['stored_entries']}]",
        f"  Chunked entries (c4>64K): {copyable['entries_requiring_chunk_meta']:,} records -> "
        f"{copyable['total_chunk_meta_u32s']:,} chunk_meta u32 slots (max {copyable['max_chunk_meta_per_entry']}/entry)",
        f"  Projected entry bytes   : {copyable['entry_section_wire_bytes']:,} bytes "
        f"(min decoded payload w/o names/opt: {copyable['projected_min_decoded_payload_bytes_without_names_or_opt']:,} bytes)",
        f"  Min empty shell         : {copyable['empty_shell_min_decoded_payload_bytes']}B decoded / "
        f"{copyable['empty_shell_min_container_bytes']}B uncompressed container",
        "Missing / Unknown fields (NOT recoverable from Resource.data alone):",
        f"  tail4 (+0x1c)           : {missing['tail4_per_entry']['count']:,} missing ({missing['tail4_per_entry']['bytes']:,} bytes)",
        f"  chunk_meta (+0x20 vec)  : {missing['chunk_meta_u32s']['count']:,} missing u32s across "
        f"{missing['chunk_meta_u32s']['affected_entries']:,} entries ({missing['chunk_meta_u32s']['bytes']:,} bytes)",
        f"  group_id / flag_a / b   : {missing['group_id_u16']['count']:,} missing tuples",
        "  name table / opt map    : missing (names vector [edi+0xe8] + optional map [edi+0x100])",
        "  outer header[0] / +0x04 : unknown (unused/skipped by FUN_10010610)",
        "  expected file CRC32     : derivable after build; write decimal value to ServerList.txt [Version] CRC",
        f"Playable Data.index.txt?  : {report['can_build_playable_data_index']}",
        f"Reason                    : {report['refusal_reason']}",
    ]
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only analyzer, strict parser, and guarded builder for MyHero ('疯狂勇士') "
            "Data.index.txt containers (FUN_10010610). Defaults to read-only --analyze/--dry-run."
        )
    )
    parser.add_argument(
        "archive",
        nargs="?",
        default=None,
        help="Path to Resource.data archive (also accepted via --input).",
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input_opt",
        default=None,
        help="Path to Resource.data archive.",
    )
    parser.add_argument(
        "--analyze",
        action="store_true",
        help="Read-only analysis of Resource.data vs Data.index.txt requirements (default mode).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Perform validation/build planning without writing any output file.",
    )
    parser.add_argument(
        "--parse",
        metavar="DATA_INDEX_PATH",
        default=None,
        help="Strictly parse and validate an existing Data.index.txt container (read-only).",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="NEW_PATH",
        default=None,
        help=(
            "Explicit new output path to write a Data.index.txt container. "
            "Refuses to overwrite existing files and unconditionally forbids artifacts/myhero_local_client."
        ),
    )
    parser.add_argument(
        "--metadata",
        metavar="METADATA_JSON",
        default=None,
        help="Path to JSON file providing complete external fields (tail4, chunk_meta, group_id, flags, names, optional_map).",
    )
    parser.add_argument(
        "--allow-unsafe-diagnostic",
        action="store_true",
        help=(
            "EXPLICIT OPT-IN to emit a structurally valid UNSAFE / DIAGNOSTIC container "
            "with placeholder unknown fields (NOT playable; for parser round-trip tests only)."
        ),
    )
    parser.add_argument(
        "--diagnostic-mode",
        choices=("empty-shell", "placeholder-entries"),
        default="empty-shell",
        help="Diagnostic container shape when --allow-unsafe-diagnostic is set (default: empty-shell).",
    )
    parser.add_argument(
        "--placeholder-style",
        choices=("sentinel", "zero"),
        default="sentinel",
        help="Placeholder values for group_id/flag_a/flag_b in placeholder-entries mode (default: sentinel 0xFFFF/0xFE/0xFE).",
    )
    parser.add_argument(
        "--compression",
        choices=("lzma", "none"),
        default="lzma",
        help="Container compression mode (default: lzma; auto-falls back to uncompressed if LZMA does not shrink).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # Mode 1: Strict read-only container parser
    if args.parse is not None:
        parse_path = Path(args.parse)
        if not parse_path.is_file():
            print(f"Error: Data.index.txt file not found: {parse_path}", file=sys.stderr)
            return 2
        try:
            parsed = parse_data_index(parse_path.read_bytes(), strict_exact_length=True)
        except DataIndexError as exc:
            print(f"Error: invalid Data.index.txt container: {exc}", file=sys.stderr)
            return 1
        summary = parsed.to_summary_dict()
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(f"Parsed Data.index.txt OK: {parse_path}")
            for k, v in summary.items():
                print(f"  {k:<28s}: {v}")
        return 0

    archive_arg = args.input_opt or args.archive
    if not archive_arg:
        parser.error("Input Resource.data path is required (or pass --parse <Data.index.txt>).")
    archive_path = Path(archive_arg)
    if not archive_path.is_file():
        print(f"Error: Resource.data file not found: {archive_path}", file=sys.stderr)
        return 2

    try:
        analysis = analyze_resource_for_data_index(archive_path)
    except DataIndexError as exc:
        print(f"Error: failed to analyze Resource.data: {exc}", file=sys.stderr)
        return 1

    # Default mode: read-only analysis (no output path requested, or --analyze without --output)
    if args.output is None and not args.allow_unsafe_diagnostic and args.metadata is None:
        if args.json:
            print(json.dumps(analysis, indent=2, ensure_ascii=False))
        else:
            print(format_analysis_report(analysis))
        return 0

    # If --output was requested, validate output path safety FIRST (even before --dry-run write)
    output_path: Path | None = Path(args.output) if args.output is not None else None
    if output_path is not None:
        try:
            validate_output_path(output_path)
        except (UnsafeOutputPathError, FileExistsError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    # Load records for build / validation
    _, records, _ = read_resource_archive_index(archive_path)
    use_compression = args.compression == "lzma"

    diag_meta: dict[str, Any] | None = None
    if args.metadata is not None:
        if args.allow_unsafe_diagnostic:
            print(
                "Error: do not combine --metadata with --allow-unsafe-diagnostic; "
                "use --metadata for complete external data or --allow-unsafe-diagnostic for placeholder diagnostics.",
                file=sys.stderr,
            )
            return 2
        meta_path = Path(args.metadata)
        if not meta_path.is_file():
            print(f"Error: metadata JSON file not found: {meta_path}", file=sys.stderr)
            return 2
        try:
            meta_obj = json.loads(meta_path.read_text(encoding="utf-8"))
            doc = build_from_resource_and_metadata(records, meta_obj)
        except MissingMetadataError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        except (ValueError, DataIndexError) as exc:
            print(f"Error: invalid metadata: {exc}", file=sys.stderr)
            return 1
    elif args.allow_unsafe_diagnostic:
        doc, diag_meta = build_unsafe_diagnostic_document(
            records,
            mode=args.diagnostic_mode,
            placeholder_style=args.placeholder_style,
        )
    else:
        # User asked for --output without complete metadata and without --allow-unsafe-diagnostic: REFUSE!
        print(f"Error: {analysis['refusal_reason']}", file=sys.stderr)
        print(
            "Hint: supply complete external fields via --metadata <json>, or pass "
            "--allow-unsafe-diagnostic ONLY to generate an explicitly non-playable diagnostic container "
            "for parser round-trip testing.",
            file=sys.stderr,
        )
        return 2

    try:
        container_bytes, encode_info = encode_data_index(doc, compress=use_compression)
        parsed_roundtrip = parse_data_index(container_bytes, strict_exact_length=True)
    except DataIndexError as exc:
        print(f"Error: failed to encode/verify Data.index.txt container: {exc}", file=sys.stderr)
        return 1

    result_payload: dict[str, Any] = {
        "mode": "dry_run" if (args.dry_run or output_path is None) else "written",
        "source_resource_data": str(archive_path),
        "output_path": str(output_path) if output_path is not None else None,
        "written": False,
        "playable": False if diag_meta is not None else None,
        "unsafe_diagnostic": bool(diag_meta is not None),
        "diagnostic_info": diag_meta,
        "container": encode_info,
        "roundtrip_verified": parsed_roundtrip.document == doc,
    }

    if not args.dry_run and output_path is not None:
        try:
            written_path = write_bytes_safely(output_path, container_bytes)
        except (UnsafeOutputPathError, FileExistsError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        result_payload["output_path"] = str(written_path)
        result_payload["written"] = True

    if args.json:
        print(json.dumps(result_payload, indent=2, ensure_ascii=False))
    else:
        if diag_meta is not None:
            print(f"WARNING: {diag_meta['warning']}", file=sys.stderr)
        status = "WROTE" if result_payload["written"] else "DRY-RUN (no file written)"
        print(f"[{status}] entries={len(doc.entries)} decoded={encode_info['decoded_size']} "
              f"stored={encode_info['stored_size']} compressed={encode_info['is_compressed']} "
              f"crc32={encode_info['file_crc32']} roundtrip_ok={result_payload['roundtrip_verified']}")
        if result_payload["written"]:
            print(f"  output: {result_payload['output_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
