#!/usr/bin/env python3
"""Read-only inspector and extractor for MyHero ("疯狂勇士") Resource.data archives.

Verified archive structure (PF01 / "10PF" + "eyuq" block framing):
- Tail 16-byte footer: <index_offset_xor, index_comp_crc32, reserved_u32, magic_u32>
  - magic_u32 == 0x46503031 (ASCII "10PF")
  - index_offset == index_offset_xor ^ 0x0D3D
  - index_comp_crc32 == zlib.crc32(archive[index_offset + 8 : index_offset + 8 + index_comp_size])
- Index header at index_offset (8 bytes):
  - index_uncomp_size == u32_le[0] ^ 0x2685
  - index_comp_size   == u32_le[1] ^ 0x2382
  - Followed by index_comp_size bytes: 5-byte LZMA1 properties + raw LZMA1 stream
    (no EOS marker; decompressed using known index_uncomp_size).
- Decompressed index layout:
  - u32 primary_count
  - primary_count * 28-byte records: <c0, c1, c2, c3, c4, c5, c6> (7x uint32 LE)
      c0: primary key / hash1 (strictly ascending)
      c1: secondary key / hash2
      c2: CRC32 of on-disk payload archive[c5 : c5 + c4 - 4]
      c3: logical uncompressed target size
      c4: logical stored/compressed size (on-disk payload length is strictly c4 - 4)
      c5: file offset of on-disk payload
      c6: reserved / flags (0 in all observed records; preserved verbatim)
  - u32 secondary_count + secondary_count * 8-byte entries
  - trailing bytes (2 zero bytes in observed archive)
- Per-block framing at archive[c5 - 16 : c5] (16 bytes):
  - <0x71757965 ("eyuq"), c0 ^ 0x71757965, c1 ^ 0x31303240, c2 ^ 0x746f6d2e>
- Missing 4-byte logical tail:
  - Each block stores c4 - 4 bytes on disk; the final 4 logical bytes are supplied
    at runtime from an external manifest table (not stored inside Resource.data).
  - This tool NEVER reads past c5 + c4 - 4 into the next block header and NEVER
    silently fabricates missing tail bytes.

Safety guarantees:
- Strictly read-only on the input archive; never loads or executes any PE binary.
- Refuses to overwrite existing files (atomic exclusive creation).
- Confines all output paths strictly within the user-specified output directory.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import lzma
import os
import struct
import sys
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Iterable

FOOTER_MAGIC = 0x46503031  # ASCII "10PF"
FOOTER_SIZE = 16
INDEX_OFFSET_XOR = 0x0D3D
INDEX_UNCOMP_XOR = 0x2685
INDEX_COMP_XOR = 0x2382

BLOCK_HEADER_SIZE = 16
BLOCK_MARKER = 0x71757965  # ASCII "eyuq"
BLOCK_C0_XOR = 0x71757965
BLOCK_C1_XOR = 0x31303240
BLOCK_C2_XOR = 0x746F6D2E

RECORD_STRUCT = struct.Struct("<7I")
HEADER_STRUCT = struct.Struct("<4I")
FOOTER_STRUCT = struct.Struct("<4I")
INDEX_HDR_STRUCT = struct.Struct("<2I")
SECONDARY_ENTRY_STRUCT = struct.Struct("<2I")


class ArchiveFormatError(ValueError):
    """Raised when the input archive violates expected PF01 format invariants."""


@dataclass(frozen=True)
class ArchiveInfo:
    archive_path: str
    file_size: int
    footer_magic: str
    footer_reserved_u32: int
    index_offset: int
    index_uncompressed_size: int
    index_compressed_size: int
    index_crc32_expected: str
    index_crc32_actual: str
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
class IndexRecord:
    record_id: int
    c0_key_hi: int
    c1_key_lo: int
    c2_crc32: int
    c3_uncompressed_size: int
    c4_logical_stored_size: int
    c5_payload_offset: int
    c6_reserved: int

    @property
    def is_compressed(self) -> bool:
        return self.c4_logical_stored_size < self.c3_uncompressed_size

    @property
    def disk_payload_size(self) -> int:
        return max(0, self.c4_logical_stored_size - 4)


@dataclass
class RecordInspection:
    record_id: int
    c0_key_hi: str
    c1_key_lo: str
    c2_crc32_expected: str
    c2_crc32_actual: str
    crc32_ok: bool
    block_header_ok: bool
    block_marker: str
    c3_uncompressed_size: int
    c4_logical_stored_size: int
    disk_payload_size: int
    c5_payload_offset: int
    c6_reserved: int
    compression: str
    lzma_props_hex: str
    actual_decoded_size: int | None
    shortfall_bytes: int | None
    detected_type: str
    extension: str
    magic_hex: str
    status: str
    suggested_filename: str
    output_relpath: str = ""


def parse_lzma1_props(props: bytes) -> dict[str, int]:
    if len(props) != 5:
        raise ArchiveFormatError(f"Expected 5-byte LZMA properties, got {len(props)} bytes")
    prop_byte = props[0]
    if prop_byte >= 9 * 5 * 5:
        raise ArchiveFormatError(f"Invalid LZMA property byte: 0x{prop_byte:02x}")
    lc = prop_byte % 9
    rem = prop_byte // 9
    lp = rem % 5
    pb = rem // 5
    dict_size = struct.unpack_from("<I", props, 1)[0]
    if dict_size == 0:
        raise ArchiveFormatError("Invalid LZMA dictionary size: 0")
    return {
        "id": lzma.FILTER_LZMA1,
        "lc": lc,
        "lp": lp,
        "pb": pb,
        "dict_size": dict_size,
    }


def decompress_lzma1_alone_known_size(payload: bytes, uncompressed_size: int) -> bytes:
    """Decompress a complete 5-byte-props + raw LZMA1 stream with known output size."""
    if len(payload) < 5:
        raise ArchiveFormatError(f"LZMA payload too short ({len(payload)} bytes)")
    props = payload[:5]
    parse_lzma1_props(props)
    alone_stream = props + struct.pack("<Q", uncompressed_size) + payload[5:]
    out = lzma.decompress(alone_stream, format=lzma.FORMAT_ALONE)
    if len(out) != uncompressed_size:
        raise ArchiveFormatError(
            f"Decompressed size mismatch: got {len(out)}, expected {uncompressed_size}"
        )
    return out


def decompress_lzma1_raw_prefix(payload: bytes, max_output_size: int) -> bytes:
    """Decompress an LZMA1 payload (5B props + raw stream) without fabricating tail bytes."""
    if len(payload) < 5:
        raise ArchiveFormatError(f"LZMA payload too short ({len(payload)} bytes)")
    filt = parse_lzma1_props(payload[:5])
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filt])
    return decompressor.decompress(payload[5:], max_length=max_output_size)


def detect_content_type(buf: bytes) -> tuple[str, str]:
    """Identify content type and safe file extension from decoded/stored bytes."""
    if not buf:
        return ("empty", ".bin")
    if buf.startswith(b"DDS "):
        return ("dds", ".dds")
    if buf.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("png", ".png")
    if buf.startswith(b"\xff\xd8\xff"):
        return ("jpeg", ".jpg")
    if buf.startswith(b"OggS"):
        return ("ogg", ".ogg")
    if buf.startswith(b"RIFF") and len(buf) >= 12:
        fourcc = buf[8:12]
        if fourcc == b"WAVE":
            return ("wav", ".wav")
        if fourcc == b"ACON":
            return ("ani_cursor", ".ani")
        return ("riff", ".riff")
    if buf.startswith(b"BM"):
        return ("bmp", ".bmp")
    if buf.startswith(b"PK\x03\x04"):
        return ("zip", ".zip")
    if buf.startswith(b"tblx"):
        return ("tblx", ".tblx")
    if buf.startswith(b"\x00\x10[MeshSerializer"):
        return ("ogre_mesh", ".mesh")
    if buf.startswith(b"\x00\x10[Serializer_v"):
        return ("ogre_skeleton", ".skeleton")
    if buf.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return ("ole2", ".ole2")
    if buf.startswith(b"MZ\x90\x00") or (len(buf) >= 64 and buf[:2] == b"MZ" and b"PE\x00\x00" in buf[:1024]):
        # Never assign executable extension (.exe/.dll) to extracted payloads
        return ("pe_binary", ".pe.bin")
    if buf.startswith(b"\x00\x01\x00\x00") and len(buf) >= 16 and (b"FFTM" in buf[:64] or b"OS/2" in buf[:256] or b"head" in buf[:256]):
        return ("ttf_font", ".ttf")
    if len(buf) >= 22 and buf[:4] == b"\x00\x00\x02\x00" and buf[4:6] in (b"\x01\x00", b"\x02\x00") and buf[6] in (16, 32, 48, 64) and buf[7] in (16, 32, 48, 64):
        return ("cursor", ".cur")
    if buf.startswith(b"\xa1\xba\xf2\xf5"):
        # 0xF1-XORed PK\x03\x04 archive (same format as resource/core.dat)
        return ("xor_f1_zip", ".dat")
    if (
        len(buf) >= 18
        and buf[0] == 0
        and buf[1] == 0
        and buf[2] in (2, 3, 10, 11)
        and buf[3:7] == b"\x00\x00\x00\x00"
        and buf[16] in (8, 16, 24, 32)
    ):
        return ("tga", ".tga")

    stripped = buf[3:] if buf.startswith(b"\xef\xbb\xbf") else buf
    s = stripped.lstrip()
    sample = buf[:512]
    has_nul = b"\x00" in sample
    if not has_nul:
        if (
            s.startswith(b"<?xml")
            or s.startswith(b"<MyGUI")
            or s.startswith(b"<oe_")
            or s.startswith(b"<Object")
            or s.startswith(b"<shapes")
            or (s.startswith(b"<") and b">" in s[:128])
        ):
            return ("xml", ".xml")
        if s.startswith(b"material ") or (b"material " in s[:256] and b"technique" in buf[:2048]):
            return ("ogre_material", ".material")
        if s.startswith(b"particle_system "):
            return ("ogre_particle", ".particle")
        if s.startswith(b"effect "):
            return ("effect_script", ".effect")
        if s.startswith(b"skill "):
            return ("skill_script", ".skill")
        if s.startswith(b"function ") or s.startswith(b"local ") or s.startswith(b"--"):
            return ("lua", ".lua")
        ctrl = sum(1 for b in sample if b < 9 or (13 < b < 32))
        if ctrl == 0:
            if b"vertex_program" in sample or b"fragment_program" in sample:
                return ("ogre_program", ".program")
            if b"fileIn " in sample:
                return ("maxscript", ".ms")
            return ("text", ".txt")
    return ("binary", ".bin")


def parse_archive_index(
    fh: BinaryIO, archive_path: Path
) -> tuple[ArchiveInfo, list[IndexRecord], list[tuple[int, int]]]:
    """Parse and validate the PF01 footer, index header, LZMA index, and record table."""
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    if file_size < FOOTER_SIZE + 8:
        raise ArchiveFormatError(
            f"File too small to be a PF01 archive: {file_size} bytes ({archive_path})"
        )

    fh.seek(file_size - FOOTER_SIZE)
    footer_bytes = fh.read(FOOTER_SIZE)
    f0, f1_crc, f2_res, f3_magic = FOOTER_STRUCT.unpack(footer_bytes)
    if f3_magic != FOOTER_MAGIC:
        raise ArchiveFormatError(
            f"Invalid footer magic: 0x{f3_magic:08x} (expected 0x{FOOTER_MAGIC:08x} / '10PF')"
        )

    index_offset = f0 ^ INDEX_OFFSET_XOR
    if index_offset + 8 > file_size - FOOTER_SIZE:
        raise ArchiveFormatError(
            f"Decoded index_offset {index_offset} (0x{index_offset:x}) out of bounds "
            f"for file size {file_size}"
        )

    fh.seek(index_offset)
    u0, u1 = INDEX_HDR_STRUCT.unpack(fh.read(8))
    index_uncomp_size = u0 ^ INDEX_UNCOMP_XOR
    index_comp_size = u1 ^ INDEX_COMP_XOR
    if index_offset + 8 + index_comp_size > file_size - FOOTER_SIZE:
        raise ArchiveFormatError(
            f"Index compressed block [{index_offset + 8}..{index_offset + 8 + index_comp_size}) "
            f"exceeds footer start {file_size - FOOTER_SIZE}"
        )

    index_payload = fh.read(index_comp_size)
    if len(index_payload) != index_comp_size:
        raise ArchiveFormatError("Unexpected EOF while reading compressed index payload")

    actual_index_crc = zlib.crc32(index_payload) & 0xFFFFFFFF
    index_crc_ok = actual_index_crc == f1_crc

    if index_comp_size < index_uncomp_size:
        lzma_props_hex = index_payload[:5].hex()
        try:
            index_raw = decompress_lzma1_alone_known_size(index_payload, index_uncomp_size)
        except Exception as exc:
            raise ArchiveFormatError(f"Failed to decompress index LZMA stream: {exc}") from exc
    elif index_comp_size == index_uncomp_size:
        lzma_props_hex = ""
        index_raw = index_payload
    else:
        raise ArchiveFormatError(
            f"Index compressed size ({index_comp_size}) exceeds uncompressed size ({index_uncomp_size})"
        )

    if len(index_raw) < 8:
        raise ArchiveFormatError(f"Decompressed index too short: {len(index_raw)} bytes")

    primary_count = struct.unpack_from("<I", index_raw, 0)[0]
    primary_end = 4 + primary_count * RECORD_STRUCT.size
    if primary_end + 4 > len(index_raw):
        raise ArchiveFormatError(
            f"Primary table ({primary_count} records, end={primary_end}) exceeds index size {len(index_raw)}"
        )

    records: list[IndexRecord] = []
    for i in range(primary_count):
        c0, c1, c2, c3, c4, c5, c6 = RECORD_STRUCT.unpack_from(index_raw, 4 + i * RECORD_STRUCT.size)
        records.append(
            IndexRecord(
                record_id=i,
                c0_key_hi=c0,
                c1_key_lo=c1,
                c2_crc32=c2,
                c3_uncompressed_size=c3,
                c4_logical_stored_size=c4,
                c5_payload_offset=c5,
                c6_reserved=c6,
            )
        )

    secondary_count = struct.unpack_from("<I", index_raw, primary_end)[0]
    secondary_start = primary_end + 4
    secondary_end = secondary_start + secondary_count * SECONDARY_ENTRY_STRUCT.size
    if secondary_end > len(index_raw):
        raise ArchiveFormatError(
            f"Secondary table ({secondary_count} entries, end={secondary_end}) exceeds index size {len(index_raw)}"
        )
    secondary_entries = [
        SECONDARY_ENTRY_STRUCT.unpack_from(index_raw, secondary_start + j * SECONDARY_ENTRY_STRUCT.size)
        for j in range(secondary_count)
    ]
    trailing_bytes = index_raw[secondary_end:]

    c0_strictly_ascending = all(
        records[i].c0_key_hi < records[i + 1].c0_key_hi for i in range(len(records) - 1)
    )

    by_offset = sorted(records, key=lambda r: r.c5_payload_offset)
    overlap_count = 0
    nonstandard_gap_count = 0
    for k in range(len(by_offset) - 1):
        cur = by_offset[k]
        nxt = by_offset[k + 1]
        cur_disk_end = cur.c5_payload_offset + cur.disk_payload_size
        nxt_hdr_start = nxt.c5_payload_offset - BLOCK_HEADER_SIZE
        if nxt_hdr_start < cur_disk_end:
            overlap_count += 1
        elif nxt_hdr_start != cur_disk_end:
            nonstandard_gap_count += 1

    final_matches_index = bool(by_offset) and (
        by_offset[-1].c5_payload_offset + by_offset[-1].disk_payload_size == index_offset
    )
    layout_contiguous = (
        bool(by_offset)
        and by_offset[0].c5_payload_offset == BLOCK_HEADER_SIZE
        and overlap_count == 0
        and nonstandard_gap_count == 0
        and final_matches_index
    )

    info = ArchiveInfo(
        archive_path=str(archive_path),
        file_size=file_size,
        footer_magic=footer_bytes[12:16].decode("ascii", errors="replace"),
        footer_reserved_u32=f2_res,
        index_offset=index_offset,
        index_uncompressed_size=index_uncomp_size,
        index_compressed_size=index_comp_size,
        index_crc32_expected=f"0x{f1_crc:08x}",
        index_crc32_actual=f"0x{actual_index_crc:08x}",
        index_crc32_ok=index_crc_ok,
        index_lzma_props_hex=lzma_props_hex,
        primary_count=primary_count,
        secondary_count=secondary_count,
        index_trailing_hex=trailing_bytes.hex(),
        c0_strictly_ascending=c0_strictly_ascending,
        layout_contiguous=layout_contiguous,
        layout_overlap_count=overlap_count,
        layout_nonstandard_gap_count=nonstandard_gap_count,
        final_block_end_matches_index=final_matches_index,
    )
    return info, records, secondary_entries


def read_and_inspect_record(
    fh: BinaryIO,
    rec: IndexRecord,
    index_offset: int,
    *,
    decode_payload: bool = True,
) -> tuple[RecordInspection, bytes | None, bytes]:
    """Read one record's 16-byte header + (c4-4) disk payload and optionally decode it."""
    if rec.c4_logical_stored_size < 4:
        raise ArchiveFormatError(
            f"Record {rec.record_id}: logical stored size c4={rec.c4_logical_stored_size} < 4"
        )
    if rec.c4_logical_stored_size > rec.c3_uncompressed_size:
        raise ArchiveFormatError(
            f"Record {rec.record_id}: c4 ({rec.c4_logical_stored_size}) > c3 ({rec.c3_uncompressed_size})"
        )
    if rec.c5_payload_offset < BLOCK_HEADER_SIZE:
        raise ArchiveFormatError(
            f"Record {rec.record_id}: payload offset c5={rec.c5_payload_offset} < {BLOCK_HEADER_SIZE}"
        )
    disk_len = rec.disk_payload_size
    if rec.c5_payload_offset + disk_len > index_offset:
        raise ArchiveFormatError(
            f"Record {rec.record_id}: disk payload [{rec.c5_payload_offset}..{rec.c5_payload_offset + disk_len}) "
            f"exceeds index_offset {index_offset}"
        )

    fh.seek(rec.c5_payload_offset - BLOCK_HEADER_SIZE)
    hdr_bytes = fh.read(BLOCK_HEADER_SIZE)
    marker, h0, h1, h2 = HEADER_STRUCT.unpack(hdr_bytes)
    block_header_ok = (
        marker == BLOCK_MARKER
        and (h0 ^ BLOCK_C0_XOR) == rec.c0_key_hi
        and (h1 ^ BLOCK_C1_XOR) == rec.c1_key_lo
        and (h2 ^ BLOCK_C2_XOR) == rec.c2_crc32
    )

    disk_payload = fh.read(disk_len)
    if len(disk_payload) != disk_len:
        raise ArchiveFormatError(
            f"Record {rec.record_id}: truncated read (got {len(disk_payload)}, expected {disk_len})"
        )

    actual_crc = zlib.crc32(disk_payload) & 0xFFFFFFFF
    crc_ok = actual_crc == rec.c2_crc32

    compression = "lzma" if rec.is_compressed else "stored"
    lzma_props_hex = disk_payload[:5].hex() if (rec.is_compressed and len(disk_payload) >= 5) else ""

    decoded: bytes | None = None
    actual_decoded_size: int | None = None
    shortfall_bytes: int | None = None
    detected_type = "unprobed"
    ext = ".bin"
    magic_hex = ""
    status = "metadata_only"

    if decode_payload:
        if rec.is_compressed:
            try:
                decoded = decompress_lzma1_raw_prefix(disk_payload, rec.c3_uncompressed_size)
                actual_decoded_size = len(decoded)
                shortfall_bytes = rec.c3_uncompressed_size - actual_decoded_size
                detected_type, ext = detect_content_type(decoded)
                magic_hex = decoded[:16].hex()
                if shortfall_bytes == 0:
                    status = "lzma_ok"
                else:
                    status = "lzma_partial_missing_tail4"
            except Exception as exc:
                status = f"lzma_error:{type(exc).__name__}"
                detected_type = "lzma_error"
                ext = ".lzma.err.bin"
                magic_hex = disk_payload[:16].hex()
        else:
            decoded = disk_payload
            actual_decoded_size = len(decoded)
            shortfall_bytes = rec.c3_uncompressed_size - actual_decoded_size
            detected_type, ext = detect_content_type(decoded)
            magic_hex = decoded[:16].hex()
            status = "stored_ok" if shortfall_bytes == 0 else "stored_missing_tail4"
    else:
        if not rec.is_compressed:
            detected_type, ext = detect_content_type(disk_payload[:512])
            magic_hex = disk_payload[:16].hex()
            actual_decoded_size = len(disk_payload)
            shortfall_bytes = rec.c3_uncompressed_size - actual_decoded_size
            status = "stored_missing_tail4"
        else:
            magic_hex = disk_payload[:16].hex()

    suggested_filename = f"{rec.record_id:05d}_{rec.c0_key_hi:08x}_{rec.c1_key_lo:08x}{ext}"

    insp = RecordInspection(
        record_id=rec.record_id,
        c0_key_hi=f"0x{rec.c0_key_hi:08x}",
        c1_key_lo=f"0x{rec.c1_key_lo:08x}",
        c2_crc32_expected=f"0x{rec.c2_crc32:08x}",
        c2_crc32_actual=f"0x{actual_crc:08x}",
        crc32_ok=crc_ok,
        block_header_ok=block_header_ok,
        block_marker=f"0x{marker:08x}",
        c3_uncompressed_size=rec.c3_uncompressed_size,
        c4_logical_stored_size=rec.c4_logical_stored_size,
        disk_payload_size=disk_len,
        c5_payload_offset=rec.c5_payload_offset,
        c6_reserved=rec.c6_reserved,
        compression=compression,
        lzma_props_hex=lzma_props_hex,
        actual_decoded_size=actual_decoded_size,
        shortfall_bytes=shortfall_bytes,
        detected_type=detected_type,
        extension=ext,
        magic_hex=magic_hex,
        status=status,
        suggested_filename=suggested_filename,
    )
    return insp, decoded, disk_payload


def safe_resolve_child(root_dir: Path, rel_path: str) -> Path:
    """Resolve a relative path strictly inside root_dir, rejecting traversal or symlinks."""
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe relative output path rejected: {rel_path!r}")
    root_resolved = root_dir.resolve()
    target = (root_resolved / rel).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"Output path escapes target directory: {target} not in {root_resolved}") from exc
    return target


def write_bytes_no_overwrite(path: Path, data: bytes) -> None:
    """Atomically write bytes to a new file; fail if the file already exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "xb") as out_f:
            out_f.write(data)
    except FileExistsError as exc:
        raise FileExistsError(
            f"Refusing to overwrite existing file: {path}"
        ) from exc


def write_text_no_overwrite(path: Path, text: str) -> None:
    write_bytes_no_overwrite(path, text.encode("utf-8"))


def serialize_manifest_csv(inspections: list[RecordInspection]) -> str:
    if not inspections:
        return ""
    fieldnames = list(asdict(inspections[0]).keys())
    from io import StringIO

    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for item in inspections:
        writer.writerow(asdict(item))
    return buf.getvalue()


def serialize_manifest_json(
    info: ArchiveInfo,
    secondary_entries: list[tuple[int, int]],
    inspections: list[RecordInspection],
) -> str:
    payload = {
        "archive": asdict(info),
        "secondary_table": [{"u0": a, "u1": b} for a, b in secondary_entries],
        "records": [asdict(item) for item in inspections],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def parse_record_filter(spec: str | None, total_count: int) -> set[int] | None:
    if not spec:
        return None
    selected: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 0 or hi < lo or hi >= total_count:
                raise ValueError(f"Record range {part!r} out of bounds [0..{total_count - 1}]")
            selected.update(range(lo, hi + 1))
        else:
            idx = int(part)
            if idx < 0 or idx >= total_count:
                raise ValueError(f"Record index {idx} out of bounds [0..{total_count - 1}]")
            selected.add(idx)
    return selected


def build_summary_text(info: ArchiveInfo, inspections: list[RecordInspection]) -> str:
    total = len(inspections)
    crc_ok = sum(1 for x in inspections if x.crc32_ok)
    hdr_ok = sum(1 for x in inspections if x.block_header_ok)
    comp_cnt = sum(1 for x in inspections if x.compression == "lzma")
    stored_cnt = sum(1 for x in inspections if x.compression == "stored")
    type_counts = collections.Counter(x.detected_type for x in inspections)
    status_counts = collections.Counter(x.status for x in inspections)
    c6_values = collections.Counter(x.c6_reserved for x in inspections)

    lines = [
        f"Archive: {info.archive_path}",
        f"  File size       : {info.file_size:,} bytes (0x{info.file_size:08x})",
        f"  Footer magic    : {info.footer_magic!r} | footer[2]={info.footer_reserved_u32}",
        f"  Index offset    : {info.index_offset:,} (0x{info.index_offset:08x})",
        f"  Index sizes     : uncompressed={info.index_uncompressed_size:,}, compressed={info.index_compressed_size:,}, props={info.index_lzma_props_hex or 'none'}",
        f"  Index CRC32     : expected={info.index_crc32_expected} actual={info.index_crc32_actual} ok={info.index_crc32_ok}",
        f"  Index tables    : primary={info.primary_count}, secondary={info.secondary_count}, trailing=0x{info.index_trailing_hex}",
        f"  Order & layout  : c0_strict_asc={info.c0_strictly_ascending}, contiguous={info.layout_contiguous}, "
        f"overlaps={info.layout_overlap_count}, nonstd_gaps={info.layout_nonstandard_gap_count}, "
        f"final_end_eq_index={info.final_block_end_matches_index}",
        f"Inspected records : {total} (lzma={comp_cnt}, stored={stored_cnt})",
        f"  Block headers OK: {hdr_ok}/{total}",
        f"  Disk CRC32 OK   : {crc_ok}/{total}",
        f"  c6_reserved dist: {dict(c6_values)}",
        f"  Status breakdown: {dict(status_counts)}",
        "  Detected types  :",
    ]
    for dtype, count in type_counts.most_common():
        lines.append(f"    {dtype:<16s}: {count}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only inspector and safe extractor for MyHero ('疯狂勇士') PF01 Resource.data archives."
        )
    )
    parser.add_argument(
        "archive",
        nargs="?",
        default=None,
        help="Path to Resource.data archive (can also be supplied via --input).",
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input_opt",
        default=None,
        help="Path to Resource.data archive.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--list",
        action="store_true",
        help="Read-only listing/validation mode. Optionally export manifest via --manifest.",
    )
    mode.add_argument(
        "--extract-all",
        metavar="OUT_DIR",
        help="Extract records into OUT_DIR (never overwrites existing files; writes manifests).",
    )
    parser.add_argument(
        "--format",
        choices=("table", "csv", "json"),
        default="table",
        help="Output format for --list (default: table; or inferred from --manifest suffix).",
    )
    parser.add_argument(
        "--manifest",
        metavar="PATH",
        default=None,
        help="Path to write CSV/JSON manifest in --list mode (refuses to overwrite existing file).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="In --list mode, skip LZMA decompression (still checks 16B headers and CRC32).",
    )
    parser.add_argument(
        "--records",
        default=None,
        help="Filter specific record indices/ranges, e.g. '0,1,30,100-105'.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit processing to the first N matching records.",
    )
    parser.add_argument(
        "--types",
        default=None,
        help="Filter extracted/listed records by detected type (comma-separated, e.g. 'png,ogg,xml').",
    )
    parser.add_argument(
        "--raw-disk",
        action="store_true",
        help="In --extract-all mode, write untouched (c4-4) on-disk bytes instead of LZMA-decoding.",
    )
    parser.add_argument(
        "--group-by-type",
        action="store_true",
        help="In --extract-all mode, organize extracted files into subdirectories by detected type.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print aggregate archive verification statistics to stderr/stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    archive_arg = args.input_opt or args.archive
    if not archive_arg:
        parser.error("Input archive path is required (positional argument or --input).")
    archive_path = Path(archive_arg)
    if not archive_path.is_file():
        print(f"Error: archive file not found: {archive_path}", file=sys.stderr)
        return 2

    if args.limit is not None and args.limit < 0:
        print("Error: --limit must be >= 0", file=sys.stderr)
        return 2

    type_filter: set[str] | None = None
    if args.types:
        type_filter = {t.strip().lower() for t in args.types.split(",") if t.strip()}

    try:
        with open(archive_path, "rb") as fh:
            info, records, secondary_entries = parse_archive_index(fh, archive_path)
            selected_ids = parse_record_filter(args.records, len(records))

            decode_payload = not (args.list and args.fast)
            if type_filter and not decode_payload:
                print(
                    "Error: --types requires payload probing and cannot be combined with --fast",
                    file=sys.stderr,
                )
                return 2

            if args.extract_all:
                out_dir = Path(args.extract_all)
                out_dir.mkdir(parents=True, exist_ok=True)
                out_root = out_dir.resolve()

                # Pre-check manifest paths so we fail immediately before writing any payload
                manifest_json_path = safe_resolve_child(out_root, "manifest.json")
                manifest_csv_path = safe_resolve_child(out_root, "manifest.csv")
                for mp in (manifest_json_path, manifest_csv_path):
                    if mp.exists():
                        raise FileExistsError(f"Refusing to overwrite existing manifest: {mp}")

                inspections: list[RecordInspection] = []
                extracted_count = 0
                for rec in records:
                    if selected_ids is not None and rec.record_id not in selected_ids:
                        continue
                    insp, decoded, disk_payload = read_and_inspect_record(
                        fh, rec, info.index_offset, decode_payload=True
                    )
                    if type_filter is not None and insp.detected_type.lower() not in type_filter:
                        continue
                    if args.limit is not None and extracted_count >= args.limit:
                        break

                    if args.raw_disk:
                        out_bytes = disk_payload
                        filename = f"{rec.record_id:05d}_{rec.c0_key_hi:08x}_{rec.c1_key_lo:08x}.disk.bin"
                    else:
                        out_bytes = decoded if decoded is not None else disk_payload
                        filename = insp.suggested_filename

                    rel_str = (
                        f"files/{insp.detected_type}/{filename}"
                        if args.group_by_type
                        else f"files/{filename}"
                    )
                    target_path = safe_resolve_child(out_root, rel_str)
                    write_bytes_no_overwrite(target_path, out_bytes)
                    insp.output_relpath = rel_str
                    inspections.append(insp)
                    extracted_count += 1

                write_text_no_overwrite(
                    manifest_json_path,
                    serialize_manifest_json(info, secondary_entries, inspections),
                )
                write_text_no_overwrite(
                    manifest_csv_path,
                    serialize_manifest_csv(inspections),
                )
                print(build_summary_text(info, inspections))
                print(f"\nExtracted {extracted_count} file(s) to: {out_root}")
                print(f"Manifests written: {manifest_json_path.name}, {manifest_csv_path.name}")
                return 0

            # --list mode
            inspections = []
            for rec in records:
                if selected_ids is not None and rec.record_id not in selected_ids:
                    continue
                insp, _, _ = read_and_inspect_record(
                    fh, rec, info.index_offset, decode_payload=decode_payload
                )
                if type_filter is not None and insp.detected_type.lower() not in type_filter:
                    continue
                inspections.append(insp)
                if args.limit is not None and len(inspections) >= args.limit:
                    break

            if args.manifest:
                manifest_path = Path(args.manifest)
                fmt = args.format
                if fmt == "table":
                    suffix = manifest_path.suffix.lower()
                    if suffix == ".json":
                        fmt = "json"
                    elif suffix == ".csv":
                        fmt = "csv"
                    else:
                        fmt = "json"
                if fmt == "csv":
                    content = serialize_manifest_csv(inspections)
                else:
                    content = serialize_manifest_json(info, secondary_entries, inspections)
                write_text_no_overwrite(manifest_path, content)
                print(build_summary_text(info, inspections))
                print(f"\nManifest ({fmt}) written to: {manifest_path.resolve()}")
                return 0

            if args.format == "csv":
                sys.stdout.write(serialize_manifest_csv(inspections))
            elif args.format == "json":
                sys.stdout.write(serialize_manifest_json(info, secondary_entries, inspections))
            else:
                if args.summary or not inspections:
                    print(build_summary_text(info, inspections))
                    if inspections:
                        print()
                header = (
                    f"{'ID':>5s}  {'c0_key_hi':>10s}  {'c1_key_lo':>10s}  {'c2_crc32':>10s}  "
                    f"{'c3_uncomp':>10s}  {'c4_logic':>9s}  {'disk':>9s}  {'decoded':>10s}  "
                    f"{'comp':<6s}  {'type':<14s}  {'hdr':<3s}  {'crc':<3s}  {'status'}"
                )
                print(header)
                print("-" * len(header))
                for x in inspections:
                    dec_s = "-" if x.actual_decoded_size is None else str(x.actual_decoded_size)
                    print(
                        f"{x.record_id:5d}  {x.c0_key_hi:>10s}  {x.c1_key_lo:>10s}  {x.c2_crc32_expected:>10s}  "
                        f"{x.c3_uncompressed_size:10d}  {x.c4_logical_stored_size:9d}  {x.disk_payload_size:9d}  {dec_s:>10s}  "
                        f"{x.compression:<6s}  {x.detected_type:<14s}  {'OK' if x.block_header_ok else 'BAD':<3s}  "
                        f"{'OK' if x.crc32_ok else 'BAD':<3s}  {x.status}"
                    )
                if not args.summary:
                    print()
                    print(build_summary_text(info, inspections))
            return 0

    except (ArchiveFormatError, FileExistsError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
