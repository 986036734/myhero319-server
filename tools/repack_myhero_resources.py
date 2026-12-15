#!/usr/bin/env python3
"""EXPERIMENTAL_REPACK_NOT_ORIGINAL repacker for MyHero ("疯狂勇士") PF01 Resource.data.

Why this tool exists
--------------------
Every PF01 record stores only ``c4 - 4`` physical payload bytes: the last four logical
bytes of each stored stream are kept outside Resource.data and are supplied at runtime
from the ``tail4`` field of ``Data.index.txt``. A Resource.data obtained without its
matching Data.index.txt is therefore *physically* four bytes short per record.

This tool does NOT recover the original bytes and never claims to. It produces a NEW
self-consistent pair (``Resource.data`` + ``Data.index.txt``) for an isolated probe:

  * physical payload  = the ``c4 - 4`` bytes present on disk (read-only input)
  * logical payload   = recovered bytes padded with zeroes up to ``c3``
                        (for PNG blocks that end exactly on the IEND chunk header the
                        four missing bytes are the fixed IEND CRC ``AE426082`` instead)
  * stored stream     = stored blocks keep the padded logical payload as-is; LZMA blocks
                        recompress the padded logical payload with raw LZMA1
                        lc=3 / lp=0 / pb=2 / dict_size=65536 (5-byte props prefix)
  * new ``c4``        = length of that reconstructed stored stream
  * new ``tail4``     = last four bytes of that reconstructed stored stream (LE u32)
  * written payload   = first ``c4 - 4`` bytes of the reconstructed stored stream
  * new ``c2``        = IEEE CRC32 over exactly the bytes written on disk
  * ``c0``, ``c1``, ``c3``, ``c6`` are preserved; the 16-byte ``eyuq`` block header is
    recomputed from the new ``c0``/``c1``/``c2``
  * the rebuilt PF01 index is written **uncompressed** unless a strict LZMA round-trip
    succeeds: stdlib liblzma always ends raw LZMA1 streams with an end marker, while the
    PF01 index reader (``FORMAT_ALONE`` with a known size) rejects such a stream. Storing
    the index uses the engine's own ``stored_size == decoded_size`` branch (0x10010709) and
    keeps the tool's output readable by the tool's own parser. ``Data.index.txt`` may stay
    LZMA-compressed because its reader decodes raw LZMA1 with a known output size.

Because the new tail4 always matches the new stream, the pair is internally consistent:
the archive re-parses, all block headers and CRC32 values verify, and every recompressed
record decodes to exactly ``c3`` bytes. The final bytes of individual resources are still
approximations, and the package is marked EXPERIMENTAL_REPACK_NOT_ORIGINAL /
playable_unproven everywhere. Zero padding can break the semantics of individual mesh,
DDS and script resources.

Safety guarantees
-----------------
* Pure Python 3 standard library; no network access, no PE loading or execution.
* The source archive is opened read-only and never modified.
* Output must be a brand-new directory supplied explicitly by the user; an existing or
  non-empty target is refused, and so is any path containing ``myhero_local_client`` or the
  stock install root ``MyHeroes`` (``D:\\MyHeroes`` is read-only evidence, never a target).
* Nothing is written in the default ``--plan`` mode; ``--write`` is required to emit files.
* ``ServerList.txt`` is never edited; the hexadecimal CRC to copy into its ``[Version]``
  section is reported in the manifest and on stdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import re
import shutil
import struct
import sys
import time
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

_TOOLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TOOLS_DIR.parent
if str(_REPO_ROOT) not in sys.path:  # allow direct `python tools/repack_myhero_resources.py`
    sys.path.insert(0, str(_REPO_ROOT))

from tools.build_myhero_data_index import (  # noqa: E402
    DATA_INDEX_CHUNK_UNIT,
    DATA_INDEX_MIN_COMPRESSED_STORED_SIZE,
    DataIndexDocument,
    DataIndexEntry,
    compute_file_crc32,
    compress_lzma1_raw,
    decode_lzma1_props,
    encode_data_index,
    expected_chunk_count,
    parse_data_index,
)
from tools.extract_myhero_resources import (  # noqa: E402
    BLOCK_C0_XOR,
    BLOCK_C1_XOR,
    BLOCK_C2_XOR,
    BLOCK_HEADER_SIZE,
    BLOCK_MARKER,
    FOOTER_MAGIC,
    FOOTER_SIZE,
    FOOTER_STRUCT,
    HEADER_STRUCT,
    INDEX_COMP_XOR,
    INDEX_HDR_STRUCT,
    INDEX_OFFSET_XOR,
    INDEX_UNCOMP_XOR,
    RECORD_STRUCT,
    ArchiveFormatError,
    IndexRecord,
    decompress_lzma1_alone_known_size,
    decompress_lzma1_raw_prefix,
    detect_content_type,
    parse_archive_index,
    parse_record_filter,
)

# ---------------------------------------------------------------------------------------
# Labels / constants
# ---------------------------------------------------------------------------------------

EXPERIMENTAL_LABEL = "EXPERIMENTAL_REPACK_NOT_ORIGINAL"
PLAYABLE_LABEL = "playable_unproven"
SAMPLE_LABEL = "sample_package_not_runnable"
LABELS: tuple[str, ...] = (EXPERIMENTAL_LABEL, PLAYABLE_LABEL)
BANNER = (
    "EXPERIMENTAL_REPACK_NOT_ORIGINAL / playable_unproven: this package is a synthesised, "
    "self-consistent approximation. Unknown original bytes are NOT authenticated. "
    "Known PNG/TBLX endings and structural text tails are repaired; other tails "
    "remain approximate. Runnability in the stock "
    "client is unproven and unsupported."
)

MANIFEST_SCHEMA = "myhero.experimental_resource_repack.manifest.v1"
RESOURCE_DATA_NAME = "Resource.data"
DATA_INDEX_NAME = "Data.index.txt"
MANIFEST_NAME = "manifest.json"

PROTECTED_DIR_NAME = "myhero_local_client"
# The stock install root (e.g. D:\MyHeroes) holds the untouched official client; it is a
# read-only evidence source for this tool and must never be an output target either.
INSTALL_DIR_NAME = "myheroes"
FORBIDDEN_DIR_COMPONENTS: tuple[str, ...] = (PROTECTED_DIR_NAME, INSTALL_DIR_NAME)
LZMA1_DEFAULT_PROPS_HEX = "5d00000100"  # lc=3, lp=0, pb=2, dict_size=65536 (all real blocks)
IEND_CHUNK_CRC = 0xAE426082  # == zlib.crc32(b"IEND"); the four bytes lost from PNG blocks
IEND_CRC_BYTES = b"\xae\x42\x60\x82"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PF01_INDEX_TRAILER = b"\x00\x00"  # observed 2 trailing zero bytes after secondary_count
DATA_INDEX_NAMES: tuple[str, ...] = ()

PAD_STRATEGY_NONE = "none"
PAD_STRATEGY_STORED_ZERO = "stored_zero_pad"
PAD_STRATEGY_PNG_IEND = "png_iend_crc"
PAD_STRATEGY_LZMA_ZERO = "lzma_zero_pad"
PAD_STRATEGY_XML_CLOSE = "xml_tag_close_space_pad"
PAD_STRATEGY_SCRIPT_BRACE = "script_brace_close_space_pad"
PAD_STRATEGY_TEXT_SPACE = "text_space_pad"
PAD_STRATEGY_TBLX_CLOSE = "tblx_output_close_suffix"
PAD_STRATEGY_LUA_SHIELD = "lua_inferred_shield_suffix"

_XML_ROOT_RE = re.compile(
    rb"(?:<\?xml[^>]*\?>\s*)?(?:<!--.*?-->\s*)*<([A-Za-z_][A-Za-z0-9_:-]*)",
    re.DOTALL,
)
_XML_TOKEN_RE = re.compile(
    rb"<!--.*?-->|<\?.*?\?>|<!\[CDATA\[.*?\]\]>|<!DOCTYPE[^>]*>"
    rb"|</([A-Za-z_][A-Za-z0-9_:-]*)\s*>"
    rb"|<([A-Za-z_][A-Za-z0-9_:-]*)(?:\s[^>]*?)?(/?)>",
    re.DOTALL,
)

CHUNK_META_MODEL = "zero_placeholder_u32_per_64KiB_chunk_from_c4"

EXIT_OK = 0
EXIT_ERROR = 1


class RepackError(Exception):
    """Base error for repacking."""


class RepackFormatError(RepackError, ValueError):
    """Raised when an archive or repacked output violates a PF01 format invariant."""


class RepackPathError(RepackError):
    """Raised when the requested output directory is not acceptable."""


class OutputPathExistsError(RepackPathError):
    """Raised when the requested output directory already exists (or is non-empty)."""


class ProtectedOutputPathError(RepackPathError):
    """Raised when the requested output directory is inside the protected client tree."""


# ---------------------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class LogicalPayload:
    """Logical (uncompressed) payload of one record after tail recovery."""

    record_id: int
    kind: str  # "stored" | "lzma"
    logical_size: int  # c3
    recovered_prefix_size: int
    pad_size: int
    pad_strategy: str
    lzma_props_hex: str
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class PackedRecord:
    """One record as written into the new package."""

    record_id: int
    c0: int
    c1: int
    c3: int
    c4: int
    c5: int
    c6: int
    c2: int
    tail4: int
    kind_in: str
    kind_out: str
    recompressed: bool
    fallback_stored: bool
    pad_size: int
    pad_strategy: str
    detected_type: str
    chunk_meta: tuple[int, ...]
    disk_payload: bytes = field(repr=False)

    @property
    def disk_payload_size(self) -> int:
        return len(self.disk_payload)


@dataclass(frozen=True)
class PlanResult:
    source_path: str
    source_size: int
    source_sha256: str
    archive: dict[str, Any]
    records_total: int
    records_selected: int
    records_spec: str | None
    sample_package: bool
    stats: dict[str, Any]
    unknowns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": "plan",
            "schema": MANIFEST_SCHEMA,
            "labels": list(LABELS) + ([SAMPLE_LABEL] if self.sample_package else []),
            "banner": BANNER,
            "experimental_repack": True,
            "playable": False,
            "playable_unproven": True,
            "original_content_recovered": False,
            "writes_performed": False,
            "source": {
                "path": self.source_path,
                "size": self.source_size,
                "sha256": self.source_sha256,
                "records_total": self.records_total,
                "records_selected": self.records_selected,
                "records_spec": self.records_spec,
                "sample_package": self.sample_package,
            },
            "archive": self.archive,
            "source_crc_audit": _source_crc_audit(self.stats),
            "record_statistics": _stats_to_json(self.stats),
            "padding": _padding_summary(self.stats),
            "speculative_fields": _speculative_fields(
                self.stats, sample_package=self.sample_package
            ),
            "chunk_meta_projection": {
                "speculative": True,
                "model": CHUNK_META_MODEL,
                "unit_bytes": DATA_INDEX_CHUNK_UNIT,
                "note": (
                    "chunk_meta true meaning is unknown; projected counts use the SOURCE c4 "
                    "because recompressed c4 is only measurable with --write."
                ),
                "entries_in_source": self.stats["chunked_entries_in_source"],
                "u32s_in_source": self.stats["chunked_u32s_in_source"],
                "max_u32s_per_entry": self.stats["max_chunk_u32s_per_entry"],
            },
            "unknowns": list(self.unknowns),
            "next_step": (
                "Re-run with --write --output-dir <brand-new-dir> to emit Resource.data, "
                "Data.index.txt and manifest.json."
            ),
        }


# ---------------------------------------------------------------------------------------
# Path safety
# ---------------------------------------------------------------------------------------


def _default_workspace_root() -> Path:
    return _REPO_ROOT


def validate_new_output_dir(output_dir: Path | str, *, workspace_root: Path | None = None) -> Path:
    """Validate that ``output_dir`` is a brand-new directory outside any protected tree.

    Refuses (raises) instead of rewriting: an existing path, a path containing the
    ``myhero_local_client`` component (the experimental local client), a path inside the
    stock install root (``MyHeroes``, e.g. ``D:\\MyHeroes``), a filesystem root, or an
    empty name.
    """
    raw = Path(output_dir)
    if not str(raw).strip() or str(raw) in (".", ".."):
        raise RepackPathError(f"Refusing an empty or relative-reflexive output directory: {output_dir!r}")
    clashing = sorted({part for part in raw.parts if part.lower() in FORBIDDEN_DIR_COMPONENTS})
    if clashing:
        raise ProtectedOutputPathError(
            f"Refusing to write inside the protected client tree ({', '.join(clashing)}): {raw}"
        )

    resolved = raw.resolve(strict=False)
    clashing = sorted({part for part in resolved.parts if part.lower() in FORBIDDEN_DIR_COMPONENTS})
    if clashing:
        raise ProtectedOutputPathError(
            f"Refusing to write inside the protected client tree ({', '.join(clashing)}): {resolved}"
        )
    ws_root = (workspace_root or _default_workspace_root()).resolve(strict=False)
    forbidden = (ws_root / "artifacts" / PROTECTED_DIR_NAME).resolve(strict=False)
    if resolved == forbidden or resolved.is_relative_to(forbidden):
        raise ProtectedOutputPathError(
            f"Refusing to write inside the protected client directory {forbidden}: {resolved}"
        )
    if resolved.parent == resolved:
        raise RepackPathError(f"Refusing a filesystem/drive root as the output directory: {resolved}")
    if raw.exists() or raw.is_symlink() or resolved.exists() or resolved.is_symlink():
        raise OutputPathExistsError(
            "Refusing to reuse an existing output target; pass a brand-new directory path: "
            f"{resolved}"
        )
    return resolved


def stream_sha256(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------------------------------
# Record selection
# ---------------------------------------------------------------------------------------


def select_records(
    records: Sequence[IndexRecord], records_spec: str | None
) -> tuple[list[IndexRecord], tuple[int, ...] | None]:
    """Return (selected records in index order, sorted ids or None for a full package)."""
    if records_spec is None or not records_spec.strip():
        return list(records), None
    try:
        selected = parse_record_filter(records_spec, len(records))
    except ValueError as exc:
        raise RepackError(f"Invalid --records filter {records_spec!r}: {exc}") from exc
    if not selected:
        raise RepackError(f"--records filter {records_spec!r} selected no records")
    targets = [rec for rec in records if rec.record_id in selected]
    return targets, tuple(sorted(selected))


# ---------------------------------------------------------------------------------------
# Per-record reading / padding / packing
# ---------------------------------------------------------------------------------------


def read_disk_payload(fh: Any, rec: IndexRecord, index_offset: int) -> bytes:
    """Read exactly the ``c4 - 4`` physical payload bytes of one record (read-only)."""
    c3 = rec.c3_uncompressed_size
    c4 = rec.c4_logical_stored_size
    if c3 < 4:
        raise RepackFormatError(
            f"Record {rec.record_id}: c3={c3} < 4; a PF01 block requires at least 4 logical bytes"
        )
    if c4 < 4:
        raise RepackFormatError(f"Record {rec.record_id}: c4={c4} < 4; disk payload would be negative")
    if c4 > c3:
        raise RepackFormatError(f"Record {rec.record_id}: c4={c4} > c3={c3}")
    if rec.c5_payload_offset < BLOCK_HEADER_SIZE:
        raise RepackFormatError(
            f"Record {rec.record_id}: c5={rec.c5_payload_offset} overlaps the 16-byte block header"
        )
    disk_len = c4 - 4
    if rec.c5_payload_offset + disk_len > index_offset:
        raise RepackFormatError(
            f"Record {rec.record_id}: disk payload [{rec.c5_payload_offset}.."
            f"{rec.c5_payload_offset + disk_len}) runs past index_offset {index_offset}"
        )
    fh.seek(rec.c5_payload_offset)
    disk = fh.read(disk_len)
    if len(disk) != disk_len:
        raise RepackFormatError(
            f"Record {rec.record_id}: truncated read ({len(disk)} of {disk_len} bytes)"
        )
    return disk


def png_iend_tail_fixable(prefix: bytes) -> bool:
    """True when ``prefix`` is a PNG that lost exactly its 4-byte IEND CRC32."""
    if not prefix.startswith(PNG_SIGNATURE):
        return False
    if not prefix.endswith(b"IEND"):
        return False
    if len(prefix) >= 8:
        # IEND is an empty chunk: its length field must be zero right before the type.
        return prefix[-8:-4] == b"\x00\x00\x00\x00"
    return False


def png_chunk_chain_valid(blob: bytes) -> bool:
    """Validate the whole PNG chunk chain, including the terminal IEND CRC."""
    if not blob.startswith(PNG_SIGNATURE):
        return False
    pos = len(PNG_SIGNATURE)
    while pos + 12 <= len(blob):
        length = struct.unpack_from(">I", blob, pos)[0]
        chunk_type = blob[pos + 4 : pos + 8]
        end = pos + 8 + length + 4
        if end > len(blob):
            return False
        stored_crc = struct.unpack_from(">I", blob, end - 4)[0]
        actual_crc = zlib.crc32(blob[pos + 4 : end - 4]) & 0xFFFFFFFF
        if actual_crc != stored_crc:
            return False
        if chunk_type == b"IEND":
            return end == len(blob)
        pos = end
    return False


def repair_png_iend_tail(prefix: bytes, target_len: int) -> bytes | None:
    """Complete the fixed terminal IEND bytes, checking every chunk CRC first."""
    missing = target_len - len(prefix)
    terminal = b"\x00\x00\x00\x00IEND" + IEND_CRC_BYTES
    if not prefix.startswith(PNG_SIGNATURE) or not 0 < missing < len(terminal):
        return None
    if not prefix.endswith(terminal[:-missing]):
        return None
    result = prefix + terminal[-missing:]
    return result if png_chunk_chain_valid(result) else None


def repair_tblx_tail(prefix: bytes, target_len: int) -> bytes | None:
    """Complete only the witnessed truncated closing tag in a TBLX schema.

    TBLX v1 stores data/string/schema lengths in its 24-byte header. In the Sina
    archive all 60 schemas end in '<' or '</', seven/eight bytes before c3. Keep
    every recovered byte, require the header's schema end to equal c3, and only
    append the overlapping suffix of '</output>'. No row/string data is edited.
    """
    if not prefix.startswith(b"tblx") or len(prefix) < 24:
        return None
    version, codepage, data_len, strings_len, schema_len = struct.unpack_from("<5I", prefix, 4)
    schema_offset = 24 + data_len + strings_len
    missing = target_len - len(prefix)
    closing = b"</output>"
    if (version != 1 or codepage != 65001 or schema_offset >= len(prefix)
            or schema_offset + schema_len != target_len or not 0 < missing < len(closing)):
        return None
    if not prefix.endswith(closing[:-missing]):
        return None
    result = prefix + closing[-missing:]
    try:
        # The shipped schema declares utf-16 but carries UTF-8 bytes. RapidXML
        # ignores that declaration; decoding first checks its actual codepage.
        root = ET.fromstring(result[schema_offset:].decode("utf-8"))
    except (ET.ParseError, UnicodeDecodeError):
        return None
    return result if root.tag == "output" else None


def repair_known_lua_tail(prefix: bytes, target_len: int) -> bytes | None:
    """Narrow, explicit reconstruction of Shield.lua's witnessed 22-byte ending.

    Both shipped versions have exactly this prefix. Complete true), the nested
    visibility check, the event if, and the function. This is inferred source,
    not an authenticated recovery of the missing original compressed bytes.
    """
    if target_len != 473 or len(prefix) != 451:
        return None
    if hashlib.sha256(prefix).hexdigest() != "5942cbab7415ec7276d069fea9a5589b3a6851170b1567c9137b130f3db1943a":
        return None
    return prefix + b"e)\r\n\t\tend\r\n\tend\r\nend\r\n"


def repair_xml_tail(prefix: bytes, target_len: int) -> bytes | None:
    """Close unclosed XML tags and space-pad to exact target_len bytes."""
    if len(prefix) >= target_len or b"\x00" in prefix:
        return None
    stripped = prefix.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not (stripped.startswith(b"<?xml") or (stripped.startswith(b"<") and b">" in stripped[:120])):
        return None
    if not _XML_ROOT_RE.match(stripped):
        return None
    last_gt = prefix.rfind(b">")
    if last_gt < 0:
        return None
    body = prefix[: last_gt + 1]
    stack: list[bytes] = []
    for m in _XML_TOKEN_RE.finditer(body):
        close_name, open_name, self_close = m.group(1), m.group(2), m.group(3)
        if close_name:
            if stack and stack[-1] == close_name:
                stack.pop()
            elif close_name in stack:
                while stack and stack[-1] != close_name:
                    stack.pop()
                if stack:
                    stack.pop()
        elif open_name and not self_close:
            stack.append(open_name)
    closing = b"".join(b"</" + t + b">" for t in reversed(stack))
    repaired = body + closing
    if len(repaired) > target_len:
        return None
    return repaired + b" " * (target_len - len(repaired))


def repair_text_or_script_tail(prefix: bytes, target_len: int) -> tuple[bytes, str] | None:
    """Repair truncated Ogre brace scripts or plain text files with closing braces / spaces."""
    if len(prefix) >= target_len or b"\x00" in prefix:
        return None
    # Heuristic: treat as text only if control bytes outside \t\r\n are absent
    if any(b < 9 or (13 < b < 32) or b == 127 for b in prefix[:512]):
        return None
    opens = prefix.count(b"{")
    closes = prefix.count(b"}")
    diff = opens - closes
    if 1 <= diff <= 6:
        body = prefix
        # If truncated mid-line (not ending at newline/brace), trim back to last newline
        if body and body[-1:] not in (b"\n", b"\r", b"}", b"{"):
            nl = body.rfind(b"\n")
            if nl >= 0:
                trimmed = body[: nl + 1]
                tdiff = trimmed.count(b"{") - trimmed.count(b"}")
                if 0 <= tdiff <= 6:
                    body = trimmed
                    diff = tdiff
        closing = b"}\r\n" * diff
        if len(body) + len(closing) > target_len:
            closing = b"}" * diff
        if len(body) + len(closing) <= target_len:
            repaired = body + closing
            return repaired + b" " * (target_len - len(repaired)), PAD_STRATEGY_SCRIPT_BRACE
    return prefix + b" " * (target_len - len(prefix)), PAD_STRATEGY_TEXT_SPACE


def prepare_logical_payload(rec: IndexRecord, disk_payload: bytes) -> LogicalPayload:
    """Build the complete ``c3``-byte logical payload from the physical prefix.

    Stored blocks are padded to ``c3`` (fixed PNG IEND CRC when provable, XML/script/text
    tail repair when applicable, zeroes otherwise). LZMA blocks are decoded to the longest
    obtainable prefix and repaired (XML closing tags / Ogre script braces / spaces) or
    zero-padded to ``c3``.
    """
    c3 = rec.c3_uncompressed_size
    if rec.is_compressed:
        if len(disk_payload) < 5:
            raise RepackFormatError(
                f"Record {rec.record_id}: compressed payload has only {len(disk_payload)} bytes "
                f"(need the 5-byte LZMA1 properties prefix)"
            )
        try:
            prefix = decompress_lzma1_raw_prefix(disk_payload, c3)
        except Exception as exc:  # lzma.LZMAError and friends
            raise RepackFormatError(
                f"Record {rec.record_id}: LZMA prefix decode failed ({type(exc).__name__}: {exc}); "
                "refusing to replace the payload with zeroes"
            ) from exc
        pad = c3 - len(prefix)
        if pad < 0:
            raise RepackFormatError(
                f"Record {rec.record_id}: LZMA prefix ({len(prefix)} bytes) exceeds c3={c3}"
            )
        if pad == 0:
            data = prefix
            strategy = PAD_STRATEGY_NONE
        else:
            png_fixed = repair_png_iend_tail(prefix, c3)
            tblx_fixed = repair_tblx_tail(prefix, c3)
            lua_fixed = repair_known_lua_tail(prefix, c3)
            xml_fixed = repair_xml_tail(prefix, c3) if tblx_fixed is None else None
            if png_fixed is not None:
                data = png_fixed
                strategy = PAD_STRATEGY_PNG_IEND
            elif tblx_fixed is not None:
                data = tblx_fixed
                strategy = PAD_STRATEGY_TBLX_CLOSE
            elif lua_fixed is not None:
                data = lua_fixed
                strategy = PAD_STRATEGY_LUA_SHIELD
            elif xml_fixed is not None:
                data = xml_fixed
                strategy = PAD_STRATEGY_XML_CLOSE
            else:
                text_fixed = repair_text_or_script_tail(prefix, c3)
                if text_fixed is not None:
                    data, strategy = text_fixed
                else:
                    data = prefix + b"\x00" * pad
                    strategy = PAD_STRATEGY_LZMA_ZERO
        return LogicalPayload(
            record_id=rec.record_id,
            kind="lzma",
            logical_size=c3,
            recovered_prefix_size=len(prefix),
            pad_size=pad,
            pad_strategy=strategy,
            lzma_props_hex=disk_payload[:5].hex(),
            data=data,
        )

    pad = c3 - len(disk_payload)
    if pad < 0:
        raise RepackFormatError(
            f"Record {rec.record_id}: stored payload ({len(disk_payload)} bytes) exceeds c3={c3}"
        )
    if pad == 4 and png_iend_tail_fixable(disk_payload):
        return LogicalPayload(
            record_id=rec.record_id,
            kind="stored",
            logical_size=c3,
            recovered_prefix_size=len(disk_payload),
            pad_size=4,
            pad_strategy=PAD_STRATEGY_PNG_IEND,
            lzma_props_hex="",
            data=disk_payload + IEND_CRC_BYTES,
        )
    if pad > 0:
        tblx_fixed = repair_tblx_tail(disk_payload, c3)
        if tblx_fixed is not None:
            return LogicalPayload(
                record_id=rec.record_id, kind="stored", logical_size=c3,
                recovered_prefix_size=len(disk_payload), pad_size=c3 - len(disk_payload),
                pad_strategy=PAD_STRATEGY_TBLX_CLOSE, lzma_props_hex="", data=tblx_fixed,
            )
        xml_fixed = repair_xml_tail(disk_payload, c3)
        if xml_fixed is not None:
            return LogicalPayload(
                record_id=rec.record_id,
                kind="stored",
                logical_size=c3,
                recovered_prefix_size=len(disk_payload),
                pad_size=pad,
                pad_strategy=PAD_STRATEGY_XML_CLOSE,
                lzma_props_hex="",
                data=xml_fixed,
            )
        text_fixed = repair_text_or_script_tail(disk_payload, c3)
        if text_fixed is not None:
            data, strategy = text_fixed
            return LogicalPayload(
                record_id=rec.record_id,
                kind="stored",
                logical_size=c3,
                recovered_prefix_size=len(disk_payload),
                pad_size=pad,
                pad_strategy=strategy,
                lzma_props_hex="",
                data=data,
            )
    return LogicalPayload(
        record_id=rec.record_id,
        kind="stored",
        logical_size=c3,
        recovered_prefix_size=len(disk_payload),
        pad_size=pad,
        pad_strategy=PAD_STRATEGY_STORED_ZERO if pad else PAD_STRATEGY_NONE,
        lzma_props_hex="",
        data=disk_payload + b"\x00" * pad,
    )


def chunk_meta_for_stream(stream: bytes, *, unit: int = DATA_INDEX_CHUNK_UNIT) -> tuple[int, ...]:
    """Zero-placeholder chunk_meta with exact count ceil(c4 / 64 KiB) when c4 > 65536."""
    count = expected_chunk_count(len(stream))
    return (0,) * count


def pack_logical_payload(rec: IndexRecord, logical: LogicalPayload, *, payload_offset: int) -> PackedRecord:
    """Compress/pad the logical payload into the stored stream for the new package."""
    c3 = rec.c3_uncompressed_size
    recompressed = False
    fallback_stored = False
    kind_out = "stored"
    stream = logical.data

    if logical.kind == "lzma":
        params = decode_lzma1_props(bytes.fromhex(logical.lzma_props_hex))
        candidate = compress_lzma1_raw(
            logical.data,
            lc=params["lc"],
            lp=params["lp"],
            pb=params["pb"],
            dict_size=params["dict_size"],
        )
        if DATA_INDEX_MIN_COMPRESSED_STORED_SIZE <= len(candidate) < c3:
            stream = candidate
            kind_out = "lzma"
            recompressed = True
        else:
            # The engine only decodes when c4 < c3 (extract_myhero_resources: is_compressed).
            # Emitting c4 == c3 with raw bytes keeps the record self-consistent as "stored".
            # Below the 10-byte minimum (5B props + >=5B stream) a compressed block could not
            # carry a decodable stream at all, so it is stored rather than emitted broken.
            stream = logical.data
            kind_out = "stored"
            fallback_stored = True

    c4 = len(stream)
    if c4 < 4:
        raise RepackFormatError(
            f"Record {rec.record_id}: reconstructed stored stream is {c4} bytes (< 4)"
        )
    disk_payload = stream[: c4 - 4]
    tail4 = struct.unpack("<I", stream[c4 - 4 : c4])[0]
    c2 = compute_file_crc32(disk_payload)
    return PackedRecord(
        record_id=rec.record_id,
        c0=rec.c0_key_hi,
        c1=rec.c1_key_lo,
        c3=c3,
        c4=c4,
        c5=payload_offset,
        c6=rec.c6_reserved,
        c2=c2,
        tail4=tail4,
        kind_in=logical.kind,
        kind_out=kind_out,
        recompressed=recompressed,
        fallback_stored=fallback_stored,
        pad_size=logical.pad_size,
        pad_strategy=logical.pad_strategy,
        detected_type=detect_content_type(logical.data)[0],
        chunk_meta=chunk_meta_for_stream(stream),
        disk_payload=disk_payload,
    )


# ---------------------------------------------------------------------------------------
# PF01 index rebuild
# ---------------------------------------------------------------------------------------


def build_pf01_index_raw(packed: Sequence[PackedRecord]) -> bytes:
    """Serialize the internal index: primary_count + N*<7I> + secondary_count=0 + 2 zero bytes."""
    parts: list[bytes] = [struct.pack("<I", len(packed))]
    for item in packed:
        parts.append(RECORD_STRUCT.pack(item.c0, item.c1, item.c2, item.c3, item.c4, item.c5, item.c6))
    parts.append(struct.pack("<I", 0))
    parts.append(PF01_INDEX_TRAILER)
    return b"".join(parts)


def build_index_payload(index_raw: bytes, index_props_hex: str) -> tuple[bytes, dict[str, Any]]:
    """Compress the rebuilt index with raw LZMA1 using the source index properties.

    The PF01 index block is read back by ``extract_myhero_resources`` through
    ``decompress_lzma1_alone_known_size``: the 5-byte properties are turned into a
    ``FORMAT_ALONE`` header with an explicit 8-byte size, and liblzma then rejects any
    stream that also carries an LZMA1 end marker ("Corrupt input data"). The Python stdlib
    encoder emits that end marker unconditionally, so a recompressed index is only kept
    when the canonical strict reader decodes it back byte-for-byte; otherwise the index is
    stored uncompressed (``stored_size == decoded_size``, the engine's stored branch at
    0x10010709). This keeps the tool's own output re-parseable by its own parser.
    """
    info: dict[str, Any] = {
        "uncompressed_size": len(index_raw),
        "source_props_hex": index_props_hex,
        "compressed": False,
        "props_hex": "",
    }
    if not index_props_hex:
        info["stored_size"] = len(index_raw)
        info["note"] = "source index was stored uncompressed; new index is stored uncompressed"
        return index_raw, info

    params = decode_lzma1_props(bytes.fromhex(index_props_hex))
    payload = compress_lzma1_raw(
        index_raw,
        lc=params["lc"],
        lp=params["lp"],
        pb=params["pb"],
        dict_size=params["dict_size"],
    )
    # Mirror encode_data_index exactly: the engine only enters the LZMA branch when
    # stored_size < decoded_size (0x10010709) and FUN_10019790 needs stored_size >= 10.
    if not (DATA_INDEX_MIN_COMPRESSED_STORED_SIZE <= len(payload) < len(index_raw)):
        info["stored_size"] = len(index_raw)
        info["note"] = (
            "LZMA did not shrink the index (or fell below the 10-byte minimum); stored "
            "uncompressed (stored_size == decoded_size, the engine's stored branch)"
        )
        return index_raw, info

    try:
        decoded = decompress_lzma1_alone_known_size(payload, len(index_raw))
    except (RepackFormatError, ValueError, lzma.LZMAError) as exc:
        info["stored_size"] = len(index_raw)
        info["compressed"] = False
        info["props_hex"] = ""
        info["recompressed_rejected"] = f"{type(exc).__name__}: {exc}"
        info["note"] = (
            "stdlib liblzma terminates raw LZMA1 with an end marker, which the PF01 index "
            "reader (FORMAT_ALONE + known size) rejects; the rebuilt index is stored "
            f"uncompressed ({len(index_raw)} bytes) instead of compressed "
            f"({len(payload)} bytes)."
        )
        return index_raw, info

    if decoded != index_raw:
        raise RepackFormatError("Rebuilt index does not round-trip through its own LZMA stream")
    info["compressed"] = True
    info["props_hex"] = payload[:5].hex()
    info["stored_size"] = len(payload)
    info["reencoded_props_matches_source"] = payload[:5].hex() == index_props_hex
    return payload, info


# ---------------------------------------------------------------------------------------
# Data.index.txt rebuild
# ---------------------------------------------------------------------------------------


def build_data_index_for_package(
    packed: Sequence[PackedRecord], *, names: Sequence[str] = DATA_INDEX_NAMES
) -> tuple[bytes, dict[str, Any]]:
    """Encode the matching Data.index.txt and verify it through the strict parser."""
    entries = tuple(
        DataIndexEntry(
            c0=item.c0,
            c1=item.c1,
            c2=item.c2,
            c3=item.c3,
            c4=item.c4,
            c5=item.c5,
            c6=item.c6,
            tail4=item.tail4,
            chunk_meta=item.chunk_meta,
            group_id=0,
            flag_a=0,
            flag_b=0,
        )
        for item in packed
    )
    document = DataIndexDocument(
        header_unknown_u32=0,
        payload_reserved_u32=0,
        entries=entries,
        names=tuple(names),
        optional_section_present=False,
        optional_map=(),
    )
    blob, encode_info = encode_data_index(document, compress=True)
    parsed = parse_data_index(blob, strict_exact_length=True)
    if parsed.document != document:
        raise RepackFormatError("Data.index.txt does not round-trip through the strict parser")
    info = dict(encode_info)
    # EngineCore reads this key with a hexadecimal conversion, as the runtime audit confirms.
    info["server_list_version_section"] = f"[Version]\nCRC={info['file_crc32_u32']:08x}\n"
    info["chunk_meta_model"] = CHUNK_META_MODEL
    info["chunk_meta_speculative"] = True
    info["names"] = list(names)
    info["optional_section_present"] = False
    info["group_id"] = 0
    info["flag_a"] = 0
    info["flag_b"] = 0
    return blob, info


# ---------------------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------------------


def _new_stats() -> dict[str, Any]:
    return {
        "records": 0,
        "stored_records": 0,
        "lzma_records": 0,
        "logical_bytes": 0,
        "disk_bytes_in": 0,
        "stream_bytes_out": 0,
        "disk_bytes_out": 0,
        "pad_strategy_counts": Counter(),
        "stored_zero_pad_records": 0,
        "stored_zero_pad_bytes": 0,
        "png_iend_crc_records": 0,
        "png_iend_crc_bytes": 0,
        "lzma_zero_pad_records": 0,
        "lzma_zero_pad_bytes": 0,
        "lzma_full_decode_records": 0,
        "total_pad_bytes": 0,
        "max_pad_bytes": 0,
        "lzma_shortfall_histogram": Counter(),
        "type_counts": Counter(),
        "png_chain_valid": 0,
        "png_chain_invalid": 0,
        "lzma_props_counts": Counter(),
        "recompressed_records": 0,
        "fallback_stored_records": 0,
        "kind_out_counts": Counter(),
        "source_c2_disk_ok": 0,
        "source_c2_disk_mismatch": 0,
        "chunked_entries_in_source": 0,
        "chunked_u32s_in_source": 0,
        "max_chunk_u32s_per_entry": 0,
    }


def _accumulate_source_stats(
    stats: dict[str, Any], rec: IndexRecord, disk_payload: bytes, logical: LogicalPayload
) -> None:
    stats["records"] += 1
    stats["logical_bytes"] += rec.c3_uncompressed_size
    stats["disk_bytes_in"] += len(disk_payload)
    # Evidence for the c2 convention: the shipped archives carry CRC32 over exactly the
    # c4-4 bytes that survive on disk, which is the same convention this tool writes.
    if compute_file_crc32(disk_payload) == rec.c2_crc32:
        stats["source_c2_disk_ok"] += 1
    else:
        stats["source_c2_disk_mismatch"] += 1
    if rec.c4_logical_stored_size > DATA_INDEX_CHUNK_UNIT:
        stats["chunked_entries_in_source"] += 1
        projected = expected_chunk_count(rec.c4_logical_stored_size)
        stats["chunked_u32s_in_source"] += projected
        stats["max_chunk_u32s_per_entry"] = max(stats["max_chunk_u32s_per_entry"], projected)

    if logical.kind == "lzma":
        stats["lzma_records"] += 1
        stats["lzma_props_counts"][logical.lzma_props_hex] += 1
        if logical.pad_size == 0:
            stats["lzma_full_decode_records"] += 1
    else:
        stats["stored_records"] += 1

    stats["pad_strategy_counts"][logical.pad_strategy] += 1
    if logical.pad_strategy == PAD_STRATEGY_PNG_IEND:
        stats["png_iend_crc_records"] += 1
        stats["png_iend_crc_bytes"] += logical.pad_size
    elif logical.pad_strategy == PAD_STRATEGY_STORED_ZERO:
        stats["stored_zero_pad_records"] += 1
        stats["stored_zero_pad_bytes"] += logical.pad_size
    elif logical.pad_strategy == PAD_STRATEGY_LZMA_ZERO:
        stats["lzma_zero_pad_records"] += 1
        stats["lzma_zero_pad_bytes"] += logical.pad_size
        stats["lzma_shortfall_histogram"][logical.pad_size] += 1

    stats["total_pad_bytes"] += logical.pad_size
    stats["max_pad_bytes"] = max(stats["max_pad_bytes"], logical.pad_size)

    detected_type = detect_content_type(logical.data)[0]
    stats["type_counts"][detected_type] += 1
    if detected_type == "png":
        if png_chunk_chain_valid(logical.data):
            stats["png_chain_valid"] += 1
        else:
            stats["png_chain_invalid"] += 1


def _accumulate_pack_stats(stats: dict[str, Any], packed: PackedRecord) -> None:
    stats["stream_bytes_out"] += packed.c4
    stats["disk_bytes_out"] += packed.disk_payload_size
    stats["kind_out_counts"][packed.kind_out] += 1
    if packed.recompressed:
        stats["recompressed_records"] += 1
    if packed.fallback_stored:
        stats["fallback_stored_records"] += 1


def _stats_to_json(stats: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in stats.items():
        if isinstance(value, Counter):
            out[key] = {
                str(k): int(v) for k, v in sorted(value.items(), key=lambda kv: (-kv[1], str(kv[0])))
            }
        else:
            out[key] = int(value)
    return out


def _padding_summary(stats: dict[str, Any]) -> dict[str, Any]:
    return {
        "total_pad_bytes": stats["total_pad_bytes"],
        "max_pad_bytes_per_record": stats["max_pad_bytes"],
        "stored_zero_pad_records": stats["stored_zero_pad_records"],
        "stored_zero_pad_bytes": stats["stored_zero_pad_bytes"],
        "png_iend_crc_records": stats["png_iend_crc_records"],
        "png_iend_crc_bytes": stats["png_iend_crc_bytes"],
        "png_iend_crc_constant_hex": f"0x{IEND_CHUNK_CRC:08x}",
        "lzma_zero_pad_records": stats["lzma_zero_pad_records"],
        "lzma_zero_pad_bytes": stats["lzma_zero_pad_bytes"],
        "lzma_full_decode_records": stats["lzma_full_decode_records"],
        "note": (
            "stored blocks lose exactly 4 bytes; LZMA blocks lose 4 compressed bytes which can "
            "erase more than 4 decoded bytes, so the LZMA shortfall varies per record."
        ),
    }


def _source_crc_audit(stats: dict[str, Any]) -> dict[str, Any]:
    """Report whether the source ``c2`` fields are CRC32 over the surviving disk bytes.

    This is evidence, not a repair: it confirms the convention the rebuilt package uses.
    """
    ok = stats["source_c2_disk_ok"]
    bad = stats["source_c2_disk_mismatch"]
    return {
        "model": "IEEE CRC32 over exactly the c4-4 physical payload bytes stored on disk",
        "records_matching": ok,
        "records_mismatching": bad,
        "all_match": bad == 0 and ok > 0,
        "note": (
            "The shipped archive carries c2 == crc32(disk payload); the rebuilt package keeps "
            "that same convention, so c2 stays verifiable without knowing the missing tail."
        ),
    }


def _speculative_fields(stats: dict[str, Any], *, sample_package: bool) -> dict[str, Any]:
    """Enumerate every field this tool could not recover, with its experimental strategy."""
    return {
        "note": (
            "None of these values is recovered from the original data. They are either "
            "derived from a provable constant, or fabricated placeholders, and each is "
            "labelled here so the package can never be mistaken for a restored original."
        ),
        "tail4": {
            "recovered": False,
            "missing_bytes_per_record": 4,
            "strategy_counts": {
                PAD_STRATEGY_NONE: stats["pad_strategy_counts"].get(PAD_STRATEGY_NONE, 0),
                PAD_STRATEGY_PNG_IEND: stats["pad_strategy_counts"].get(PAD_STRATEGY_PNG_IEND, 0),
                PAD_STRATEGY_STORED_ZERO: stats["pad_strategy_counts"].get(
                    PAD_STRATEGY_STORED_ZERO, 0
                ),
                PAD_STRATEGY_LZMA_ZERO: stats["pad_strategy_counts"].get(PAD_STRATEGY_LZMA_ZERO, 0),
            },
            "provable_case": (
                f"{PAD_STRATEGY_PNG_IEND}: a PNG whose stored prefix ends with the empty IEND "
                f"chunk header (00 00 00 00 'IEND') lost exactly the constant CRC32 "
                f"0x{IEND_CHUNK_CRC:08x}; that is the only byte-exact four-byte recovery here "
                "and it is counted separately, never extrapolated to other records."
            ),
            "unknown_case": (
                "Every other record gets a documented placeholder: trailing zeroes (stored "
                "bytes) or a zero-padded logical payload that is then recompressed (LZMA bytes)."
            ),
        },
        "chunk_meta": {
            "recovered": False,
            "model": CHUNK_META_MODEL,
            "unit_bytes": DATA_INDEX_CHUNK_UNIT,
            "entries": stats["chunked_entries_in_source"],
            "u32_values": stats["chunked_u32s_in_source"],
            "max_u32s_per_entry": stats["max_chunk_u32s_per_entry"],
            "note": (
                "Emitted only where c4 > 65536 (ceil(c4/65536) u32 values). The real meaning is "
                "unknown; values are zero placeholders with exact count derived from rebuilt c4 "
                "(or source c4 in --plan mode) per runtime audit safety invariants."
            ),
        },
        "name_table": {
            "recovered": False,
            "values": list(DATA_INDEX_NAMES),
            "note": (
                "Empty name table (name_count=0) so subpackage fallback (0x1000d407) and group "
                "enumeration (0x100045b3) safely bypass nonexistent subpackage lookups."
            ),
        },
        "group_id": {"recovered": False, "value": 0, "note": "Fabricated placeholder."},
        "flag_a": {"recovered": False, "value": 0, "note": "Fabricated placeholder."},
        "flag_b": {"recovered": False, "value": 0, "note": "Fabricated placeholder."},
        "optional_map_section": {
            "recovered": False,
            "value": "absent",
            "note": "Never observed for this archive; the tool always omits the optional map.",
        },
        "sample_package": sample_package,
    }


def _archive_summary(info: Any, secondary_count: int) -> dict[str, Any]:
    return {
        "file_size": info.file_size,
        "index_offset": info.index_offset,
        "index_uncompressed_size": info.index_uncompressed_size,
        "index_compressed_size": info.index_compressed_size,
        "index_lzma_props_hex": info.index_lzma_props_hex,
        "index_crc32_ok": info.index_crc32_ok,
        "index_crc32_expected": info.index_crc32_expected,
        "index_crc32_actual": info.index_crc32_actual,
        "primary_count": info.primary_count,
        "secondary_count": secondary_count,
        "index_trailing_hex": info.index_trailing_hex,
        "footer_reserved_u32": info.footer_reserved_u32,
        "c0_strictly_ascending": info.c0_strictly_ascending,
        "layout_contiguous": info.layout_contiguous,
        "layout_overlap_count": info.layout_overlap_count,
        "layout_nonstandard_gap_count": info.layout_nonstandard_gap_count,
        "final_block_end_matches_index": info.final_block_end_matches_index,
    }


PLAN_UNKNOWNS: tuple[str, ...] = (
    "The original four missing bytes per record are unknown and are not recovered.",
    "chunk_meta ((c4 > 65536) u32 per entry) true semantics are unknown; the tool emits zero "
    "placeholder u32s with exact count derived from rebuilt c4.",
    "The original group_id / flag_a / flag_b / name table / optional map values are unknown; "
    "the tool writes group_id=0, flag_a=0, flag_b=0, empty names=() and optional_map absent.",
    "Recompressed LZMA sizes are only measurable with --write; --plan projects chunk counts "
    "from the source c4.",
    "Whether the stock client accepts the synthesised package is unproven "
    "(playable_unproven); treat the output as probe-only.",
)


# ---------------------------------------------------------------------------------------
# Planning (read-only)
# ---------------------------------------------------------------------------------------


def _require_healthy_source(info: Any, source: Path) -> None:
    """Refuse to repack an archive that fails its own index checksum."""
    if not info.index_crc32_ok:
        raise RepackFormatError(
            f"Source archive {source} fails its own index CRC32 check (footer says "
            f"{info.index_crc32_expected}, payload is {info.index_crc32_actual}); refusing to "
            "repack corrupted input"
        )


def plan_archive(
    archive_path: Path | str,
    *,
    records_spec: str | None = None,
    compute_hash: bool = True,
) -> PlanResult:
    """Analyze the source archive without writing anything."""
    source = Path(archive_path)
    if not source.is_file():
        raise RepackError(f"Source Resource.data not found: {source}")

    source_sha256 = stream_sha256(source) if compute_hash else ""
    with open(source, "rb") as fh:
        try:
            info, records, secondary = parse_archive_index(fh, source)
        except ArchiveFormatError as exc:
            raise RepackFormatError(f"Failed to parse the source archive: {exc}") from exc
        _require_healthy_source(info, source)
        targets, selected_ids = select_records(records, records_spec)

        stats = _new_stats()
        for rec in targets:
            disk = read_disk_payload(fh, rec, info.index_offset)
            logical = prepare_logical_payload(rec, disk)
            _accumulate_source_stats(stats, rec, disk, logical)

    return PlanResult(
        source_path=str(source),
        source_size=info.file_size,
        source_sha256=source_sha256,
        archive=_archive_summary(info, len(secondary)),
        records_total=len(records),
        records_selected=len(targets),
        records_spec=records_spec,
        sample_package=selected_ids is not None,
        stats=stats,
        unknowns=PLAN_UNKNOWNS,
    )


# ---------------------------------------------------------------------------------------
# Repacking (write mode)
# ---------------------------------------------------------------------------------------


def _write_bytes_no_overwrite(path: Path, data: bytes) -> None:
    try:
        with open(path, "xb") as out_f:
            out_f.write(data)
    except FileExistsError as exc:
        raise OutputPathExistsError(f"Refusing to overwrite existing file: {path}") from exc


def _write_json_no_overwrite(path: Path, payload: dict[str, Any]) -> None:
    _write_bytes_no_overwrite(
        path, (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    )


def repack_archive(
    archive_path: Path | str,
    output_dir: Path | str,
    *,
    records_spec: str | None = None,
    workspace_root: Path | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Emit Resource.data + Data.index.txt + manifest.json into a brand-new directory."""
    source = Path(archive_path)
    if not source.is_file():
        raise RepackError(f"Source Resource.data not found: {source}")
    started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    started_perf = time.perf_counter()
    resolved_out = validate_new_output_dir(output_dir, workspace_root=workspace_root)
    source_sha256 = stream_sha256(source)

    with open(source, "rb") as fh_in:
        try:
            info, records, secondary = parse_archive_index(fh_in, source)
        except ArchiveFormatError as exc:
            raise RepackFormatError(f"Failed to parse the source archive: {exc}") from exc
        _require_healthy_source(info, source)
        targets, selected_ids = select_records(records, records_spec)
        if not targets:
            raise RepackError("Record selection produced an empty package")

        created_dir = False
        try:
            resolved_out.mkdir(parents=True, exist_ok=False)
            created_dir = True
            resource_path = resolved_out / RESOURCE_DATA_NAME
            data_index_path = resolved_out / DATA_INDEX_NAME
            manifest_path = resolved_out / MANIFEST_NAME

            stats = _new_stats()
            packed: list[PackedRecord] = []
            offset = 0
            total = len(targets)
            with open(resource_path, "xb") as out_f:
                for index, rec in enumerate(targets):
                    disk = read_disk_payload(fh_in, rec, info.index_offset)
                    logical = prepare_logical_payload(rec, disk)
                    _accumulate_source_stats(stats, rec, disk, logical)
                    item = pack_logical_payload(rec, logical, payload_offset=offset + BLOCK_HEADER_SIZE)
                    _accumulate_pack_stats(stats, item)
                    out_f.write(
                        HEADER_STRUCT.pack(
                            BLOCK_MARKER,
                            item.c0 ^ BLOCK_C0_XOR,
                            item.c1 ^ BLOCK_C1_XOR,
                            item.c2 ^ BLOCK_C2_XOR,
                        )
                    )
                    out_f.write(item.disk_payload)
                    offset += BLOCK_HEADER_SIZE + item.disk_payload_size
                    packed.append(item)
                    if progress is not None and (index % 250 == 0 or index + 1 == total):
                        progress(index + 1, total)

                index_raw = build_pf01_index_raw(packed)
                index_payload, index_info = build_index_payload(index_raw, info.index_lzma_props_hex)
                out_f.write(
                    INDEX_HDR_STRUCT.pack(
                        len(index_raw) ^ INDEX_UNCOMP_XOR, len(index_payload) ^ INDEX_COMP_XOR
                    )
                )
                out_f.write(index_payload)
                out_f.write(
                    FOOTER_STRUCT.pack(
                        offset ^ INDEX_OFFSET_XOR,
                        compute_file_crc32(index_payload),
                        0,
                        FOOTER_MAGIC,
                    )
                )
            index_offset = offset
            pack_seconds = time.perf_counter() - started_perf

            data_index_bytes, data_index_info = build_data_index_for_package(packed)
            _write_bytes_no_overwrite(data_index_path, data_index_bytes)

            verify_started = time.perf_counter()
            verification = verify_repacked_package(
                resource_path, data_index_path, expected_record_count=len(packed)
            )
            verify_seconds = time.perf_counter() - verify_started
            verification["seconds"] = round(verify_seconds, 3)
            manifest = build_manifest(
                source_path=source,
                source_sha256=source_sha256,
                archive=_archive_summary(info, len(secondary)),
                records_total=len(records),
                selected_ids=selected_ids,
                records_spec=records_spec,
                packed=packed,
                stats=stats,
                index_offset=index_offset,
                index_info=index_info,
                output_dir=resolved_out,
                resource_path=resource_path,
                data_index_path=data_index_path,
                data_index_info=data_index_info,
                verification=verification,
                timing={
                    "started_utc": started_utc,
                    "pack_seconds": round(pack_seconds, 3),
                    "verify_seconds": round(verify_seconds, 3),
                    "total_seconds": round(time.perf_counter() - started_perf, 3),
                },
            )
            _write_json_no_overwrite(manifest_path, manifest)
            return manifest
        except BaseException:
            if created_dir:
                shutil.rmtree(resolved_out, ignore_errors=True)
            raise


# ---------------------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------------------


def build_manifest(
    *,
    source_path: Path,
    source_sha256: str,
    archive: dict[str, Any],
    records_total: int,
    selected_ids: tuple[int, ...] | None,
    records_spec: str | None,
    packed: Sequence[PackedRecord],
    stats: dict[str, Any],
    index_offset: int,
    index_info: dict[str, Any],
    output_dir: Path,
    resource_path: Path,
    data_index_path: Path,
    data_index_info: dict[str, Any],
    verification: dict[str, Any],
    timing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the manifest with explicit labels, statistics and the ServerList CRC hint."""
    sample_package = selected_ids is not None
    labels = list(LABELS) + ([SAMPLE_LABEL] if sample_package else [])
    stats_json = _stats_to_json(stats)
    detail: list[dict[str, Any]] = []
    if sample_package and len(packed) <= 512:
        detail = [
            {
                "record_id": item.record_id,
                "c0_hex": f"0x{item.c0:08x}",
                "c1_hex": f"0x{item.c1:08x}",
                "kind_in": item.kind_in,
                "kind_out": item.kind_out,
                "c3": item.c3,
                "c4_out": item.c4,
                "c5_out": item.c5,
                "tail4_hex": f"0x{item.tail4:08x}",
                "c2_hex": f"0x{item.c2:08x}",
                "pad_size": item.pad_size,
                "pad_strategy": item.pad_strategy,
                "detected_type": item.detected_type,
                "chunk_meta_u32s": len(item.chunk_meta),
            }
            for item in packed
        ]

    return {
        "schema": MANIFEST_SCHEMA,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "labels": labels,
        "banner": BANNER,
        "experimental_repack": True,
        "playable": False,
        "playable_unproven": True,
        "playable_proven": False,
        "original_content_recovered": False,
        "approximate_tail_recovery_only": True,
        "sample_package": sample_package,
        "sample_package_note": (
            "This package contains only a subset of records and is NOT runnable by the client; "
            "it exists for fast end-to-end tests."
            if sample_package
            else "Full record count, but runnability is still unproven."
        ),
        "tool": {
            "name": "repack_myhero_resources.py",
            "python": sys.version.split()[0],
            "compression": "standard library lzma (raw LZMA1)",
        },
        "timing": timing or {},
        "source": {
            "path": str(source_path),
            "size": archive["file_size"],
            "sha256": source_sha256,
            "records_total": records_total,
            "records_in_package": len(packed),
            "records_spec": records_spec,
            "selected_ids": list(selected_ids) if selected_ids is not None else None,
            "archive": archive,
        },
        "output": {
            "directory": str(output_dir),
            "resource_data": {
                "path": str(resource_path),
                "name": RESOURCE_DATA_NAME,
                "size": resource_path.stat().st_size,
                "sha256": stream_sha256(resource_path),
            },
            "data_index_txt": {
                "path": str(data_index_path),
                "name": DATA_INDEX_NAME,
                "size": data_index_path.stat().st_size,
                "sha256": stream_sha256(data_index_path),
            },
            "manifest": {"name": MANIFEST_NAME},
        },
        "index_out": {
            "index_offset": index_offset,
            "uncompressed_size": index_info["uncompressed_size"],
            "stored_size": index_info["stored_size"],
            "compressed": index_info["compressed"],
            "props_hex": index_info["props_hex"],
            "source_props_hex": index_info["source_props_hex"],
            "reencoded_props_matches_source": index_info.get("reencoded_props_matches_source"),
            "secondary_count": 0,
            "trailing_hex": PF01_INDEX_TRAILER.hex(),
            "footer_reserved_u32": 0,
            "footer_crc32": verification["index_stored_payload_crc32_hex"],
            "dropped_source_secondary_entries": archive["secondary_count"],
            "note": index_info.get("note", ""),
        },
        "record_statistics": {
            **stats_json,
            "records_in_package": len(packed),
            "records_total_in_source": records_total,
            "stream_bytes_out": sum(item.c4 for item in packed),
            "stored_c4_bytes": sum(item.c4 for item in packed if item.kind_out == "stored"),
            "lzma_c4_bytes": sum(item.c4 for item in packed if item.kind_out == "lzma"),
            "mean_pad_bytes": round(stats["total_pad_bytes"] / len(packed), 3) if packed else 0.0,
        },
        "source_crc_audit": _source_crc_audit(stats),
        "speculative_fields": _speculative_fields(stats, sample_package=sample_package),
        "padding": _padding_summary(stats),
        "lzma_recompression": {
            "recompressed_records": stats["recompressed_records"],
            "fallback_to_stored_records": stats["fallback_stored_records"],
            "filter": "raw LZMA1 (FORMAT_RAW); lc/lp/pb/dict taken from each source block header",
            "default_props_hex": LZMA1_DEFAULT_PROPS_HEX,
            "props_encountered": stats_json["lzma_props_counts"],
            "black_box_note": (
                "A byte-by-byte beam search over the LZMA black box cannot prune: the missing "
                "compressed bytes are at the end of the range-coder stream, so every candidate "
                "prefix decodes identically and no search score discriminates. Recompressing the "
                "zero-padded payload is the honest option; the original bytes are not recovered."
            ),
        },
        "chunk_meta": {
            "speculative": True,
            "model": CHUNK_META_MODEL,
            "unit_bytes": DATA_INDEX_CHUNK_UNIT,
            "entries_with_chunk_meta": sum(1 for item in packed if item.chunk_meta),
            "total_u32s": sum(len(item.chunk_meta) for item in packed),
            "note": (
                "c4 > 65536 requires ceil(c4/65536) u32 values per entry; their real meaning is "
                "unknown. Values here are zero placeholders matching the exact count derived "
                "from rebuilt c4."
            ),
        },
        "data_index": {
            "file_size": data_index_info["file_size"],
            "decoded_size": data_index_info["decoded_size"],
            "stored_size": data_index_info["stored_size"],
            "is_compressed": data_index_info["is_compressed"],
            "lzma_props_hex": data_index_info["lzma_props_hex"],
            "file_crc32_hex": data_index_info["file_crc32"],
            "file_crc32_u32": data_index_info["file_crc32_u32"],
            "file_crc32_decimal": str(data_index_info["file_crc32_u32"]),
            "file_crc32_verified_by_reparse": (
                verification.get("data_index_file_crc32_u32") == data_index_info["file_crc32_u32"]
            ),
            "server_list_version_section": data_index_info["server_list_version_section"],
            "entry_count": len(packed),
            "names": data_index_info["names"],
            "group_id": data_index_info["group_id"],
            "flag_a": data_index_info["flag_a"],
            "flag_b": data_index_info["flag_b"],
            "optional_section_present": data_index_info["optional_section_present"],
            "tail4_source": "last 4 bytes of each reconstructed stored stream (LE u32)",
            "chunk_meta_model": data_index_info["chunk_meta_model"],
            "chunk_meta_speculative": data_index_info["chunk_meta_speculative"],
        },
        "server_list": {
            "edited": False,
            "note": (
                "ServerList.txt was NOT modified. To use this package with an isolated probe, "
                "copy the hexadecimal CRC below into its [Version] CRC key by hand."
            ),
            "section": "[Version]",
            "key": "CRC",
            "value_decimal": str(data_index_info["file_crc32_u32"]),
            "value_hex": f"{data_index_info['file_crc32_u32']:08x}",
            "appendable_text": data_index_info["server_list_version_section"],
        },
        "verification": verification,
        "records_detail": detail,
        "warnings": [
            "EXPERIMENTAL_REPACK_NOT_ORIGINAL: the four bytes lost per record are not recovered "
            "from any source; they are replaced by zeroes (or the fixed IEND CRC for PNG).",
            "playable_unproven: the stock client's acceptance of this package is untested.",
            "Zero padding may break individual mesh / DDS / script resources.",
            "chunk_meta, group_id, flag_a, flag_b, name table and optional map are fabricated "
            "placeholders, not recovered values.",
        ]
        + (["SAMPLE PACKAGE: subset of records, NOT runnable."] if sample_package else []),
    }


# ---------------------------------------------------------------------------------------
# Strict verification
# ---------------------------------------------------------------------------------------


def verify_repacked_package(
    resource_path: Path | str,
    data_index_path: Path | str | None = None,
    *,
    expected_record_count: int | None = None,
) -> dict[str, Any]:
    """Re-parse the new package strictly and raise on any format or CRC deviation.

    Checks: footer/index framing, block contiguity, every 16-byte ``eyuq`` header, every
    ``c2`` CRC32, exact ``c3`` decode of every recompressed record (using the tail4 carried
    in Data.index.txt), and Data.index.txt agreement (c0..c6, tail4, chunk_meta, names).
    """
    resource = Path(resource_path)
    if not resource.is_file():
        raise RepackError(f"Repacked Resource.data not found: {resource}")

    report: dict[str, Any] = {
        "resource_data": str(resource),
        "data_index_txt": str(Path(data_index_path)) if data_index_path is not None else None,
        "records": 0,
        "index_sizes_ok": True,
        "index_crc32_ok": True,
        "index_stored_payload_crc32_hex": "0x00000000",
        "blocks_contiguous": True,
        "block_headers_ok": 0,
        "crc32_ok": 0,
        "lzma_decode_exact": 0,
        "lzma_eos_terminated": 0,
        "stored_reconstructed": 0,
        "tail4_matched": 0,
        "chunk_meta_verified": 0,
        "data_index_entries": 0,
        "data_index_roundtrip_ok": False,
        "data_index_file_crc32_hex": None,
        "data_index_file_crc32_u32": None,
        "ok": True,
    }

    with open(resource, "rb") as fh:
        try:
            info, records, secondary = parse_archive_index(fh, resource)
        except ArchiveFormatError as exc:
            raise RepackFormatError(f"Strict re-parse of the repacked archive failed: {exc}") from exc

        report["records"] = len(records)
        if not info.index_crc32_ok:
            raise RepackFormatError(
                f"Index stored-payload CRC32 mismatch: footer says {info.index_crc32_expected}, "
                f"payload is {info.index_crc32_actual}"
            )
        report["index_stored_payload_crc32_hex"] = info.index_crc32_actual
        if secondary:
            raise RepackFormatError(f"Expected secondary_count=0, found {len(secondary)} entries")
        if info.index_trailing_hex != PF01_INDEX_TRAILER.hex():
            raise RepackFormatError(
                f"Expected index trailing bytes {PF01_INDEX_TRAILER.hex()}, "
                f"found {info.index_trailing_hex!r}"
            )
        if info.footer_reserved_u32 != 0:
            raise RepackFormatError(f"Footer reserved u32 must be 0, found {info.footer_reserved_u32}")
        if not info.c0_strictly_ascending:
            raise RepackFormatError("Index c0 keys are not strictly ascending")
        if not info.layout_contiguous:
            raise RepackFormatError(
                "Block layout is not contiguous: "
                f"overlaps={info.layout_overlap_count}, "
                f"nonstandard_gaps={info.layout_nonstandard_gap_count}, "
                f"final_block_end_matches_index={info.final_block_end_matches_index}"
            )
        expected_uncompressed = 4 + len(records) * RECORD_STRUCT.size + 4 + len(PF01_INDEX_TRAILER)
        if info.index_uncompressed_size != expected_uncompressed:
            raise RepackFormatError(
                f"Index uncompressed size {info.index_uncompressed_size} != "
                f"expected {expected_uncompressed}"
            )
        if info.index_offset + 8 + info.index_compressed_size != info.file_size - FOOTER_SIZE:
            raise RepackFormatError(
                "Index block does not abut the footer: index_offset + 8 + stored_size = "
                f"{info.index_offset + 8 + info.index_compressed_size}, "
                f"footer starts at {info.file_size - FOOTER_SIZE}"
            )
        if expected_record_count is not None and len(records) != expected_record_count:
            raise RepackFormatError(
                f"Record count {len(records)} != expected {expected_record_count}"
            )

        parsed_di = None
        if data_index_path is not None:
            di_path = Path(data_index_path)
            if not di_path.is_file():
                raise RepackError(f"Data.index.txt not found: {di_path}")
            di_bytes = di_path.read_bytes()
            di_crc = compute_file_crc32(di_bytes)
            try:
                parsed_di = parse_data_index(di_bytes, strict_exact_length=True)
            except Exception as exc:
                raise RepackFormatError(f"Strict re-parse of Data.index.txt failed: {exc}") from exc
            if parsed_di.file_crc32 != di_crc:
                raise RepackFormatError(
                    f"Data.index.txt CRC32 0x{di_crc:08x} does not match the value the container "
                    f"reports (0x{parsed_di.file_crc32:08x}); ServerList [Version] CRC would be wrong"
                )
            report["data_index_file_crc32_hex"] = f"0x{di_crc:08x}"
            report["data_index_file_crc32_u32"] = di_crc
            document = parsed_di.document
            if len(document.entries) != len(records):
                raise RepackFormatError(
                    f"Data.index.txt has {len(document.entries)} entries, archive has {len(records)}"
                )
            if tuple(document.names) != DATA_INDEX_NAMES:
                raise RepackFormatError(
                    f"Data.index.txt names {document.names!r} != {DATA_INDEX_NAMES!r}"
                )
            if document.optional_section_present or document.optional_map:
                raise RepackFormatError("Data.index.txt optional map section must be absent")
            report["data_index_entries"] = len(document.entries)
            report["data_index_roundtrip_ok"] = True

        prev_payload_end = 0
        for position, rec in enumerate(records):
            expected_c5 = prev_payload_end + BLOCK_HEADER_SIZE
            if rec.c5_payload_offset != expected_c5:
                raise RepackFormatError(
                    f"Record {rec.record_id}: c5={rec.c5_payload_offset} but the contiguous layout "
                    f"requires {expected_c5}"
                )
            if rec.c3_uncompressed_size < 4 or rec.c4_logical_stored_size < 4:
                raise RepackFormatError(
                    f"Record {rec.record_id}: c3={rec.c3_uncompressed_size} / "
                    f"c4={rec.c4_logical_stored_size} below the 4-byte minimum"
                )
            if rec.c4_logical_stored_size > rec.c3_uncompressed_size:
                raise RepackFormatError(
                    f"Record {rec.record_id}: c4={rec.c4_logical_stored_size} > "
                    f"c3={rec.c3_uncompressed_size}"
                )

            fh.seek(rec.c5_payload_offset - BLOCK_HEADER_SIZE)
            header_bytes = fh.read(BLOCK_HEADER_SIZE)
            if len(header_bytes) != BLOCK_HEADER_SIZE:
                raise RepackFormatError(f"Record {rec.record_id}: truncated block header")
            marker, h0, h1, h2 = HEADER_STRUCT.unpack(header_bytes)
            if (
                marker != BLOCK_MARKER
                or (h0 ^ BLOCK_C0_XOR) != rec.c0_key_hi
                or (h1 ^ BLOCK_C1_XOR) != rec.c1_key_lo
                or (h2 ^ BLOCK_C2_XOR) != rec.c2_crc32
            ):
                raise RepackFormatError(
                    f"Record {rec.record_id}: 16-byte eyuq header does not match c0/c1/c2 "
                    f"(marker=0x{marker:08x})"
                )
            report["block_headers_ok"] += 1

            disk_len = rec.c4_logical_stored_size - 4
            disk = fh.read(disk_len)
            if len(disk) != disk_len:
                raise RepackFormatError(f"Record {rec.record_id}: truncated disk payload")
            actual_crc = compute_file_crc32(disk)
            if actual_crc != rec.c2_crc32:
                raise RepackFormatError(
                    f"Record {rec.record_id}: c2 CRC32 mismatch "
                    f"(stored 0x{rec.c2_crc32:08x}, computed 0x{actual_crc:08x})"
                )
            report["crc32_ok"] += 1

            entry = parsed_di.document.entries[position] if parsed_di is not None else None
            if entry is not None:
                if (
                    entry.c0,
                    entry.c1,
                    entry.c2,
                    entry.c3,
                    entry.c4,
                    entry.c5,
                    entry.c6,
                ) != (
                    rec.c0_key_hi,
                    rec.c1_key_lo,
                    rec.c2_crc32,
                    rec.c3_uncompressed_size,
                    rec.c4_logical_stored_size,
                    rec.c5_payload_offset,
                    rec.c6_reserved,
                ):
                    raise RepackFormatError(
                        f"Record {rec.record_id}: Data.index.txt c0..c6 disagree with the archive"
                    )
                if (entry.group_id, entry.flag_a, entry.flag_b) != (0, 0, 0):
                    raise RepackFormatError(
                        f"Record {rec.record_id}: Data.index.txt group/flags must be 0/0/0"
                    )

            if rec.is_compressed:
                if entry is None:
                    raise RepackFormatError(
                        f"Record {rec.record_id}: verifying compressed records requires "
                        "Data.index.txt (tail4 lives there)"
                    )
                if len(disk) < 5:
                    raise RepackFormatError(f"Record {rec.record_id}: compressed payload too short")
                stream = disk + struct.pack("<I", entry.tail4)
                params = decode_lzma1_props(stream[:5])
                filters = [
                    {
                        "id": lzma.FILTER_LZMA1,
                        "lc": params["lc"],
                        "lp": params["lp"],
                        "pb": params["pb"],
                        "dict_size": params["dict_size"],
                    }
                ]
                decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
                try:
                    decoded = decompressor.decompress(
                        stream[5:], max_length=rec.c3_uncompressed_size
                    )
                except lzma.LZMAError as exc:
                    raise RepackFormatError(
                        f"Record {rec.record_id}: recompressed stream failed to decode: {exc}"
                    ) from exc
                if len(decoded) != rec.c3_uncompressed_size:
                    raise RepackFormatError(
                        f"Record {rec.record_id}: recompressed stream decodes to {len(decoded)} "
                        f"bytes, expected exactly c3={rec.c3_uncompressed_size}"
                    )
                report["lzma_decode_exact"] += 1
                try:
                    full = lzma.decompress(stream[5:], format=lzma.FORMAT_RAW, filters=filters)
                except lzma.LZMAError:
                    full = None
                if full is not None:
                    if len(full) != rec.c3_uncompressed_size:
                        raise RepackFormatError(
                            f"Record {rec.record_id}: end-of-stream decode yields {len(full)} "
                            f"bytes, expected c3={rec.c3_uncompressed_size}"
                        )
                    report["lzma_eos_terminated"] += 1
                if entry.chunk_meta != chunk_meta_for_stream(stream):
                    raise RepackFormatError(
                        f"Record {rec.record_id}: Data.index.txt chunk_meta does not match the "
                        f"{CHUNK_META_MODEL} model over the stored stream"
                    )
                report["chunk_meta_verified"] += 1
                report["tail4_matched"] += 1
            else:
                if len(disk) + 4 != rec.c3_uncompressed_size:
                    raise RepackFormatError(
                        f"Record {rec.record_id}: stored payload {len(disk)} + 4 != "
                        f"c3={rec.c3_uncompressed_size}"
                    )
                report["stored_reconstructed"] += 1
                if entry is not None:
                    stream = disk + struct.pack("<I", entry.tail4)
                    if entry.chunk_meta != chunk_meta_for_stream(stream):
                        raise RepackFormatError(
                            f"Record {rec.record_id}: stored chunk_meta does not match the "
                            f"{CHUNK_META_MODEL} model"
                        )
                    report["chunk_meta_verified"] += 1
                    report["tail4_matched"] += 1

            prev_payload_end = rec.c5_payload_offset + disk_len

        if prev_payload_end != info.index_offset:
            raise RepackFormatError(
                f"Last payload ends at {prev_payload_end}, index starts at {info.index_offset}"
            )

    if report["block_headers_ok"] != report["records"] or report["crc32_ok"] != report["records"]:
        raise RepackFormatError(
            f"Verification counters disagree: headers={report['block_headers_ok']}, "
            f"crc={report['crc32_ok']}, records={report['records']}"
        )
    if parsed_di is not None and report["tail4_matched"] != report["records"]:
        raise RepackFormatError(
            f"tail4 verified for {report['tail4_matched']} of {report['records']} records"
        )
    return report


# ---------------------------------------------------------------------------------------
# Text rendering
# ---------------------------------------------------------------------------------------


def format_plan_text(plan: dict[str, Any]) -> str:
    src = plan["source"]
    arc = plan["archive"]
    stats = plan["record_statistics"]
    padding = plan["padding"]
    lines = [
        f"[PLAN - read only, nothing written] {EXPERIMENTAL_LABEL} / {PLAYABLE_LABEL}",
        "",
        BANNER,
        "",
        f"Source Resource.data : {src['path']}",
        f"  size / sha256      : {src['size']:,} bytes / {src['sha256'] or '(skipped)'}",
        f"  PF01 index         : offset={arc['index_offset']:,} "
        f"props={arc['index_lzma_props_hex'] or 'stored'} primary={arc['primary_count']} "
        f"secondary={arc['secondary_count']} trailing={arc['index_trailing_hex']}",
        f"  index checks       : crc32_ok={arc['index_crc32_ok']} "
        f"c0_ascending={arc['c0_strictly_ascending']} contiguous={arc['layout_contiguous']} "
        f"final_block_end_matches_index={arc['final_block_end_matches_index']}",
        "",
        f"Records              : {src['records_selected']:,} of {src['records_total']:,}"
        + (
            f" (sample via --records {src['records_spec']} - NOT runnable)"
            if src["sample_package"]
            else ""
        ),
        f"  stored (c4 == c3)  : {stats['stored_records']:,}",
        f"  LZMA (c4 < c3)     : {stats['lzma_records']:,}",
        f"  physical bytes read: {stats['disk_bytes_in']:,}",
        f"  logical bytes (c3) : {stats['logical_bytes']:,}",
        "",
        "Tail recovery (approximate, zero padding):",
        f"  stored zero pad    : {padding['stored_zero_pad_records']:,} records / "
        f"{padding['stored_zero_pad_bytes']:,} bytes",
        f"  PNG IEND CRC fix   : {padding['png_iend_crc_records']:,} records / "
        f"{padding['png_iend_crc_bytes']:,} bytes (constant {padding['png_iend_crc_constant_hex']})",
        f"  LZMA zero pad      : {padding['lzma_zero_pad_records']:,} records / "
        f"{padding['lzma_zero_pad_bytes']:,} bytes",
        f"  total / max        : {padding['total_pad_bytes']:,} bytes / "
        f"{padding['max_pad_bytes_per_record']:,} bytes",
        f"  PNG chain validated: {stats['png_chain_valid']:,} ok / "
        f"{stats['png_chain_invalid']:,} invalid",
        "",
        f"chunk_meta projection: {plan['chunk_meta_projection']['entries_in_source']:,} entries "
        f"(source c4 > 65536) -> {plan['chunk_meta_projection']['u32s_in_source']:,} u32 "
        "(speculative model)",
        "",
        "Unknowns:",
    ]
    lines.extend(f"  - {item}" for item in plan["unknowns"])
    lines.append("")
    lines.append(plan["next_step"])
    return "\n".join(lines)


def format_manifest_text(manifest: dict[str, Any]) -> str:
    out = manifest["output"]
    stats = manifest["record_statistics"]
    padding = manifest["padding"]
    verification = manifest["verification"]
    data_index = manifest["data_index"]
    kind_out = stats["kind_out_counts"]
    lines = [
        f"[WRITTEN] {EXPERIMENTAL_LABEL} / {PLAYABLE_LABEL}"
        + (" / SAMPLE (NOT runnable)" if manifest["sample_package"] else ""),
        "",
        BANNER,
        "",
        f"Output directory     : {out['directory']}",
        f"  Resource.data      : {out['resource_data']['size']:,} bytes "
        f"sha256={out['resource_data']['sha256']}",
        f"  Data.index.txt     : {out['data_index_txt']['size']:,} bytes "
        f"sha256={out['data_index_txt']['sha256']}",
        "  manifest.json      : written",
        "",
        f"Source               : {manifest['source']['path']}",
        f"  sha256             : {manifest['source']['sha256']}",
        f"Records in package   : {stats['records_in_package']:,} of "
        f"{manifest['source']['records_total']:,}",
        f"  stored / LZMA out  : {kind_out.get('stored', 0):,} / {kind_out.get('lzma', 0):,} "
        f"(recompressed {stats['recompressed_records']:,}, "
        f"fallback-to-stored {stats['fallback_stored_records']:,})",
        f"  stored / LZMA in   : {stats['stored_records']:,} / {stats['lzma_records']:,}",
        "",
        "Tail recovery:",
        f"  stored zero pad    : {padding['stored_zero_pad_records']:,} records / "
        f"{padding['stored_zero_pad_bytes']:,} bytes",
        f"  PNG IEND CRC fix   : {padding['png_iend_crc_records']:,} records / "
        f"{padding['png_iend_crc_bytes']:,} bytes",
        f"  LZMA zero pad      : {padding['lzma_zero_pad_records']:,} records / "
        f"{padding['lzma_zero_pad_bytes']:,} bytes",
        f"  total / max        : {padding['total_pad_bytes']:,} bytes / "
        f"{padding['max_pad_bytes_per_record']:,} bytes",
        "",
        "Strict verification (re-parse of the new package):",
        f"  records            : {verification['records']:,}",
        f"  block headers ok   : {verification['block_headers_ok']:,}",
        f"  c2 CRC32 ok        : {verification['crc32_ok']:,}",
        f"  LZMA decode == c3  : {verification['lzma_decode_exact']:,} "
        f"(EOS-terminated {verification['lzma_eos_terminated']:,})",
        f"  stored reconstructed: {verification['stored_reconstructed']:,}",
        f"  tail4 matched      : {verification['tail4_matched']:,}",
        f"  chunk_meta checked : {verification['chunk_meta_verified']:,} (speculative model)",
        f"  index CRC32        : {verification['index_stored_payload_crc32_hex']}",
        "",
        f"Data.index.txt CRC32 : {data_index['file_crc32_hex']} "
        f"(unsigned {data_index['file_crc32_u32']})",
        "ServerList.txt       : NOT edited; copy this by hand:",
        "  [Version]",
        f"  CRC={data_index['file_crc32_u32']:08x}",
        "",
        "Warnings:",
    ]
    lines.extend(f"  - {item}" for item in manifest["warnings"])
    return "\n".join(lines)


def format_verification_text(report: dict[str, Any]) -> str:
    lines = [
        f"[VERIFY - read only, nothing written] {EXPERIMENTAL_LABEL} / {PLAYABLE_LABEL}",
        "",
        BANNER,
        "",
        f"Resource.data        : {report['resource_data']}",
        f"Data.index.txt       : {report['data_index_txt']}",
        "",
        f"Records              : {report['records']:,}",
        f"  block headers ok   : {report['block_headers_ok']:,}",
        f"  c2 CRC32 ok        : {report['crc32_ok']:,}",
        f"  LZMA decode == c3  : {report['lzma_decode_exact']:,} "
        f"(EOS-terminated {report['lzma_eos_terminated']:,})",
        f"  stored reconstructed: {report['stored_reconstructed']:,}",
        f"  tail4 matched      : {report['tail4_matched']:,}",
        f"  chunk_meta checked : {report['chunk_meta_verified']:,} (speculative model)",
        f"  index CRC32        : {report['index_stored_payload_crc32_hex']}",
        f"  Data.index entries : {report['data_index_entries']:,}",
        f"  index round-trip   : {report['data_index_roundtrip_ok']}",
        "",
        "Result: strict self-consistency PASSED (this does NOT make the package playable; "
        "playable_unproven).",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "EXPERIMENTAL_REPACK_NOT_ORIGINAL repacker for MyHero ('疯狂勇士') PF01 Resource.data: "
            "builds a self-consistent new Resource.data + Data.index.txt pair from an archive that "
            "physically lost four bytes per record. Original content is NOT restored."
        ),
        epilog=(
            "Default mode is --plan (read-only). Writing requires BOTH --write and --output-dir, "
            "and the target must be a brand-new directory outside artifacts/myhero_local_client. "
            "Written packages are always labelled playable_unproven; ServerList.txt is never edited."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "archive",
        nargs="?",
        default=None,
        help="Path to the source Resource.data (also accepted via --input).",
    )
    parser.add_argument(
        "-i", "--input", dest="input_opt", default=None, help="Path to the source Resource.data."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--plan", action="store_true", help="Analyze only; never write anything (default mode)."
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Emit Resource.data + Data.index.txt + manifest.json into --output-dir.",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Re-verify a package already written by --write (nothing is written); reads "
            "Resource.data + Data.index.txt from --package-dir."
        ),
    )
    parser.add_argument(
        "--package-dir",
        default=None,
        help="Existing package directory to re-verify with --verify.",
    )
    parser.add_argument(
        "--expected-records",
        type=int,
        default=None,
        help="With --verify, require exactly this many records.",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help=(
            "Destination directory for --write. Must not exist yet; must not contain the "
            "myhero_local_client component."
        ),
    )
    parser.add_argument(
        "--records",
        default=None,
        help=(
            "Restrict to record indices/ranges, e.g. '0,1,30,100-105'. Produces a SAMPLE package "
            "that is explicitly not runnable; use it for fast tests."
        ),
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit machine-readable JSON on stdout."
    )
    parser.add_argument(
        "--no-hash",
        action="store_true",
        help="In --plan mode, skip the source SHA256 (faster on very large archives).",
    )
    return parser


def _run_verify(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Re-run the strict whole-package verification against an existing package dir."""
    if not args.package_dir:
        parser.error("--verify requires --package-dir pointing at a directory written by --write.")
    package_dir = Path(args.package_dir)
    resource_path = package_dir / RESOURCE_DATA_NAME
    data_index_path = package_dir / DATA_INDEX_NAME
    if not resource_path.is_file():
        print(f"Error: {RESOURCE_DATA_NAME} not found in {package_dir}", file=sys.stderr)
        return EXIT_ERROR
    if not data_index_path.is_file():
        print(f"Error: {DATA_INDEX_NAME} not found in {package_dir}", file=sys.stderr)
        return EXIT_ERROR

    try:
        report = verify_repacked_package(
            resource_path,
            data_index_path,
            expected_record_count=args.expected_records,
        )
    except (RepackError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    report["labels"] = list(LABELS)
    report["banner"] = BANNER
    report["experimental_repack"] = True
    report["playable"] = False
    report["playable_unproven"] = True
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_verification_text(report))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.verify:
        return _run_verify(args, parser)

    archive_arg = args.input_opt or args.archive
    if not archive_arg:
        parser.error("A source Resource.data path is required (positional or --input).")
    archive_path = Path(archive_arg)

    if args.write and not args.output_dir:
        parser.error("--write requires --output-dir with a brand-new directory path.")
    if not args.write and args.output_dir:
        try:
            validate_new_output_dir(Path(args.output_dir))
        except RepackPathError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_ERROR

    if not args.write:
        try:
            plan = plan_archive(
                archive_path, records_spec=args.records, compute_hash=not args.no_hash
            )
        except (RepackError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        payload = plan.to_dict()
        if args.output_dir:
            payload["output_dir_validated_not_created"] = str(
                Path(args.output_dir).resolve(strict=False)
            )
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(format_plan_text(payload))
        if args.output_dir:
            print(
                f"\nOutput directory {Path(args.output_dir).resolve(strict=False)} is acceptable "
                "and still absent; nothing was written.",
                file=sys.stderr,
            )
        return EXIT_OK

    def _progress(done: int, total: int) -> None:
        if not args.json:
            print(f"  packed {done}/{total} records", file=sys.stderr)

    try:
        manifest = repack_archive(
            archive_path,
            Path(args.output_dir),
            records_spec=args.records,
            progress=_progress,
        )
    except (RepackError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        print(format_manifest_text(manifest))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())



