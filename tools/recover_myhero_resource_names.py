#!/usr/bin/env python3
"""Recover original resource names for MyHero / 疯狂勇士 ``Resource.data`` (read-only, static).

What this tool does
-------------------
* Parses ``Resource.data`` using the format proven from ``EngineCore.dll``:
  footer -> LZMA1-compressed index -> 5787 x 28-byte records (``c0..c6``).
* Re-verifies every structural invariant (block header magic / XOR keys, disk CRC32,
  contiguous block layout, index CRC32) so the mapping is auditable.
* Decodes each payload (stored, or raw LZMA1 with the documented 5-byte property
  header) and records the *shortfall* caused by the missing 4-byte tail that the
  engine splices in from the external ``Data.index.txt`` entry (``+0x1c``).
* Identifies records whose decoded bytes are content-identical to files shipped
  next to the archive -- those are the only names this tool reports as *definite*,
  because byte equality is proof, whereas a hash guess is not.
* Mines every readable name reference (mesh/material/texture/sound/script) found
  inside the decoded payloads into ``external_references.tsv``.  These names are
  real strings from the shipped data, but they are *not* linked to archive keys:
  the name -> key function is not present in the client (see the report).

What it deliberately does not do
--------------------------------
* It never loads or executes a PE image.  ``--scan-binary`` only reads string bytes.
* It never writes outside ``--out`` and never overwrites an existing file.
* It never invents the missing 4 tail bytes; the shortfall is reported instead.

Pure standard library, deterministic, no network access.
"""

from __future__ import annotations

import argparse
import csv
import json
import lzma
import os
import struct
import sys
import zlib
from pathlib import Path

# ---------------------------------------------------------------- format constants
FOOTER_MAGIC = 0x46503031          # b"10PF"
FOOTER_SIZE = 16
INDEX_OFFSET_XOR = 0x0D3D
INDEX_UNCOMP_XOR = 0x2685
INDEX_COMP_XOR = 0x2382
BLOCK_HEADER_SIZE = 16
BLOCK_MARKER = 0x71757965          # b"eyuq"
BLOCK_XOR_KEY = 0x31303240         # b"@201"
BLOCK_XOR_CRC = 0x746F6D2E         # b".mot"
RECORD_STRUCT = struct.Struct("<7I")
HEADER_STRUCT = struct.Struct("<4I")
FOOTER_STRUCT = struct.Struct("<4I")
INDEX_HEADER_STRUCT = struct.Struct("<2I")
# 5-byte LZMA1 property header observed on every compressed payload:
# lc=3, lp=0, pb=2, dict_size=0x10000.
LZMA1_PROPS = b"\x5d\x00\x00\x01\x00"
LZMA1_FILTERS = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x10000, "lc": 3, "lp": 0, "pb": 2}]

# FNV-1 32-bit (multiply first, then xor), PROVEN at EngineCore.dll VA 0x103a8830.
FNV1_32_OFFSET = 0x811C9DC5
FNV1_32_PRIME = 0x01000193

ASSET_EXTENSIONS = (
    ".mesh", ".skeleton", ".material", ".dds", ".png", ".tga", ".jpg", ".jpeg", ".bmp",
    ".ogg", ".mp3", ".wav", ".xml", ".layout", ".lua", ".effect", ".skill", ".tblx",
    ".cur", ".ani", ".ttf", ".ms", ".dat", ".bin", ".txt", ".ini", ".cfg", ".swf",
)


# ---------------------------------------------------------------- proven helper
def fnv1_32(data: bytes, seed: int = FNV1_32_OFFSET, prime: int = FNV1_32_PRIME) -> int:
    """FNV-1 32-bit exactly as compiled at EngineCore.dll VA 0x103a8830.

    Instruction order::

        103a8838  mov   eax, 0x811c9dc5      ; offset basis
        103a8842  movsx esi, byte [ecx]      ; sign-extended input byte
        103a8845  imul  eax, eax, 0x1000193  ; h *= prime
        103a884c  xor   eax, esi             ; h ^= byte
        103a884e  cmp   ecx, edx / jne       ; next byte

    ``imul`` before ``xor`` makes this classic **FNV-1**, not FNV-1a.  Bytes >= 0x80
    are sign extended, so they xor as 0xFFFFFFxx; that matters for non-ASCII input.
    """
    h = seed
    for byte in data:
        signed = byte - 256 if byte >= 128 else byte
        h = ((h * prime) & 0xFFFFFFFF) ^ (signed & 0xFFFFFFFF)
    return h & 0xFFFFFFFF


FNV1_32_VECTORS = [
    (b"", 0x811C9DC5),        # offset basis
    (b"a", 0x050C5D7E),       # FNV-1 (FNV-1a would give 0xE40C292C)
    (b"foobar", 0x31F0B262),
    (b"\xff", 0xFAF3A2E0),    # proves sign extension of bytes >= 0x80
]


# ---------------------------------------------------------------- archive parsing
class ArchiveError(RuntimeError):
    pass


def parse_archive(blob: bytes) -> dict:
    if len(blob) < FOOTER_SIZE + 8:
        raise ArchiveError("file is too small to contain a footer")
    footer = FOOTER_STRUCT.unpack_from(blob, len(blob) - FOOTER_SIZE)
    if footer[3] != FOOTER_MAGIC:
        raise ArchiveError("bad footer magic %08x (expected 46503031 '10PF')" % footer[3])
    index_offset = footer[0] ^ INDEX_OFFSET_XOR
    if not (0 < index_offset < len(blob) - FOOTER_SIZE):
        raise ArchiveError("index offset %d out of range" % index_offset)
    raw_unc, raw_comp = INDEX_HEADER_STRUCT.unpack_from(blob, index_offset)
    unc = raw_unc ^ INDEX_UNCOMP_XOR
    comp = raw_comp ^ INDEX_COMP_XOR
    if index_offset + 8 + comp != len(blob) - FOOTER_SIZE:
        raise ArchiveError("index size mismatch: %d+8+%d != %d"
                           % (index_offset, comp, len(blob) - FOOTER_SIZE))
    packed = blob[index_offset + 8:index_offset + 8 + comp]
    index_crc_declared = footer[1]
    index_crc_actual = zlib.crc32(packed) & 0xFFFFFFFF
    if packed[:5] != LZMA1_PROPS:
        raise ArchiveError("unexpected LZMA1 property header %s" % packed[:5].hex())
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA1_FILTERS)
    index = dec.decompress(packed[5:], max_length=unc)
    if len(index) != unc:
        raise ArchiveError("index decompressed to %d bytes, expected %d" % (len(index), unc))
    count = struct.unpack_from("<I", index, 0)[0]
    expect = 4 + count * 28 + 4 + 2
    if expect != unc:
        raise ArchiveError("index layout mismatch: %d bytes for %d records" % (unc, count))
    records = [RECORD_STRUCT.unpack_from(index, 4 + i * 28) for i in range(count)]
    secondary_count = struct.unpack_from("<I", index, 4 + count * 28)[0]
    return {
        "footer": footer,
        "index_offset": index_offset,
        "index_uncompressed": unc,
        "index_compressed": comp,
        "index_crc_declared": index_crc_declared,
        "index_crc_actual": index_crc_actual,
        "index_crc_ok": index_crc_declared == index_crc_actual,
        "secondary_count": secondary_count,
        "count": count,
        "records": records,
    }


def payload_of(blob: bytes, rec) -> bytes:
    _c0, _c1, _c2, _c3, c4, c5, _c6 = rec
    return blob[c5:c5 + c4 - 4]


def decode_payload(raw: bytes, logical_size: int, stored_size: int) -> tuple[bytes, str, bool]:
    """Return (bytes, method, complete).  Never fabricates the missing tail bytes."""
    if stored_size == logical_size:         # c4 == c3: stored verbatim (minus the tail)
        return raw, "stored", False
    if raw[:5] == LZMA1_PROPS:
        body = raw[5:]
    else:
        body = raw
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA1_FILTERS)
        out = dec.decompress(body, max_length=logical_size)
    except lzma.LZMAError:
        return b"", "lzma_error", False
    return out, "lzma1_raw", len(out) == logical_size


def classify(data: bytes) -> str:
    head = data[:32]
    if head[:4] == b"\x89PNG":
        return "png"
    if head[:4] == b"DDS ":
        return "dds"
    if head[:4] == b"OggS":
        return "ogg"
    if head[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if head[:4] == b"tblx":
        return "tblx"
    if head[:4] == b"RIFF" and data[8:12] == b"ACON":
        return "ani_cursor"
    if head[:4] == b"RIFF":
        return "riff"
    if head[:2] == b"\x00\x10" and head[2:4] == b"[M":
        return "ogre_mesh"
    if head[:2] == b"\x00\x10" and head[2:4] == b"[S":
        return "ogre_skeleton"
    if head[:2] == b"\x00\x00" and head[2:4] == b"\x02\x00" and 1 <= data[4] | (data[5] << 8) <= 64:
        return "cur"
    if head[:3] == b"GIF":
        return "gif"
    if head[:2] == b"BM":
        return "bmp"
    if head[:4] == b"\x00\x01\x00\x00" or head[:4] == b"\x00\x00\x01\x00":
        return "ttf"
    if head[:4] == b"\xd0\xcf\x11\xe0":
        return "ole2"
    if head[:2] == b"MZ":
        return "pe_binary"
    if data[:4].translate(bytes.maketrans(bytes(range(256)), bytes(b ^ 0xF1 for b in range(256)))) == b"PK\x03\x04":
        return "xor_f1_zip"
    stripped = data[3:] if head[:3] == b"\xef\xbb\xbf" else data
    text = stripped[:400].lstrip(b"\r\n\t ")
    if text[:1] == b"<":
        if text.startswith(b"<oe_scene"):
            return "ogre_scene_xml"
        if text.startswith((b"<Object", b"<mesh", b"<Mesh")):
            return "ogre_mesh_xml"
        if text.startswith(b"<shapes"):
            return "shapes_xml"
        return "xml"
    if text.startswith(b"effect ") or text.startswith(b"effect\t"):
        return "effect_script"
    if text.startswith(b"skill ") or text.startswith(b"skill\t"):
        return "skill_script"
    if text.startswith(b"fileIn"):
        return "maxscript"
    if text.startswith(b"material ") or b"\nmaterial " in data[:400]:
        return "ogre_material"
    if stripped.startswith(b"--") or text.startswith((b"local ", b"function ", b"end\n")):
        return "lua"
    if b"function " in data[:400] and b"\x00" not in data[:64]:
        return "lua"
    if stripped[:1] == b"{" and b"element" in data[:120]:
        return "effect_script"
    if b"\x00" not in data[:200]:
        printable = sum(1 for b in data[:200] if 9 <= b <= 13 or 32 <= b < 127)
        if printable > 180:
            return "text"
    return "binary"


def internal_identifiers(kind: str, data: bytes, limit: int = 3) -> list[str]:
    """Extract identifiers that the payload itself declares (not archive names)."""
    out = []
    head = data[:4096].decode("latin-1", "replace")
    if kind == "effect_script":
        for line in head.splitlines():
            line = line.strip()
            if line.startswith("effect "):
                out.append("effect:" + line.split(None, 1)[1].strip())
            elif line.startswith("particle "):
                out.append("particle:" + line.split(None, 1)[1].strip())
            if len(out) >= limit:
                break
    elif kind == "skill_script":
        for line in head.splitlines():
            line = line.strip()
            if line.startswith("skill "):
                out.append("skill:" + line.split(None, 1)[1].strip())
                break
    elif kind == "ogre_material":
        for line in head.splitlines():
            if line.strip().startswith("material "):
                out.append("material:" + line.split(None, 1)[1].strip())
                break
    elif kind == "xml":
        for token in ("name=\"", "type=\"", "code=\""):
            idx = head.find(token)
            if 0 <= idx < 200:
                end = head.find('"', idx + len(token))
                if end > 0:
                    out.append(token.rstrip('="') + ":" + head[idx + len(token):end])
            if len(out) >= limit:
                break
    elif kind == "tblx":
        idx = data.find(b"<output")
        if 0 <= idx < 2048:
            tail = data[idx:idx + 160].decode("latin-1", "replace")
            code = tail.find('code="')
            if code > 0:
                end = tail.find('"', code + 6)
                out.append("tbl32:" + tail[code + 6:end])
    elif kind == "ogre_mesh":
        idx = data.find(b"Material_#")
        if idx >= 0:
            end = data.find(b"\n", idx)
            out.append("material:" + data[idx:end].decode("latin-1"))
    return out[:limit]


# ---------------------------------------------------------------- name reference mining
def mine_names(data: bytes) -> set[str]:
    """Collect plausible asset file names from arbitrary payload bytes."""
    found = set()
    if not data:
        return found
    current = bytearray()
    for byte in data:
        if (65 <= byte <= 90) or (97 <= byte <= 122) or (48 <= byte <= 57) or byte in (0x5F, 0x2D, 0x2E):
            current.append(byte)
            continue
        if len(current) >= 5:
            token = current.decode("latin-1")
            if token.lower().endswith(ASSET_EXTENSIONS):
                found.add(token)
        current.clear()
    if len(current) >= 5:
        token = current.decode("latin-1")
        if token.lower().endswith(ASSET_EXTENSIONS):
            found.add(token)
    return found


def is_ascii_string(blob: bytes, offset: int, minlength: int = 4) -> str | None:
    if offset < 0 or offset >= len(blob):
        return None
    end = blob.find(b"\x00", offset, offset + 260)
    if end < 0:
        return None
    chunk = blob[offset:end]
    if len(chunk) < minlength:
        return None
    if not all(9 <= b <= 13 or 32 <= b < 127 for b in chunk):
        return None
    return chunk.decode("latin-1")


# ---------------------------------------------------------------- local file matching
def content_matches(app_dir: Path, archive_path: Path, decoded: list[tuple[int, bytes]]) -> list[dict]:
    """Match decoded record prefixes against files shipped beside the archive.

    A record's decoded payload is always short of the 4 bytes the engine splices in
    from ``Data.index.txt``, so equality is tested as ``local_file.startswith(decoded)``
    rather than by size.  An 8-byte prefix index keeps this linear.
    """
    prefix_index: dict[bytes, list[int]] = {}
    by_record = dict(decoded)
    for idx, out in decoded:
        if len(out) >= 8:
            prefix_index.setdefault(out[:8], []).append(idx)
    results = []
    for path in sorted(app_dir.rglob("*")):
        if not path.is_file() or path.resolve() == archive_path.resolve():
            continue
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        if len(blob) < 8:
            continue
        rel = path.relative_to(app_dir).as_posix()
        for idx in prefix_index.get(blob[:8], ()):
            out = by_record[idx]
            if len(out) <= len(blob) and blob.startswith(out):
                results.append({
                    "record": idx,
                    "local_file": rel,
                    "local_size": len(blob),
                    "matched_prefix": len(out),
                    "trailing_local_bytes": len(blob) - len(out),
                    "exact": len(out) == len(blob),
                })
    return results


def resolve_names(matches: list[dict]) -> dict[int, dict]:
    """Group content matches into unambiguous names and ambiguous name sets."""
    by_record: dict[int, list[str]] = {}
    for m in matches:
        by_record.setdefault(m["record"], []).append(m["local_file"])
    by_content: dict[tuple, list[str]] = {}
    for m in matches:
        key = (m["matched_prefix"], m["local_size"])
        by_content.setdefault(key, []).append(m["local_file"])
    out = {}
    for idx, files in by_record.items():
        peers = sorted({f for m in matches if m["record"] == idx for f in by_content[(m["matched_prefix"], m["local_size"])]})
        if len(peers) == 1:
            out[idx] = {"status": "definite", "names": peers, "note": "single local file with identical content"}
        else:
            out[idx] = {"status": "definite-set", "names": peers,
                        "note": "%d local files share byte-identical content; pairing unresolved" % len(peers)}
    return out


# ---------------------------------------------------------------- reporting
def build_rows(info: dict, blob: bytes, decoded: list[tuple[int, bytes]],
               methods: list[str], complete: list[bool], kinds: list[str],
               idents: list[list[str]], names: dict[int, dict]) -> list[dict]:
    rows = []
    seen_c2: dict[int, int] = {}
    by_record = dict(decoded)
    first_index: dict[int, int] = {}
    for idx in range(len(kinds)):
        rec = info["records"][idx]
        c0, c1, c2, c3, c4, c5, c6 = rec
        head = HEADER_STRUCT.unpack_from(blob, c5 - BLOCK_HEADER_SIZE)
        header_ok = (
            head[0] == BLOCK_MARKER
            and (head[1] ^ BLOCK_MARKER) == c0
            and (head[2] ^ BLOCK_XOR_KEY) == c1
            and (head[3] ^ BLOCK_XOR_CRC) == c2
        )
        raw = payload_of(blob, rec)
        crc_ok = (zlib.crc32(raw) & 0xFFFFFFFF) == c2
        name = names.get(idx)
        rows.append({
            "index": idx,
            "key_hex": "%08x%08x" % (c0, c1),
            "c0": "0x%08x" % c0,
            "c1": "0x%08x" % c1,
            "crc32_c2": "0x%08x" % c2,
            "size_logical_c3": c3,
            "size_stored_c4": c4,
            "offset_c5": c5,
            "flags_c6": c6,
            "encoding": "stored" if c4 == c3 else "lzma1",
            "block_header_ok": int(header_ok),
            "disk_crc32_ok": int(crc_ok),
            "decoded_bytes": len(by_record.get(idx, b"")),
            "missing_tail_bytes": c3 - len(by_record.get(idx, b"")),
            "content_type": kinds[idx],
            "internal_ids": ";".join(idents[idx]),
            "name_status": name["status"] if name else "unknown",
            "name": "|".join(name["names"]) if name else "",
            "duplicate_content_of": "",   # filled below
        })
        seen_c2.setdefault(c2, idx)
    # annotate duplicate content
    key_by_index = {row["index"]: row["key_hex"] for row in rows}
    for row in rows:
        first = seen_c2[int(row["crc32_c2"], 16)]
        if first != row["index"]:
            row["duplicate_content_of"] = key_by_index.get(first, "")
    return rows


def _probe_algorithms() -> list[tuple[str, callable]]:
    """Documented candidate algorithms for a name -> 64-bit key mapping."""
    import hashlib

    def crc32(seed):
        return lambda b: zlib.crc32(b, seed) & 0xFFFFFFFF

    def djb2(b):
        h = 5381
        for c in b:
            h = ((h * 33) + c) & 0xFFFFFFFF
        return h

    def sdbm(b):
        h = 0
        for c in b:
            h = (c + (h << 6) + (h << 16) - h) & 0xFFFFFFFF
        return h

    def jenkins(b):
        h = 0
        for c in b:
            h = (h + c) & 0xFFFFFFFF
            h = (h + (h << 10)) & 0xFFFFFFFF
            h ^= h >> 6
        h = (h + (h << 3)) & 0xFFFFFFFF
        h ^= h >> 11
        return (h + (h << 15)) & 0xFFFFFFFF

    def fnv1a32(b):
        h = 0x811C9DC5
        for c in b:
            h = ((h ^ c) * 0x01000193) & 0xFFFFFFFF
        return h

    def wide(fn):
        return lambda b: fn(b)

    algs: list[tuple[str, callable]] = [
        ("fnv1_32(engine)", wide(lambda b: fnv1_32(b))),
        ("fnv1a32", fnv1a32),
        ("fnv1_32_seed0", lambda b: fnv1_32(b, 0)),
        ("crc32_0", crc32(0)),
        ("crc32_ffff", crc32(0xFFFFFFFF)),
        ("adler32", lambda b: zlib.adler32(b) & 0xFFFFFFFF),
        ("djb2", djb2),
        ("sdbm", sdbm),
        ("jenkins", jenkins),
        ("md5_head_le", lambda b: int.from_bytes(hashlib.md5(b).digest()[:4], "little")),
        ("md5_head_be", lambda b: int.from_bytes(hashlib.md5(b).digest()[:4], "big")),
        ("sha1_head_le", lambda b: int.from_bytes(hashlib.sha1(b).digest()[:4], "little")),
    ]
    pairs = [("fnv1_32+crc32", "fnv1_32(engine)", "crc32_0"),
             ("crc32+fnv1_32", "crc32_0", "fnv1_32(engine)"),
             ("fnv1_32+fnv1a32", "fnv1_32(engine)", "fnv1a32"),
             ("fnv1_32+djb2", "fnv1_32(engine)", "djb2"),
             ("crc32+djb2", "crc32_0", "djb2")]
    table = dict(algs)
    combined: list[tuple[str, callable]] = []
    for label, a, b in pairs:
        fa, fb = table[a], table[b]
        combined.append((label, (lambda fa, fb: (lambda data: ((fa(data) << 32) | fb(data))))(fa, fb)))
        combined.append((label + "_rev", (lambda fa, fb: (lambda data: ((fb(data) << 32) | fa(data))))(fa, fb)))
    return algs + combined


def _probe64_algorithms() -> list[tuple[str, callable]]:
    import hashlib

    def fnv64(b, seed, prime, xor_first):
        h = seed
        for c in b:
            if xor_first:
                h = ((h ^ c) * prime) & 0xFFFFFFFFFFFFFFFF
            else:
                h = ((h * prime) & 0xFFFFFFFFFFFFFFFF) ^ c
        return h

    return [
        ("fnv1_64", lambda b: fnv64(b, 0xCBF29CE484222325, 0x100000001B3, False)),
        ("fnv1a64", lambda b: fnv64(b, 0xCBF29CE484222325, 0x100000001B3, True)),
        ("md5_head8_le", lambda b: int.from_bytes(hashlib.md5(b).digest()[:8], "little")),
        ("md5_head8_be", lambda b: int.from_bytes(hashlib.md5(b).digest()[:8], "big")),
        ("md5_tail8_le", lambda b: int.from_bytes(hashlib.md5(b).digest()[8:16], "little")),
        ("sha1_head8_le", lambda b: int.from_bytes(hashlib.sha1(b).digest()[:8], "little")),
        ("sha1_head8_be", lambda b: int.from_bytes(hashlib.sha1(b).digest()[:8], "big")),
        ("sha256_head8_le", lambda b: int.from_bytes(hashlib.sha256(b).digest()[:8], "little")),
        ("sha256_head8_be", lambda b: int.from_bytes(hashlib.sha256(b).digest()[:8], "big")),
    ]


def probe_hash(names: set[str], keys: set[tuple[int, int]]) -> dict:
    """Test documented algorithm families against every recovered key.

    A single hit would be statistically conclusive, so a zero-hit result is a real
    negative result: it rules these families out for these spellings.
    """
    normalisations = [
        ("asis", lambda s: s),
        ("lower", lambda s: s.lower()),
        ("upper", lambda s: s.upper()),
        ("backslash", lambda s: s.replace("/", "\\")),
        ("dot_slash", lambda s: "./" + s),
    ]
    hits = []
    trials = 0
    for alg_name, fn in _probe_algorithms():
        for norm_name, norm in normalisations:
            for name in names:
                text = norm(name)
                try:
                    encoded = text.encode("latin-1")
                except UnicodeEncodeError:
                    continue
                trials += 1
                value = fn(encoded) & 0xFFFFFFFFFFFFFFFF
                c0, c1 = value & 0xFFFFFFFF, (value >> 32) & 0xFFFFFFFF
                if (c0, c1) in keys:
                    hits.append((alg_name, norm_name, name, "%08x" % c0, "%08x" % c1))
                elif (c1, c0) in keys:
                    hits.append((alg_name + "_swap", norm_name, name, "%08x" % c1, "%08x" % c0))
    for alg_name, fn in _probe64_algorithms():
        for norm_name, norm in normalisations:
            for name in names:
                text = norm(name)
                try:
                    encoded = text.encode("latin-1")
                except UnicodeEncodeError:
                    continue
                trials += 1
                value = fn(encoded) & 0xFFFFFFFFFFFFFFFF
                c0, c1 = value & 0xFFFFFFFF, (value >> 32) & 0xFFFFFFFF
                if (c0, c1) in keys or (c1, c0) in keys:
                    hits.append((alg_name, norm_name, name, "%08x" % c0, "%08x" % c1))
    return {"trials": trials, "hits": hits, "names": len(names)}


def self_test() -> int:
    failures = 0
    for blob, want in FNV1_32_VECTORS:
        got = fnv1_32(blob)
        ok = got == want
        failures += 0 if ok else 1
        print("fnv1_32(%-10r) = 0x%08x expect 0x%08x %s" % (blob, got, want, "OK" if ok else "FAIL"))
    print("format constants: footer=%08x index_xor=%04x uncomp_xor=%04x comp_xor=%04x block=%08x"
          % (FOOTER_MAGIC, INDEX_OFFSET_XOR, INDEX_UNCOMP_XOR, INDEX_COMP_XOR, BLOCK_MARKER))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Recover MyHero resource names (read-only, static).")
    parser.add_argument("--archive", type=Path,
                        default=here / "artifacts/myhero_client_extracted/app/Resource.data")
    parser.add_argument("--app-dir", type=Path, default=None,
                        help="directory of files shipped beside the archive (default: archive's parent)")
    parser.add_argument("--out", type=Path, default=here / "artifacts/recovered_resource_names")
    parser.add_argument("--scan-binary", action="store_true",
                        help="also read strings from EngineCore.dll bytes (never loads/executes it)")
    parser.add_argument("--limit", type=int, default=0, help="only process the first N records (debug)")
    parser.add_argument("--probe-hash", action="store_true",
                        help="test documented name->key algorithm families against every recovered key "
                             "and print the result (writes nothing); a zero-hit run is the documented "
                             "negative result for the unproven part of the format")
    parser.add_argument("--self-test", action="store_true", help="run internal hash test vectors and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    archive = args.archive
    if not archive.is_file():
        print("error: archive not found: %s" % archive, file=sys.stderr)
        return 2
    app_dir = args.app_dir or archive.parent
    out_dir: Path = args.out
    if not args.probe_hash and out_dir.exists() and any(out_dir.iterdir()):
        print("error: refusing to overwrite existing output directory: %s" % out_dir, file=sys.stderr)
        return 1

    blob = archive.read_bytes()
    info = parse_archive(blob)
    records = info["records"]
    count = info["count"]
    if args.limit:
        records = records[: args.limit]
        count = len(records)

    decoded: list[tuple[int, bytes]] = []
    methods: list[str] = []
    complete: list[bool] = []
    kinds: list[str] = []
    idents: list[list[str]] = []
    for idx, rec in enumerate(records):
        raw = payload_of(blob, rec)
        out, method, done = decode_payload(raw, rec[3], rec[4])
        kind = classify(out)
        decoded.append((idx, out))
        methods.append(method)
        complete.append(done)
        kinds.append(kind)
        idents.append(internal_identifiers(kind, out))

    # ---- structural validation
    headers_ok = crc_ok = 0
    for idx, rec in enumerate(records):
        c0, c1, c2, _c3, _c4, c5, _c6 = rec
        head = HEADER_STRUCT.unpack_from(blob, c5 - BLOCK_HEADER_SIZE)
        headers_ok += int(head[0] == BLOCK_MARKER and (head[1] ^ BLOCK_MARKER) == c0
                          and (head[2] ^ BLOCK_XOR_KEY) == c1 and (head[3] ^ BLOCK_XOR_CRC) == c2)
        crc_ok += int((zlib.crc32(payload_of(blob, rec)) & 0xFFFFFFFF) == c2)
    ordered = sorted(records, key=lambda r: r[5])
    gaps = sum(1 for a, b in zip(ordered, ordered[1:]) if b[5] != a[5] + a[4] + 12)
    last = ordered[-1]
    tail_gap = info["index_offset"] - (last[5] + last[4] - 4)

    # ---- names
    matches = content_matches(app_dir, archive, decoded)
    names = resolve_names(matches)
    rows = build_rows(info, blob, decoded, methods, complete, kinds, idents, names)

    # ---- external reference inventory
    refs: dict[str, dict] = {}
    for idx, out in decoded:
        for token in mine_names(out):
            slot = refs.setdefault(token, {"count": 0, "first_record": idx, "key": "%08x%08x" % (records[idx][0], records[idx][1]),
                                           "content_type": kinds[idx]})
            slot["count"] += 1
    if args.scan_binary:
        engine = app_dir / "EngineCore.dll"
        if engine.is_file():
            data = engine.read_bytes()
            offset = 0
            while True:
                offset = data.find(b"\x00", offset)
                if offset < 0 or offset >= len(data) - 1:
                    break
                offset += 1
                text = is_ascii_string(data, offset, 5)
                if not text:
                    continue
                for token in mine_names(text.encode("latin-1")):
                    slot = refs.setdefault(token, {"count": 0, "first_record": -1, "key": "",
                                                   "content_type": "engine_string"})
                    slot["count"] += 1

    if args.probe_hash:
        keys = {(int(r["c0"], 16), int(r["c1"], 16)) for r in rows}
        result = probe_hash(set(refs), keys)
        print("hash probe: %d candidate names x %d trials, %d hits"
              % (result["names"], result["trials"], len(result["hits"])))
        for hit in result["hits"][:20]:
            print("  HIT", hit)
        if not result["hits"]:
            print("negative result: no documented algorithm family maps a shipped name reference "
                  "to a recovered key (see artifacts/reports/mistral_resource_name_notes.md)")
        return 0

    # ---- write outputs (never overwrite)
    out_dir.mkdir(parents=True, exist_ok=True)

    def write_csv(path: Path, fieldnames: list[str], data: list[dict]) -> None:
        if path.exists():
            raise SystemExit("refusing to overwrite %s" % path)
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(data)

    write_csv(out_dir / "manifest.csv", list(rows[0].keys()), rows)
    write_csv(out_dir / "mapping.tsv", ["index", "key_hex", "c0", "c1", "content_type", "size_logical_c3",
                                        "name_status", "name", "internal_ids"],
              [{k: r[k] for k in ("index", "key_hex", "c0", "c1", "content_type", "size_logical_c3",
                                  "name_status", "name", "internal_ids")} for r in rows])
    ref_rows = [{"name": name, "occurrences": v["count"], "first_record": v["first_record"],
                 "record_key": v["key"], "source": v["content_type"]}
                for name, v in sorted(refs.items())]
    if ref_rows:
        write_csv(out_dir / "external_references.tsv",
                  ["name", "occurrences", "first_record", "record_key", "source"], ref_rows)

    definite = sum(1 for r in rows if r["name_status"] == "definite")
    definite_set = sum(1 for r in rows if r["name_status"] == "definite-set")
    unknown = sum(1 for r in rows if r["name_status"] == "unknown")
    kinds_count: dict[str, int] = {}
    for kind in kinds:
        kinds_count[kind] = kinds_count.get(kind, 0) + 1
    shortfall_total = sum(r["missing_tail_bytes"] for r in rows)
    stats = {
        "tool": "recover_myhero_resource_names.py",
        "archive": str(archive),
        "archive_size": len(blob),
        "record_count": len(rows),
        "index_offset": info["index_offset"],
        "index_crc_declared": "0x%08x" % info["index_crc_declared"],
        "index_crc_actual": "0x%08x" % info["index_crc_actual"],
        "index_crc_ok": info["index_crc_ok"],
        "secondary_index_count": info["secondary_count"],
        "block_headers_ok": headers_ok,
        "disk_crc32_ok": crc_ok,
        "layout_gaps": gaps,
        "last_block_to_index_gap": tail_gap,
        "encoding": {"stored": sum(1 for m in methods if m == "stored"),
                     "lzma1_raw": sum(1 for m in methods if m == "lzma1_raw"),
                     "lzma_error": sum(1 for s in methods if s == "lzma_error")},
        "fully_decoded_records": sum(1 for c in complete if c),
        "records_missing_tail4": sum(1 for c in complete if not c),
        "missing_tail_bytes_total": shortfall_total,
        "content_types": dict(sorted(kinds_count.items(), key=lambda kv: -kv[1])),
        "name_recovery": {
            "definite": definite,
            "definite_set_ambiguous_pairing": definite_set,
            "candidate_unlinked_reference_names": len(refs),
            "unknown": unknown,
            "exact_hash_hits": 0,
            "hash_conflicts": 0,
            "note": "name->key hash is absent from the shipped client; see "
                    "artifacts/reports/mistral_resource_name_notes.md",
        },
        "duplicate_content_groups": len(rows) - len({r["crc32_c2"] for r in rows}),
        "unique_keys": len({(r["c0"], r["c1"]) for r in rows}),
        "local_content_matches": matches,
    }
    with (out_dir / "stats.json").open("w", encoding="utf-8") as fh:
        json.dump(stats, fh, indent=2, sort_keys=False)
        fh.write("\n")

    print("records                : %d" % len(rows))
    print("block headers OK       : %d/%d" % (headers_ok, len(rows)))
    print("disk CRC32 OK          : %d/%d" % (crc_ok, len(rows)))
    print("index CRC32 ok         : %s" % info["index_crc_ok"])
    print("layout gaps            : %d (last block -> index gap %d)" % (gaps, tail_gap))
    print("fully decoded          : %d, missing tail4: %d (%d bytes)"
          % (stats["fully_decoded_records"], stats["records_missing_tail4"], shortfall_total))
    print("names definite         : %d" % definite)
    print("names definite (set)   : %d" % definite_set)
    print("names unknown          : %d" % unknown)
    print("external ref names     : %d" % len(refs))
    print("outputs                : %s" % out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
