#!/usr/bin/env python3
"""Read-only forensic probe for renwuxuanze.osm 3D scene asset chain and D3D9 render failure."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.build_myhero_data_index import parse_data_index
from tools.extract_myhero_resources import (
    IndexRecord,
    decompress_lzma1_raw_prefix,
    detect_content_type,
    parse_archive_index,
    parse_lzma1_props,
)
from tools.preview_myhero_square_scene import mesh as parse_ogre_mesh


CHARACTER_MESHES = [
    "M_newbit_body_1.mesh",
    "M_newbit_boots_1.mesh",
    "M_newbit_glove_1.mesh",
    "M_newbit_head_1.mesh",
    "F_newbit_body_1.mesh",
    "F_newbit_boots_1.mesh",
    "F_newbit_glove_1.mesh",
    "F_newbit_head_1.mesh",
]


def dual_crc(name: str) -> tuple[int, int]:
    raw = name.encode("utf-8")
    return zlib.crc32(raw.lower()) & 0xFFFFFFFF, zlib.crc32(raw.upper()) & 0xFFFFFFFF


def key_str(k: tuple[int, int]) -> str:
    return f"{k[0]:08x}:{k[1]:08x}"


class PairedArchive:
    """Reader for a Resource.data + Data.index.txt pair."""

    def __init__(self, res_path: Path, idx_path: Path) -> None:
        self.res_path = res_path
        self.idx_path = idx_path
        self.pidx = parse_data_index(idx_path.read_bytes())
        self.fh = res_path.open("rb")
        self.info, self.records, _ = parse_archive_index(self.fh, res_path)
        self.entries = self.pidx.document.entries
        assert len(self.records) == len(self.entries)
        self.by_key: dict[tuple[int, int], tuple[IndexRecord, Any]] = {
            (r.c0_key_hi, r.c1_key_lo): (r, e) for r, e in zip(self.records, self.entries)
        }
        self._cache: dict[int, bytes] = {}

    def close(self) -> None:
        self.fh.close()

    def read_record(self, rec: IndexRecord, entry: Any) -> bytes:
        if rec.record_id in self._cache:
            return self._cache[rec.record_id]
        self.fh.seek(rec.c5_payload_offset)
        disk = self.fh.read(rec.c4_logical_stored_size - 4)
        stream = disk + struct.pack("<I", entry.tail4)
        if rec.is_compressed:
            filt = parse_lzma1_props(stream[:5])
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filt])
            data = dec.decompress(stream[5:], max_length=rec.c3_uncompressed_size)
        else:
            data = stream
        self._cache[rec.record_id] = data
        return data

    def read_by_name(self, name: str) -> tuple[IndexRecord, Any, bytes] | None:
        k = dual_crc(name)
        hit = self.by_key.get(k)
        if hit is None:
            return None
        r, e = hit
        return r, e, self.read_record(r, e)


class RawArchive:
    """Reader for an original Resource.data without Data.index.txt (prefix-only)."""

    def __init__(self, res_path: Path) -> None:
        self.res_path = res_path
        self.fh = res_path.open("rb")
        self.info, self.records, _ = parse_archive_index(self.fh, res_path)
        self.by_key: dict[tuple[int, int], IndexRecord] = {
            (r.c0_key_hi, r.c1_key_lo): r for r in self.records
        }

    def close(self) -> None:
        self.fh.close()

    def inspect_key(self, k: tuple[int, int]) -> dict[str, Any] | None:
        rec = self.by_key.get(k)
        if rec is None:
            return None
        self.fh.seek(rec.c5_payload_offset)
        disk = self.fh.read(rec.c4_logical_stored_size - 4)
        if rec.is_compressed:
            prefix = decompress_lzma1_raw_prefix(disk, rec.c3_uncompressed_size)
        else:
            prefix = disk
        return {
            "record_id": rec.record_id,
            "key": key_str(k),
            "c3": rec.c3_uncompressed_size,
            "c4": rec.c4_logical_stored_size,
            "is_compressed": rec.is_compressed,
            "prefix_len": len(prefix),
            "shortfall": rec.c3_uncompressed_size - len(prefix),
            "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
            "prefix_bytes": prefix,
        }


def parse_all_materials(archive: PairedArchive) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    materials: dict[str, dict[str, Any]] = {}
    mat_files: list[dict[str, Any]] = []
    for r, e in zip(archive.records, archive.entries):
        data = archive.read_record(r, e)
        if b"material " in data[:1024] and b"{" in data[:2048]:
            dtype, _ = detect_content_type(data)
            if dtype not in ("ogre_material", "text"):
                continue
            found_names = []
            for m in re.finditer(rb"(?m)^\s*material\s+(\S+)(?:\s*:\s*(\S+))?\s*\{", data):
                start = m.end()
                level = 1
                pos = start
                while pos < len(data) and level:
                    if data[pos] == 123:
                        level += 1
                    elif data[pos] == 125:
                        level -= 1
                    pos += 1
                body = data[start:pos]
                mname = m.group(1).decode("utf-8", "replace")
                parent = m.group(2).decode("utf-8", "replace") if m.group(2) else None
                tex_entries = []
                for tm in re.finditer(
                    rb'(?m)^\s*(texture|cubic_texture|anim_texture)\s+([^\r\n{}]+)',
                    body,
                ):
                    kind = tm.group(1).decode("utf-8", "replace")
                    rest = tm.group(2).decode("utf-8", "replace").strip()
                    tex_entries.append({"directive": kind, "raw": rest})
                materials[mname] = {
                    "record_id": r.record_id,
                    "key": key_str((r.c0_key_hi, r.c1_key_lo)),
                    "parent": parent,
                    "tex_entries": tex_entries,
                    "unclosed_braces": level,
                    "body_text": body.decode("utf-8", "replace"),
                }
                found_names.append(mname)
            if found_names:
                mat_files.append(
                    {
                        "record_id": r.record_id,
                        "key": key_str((r.c0_key_hi, r.c1_key_lo)),
                        "size": len(data),
                        "material_count": len(found_names),
                        "tail_repr": repr(data[-64:]),
                    }
                )
    return materials, mat_files


def inspect_dds(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "dds", "file_size": len(data), "anomalies": []}
    if len(data) < 128 or data[:4] != b"DDS ":
        out["anomalies"].append("truncated_or_bad_magic")
        return out
    (
        dwSize,
        dwFlags,
        dwHeight,
        dwWidth,
        dwPitchOrLinearSize,
        dwDepth,
        dwMipMapCount,
    ) = struct.unpack_from("<7I", data, 4)
    (
        pfSize,
        pfFlags,
        fourcc_raw,
        rgbBitCount,
        rMask,
        gMask,
        bMask,
        aMask,
    ) = struct.unpack_from("<2I4s5I", data, 76)
    caps1, caps2, caps3, caps4 = struct.unpack_from("<4I", data, 108)
    fourcc = fourcc_raw.decode("ascii", "replace")

    out.update(
        {
            "header_size": dwSize,
            "flags": f"0x{dwFlags:08x}",
            "width": dwWidth,
            "height": dwHeight,
            "pitch_or_linear_size": dwPitchOrLinearSize,
            "depth": dwDepth,
            "mipmap_count_field": dwMipMapCount,
            "pf_size": pfSize,
            "pf_flags": f"0x{pfFlags:08x}",
            "fourcc": fourcc,
            "rgb_bit_count": rgbBitCount,
            "masks_rgba": [f"0x{rMask:08x}", f"0x{gMask:08x}", f"0x{bMask:08x}", f"0x{aMask:08x}"],
            "caps1": f"0x{caps1:08x}",
            "caps2": f"0x{caps2:08x}",
        }
    )

    DDSD_MIPMAPCOUNT = 0x20000
    DDSD_DEPTH = 0x800000
    DDSD_PITCH = 0x8
    DDSD_LINEARSIZE = 0x80000
    DDPF_FOURCC = 0x4
    DDPF_RGB = 0x40
    DDPF_LUMINANCE = 0x20000
    DDSCAPS2_CUBEMAP = 0x200
    DDSCAPS2_VOLUME = 0x200000

    has_mips_flag = bool(dwFlags & DDSD_MIPMAPCOUNT)
    num_mips = dwMipMapCount if (has_mips_flag and dwMipMapCount > 0) else 1
    if not has_mips_flag and dwMipMapCount > 1:
        out["anomalies"].append(f"mipmap_count={dwMipMapCount}_without_DDSD_MIPMAPCOUNT")
    if has_mips_flag and dwMipMapCount == 0:
        out["anomalies"].append("DDSD_MIPMAPCOUNT_set_but_count_is_0")

    is_cube = bool(caps2 & DDSCAPS2_CUBEMAP)
    is_vol = bool((caps2 & DDSCAPS2_VOLUME) or (dwFlags & DDSD_DEPTH))
    faces = 6 if is_cube else 1
    depth = max(1, dwDepth) if is_vol else 1

    # Check power-of-two / block alignment
    if dwWidth == 0 or dwHeight == 0:
        out["anomalies"].append("zero_dimension")
    if (dwWidth & (dwWidth - 1)) != 0 or (dwHeight & (dwHeight - 1)) != 0:
        out["anomalies"].append(f"non_power_of_two_{dwWidth}x{dwHeight}")

    is_fourcc = bool(pfFlags & DDPF_FOURCC)
    block_size = None
    bpp_bytes = None
    if is_fourcc:
        if fourcc == "DXT1":
            block_size = 8
        elif fourcc in ("DXT2", "DXT3", "DXT4", "DXT5"):
            block_size = 16
        else:
            out["anomalies"].append(f"unusual_fourcc_{fourcc!r}")
        if (dwWidth % 4) != 0 or (dwHeight % 4) != 0:
            out["anomalies"].append(f"dxt_non_multiple_of_4_{dwWidth}x{dwHeight}")
    elif pfFlags & (DDPF_RGB | DDPF_LUMINANCE):
        if rgbBitCount in (8, 16, 24, 32):
            bpp_bytes = rgbBitCount // 8
        else:
            out["anomalies"].append(f"unusual_bpp_{rgbBitCount}")
    else:
        out["anomalies"].append(f"unknown_pf_flags_0x{pfFlags:x}")

    def level_size(w: int, h: int, d: int) -> int | None:
        if block_size is not None:
            return max(1, (w + 3) // 4) * max(1, (h + 3) // 4) * block_size * d
        if bpp_bytes is not None:
            return w * h * bpp_bytes * d
        return None

    mip0_size = level_size(dwWidth, dwHeight, depth)
    expected_total = 0
    if mip0_size is not None:
        for _ in range(faces):
            w, h, d = dwWidth, dwHeight, depth
            for _m in range(num_mips):
                expected_total += level_size(w, h, d) or 0
                w = max(1, w // 2)
                h = max(1, h // 2)
                d = max(1, d // 2)
    out["computed_num_mips"] = num_mips
    out["computed_faces"] = faces
    out["mip0_expected_bytes"] = mip0_size
    out["expected_pixel_bytes"] = expected_total
    out["actual_pixel_bytes"] = len(data) - 128
    out["pixel_size_delta"] = (len(data) - 128) - expected_total

    if expected_total and (len(data) - 128) != expected_total:
        out["anomalies"].append(
            f"pixel_bytes_mismatch_actual={len(data)-128}_expected={expected_total}"
        )
    if is_fourcc and (dwFlags & DDSD_LINEARSIZE) and mip0_size is not None:
        if dwPitchOrLinearSize != mip0_size:
            out["anomalies"].append(
                f"linear_size_mismatch_hdr={dwPitchOrLinearSize}_mip0={mip0_size}"
            )
    if (not is_fourcc) and (dwFlags & DDSD_PITCH) and bpp_bytes is not None:
        expected_pitch = dwWidth * bpp_bytes
        if dwPitchOrLinearSize != expected_pitch:
            out["anomalies"].append(
                f"pitch_mismatch_hdr={dwPitchOrLinearSize}_expected={expected_pitch}"
            )

    # Check max mip chain count
    max_mips_possible = 1 + max(dwWidth, dwHeight).bit_length() - 1 if max(dwWidth, dwHeight) > 0 else 1
    if num_mips > max_mips_possible:
        out["anomalies"].append(f"mipmap_count_exceeds_max_{num_mips}>{max_mips_possible}")

    # Test Pillow decode
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        out["pillow_ok"] = True
        out["pillow_mode"] = im.mode
        out["pillow_size"] = list(im.size)
    except Exception as ex:
        out["pillow_ok"] = False
        out["pillow_error"] = f"{type(ex).__name__}: {ex}"
        out["anomalies"].append(f"pillow_failed:{type(ex).__name__}")
    return out


def inspect_tga(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "tga", "file_size": len(data), "anomalies": []}
    if len(data) < 18:
        out["anomalies"].append("truncated_header")
        return out
    id_len, cmap_type, img_type = data[0], data[1], data[2]
    cmap_first, cmap_len, cmap_depth = struct.unpack_from("<HHB", data, 3)
    x_orig, y_orig, w, h, bpp, desc = struct.unpack_from("<HHHHBB", data, 8)
    out.update(
        {
            "id_len": id_len,
            "cmap_type": cmap_type,
            "img_type": img_type,
            "width": w,
            "height": h,
            "bpp": bpp,
            "descriptor": f"0x{desc:02x}",
        }
    )
    pixel_off = 18 + id_len + (cmap_len * ((cmap_depth + 7) // 8) if cmap_type else 0)
    bpp_bytes = (bpp + 7) // 8
    total_pixels = w * h
    if img_type in (2, 3):
        expected = total_pixels * bpp_bytes
        actual = len(data) - pixel_off
        out["expected_pixel_bytes"] = expected
        out["actual_pixel_bytes"] = actual
        if actual < expected:
            out["anomalies"].append(f"truncated_raw_tga_actual={actual}<expected={expected}")
    elif img_type in (10, 11):
        # Walk RLE packets
        pos = pixel_off
        px = 0
        rle_trunc = False
        while px < total_pixels and pos < len(data):
            hdr = data[pos]
            pos += 1
            count = (hdr & 0x7F) + 1
            if hdr & 0x80:
                if pos + bpp_bytes > len(data):
                    rle_trunc = True
                    break
                pos += bpp_bytes
            else:
                need = count * bpp_bytes
                if pos + need > len(data):
                    rle_trunc = True
                    break
                pos += need
            px += count
        out["rle_pixels_decoded"] = px
        out["rle_total_pixels"] = total_pixels
        out["rle_end_offset"] = pos
        out["rle_trailing_bytes"] = len(data) - pos
        if rle_trunc or px != total_pixels:
            out["anomalies"].append(f"rle_mismatch_px={px}/{total_pixels}_trunc={rle_trunc}")
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        out["pillow_ok"] = True
        out["pillow_mode"] = im.mode
        out["pillow_size"] = list(im.size)
    except Exception as ex:
        out["pillow_ok"] = False
        out["pillow_error"] = f"{type(ex).__name__}: {ex}"
        out["anomalies"].append(f"pillow_failed:{type(ex).__name__}")
    return out


def inspect_texture_bytes(name: str, data: bytes) -> dict[str, Any]:
    if data[:4] == b"DDS ":
        return inspect_dds(data)
    if name.lower().endswith(".tga") or detect_content_type(data)[0] == "tga":
        return inspect_tga(data)
    out: dict[str, Any] = {
        "format": detect_content_type(data)[0],
        "file_size": len(data),
        "magic_hex": data[:16].hex(),
        "anomalies": [],
    }
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        out["pillow_ok"] = True
        out["pillow_mode"] = im.mode
        out["pillow_size"] = list(im.size)
    except Exception as ex:
        out["pillow_ok"] = False
        out["pillow_error"] = f"{type(ex).__name__}: {ex}"
        out["anomalies"].append(f"pillow_failed:{type(ex).__name__}")
    return out


def inspect_mesh_bytes(name: str, data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": name,
        "size": len(data),
        "magic_hex": data[:16].hex(),
        "submeshes": [],
        "skeleton": None,
        "anomalies": [],
    }
    if data[:2] != b"\x00\x10":
        out["anomalies"].append("not_ogre_mesh")
        return out
    try:
        ver_end = data.index(b"\n", 2)
        out["serializer_version"] = data[2:ver_end].decode("ascii", "replace")
    except ValueError:
        out["anomalies"].append("no_version_newline")
        return out
    # Walk top-level chunks to check truncation and skeleton link
    pos = ver_end + 1
    while pos + 6 <= len(data):
        tag, sz = struct.unpack_from("<HI", data, pos)
        if sz < 6:
            out["anomalies"].append(f"bad_chunk_size_{sz}_at_{pos}")
            break
        if pos + sz > len(data):
            out["anomalies"].append(f"truncated_chunk_0x{tag:04x}_end={pos+sz}>len={len(data)}")
        if tag == 0x3000:
            # Scan inside M_MESH (skip 1 byte skeletallyAnimated)
            mpos = pos + 7
            mend = min(pos + sz, len(data))
            while mpos + 6 <= mend:
                mtag, msz = struct.unpack_from("<HI", data, mpos)
                if msz < 6:
                    out["anomalies"].append(f"bad_subchunk_0x{mtag:04x}_sz={msz}_at_{mpos}")
                    break
                if mpos + msz > len(data):
                    out["anomalies"].append(
                        f"truncated_subchunk_0x{mtag:04x}_end={mpos+msz}>len={len(data)}"
                    )
                if mtag == 0x6000:  # M_MESH_SKELETON_LINK
                    nl = data.find(b"\n", mpos + 6, min(mpos + msz, len(data)))
                    if nl >= 0:
                        out["skeleton"] = data[mpos + 6 : nl].decode("utf-8", "replace")
                mpos += msz
        pos += sz
    try:
        subs = parse_ogre_mesh(data)
        for s in subs:
            geo = s.get("geometry") or {}
            out["submeshes"].append(
                {
                    "material": s["material"],
                    "shared": s["shared"],
                    "operation": s["operation"],
                    "index_count": int(len(s["indices"])),
                    "declared_vertices": geo.get("declared_vertices"),
                    "has_position": "position" in geo,
                    "has_uv": "uv" in geo,
                }
            )
    except Exception as ex:
        out["anomalies"].append(f"mesh_parse_error:{type(ex).__name__}:{ex}")
    return out


def compare_origins(
    name: str,
    cur_rec: IndexRecord,
    cur_data: bytes,
    sina: RawArchive,
    legacy: RawArchive,
    cand_dir: Path,
) -> dict[str, Any]:
    k = (cur_rec.c0_key_hi, cur_rec.c1_key_lo)
    res: dict[str, Any] = {
        "current": {
            "record_id": cur_rec.record_id,
            "key": key_str(k),
            "c3": cur_rec.c3_uncompressed_size,
            "c4": cur_rec.c4_logical_stored_size,
            "is_compressed": cur_rec.is_compressed,
            "decoded_len": len(cur_data),
            "sha256": hashlib.sha256(cur_data).hexdigest(),
            "trailing_zero_bytes": len(cur_data) - len(cur_data.rstrip(b"\x00")),
        }
    }
    for label, arc in (("sina_orig", sina), ("legacy_orig", legacy)):
        info = arc.inspect_key(k)
        if info is None:
            res[label] = None
        else:
            p = info.pop("prefix_bytes")
            info["prefix_matches_current_head"] = cur_data[: len(p)] == p
            info["current_tail_after_prefix_hex"] = cur_data[len(p) : len(p) + 64].hex()
            info["current_tail_all_zero"] = all(b == 0 for b in cur_data[len(p) :])
            res[label] = info
    cand_file = cand_dir / f"record_{cur_rec.record_id:04d}.json"
    res["lzma_candidate_file_exists"] = cand_file.exists()
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--baseline",
        type=Path,
        default=REPO_ROOT / "artifacts/myhero_original_baseline_v3",
    )
    ap.add_argument(
        "--sina",
        type=Path,
        default=REPO_ROOT / "artifacts/myhero_official_sina_extracted/app/Resource.data",
    )
    ap.add_argument(
        "--legacy",
        type=Path,
        default=REPO_ROOT / "artifacts/myhero_client_extracted/app/Resource.data",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
    )
    args = ap.parse_args()

    cur = PairedArchive(args.baseline / "Resource.data", args.baseline / "Data.index.txt")
    sina = RawArchive(args.sina)
    legacy = RawArchive(args.legacy)
    cand_dir = REPO_ROOT / "artifacts/myhero_lzma_candidates_v1/records"

    try:
        materials, mat_files = parse_all_materials(cur)
        osm_hit = cur.read_by_name("renwuxuanze.osm")
        if osm_hit is None:
            raise SystemExit("renwuxuanze.osm not found")
        osm_rec, osm_entry, osm_data = osm_hit
        osm_root = ET.fromstring(osm_data)

        sky_el = osm_root.find("skyTechnique")
        sky_mat = sky_el.get("material") if sky_el is not None else None

        entities_info = []
        unique_scene_meshes: list[str] = []
        seen_meshes: set[str] = set()
        for ent in list(osm_root.find("entities") or []):
            fn = ent.get("filename")
            entities_info.append(
                {
                    "name": ent.get("name"),
                    "filename": fn,
                    "hidden": ent.get("hidden"),
                }
            )
            if fn and fn not in seen_meshes:
                seen_meshes.add(fn)
                unique_scene_meshes.append(fn)

        effects = sorted({e.get("name") for e in list(osm_root.find("Effects") or []) if e.get("name")})

        # Probe scene meshes and character meshes
        mesh_reports = {}
        ordered_materials: list[str] = []
        seen_mats: set[str] = set()

        def add_mat(mname: str) -> None:
            if mname and mname not in seen_mats:
                seen_mats.add(mname)
                ordered_materials.append(mname)

        if sky_mat:
            add_mat(sky_mat)

        all_meshes = [(m, "scene_osm") for m in unique_scene_meshes] + [
            (m, "char_create") for m in CHARACTER_MESHES
        ]
        for mn, source_tag in all_meshes:
            hit = cur.read_by_name(mn)
            if hit is None:
                mesh_reports[mn] = {"source": source_tag, "found": False}
                continue
            r, e, mdata = hit
            minfo = inspect_mesh_bytes(mn, mdata)
            minfo["source"] = source_tag
            minfo["found"] = True
            minfo["origin"] = compare_origins(mn, r, mdata, sina, legacy, cand_dir)
            mesh_reports[mn] = minfo
            for sm in minfo["submeshes"]:
                add_mat(sm["material"])

        # Resolve material inheritance & textures
        mat_reports = {}
        ordered_textures: list[tuple[str, str, str]] = []  # (tex_name, material, directive)
        seen_tex_names: set[str] = set()
        mat_queue = list(ordered_materials)
        while mat_queue:
            mname = mat_queue.pop(0)
            if mname in mat_reports:
                continue
            minfo = materials.get(mname)
            if minfo is None:
                # case-insensitive fallback search
                ci = [k for k in materials if k.lower() == mname.lower()]
                mat_reports[mname] = {"found": False, "case_insensitive_matches": ci}
                continue
            mat_rec = cur.records[minfo["record_id"]]
            mat_data = cur.read_record(mat_rec, cur.entries[minfo["record_id"]])
            mat_reports[mname] = {
                "found": True,
                "record_id": minfo["record_id"],
                "key": minfo["key"],
                "parent": minfo["parent"],
                "tex_entries": minfo["tex_entries"],
                "unclosed_braces": minfo["unclosed_braces"],
                "origin": compare_origins(mname, mat_rec, mat_data, sina, legacy, cand_dir),
            }
            if minfo["parent"] and minfo["parent"] not in mat_reports:
                mat_queue.append(minfo["parent"])
            for te in minfo["tex_entries"]:
                tokens = te["raw"].split()
                if te["directive"] == "cubic_texture":
                    # cubic_texture <base> combinedUVW  OR  <f1> <f2> <f3> <f4> <f5> <f6> separateUV
                    if len(tokens) >= 7:
                        for t in tokens[:6]:
                            tn = t.strip('"')
                            if tn not in seen_tex_names:
                                seen_tex_names.add(tn)
                                ordered_textures.append((tn, mname, te["directive"]))
                    elif tokens:
                        base = tokens[0].strip('"')
                        # Ogre expands base.ext -> base_fr.ext, _bk, _lf, _rt, _up, _dn when separateUV, or base itself for combinedUVW
                        candidates = [base]
                        if "." in base:
                            stem, ext = base.rsplit(".", 1)
                            for suf in ("_fr", "_bk", "_lf", "_rt", "_up", "_dn"):
                                candidates.append(f"{stem}{suf}.{ext}")
                        for tn in candidates:
                            if cur.read_by_name(tn) is not None or tn == base:
                                if tn not in seen_tex_names:
                                    seen_tex_names.add(tn)
                                    ordered_textures.append((tn, mname, te["directive"]))
                elif te["directive"] == "anim_texture":
                    if tokens:
                        tn = tokens[0].strip('"')
                        if tn not in seen_tex_names:
                            seen_tex_names.add(tn)
                            ordered_textures.append((tn, mname, te["directive"]))
                else:
                    if tokens:
                        tn = tokens[0].strip('"')
                        if tn not in seen_tex_names:
                            seen_tex_names.add(tn)
                            ordered_textures.append((tn, mname, te["directive"]))

        tex_reports = {}
        for tn, mname, directive in ordered_textures:
            hit = cur.read_by_name(tn)
            if hit is None:
                tex_reports[tn] = {
                    "found": False,
                    "referenced_by_material": mname,
                    "directive": directive,
                    "key": key_str(dual_crc(tn)),
                }
                continue
            r, e, tdata = hit
            tinfo = inspect_texture_bytes(tn, tdata)
            tinfo["found"] = True
            tinfo["referenced_by_material"] = mname
            tinfo["directive"] = directive
            tinfo["origin"] = compare_origins(tn, r, tdata, sina, legacy, cand_dir)
            tex_reports[tn] = tinfo

        summary = {
            "osm": {
                "name": "renwuxuanze.osm",
                "entity_count": len(entities_info),
                "unique_mesh_count": len(unique_scene_meshes),
                "sky_material": sky_mat,
                "effects": effects,
                "origin": compare_origins("renwuxuanze.osm", osm_rec, osm_data, sina, legacy, cand_dir),
            },
            "material_scripts_in_archive": len(mat_files),
            "parsed_materials_total": len(materials),
            "scene_entities": entities_info,
            "meshes": mesh_reports,
            "materials": mat_reports,
            "textures": tex_reports,
        }

        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

        # Concise stdout summary
        print(f"OSM: entities={len(entities_info)} unique_meshes={len(unique_scene_meshes)} sky={sky_mat}")
        print(f"Materials referenced: {len(mat_reports)} (missing: {[k for k,v in mat_reports.items() if not v['found']]})")
        print(f"Textures referenced: {len(tex_reports)} (missing: {[k for k,v in tex_reports.items() if not v['found']]})")
        print("\n--- MESH ANOMALIES ---")
        for mn, mv in mesh_reports.items():
            if not mv.get("found") or mv.get("anomalies"):
                print(f"  {mn}: found={mv.get('found')} anomalies={mv.get('anomalies')}")
        print("\n--- TEXTURE AUDIT ---")
        for tn, tv in tex_reports.items():
            if not tv.get("found"):
                print(f"  [MISSING] {tn} (mat={tv['referenced_by_material']} key={tv['key']})")
                continue
            orig = tv["origin"]
            cur_o = orig["current"]
            sina_o = orig["sina_orig"]
            leg_o = orig["legacy_orig"]
            dims = f"{tv.get('width')}x{tv.get('height')}"
            fmt_s = tv.get("fourcc") or f"bpp={tv.get('rgb_bit_count') or tv.get('bpp')}"
            mips = tv.get("mipmap_count_field")
            anom = tv.get("anomalies")
            s_short = sina_o["shortfall"] if sina_o else "NA"
            l_short = leg_o["shortfall"] if leg_o else "NA"
            l_same = (leg_o["c3"] == cur_o["c3"] and leg_o["c4"] == cur_o["c4"]) if leg_o else False
            print(
                f"  rec={cur_o['record_id']:4d} {tn:32s} {tv['format']:3s} {dims:9s} {fmt_s:8s} "
                f"mips={str(mips):4s} c3={cur_o['c3']:7d} s_short={str(s_short):4s} l_same={str(l_same):5s} "
                f"anom={anom}"
            )
    finally:
        cur.close()
        sina.close()
        legacy.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
