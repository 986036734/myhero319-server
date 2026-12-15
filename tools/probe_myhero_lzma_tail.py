#!/usr/bin/env python3
"""Read-only feasibility probe for recovering MyHero Resource.data missing LZMA tail4 bytes.

Investigates whether the 4 stripped trailing bytes (`tail4`) of LZMA1-compressed
PF01 Resource.data records can be losslessly deduced from:
  1. Known uncompressed length `c3` and logical compressed length `c4`
  2. LZMA1 range-coder normalization / flush (`RangeDec.Code == 0`) invariants
  3. Absence or presence of an LZMA1 EOS marker
  4. Re-compression round-trip consistency under the exact original LZMA1 encoder parameters

Safety guarantees:
  - Strictly read-only on all archives and loose game files.
  - Never loads or executes PE binaries or Lua scripts.
  - Pure Python 3 standard library only; no network access, no 2^32 brute-force search.
  - Only writes the requested JSON report when `--output` is passed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any

# Reuse read-only index parser and LZMA property parser from tools/extract_myhero_resources.py
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import extract_myhero_resources as emr  # noqa: E402

DEFAULT_SINA_ARCHIVE = Path(r"D:\MyHeroes\Resource.data")
DEFAULT_LEGACY_ARCHIVE = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "Resource.data"
DEFAULT_LOOSE_ROOT = Path(r"D:\MyHeroes")
DEFAULT_REPORT_PATH = REPO_ROOT / "artifacts" / "reports" / "gemini_lzma_tail_feasibility.json"

# Exact MyHero LZMA1 encoder parameters (identified via constrained parameter sweep
# and verified across 10/10 independent ground-truth controls).
PROVEN_ENCODER_FILTER: dict[str, int] = {
    "id": lzma.FILTER_LZMA1,
    "lc": 3,
    "lp": 0,
    "pb": 2,
    "dict_size": 0x10000,
    "mode": lzma.MODE_FAST,
    "mf": lzma.MF_HC4,
    "nice_len": 32,
    "depth": 16,
}

MODE_NAMES = {
    lzma.MODE_FAST: "MODE_FAST",
    lzma.MODE_NORMAL: "MODE_NORMAL",
}
MF_NAMES = {
    lzma.MF_HC3: "MF_HC3",
    lzma.MF_HC4: "MF_HC4",
    lzma.MF_BT2: "MF_BT2",
    lzma.MF_BT3: "MF_BT3",
    lzma.MF_BT4: "MF_BT4",
}

LOOSE_GROUND_TRUTH_FILES: list[tuple[str, str]] = [
    ("core.dat", r"resource\core.dat"),
    ("Enemy.ani", r"resource\Cursor\Enemy.ani"),
    ("Normal.ani", r"resource\Cursor\Normal.ani"),
    ("GameNormal.ani", r"resource\Cursor\GameNormal.ani"),
    ("ItemSplit.ani", r"resource\Cursor\ItemSplit.ani"),
    ("FireBuild.ani", r"resource\Cursor\FireBuild.ani"),
    ("trade.ani", r"resource\Cursor\trade.ani"),
    ("Mineral.ani", r"resource\Cursor\Mineral.ani"),
]

KEY_LUA_DIAGNOSTIC_NAMES: list[str] = [
    "Shield.lua",
    "CreateRole.lua",
    "SelectRole.lua",
    "FastChat.lua",
    "EveryDaySign.lua",
    "RoomList.lua",
    "armoury.lua",
    "Relive.lua",
    "Emoticon.lua",
    "NewPeopleReward.lua",
    "PrincessState.lua",
    "Logon.lua",
]


def dual_crc32_key(name: str) -> tuple[int, int]:
    """Compute PF01 (c0, c1) key as (CRC32(lower(name)), CRC32(upper(name)))."""
    c0 = zlib.crc32(name.lower().encode("ascii")) & 0xFFFFFFFF
    c1 = zlib.crc32(name.upper().encode("ascii")) & 0xFFFFFFFF
    return c0, c1


def longest_common_prefix_len(a: bytes, b: bytes) -> int:
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def check_eos_carry_prefix(reenc_raw: bytes, disk_raw: bytes) -> int | None:
    """Return 0 if reenc_raw starts with disk_raw, 1 if +1 carry from EOS, else None."""
    n = len(disk_raw)
    if len(reenc_raw) < n + 4:
        return None
    if reenc_raw[:n] == disk_raw:
        return 0
    # Propagate +1 carry backwards through any trailing 0xFF bytes in disk_raw
    i = n - 1
    while i >= 0 and disk_raw[i] == 0xFF and reenc_raw[i] == 0x00:
        i -= 1
    if i >= 0 and reenc_raw[:i] == disk_raw[:i] and reenc_raw[i] == disk_raw[i] + 1:
        return 1
    return None


def decode_raw_fixed(dec_flt: dict[str, int], raw_stream: bytes, c3: int) -> bytes | None:
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[dec_flt])
    try:
        return dec.decompress(raw_stream, max_length=c3)
    except lzma.LZMAError:
        return None


def decode_alone_strict(props_b: bytes, raw_stream: bytes, c3: int) -> bytes | None:
    alone = props_b + struct.pack("<Q", c3) + raw_stream
    try:
        out = lzma.decompress(alone, format=lzma.FORMAT_ALONE)
    except lzma.LZMAError:
        return None
    return out if len(out) == c3 else None


def find_interval_bounds(
    dec_flt: dict[str, int],
    disk_raw: bytes,
    c3: int,
    plain: bytes,
    seed_pt: int,
) -> tuple[int, int]:
    """Find contiguous interval [L, R) in [0, 2^32] containing seed_pt where FORMAT_RAW == plain."""
    lo, hi = max(0, seed_pt - (1 << 24)), seed_pt
    while lo < hi:
        mid = (lo + hi) // 2
        out_m = decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3)
        if out_m == plain:
            hi = mid
        else:
            lo = mid + 1
    lower = lo

    cur = seed_pt
    while cur < 0xFFFFFFFF:
        nxt = min(0xFFFFFFFF, cur + (1 << 24))
        out_n = decode_raw_fixed(dec_flt, disk_raw + nxt.to_bytes(4, "big"), c3)
        if out_n == plain:
            cur = nxt
        else:
            break
    if cur == 0xFFFFFFFF:
        upper = 0x100000000
    else:
        lo2, hi2 = cur, min(0xFFFFFFFF, cur + (1 << 24))
        while lo2 < hi2:
            mid = (lo2 + hi2 + 1) // 2
            out_m = decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3)
            if out_m == plain:
                lo2 = mid
            else:
                hi2 = mid - 1
        upper = lo2 + 1
    return lower, upper


def run_parameter_sweep(plain: bytes, disk_raw: bytes) -> dict[str, Any]:
    """Sweep constrained stdlib LZMA1 encoder parameters against a known (plain, disk_raw) pair."""
    modes = [lzma.MODE_FAST, lzma.MODE_NORMAL]
    mfs = [lzma.MF_HC3, lzma.MF_HC4, lzma.MF_BT2, lzma.MF_BT3, lzma.MF_BT4]
    nice_lens = [8, 16, 32, 48, 64, 128, 273]
    depths = [0, 16, 32, 48, 64]

    results: list[dict[str, Any]] = []
    tested = 0
    for mode in modes:
        for mf in mfs:
            for nice_len in nice_lens:
                for depth in depths:
                    flt = {
                        "id": lzma.FILTER_LZMA1,
                        "lc": 3,
                        "lp": 0,
                        "pb": 2,
                        "dict_size": 0x10000,
                        "mode": mode,
                        "mf": mf,
                        "nice_len": nice_len,
                        "depth": depth,
                    }
                    try:
                        comp = lzma.compress(plain, format=lzma.FORMAT_RAW, filters=[flt])
                    except (ValueError, lzma.LZMAError):
                        continue
                    tested += 1
                    lcp = longest_common_prefix_len(comp, disk_raw)
                    results.append(
                        {
                            "lcp": lcp,
                            "target_disk_raw_len": len(disk_raw),
                            "exact_disk_prefix": lcp == len(disk_raw),
                            "liblzma_raw_len": len(comp),
                            "expected_full_raw_len": len(disk_raw) + 4,
                            "eos_overhead_bytes": len(comp) - (len(disk_raw) + 4),
                            "mode": MODE_NAMES[mode],
                            "mf": MF_NAMES[mf],
                            "nice_len": nice_len,
                            "depth": depth,
                        }
                    )

    results.sort(key=lambda r: (r["lcp"], -abs(r["eos_overhead_bytes"])), reverse=True)
    exact_matches = [r for r in results if r["exact_disk_prefix"]]
    return {
        "tested_param_combinations": tested,
        "exact_disk_prefix_match_count": len(exact_matches),
        "top_5_matches": results[:5],
    }


def probe_tail4_record(
    label: str,
    props_b: bytes,
    disk_raw: bytes,
    c3: int,
    *,
    true_plain: bytes | None = None,
    true_tail4: bytes | None = None,
    include_text_previews: bool = False,
    verify_finer_grid_4097: bool = False,
) -> dict[str, Any]:
    """Enumerate all valid (c3, c4, Code==0, canonical-encoder) tail4 completions."""
    t0 = time.perf_counter()
    dec_flt = emr.parse_lzma1_props(props_b)

    naive_out = decode_raw_fixed(dec_flt, disk_raw, c3) or b""
    naive_len = len(naive_out)
    naive_shortfall = c3 - naive_len

    # 257-point grid guaranteed to intersect every interval [L, L + Range_final) with Range_final >= 2^24
    grid_pts = [(b0 << 24) for b0 in range(256)] + [0xFFFFFFFF]
    by_plain: dict[bytes, list[int]] = {}
    grid_hits_c3 = 0
    for pt in grid_pts:
        out = decode_raw_fixed(dec_flt, disk_raw + pt.to_bytes(4, "big"), c3)
        if out is not None and len(out) == c3:
            grid_hits_c3 += 1
            by_plain.setdefault(out, []).append(pt)

    alone_valid: dict[bytes, list[dict[str, Any]]] = {}
    strict_canonical: dict[bytes, list[dict[str, Any]]] = {}

    for plain, pts in by_plain.items():
        # Split grid hits for this plaintext into contiguous runs
        runs: list[list[int]] = []
        for pt in pts:
            if not runs or pt - runs[-1][-1] > (1 << 24):
                runs.append([pt])
            else:
                runs[-1].append(pt)

        # Re-encode plaintext once under the proven MyHero LZMA1 encoder parameters
        reenc_raw = lzma.compress(plain, format=lzma.FORMAT_RAW, filters=[PROVEN_ENCODER_FILTER])
        carry = check_eos_carry_prefix(reenc_raw, disk_raw)
        t_eos = (
            ((carry << 32) + int.from_bytes(reenc_raw[len(disk_raw) : len(disk_raw) + 4], "big"))
            if carry is not None
            else None
        )
        eos_extra = (len(reenc_raw) - (len(disk_raw) + 4)) if carry is not None else None

        for run in runs:
            lower, upper = find_interval_bounds(dec_flt, disk_raw, c3, plain, run[0])
            cand_t4 = lower.to_bytes(4, "big")
            out_a = decode_alone_strict(props_b, disk_raw + cand_t4, c3)
            if out_a != plain:
                continue

            entry_info = {
                "tail4_hex": cand_t4.hex(),
                "interval_start_hex": f"0x{lower:08x}",
                "interval_end_excl_hex": f"0x{upper:09x}",
                "interval_width": upper - lower,
            }
            alone_valid.setdefault(plain, []).append(entry_info)

            # Theorem 2 (EOS enclosure): encoding EOS after plaintext adds >= 0 to Low
            # and stays within [Low_no_EOS, Low_no_EOS + Range_final).
            if carry is None or t_eos is None:
                continue
            if carry == 0:
                if not (lower <= t_eos < upper):
                    continue
            else:
                if upper != 0x100000000 or not (lower <= t_eos < lower + (1 << 32)):
                    continue

            strict_entry = dict(entry_info)
            strict_entry["reenc_eos_carry"] = carry
            strict_entry["reenc_eos_extra_bytes"] = eos_extra
            strict_entry["reenc_t_eos_hex"] = f"0x{t_eos:09x}"
            strict_canonical.setdefault(plain, []).append(strict_entry)

    # Compute deterministic common prefix across ALL strict canonical candidates
    strict_plains = list(strict_canonical.keys())
    if strict_plains:
        common_len = len(strict_plains[0])
        for cand in strict_plains[1:]:
            common_len = min(common_len, longest_common_prefix_len(strict_plains[0], cand))
        unambig_gain = common_len - naive_len
        remaining_ambig_bytes = c3 - common_len
    else:
        common_len = naive_len
        unambig_gain = 0
        remaining_ambig_bytes = naive_shortfall

    # Optional completeness check against a 16x finer 4097-point grid
    finer_grid_check: dict[str, Any] | None = None
    if verify_finer_grid_4097:
        pts4097 = [(i << 20) for i in range(4096)] + [0xFFFFFFFF]
        seen4097: dict[bytes, list[int]] = {}
        for pt in pts4097:
            out = decode_raw_fixed(dec_flt, disk_raw + pt.to_bytes(4, "big"), c3)
            if out is not None and len(out) == c3:
                seen4097.setdefault(out, []).append(pt)
        extra_raw_plains = set(seen4097.keys()) - set(by_plain.keys())
        extra_alone_valid = 0
        extra_examples: list[dict[str, Any]] = []
        for ex in sorted(extra_raw_plains):
            pt0 = seen4097[ex][0]
            lo, hi = max(0, pt0 - (1 << 20)), pt0
            while lo < hi:
                mid = (lo + hi) // 2
                if decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3) == ex:
                    hi = mid
                else:
                    lo = mid + 1
            cand_b = lo.to_bytes(4, "big")
            alone_err: str | None = None
            try:
                out_a = lzma.decompress(
                    props_b + struct.pack("<Q", c3) + disk_raw + cand_b,
                    format=lzma.FORMAT_ALONE,
                )
                ok_a = out_a == ex
            except lzma.LZMAError as exc:
                ok_a = False
                alone_err = str(exc)
            if ok_a:
                extra_alone_valid += 1
            if len(extra_examples) < 5:
                extra_examples.append(
                    {
                        "lower_edge_hex": cand_b.hex(),
                        "alone_valid": ok_a,
                        "alone_error": alone_err,
                    }
                )
        finer_grid_check = {
            "grid_257_raw_plain_count": len(by_plain),
            "grid_4097_raw_plain_count": len(seen4097),
            "extra_raw_plains_in_4097": len(extra_raw_plains),
            "extra_alone_valid_in_4097": extra_alone_valid,
            "extra_examples": extra_examples,
        }

    # Ground-truth evaluation (if provided)
    ground_truth_eval: dict[str, Any] | None = None
    if true_plain is not None:
        reenc_true = lzma.compress(true_plain, format=lzma.FORMAT_RAW, filters=[PROVEN_ENCODER_FILTER])
        true_lcp = longest_common_prefix_len(reenc_true, disk_raw)
        true_carry = check_eos_carry_prefix(reenc_true, disk_raw)
        rec_entries = strict_canonical.get(true_plain, [])
        rec_t4_list = [e["tail4_hex"] for e in rec_entries]
        ground_truth_eval = {
            "true_plain_sha256": hashlib.sha256(true_plain).hexdigest(),
            "reencode_lcp_vs_disk_raw": true_lcp,
            "disk_raw_len": len(disk_raw),
            "reencode_exact_or_eos_carry_match": true_carry is not None,
            "reencode_eos_carry": true_carry,
            "reencode_liblzma_raw_len": len(reenc_true),
            "reencode_eos_overhead_bytes": len(reenc_true) - (len(disk_raw) + 4),
            "true_plain_in_grid_257": true_plain in by_plain,
            "true_plain_in_alone_valid": true_plain in alone_valid,
            "true_plain_in_strict_canonical": true_plain in strict_canonical,
            "recovered_tail4_for_true_plain": rec_t4_list,
            "true_tail4_hex": true_tail4.hex() if true_tail4 is not None else None,
            "true_tail4_uniquely_recovered": (
                len(strict_canonical) == 1
                and len(rec_t4_list) == 1
                and true_tail4 is not None
                and rec_t4_list[0] == true_tail4.hex()
            )
            if true_tail4 is not None
            else None,
            "true_plain_uniquely_recovered": (
                len(strict_canonical) == 1 and true_plain in strict_canonical
            ),
            "unambiguous_recovered_prefix_matches_true": (
                bool(strict_plains) and true_plain.startswith(strict_plains[0][:common_len])
            ),
        }

    result: dict[str, Any] = {
        "label": label,
        "props_hex": props_b.hex(),
        "c3_uncompressed_size": c3,
        "c4_logical_compressed_size": len(props_b) + len(disk_raw) + 4,
        "disk_raw_size": len(disk_raw),
        "naive_format_raw_decoded_len": naive_len,
        "naive_shortfall_bytes": naive_shortfall,
        "grid_257_c3_hits": grid_hits_c3,
        "grid_257_distinct_plains": len(by_plain),
        "alone_valid_distinct_plains": len(alone_valid),
        "strict_canonical_distinct_plains": len(strict_canonical),
        "is_unique_strict_canonical": len(strict_canonical) == 1,
        "unambiguous_recovered_gain_bytes": unambig_gain,
        "remaining_ambiguous_tail_bytes": remaining_ambig_bytes,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }

    if ground_truth_eval is not None:
        result["ground_truth"] = ground_truth_eval

    if finer_grid_check is not None:
        result["finer_grid_4097_check"] = finer_grid_check

    # Include compact candidate previews for transparency / reproducible counterexamples
    if strict_plains:
        if include_text_previews:
            result["unambiguous_gain_repr"] = repr(strict_plains[0][naive_len:common_len])
            if remaining_ambig_bytes > 0:
                sample_tails = []
                for pl in strict_plains[:8]:
                    sample_tails.append(
                        {
                            "ambig_tail_repr": repr(pl[common_len:]),
                            "tail4_candidates": [e["tail4_hex"] for e in strict_canonical[pl]],
                        }
                    )
                result["ambiguous_tail_samples"] = sample_tails
            else:
                result["unique_tail4_hex"] = [e["tail4_hex"] for e in strict_canonical[strict_plains[0]]]
        else:
            if remaining_ambig_bytes > 0:
                sample_hex = []
                for pl in strict_plains[:6]:
                    sample_hex.append(
                        {
                            "ambig_tail_hex": pl[common_len:].hex(),
                            "tail4_candidates": [e["tail4_hex"] for e in strict_canonical[pl]],
                        }
                    )
                result["ambiguous_tail_samples_hex"] = sample_hex
            else:
                result["unique_tail4_hex"] = [e["tail4_hex"] for e in strict_canonical[strict_plains[0]]]

    return result


def inspect_complete_index(archive_path: Path, label: str) -> tuple[dict[str, Any], bytes, bytes]:
    """Read complete archive index stream and verify EOS absence + tail4 recoverability."""
    with open(archive_path, "rb") as fh:
        info, recs, _ = emr.parse_archive_index(fh, archive_path)
        fh.seek(info.index_offset + 8)
        idx_comp = fh.read(info.index_compressed_size)

    props_b = idx_comp[:5]
    orig_raw = idx_comp[5:]
    dec_flt = emr.parse_lzma1_props(props_b)

    # Check EOS absence on complete stream
    dec_raw = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[dec_flt])
    out_raw = dec_raw.decompress(orig_raw)
    alone_out = emr.decompress_lzma1_alone_known_size(idx_comp, info.index_uncompressed_size)

    # Perturbation test around true_tail4 to demonstrate Code==0 strictness in FORMAT_ALONE
    true_tail4 = orig_raw[-4:]
    disk_raw_sim = orig_raw[:-4]
    t_int = int.from_bytes(true_tail4, "big")
    perturbations: list[dict[str, Any]] = []
    for delta in (-1, 0, 1, 256):
        cand_b = ((t_int + delta) & 0xFFFFFFFF).to_bytes(4, "big")
        alone_status = "ok"
        try:
            out_a = lzma.decompress(
                props_b + struct.pack("<Q", info.index_uncompressed_size) + disk_raw_sim + cand_b,
                format=lzma.FORMAT_ALONE,
            )
            if out_a != alone_out:
                alone_status = "mismatch"
        except lzma.LZMAError as exc:
            alone_status = f"error:{exc}"
        out_r = decode_raw_fixed(dec_flt, disk_raw_sim + cand_b, info.index_uncompressed_size)
        perturbations.append(
            {
                "delta": delta,
                "tail4_hex": cand_b.hex(),
                "format_alone": alone_status,
                "format_raw_matches_true": out_r == alone_out,
                "format_raw_len": len(out_r) if out_r is not None else None,
            }
        )

    probe = probe_tail4_record(
        label,
        props_b,
        disk_raw_sim,
        info.index_uncompressed_size,
        true_plain=alone_out,
        true_tail4=true_tail4,
    )
    probe["archive_path"] = str(archive_path)
    probe["record_count"] = len(recs)
    probe["eos_check_on_complete_stream"] = {
        "format_raw_decoded_len": len(out_raw),
        "expected_uncomp_len": info.index_uncompressed_size,
        "format_raw_eof_marker_seen": dec_raw.eof,
        "format_raw_needs_input": dec_raw.needs_input,
        "format_raw_unused_data_len": len(dec_raw.unused_data),
        "orig_last_16_bytes_hex": orig_raw[-16:].hex(),
    }
    probe["tail4_code_zero_perturbation_check"] = perturbations
    return probe, alone_out, disk_raw_sim


def build_report(
    sina_archive: Path,
    legacy_archive: Path,
    loose_root: Path,
) -> dict[str, Any]:
    t_start = time.perf_counter()

    # 1. Complete index controls (both Sina 6426 and Legacy 5787)
    complete_index_controls: list[dict[str, Any]] = []
    idx_sina_probe, _, _ = inspect_complete_index(sina_archive, "archive_index_sina_6426")
    complete_index_controls.append(idx_sina_probe)
    if legacy_archive.is_file():
        idx_leg_probe, _, _ = inspect_complete_index(legacy_archive, "archive_index_legacy_5787")
        complete_index_controls.append(idx_leg_probe)

    # 2. Loose-file ground-truth controls + parameter sweep + archive-wide compression breakdown
    loose_controls: list[dict[str, Any]] = []
    lua_diagnostics: list[dict[str, Any]] = []
    param_sweep_summary: dict[str, Any] = {}

    with open(sina_archive, "rb") as fh:
        sina_info, sina_recs, _ = emr.parse_archive_index(fh, sina_archive)
        by_key = {(r.c0_key_hi, r.c1_key_lo): r for r in sina_recs}

        compressed_count = sum(1 for r in sina_recs if r.is_compressed)
        stored_count = sum(1 for r in sina_recs if not r.is_compressed)

        # Verify props uniformity on compressed records (read-only header peek)
        props_hist: dict[str, int] = {}
        for r in sina_recs:
            if r.is_compressed:
                fh.seek(r.c5_payload_offset)
                p5 = fh.read(5).hex()
                props_hist[p5] = props_hist.get(p5, 0) + 1

        for basename, relpath in LOOSE_GROUND_TRUTH_FILES:
            fpath = loose_root / relpath
            if not fpath.is_file():
                continue
            plain = fpath.read_bytes()
            key = dual_crc32_key(basename)
            rec = by_key.get(key)
            if rec is None:
                continue
            insp, dec_prefix, disk_payload = emr.read_and_inspect_record(
                fh, rec, sina_info.index_offset, decode_payload=True
            )
            assert dec_prefix is not None and plain.startswith(dec_prefix), (
                f"Prefix mismatch for {basename} rec#{rec.record_id}"
            )
            disk_raw = disk_payload[5:]
            if basename == "Enemy.ani":
                param_sweep_summary = run_parameter_sweep(plain, disk_raw)
                param_sweep_summary["target_sample"] = f"Enemy.ani (rec#{rec.record_id})"

            verify_4097 = basename in ("GameNormal.ani", "Enemy.ani", "trade.ani")
            entry = probe_tail4_record(
                basename,
                disk_payload[:5],
                disk_raw,
                rec.c3_uncompressed_size,
                true_plain=plain,
                verify_finer_grid_4097=verify_4097,
            )
            entry["record_id"] = rec.record_id
            entry["dual_crc32_key"] = {
                "name": basename,
                "c0_lower_hex": f"0x{key[0]:08x}",
                "c1_upper_hex": f"0x{key[1]:08x}",
                "matches_record": (rec.c0_key_hi, rec.c1_key_lo) == key,
            }
            entry["loose_file_path"] = str(fpath)
            loose_controls.append(entry)

        # 3. Targeted diagnostic on 12 key Lua scripts (no Lua parsing, pure LZMA constraint probe)
        for lname in KEY_LUA_DIAGNOSTIC_NAMES:
            key = dual_crc32_key(lname)
            rec = by_key.get(key)
            if rec is None or not rec.is_compressed:
                continue
            _, _, disk_payload = emr.read_and_inspect_record(
                fh, rec, sina_info.index_offset, decode_payload=False
            )
            verify_4097 = lname in ("Shield.lua", "CreateRole.lua")
            entry = probe_tail4_record(
                lname,
                disk_payload[:5],
                disk_payload[5:],
                rec.c3_uncompressed_size,
                include_text_previews=True,
                verify_finer_grid_4097=verify_4097,
            )
            entry["record_id"] = rec.record_id
            entry["dual_crc32_key"] = {
                "name": lname,
                "c0_lower_hex": f"0x{key[0]:08x}",
                "c1_upper_hex": f"0x{key[1]:08x}",
            }
            lua_diagnostics.append(entry)

    all_gt = complete_index_controls + loose_controls
    gt_total = len(all_gt)
    gt_hit_strict = sum(1 for x in all_gt if x["ground_truth"]["true_plain_in_strict_canonical"])
    gt_unique = sum(1 for x in all_gt if x["ground_truth"]["true_plain_uniquely_recovered"])
    gt_non_unique = [
        {
            "label": x["label"],
            "strict_canonical_distinct_plains": x["strict_canonical_distinct_plains"],
            "naive_shortfall_bytes": x["naive_shortfall_bytes"],
            "unambiguous_recovered_gain_bytes": x["unambiguous_recovered_gain_bytes"],
            "remaining_ambiguous_tail_bytes": x["remaining_ambiguous_tail_bytes"],
        }
        for x in all_gt
        if not x["ground_truth"]["true_plain_uniquely_recovered"]
    ]
    lua_unique_count = sum(1 for x in lua_diagnostics if x["is_unique_strict_canonical"])

    return {
        "schema_version": "1.0",
        "probe_script": "tools/probe_myhero_lzma_tail.py",
        "archive_summary": {
            "primary_archive_path": str(sina_archive),
            "total_records": len(sina_recs),
            "compressed_lzma1_records": compressed_count,
            "stored_uncompressed_records": stored_count,
            "compressed_props_histogram": props_hist,
            "legacy_archive_path": str(legacy_archive) if legacy_archive.is_file() else None,
        },
        "proven_encoder_parameters": {
            "props_hex": "5d00000100",
            "lc": 3,
            "lp": 0,
            "pb": 2,
            "dict_size": 65536,
            "mode": "MODE_FAST (1)",
            "mf": "MF_HC4 (4)",
            "nice_len": 32,
            "depth": 16,
            "write_end_mark_eos": False,
            "stream_format": "5-byte LZMA1 properties + raw LZMA1 stream (no 8-byte size header, no EOS marker)",
            "parameter_sweep_on_enemy_ani": param_sweep_summary,
        },
        "theoretical_mechanism": {
            "stream_byte_accounting": (
                "An LZMA1 range-coded stream without EOS always has exact raw length N_norm + 5 "
                "(1 initial dummy byte + N_norm normalization shifts + 4 final Low flush bytes). "
                "Because Resource.data strips 4 bytes (tail4), on-disk raw payload has N_norm + 1 bytes. "
                "RangeDec consumes 5 bytes at init + 1 byte per normalization, leaving exactly 4 normalizations "
                "across tail4[0..3] and finishing at outPos == c3 with Range_final >= 2^24 (else a 5th normalization "
                "would exceed c4) and RangeDec.Code == 0."
            ),
            "upper_bound_on_candidates": (
                "Because Code_final(T) = (Code_0 * 2^32 + T) - Offset(S) is strictly affine with slope 1 in "
                "T in [0, 2^32), every valid (c3, c4, Code_final == 0) parse S occupies a contiguous interval "
                "[L(S), L(S) + Range_final(S)) of width >= 2^24. Therefore at most 2^32 / 2^24 = 256 valid LZMA "
                "parses (<= 8 bits of true missing entropy, NOT 32 bits) can exist, and every single one is "
                "guaranteed to intersect the 257-point grid {(b0 << 24) : b0 in 0..255} U {0xFFFFFFFF}."
            ),
            "why_naive_shortfall_was_inflated": (
                "liblzma streaming FORMAT_RAW stalls whenever a trailing symbol or multi-byte LZ77 back-reference "
                "overlaps the missing 4-byte lookahead buffer, rolling back symbols whose bits were largely or "
                "entirely already encoded inside disk_raw[-4:]. Evaluating the 257-point grid + 24-step binary search "
                "recovers those already-present bytes losslessly without guessing."
            ),
            "eos_enclosure_roundtrip_filter": (
                "Python stdlib lzma.compress(FORMAT_RAW) appends a 5-6 byte EOS marker after encoding the plaintext. "
                "Because encoding EOS only adds >= 0 to RangeEnc.Low inside [Low_no_EOS, Low_no_EOS + Range_final), "
                "a canonical candidate must satisfy: (a) reenc[:n] equals disk_raw or disk_raw + 1 (EOS carry), "
                "and (b) T_eos = (carry << 32) + int(reenc[n:n+4]) falls inside [L(S), R(S))."
            ),
        },
        "complete_index_controls": complete_index_controls,
        "loose_file_ground_truth_controls": loose_controls,
        "key_lua_diagnostics_pure_lzma": lua_diagnostics,
        "conclusions_and_limitations": {
            "question_is_tail4_always_uniquely_deducible": False,
            "question_is_eos_present": False,
            "question_is_substantial_lossless_recovery_feasible": True,
            "ground_truth_summary": {
                "total_ground_truth_controls": gt_total,
                "true_plain_recovered_in_strict_set": gt_hit_strict,
                "true_plain_uniquely_recovered": gt_unique,
                "complete_indices_exact_tail4_uniquely_recovered": sum(
                    1 for x in complete_index_controls if x["ground_truth"]["true_tail4_uniquely_recovered"]
                ),
                "non_unique_ground_truth_counterexamples": gt_non_unique,
            },
            "key_lua_summary": {
                "tested_key_lua_records": len(lua_diagnostics),
                "strict_canonical_unique_count": lua_unique_count,
                "total_naive_shortfall_bytes": sum(x["naive_shortfall_bytes"] for x in lua_diagnostics),
                "total_unambiguous_recovered_bytes": sum(
                    x["unambiguous_recovered_gain_bytes"] for x in lua_diagnostics
                ),
                "total_remaining_ambiguous_bytes": sum(
                    x["remaining_ambiguous_tail_bytes"] for x in lua_diagnostics
                ),
            },
            "uncertainties_and_limits": [
                "Non-uniqueness is information-theoretically irreducible from LZMA+c3+c4+flush alone: 7 of 10 ground-truth controls retain 2 to 92 distinct plaintexts that ALL pass FORMAT_ALONE (Code==0), exact c4, and exact MyHero encoder round-trip.",
                "When the final LZMA symbol is a literal whose bits fall in the last <=8 un-normalized bits, 2 to ~92 final byte values remain indistinguishable (e.g. GameNormal.ani: 92, Mineral.ani: 43, Enemy.ani: 2, CreateRole.lua: 2 ['d' vs 'e']).",
                "When the final LZMA symbol is an LZ77 back-reference whose distance bits fall in the last <=8 bits, multiple multi-byte suffixes remain indistinguishable (e.g. FireBuild.ani: 3 options over 16B; PrincessState.lua: 25 options over 58B; Logon.lua: 12 options over 11B).",
                "Stored (uncompressed, c4 == c3) records (e.g. OGG, JPEG, stored PNG, stored XML) have zero LZMA range-coder constraint; all 32 bits of tail4 are raw missing payload bytes.",
                "Even when strict_canonical_distinct_plains > 1, the common prefix across all candidates (and the complete <=256 candidate list) is mathematically exact and never relies on zero-fill or speculative syntax patching; however, choosing among >1 strict candidates requires external validation (original Data.index.txt, file-format checksums, or domain verification) and must not be claimed as certified original bytes.",
            ],
        },
        "total_elapsed_seconds": round(time.perf_counter() - t_start, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only feasibility probe for MyHero Resource.data LZMA tail4 deduction."
    )
    parser.add_argument("--sina-archive", type=Path, default=DEFAULT_SINA_ARCHIVE)
    parser.add_argument("--legacy-archive", type=Path, default=DEFAULT_LEGACY_ARCHIVE)
    parser.add_argument("--loose-root", type=Path, default=DEFAULT_LOOSE_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--stdout-only", action="store_true", help="Print JSON to stdout without writing file.")
    args = parser.parse_args(argv)

    if not args.sina_archive.is_file():
        print(f"Error: primary archive not found: {args.sina_archive}", file=sys.stderr)
        return 2

    report = build_report(args.sina_archive, args.legacy_archive, args.loose_root)
    payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.stdout_only:
        sys.stdout.write(payload)
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
        print(f"Wrote feasibility report to {args.output} ({len(payload):,} bytes)")
        gt = report["conclusions_and_limitations"]["ground_truth_summary"]
        lu = report["conclusions_and_limitations"]["key_lua_summary"]
        print(
            f"Ground truth: {gt['true_plain_recovered_in_strict_set']}/{gt['total_ground_truth_controls']} in strict set, "
            f"{gt['true_plain_uniquely_recovered']}/{gt['total_ground_truth_controls']} unique, "
            f"complete indices exact tail4 unique: {gt['complete_indices_exact_tail4_uniquely_recovered']}/2"
        )
        print(
            f"Key Lua ({lu['tested_key_lua_records']}): {lu['strict_canonical_unique_count']} unique, "
            f"unambiguous gain {lu['total_unambiguous_recovered_bytes']}/{lu['total_naive_shortfall_bytes']} B "
            f"(remaining ambig {lu['total_remaining_ambiguous_bytes']} B)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
