#!/usr/bin/env python3
"""Importable LZMA1 tail4 candidate enumerator and resumable batch CLI for MyHero Resource.data.

Mathematical scope and assumptions (explicitly bounded — no authenticity claims):
  1. No-EOS LZMA1 stream model:
     Assumes the original complete LZMA1 raw stream had no EOS marker (`write_end_mark=False`),
     logical compressed size `c4 = 5 + len(disk_raw) + 4`, and terminates at `outPos == c3`
     with `RangeDec.Code == 0` under `liblzma` `FORMAT_ALONE` strict checks.
  2. 257-point grid coverage:
     Under `Range_final >= 2^24` (required so no 5th normalization byte would be needed),
     every valid parse occupies a contiguous interval `[L, L + Range_final)` of width >= 2^24
     inside `[0, 2^32)`, which is guaranteed to intersect the 257-point grid
     `{(b0 << 24) : b0 in 0..255} U {0xFFFFFFFF}`.
     Caveats:
       - Any hypothetical valid parse with `Range_final < 2^24` is not guaranteed to intersect
         the 257-point grid.
       - Intervals are grouped by decoded plaintext equality; if two distinct LZMA1 parses
         yield identical plaintext bytes and occupy adjacent intervals (or intervals separated
         by < 2^24 without an intervening different-plaintext grid hit), only the lowest `tail4`
         edge of the merged run is emitted.
  3. Separation of pure `FORMAT_ALONE` validity vs secondary encoder-model matching:
     ALL `FORMAT_ALONE`-valid candidates discovered on the grid are retained without discarding
     any candidate. Each candidate is independently tagged with `encoder_model_match` by
     re-encoding the candidate plaintext with the empirical MyHero `liblzma` parameters
     (`MODE_FAST`, `MF_HC4`, `nice_len=32`, `depth=16`, props matching `props5`) and verifying
     EOS carry/enclosure against `disk_raw` and `[interval_start, interval_end_excl)`.
     Encoder-model uniqueness MUST NOT be conflated with unconditional pure-LZMA uniqueness.
  4. Non-authenticity disclaimer:
     `Resource.data` stores `c2` (CRC32) only over the truncated on-disk bytes (`c4 - 4`),
     not over the full plaintext. Neither `alone_unique` nor `encoder_model_unique` is a
     cryptographic authenticity proof.

Safety guarantees:
  - Strictly read-only on `Resource.data` and all source files.
  - Never executes PE binaries or Lua scripts; no network access; no background processes.
  - Refuses to overwrite existing per-record JSON files (atomic create via `os.link`).
  - Explicit `--resume` verifies full input identity before reusing completed records.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import lzma
import os
import sys
import time
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import extract_myhero_resources as emr  # noqa: E402
import probe_myhero_lzma_tail as probe  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_ARCHIVE = probe.DEFAULT_SINA_ARCHIVE

GRID_257_POINTS: tuple[int, ...] = tuple([(b0 << 24) for b0 in range(256)] + [0xFFFFFFFF])

MATHEMATICAL_ASSUMPTIONS: dict[str, str] = {
    "no_eos_stream_model": (
        "Assumes the original complete LZMA1 raw stream had no EOS marker, exact logical size "
        "c4 = 5 + len(disk_raw) + 4, and finished at outPos == c3 with RangeDec.Code == 0 "
        "under liblzma FORMAT_ALONE."
    ),
    "grid_257_interval_coverage": (
        "Assumes valid no-EOS parses finish with Range_final >= 2^24, giving each parse a "
        "contiguous interval [L, L + Range_final) of width >= 2^24 in [0, 2^32) that must "
        "intersect the 257-point grid {(b0 << 24) : b0 in 0..255} U {0xFFFFFFFF}."
    ),
    "grid_and_parse_edge_caveats": (
        "Not an absolute completeness proof outside those assumptions: (a) any hypothetical "
        "valid parse with Range_final < 2^24 could miss the 257-point grid; (b) if two distinct "
        "LZMA1 parses produce identical plaintext bytes in adjacent intervals (or separated by "
        "< 2^24 with no intervening differing-plaintext grid hit), grouping by plaintext merges "
        "them and tests only the lowest tail4 edge."
    ),
    "encoder_model_tag_semantics": (
        "All FORMAT_ALONE-valid candidates are retained. `encoder_model_match` is a secondary, "
        "model-dependent tag testing re-compression under empirical MyHero liblzma parameters "
        "(MODE_FAST, MF_HC4, nice_len=32, depth=16, stream lc/lp/pb/dict_size) plus EOS "
        "carry/enclosure. Encoder-model uniqueness is NOT unconditional LZMA uniqueness."
    ),
    "non_authenticity_disclaimer": (
        "Resource.data stores CRC32 (c2) only over the truncated on-disk payload, never over "
        "the full plaintext or tail4. Neither alone_unique nor encoder_model_unique proves "
        "cryptographic authenticity; multi-candidate records require external validation."
    ),
}


class RecoveryError(RuntimeError):
    """Base error for candidate recovery operations."""


class ArchiveIntegrityError(RecoveryError):
    """Raised when an archive index or record fails CRC32 or block header validation."""


class ResumeMismatchError(RecoveryError):
    """Raised when --resume encounters an existing record that does not match input identity."""


def _validate_enumeration_inputs(
    props5: bytes, disk_raw: bytes, c3: int
) -> tuple[bytes, bytes, dict[str, int]]:
    if not isinstance(props5, (bytes, bytearray)):
        raise TypeError(f"props5 must be bytes, got {type(props5).__name__}")
    if not isinstance(disk_raw, (bytes, bytearray)):
        raise TypeError(f"disk_raw must be bytes, got {type(disk_raw).__name__}")
    if isinstance(c3, bool) or not isinstance(c3, int):
        raise TypeError(f"c3 must be int, got {type(c3).__name__}")

    props_b = bytes(props5)
    raw_b = bytes(disk_raw)
    dec_flt = emr.parse_lzma1_props(props_b)
    if len(raw_b) < 1:
        raise ValueError("disk_raw must be non-empty (at least 1 byte)")
    if c3 <= 0:
        raise ValueError(f"c3 must be a positive integer, got {c3}")
    return props_b, raw_b, dec_flt


def _build_encoder_filter(
    dec_flt: dict[str, int], encoder_filter: dict[str, int] | None
) -> dict[str, int]:
    if encoder_filter is not None:
        return dict(encoder_filter)
    flt = dict(probe.PROVEN_ENCODER_FILTER)
    flt["lc"] = dec_flt["lc"]
    flt["lp"] = dec_flt["lp"]
    flt["pb"] = dec_flt["pb"]
    flt["dict_size"] = dec_flt["dict_size"]
    return flt


def _find_lower_edge_in_bracket(
    dec_flt: dict[str, int],
    disk_raw: bytes,
    c3: int,
    plain: bytes,
    first_grid_idx: int,
) -> int:
    """Find exact lower edge L where FORMAT_RAW == plain using known grid bracket."""
    if first_grid_idx == 0:
        return 0
    lo = GRID_257_POINTS[first_grid_idx - 1] + 1
    hi = GRID_257_POINTS[first_grid_idx]
    while lo < hi:
        mid = (lo + hi) // 2
        out_m = probe.decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3)
        if out_m == plain:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _find_upper_edge_in_bracket(
    dec_flt: dict[str, int],
    disk_raw: bytes,
    c3: int,
    plain: bytes,
    last_grid_idx: int,
) -> int:
    """Find exact exclusive upper edge U where FORMAT_RAW == plain using known grid bracket."""
    if last_grid_idx == len(GRID_257_POINTS) - 1:
        return 0x100000000
    lo = GRID_257_POINTS[last_grid_idx]
    hi = GRID_257_POINTS[last_grid_idx + 1] - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        out_m = probe.decode_raw_fixed(dec_flt, disk_raw + mid.to_bytes(4, "big"), c3)
        if out_m == plain:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _common_prefix_stats(
    plains: list[bytes], naive_len: int, c3: int
) -> tuple[int, int, int]:
    if not plains:
        return naive_len, 0, c3 - naive_len
    common_len = len(plains[0])
    for cand in plains[1:]:
        common_len = min(common_len, probe.longest_common_prefix_len(plains[0], cand))
    return common_len, common_len - naive_len, c3 - common_len


def _classify_lzma_counts(
    alone_distinct: int, encoder_distinct: int
) -> str:
    if alone_distinct == 0:
        return "unresolved_lzma_zero_candidates"
    if alone_distinct == 1:
        if encoder_distinct == 1:
            return "alone_unique_encoder_match"
        return "alone_unique_encoder_mismatch"
    if encoder_distinct == 1:
        return "alone_multi_encoder_unique"
    if encoder_distinct > 1:
        return "alone_multi_encoder_multi"
    return "alone_multi_encoder_zero"


def redecode_candidate(
    props5: bytes, disk_raw: bytes, c3: int, tail4_hex: str
) -> bytes:
    """Re-decode a complete plaintext from original props5 + disk_raw + candidate tail4_hex."""
    props_b, raw_b, _ = _validate_enumeration_inputs(props5, disk_raw, c3)
    if not isinstance(tail4_hex, str) or len(tail4_hex) != 8:
        raise ValueError(f"tail4_hex must be an 8-character hex string, got {tail4_hex!r}")
    try:
        tail4 = bytes.fromhex(tail4_hex)
    except ValueError as exc:
        raise ValueError(f"Invalid hex in tail4_hex: {tail4_hex!r}") from exc
    if len(tail4) != 4:
        raise ValueError(f"tail4_hex must decode to 4 bytes, got {len(tail4)}")

    out = probe.decode_alone_strict(props_b, raw_b + tail4, c3)
    if out is None:
        raise ValueError(
            f"Candidate tail4 {tail4_hex} failed strict FORMAT_ALONE decode for c3={c3}"
        )
    return out


def enumerate_candidates(
    props5: bytes,
    disk_raw: bytes,
    c3: int,
    *,
    include_payloads: bool = True,
    encoder_filter: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Enumerate all FORMAT_ALONE-valid tail4 candidates on the 257-point grid.

    Retains ALL FORMAT_ALONE strict-decode valid candidates without pre-filtering by the
    encoder model. Each candidate is independently tagged with `encoder_model_match`.
    When `include_payloads=True` (default), each candidate dict retains `payload: bytes`
    in memory for direct caller consumption.
    """
    t0 = time.perf_counter()
    props_b, raw_b, dec_flt = _validate_enumeration_inputs(props5, disk_raw, c3)
    enc_flt = _build_encoder_filter(dec_flt, encoder_filter)

    naive_out = probe.decode_raw_fixed(dec_flt, raw_b, c3) or b""
    naive_len = len(naive_out)
    naive_shortfall = c3 - naive_len

    by_plain_grid_indices: dict[bytes, list[int]] = {}
    grid_hits_c3 = 0
    for idx, pt in enumerate(GRID_257_POINTS):
        out = probe.decode_raw_fixed(dec_flt, raw_b + pt.to_bytes(4, "big"), c3)
        if out is not None and len(out) == c3:
            grid_hits_c3 += 1
            by_plain_grid_indices.setdefault(out, []).append(idx)

    candidates: list[dict[str, Any]] = []
    alone_distinct_plains: list[bytes] = []
    encoder_distinct_plains: list[bytes] = []

    for plain, grid_indices in by_plain_grid_indices.items():
        # Split grid hits for this plaintext into contiguous grid-index runs
        runs: list[list[int]] = []
        for gidx in grid_indices:
            if not runs or gidx != runs[-1][-1] + 1:
                runs.append([gidx])
            else:
                runs[-1].append(gidx)

        valid_runs: list[tuple[int, int, bytes]] = []
        for run in runs:
            lower = _find_lower_edge_in_bracket(dec_flt, raw_b, c3, plain, run[0])
            cand_t4 = lower.to_bytes(4, "big")
            out_a = probe.decode_alone_strict(props_b, raw_b + cand_t4, c3)
            if out_a != plain:
                continue
            upper = _find_upper_edge_in_bracket(dec_flt, raw_b, c3, plain, run[-1])
            valid_runs.append((lower, upper, cand_t4))

        if not valid_runs:
            continue

        alone_distinct_plains.append(plain)
        plain_sha256 = hashlib.sha256(plain).hexdigest()

        # Re-encode once per distinct FORMAT_ALONE-valid plaintext for secondary tagging
        reenc_raw = lzma.compress(plain, format=lzma.FORMAT_RAW, filters=[enc_flt])
        carry = probe.check_eos_carry_prefix(reenc_raw, raw_b)
        t_eos = (
            ((carry << 32) + int.from_bytes(reenc_raw[len(raw_b) : len(raw_b) + 4], "big"))
            if carry is not None
            else None
        )
        eos_extra = (len(reenc_raw) - (len(raw_b) + 4)) if carry is not None else None

        plain_matched_encoder = False
        for lower, upper, cand_t4 in valid_runs:
            enc_match = False
            if carry is not None and t_eos is not None:
                if carry == 0:
                    enc_match = lower <= t_eos < upper
                else:
                    enc_match = upper == 0x100000000 and (lower <= t_eos < lower + (1 << 32))

            if enc_match:
                plain_matched_encoder = True

            cand_entry: dict[str, Any] = {
                "tail4_hex": cand_t4.hex(),
                "plain_sha256": plain_sha256,
                "plain_len": len(plain),
                "encoder_model_match": enc_match,
                "encoder_model_eos_carry": carry,
                "encoder_model_t_eos_hex": f"0x{t_eos:09x}" if t_eos is not None else None,
                "encoder_model_eos_extra_bytes": eos_extra,
                "interval_start_hex": f"0x{lower:08x}",
                "interval_end_excl_hex": f"0x{upper:09x}",
                "interval_width": upper - lower,
            }
            if include_payloads:
                cand_entry["payload"] = plain
            candidates.append(cand_entry)

        if plain_matched_encoder:
            encoder_distinct_plains.append(plain)

    # Sort deterministically by ascending tail4 / interval_start
    candidates.sort(key=lambda c: int(c["tail4_hex"], 16))

    alone_common_len, alone_gain, alone_rem = _common_prefix_stats(
        alone_distinct_plains, naive_len, c3
    )
    enc_common_len, enc_gain, enc_rem = _common_prefix_stats(
        encoder_distinct_plains, naive_len, c3
    )

    enc_cand_count = sum(1 for c in candidates if c["encoder_model_match"])
    alone_distinct_count = len(alone_distinct_plains)
    enc_distinct_count = len(encoder_distinct_plains)

    raw_crc32 = zlib.crc32(raw_b) & 0xFFFFFFFF
    raw_sha256 = hashlib.sha256(raw_b).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "props_hex": props_b.hex(),
        "c3_uncompressed_size": c3,
        "c4_logical_compressed_size": len(props_b) + len(raw_b) + 4,
        "disk_raw_len": len(raw_b),
        "disk_raw_crc32": f"0x{raw_crc32:08x}",
        "disk_raw_sha256": raw_sha256,
        "naive_prefix_len": naive_len,
        "naive_shortfall_bytes": naive_shortfall,
        "grid_257_c3_hits": grid_hits_c3,
        "grid_257_distinct_plains": len(by_plain_grid_indices),
        "alone_valid_candidate_count": len(candidates),
        "alone_valid_distinct_plains": alone_distinct_count,
        "encoder_model_match_candidate_count": enc_cand_count,
        "encoder_model_match_distinct_plains": enc_distinct_count,
        "alone_unique": alone_distinct_count == 1,
        "encoder_model_unique": enc_distinct_count == 1,
        "classification": _classify_lzma_counts(alone_distinct_count, enc_distinct_count),
        "alone_common_prefix_len": alone_common_len,
        "alone_unambiguous_gain_bytes": alone_gain,
        "alone_remaining_ambiguous_bytes": alone_rem,
        "encoder_model_common_prefix_len": enc_common_len,
        "encoder_model_unambiguous_gain_bytes": enc_gain,
        "encoder_model_remaining_ambiguous_bytes": enc_rem,
        "candidates": candidates,
        "encoder_model_params": {
            "lc": enc_flt["lc"],
            "lp": enc_flt["lp"],
            "pb": enc_flt["pb"],
            "dict_size": enc_flt["dict_size"],
            "mode": probe.MODE_NAMES.get(enc_flt["mode"], str(enc_flt["mode"])),
            "mf": probe.MF_NAMES.get(enc_flt["mf"], str(enc_flt["mf"])),
            "nice_len": enc_flt["nice_len"],
            "depth": enc_flt["depth"],
        },
        "assumptions_and_scope": dict(MATHEMATICAL_ASSUMPTIONS),
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def _record_relpath(rec: emr.IndexRecord) -> str:
    return f"records/{rec.record_id:05d}_{rec.c0_key_hi:08x}_{rec.c1_key_lo:08x}.json"


def _expected_identity(
    rec: emr.IndexRecord,
    insp: emr.RecordInspection,
    disk_payload: bytes,
) -> dict[str, Any]:
    disk_sha256 = hashlib.sha256(disk_payload).hexdigest()
    disk_crc32 = f"0x{zlib.crc32(disk_payload) & 0xFFFFFFFF:08x}"
    return {
        "schema_version": SCHEMA_VERSION,
        "record_id": rec.record_id,
        "c0_key_hi": rec.c0_key_hi,
        "c1_key_lo": rec.c1_key_lo,
        "c2_crc32": rec.c2_crc32,
        "c3_uncompressed_size": rec.c3_uncompressed_size,
        "c4_logical_stored_size": rec.c4_logical_stored_size,
        "c5_payload_offset": rec.c5_payload_offset,
        "c6_reserved": rec.c6_reserved,
        "compression": insp.compression,
        "props_hex": insp.lzma_props_hex,
        "input_disk_payload_len": len(disk_payload),
        "input_disk_payload_crc32": disk_crc32,
        "input_disk_payload_sha256": disk_sha256,
    }


def _verify_existing_record(
    path: Path, expected_id: dict[str, Any]
) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8")
        doc = json.loads(raw_text)
    except Exception as exc:
        raise ResumeMismatchError(
            f"Existing record file is unreadable or corrupt JSON ({path}): {exc}"
        ) from exc

    if not isinstance(doc, dict):
        raise ResumeMismatchError(f"Existing record JSON is not an object: {path}")

    for field, exp_val in expected_id.items():
        actual_val = doc.get(field)
        if actual_val != exp_val:
            raise ResumeMismatchError(
                f"Resume input identity mismatch in {path} for field {field!r}: "
                f"existing={actual_val!r} != current={exp_val!r}"
            )
    if "candidates" not in doc or not isinstance(doc["candidates"], list):
        raise ResumeMismatchError(f"Existing record JSON missing 'candidates' list: {path}")
    return doc


def _atomic_write_json_no_overwrite(path: Path, payload: dict[str, Any]) -> None:
    """Crash-safe atomic write that refuses to overwrite an existing file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(f"Refusing to overwrite existing file: {path}")
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}"
    encoded = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with open(tmp_path, "xb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp_path, path)
        except FileExistsError as exc:
            raise FileExistsError(f"Refusing to overwrite existing file: {path}") from exc
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _atomic_write_json_replace(path: Path, payload: dict[str, Any]) -> None:
    """Crash-safe atomic write replacing summary file in --resume mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}"
    encoded = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with open(tmp_path, "xb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _build_record_document(
    archive_path: Path,
    rec: emr.IndexRecord,
    insp: emr.RecordInspection,
    disk_payload: bytes,
) -> dict[str, Any]:
    ident = _expected_identity(rec, insp, disk_payload)
    base: dict[str, Any] = {
        **ident,
        "c0_hex": f"0x{rec.c0_key_hi:08x}",
        "c1_hex": f"0x{rec.c1_key_lo:08x}",
        "c2_hex": f"0x{rec.c2_crc32:08x}",
        "archive_path": str(archive_path),
        "detected_type": insp.detected_type,
        "extension": insp.extension,
        "crc32_ok": insp.crc32_ok,
        "block_header_ok": insp.block_header_ok,
    }

    if not rec.is_compressed:
        naive_len = len(disk_payload)
        shortfall = rec.c3_uncompressed_size - naive_len
        base.update(
            {
                "status": "stored_uncompressed",
                "classification": "unresolved_stored_uncompressed",
                "naive_prefix_len": naive_len,
                "naive_shortfall_bytes": shortfall,
                "grid_257_c3_hits": 0,
                "grid_257_distinct_plains": 0,
                "alone_valid_candidate_count": 0,
                "alone_valid_distinct_plains": 0,
                "encoder_model_match_candidate_count": 0,
                "encoder_model_match_distinct_plains": 0,
                "alone_unique": False,
                "encoder_model_unique": False,
                "alone_common_prefix_len": naive_len,
                "alone_unambiguous_gain_bytes": 0,
                "alone_remaining_ambiguous_bytes": shortfall,
                "encoder_model_common_prefix_len": naive_len,
                "encoder_model_unambiguous_gain_bytes": 0,
                "encoder_model_remaining_ambiguous_bytes": shortfall,
                "candidates": [],
                "elapsed_seconds": 0.0,
            }
        )
        return base

    enum_res = enumerate_candidates(
        disk_payload[:5],
        disk_payload[5:],
        rec.c3_uncompressed_size,
        include_payloads=False,
    )
    base.update(
        {
            "status": "lzma_enumerated",
            "classification": enum_res["classification"],
            "naive_prefix_len": enum_res["naive_prefix_len"],
            "naive_shortfall_bytes": enum_res["naive_shortfall_bytes"],
            "grid_257_c3_hits": enum_res["grid_257_c3_hits"],
            "grid_257_distinct_plains": enum_res["grid_257_distinct_plains"],
            "alone_valid_candidate_count": enum_res["alone_valid_candidate_count"],
            "alone_valid_distinct_plains": enum_res["alone_valid_distinct_plains"],
            "encoder_model_match_candidate_count": enum_res["encoder_model_match_candidate_count"],
            "encoder_model_match_distinct_plains": enum_res["encoder_model_match_distinct_plains"],
            "alone_unique": enum_res["alone_unique"],
            "encoder_model_unique": enum_res["encoder_model_unique"],
            "alone_common_prefix_len": enum_res["alone_common_prefix_len"],
            "alone_unambiguous_gain_bytes": enum_res["alone_unambiguous_gain_bytes"],
            "alone_remaining_ambiguous_bytes": enum_res["alone_remaining_ambiguous_bytes"],
            "encoder_model_common_prefix_len": enum_res["encoder_model_common_prefix_len"],
            "encoder_model_unambiguous_gain_bytes": enum_res["encoder_model_unambiguous_gain_bytes"],
            "encoder_model_remaining_ambiguous_bytes": enum_res["encoder_model_remaining_ambiguous_bytes"],
            "candidates": enum_res["candidates"],
            "elapsed_seconds": enum_res["elapsed_seconds"],
        }
    )
    return base


def _aggregate_records(docs: list[dict[str, Any]]) -> dict[str, Any]:
    by_type: dict[str, dict[str, Any]] = {}
    class_counts: collections.Counter[str] = collections.Counter()

    total_naive_shortfall = 0
    total_alone_gain = 0
    total_alone_remaining = 0
    total_enc_gain = 0
    total_enc_remaining = 0
    total_elapsed = 0.0
    total_disk_bytes = 0
    lzma_count = 0
    stored_count = 0

    alone_unique_total = 0
    encoder_unique_total = 0
    encoder_only_unique_total = 0
    alone_multi_total = 0
    encoder_multi_total = 0
    unresolved_total = 0

    for d in docs:
        dtype = d["detected_type"]
        cls = d["classification"]
        class_counts[cls] += 1

        is_lzma = d["compression"] == "lzma"
        if is_lzma:
            lzma_count += 1
        else:
            stored_count += 1

        a_cnt = d["alone_valid_distinct_plains"]
        e_cnt = d["encoder_model_match_distinct_plains"]

        if a_cnt == 1:
            alone_unique_total += 1
        elif a_cnt > 1:
            alone_multi_total += 1

        if e_cnt == 1:
            encoder_unique_total += 1
            if a_cnt > 1:
                encoder_only_unique_total += 1
        elif e_cnt > 1:
            encoder_multi_total += 1

        if (not is_lzma) or a_cnt == 0:
            unresolved_total += 1

        total_naive_shortfall += d["naive_shortfall_bytes"]
        total_alone_gain += d["alone_unambiguous_gain_bytes"]
        total_alone_remaining += d["alone_remaining_ambiguous_bytes"]
        total_enc_gain += d["encoder_model_unambiguous_gain_bytes"]
        total_enc_remaining += d["encoder_model_remaining_ambiguous_bytes"]
        total_elapsed += float(d["elapsed_seconds"])
        total_disk_bytes += int(d["input_disk_payload_len"])

        tb = by_type.setdefault(
            dtype,
            {
                "total": 0,
                "lzma": 0,
                "stored": 0,
                "alone_unique": 0,
                "encoder_model_unique": 0,
                "alone_multi_encoder_unique": 0,
                "alone_multi_encoder_multi": 0,
                "alone_multi_encoder_zero": 0,
                "alone_unique_encoder_mismatch": 0,
                "unresolved_lzma_zero": 0,
                "unresolved_stored": 0,
                "naive_shortfall_bytes": 0,
                "alone_unambiguous_gain_bytes": 0,
                "alone_remaining_ambiguous_bytes": 0,
                "encoder_model_unambiguous_gain_bytes": 0,
                "encoder_model_remaining_ambiguous_bytes": 0,
                "disk_payload_bytes": 0,
                "elapsed_seconds": 0.0,
            },
        )
        tb["total"] += 1
        tb["lzma" if is_lzma else "stored"] += 1
        if a_cnt == 1:
            tb["alone_unique"] += 1
        if e_cnt == 1:
            tb["encoder_model_unique"] += 1
        if cls == "alone_multi_encoder_unique":
            tb["alone_multi_encoder_unique"] += 1
        elif cls == "alone_multi_encoder_multi":
            tb["alone_multi_encoder_multi"] += 1
        elif cls == "alone_multi_encoder_zero":
            tb["alone_multi_encoder_zero"] += 1
        elif cls == "alone_unique_encoder_mismatch":
            tb["alone_unique_encoder_mismatch"] += 1
        elif cls == "unresolved_lzma_zero_candidates":
            tb["unresolved_lzma_zero"] += 1
        elif cls == "unresolved_stored_uncompressed":
            tb["unresolved_stored"] += 1
        tb["naive_shortfall_bytes"] += d["naive_shortfall_bytes"]
        tb["alone_unambiguous_gain_bytes"] += d["alone_unambiguous_gain_bytes"]
        tb["alone_remaining_ambiguous_bytes"] += d["alone_remaining_ambiguous_bytes"]
        tb["encoder_model_unambiguous_gain_bytes"] += d["encoder_model_unambiguous_gain_bytes"]
        tb["encoder_model_remaining_ambiguous_bytes"] += d["encoder_model_remaining_ambiguous_bytes"]
        tb["disk_payload_bytes"] += int(d["input_disk_payload_len"])
        tb["elapsed_seconds"] = round(tb["elapsed_seconds"] + float(d["elapsed_seconds"]), 4)

    return {
        "completed_records": len(docs),
        "lzma_records": lzma_count,
        "stored_records": stored_count,
        "alone_unique_count": alone_unique_total,
        "encoder_model_unique_count": encoder_unique_total,
        "alone_multi_but_encoder_unique_count": encoder_only_unique_total,
        "alone_multi_candidate_count": alone_multi_total,
        "encoder_model_multi_candidate_count": encoder_multi_total,
        "unresolved_count": unresolved_total,
        "classification_counts": dict(sorted(class_counts.items())),
        "total_naive_shortfall_bytes": total_naive_shortfall,
        "total_alone_unambiguous_gain_bytes": total_alone_gain,
        "total_alone_remaining_ambiguous_bytes": total_alone_remaining,
        "total_encoder_model_unambiguous_gain_bytes": total_enc_gain,
        "total_encoder_model_remaining_ambiguous_bytes": total_enc_remaining,
        "total_disk_payload_bytes": total_disk_bytes,
        "sum_record_elapsed_seconds": round(total_elapsed, 4),
        "by_type": dict(sorted(by_type.items())),
    }


def _check_safe_output_dir(archive_path: Path, output_dir: Path) -> Path:
    out_root = output_dir.resolve()
    arc_dir = archive_path.resolve().parent
    if out_root == arc_dir or arc_dir in out_root.parents:
        raise ValueError(
            f"Refusing to write output inside the source archive directory: "
            f"output_dir={out_root}, archive_dir={arc_dir}"
        )
    # Extra guardrail against accidentally targeting live MyHeroes client folder
    if str(out_root).lower().startswith(r"d:\myheroes"):
        raise ValueError(f"Refusing to write inside client directory: {out_root}")
    return out_root


def recover_archive_batch(
    archive_path: Path,
    output_dir: Path,
    *,
    record_ids: set[int] | None = None,
    types: set[str] | None = None,
    process_all: bool = False,
    resume: bool = False,
    max_seconds: float | None = None,
    summary_name: str = "summary.json",
) -> dict[str, Any]:
    """Run resumable, no-overwrite batch LZMA tail4 candidate recovery on a PF01 archive."""
    t_run_start = time.perf_counter()

    if not archive_path.is_file():
        raise FileNotFoundError(f"Archive file not found: {archive_path}")
    if record_ids is None and types is None and not process_all:
        raise ValueError("Must specify at least one of record_ids (--records), types (--types), or process_all (--all)")
    if max_seconds is not None and (isinstance(max_seconds, bool) or max_seconds <= 0):
        raise ValueError(f"max_seconds must be > 0, got {max_seconds!r}")

    out_root = _check_safe_output_dir(archive_path, output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    summary_path = emr.safe_resolve_child(out_root, summary_name)

    if not resume and summary_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing summary file without --resume: {summary_path}"
        )

    norm_types = {t.strip().lower() for t in types if t.strip()} if types is not None else None

    selected_docs: list[dict[str, Any]] = []
    resumed_count = 0
    newly_processed_count = 0
    stopped_due_to_deadline = False
    remaining_selected_ids: list[int] = []
    archive_type_histogram: collections.Counter[str] = collections.Counter()

    with open(archive_path, "rb") as fh:
        info, records, _ = emr.parse_archive_index(fh, archive_path)
        if not info.index_crc32_ok:
            raise ArchiveIntegrityError(
                f"Archive index CRC32 mismatch: expected={info.index_crc32_expected}, "
                f"actual={info.index_crc32_actual}"
            )

        if record_ids is not None:
            bad_ids = [rid for rid in record_ids if rid < 0 or rid >= len(records)]
            if bad_ids:
                raise ValueError(
                    f"Record IDs out of bounds [0..{len(records) - 1}]: {sorted(bad_ids)[:5]}"
                )

        # First pass: select target records and check existing files if non-resume
        targets: list[tuple[emr.IndexRecord, emr.RecordInspection, bytes, Path]] = []
        for rec in records:
            if record_ids is not None and rec.record_id not in record_ids:
                continue
            insp, _, disk_payload = emr.read_and_inspect_record(
                fh, rec, info.index_offset, decode_payload=True
            )
            archive_type_histogram[insp.detected_type] += 1
            if norm_types is not None and insp.detected_type.lower() not in norm_types:
                continue

            if not insp.crc32_ok or not insp.block_header_ok:
                raise ArchiveIntegrityError(
                    f"Record {rec.record_id} failed integrity check before scan: "
                    f"crc32_ok={insp.crc32_ok}, block_header_ok={insp.block_header_ok}"
                )

            rec_path = emr.safe_resolve_child(out_root, _record_relpath(rec))
            if not resume and rec_path.exists():
                raise FileExistsError(
                    f"Refusing to overwrite existing record file without --resume: {rec_path}"
                )
            targets.append((rec, insp, disk_payload, rec_path))

    # Second pass: process selected records with soft deadline and atomic writes
    for idx, (rec, insp, disk_payload, rec_path) in enumerate(targets):
        if rec_path.exists():
            # Only reachable in resume=True mode (non-resume failed above)
            ident = _expected_identity(rec, insp, disk_payload)
            existing_doc = _verify_existing_record(rec_path, ident)
            selected_docs.append(existing_doc)
            resumed_count += 1
            continue

        if max_seconds is not None and (time.perf_counter() - t_run_start) >= max_seconds:
            stopped_due_to_deadline = True
            remaining_selected_ids = [t[0].record_id for t in targets[idx:]]
            break

        doc = _build_record_document(archive_path, rec, insp, disk_payload)
        _atomic_write_json_no_overwrite(rec_path, doc)
        selected_docs.append(doc)
        newly_processed_count += 1

    # Also aggregate all completed records currently present in output_dir/records/
    records_dir = out_root / "records"
    all_dir_docs: list[dict[str, Any]] = []
    if records_dir.is_dir():
        for fp in sorted(records_dir.glob("*.json")):
            all_dir_docs.append(json.loads(fp.read_text(encoding="utf-8")))

    wall_elapsed = round(time.perf_counter() - t_run_start, 4)
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "tools/recover_myhero_lzma_candidates.py",
        "archive_path": str(archive_path),
        "archive_total_records": info.primary_count,
        "output_dir": str(out_root),
        "run_config": {
            "records_filter_count": len(record_ids) if record_ids is not None else None,
            "types_filter": sorted(norm_types) if norm_types is not None else None,
            "process_all": process_all,
            "resume": resume,
            "max_seconds": max_seconds,
        },
        "run_progress": {
            "selected_records": len(targets),
            "completed_in_selection": len(selected_docs),
            "resumed_records": resumed_count,
            "newly_processed_records": newly_processed_count,
            "remaining_unprocessed_records": len(remaining_selected_ids),
            "remaining_record_ids_sample": remaining_selected_ids[:20],
            "stopped_due_to_deadline": stopped_due_to_deadline,
            "wall_elapsed_seconds": wall_elapsed,
        },
        "selection_summary": _aggregate_records(selected_docs),
        "output_dir_all_records_summary": _aggregate_records(all_dir_docs),
        "assumptions_and_scope": dict(MATHEMATICAL_ASSUMPTIONS),
    }

    if resume:
        _atomic_write_json_replace(summary_path, summary)
    else:
        _atomic_write_json_no_overwrite(summary_path, summary)

    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Resumable, no-overwrite LZMA1 tail4 candidate enumerator for MyHero PF01 Resource.data."
        )
    )
    parser.add_argument(
        "-i",
        "--archive",
        "--input",
        dest="archive",
        type=Path,
        default=DEFAULT_ARCHIVE,
        help=f"Read-only path to PF01 Resource.data (default: {DEFAULT_ARCHIVE}).",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        required=True,
        help="Artifact output directory (must not be inside the source archive/client directory).",
    )
    parser.add_argument(
        "--records",
        default=None,
        help="Comma-separated record indices/ranges, e.g. '115,678,5569,5819' or '0-99'.",
    )
    parser.add_argument(
        "--types",
        default=None,
        help="Comma-separated detected types (via extract_myhero_resources), e.g. 'lua,xml,tblx'.",
    )
    parser.add_argument(
        "--all",
        dest="process_all",
        action="store_true",
        help="Select all records in the archive.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Verify input identity of existing per-record JSONs and continue unprocessed records.",
    )
    parser.add_argument(
        "--max-seconds",
        type=float,
        default=None,
        help="Soft wall-clock deadline in seconds; stops cleanly after finishing the active record.",
    )
    parser.add_argument(
        "--summary-name",
        default="summary.json",
        help="Summary JSON filename inside --output-dir (default: summary.json).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.archive.is_file():
        print(f"Error: archive not found: {args.archive}", file=sys.stderr)
        return 2
    if args.records is None and args.types is None and not args.process_all:
        parser.error("Specify at least one of --records, --types, or --all.")

    try:
        record_ids: set[int] | None = None
        if args.records is not None:
            with open(args.archive, "rb") as fh:
                info, _, _ = emr.parse_archive_index(fh, args.archive)
            record_ids = emr.parse_record_filter(args.records, info.primary_count)

        types_set: set[str] | None = None
        if args.types is not None:
            types_set = {t.strip().lower() for t in args.types.split(",") if t.strip()}
            if not types_set:
                raise ValueError("--types was provided but contained no valid type names")

        summary = recover_archive_batch(
            args.archive,
            args.output_dir,
            record_ids=record_ids,
            types=types_set,
            process_all=args.process_all,
            resume=args.resume,
            max_seconds=args.max_seconds,
            summary_name=args.summary_name,
        )
    except (FileExistsError, FileNotFoundError, ValueError, TypeError, RecoveryError, emr.ArchiveFormatError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    prog = summary["run_progress"]
    sel = summary["selection_summary"]
    print(
        f"Done ({prog['wall_elapsed_seconds']:.2f}s): "
        f"selected={prog['selected_records']}, completed={prog['completed_in_selection']} "
        f"(resumed={prog['resumed_records']}, new={prog['newly_processed_records']}, "
        f"remaining={prog['remaining_unprocessed_records']}, "
        f"deadline_stop={prog['stopped_due_to_deadline']})"
    )
    print(
        f"Distribution (selection): alone_unique={sel['alone_unique_count']}, "
        f"encoder_model_unique={sel['encoder_model_unique_count']} "
        f"(alone_multi_but_encoder_unique={sel['alone_multi_but_encoder_unique_count']}), "
        f"alone_multi={sel['alone_multi_candidate_count']}, "
        f"encoder_multi={sel['encoder_model_multi_candidate_count']}, "
        f"unresolved={sel['unresolved_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
