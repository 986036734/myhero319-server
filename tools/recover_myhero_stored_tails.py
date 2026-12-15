"""Recover the 4 stripped tail bytes of stored (uncompressed) MyHero archive records.

The original ``Resource.data`` index records logical stored size ``c4`` but the disk
payload only holds ``c4 - 4`` bytes.  For a stored record the last four logical bytes
are therefore absent from the file.  This module reconstructs those four bytes only
when the surviving prefix carries a checksum that *pins* them exactly:

* PNG  - every complete chunk CRC validates and the prefix ends exactly after the
         ``IEND`` chunk length+type, so the missing 4 bytes are the ``IEND`` CRC and
         ``zlib.crc32(b"IEND")`` determines them.
* Ogg  - every complete page CRC validates and the final page is short by exactly
         four body bytes while its header (including the CRC field) is present.  The
         Ogg CRC is non-reflected (poly 0x04C11DB7, init 0, no final xor); the four
         unknown bytes induce a 32x32 GF(2) linear map on the page CRC, which is
         inverted to hit the CRC stored in the page header.

Anything without such a constraint (JPEG, XML, Ogre skeleton, or an Ogg/PNG layout
outside the two shapes above) stays ``unresolved``; nothing is guessed.  A
byte-exact, length-identical loose original under the game directory is also
accepted as evidence because it is the original bytes, not an inference.

The recovered tail is a *checksum* reconstruction: it is the unique 4-byte suffix
consistent with the surviving prefix and its checksums.  That is a correctness
constraint, not cryptographic authenticity.

CLI (read-only on the archive, never overwrites an existing output directory)::

    python tools/recover_myhero_stored_tails.py --record-id 134
    python tools/recover_myhero_stored_tails.py --output-dir artifacts/myhero_stored_tail_recovery_v1
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
OGG_CAPTURE = b"OggS"
OGG_HEADER_MIN_SIZE = 27
OGG_CRC_OFFSET = 22
OGG_POLY = 0x04C11DB7
OGG_EOS_FLAG = 0x04
MISSING_TAIL_BYTES = 4

STATUS_RECOVERED = "recovered"
STATUS_UNRESOLVED = "unresolved"
STATUS_REJECTED = "rejected"

METHOD_PNG_IEND = "png_iend_crc32"
METHOD_OGG_PAGE = "ogg_last_page_crc32_linear_solve"
METHOD_LOOSE = "loose_file_exact_bytes"

# A reason is "rejected" when the surviving bytes contradict the format's own checks;
# it stays "unresolved" when the format simply carries no constraint on the gap.
REJECTED_REASONS = frozenset(
    {
        "png_existing_chunk_crc_mismatch",
        "png_first_chunk_is_not_ihdr",
        "png_chunk_chain_inconsistent",
        "png_recovered_file_failed_validation",
        "ogg_prior_page_crc_mismatch",
        "ogg_page_sequence_or_serial_gap",
        "ogg_last_page_header_incomplete_crc_field_missing",
        "ogg_last_page_empty_lacing_table",
        "ogg_last_page_missing_end_of_stream_flag",
        "ogg_final_segment_continues_past_eos_page",
        "ogg_page_crc_system_not_unique",
        "ogg_page_crc_system_inconsistent",
        "ogg_page_crc_solution_failed_verification",
        "ogg_recovered_file_failed_validation",
        "ogg_capture_pattern_missing",
        "ogg_unsupported_version",
    }
)
REJECTED_REASON_PREFIXES = ("tail_gap_is_", "ogg_last_page_gap_is_")


def _status_for_reason(reason: str | None) -> str:
    if reason is None:
        return STATUS_UNRESOLVED
    if reason in REJECTED_REASONS or reason.startswith(REJECTED_REASON_PREFIXES):
        return STATUS_REJECTED
    return STATUS_UNRESOLVED


def _build_ogg_crc_table() -> tuple[int, ...]:
    table = []
    for index in range(256):
        value = index << 24
        for _ in range(8):
            if value & 0x80000000:
                value = ((value << 1) ^ OGG_POLY) & 0xFFFFFFFF
            else:
                value = (value << 1) & 0xFFFFFFFF
        table.append(value)
    return tuple(table)


OGG_CRC_TABLE = _build_ogg_crc_table()


def ogg_crc_chain(state: int, data: bytes) -> int:
    """Continue a non-reflected Ogg CRC32 (poly 0x04C11DB7, init 0) over ``data``."""
    table = OGG_CRC_TABLE
    for byte in data:
        state = ((state << 8) & 0xFFFFFFFF) ^ table[((state >> 24) ^ byte) & 0xFF]
    return state


def ogg_crc(data: bytes) -> int:
    return ogg_crc_chain(0, data)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_type(prefix: bytes) -> str:
    if prefix.startswith(PNG_SIGNATURE):
        return "png"
    if prefix.startswith(OGG_CAPTURE):
        return "ogg"
    if prefix.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if b"[Serializer_v1.10]" in prefix[:64]:
        return "ogre_skeleton"
    stripped = prefix.lstrip()
    if stripped.startswith(b"<"):
        return "xml"
    return "unknown"


def _check(checks: list[dict], name: str, ok: bool, detail=None) -> bool:
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    return bool(ok)


def _result(
    *,
    status: str,
    detected_type: str,
    expected_size: int,
    prefix: bytes,
    tail: bytes | None,
    method: str | None,
    checks: list[dict],
    evidence: dict,
    reason: str | None,
) -> dict:
    payload = prefix + tail if tail is not None else None
    return {
        "status": status,
        "method": method,
        "detected_type": detected_type,
        "expected_size": expected_size,
        "prefix_size": len(prefix),
        "prefix_sha256": sha256_hex(prefix),
        "missing_bytes": expected_size - len(prefix),
        "tail4_hex": tail.hex() if tail is not None else None,
        "full_size": len(payload) if payload is not None else None,
        "full_sha256": sha256_hex(payload) if payload is not None else None,
        "checks": checks,
        "evidence": evidence,
        "unresolved_reason": reason,
    }


def _scan_png(blob: bytes) -> dict:
    """Walk the PNG chunk chain; report CRC results and where the chain stops."""
    scan = {
        "signature_ok": blob.startswith(PNG_SIGNATURE),
        "chunks": [],
        "crc_failures": [],
        "truncated": None,
        "end_offset": len(PNG_SIGNATURE) if blob.startswith(PNG_SIGNATURE) else 0,
        "first_chunk_type": None,
    }
    if not scan["signature_ok"]:
        return scan

    pos = len(PNG_SIGNATURE)
    while pos < len(blob):
        if pos + 8 > len(blob):
            scan["truncated"] = {
                "offset": pos,
                "type": None,
                "length": None,
                "available": len(blob) - pos,
            }
            scan["end_offset"] = pos
            return scan
        length = struct.unpack_from(">I", blob, pos)[0]
        ctype = blob[pos + 4 : pos + 8]
        if pos + 12 + length > len(blob):
            scan["truncated"] = {
                "offset": pos,
                "type": ctype.decode("latin-1"),
                "type_hex": ctype.hex(),
                "length": length,
                "available": len(blob) - pos,
            }
            scan["end_offset"] = pos
            return scan
        stored_crc = struct.unpack_from(">I", blob, pos + 8 + length)[0]
        calc_crc = zlib.crc32(blob[pos + 4 : pos + 8 + length]) & 0xFFFFFFFF
        ok = calc_crc == stored_crc
        if not ok:
            scan["crc_failures"].append(
                {
                    "offset": pos,
                    "type": ctype.decode("latin-1"),
                    "stored": f"0x{stored_crc:08x}",
                    "calculated": f"0x{calc_crc:08x}",
                }
            )
        scan["chunks"].append(
            {
                "offset": pos,
                "type": ctype.decode("latin-1"),
                "length": length,
                "crc_ok": ok,
                "crc": f"0x{stored_crc:08x}",
            }
        )
        if scan["first_chunk_type"] is None:
            scan["first_chunk_type"] = ctype.decode("latin-1")
        pos += 12 + length
        scan["end_offset"] = pos
        if ctype == b"IEND":
            break
    return scan


def _png_chain_ok(scan: dict) -> bool:
    return (
        scan["signature_ok"]
        and not scan["crc_failures"]
        and scan["truncated"] is None
        and scan["first_chunk_type"] == "IHDR"
        and bool(scan["chunks"])
        and scan["chunks"][-1]["type"] == "IEND"
        and scan["chunks"][-1]["length"] == 0
    )


def _recover_png(prefix: bytes, expected_size: int, checks: list[dict]) -> tuple[dict, str | None]:
    scan = _scan_png(prefix)
    evidence = {
        "chunk_count": len(scan["chunks"]),
        "first_chunk": scan["chunks"][0]["type"] if scan["chunks"] else None,
        "last_complete_chunk": scan["chunks"][-1]["type"] if scan["chunks"] else None,
        "chunk_crc_failures": scan["crc_failures"],
        "truncated_chunk": scan["truncated"],
        "chunk_chain_end_offset": scan["end_offset"],
    }
    if not _check(checks, "png_signature", scan["signature_ok"]):
        return evidence, "png_signature_missing"
    if not _check(checks, "png_existing_chunk_crcs", not scan["crc_failures"], scan["crc_failures"]):
        return evidence, "png_existing_chunk_crc_mismatch"
    if not _check(
        checks,
        "png_first_chunk_ihdr",
        scan["first_chunk_type"] == "IHDR",
        scan["chunks"][0] if scan["chunks"] else None,
    ):
        return evidence, "png_first_chunk_is_not_ihdr"
    truncated = scan["truncated"]
    if truncated is None:
        return evidence, "png_missing_bytes_are_not_the_iend_crc"
    evidence["truncated_chunk"] = truncated
    exact_iend_crc = (
        truncated.get("type") == "IEND"
        and truncated.get("length") == 0
        and truncated.get("available") == 8
    )
    if not _check(checks, "png_truncated_chunk_is_bare_iend_header", exact_iend_crc, truncated):
        return evidence, "png_tail_gap_is_not_a_bare_iend_crc"
    if not _check(
        checks,
        "png_chunk_chain_covers_prefix",
        scan["end_offset"] == truncated["offset"],
        {"end_offset": scan["end_offset"], "truncated_offset": truncated["offset"]},
    ):
        return evidence, "png_chunk_chain_inconsistent"

    tail = struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    evidence["iend_crc32"] = f"0x{struct.unpack('>I', tail)[0]:08x}"

    full_scan = _scan_png(prefix + tail)
    full_ok = _png_chain_ok(full_scan) and full_scan["end_offset"] == expected_size
    _check(
        checks,
        "png_recovered_file_validates",
        full_ok,
        {
            "chunk_count": len(full_scan["chunks"]),
            "end_offset": full_scan["end_offset"],
            "crc_failures": full_scan["crc_failures"],
            "truncated": full_scan["truncated"],
        },
    )
    if not full_ok:
        return evidence, "png_recovered_file_failed_validation"
    return evidence, None


def _scan_ogg(blob: bytes) -> tuple[list[dict], dict | None, dict | None]:
    """Walk Ogg pages.  Returns (complete_pages, truncated_page, format_error)."""
    pages: list[dict] = []
    pos = 0
    while pos < len(blob):
        if pos + OGG_HEADER_MIN_SIZE > len(blob):
            return pages, {
                "offset": pos,
                "available": len(blob) - pos,
                "header_complete": False,
                "shortfall": None,
            }, None
        if blob[pos : pos + 4] != OGG_CAPTURE:
            return pages, None, {
                "offset": pos,
                "reason": "ogg_capture_pattern_missing",
                "bytes": blob[pos : pos + 8].hex(),
            }
        version = blob[pos + 4]
        if version != 0:
            return pages, None, {
                "offset": pos,
                "reason": "ogg_unsupported_version",
                "version": version,
            }
        page = {
            "index": len(pages),
            "offset": pos,
            "flags": blob[pos + 5],
            "granule_position": struct.unpack_from("<q", blob, pos + 6)[0],
            "serial": struct.unpack_from("<I", blob, pos + 14)[0],
            "sequence": struct.unpack_from("<I", blob, pos + 18)[0],
            "crc_target": struct.unpack_from("<I", blob, pos + OGG_CRC_OFFSET)[0],
            "segment_count": blob[pos + 26],
        }
        nseg = page["segment_count"]
        header_end = pos + OGG_HEADER_MIN_SIZE + nseg
        page["header_end"] = header_end
        if header_end > len(blob):
            return pages, {
                "offset": pos,
                "available": len(blob) - pos,
                "header_complete": False,
                "segment_count": nseg,
                "shortfall": None,
            }, None
        lacing = blob[pos + OGG_HEADER_MIN_SIZE : header_end]
        body_len = sum(lacing)
        page["lacing"] = list(lacing)
        page["body_len"] = body_len
        page["page_end"] = header_end + body_len
        if page["page_end"] <= len(blob):
            body = blob[pos:page["page_end"]]
            crc_actual = ogg_crc(
                body[:OGG_CRC_OFFSET] + b"\x00\x00\x00\x00" + body[OGG_CRC_OFFSET + 4 :]
            )
            page["crc_ok"] = crc_actual == page["crc_target"]
            page["crc_calculated"] = f"0x{crc_actual:08x}"
            pages.append(page)
            pos = page["page_end"]
        else:
            page["header_complete"] = True
            page["shortfall"] = page["page_end"] - len(blob)
            page["crc_ok"] = None
            return pages, page, None
    return pages, None, None


def solve_ogg_tail4(page_state: int, target_crc: int) -> dict:
    """Invert the 32x32 GF(2) map from the 4 missing bytes to the page CRC.

    ``page_state`` is the Ogg CRC state after every present byte of the page (CRC
    field zeroed); the last four body bytes are unknown.  Returns
    ``{"ok", "tail", "rank", "consistent", "reason"}``.
    """
    zero_run = ogg_crc_chain(page_state, b"\x00\x00\x00\x00")
    deltas = []
    for bit in range(32):
        scratch = bytearray(4)
        scratch[bit // 8] = 1 << (7 - (bit % 8))
        deltas.append(ogg_crc_chain(page_state, bytes(scratch)) ^ zero_run)
    rhs = target_crc ^ zero_run

    rows = []
    for out_bit in range(32):
        mask = 0
        for bit in range(32):
            if (deltas[bit] >> out_bit) & 1:
                mask |= 1 << bit
        rows.append((((rhs >> out_bit) & 1) << 32) | mask)

    rank = 0
    pivot_columns: list[int] = []
    for column in range(32):
        pivot = None
        for index in range(rank, len(rows)):
            if (rows[index] >> column) & 1:
                pivot = index
                break
        if pivot is None:
            continue
        rows[rank], rows[pivot] = rows[pivot], rows[rank]
        for index in range(len(rows)):
            if index != rank and ((rows[index] >> column) & 1):
                rows[index] ^= rows[rank]
        pivot_columns.append(column)
        rank += 1

    for row in rows:
        if (row & 0xFFFFFFFF) == 0 and (row >> 32) & 1:
            return {
                "ok": False,
                "tail": None,
                "rank": rank,
                "consistent": False,
                "reason": "ogg_page_crc_system_inconsistent",
            }
    if rank < 32:
        return {
            "ok": False,
            "tail": None,
            "rank": rank,
            "consistent": True,
            "reason": "ogg_page_crc_system_not_unique",
        }

    solution = 0
    for index, column in enumerate(pivot_columns):
        if (rows[index] >> 32) & 1:
            solution |= 1 << column
    tail = bytes(
        sum(((solution >> (byte * 8 + bit)) & 1) << (7 - bit) for bit in range(8))
        for byte in range(4)
    )
    verified = ogg_crc_chain(page_state, tail) == target_crc
    return {
        "ok": verified,
        "tail": tail if verified else None,
        "rank": rank,
        "consistent": True,
        "reason": None if verified else "ogg_page_crc_solution_failed_verification",
    }


def _recover_ogg(prefix: bytes, expected_size: int, checks: list[dict]) -> tuple[dict, str | None]:
    pages, truncated, format_error = _scan_ogg(prefix)
    evidence = {
        "complete_page_count": len(pages),
        "prior_page_crc_failures": [p for p in pages if not p.get("crc_ok")],
        "truncated_page": truncated,
        "format_error": format_error,
    }
    if not prefix.startswith(OGG_CAPTURE):
        return evidence, "ogg_capture_pattern_missing"
    if format_error is not None:
        _check(checks, "ogg_page_structure", False, format_error)
        return evidence, format_error["reason"]
    if not _check(checks, "ogg_prior_page_crcs", not evidence["prior_page_crc_failures"], evidence["prior_page_crc_failures"]):
        return evidence, "ogg_prior_page_crc_mismatch"
    sequence_ok = all(
        pages[i]["sequence"] == pages[0]["sequence"] + i
        and pages[i]["serial"] == pages[0]["serial"]
        for i in range(len(pages))
    )
    if not _check(
        checks,
        "ogg_prior_page_sequence",
        sequence_ok,
        [
            {"index": p["index"], "sequence": p["sequence"], "serial": p["serial"]}
            for p in pages[-3:]
        ],
    ):
        return evidence, "ogg_page_sequence_or_serial_gap"
    if truncated is None:
        return evidence, "ogg_missing_bytes_are_outside_the_last_page_body"
    if not truncated.get("header_complete"):
        _check(checks, "ogg_last_page_header_complete", False, truncated)
        return evidence, "ogg_last_page_header_incomplete_crc_field_missing"

    shortfall = truncated["shortfall"]
    if not _check(checks, "ogg_last_page_gap_is_four_body_bytes", shortfall == MISSING_TAIL_BYTES, {"shortfall": shortfall}):
        return evidence, f"ogg_last_page_gap_is_{shortfall}_bytes_not_4"
    if not _check(checks, "ogg_last_page_has_segments", truncated["segment_count"] > 0, truncated["segment_count"]):
        return evidence, "ogg_last_page_empty_lacing_table"
    if not _check(
        checks,
        "ogg_last_page_is_end_of_stream",
        bool(truncated["flags"] & OGG_EOS_FLAG),
        {"flags": truncated["flags"]},
    ):
        return evidence, "ogg_last_page_missing_end_of_stream_flag"
    if not _check(
        checks,
        "ogg_last_segment_terminates_on_eos_page",
        truncated["lacing"][-1] < 255,
        {"last_lacing": truncated["lacing"][-1], "segment_count": truncated["segment_count"]},
    ):
        return evidence, "ogg_final_segment_continues_past_eos_page"

    page_start = truncated["offset"]
    page_present = (
        prefix[page_start : page_start + OGG_CRC_OFFSET]
        + b"\x00\x00\x00\x00"
        + prefix[page_start + OGG_CRC_OFFSET + 4 :]
    )
    state = ogg_crc(page_present)
    solved = solve_ogg_tail4(state, truncated["crc_target"])
    evidence.update(
        {
            "last_page_offset": page_start,
            "last_page_sequence": truncated["sequence"],
            "last_page_granule_position": truncated["granule_position"],
            "last_page_segments": truncated["segment_count"],
            "last_page_body_len": truncated["body_len"],
            "last_page_crc_target": f"0x{truncated['crc_target']:08x}",
            "crc_prefix_state": f"0x{state:08x}",
            "linear_system_rank": solved["rank"],
            "linear_system_consistent": solved["consistent"],
        }
    )
    if not _check(
        checks,
        "ogg_crc_linear_system_unique",
        solved["ok"],
        {
            "ok": solved["ok"],
            "rank": solved["rank"],
            "consistent": solved["consistent"],
            "reason": solved["reason"],
        },
    ):
        return evidence, solved["reason"] or "ogg_crc_solve_failed"

    tail = solved["tail"]
    evidence["solved_tail4_hex"] = tail.hex()
    full_pages, full_truncated, full_error = _scan_ogg(prefix + tail)
    full_ok = (
        full_error is None
        and full_truncated is None
        and len(full_pages) == len(pages) + 1
        and all(p.get("crc_ok") for p in full_pages)
        and full_pages[-1]["page_end"] == expected_size
    )
    _check(
        checks,
        "ogg_recovered_file_validates",
        full_ok,
        {
            "page_count": len(full_pages),
            "error": full_error,
            "truncated": full_truncated,
            "last_page_crc_ok": full_pages[-1]["crc_ok"] if full_pages else None,
            "end_offset": full_pages[-1]["page_end"] if full_pages else None,
        },
    )
    if not full_ok:
        return evidence, "ogg_recovered_file_failed_validation"
    return evidence, None


def recover_stored_tail(
    prefix: bytes,
    expected_size: int,
    *,
    loose_candidate: bytes | None = None,
) -> dict:
    """Recover the four missing tail bytes of one stored archive record.

    Returns a dict with ``status`` (recovered/unresolved/rejected), ``method``,
    ``detected_type``, ``tail4_hex``, ``full_sha256`` and the evidence used.
    ``loose_candidate`` is an optional byte-exact original of the whole record.
    """
    checks: list[dict] = []
    detected_type = _detect_type(prefix)
    evidence: dict = {
        "candidate_type": detected_type,
        "magic_hex": prefix[:16].hex(),
        "loose_candidate_size": None if loose_candidate is None else len(loose_candidate),
    }

    if expected_size < len(prefix):
        _check(checks, "expected_size_covers_prefix", False, {"expected_size": expected_size})
        return _result(
            status=STATUS_REJECTED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=None,
            method=None,
            checks=checks,
            evidence=evidence,
            reason="expected_size_smaller_than_prefix",
        )
    if expected_size == len(prefix):
        _check(checks, "tail_is_missing", False, {"expected_size": expected_size})
        return _result(
            status=STATUS_REJECTED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=None,
            method=None,
            checks=checks,
            evidence=evidence,
            reason="no_missing_tail_bytes",
        )

    gap = expected_size - len(prefix)
    if not _check(checks, "tail_gap_is_four_bytes", gap == MISSING_TAIL_BYTES, {"gap": gap}):
        return _result(
            status=STATUS_REJECTED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=None,
            method=None,
            checks=checks,
            evidence=evidence,
            reason=f"tail_gap_is_{gap}_bytes_not_4",
        )

    structural_tail: bytes | None = None
    structural_method: str | None = None
    structural_reason: str | None = None
    if detected_type == "png":
        png_evidence, structural_reason = _recover_png(prefix, expected_size, checks)
        evidence["png"] = png_evidence
        if structural_reason is None:
            structural_tail = struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
            structural_method = METHOD_PNG_IEND
    elif detected_type == "ogg":
        ogg_evidence, structural_reason = _recover_ogg(prefix, expected_size, checks)
        evidence["ogg"] = ogg_evidence
        if structural_reason is None:
            structural_tail = bytes.fromhex(ogg_evidence["solved_tail4_hex"])
            structural_method = METHOD_OGG_PAGE
    else:
        structural_reason = "no_in_page_checksum_constraint"

    loose_tail: bytes | None = None
    if loose_candidate is not None:
        evidence["loose_candidate_matches"] = (
            len(loose_candidate) == expected_size
            and loose_candidate[: len(prefix)] == prefix
        )
        if evidence["loose_candidate_matches"]:
            loose_tail = loose_candidate[len(prefix) :]
        else:
            _check(
                checks,
                "loose_candidate_matches_prefix_and_size",
                False,
                {"candidate_size": len(loose_candidate), "expected_size": expected_size},
            )

    if structural_tail is not None and loose_tail is not None:
        agree = structural_tail == loose_tail
        _check(checks, "constraint_and_loose_candidate_agree", agree, {"loose_tail4_hex": loose_tail.hex()})
        if not agree:
            return _result(
                status=STATUS_UNRESOLVED,
                detected_type=detected_type,
                expected_size=expected_size,
                prefix=prefix,
                tail=None,
                method=None,
                checks=checks,
                evidence=evidence,
                reason="constraint_and_loose_candidate_disagree",
            )
        return _result(
            status=STATUS_RECOVERED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=structural_tail,
            method=structural_method,
            checks=checks,
            evidence=evidence,
            reason=None,
        )
    if structural_tail is not None:
        return _result(
            status=STATUS_RECOVERED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=structural_tail,
            method=structural_method,
            checks=checks,
            evidence=evidence,
            reason=None,
        )
    if loose_tail is not None:
        return _result(
            status=STATUS_RECOVERED,
            detected_type=detected_type,
            expected_size=expected_size,
            prefix=prefix,
            tail=loose_tail,
            method=METHOD_LOOSE,
            checks=checks,
            evidence=evidence,
            reason=None,
        )
    return _result(
        status=_status_for_reason(structural_reason),
        detected_type=detected_type,
        expected_size=expected_size,
        prefix=prefix,
        tail=None,
        method=None,
        checks=checks,
        evidence=evidence,
        reason=structural_reason,
    )


def find_loose_exact_match(loose_root: Path, prefix: bytes, expected_size: int) -> tuple[Path, bytes] | None:
    """Find a loose file of exactly ``expected_size`` that starts with ``prefix``."""
    if not loose_root.is_dir():
        return None
    archive_names = {"resource.data", "resource.data.bak"}
    candidates = []
    for path in loose_root.rglob("*"):
        if not path.is_file():
            continue
        if path.name.lower() in archive_names:
            continue
        try:
            if path.stat().st_size != expected_size:
                continue
        except OSError:
            continue
        candidates.append(path)
    for path in sorted(candidates):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) == expected_size and data[: len(prefix)] == prefix:
            return path, data
    return None


def _read_record_prefix(fh, record, index_offset: int) -> bytes:
    if record.c5_payload_offset + record.disk_payload_size > index_offset:
        raise ValueError(
            f"record {record.record_id}: payload exceeds index offset {index_offset}"
        )
    fh.seek(record.c5_payload_offset)
    data = fh.read(record.disk_payload_size)
    if len(data) != record.disk_payload_size:
        raise ValueError(
            f"record {record.record_id}: truncated read ({len(data)} != {record.disk_payload_size})"
        )
    return data


def _record_row(record, prefix: bytes, result: dict) -> dict:
    row = {
        "record_id": record.record_id,
        "c0_key_hi": f"0x{record.c0_key_hi:08x}",
        "c1_key_lo": f"0x{record.c1_key_lo:08x}",
        "c2_crc32": f"0x{record.c2_crc32:08x}",
        "c3_uncompressed_size": record.c3_uncompressed_size,
        "c4_logical_stored_size": record.c4_logical_stored_size,
        "c5_payload_offset": record.c5_payload_offset,
        "c6_reserved": record.c6_reserved,
        "disk_prefix_size": len(prefix),
        "prefix_sha256": result["prefix_sha256"],
        "detected_type": result["detected_type"],
        "status": result["status"],
        "method": result["method"],
        "tail4_hex": result["tail4_hex"],
        "full_size": result["full_size"],
        "full_sha256": result["full_sha256"],
        "validation": [
            {"name": c["name"], "ok": c["ok"]} for c in result["checks"]
        ],
        "unresolved_reason": result["unresolved_reason"],
    }
    return row


def _json_default(value):
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=_json_default) + "\n"
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _load_extract_api():
    repo_root = Path(__file__).resolve().parents[1]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from tools.extract_myhero_resources import parse_archive_index  # noqa: PLC0415

    return parse_archive_index


def run_audit(
    archive_path: Path,
    output_dir: Path | None,
    *,
    record_id: int | None = None,
    loose_root: Path | None = None,
    limit: int | None = None,
) -> dict:
    parse_archive_index = _load_extract_api()
    if output_dir is not None and output_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing output: {output_dir}")

    with archive_path.open("rb") as fh:
        info, records, _ = parse_archive_index(fh, archive_path)
        stored = [
            r for r in records if r.c4_logical_stored_size == r.c3_uncompressed_size
        ]
        if record_id is not None:
            stored = [r for r in stored if r.record_id == record_id]
            if not stored:
                raise SystemExit(f"record {record_id} is not a stored record")
        if limit is not None:
            stored = stored[:limit]

        rows = []
        for record in stored:
            prefix = _read_record_prefix(fh, record, info.index_offset)
            loose = (
                find_loose_exact_match(loose_root, prefix, record.c3_uncompressed_size)
                if loose_root is not None
                else None
            )
            loose_bytes = loose[1] if loose else None
            result = recover_stored_tail(
                prefix,
                record.c3_uncompressed_size,
                loose_candidate=loose_bytes,
            )
            if loose is not None:
                result["evidence"]["loose_path"] = str(loose[0])
            row = _record_row(record, prefix, result)
            if output_dir is not None:
                artifact = dict(row)
                artifact["checks"] = result["checks"]
                artifact["evidence"] = result["evidence"]
                _write_json(output_dir / "records" / f"{record.record_id:05d}.json", artifact)
            rows.append(row)

    status_counts: dict[str, int] = {}
    method_counts: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    type_status: dict[str, dict[str, int]] = {}
    reason_counts: dict[str, int] = {}
    for row in rows:
        status_counts[row["status"]] = status_counts.get(row["status"], 0) + 1
        method = row["method"] or "none"
        method_counts[method] = method_counts.get(method, 0) + 1
        type_counts[row["detected_type"]] = type_counts.get(row["detected_type"], 0) + 1
        bucket = type_status.setdefault(row["detected_type"], {})
        bucket[row["status"]] = bucket.get(row["status"], 0) + 1
        reason = row["unresolved_reason"] or "none"
        reason_counts[reason] = reason_counts.get(reason, 0) + 1

    summary = {
        "tool": "recover_myhero_stored_tails",
        "tool_version": "1.0",
        "archive": str(archive_path),
        "archive_size": info.file_size,
        "index_offset": info.index_offset,
        "primary_record_count": info.primary_count,
        "stored_candidate_count": len(records)
        - len([r for r in records if r.c4_logical_stored_size != r.c3_uncompressed_size]),
        "audited_record_count": len(rows),
        "status_counts": status_counts,
        "method_counts": method_counts,
        "type_counts": type_counts,
        "type_status": type_status,
        "reason_counts": reason_counts,
        "recovered_tail4_histogram_size": len({r["tail4_hex"] for r in rows if r["tail4_hex"]}),
        "records": rows,
    }

    if output_dir is not None:
        _write_json(output_dir / "summary.json", summary)
        with open(output_dir / "records.jsonl", "x", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        with open(output_dir / "report.md", "x", encoding="utf-8", newline="\n") as handle:
            handle.write(render_report(summary))
    return summary


def render_report(summary: dict) -> str:
    """Render a deterministic, human-readable audit report for the summary."""
    lines = [
        "# MyHero stored-record 4-byte tail recovery",
        "",
        f"- Archive (read-only): `{summary['archive']}` ({summary['archive_size']} bytes)",
        f"- Index offset: {summary['index_offset']}; primary records: {summary['primary_record_count']}",
        f"- Stored candidates (c4 == c3): {summary['stored_candidate_count']}; audited: {summary['audited_record_count']}",
        "",
        "## Status",
        "",
        "| status | records |",
        "| --- | --- |",
    ]
    for status, count in sorted(summary["status_counts"].items()):
        lines.append(f"| {status} | {count} |")
    lines += ["", "## Method", "", "| method | records |", "| --- | --- |"]
    for method, count in sorted(summary["method_counts"].items()):
        lines.append(f"| {method} | {count} |")
    lines += ["", "## Type x status", "", "| type | recovered | unresolved | rejected |", "| --- | --- | --- | --- |"]
    for kind, bucket in sorted(summary["type_status"].items()):
        lines.append(
            f"| {kind} | {bucket.get('recovered', 0)} | "
            f"{bucket.get('unresolved', 0)} | {bucket.get('rejected', 0)} |"
        )
    lines += ["", "## Reasons", "", "| reason | records |", "| --- | --- |"]
    for reason, count in sorted(summary["reason_counts"].items()):
        lines.append(f"| {reason} | {count} |")

    rejected = [r for r in summary["records"] if r["status"] == "rejected"]
    if rejected:
        lines += ["", "## Rejected records", "", "| record | type | c3 | reason |", "| --- | --- | --- | --- |"]
        for row in rejected:
            lines.append(
                f"| {row['record_id']} | {row['detected_type']} | "
                f"{row['c3_uncompressed_size']} | {row['unresolved_reason']} |"
            )
    unresolved = [r for r in summary["records"] if r["status"] == "unresolved"]
    if unresolved:
        lines += ["", "## Unresolved records", "", "| record | type | c3 | reason |", "| --- | --- | --- | --- |"]
        for row in unresolved:
            lines.append(
                f"| {row['record_id']} | {row['detected_type']} | "
                f"{row['c3_uncompressed_size']} | {row['unresolved_reason']} |"
            )

    lines += [
        "",
        "## What the recovery proves",
        "",
        "- PNG: the prefix ends after the `IEND` length+type, so the four missing bytes are the",
        "  `IEND` CRC; `zlib.crc32(b\"IEND\")` fixes them with no freedom. All other chunk CRCs,",
        "  the IHDR-first order and the IEND-terminated chain are re-validated on the recovered file.",
        "- Ogg: every complete page CRC validates and the final page is short by exactly four body",
        "  bytes with its header (including the CRC field) present. The Ogg CRC is non-reflected",
        "  (poly 0x04C11DB7, init 0, no final xor); the four unknown bytes act on the page CRC as a",
        "  32x32 GF(2) linear map, which is inverted (rank 32, unique) to hit the CRC stored in the",
        "  page header. The recovered file re-validates page-by-page to its exact end.",
        "- This is a checksum constraint, not cryptographic authenticity: the four bytes are the only",
        "  suffix consistent with the surviving prefix and its checksums, nothing more.",
        "- JPEG, XML and Ogre-skeleton records carry no in-record checksum over the gap, so they stay",
        "  unresolved. No `FFD9`, `<shapes />` or other plausible-looking bytes were fabricated.",
    ]
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recover the 4 stripped tail bytes of stored MyHero archive records."
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=Path("D:/MyHeroes/Resource.data"),
        help="PF01 archive to audit read-only (default: D:/MyHeroes/Resource.data)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="new directory for records/summary.json (must not exist)",
    )
    parser.add_argument(
        "--record-id",
        type=int,
        default=None,
        help="audit a single record and print its JSON result to stdout",
    )
    parser.add_argument(
        "--loose-root",
        type=Path,
        default=None,
        help="directory searched for byte-exact loose originals (e.g. D:/MyHeroes)",
    )
    parser.add_argument("--limit", type=int, default=None, help="stop after N stored records")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = run_audit(
        args.archive,
        args.output_dir,
        record_id=args.record_id,
        loose_root=args.loose_root,
        limit=args.limit,
    )
    if args.record_id is not None and args.output_dir is None:
        print(json.dumps(summary["records"][0], indent=2, ensure_ascii=False))
        return 0
    print(
        json.dumps(
            {key: value for key, value in summary.items() if key != "records"},
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
