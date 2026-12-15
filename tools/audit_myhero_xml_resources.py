#!/usr/bin/env python3
"""Read-only, stdlib-only XML & embedded-XML audit for MyHero v2 Resource.data + Data.index.txt.

This tool never modifies any archive, index, manifest, client directory, or repacker,
never loads or executes native PE binaries, and never accesses the network.

What it audits across all 6,426 records:
1. Reconstructs every logical payload from ``Resource.data`` (disk ``c4 - 4`` bytes)
   plus ``Data.index.txt`` (``tail4`` u32 LE), verifying ``eyuq`` block headers, prefix
   CRC32, and exact ``c3`` decompressed length.
2. Optionally compares against the read-only original Sina ``Resource.data`` to recover
   the exact pre-repair prefix and shortfall for every XML / TBLX record.
3. Audits every standalone XML candidate with strict ``xml.etree.ElementTree`` parsing:
   - Separates encoding metadata issues (e.g., declared ``utf-16`` or ``gb2312``/``gbk``
     on UTF-8/GB18030 bytes) from actual XML syntax failures.
   - Extracts exact line/column byte evidence for every failure and distinguishes
     repack-tail corruption from pre-existing original-source XML quirks.
   - Audits v2 ``repair_xml_tail`` behavior on the entire XML corpus (CDATA/comment
     ``<xx>`` handling, ``rfind('>')`` dropped-tail breakdown, ``header_check_failed``
     fallbacks, and retention of broken closing-tag prefixes).
4. Audits every TBLX binary table container (60 tables) and scans all remaining records
   for any other embedded XML markers:
   - Parses the 24-byte TBLX header (``magic``, ``version``, ``codepage``, ``data_size``,
     ``string_size``, ``xml_size``), validates exact layout ``24 + data + string + xml == c3``,
     and strictly parses both the v2 embedded schema and the suffix-restored original prefix.
   - Verifies whether appending ONLY the missing suffix of ``</output>`` preserves 100% of
     recovered original prefix bytes and passes strict ``ElementTree.fromstring(schema.decode('utf-8'))``.
5. Infers filenames/identities conservatively:
   - Exact dual-CRC32 verification ``(crc32(lower), crc32(upper))`` against candidate
     names (only labelled ``crc32_verified_names`` when both hashes match ``(c0, c1)``).
   - Content-derived hints (TBLX ``<output code="...">``, XML attributes, ``mapping.tsv``).
6. Optionally verifies read-only static byte anchors in Sina ``EngineCore.dll`` for the
   observed ``rapidxml::parse_error`` (``expected >``) throw site without executing the PE.

Passing strict ElementTree parsing proves syntactic well-formedness ONLY; it does NOT
prove original byte recovery, semantic completeness, or client playability.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_TOOLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TOOLS_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tools import build_myhero_data_index as bdi  # noqa: E402
from tools import extract_myhero_resources as emr  # noqa: E402

DEFAULT_REPACK_DIR = Path("artifacts/myhero_experimental_repack_6426_v2")
DEFAULT_SOURCE_ARCHIVE = Path("artifacts/myhero_official_sina_extracted/app/Resource.data")
DEFAULT_NAMES_DIR = Path("artifacts/recovered_resource_names_sina")
DEFAULT_SINA_DLL = Path("artifacts/myhero_official_sina_extracted/app/EngineCore.dll")

SINA_ENGINECORE_SHA256 = "90a79ae9c5ea9755aee2cdf766ea77cc01f5a18c4c140b26456a2536f8965984"
RAPIDXML_VA_CMP_GT = 0x1006E3D0
RAPIDXML_VA_THROW_RET = 0x1006E401
RAPIDXML_VA_MSG_EXPECTED_GT = 0x1085BF50

TBLX_MAGIC = b"tblx"
TBLX_HEADER_STRUCT = struct.Struct("<4s5I")  # magic, version, codepage, data_size, string_size, xml_size
TBLX_HEADER_SIZE = TBLX_HEADER_STRUCT.size  # 24 bytes
TBLX_EXPECTED_CLOSING = b"</output>"

BLOCK_MARKER = 0x71757965
BLOCK_C0_XOR = 0x71757965
BLOCK_C1_XOR = 0x31303240
BLOCK_C2_XOR = 0x746F6D2E

_XML_DECL_ENCODING_RE = re.compile(
    rb"""<\?xml\b[^>]*?\bencoding\s*=\s*(?:"([^"]+)"|'([^']+)')""",
    re.IGNORECASE | re.DOTALL,
)
_XML_DECL_ENCODING_STR_RE = re.compile(
    r"""(<\?xml\b[^>]*?)\bencoding\s*=\s*(?:"[^"]+"|'[^']+')""",
    re.IGNORECASE | re.DOTALL,
)
_XML_ROOT_TAG_RE = re.compile(
    rb"""(?:<\?xml[^>]*\?>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE[^>]*>\s*)*<([A-Za-z_][A-Za-z0-9_.:-]*)""",
    re.DOTALL,
)
_TBLX_CODE_RE = re.compile(rb"""<output\b[^>]*\bcode\s*=\s*["']([^"']+)["']""", re.DOTALL)
_TBLX_NAME_RE = re.compile(rb"""<output\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.DOTALL)
_XML_ATTR_HINT_RE = re.compile(
    rb"""\b(?:name|file|filename|meshFile|source|type|skin|layer|id)\s*=\s*["']([^"']{1,120})["']""",
    re.IGNORECASE,
)
_ET_LINE_COL_RE = re.compile(r"line\s+(\d+),\s*column\s+(\d+)")

# Exact regexes from v2 tools/repack_myhero_resources.py (recorded for read-only defect analysis)
V2_REPACK_XML_ROOT_RE = re.compile(
    rb"(?:<\?xml[^>]*\?>\s*)?(?:<!--.*?-->\s*)*<([A-Za-z_][A-Za-z0-9_:-]*)",
    re.DOTALL,
)
V2_REPACK_XML_TOKEN_RE = re.compile(
    rb"<!--.*?-->|<\?.*?\?>|<!\[CDATA\[.*?\]\]>|<!DOCTYPE[^>]*>"
    rb"|</([A-Za-z_][A-Za-z0-9_:-]*)\s*>"
    rb"|<([A-Za-z_][A-Za-z0-9_:-]*)(?:\s[^>]*?)?(/?)>",
    re.DOTALL,
)
_RAW_ANGLE_TAG_RE = re.compile(rb"</?([A-Za-z_][A-Za-z0-9_:-]*)")


@dataclass(frozen=True)
class XmlParseOutcome:
    raw_et_ok: bool
    raw_et_error: str | None
    strict_et_ok: bool
    strict_et_error: str | None
    error_line: int | None
    error_column: int | None
    declared_encoding: str | None
    actual_decode_encoding: str | None
    encoding_mismatch: bool
    has_nul_bytes: bool
    root_tag: str | None
    failure_category: str | None


def dual_crc32_key(name: str | bytes) -> tuple[int, int]:
    """Compute MyHero's (c0, c1) = (crc32(lower), crc32(upper)) resource key."""
    raw = name.encode("utf-8") if isinstance(name, str) else name
    return (zlib.crc32(raw.lower()) & 0xFFFFFFFF, zlib.crc32(raw.upper()) & 0xFFFFFFFF)


def stream_sha256(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def inspect_sina_rapidxml_anchors(dll_path: Path) -> dict[str, Any]:
    """Read-only static byte check for Sina EngineCore.dll rapidxml throw site (never loads/runs PE)."""
    data = dll_path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    result: dict[str, Any] = {
        "path": str(dll_path),
        "size": len(data),
        "sha256": digest,
        "matches_sina_sha256": digest == SINA_ENGINECORE_SHA256,
    }
    if digest != SINA_ENGINECORE_SHA256 or len(data) < 64 or data[:2] != b"MZ":
        return result
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return result
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    image_base = struct.unpack_from("<I", data, pe_off + 24 + 28)[0]
    sec_off = pe_off + 24 + opt_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        _vsize, rva, raw_size, raw_off = struct.unpack_from("<4I", data, sec_off + i * 40 + 8)
        sections.append((rva, raw_size, raw_off))

    def _va_to_off(va: int, length: int) -> int:
        rva_target = va - image_base
        for rva, raw_size, raw_off in sections:
            if rva <= rva_target and rva_target + length <= rva + raw_size:
                return raw_off + (rva_target - rva)
        raise ValueError(f"VA {va:#x} not file-backed")

    cmp_off = _va_to_off(RAPIDXML_VA_CMP_GT, 16)
    ret_off = _va_to_off(RAPIDXML_VA_THROW_RET - 5, 10)
    msg_off = _va_to_off(RAPIDXML_VA_MSG_EXPECTED_GT, 32)
    msg_bytes = data[msg_off : msg_off + 32].split(b"\x00", 1)[0]
    cmp_bytes = data[cmp_off : cmp_off + 16]
    call_bytes = data[ret_off : ret_off + 5]
    result.update(
        {
            "image_base": f"{image_base:#010x}",
            "va_cmp_gt": f"{RAPIDXML_VA_CMP_GT:#010x}",
            "cmp_gt_file_offset": cmp_off,
            "cmp_gt_bytes_hex": cmp_bytes.hex(),
            "cmp_gt_starts_with_cmp_edi_3e": cmp_bytes[:3] == b"\x80\x3f\x3e",
            "va_throw_return": f"{RAPIDXML_VA_THROW_RET:#010x}",
            "throw_call_bytes_hex": call_bytes.hex(),
            "throw_call_is_e8_rel32": call_bytes[:1] == b"\xe8",
            "va_msg_expected_gt": f"{RAPIDXML_VA_MSG_EXPECTED_GT:#010x}",
            "msg_file_offset": msg_off,
            "msg_ascii": msg_bytes.decode("ascii", errors="replace"),
            "msg_matches_expected_gt": msg_bytes == b"expected >",
        }
    )
    return result


def extract_declared_encoding(raw: bytes) -> str | None:
    m = _XML_DECL_ENCODING_RE.search(raw[:256])
    if not m:
        return None
    enc = m.group(1) or m.group(2)
    return enc.decode("ascii", errors="replace").strip() if enc else None


def _normalize_encoding_name(enc: str) -> str:
    norm = enc.strip().lower().replace("_", "-")
    if norm in ("utf8", "utf-8"):
        return "utf-8"
    if norm in ("utf16", "utf-16", "utf-16le", "utf-16be"):
        return "utf-16"
    if norm in ("gb2312", "gbk", "gb18030", "cp936"):
        return "gb18030"
    return norm


def decode_xml_bytes(raw: bytes) -> tuple[str | None, str | None, str | None, bool, str | None]:
    """Decode XML bytes without falsely treating declared utf-16/gb2312 metadata as syntax error.

    Returns ``(text, declared_encoding, actual_encoding, encoding_mismatch, decode_error)``.
    """
    declared = extract_declared_encoding(raw)
    decl_norm = _normalize_encoding_name(declared) if declared else None

    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            text = raw.decode("utf-8-sig")
            mismatch = bool(decl_norm and decl_norm not in ("utf-8",))
            return text, declared, "utf-8-sig", mismatch, None
        except UnicodeDecodeError as exc:
            return None, declared, None, False, f"utf-8-sig decode failed: {exc}"

    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = raw.decode("utf-16")
            mismatch = bool(decl_norm and decl_norm != "utf-16")
            return text, declared, "utf-16", mismatch, None
        except UnicodeDecodeError as exc:
            return None, declared, None, False, f"utf-16 decode failed: {exc}"

    candidates: list[str] = []
    if decl_norm == "gb18030":
        candidates.extend(["gb18030", "utf-8"])
    elif decl_norm == "utf-16":
        candidates.extend(["utf-8", "gb18030"])
    elif decl_norm and decl_norm not in ("utf-8", "ascii"):
        candidates.extend([decl_norm, "utf-8", "gb18030"])
    else:
        candidates.extend(["utf-8", "gb18030"])

    last_err: str | None = None
    for enc in candidates:
        try:
            text = raw.decode(enc)
            mismatch = False
            if decl_norm == "utf-16" and enc != "utf-16":
                mismatch = True
            elif decl_norm == "gb18030" and enc == "utf-8":
                mismatch = any(b >= 0x80 for b in raw)
            elif decl_norm == "utf-8" and enc != "utf-8":
                mismatch = True
            return text, declared, enc, mismatch, None
        except (UnicodeDecodeError, LookupError) as exc:
            last_err = f"{enc} decode failed: {exc}"

    return None, declared, None, False, last_err or "decode failed"


def strip_xml_decl_encoding(text: str) -> str:
    """Remove encoding attribute from XML prolog so ElementTree.fromstring(str) parses Unicode text."""
    return _XML_DECL_ENCODING_STR_RE.sub(r"\1", text, count=1)


def _extract_line_col(err_msg: str | None) -> tuple[int | None, int | None]:
    if not err_msg:
        return None, None
    m = _ET_LINE_COL_RE.search(err_msg)
    if not m:
        return None, None
    return int(m.group(1)), int(m.group(2))


def extract_error_line_evidence(
    raw: bytes,
    line_no: int | None,
    col_no: int | None,
    *,
    source_prefix: bytes | None = None,
) -> dict[str, Any]:
    """Extract exact line bytes around an ElementTree (line, col) and check if inside untouched source prefix."""
    if line_no is None or line_no < 1:
        return {}
    lines = raw.splitlines(keepends=True)
    if line_no > len(lines):
        return {"total_lines": len(lines)}
    byte_offset_of_line = sum(len(ln) for ln in lines[: line_no - 1])
    line_bytes = lines[line_no - 1]
    line_end_offset = byte_offset_of_line + len(line_bytes)

    in_source_prefix = False
    if source_prefix is not None:
        in_source_prefix = (
            line_end_offset <= len(source_prefix)
            and source_prefix[byte_offset_of_line:line_end_offset] == line_bytes
        )

    return {
        "total_lines": len(lines),
        "error_line": line_no,
        "error_column": col_no,
        "line_byte_offset": byte_offset_of_line,
        "line_byte_end": line_end_offset,
        "error_line_identical_in_original_prefix": in_source_prefix,
        "error_line_repr": repr(line_bytes[:240]),
        "error_line_hex": line_bytes[:120].hex(),
    }


def classify_xml_failure(
    raw: bytes,
    strict_error: str,
    *,
    source_prefix: bytes | None = None,
    is_embedded_tblx: bool = False,
    error_in_original_prefix: bool = False,
) -> str:
    """Classify an XML parse failure into an actionable root-cause category."""
    err_low = strict_error.lower()
    if b"\x00" in raw:
        if is_embedded_tblx:
            if source_prefix is not None and source_prefix.rstrip(b"\x00").endswith(
                (b"<", b"</", b"</o", b"</ou", b"</out", b"</outp", b"</outpu", b"</output")
            ):
                return "tblx_embedded_xml_truncated_closing_tag_zero_padded"
            return "tblx_embedded_xml_zero_padded"
        return "nul_bytes_in_xml_zero_padded"
    if "xml or text declaration not at start of entity" in err_low:
        # Check if tail is ALSO broken in v2
        if source_prefix is not None and raw.rstrip(b" ").endswith((b"</MyGUI", b"</")):
            return "repack_header_check_failed_truncated_close_and_original_prolog_comment"
        return "original_source_prolog_comment_before_xmldecl"
    if "unclosed token" in err_low and raw.startswith(b"<shapes "):
        return "repack_header_check_failed_short_shapes_space_padded"
    if "duplicate attribute" in err_low and error_in_original_prefix:
        return "original_source_duplicate_attribute"
    if "not well-formed (invalid token)" in err_low and error_in_original_prefix:
        return "original_source_midfile_invalid_token"
    if "not well-formed (invalid token)" in err_low:
        return "invalid_token_syntax_error"
    if "mismatched tag" in err_low:
        return "mismatched_tag"
    if "unclosed token" in err_low:
        return "unclosed_token_truncated_tag"
    if "no element found" in err_low:
        return "no_element_or_premature_eof"
    if "junk after document element" in err_low:
        return "junk_after_document_element"
    if "unclosed cdata" in err_low:
        return "unclosed_cdata_section"
    if "decode failed" in err_low:
        return "character_decode_error"
    return "other_xml_parse_error"


def parse_xml_strict(
    raw: bytes,
    *,
    source_prefix: bytes | None = None,
    is_embedded_tblx: bool = False,
) -> XmlParseOutcome:
    """Strictly parse XML bytes with ElementTree, separating encoding metadata from syntax errors."""
    has_nul = b"\x00" in raw
    raw_ok = False
    raw_err: str | None = None
    try:
        root_raw = ET.fromstring(raw)
        raw_ok = True
        raw_root_tag: str | None = root_raw.tag
    except (ET.ParseError, ValueError) as exc:
        raw_err = f"{type(exc).__name__}: {exc}"
        raw_root_tag = None

    text, declared, actual_enc, enc_mismatch, decode_err = decode_xml_bytes(raw)
    if raw_ok:
        return XmlParseOutcome(
            raw_et_ok=True,
            raw_et_error=None,
            strict_et_ok=True,
            strict_et_error=None,
            error_line=None,
            error_column=None,
            declared_encoding=declared,
            actual_decode_encoding=actual_enc or "utf-8",
            encoding_mismatch=enc_mismatch,
            has_nul_bytes=has_nul,
            root_tag=raw_root_tag,
            failure_category=None,
        )

    if text is None:
        err_msg = decode_err or raw_err or "decode error"
        return XmlParseOutcome(
            raw_et_ok=False,
            raw_et_error=raw_err,
            strict_et_ok=False,
            strict_et_error=err_msg,
            error_line=None,
            error_column=None,
            declared_encoding=declared,
            actual_decode_encoding=None,
            encoding_mismatch=enc_mismatch,
            has_nul_bytes=has_nul,
            root_tag=None,
            failure_category=classify_xml_failure(
                raw, err_msg, source_prefix=source_prefix, is_embedded_tblx=is_embedded_tblx
            ),
        )

    text_for_et = strip_xml_decl_encoding(text)
    try:
        root = ET.fromstring(text_for_et)
        return XmlParseOutcome(
            raw_et_ok=False,
            raw_et_error=raw_err,
            strict_et_ok=True,
            strict_et_error=None,
            error_line=None,
            error_column=None,
            declared_encoding=declared,
            actual_decode_encoding=actual_enc,
            encoding_mismatch=enc_mismatch,
            has_nul_bytes=has_nul,
            root_tag=root.tag,
            failure_category=None,
        )
    except ET.ParseError as exc:
        err_msg = f"ParseError: {exc}"
        line_no, col_no = _extract_line_col(err_msg)
        ev = extract_error_line_evidence(raw, line_no, col_no, source_prefix=source_prefix)
        in_orig = bool(ev.get("error_line_identical_in_original_prefix"))
        return XmlParseOutcome(
            raw_et_ok=False,
            raw_et_error=raw_err,
            strict_et_ok=False,
            strict_et_error=err_msg,
            error_line=line_no,
            error_column=col_no,
            declared_encoding=declared,
            actual_decode_encoding=actual_enc,
            encoding_mismatch=enc_mismatch,
            has_nul_bytes=has_nul,
            root_tag=None,
            failure_category=classify_xml_failure(
                raw,
                err_msg,
                source_prefix=source_prefix,
                is_embedded_tblx=is_embedded_tblx,
                error_in_original_prefix=in_orig,
            ),
        )


def is_standalone_xml_candidate(buf: bytes, detected_type: str) -> bool:
    """Broad standalone XML detector so malformed/fallback XML records are never missed."""
    if detected_type == "xml":
        return True
    if not buf or buf.startswith(TBLX_MAGIC):
        return False
    head = buf[:512]
    if b"\x00" in head:
        if buf.startswith((b"\xff\xfe<\x00", b"\xfe\xff\x00<")):
            return True
        return False
    stripped = buf[3:] if buf.startswith(b"\xef\xbb\xbf") else buf
    stripped = stripped.lstrip(b" \t\r\n")
    if stripped.startswith(b"<?xml"):
        return True
    if stripped.startswith(b"<") and b">" in stripped[:256]:
        if _XML_ROOT_TAG_RE.match(stripped):
            return True
    return False


def classify_dropped_tail(dropped: bytes) -> str:
    """Classify the slice ``prefix[last_gt + 1:]`` discarded by v2 ``repair_xml_tail``."""
    s = dropped.strip()
    if not s:
        return "whitespace_only"
    if s == b"<":
        return "bare_lt_start_of_closing_or_next_tag"
    if s.startswith(b"</"):
        return "truncated_closing_tag"
    if s.startswith(b"<!--"):
        return "truncated_comment"
    if s.startswith(b"<![CDATA["):
        return "truncated_cdata"
    if s.startswith(b"<"):
        return "truncated_open_or_empty_tag"
    return "trailing_text_or_other"


def inspect_v2_repair_xml_tail_behavior(prefix: bytes, target_len: int) -> dict[str, Any]:
    """Read-only diagnostic mirroring v2 ``repair_xml_tail`` to pinpoint regex/truncation hazards."""
    info: dict[str, Any] = {
        "has_cdata": b"<![CDATA[" in prefix,
        "has_comment": b"<!--" in prefix,
        "unclosed_cdata_in_prefix": False,
        "unclosed_comment_in_prefix": False,
        "cdata_contains_angle_tag_like": False,
        "comment_contains_angle_tag_like": False,
        "attr_value_contains_gt": False,
        "dropped_tail_kind": None,
        "tail_after_last_gt_hex": "",
        "tail_after_last_gt_repr": "",
        "v2_repair_returned_none": False,
        "v2_repair_none_reason": None,
        "v2_stack_at_end": [],
        "truncated_closing_tag_in_dropped_tail": False,
    }
    if b"<![CDATA[" in prefix:
        last_open = prefix.rfind(b"<![CDATA[")
        last_close = prefix.rfind(b"]]>")
        if last_close < last_open:
            info["unclosed_cdata_in_prefix"] = True
        for m in re.finditer(rb"<!\[CDATA\[(.*?)(?:\]\]>|\Z)", prefix, re.DOTALL):
            if _RAW_ANGLE_TAG_RE.search(m.group(1)):
                info["cdata_contains_angle_tag_like"] = True
                break
    if b"<!--" in prefix:
        last_open = prefix.rfind(b"<!--")
        last_close = prefix.rfind(b"-->")
        if last_close < last_open:
            info["unclosed_comment_in_prefix"] = True
        for m in re.finditer(rb"<!--(.*?)(?:-->|\Z)", prefix, re.DOTALL):
            if _RAW_ANGLE_TAG_RE.search(m.group(1)):
                info["comment_contains_angle_tag_like"] = True
                break

    for m in re.finditer(rb"""=\s*(?:"([^"]*)"|'([^']*)')""", prefix):
        val = m.group(1) if m.group(1) is not None else m.group(2)
        if val and b">" in val:
            info["attr_value_contains_gt"] = True
            break

    if len(prefix) >= target_len:
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = "len(prefix) >= target_len"
        return info
    if b"\x00" in prefix:
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = "nul_in_prefix"
        return info
    stripped = prefix.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not (stripped.startswith(b"<?xml") or (stripped.startswith(b"<") and b">" in stripped[:120])):
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = "header_check_failed"
        return info
    if not V2_REPACK_XML_ROOT_RE.match(stripped):
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = "root_regex_failed"
        return info
    last_gt = prefix.rfind(b">")
    if last_gt < 0:
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = "no_gt_in_prefix"
        return info

    dropped = prefix[last_gt + 1 :]
    info["dropped_tail_kind"] = classify_dropped_tail(dropped)
    info["tail_after_last_gt_hex"] = dropped.hex()
    info["tail_after_last_gt_repr"] = repr(dropped)
    info["truncated_closing_tag_in_dropped_tail"] = bool(re.search(rb"</[^>]*$", dropped))
    body = prefix[: last_gt + 1]

    stack: list[bytes] = []
    for m in V2_REPACK_XML_TOKEN_RE.finditer(body):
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
    info["v2_stack_at_end"] = [t.decode("ascii", errors="replace") for t in stack]
    closing = b"".join(b"</" + t + b">" for t in reversed(stack))
    repaired_len = len(body) + len(closing)
    if repaired_len > target_len:
        info["v2_repair_returned_none"] = True
        info["v2_repair_none_reason"] = f"repaired_len({repaired_len}) > target_len({target_len})"
    return info


def parse_tblx_container(logical: bytes, source_prefix: bytes | None = None) -> dict[str, Any]:
    """Parse a TBLX binary table container and audit its embedded XML schema."""
    if len(logical) < TBLX_HEADER_SIZE or not logical.startswith(TBLX_MAGIC):
        return {"valid_tblx_header": False, "error": "missing tblx magic or header < 24 bytes"}

    _magic, version, codepage, data_size, string_size, xml_size = TBLX_HEADER_STRUCT.unpack_from(logical, 0)
    schema_offset = TBLX_HEADER_SIZE + data_size + string_size
    expected_total = schema_offset + xml_size
    layout_exact = expected_total == len(logical)

    schema_v2 = logical[schema_offset : schema_offset + xml_size] if layout_exact else b""
    schema_src = (
        source_prefix[schema_offset:]
        if (source_prefix is not None and len(source_prefix) >= schema_offset)
        else None
    )

    v2_outcome = parse_xml_strict(schema_v2, source_prefix=schema_src, is_embedded_tblx=True) if schema_v2 else None

    code_m = _TBLX_CODE_RE.search(schema_v2[:512])
    name_m = _TBLX_NAME_RE.search(schema_v2[:512])
    table_code = code_m.group(1).decode("utf-8", errors="replace") if code_m else None
    table_name = name_m.group(1).decode("utf-8", errors="replace") if name_m else None

    src_shortfall = (len(logical) - len(source_prefix)) if source_prefix is not None else None
    suffix_check: dict[str, Any] = {
        "checked": False,
        "shortfall_bytes": src_shortfall,
        "src_prefix_len": len(source_prefix) if source_prefix is not None else None,
        "src_tail_bytes_hex": "",
        "src_tail_repr": "",
        "expected_suffix_repr": "",
        "exact_closing_output_suffix_match": False,
        "restored_preserves_all_prefix_bytes": False,
        "restored_et_utf8_direct_ok": False,
        "restored_et_error": None,
        "restored_root_tag": None,
    }
    if schema_src is not None and src_shortfall is not None and layout_exact:
        suffix_check["checked"] = True
        suffix_check["src_tail_bytes_hex"] = schema_src[-24:].hex()
        suffix_check["src_tail_repr"] = repr(schema_src[-40:])
        if 1 <= src_shortfall <= len(TBLX_EXPECTED_CLOSING):
            already_present_len = len(TBLX_EXPECTED_CLOSING) - src_shortfall
            expected_prefix_tail = TBLX_EXPECTED_CLOSING[:already_present_len]
            missing_suffix = TBLX_EXPECTED_CLOSING[already_present_len:]
            suffix_check["expected_suffix_repr"] = repr(missing_suffix)
            if schema_src.endswith(expected_prefix_tail):
                suffix_check["exact_closing_output_suffix_match"] = True
                restored = schema_src + missing_suffix
                suffix_check["restored_preserves_all_prefix_bytes"] = (
                    len(restored) == xml_size and restored[: len(schema_src)] == schema_src
                )
                try:
                    # Direct ET.fromstring(schema.decode('utf-8')) check (Python str ignores xml decl encoding attr)
                    root = ET.fromstring(restored.decode("utf-8"))
                    suffix_check["restored_et_utf8_direct_ok"] = True
                    suffix_check["restored_root_tag"] = root.tag
                except (UnicodeDecodeError, ET.ParseError, ValueError) as exc:
                    suffix_check["restored_et_error"] = f"{type(exc).__name__}: {exc}"

    return {
        "valid_tblx_header": True,
        "version": version,
        "codepage": codepage,
        "data_size": data_size,
        "string_size": string_size,
        "xml_size": xml_size,
        "schema_offset": schema_offset,
        "expected_total_size": expected_total,
        "actual_c3_size": len(logical),
        "layout_exact": layout_exact,
        "table_code": table_code,
        "table_name": table_name,
        "v2_schema_tail_hex": schema_v2[-32:].hex(),
        "v2_schema_tail_repr": repr(schema_v2[-48:]),
        "v2_nul_count": schema_v2.count(b"\x00"),
        "v2_xml_outcome": {
            "raw_et_ok": v2_outcome.raw_et_ok,
            "raw_et_error": v2_outcome.raw_et_error,
            "strict_et_ok": v2_outcome.strict_et_ok,
            "strict_et_error": v2_outcome.strict_et_error,
            "declared_encoding": v2_outcome.declared_encoding,
            "actual_decode_encoding": v2_outcome.actual_decode_encoding,
            "encoding_mismatch": v2_outcome.encoding_mismatch,
            "has_nul_bytes": v2_outcome.has_nul_bytes,
            "failure_category": v2_outcome.failure_category,
        }
        if v2_outcome
        else None,
        "suffix_restoration_check": suffix_check,
    }


def load_name_lookup(names_dir: Path | None) -> tuple[dict[tuple[int, int], list[str]], dict[int, dict[str, str]]]:
    """Load candidate names for exact dual-CRC32 matching and mapping.tsv metadata hints."""
    crc_to_names: dict[tuple[int, int], list[str]] = {}
    record_hints: dict[int, dict[str, str]] = {}
    if names_dir is None or not names_dir.is_dir():
        return crc_to_names, record_hints

    def _register(candidate: str) -> None:
        c = candidate.strip()
        if not c:
            return
        variants = {c, c.replace("\\", "/"), c.replace("/", "\\")}
        base = c.replace("\\", "/").rsplit("/", 1)[-1]
        if base:
            variants.add(base)
        for v in variants:
            key = dual_crc32_key(v)
            lst = crc_to_names.setdefault(key, [])
            if v not in lst:
                lst.append(v)

    ext_refs = names_dir / "external_references.tsv"
    if ext_refs.is_file():
        with ext_refs.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                name = (row.get("name") or "").strip()
                if name:
                    _register(name)
                    if name.startswith("--"):
                        _register(name.lstrip("-"))

    mapping = names_dir / "mapping.tsv"
    if mapping.is_file():
        with mapping.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                try:
                    rid = int(row.get("index", ""))
                except ValueError:
                    continue
                record_hints[rid] = {
                    "mapping_content_type": (row.get("content_type") or "").strip(),
                    "name_status": (row.get("name_status") or "").strip(),
                    "mapped_name": (row.get("name") or "").strip(),
                    "internal_ids": (row.get("internal_ids") or "").strip(),
                }
                if record_hints[rid]["mapped_name"]:
                    _register(record_hints[rid]["mapped_name"])
    return crc_to_names, record_hints


def infer_record_name(
    record_id: int,
    c0: int,
    c1: int,
    logical: bytes,
    crc_to_names: dict[tuple[int, int], list[str]],
    record_hints: dict[int, dict[str, str]],
    *,
    tblx_code: str | None = None,
) -> dict[str, Any]:
    """Infer filename/identity, strictly distinguishing CRC32-verified names from content hints."""
    verified = list(crc_to_names.get((c0, c1), ()))

    if tblx_code:
        for cand in (
            tblx_code,
            f"{tblx_code}.tbl",
            f"{tblx_code}.tblx",
            f"{tblx_code}.tb",
            f"{tblx_code}.bin",
            f"{tblx_code}.dat",
            f"{tblx_code}.xml",
            f"table/{tblx_code}.tbl",
            f"table/{tblx_code}.tblx",
            f"data/{tblx_code}.tbl",
            f"data/{tblx_code}.tblx",
        ):
            if dual_crc32_key(cand) == (c0, c1) and cand not in verified:
                verified.append(cand)

    hint_row = record_hints.get(record_id, {})
    attr_hints: list[str] = []
    if not logical.startswith(TBLX_MAGIC):
        for m in _XML_ATTR_HINT_RE.finditer(logical[:2048]):
            val = m.group(1).decode("utf-8", errors="replace").strip()
            if val and val not in attr_hints:
                attr_hints.append(val)
                if len(attr_hints) >= 6:
                    break
            if "." in val and dual_crc32_key(val) == (c0, c1) and val not in verified:
                verified.append(val)

    return {
        "crc32_verified_names": verified,
        "tblx_code_hint": tblx_code,
        "mapping_name": hint_row.get("mapped_name") or None,
        "mapping_internal_ids": hint_row.get("internal_ids") or None,
        "xml_attr_hints": attr_hints,
    }


def reconstruct_v2_logical_payload(
    fh: Any,
    rec: bdi.ResourceIndexRecord,
    entry: bdi.DataIndexEntry,
) -> bytes:
    """Reconstruct one v2 record's exact c3-byte logical payload with full header/CRC verification."""
    if (rec.c0, rec.c1, rec.c2, rec.c3, rec.c4, rec.c5, rec.c6) != (
        entry.c0,
        entry.c1,
        entry.c2,
        entry.c3,
        entry.c4,
        entry.c5,
        entry.c6,
    ):
        raise ValueError(f"Record {rec.record_id}: PF01 index and Data.index.txt fields disagree")
    if rec.c5 < 16 or not (4 <= rec.c4 <= rec.c3):
        raise ValueError(f"Record {rec.record_id}: invalid c3/c4/c5 ({rec.c3}/{rec.c4}/{rec.c5})")

    fh.seek(rec.c5 - 16)
    hdr = fh.read(16)
    expected_hdr = struct.pack(
        "<4I",
        BLOCK_MARKER,
        rec.c0 ^ BLOCK_C0_XOR,
        rec.c1 ^ BLOCK_C1_XOR,
        rec.c2 ^ BLOCK_C2_XOR,
    )
    if hdr != expected_hdr:
        raise ValueError(f"Record {rec.record_id}: eyuq block header mismatch")

    disk_len = rec.c4 - 4
    disk = fh.read(disk_len)
    if len(disk) != disk_len:
        raise ValueError(f"Record {rec.record_id}: short read ({len(disk)} != {disk_len})")
    if (zlib.crc32(disk) & 0xFFFFFFFF) != rec.c2:
        raise ValueError(f"Record {rec.record_id}: disk prefix CRC32 mismatch")

    full_stream = disk + struct.pack("<I", entry.tail4)
    if rec.is_compressed:
        logical, _ = bdi.decompress_lzma1_known_size(full_stream, rec.c3)
        return logical
    if len(full_stream) != rec.c3:
        raise ValueError(f"Record {rec.record_id}: stored stream len {len(full_stream)} != c3 {rec.c3}")
    return full_stream


def read_source_prefix(fh: Any, rec: bdi.ResourceIndexRecord) -> bytes:
    """Read the unpadded original recovered prefix from the untouched Sina Resource.data."""
    fh.seek(rec.c5)
    disk = fh.read(rec.c4 - 4)
    if len(disk) != rec.c4 - 4:
        raise ValueError(f"Source record {rec.record_id}: short read")
    if rec.is_compressed:
        return emr.decompress_lzma1_raw_prefix(disk, rec.c3)
    return disk


def audit_repack(
    repack_dir: Path,
    *,
    source_archive: Path | None = None,
    names_dir: Path | None = None,
    sina_dll: Path | None = None,
    include_all_tblx: bool = False,
    include_all_xml_hazards: bool = False,
) -> dict[str, Any]:
    """Run full read-only XML + embedded-XML audit across all records of a repacked directory."""
    resource_path = repack_dir / "Resource.data"
    data_index_path = repack_dir / "Data.index.txt"
    manifest_path = repack_dir / "manifest.json"

    summary_v2, recs_v2, secondary_v2 = bdi.read_resource_archive_index(resource_path)
    parsed_di = bdi.parse_data_index(data_index_path.read_bytes(), strict_exact_length=True)
    entries_di = parsed_di.document.entries
    if len(recs_v2) != len(entries_di):
        raise ValueError(f"Record count mismatch: Resource.data={len(recs_v2)}, Data.index={len(entries_di)}")

    manifest_checks: dict[str, Any] = {"present": manifest_path.is_file()}
    if manifest_path.is_file():
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_checks["schema"] = manifest_data.get("schema")
        manifest_checks["resource_data_size_matches"] = (
            manifest_data.get("output", {}).get("resource_data", {}).get("size") == resource_path.stat().st_size
        )
        manifest_checks["data_index_size_matches"] = (
            manifest_data.get("output", {}).get("data_index_txt", {}).get("size") == data_index_path.stat().st_size
        )
        manifest_checks["data_index_crc32_matches"] = (
            manifest_data.get("data_index", {}).get("file_crc32_u32") == parsed_di.file_crc32
        )
        manifest_checks["records_count_matches"] = (
            manifest_data.get("record_statistics", {}).get("records") == len(recs_v2)
        )
        manifest_checks["manifest_type_counts_xml"] = (
            manifest_data.get("record_statistics", {}).get("type_counts", {}).get("xml")
        )
        manifest_checks["manifest_type_counts_tblx"] = (
            manifest_data.get("record_statistics", {}).get("type_counts", {}).get("tblx")
        )
        manifest_checks["manifest_pad_xml_tag_close_space_pad"] = (
            manifest_data.get("record_statistics", {})
            .get("pad_strategy_counts", {})
            .get("xml_tag_close_space_pad")
        )

    recs_src: list[bdi.ResourceIndexRecord] | None = None
    if source_archive is not None and source_archive.is_file():
        _, recs_src, _ = bdi.read_resource_archive_index(source_archive)
        if len(recs_src) != len(recs_v2):
            raise ValueError(f"Source record count {len(recs_src)} != v2 {len(recs_v2)}")

    crc_to_names, record_hints = load_name_lookup(names_dir)
    dll_anchors = inspect_sina_rapidxml_anchors(sina_dll) if (sina_dll is not None and sina_dll.is_file()) else None

    detected_type_counts: Counter[str] = Counter()
    standalone_xml_total = 0
    standalone_xml_by_detected_type: Counter[str] = Counter()
    standalone_raw_et_ok = 0
    standalone_strict_et_ok = 0
    standalone_encoding_mismatch_records: list[dict[str, Any]] = []
    standalone_failures: list[dict[str, Any]] = []
    standalone_failure_categories: Counter[str] = Counter()
    standalone_xml_hazards_on_valid: list[dict[str, Any]] = []
    standalone_cdata_count = 0
    standalone_comment_count = 0
    standalone_cdata_angle_count = 0
    standalone_comment_angle_count = 0
    standalone_attr_gt_count = 0
    standalone_dropped_tail_kinds: Counter[str] = Counter()
    standalone_v2_repair_none_count = 0
    standalone_v2_repair_none_reasons: Counter[str] = Counter()
    standalone_prefix_exact_kept_count = 0
    standalone_prefix_trimmed_count = 0
    standalone_truncated_open_tag_samples: list[dict[str, Any]] = []
    standalone_shapes_summary: list[dict[str, Any]] = []

    tblx_total = 0
    tblx_layout_exact = 0
    tblx_v2_strict_ok = 0
    tblx_v2_failures: list[dict[str, Any]] = []
    tblx_failure_categories: Counter[str] = Counter()
    tblx_shortfall_counts: Counter[int] = Counter()
    tblx_suffix_all_ok = 0
    tblx_encoding_mismatch_count = 0
    tblx_codepages: Counter[int] = Counter()
    tblx_versions: Counter[int] = Counter()
    tblx_all_records: list[dict[str, Any]] = []

    other_embedded_xml_hits: list[dict[str, Any]] = []
    reconstruct_failures: list[dict[str, Any]] = []

    src_fh = source_archive.open("rb") if (recs_src is not None and source_archive is not None) else None
    try:
        with resource_path.open("rb") as v2_fh:
            for idx, (rec_v2, entry_di) in enumerate(zip(recs_v2, entries_di)):
                try:
                    logical_v2 = reconstruct_v2_logical_payload(v2_fh, rec_v2, entry_di)
                except Exception as exc:
                    reconstruct_failures.append(
                        {"record_id": rec_v2.record_id, "key": rec_v2.key_hex, "error": str(exc)}
                    )
                    continue

                dtype, _ext = emr.detect_content_type(logical_v2)
                detected_type_counts[dtype] += 1

                def _get_source_prefix() -> bytes | None:
                    if src_fh is not None and recs_src is not None:
                        rec_src = recs_src[idx]
                        if (rec_src.c0, rec_src.c1) == (rec_v2.c0, rec_v2.c1):
                            return read_source_prefix(src_fh, rec_src)
                    return None

                # 1. TBLX embedded XML audit
                if logical_v2.startswith(TBLX_MAGIC):
                    source_prefix = _get_source_prefix()
                    tblx_total += 1
                    tblx_info = parse_tblx_container(logical_v2, source_prefix)
                    name_info = infer_record_name(
                        rec_v2.record_id,
                        rec_v2.c0,
                        rec_v2.c1,
                        logical_v2,
                        crc_to_names,
                        record_hints,
                        tblx_code=tblx_info.get("table_code"),
                    )
                    if tblx_info.get("layout_exact"):
                        tblx_layout_exact += 1
                    if tblx_info.get("valid_tblx_header"):
                        tblx_codepages[tblx_info["codepage"]] += 1
                        tblx_versions[tblx_info["version"]] += 1

                    v2_out = tblx_info.get("v2_xml_outcome") or {}
                    if v2_out.get("encoding_mismatch"):
                        tblx_encoding_mismatch_count += 1
                    if v2_out.get("strict_et_ok"):
                        tblx_v2_strict_ok += 1
                    else:
                        cat = v2_out.get("failure_category") or "tblx_invalid_header_or_layout"
                        tblx_failure_categories[cat] += 1

                    suf = tblx_info.get("suffix_restoration_check") or {}
                    sf = suf.get("shortfall_bytes")
                    if isinstance(sf, int):
                        tblx_shortfall_counts[sf] += 1
                    if (
                        suf.get("exact_closing_output_suffix_match")
                        and suf.get("restored_preserves_all_prefix_bytes")
                        and suf.get("restored_et_utf8_direct_ok")
                    ):
                        tblx_suffix_all_ok += 1

                    row = {
                        "record_id": rec_v2.record_id,
                        "c0": f"0x{rec_v2.c0:08x}",
                        "c1": f"0x{rec_v2.c1:08x}",
                        "key": rec_v2.key_hex,
                        "c3": rec_v2.c3,
                        "c4_v2": rec_v2.c4,
                        "name_inference": name_info,
                        **tblx_info,
                    }
                    if not v2_out.get("strict_et_ok"):
                        tblx_v2_failures.append(row)
                    if include_all_tblx:
                        tblx_all_records.append(row)
                    continue

                # 2. Standalone XML audit
                if is_standalone_xml_candidate(logical_v2, dtype):
                    source_prefix = _get_source_prefix()
                    standalone_xml_total += 1
                    standalone_xml_by_detected_type[dtype] += 1
                    outcome = parse_xml_strict(logical_v2, source_prefix=source_prefix, is_embedded_tblx=False)
                    if outcome.raw_et_ok:
                        standalone_raw_et_ok += 1
                    if outcome.strict_et_ok:
                        standalone_strict_et_ok += 1

                    if logical_v2.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<shapes"):
                        standalone_shapes_summary.append(
                            {
                                "record_id": rec_v2.record_id,
                                "key": rec_v2.key_hex,
                                "c3": rec_v2.c3,
                                "strict_et_ok": outcome.strict_et_ok,
                                "head_repr": repr(logical_v2[:64]),
                                "tail_repr": repr(logical_v2[-64:]),
                            }
                        )

                    repair_diag: dict[str, Any] | None = None
                    if source_prefix is not None:
                        repair_diag = inspect_v2_repair_xml_tail_behavior(source_prefix, rec_v2.c3)
                        if repair_diag["has_cdata"]:
                            standalone_cdata_count += 1
                        if repair_diag["has_comment"]:
                            standalone_comment_count += 1
                        if repair_diag["cdata_contains_angle_tag_like"]:
                            standalone_cdata_angle_count += 1
                        if repair_diag["comment_contains_angle_tag_like"]:
                            standalone_comment_angle_count += 1
                        if repair_diag["attr_value_contains_gt"]:
                            standalone_attr_gt_count += 1
                        if repair_diag["dropped_tail_kind"] is not None:
                            standalone_dropped_tail_kinds[repair_diag["dropped_tail_kind"]] += 1
                            if repair_diag["dropped_tail_kind"] not in (
                                "whitespace_only",
                                "bare_lt_start_of_closing_or_next_tag",
                                "truncated_closing_tag",
                            ):
                                standalone_truncated_open_tag_samples.append(
                                    {
                                        "record_id": rec_v2.record_id,
                                        "key": rec_v2.key_hex,
                                        "c3": rec_v2.c3,
                                        "shortfall_bytes": rec_v2.c3 - len(source_prefix),
                                        "dropped_tail_kind": repair_diag["dropped_tail_kind"],
                                        "dropped_tail_repr": repair_diag["tail_after_last_gt_repr"],
                                        "v2_stack_at_end": repair_diag["v2_stack_at_end"],
                                        "strict_et_ok": outcome.strict_et_ok,
                                    }
                                )
                        if repair_diag["v2_repair_returned_none"]:
                            standalone_v2_repair_none_count += 1
                            standalone_v2_repair_none_reasons[str(repair_diag["v2_repair_none_reason"])] += 1
                        if logical_v2.startswith(source_prefix):
                            standalone_prefix_exact_kept_count += 1
                        else:
                            standalone_prefix_trimmed_count += 1

                    name_info = infer_record_name(
                        rec_v2.record_id,
                        rec_v2.c0,
                        rec_v2.c1,
                        logical_v2,
                        crc_to_names,
                        record_hints,
                    )

                    if outcome.encoding_mismatch or (outcome.strict_et_ok and not outcome.raw_et_ok):
                        standalone_encoding_mismatch_records.append(
                            {
                                "record_id": rec_v2.record_id,
                                "key": rec_v2.key_hex,
                                "c3": rec_v2.c3,
                                "declared_encoding": outcome.declared_encoding,
                                "actual_decode_encoding": outcome.actual_decode_encoding,
                                "encoding_mismatch": outcome.encoding_mismatch,
                                "raw_et_error": outcome.raw_et_error,
                                "strict_et_ok": outcome.strict_et_ok,
                                "root_tag": outcome.root_tag,
                                "name_inference": name_info,
                            }
                        )

                    if not outcome.strict_et_ok:
                        cat = outcome.failure_category or "other_xml_parse_error"
                        standalone_failure_categories[cat] += 1
                        src_len = len(source_prefix) if source_prefix is not None else None
                        diff_start = max(0, (src_len or len(logical_v2)) - 120)
                        line_ev = extract_error_line_evidence(
                            logical_v2,
                            outcome.error_line,
                            outcome.error_column,
                            source_prefix=source_prefix,
                        )
                        standalone_failures.append(
                            {
                                "record_id": rec_v2.record_id,
                                "c0": f"0x{rec_v2.c0:08x}",
                                "c1": f"0x{rec_v2.c1:08x}",
                                "key": rec_v2.key_hex,
                                "c3": rec_v2.c3,
                                "c4_v2": rec_v2.c4,
                                "detected_type": dtype,
                                "failure_category": cat,
                                "raw_et_error": outcome.raw_et_error,
                                "strict_et_error": outcome.strict_et_error,
                                "error_line_evidence": line_ev,
                                "declared_encoding": outcome.declared_encoding,
                                "actual_decode_encoding": outcome.actual_decode_encoding,
                                "encoding_mismatch": outcome.encoding_mismatch,
                                "has_nul_bytes": outcome.has_nul_bytes,
                                "source_prefix_len": src_len,
                                "shortfall_bytes": (rec_v2.c3 - src_len) if src_len is not None else None,
                                "head_repr": repr(logical_v2[:160]),
                                "source_prefix_tail_repr": repr(source_prefix[-160:])
                                if source_prefix is not None
                                else None,
                                "source_prefix_tail_hex": source_prefix[-64:].hex()
                                if source_prefix is not None
                                else None,
                                "v2_repaired_tail_repr": repr(logical_v2[diff_start:]),
                                "v2_repaired_tail_hex": logical_v2[-64:].hex(),
                                "repair_xml_tail_diag": repair_diag,
                                "name_inference": name_info,
                            }
                        )
                    elif include_all_xml_hazards and repair_diag is not None and (
                        repair_diag["cdata_contains_angle_tag_like"]
                        or repair_diag["comment_contains_angle_tag_like"]
                        or repair_diag["attr_value_contains_gt"]
                        or repair_diag["v2_repair_returned_none"]
                        or repair_diag["unclosed_comment_in_prefix"]
                        or repair_diag["unclosed_cdata_in_prefix"]
                    ):
                        standalone_xml_hazards_on_valid.append(
                            {
                                "record_id": rec_v2.record_id,
                                "key": rec_v2.key_hex,
                                "c3": rec_v2.c3,
                                "root_tag": outcome.root_tag,
                                "shortfall_bytes": rec_v2.c3 - len(source_prefix),
                                "source_prefix_tail_repr": repr(source_prefix[-120:]),
                                "v2_repaired_tail_repr": repr(logical_v2[max(0, len(source_prefix) - 80) :]),
                                "repair_xml_tail_diag": repair_diag,
                                "name_inference": name_info,
                            }
                        )
                    continue

                # 3. Scan ALL other records for any non-TBLX embedded XML marker
                xml_pos = logical_v2.find(b"<?xml")
                if xml_pos < 0:
                    xml_pos = logical_v2.find(b"<output ")
                if xml_pos >= 0:
                    other_embedded_xml_hits.append(
                        {
                            "record_id": rec_v2.record_id,
                            "key": rec_v2.key_hex,
                            "c3": rec_v2.c3,
                            "detected_type": dtype,
                            "marker_offset": xml_pos,
                            "snippet_repr": repr(logical_v2[xml_pos : xml_pos + 160]),
                            "tail_repr": repr(logical_v2[-80:]),
                            "name_inference": infer_record_name(
                                rec_v2.record_id,
                                rec_v2.c0,
                                rec_v2.c1,
                                logical_v2,
                                crc_to_names,
                                record_hints,
                            ),
                        }
                    )
    finally:
        if src_fh is not None:
            src_fh.close()

    return {
        "audit_scope": {
            "read_only": True,
            "stdlib_only": True,
            "repack_dir": str(repack_dir),
            "source_archive": str(source_archive) if source_archive else None,
            "names_dir": str(names_dir) if names_dir else None,
            "claims_xml_semantic_completeness": False,
            "claims_client_playability": False,
        },
        "engine_static_anchors": dll_anchors,
        "archive_verification": {
            "resource_data_size": resource_path.stat().st_size,
            "resource_data_sha256": stream_sha256(resource_path),
            "data_index_size": data_index_path.stat().st_size,
            "data_index_sha256": stream_sha256(data_index_path),
            "data_index_crc32_hex": f"0x{parsed_di.file_crc32:08x}",
            "data_index_crc32_u32": parsed_di.file_crc32,
            "pf01_records": len(recs_v2),
            "pf01_secondary_entries": len(secondary_v2),
            "pf01_index_crc32_ok": summary_v2.index_crc32_ok,
            "pf01_layout_contiguous": summary_v2.layout_contiguous,
            "reconstructed_ok": len(recs_v2) - len(reconstruct_failures),
            "reconstruct_failures": reconstruct_failures,
            "manifest_checks": manifest_checks,
        },
        "detected_type_counts": dict(detected_type_counts.most_common()),
        "standalone_xml": {
            "total_candidates": standalone_xml_total,
            "by_detected_type": dict(standalone_xml_by_detected_type),
            "raw_et_bytes_ok": standalone_raw_et_ok,
            "strict_et_unicode_ok": standalone_strict_et_ok,
            "strict_et_failed": len(standalone_failures),
            "failure_categories": dict(standalone_failure_categories),
            "encoding_metadata_notes_count": len(standalone_encoding_mismatch_records),
            "encoding_metadata_notes": standalone_encoding_mismatch_records,
            "repair_xml_tail_corpus_stats": {
                "has_cdata": standalone_cdata_count,
                "has_comment": standalone_comment_count,
                "cdata_with_angle_tag_like": standalone_cdata_angle_count,
                "comment_with_angle_tag_like": standalone_comment_angle_count,
                "attr_value_contains_gt": standalone_attr_gt_count,
                "dropped_tail_kinds": dict(standalone_dropped_tail_kinds),
                "v2_repair_returned_none": standalone_v2_repair_none_count,
                "v2_repair_none_reasons": dict(standalone_v2_repair_none_reasons),
                "prefix_exact_kept": standalone_prefix_exact_kept_count,
                "prefix_trimmed_by_repair": standalone_prefix_trimmed_count,
            },
            "non_closing_dropped_tail_samples": standalone_truncated_open_tag_samples,
            "shapes_records": standalone_shapes_summary,
            "failures": standalone_failures,
            "hazards_on_valid": standalone_xml_hazards_on_valid,
        },
        "tblx_embedded_xml": {
            "total_records": tblx_total,
            "layout_exact_count": tblx_layout_exact,
            "versions": dict(tblx_versions),
            "codepages": dict(tblx_codepages),
            "v2_strict_et_ok": tblx_v2_strict_ok,
            "v2_strict_et_failed": len(tblx_v2_failures),
            "v2_failure_categories": dict(tblx_failure_categories),
            "encoding_mismatch_count": tblx_encoding_mismatch_count,
            "shortfall_histogram": {str(k): v for k, v in sorted(tblx_shortfall_counts.items())},
            "exact_closing_output_suffix_restorable_and_et_ok": tblx_suffix_all_ok,
            "failures": tblx_v2_failures,
            "all_records": tblx_all_records if include_all_tblx else [],
        },
        "other_embedded_xml": {
            "total_hits": len(other_embedded_xml_hits),
            "hits": other_embedded_xml_hits,
        },
    }


def format_summary(report: dict[str, Any]) -> str:
    av = report["archive_verification"]
    sx = report["standalone_xml"]
    tx = report["tblx_embedded_xml"]
    ox = report["other_embedded_xml"]
    ea = report.get("engine_static_anchors")
    lines = [
        f"MyHero v2 XML Audit ({report['audit_scope']['repack_dir']})",
        f"  Records reconstructed: {av['reconstructed_ok']}/{av['pf01_records']} (reconstruct_failures={len(av['reconstruct_failures'])})",
    ]
    if ea:
        lines.append(
            f"  Sina EngineCore.dll anchors: sha256_ok={ea.get('matches_sina_sha256')}, "
            f"cmp_[edi]_gt_ok={ea.get('cmp_gt_starts_with_cmp_edi_3e')}, "
            f"throw_call_ok={ea.get('throw_call_is_e8_rel32')}, "
            f"msg={ea.get('msg_ascii')!r}"
        )
    lines.extend(
        [
            f"  Standalone XML: total={sx['total_candidates']}, strict_ok={sx['strict_et_unicode_ok']}, raw_bytes_ok={sx['raw_et_bytes_ok']}, failed={sx['strict_et_failed']}",
            f"    Failure categories: {sx['failure_categories']}",
            f"    Encoding metadata notes: {sx['encoding_metadata_notes_count']}",
            f"    repair_xml_tail stats: {sx['repair_xml_tail_corpus_stats']}",
            f"  TBLX embedded XML: total={tx['total_records']}, layout_exact={tx['layout_exact_count']}, v2_strict_ok={tx['v2_strict_et_ok']}, v2_failed={tx['v2_strict_et_failed']}",
            f"    Failure categories: {tx['v2_failure_categories']}",
            f"    Encoding mismatch (declared utf-16 vs UTF-8 bytes): {tx['encoding_mismatch_count']}",
            f"    Shortfall histogram: {tx['shortfall_histogram']}",
            f"    Exact '</output>' suffix restorable & ElementTree OK: {tx['exact_closing_output_suffix_restorable_and_et_ok']}/{tx['total_records']}",
            f"  Other embedded XML markers: {ox['total_hits']}",
        ]
    )
    return "\n".join(lines)


def inspect_specific_records(
    repack_dir: Path,
    record_ids: set[int],
    *,
    source_archive: Path | None = None,
) -> list[dict[str, Any]]:
    """Read-only detailed byte/text inspection of specific record IDs."""
    resource_path = repack_dir / "Resource.data"
    data_index_path = repack_dir / "Data.index.txt"
    _, recs_v2, _ = bdi.read_resource_archive_index(resource_path)
    parsed_di = bdi.parse_data_index(data_index_path.read_bytes(), strict_exact_length=True)
    entries_di = parsed_di.document.entries
    recs_src: list[bdi.ResourceIndexRecord] | None = None
    if source_archive is not None and source_archive.is_file():
        _, recs_src, _ = bdi.read_resource_archive_index(source_archive)

    results: list[dict[str, Any]] = []
    src_fh = source_archive.open("rb") if (recs_src is not None and source_archive is not None) else None
    try:
        with resource_path.open("rb") as v2_fh:
            for idx, (rec_v2, entry_di) in enumerate(zip(recs_v2, entries_di)):
                if rec_v2.record_id not in record_ids:
                    continue
                logical_v2 = reconstruct_v2_logical_payload(v2_fh, rec_v2, entry_di)
                source_prefix = read_source_prefix(src_fh, recs_src[idx]) if (src_fh and recs_src) else None
                item: dict[str, Any] = {
                    "record_id": rec_v2.record_id,
                    "key": rec_v2.key_hex,
                    "c3": rec_v2.c3,
                    "src_prefix_len": len(source_prefix) if source_prefix is not None else None,
                    "head_repr": repr(logical_v2[:320]),
                    "tail_repr": repr(logical_v2[-240:]),
                    "src_tail_repr": repr(source_prefix[-240:]) if source_prefix is not None else None,
                }
                if len(logical_v2) <= 2048:
                    item["full_v2_repr"] = repr(logical_v2)
                    if source_prefix is not None:
                        item["full_src_repr"] = repr(source_prefix)
                else:
                    outcome = parse_xml_strict(logical_v2, source_prefix=source_prefix)
                    if outcome.error_line is not None:
                        lines = logical_v2.splitlines(keepends=True)
                        lo = max(0, outcome.error_line - 6)
                        hi = min(len(lines), outcome.error_line + 3)
                        item["error_window"] = [
                            {"line": lo + i + 1, "repr": repr(lines[lo + i])}
                            for i in range(hi - lo)
                        ]
                results.append(item)
    finally:
        if src_fh is not None:
            src_fh.close()
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repack-dir", type=Path, default=DEFAULT_REPACK_DIR)
    parser.add_argument("--source-archive", type=Path, default=DEFAULT_SOURCE_ARCHIVE)
    parser.add_argument("--names-dir", type=Path, default=DEFAULT_NAMES_DIR)
    parser.add_argument("--sina-dll", type=Path, default=DEFAULT_SINA_DLL)
    parser.add_argument("--format", choices=("json", "summary"), default="json")
    parser.add_argument("--include-all-tblx", action="store_true")
    parser.add_argument("--include-all-xml-hazards", action="store_true")
    parser.add_argument(
        "--inspect-records",
        type=str,
        default="",
        help="Comma-separated record IDs to inspect in detail (read-only).",
    )
    args = parser.parse_args(argv)

    source_arg = args.source_archive if args.source_archive and args.source_archive.exists() else None
    names_arg = args.names_dir if args.names_dir and args.names_dir.exists() else None
    dll_arg = args.sina_dll if args.sina_dll and args.sina_dll.exists() else None

    if args.inspect_records.strip():
        ids = {int(tok.strip()) for tok in args.inspect_records.split(",") if tok.strip()}
        detail = inspect_specific_records(args.repack_dir, ids, source_archive=source_arg)
        print(json.dumps(detail, indent=2, ensure_ascii=False))
        return 0

    report = audit_repack(
        args.repack_dir,
        source_archive=source_arg,
        names_dir=names_arg,
        sina_dll=dll_arg,
        include_all_tblx=args.include_all_tblx,
        include_all_xml_hazards=args.include_all_xml_hazards,
    )
    if args.format == "summary":
        print(format_summary(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
