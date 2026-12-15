"""Select MyHero tail candidates using read-only file-format constraints.

A unique format-valid candidate is not authenticated original content. Decoder
uniqueness and the optional historical encoder-model assumption remain separate.
No source bytes, Lua code, or native binaries are modified or executed.
"""
from __future__ import annotations

import hashlib
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from typing import Any, Iterable

from tools.audit_myhero_lua_tails import lex_lua51, parse_lua51_syntax


def _out(verdict: str, check: str, **details: Any) -> dict[str, Any]:
    return {"verdict": verdict, "check": check, **details}


def _xml_check(data: bytes) -> dict[str, Any]:
    # Parse decoded Unicode so a wrong legacy encoding declaration cannot
    # manufacture syntax failures. This view never replaces the actual bytes.
    encodings = ("utf-16",) if data.startswith((b"\xff\xfe", b"\xfe\xff")) else ("utf-8-sig", "gb18030")
    text = None
    used = None
    for encoding in encodings:
        try:
            text = data.decode(encoding)
            used = encoding
            break
        except UnicodeError:
            continue
    if text is None:
        return _out("invalid", "xml_unicode", reason="Cannot decode supported legacy encodings")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return _out("unknown", "xml_unicode", reason="DTD/entity input is not interpreted")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return _out("invalid", "xml_unicode", encoding=used, reason=str(exc), position=list(exc.position))
    return _out("valid", "xml_unicode", encoding=used, root=root.tag)


def evaluate_payload(payload: bytes, kind: str) -> dict[str, Any]:
    """Validate the complete candidate, never repair it or execute its contents."""
    if kind == "lua":
        result = parse_lua51_syntax(payload)
        return _out("valid" if result.status == "ok" else "invalid", "lua51_syntax",
                    status=result.status, reason=result.error_message)
    if kind == "xml":
        return _xml_check(payload)
    if kind == "tblx":
        if len(payload) < 24:
            return _out("invalid", "tblx_schema", reason="Short header")
        magic, version, codepage, data_size, string_size, xml_size = struct.unpack_from("<4s5I", payload)
        if magic != b"tblx" or version != 1 or 24 + data_size + string_size + xml_size != len(payload):
            return _out("invalid", "tblx_schema", reason="Invalid container layout")
        if codepage != 65001:
            return _out("unknown", "tblx_schema", reason="Unsupported schema codepage", codepage=codepage)
        result = _xml_check(payload[24 + data_size + string_size:])
        return {**result, "container_check": "tblx_layout_exact"}
    if kind == "png":
        if not payload.startswith(b"\x89PNG\r\n\x1a\n"):
            return _out("invalid", "png_chunk_crc32", reason="Bad signature")
        offset = 8
        first = True
        while offset < len(payload):
            if offset + 12 > len(payload):
                return _out("invalid", "png_chunk_crc32", reason="Short chunk header/CRC")
            size = int.from_bytes(payload[offset:offset + 4], "big")
            end = offset + 12 + size
            if end > len(payload):
                return _out("invalid", "png_chunk_crc32", reason="Truncated chunk")
            chunk_type = payload[offset + 4:offset + 8]
            if first and (chunk_type != b"IHDR" or size != 13):
                return _out("invalid", "png_chunk_crc32", reason="IHDR must be first and 13 bytes")
            first = False
            checksum = int.from_bytes(payload[end - 4:end], "big")
            if zlib.crc32(payload[offset + 4:end - 4]) != checksum:
                return _out("invalid", "png_chunk_crc32", reason="Chunk CRC32 mismatch")
            if chunk_type == b"IEND":
                return _out("valid" if size == 0 and end == len(payload) else "invalid", "png_chunk_crc32")
            offset = end
        return _out("invalid", "png_chunk_crc32", reason="Missing IEND")
    if kind == "tga":
        # A recognized TGA v2 signature is a constraint. Old-style TGA files
        # lacking this optional footer remain unknown, not invalid.
        return _out("valid" if payload.endswith(b"TRUEVISION-XFILE.\x00") else "unknown", "tga_optional_footer")
    return _out("unknown", "no_format_constraint", kind=kind)


def select_candidates(candidates: Iterable[dict[str, Any]], kind: str, *,
                      allow_encoder_model: bool = False) -> dict[str, Any]:
    """Input items: tail4_hex, payload (bytes), encoder_model_match (bool).

    All decoder-valid candidates must be supplied. Same-plaintext entries are
    deduplicated for selection, with all corresponding tails retained. An
    encoder-model filter is opt-in and explicitly changes the evidence label.
    """
    groups: dict[bytes, dict[str, Any]] = {}
    for item in candidates:
        payload = item["payload"]
        tail = item["tail4_hex"]
        if not isinstance(payload, bytes) or not isinstance(tail, str) or len(bytes.fromhex(tail)) != 4:
            raise ValueError("Each candidate needs a bytes payload and exactly four tail bytes")
        group = groups.setdefault(payload, {"tail4_hex": [], "encoder_model_match": False,
                                            "format": evaluate_payload(payload, kind)})
        if tail not in group["tail4_hex"]:
            group["tail4_hex"].append(tail)
        group["encoder_model_match"] |= bool(item.get("encoder_model_match", False))
    rows = [{"payload_sha256": hashlib.sha256(payload).hexdigest(), "size": len(payload), **group}
            for payload, group in groups.items()]
    eligible = [row for row in rows if row["format"]["verdict"] != "invalid"]
    method = "unresolved"
    chosen = None
    if len(eligible) == 1:
        chosen = eligible[0]
        method = "decoder_unique" if len(rows) == 1 else "format_unique"
    elif len(eligible) > 1:
        # Lua candidates differing only in whitespace/comments can be used
        # without inventing a function body or changing tokens. Keep the exact
        # byte alternatives visible; this is not original-byte recovery.
        if kind == "lua":
            valid_payloads = [(payload, group) for payload, group in groups.items()
                              if group["format"]["verdict"] == "valid"]
            token_groups = set()
            for payload, _ in valid_payloads:
                tokens, _, _, _ = lex_lua51(payload)
                token_groups.add(tuple((token.kind, token.value) for token in tokens))
            if len(token_groups) == 1 and len(valid_payloads) == len(eligible):
                preferred, _ = min(valid_payloads, key=lambda pair: (
                    not pair[1]["encoder_model_match"],
                    len(re.findall(rb"(?<!\r)\n|\r(?!\n)", pair[0])),
                    hashlib.sha256(pair[0]).hexdigest()))
                sha = hashlib.sha256(preferred).hexdigest()
                chosen = next(row for row in eligible if row["payload_sha256"] == sha)
                method = "lua_token_equivalent"
        if chosen is None and allow_encoder_model:
            modeled = [row for row in eligible if row["encoder_model_match"]]
            if len(modeled) == 1:
                chosen = modeled[0]
                method = "encoder_model_unique"
    return {"status": "selected" if chosen else "unresolved", "method": method,
            "authenticated_original": False, "decoder_candidate_count": len(rows),
            "format_eligible_count": len(eligible), "selected": chosen, "candidates": rows}
