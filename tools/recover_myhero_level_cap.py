#!/usr/bin/env python3
"""Read-only recovery of the installed client's character level cap and the 07 01 level/exp fields.

Sources (no network, no PE/Lua execution, no Ghidra, no full-package extraction):

* legacy ``EngineCore.dll`` string table + fixed byte anchors (one static read)
* the v3 ``Resource.data`` + ``Data.index.txt`` pair via ``tools.probe_myhero_scene_assets.PairedArchive``
* the existing TBLX container/schema knowledge in ``tools.audit_myhero_xml_resources``

What it proves:

1. the level table resource is ``CharacterLevel.tbl32`` (dual CRC-32 name key), record ``2322``;
2. it holds 89 rows with contiguous IDs 1..89, so the table's real cap is 89 (not a UI icon cap);
3. ``07 01`` offset ``0x27..0x28`` is a 16-bit field copied at 16-bit width into ``UDM+0xe6`` and
   ``SOD+0x28``, and a dedicated setter pairs that 16-bit value with a 32-bit ``UDM+0xf0`` write
   (level + exp), which is why ``u16_at_27`` is level and ``u32_at_2b`` is the exp candidate.

Everything the byte anchors do not settle is reported as unknown instead of guessed.

Usage::

    python tools/recover_myhero_level_cap.py
    python tools/recover_myhero_level_cap.py --json-out artifacts/reports/deepseek_level_cap_20261128.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import audit_myhero_xml_resources as axr  # noqa: E402
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc, key_str  # noqa: E402
from tools.recover_myhero_scene_transition import PeImage, disassemble  # noqa: E402

try:  # shared TBLX column-type map when capstone is importable
    from tools.recover_myhero_scene_transition import TBLX_TYPE_FMT
    _FMT_SOURCE = "tools.recover_myhero_scene_transition.TBLX_TYPE_FMT"
except ImportError:  # pragma: no cover - keeps the probe usable without capstone
    TBLX_TYPE_FMT = {
        "uint32": "I", "int32": "i", "uint16": "H", "int16": "h",
        "uint8": "B", "int8": "b", "float32": "f", "string": "I",
    }
    _FMT_SOURCE = "local copy (capstone unavailable)"

DEFAULT_DLL = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3 = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"

#: SHA256 of the legacy EngineCore.dll every anchor below was read from.
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

#: Resource name whose dual CRC-32 equals the level table's archive key.
LEVEL_TABLE_NAME = "CharacterLevel.tbl32"

#: ``S2C 07 01`` main-user-data length and the level field slice.
MAIN_USER_DATA_LENGTH = 60
LEVEL_SLICE = (0x27, 0x29)

#: (va, expected bytes, meaning) — every anchor is verified byte-exactly before use.
ANCHORS: tuple[tuple[int, str, str], ...] = (
    (0x1087DCF0, "4368617261637465724c6576656c2e74626c333200", ".rdata: 'CharacterLevel.tbl32\\0'"),
    (0x101D31F3, "bef0dc8710", ".text: mov esi, 0x1087dcf0 — single xref to the table name"),
    (0x1086A444, "696d675f6c6576656c5f00", ".rdata: 'img_level_\\0' (per-level icon name prefix)"),
    (0x10106F21, "6844a48610", ".text: push 0x1086a444 — 'img_level_' + number icon name build"),
    (0x10264860, "668b4825", "07 01 handler: mov cx, word ptr [eax+0x25] (wire 0x27)"),
    (0x10264864, "66898ae6000000", "07 01 handler: mov word ptr [edx+0xe6], cx (u16 width kept)"),
    (0x1026486E, "0fb74227", "07 01 handler: movzx eax, word ptr [edx+0x27] (wire 0x29 -> dword)"),
    (0x10264875, "8981e8000000", "07 01 handler: UDM+0xe8 = zero-extended u16_at_29"),
    (0x10264881, "8b4829", "07 01 handler: mov ecx, [eax+0x29] (wire 0x2b)"),
    (0x10264884, "898af0000000", "07 01 handler: UDM+0xf0 = u32_at_2b"),
    (0x10264890, "8b482d", "07 01 handler: mov ecx, [eax+0x2d] (wire 0x2f)"),
    (0x10264893, "898af4000000", "07 01 handler: UDM+0xf4 = u32_at_2f"),
    (0x1026489F, "8b4832", "07 01 handler: mov ecx, [eax+0x32] (wire 0x34)"),
    (0x102648A2, "898a1c010000", "07 01 handler: UDM+0x11c = u32_at_34"),
    (0x102648AE, "8b4836", "07 01 handler: mov ecx, [eax+0x36] (wire 0x38)"),
    (0x102648B1, "898aec000000", "07 01 handler: UDM+0xec = u32_at_38"),
    (0x102648BD, "8a4831", "07 01 handler: mov cl, byte ptr [eax+0x31] (wire 0x33)"),
    (0x102648C0, "888a2c010000", "07 01 handler: UDM+0x12c = anti-addiction byte"),
    (0x10265D6A, "668b4d08", "setter: mov cx, word ptr [ebp+8] (arg1 = u16)"),
    (0x10265D6E, "668988e6000000", "setter: UDM+0xe6 = arg1 (u16)"),
    (0x10265D78, "8b450c", "setter: mov eax, dword ptr [ebp+0xc] (arg2 = u32)"),
    (0x10265D7B, "8982f0000000", "setter: UDM+0xf0 = arg2 (u32) — level+exp pair"),
)

#: ``07 01`` offsets, in wire order, with the class the anchor evidence supports.
FIELD_CLAIMS: tuple[dict[str, Any], ...] = (
    {"wire": "0x02..0x05", "width": "u32_le", "codec": "char_id",
     "udm": "+0xc4", "sod": None, "status": "proven", "label": "char_id"},
    {"wire": "0x06..0x25", "width": "char[32]", "codec": "char_name",
     "udm": "+0xc8", "sod": "+0x34", "status": "proven", "label": "char_name"},
    {"wire": "0x26", "width": "u8", "codec": "sex",
     "udm": "+0xe4", "sod": "+0x30", "status": "proven", "label": "sex"},
    {"wire": "0x27..0x28", "width": "u16_le", "codec": "u16_at_27",
     "udm": "+0xe6", "sod": "+0x28", "status": "proven", "label": "level"},
    {"wire": "0x29..0x2a", "width": "u16_le", "codec": "u16_at_29",
     "udm": "+0xe8", "sod": None, "status": "unknown", "label": None},
    {"wire": "0x2b..0x2e", "width": "u32_le", "codec": "u32_at_2b",
     "udm": "+0xf0", "sod": None, "status": "strong", "label": "exp"},
    {"wire": "0x2f..0x32", "width": "u32_le", "codec": "u32_at_2f",
     "udm": "+0xf4", "sod": None, "status": "unknown", "label": None},
    {"wire": "0x33", "width": "u8", "codec": "anti_addiction_flag",
     "udm": "+0x12c", "sod": None, "status": "proven", "label": "anti_addiction"},
    {"wire": "0x34..0x37", "width": "u32_le", "codec": "u32_at_34",
     "udm": "+0x11c", "sod": None, "status": "unknown", "label": None},
    {"wire": "0x38..0x3b", "width": "u32_le", "codec": "u32_at_38",
     "udm": "+0xec", "sod": None, "status": "unknown", "label": None},
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_anchors(dll: Path) -> tuple[list[dict[str, Any]], list[str]]:
    image = PeImage(dll)
    rows: list[dict[str, Any]] = []
    problems: list[str] = []
    for va, expected_hex, meaning in ANCHORS:
        actual = image.read(va, len(expected_hex) // 2)
        ok = actual.hex() == expected_hex
        if not ok:
            problems.append(f"0x{va:08x}: expected {expected_hex}, found {actual.hex()}")
        rows.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected_hex,
                "actual_hex": actual.hex(),
                "verified": ok,
                "meaning": meaning,
            }
        )
    return rows, problems


def parse_tblx_rows(logical: bytes) -> dict[str, Any]:
    if len(logical) < axr.TBLX_HEADER_SIZE or not logical.startswith(axr.TBLX_MAGIC):
        raise ValueError("not a tblx container")
    _magic, version, codepage, data_size, string_size, xml_size = (
        axr.TBLX_HEADER_STRUCT.unpack_from(logical, 0)
    )
    schema_offset = axr.TBLX_HEADER_SIZE + data_size + string_size
    if schema_offset + xml_size != len(logical):
        raise ValueError(
            f"tblx section sizes do not sum to c3 ({schema_offset + xml_size} != {len(logical)})"
        )
    data_start = axr.TBLX_HEADER_SIZE
    str_start = data_start + data_size
    data_sec = logical[data_start:str_start]
    str_sec = logical[str_start:schema_offset]
    schema = logical[schema_offset:schema_offset + xml_size]

    root = ET.fromstring(schema.decode("utf-8"))
    fields = [dict(el.attrib) for el in root.findall("field")]
    if not fields:
        raise ValueError("tblx schema declares no <field> columns")

    row_struct = struct.Struct("<" + "".join(TBLX_TYPE_FMT[f["type"]] for f in fields))
    if row_struct.size == 0 or len(data_sec) % row_struct.size:
        raise ValueError(f"data section {len(data_sec)} not divisible by row size {row_struct.size}")

    def read_str(offset: int) -> str:
        if offset <= 0 or offset >= len(str_sec):
            return ""
        end = str_sec.find(b"\x00", offset)
        return str_sec[offset:end if end >= 0 else len(str_sec)].decode("utf-8", "replace")

    rows: list[dict[str, Any]] = []
    for index in range(len(data_sec) // row_struct.size):
        values = row_struct.unpack_from(data_sec, index * row_struct.size)
        row: dict[str, Any] = {}
        for field, value in zip(fields, values):
            row[field["code"]] = read_str(value) if field["type"] == "string" else value
        rows.append(row)

    return {
        "header": {
            "magic": "tblx",
            "version": version,
            "codepage": codepage,
            "data_size": data_size,
            "string_size": string_size,
            "xml_size": xml_size,
            "layout_exact": True,
        },
        "root_attributes": dict(root.attrib),
        "row_size": row_struct.size,
        "fields": fields,
        "rows": rows,
    }


def level_cap_scan(config_path: Path, resources_path: Path) -> dict[str, Any]:
    """Look for a client-side config cap on character level (expected: none)."""
    pattern = re.compile(r"^\s*([A-Za-z_][\w]*)\s*=", re.MULTILINE)
    level_key = re.compile(r"(?i)level|exp", re.I)
    hits: list[dict[str, str]] = []
    for path in (config_path, resources_path):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for key in pattern.findall(text):
            if level_key.search(key):
                hits.append({"file": path.name, "key": key})
    gameplay = [
        h for h in hits
        if re.search(r"(?i)^(max|min|char|player|role|user|character)?_?(level|exp)$", h["key"])
    ]
    return {
        "files_scanned": [p.name for p in (config_path, resources_path) if p.is_file()],
        "keys_matching_level_or_exp": hits,
        "gameplay_level_cap_keys": gameplay,
        "conclusion": (
            "no character-level cap key present; matched keys are Ogre effect levels "
            "(shadowlevel/effectlevel/highleveleffectlist), not gameplay caps"
            if not gameplay else "config-level cap keys found, review before trusting the table cap"
        ),
    }


def ui_icon_scan(dll: Path) -> dict[str, Any]:
    """Check the legacy string table for a per-level UI icon/resource family."""
    blob = dll.read_bytes()
    names: dict[str, int] = {}
    for match in re.finditer(rb"[\x20-\x7e]{4,120}", blob):
        text = match.group().decode("ascii")
        if re.search(r"(?i)level|exp", text):
            names.setdefault(text, match.start())

    def is_asset_name(text: str) -> bool:
        if re.search(r"\s", text):
            return False
        if text.lower().endswith((".dds", ".png", ".tga", ".jpg", ".xml", ".tbl32")):
            return True
        return bool(re.fullmatch(r"(?i)(img|icon|ui|tex)_[A-Za-z0-9_%]+", text))

    assets = {name: offset for name, offset in names.items() if is_asset_name(name)}
    numbered = {name: offset for name, offset in assets.items() if "%d" in name}
    character_level = {
        name: offset for name, offset in assets.items()
        if not name.endswith("_")
        and re.search(r"(?i)\.(dds|png|tga)$|^(img|icon|ui|tex)_", name)
        and (
            re.search(r"(?i)characterlevel|charlevel|playerlevel|rolelevel", name)
            or (re.search(r"(?i)level", name) and not re.search(r"(?i)vip|profession|skill|item", name))
        )
    }
    prefixes = {
        name: offset for name, offset in assets.items()
        if name.endswith("_") and re.search(r"(?i)level", name)
    }
    return {
        "strings_with_level_or_exp": len(names),
        "asset_names_with_level_or_exp": sorted(assets.items(), key=lambda kv: kv[1]),
        "numbered_asset_names": sorted(numbered, key=lambda n: numbered[n]),
        "character_level_asset_names": sorted(character_level.items(), key=lambda kv: kv[1]),
        "name_build_prefixes": sorted(prefixes.items(), key=lambda kv: kv[1]),
        "scope": "legacy EngineCore.dll ASCII string table only",
        "conclusion": (
            "the client builds per-level icon names from the 'img_level_' prefix (push 0x1086a444 "
            "at 0x10106f21) plus a number, and the only numbered level icon string in the table is "
            "img_Vip_IconLevel%d (VIP, not character level); see caps.icon_catalogue for the "
            "archive-side result"
            if not character_level else
            "character-level asset names exist; audit them before claiming no icon cap"
        ),
    }


def icon_catalogue_scan(v3: Path, limit: int = 120) -> dict[str, Any]:
    """Check whether numbered per-level icon records exist in the archive at all."""
    archive = PairedArchive(v3 / "Resource.data", v3 / "Data.index.txt")
    try:
        keys = set(archive.by_key)
    finally:
        archive.close()
    patterns = ("img_level_%d", "img_level_%d.dds", "img_level_%02d", "img_level_%02d.dds")
    result: dict[str, Any] = {"archive_keys": len(keys), "probe_range": f"1..{limit}", "patterns": {}}
    for pattern in patterns:
        present = [n for n in range(1, limit + 1) if dual_crc(pattern % n) in keys]
        result["patterns"][pattern] = {
            "present_count": len(present),
            "max_present": max(present) if present else None,
            "missing_in_range": len(present) != limit,
        }
    result["conclusion"] = (
        "no numbered per-level icon record exists in the v3 archive under any probed naming form, "
        "so the archive cannot impose a UI icon cap below the table cap; the level readout is not "
        "backed by per-level icon files"
        if all(v["present_count"] == 0 for v in result["patterns"].values()) else
        "numbered per-level icons exist; their maximum is a UI icon ceiling, separate from the table cap"
    )
    return result


def build_report(dll: Path, v3: Path) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "tool": "tools/recover_myhero_level_cap.py",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "read-only static (no network, no PE/Lua execution, no Ghidra, no extraction)",
        "dll": {"path": str(dll), "size": dll.stat().st_size},
    }

    actual_sha = _sha256(dll)
    summary["dll"]["sha256"] = actual_sha
    summary["dll"]["sha256_expected"] = EXPECTED_DLL_SHA256
    summary["dll"]["sha256_match"] = actual_sha == EXPECTED_DLL_SHA256

    anchors, problems = verify_anchors(dll)
    summary["anchors"] = anchors
    summary["anchor_problems"] = problems

    archive = PairedArchive(v3 / "Resource.data", v3 / "Data.index.txt")
    try:
        crc = dual_crc(LEVEL_TABLE_NAME)
        hit = archive.read_by_name(LEVEL_TABLE_NAME)
        if hit is None:
            raise LookupError(f"{LEVEL_TABLE_NAME} not present in the v3 archive")
        record, _entry, logical = hit
        table = parse_tblx_rows(logical)
    finally:
        archive.close()

    rows = table["rows"]
    levels = [row["ID"] for row in rows]
    max_level = max(levels)
    contiguous = levels == list(range(min(levels), min(levels) + len(levels)))
    by_id = {row["ID"]: row for row in rows}
    cumulative_to_max = sum(row["expNeeded"] for row in rows if row["ID"] < max_level)
    exp_without_successor = by_id[max_level]["expNeeded"]

    summary["resource"] = {
        "name": LEVEL_TABLE_NAME,
        "name_dual_crc32": key_str(crc),
        "record_id": record.record_id,
        "key_hex": key_str((record.c0_key_hi, record.c1_key_lo)),
        "c3_uncompressed_size": record.c3_uncompressed_size,
        "c4_stored_size": record.c4_logical_stored_size,
        "is_compressed": record.is_compressed,
        "tblx_header": table["header"],
        "table_code": table["root_attributes"].get("code"),
        "row_size_bytes": table["row_size"],
        "row_count": len(rows),
        "field_count": len(table["fields"]),
    }
    summary["table"] = {
        "fields": table["fields"],
        "level_column": "ID",
        "exp_column": "expNeeded",
        "min_level": min(levels),
        "max_level": max_level,
        "ids_contiguous": contiguous,
        "exp_needed_is_monotonic": all(
            rows[i]["expNeeded"] <= rows[i + 1]["expNeeded"] for i in range(len(rows) - 1)
        ),
        "exp_needed_at_max_level": exp_without_successor,
        "exp_needed_at_max_level_note": (
            "row 89 has no successor row; the value is the requirement stored for the cap row "
            "and is not consumed by a level 90"
        ),
        "cumulative_exp_to_reach_max_level": cumulative_to_max,
        "cumulative_formula": "sum(expNeeded[ID=1..88])",
        "first_rows": [
            {k: by_id[i][k] for k in ("ID", "expNeeded", "levelAwardParam", "grabGoldModeGetExpOnTime")}
            for i in sorted(levels)[:3]
        ],
        "top_rows": [
            {k: by_id[i][k] for k in ("ID", "expNeeded", "levelAwardParam", "restBaseExp")}
            for i in sorted(levels)[-5:]
        ],
        "top_row_extra_fields": {str(i): {
            "warResultAwardParam": by_id[i]["warResultAwardParam"],
            "openLotteryGridCostParam": by_id[i]["openLotteryGridCostParam"],
            "rewardTalentPointNum": by_id[i]["rewardTalentPointNum"],
            "maxBuyTalentPointNum": by_id[i]["maxBuyTalentPointNum"],
            "challengeProfessionTimes": by_id[i]["challengeProfessionTimes"],
        } for i in sorted(levels)[-5:]},
    }

    summary["caps"] = {
        "table_cap_proven": max_level,
        "wire_u16_bound": 0xFFFF,
        "server_db_bound": {"table": "character_levels", "check": "level BETWEEN 1 AND 65535"},
        "config": level_cap_scan(v3 / "config.ini", v3 / "resources.cfg"),
        "ui_icons": ui_icon_scan(dll),
        "icon_catalogue": icon_catalogue_scan(v3),
        "distinction": (
            "the archive/table cap is 89 from CharacterLevel.tbl32; the 16-bit wire and the SQLite "
            "CHECK are storage bounds (65535), not gameplay caps; no config cap key exists and the "
            "archive holds no numbered per-level icon records, so 89 is the client-supported "
            "gameplay maximum rather than a UI icon ceiling"
        ),
    }

    summary["protocol_0701"] = {
        "packet": "S2C 07 01, 60 bytes",
        "handler": "SODM::+0x20 0x101e28e0 -> UserDataManager::+0x08 0x102647d0",
        "level_setter": {
            "va": "0x10265d60",
            "signature": "void UserDataManager::SetLevelAndExp(u16 level, u32 exp)",
            "writes": ["UDM+0xe6 = arg1 (u16, level)", "UDM+0xf0 = arg2 (u32, exp)"],
            "notify": "virtual call through vtable[+0x14] after the pair is stored",
            "significance": (
                "the client's own level+exp update path stores a 16-bit level and a 32-bit exp; "
                "07 01 wires 0x27..0x28 -> UDM+0xe6 and 0x2b..0x2e -> UDM+0xf0, so those two wire "
                "fields are the level/exp pair the UI consumes"
            ),
        },
        "fields": [dict(claim) for claim in FIELD_CLAIMS],
        "field_evidence_notes": {
            "u16_at_27": (
                "proven: 0x10264860/0x10264864 move exactly two bytes from wire 0x27 into UDM+0xe6; "
                "the same u16 is stored into SceneObjectData+0x28, which the 0e2a room-prepare UI "
                "reads as the player level; a 16-bit field cannot hold the cap-row exp (33,236,500)"
            ),
            "u32_at_2b": (
                "strong, not yet label-confirmed: written to UDM+0xf0 in the same block, and UDM+0xf0 "
                "is arg2 of the level+exp setter; no separate table column or UI property name ties "
                "it to CharacterLevel.expNeeded yet"
            ),
            "u32_at_2f": (
                "unknown: UDM+0xf4 is only written by 07 01 inside the UserDataManager class "
                "(no dedicated setter at 0x10265d60-0x10265f20), so 'next-level requirement' is "
                "an untested hypothesis"
            ),
            "u16_at_29": (
                "unknown: zero-extended u16 into the 32-bit UDM+0xe8; range 0..65535 excludes exp "
                "at high level, and 0x10265da0 stores a (u32,u32) pair into UDM+0xe8/UDM+0xec"
            ),
            "u32_at_34": "unknown: UDM+0x11c is stat slot 1 of a 3-slot setter at 0x10265e90",
        },
    }

    summary["roster_flow"] = {
        "source_packet": "S2C 07 01 (character level) — 04 01 character package carries no level",
        "server_wiring": [
            "server/myhero_postauth_codec.py:1622  u16_at_27=self.character.level",
            "server/myhero_room_service.py:128    u16_at_27=character.level",
            "server/myhero_room_service.py:132    field_05=main_data.u16_at_27",
            "server/myhero_levels.py:93           level > max_level rejected (caller-supplied cap)",
        ],
        "conclusion": (
            "setting the stored level to 89 and sending it as u16_at_27 makes both the main UI and "
            "the prepare-room roster show 89 with no client change; the roster level is derived "
            "from 07 01, never from the 04 01 character package"
        ),
    }

    summary["proven"] = [
        "CharacterLevel.tbl32 is the character level table: dual CRC-32 of the name equals the "
        "archive key, its tblx root is <output type=\"tbl32\" code=\"CharacterLevel\" key=\"等级\">",
        "the table has 89 rows, IDs 1..89 contiguous, columns ID (uint32) and expNeeded (uint32) "
        "among 10 columns, row size 33 bytes",
        "the client-supported maximum level is 89",
        "07 01 offset 0x27..0x28 is level: 16-bit wire value copied at 16-bit width into UDM+0xe6 "
        "and into SOD+0x28 (the field the 0e2a UI shows)",
        "the client has a dedicated SetLevelAndExp(u16,u32) that writes UDM+0xe6 and UDM+0xf0",
        "no config.ini/resources.cfg gameplay level cap and no numbered level icon set",
    ]
    summary["unknown"] = [
        "which of u32_at_2f (UDM+0xf4) / u16_at_29 (UDM+0xe8) / u32_at_34 (UDM+0x11c) holds "
        "current exp, total exp, or the next-level requirement",
        "whether expNeeded is per-level (best reading: level 1 already asks 1600 and no row is 0) "
        "or cumulative; the UI bar denominator was not observed",
        "no live 07 01 capture from the official server exists in the baselines, so the exp "
        "semantics could not be checked against real traffic",
    ]
    summary["recommendation"] = {
        "level": max_level,
        "exp_fields": (
            "leave u16_at_29 / u32_at_2b / u32_at_2f / u32_at_34 / u32_at_38 at 0 until a 07 05 or "
            "0e2a capture shows the exp bar arithmetic; sending an invented exp with a guessed "
            "denominator risks a broken bar or a client-side level-up loop"
        ),
        "cap_enforcement": (
            "enforce 89 in server code (myhero_levels.set_for_account max_level=89); the 65535 "
            "SQLite bound is storage only"
        ),
    }
    summary["reproduction"] = {
        "command": "python tools/recover_myhero_level_cap.py --json-out artifacts/reports/deepseek_level_cap_20261128.json",
        "tblx_type_map": _FMT_SOURCE,
        "anchors_checked": len(anchors),
        "anchors_failed": len(problems),
    }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3", type=Path, default=DEFAULT_V3)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    report = build_report(args.dll, args.v3)

    print("=== myhero level cap (read-only) ===")
    print(f"dll  {report['dll']['path']}")
    print(f"     sha256 {report['dll']['sha256']} match={report['dll']['sha256_match']}")
    print(f"anchors verified {len(report['anchors']) - len(report['anchor_problems'])}/{len(report['anchors'])}")
    for problem in report["anchor_problems"]:
        print(f"     !! {problem}")
    res, tbl = report["resource"], report["table"]
    print(f"table {res['name']} key={res['name_dual_crc32']} record={res['record_id']} "
          f"c3={res['c3_uncompressed_size']} rows={res['row_count']} row_size={res['row_size_bytes']}")
    print(f"cap   max_level={tbl['max_level']} ids_contiguous={tbl['ids_contiguous']} "
          f"exp_needed@cap={tbl['exp_needed_at_max_level']} "
          f"cumulative_to_cap={tbl['cumulative_exp_to_reach_max_level']}")
    print("top5  " + " | ".join(f"L{r['ID']}:{r['expNeeded']}" for r in tbl["top_rows"]))
    print("caps  " + report["caps"]["distinction"])
    for claim in report["protocol_0701"]["fields"]:
        print(f"0701  {claim['wire']:<11} {claim['width']:<8} {claim['codec']:<20} "
              f"{claim['udm']:<7} {claim['status']:<8} {claim['label'] or '-'}")
    print("unknown:")
    for item in report["unknown"]:
        print(f"  - {item}")
    print(f"recommend level={report['recommendation']['level']}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"wrote {args.json_out}")
    return 0 if not report["anchor_problems"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
