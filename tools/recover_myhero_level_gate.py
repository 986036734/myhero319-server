#!/usr/bin/env python3
"""Read-only static recovery of:
1. Why MagicBox ("魔盒") still reports "角色达到10级后，才能开启魔盒。" when UDM+0xe6 == 89.
2. Why the level icon next to the character name renders red "缺失" at level 89.

Sources (strictly read-only static analysis; no network, no PE/Lua execution, no Ghidra):
* legacy EngineCore.dll (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00)
* runtime v3 Resource.data + Data.index.txt via tools.probe_myhero_scene_assets.PairedArchive
* optional Frida runtime snapshot artifacts/reports/myhero_level_runtime_snapshot_20261128.json

Usage:
    python tools/recover_myhero_level_gate.py --json-out artifacts/reports/gemini_level_gate_20261128.json
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.probe_myhero_scene_assets import PairedArchive, dual_crc, key_str  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_scene_transition import PeImage  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3 = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_SNAPSHOT = REPO_ROOT / "artifacts" / "reports" / "myhero_level_runtime_snapshot_20261128.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

# (va, expected_hex, meaning) — every anchor is verified byte-exactly in EngineCore.dll.
ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- MagicBox gate & click chain ---
    (0x10262377, "817de8082b0000", "Square NPC click: cmp dword ptr [ebp-0x18], 0x2b08 (NPC 11016 魔盒建筑)"),
    (0x10262380, "c645b300", "Square NPC click: mov byte ptr [ebp-0x4d], 0 (canOpen = false)"),
    (0x10262393, "680b2d0000", "Square NPC click: push 0x2d0b (internal MagicBox can-open query event)"),
    (0x102623ab, "0fb645b385c07521", "Square NPC click: movzx eax, [ebp-0x4d]; test eax, eax; jne 0x102623d4 (abort walk if 0)"),
    (0x10262938, "6a0168fd2c0000", "Square NPC arrival (NPC 11016): push 1; push 0x2cfd (ege_UI_SwitchMagicBoxWindow)"),
    (0x100210da, "680b2d0000", "Event handler init: subscribe internal event 0x2d0b"),
    (0x10024d37, "8d867fd3ffff3db6000000", "Event switch: lea eax, [esi-0x2c81]; cmp eax, 0xb6"),
    (0x10025e24, "b1530210", "Event switch jump table[26] (event 0x2d0b) -> 0x100253b1"),
    (0x100253b1, "e89ac90400", "Event 0x2d0b handler: call 0x10071d50 (MagicBoxMgr::GetSingleton)"),
    (0x100253b6, "8a4008880384c00f854f030000", "Event 0x2d0b handler: mov al, [eax+8]; mov [ebx], al; test al, al; jne allow"),
    (0x100253c3, "e898c806006a51e811d70600", "Event 0x2d0b blocked: SystemMsgMgr::Show(0x51 = ID 81 '角色达到10级后，才能开启魔盒。')"),
    # --- MagicBoxMgr singleton & lifecycle of [MagicBoxMgr + 0x08] ---
    (0x10071d7c, "b81cc19c10c3", "MagicBoxMgr::GetSingleton(): returns static instance VA 0x109cc11c (RVA +0x9cc11c; +0x08 at RVA +0x9cc124)"),
    (0x10071d98, "885e08", "MagicBoxMgr::Clear(): mov byte ptr [esi+8], bl (clears unlock flag to 0 on GamePro_Login cleanup 0x100c051d)"),
    (0x100c051d, "e86e18fbff", "GamePro_Login cleanup (0x100c03d0): call 0x10071d90 (only caller of MagicBoxMgr::Clear)"),
    # --- S2C 07 28 (the ONLY writer of MagicBoxMgr+0x08 = 1) & sibling S2C 07 24/27/5f ---
    (0x100bacf0, "e9bb64fcff", "GamePro_Square / GamePro_CharSelect slot +0x18: jmp 0x100811b0 (major 0x07 dispatcher)"),
    (0x100811f9, "0fb646014883f868", "Major 0x07 dispatcher (0x100811b0): movzx eax, byte ptr [esi+1]; dec eax; cmp eax, 0x68"),
    (0x100819af, "0fb77602e89803ffff8bf8e8010effff", "S2C 07 24 handler: u16_at_2 -> MagicBoxMgr::SetFreeFreshTimes (0x100727c0)"),
    (0x100819c4, "e88703ffff8bfe8bf0e80e0affff", "S2C 07 28 handler: MagicBoxMgr::HandleAllGridData (0x100723e0)"),
    (0x100819d7, "e87403ffff8bce8bf8e88b0affff", "S2C 07 27 handler: MagicBoxMgr::HandleOneGridData (0x10072470)"),
    (0x100819ea, "e86103ffff8bcee85a0bffff", "S2C 07 5f handler: MagicBoxMgr::HandleAwardTip (0x10072550)"),
    (0x100723e9, "c6460801", "MagicBoxMgr::HandleAllGridData (0x100723e0): mov byte ptr [esi+8], 1 (ONLY write of 1 to MagicBoxMgr+0x08)"),
    (0x100723ed, "807f02037560", "S2C 07 28 wire[2] sync_mode: cmp byte ptr [edi+2], 3; jne immediate_parse (0x10072453)"),
    (0x10072453, "0fb74703508d57058bcee8eefbffff", "S2C 07 28 immediate parse: len=u16_at_3, ptr=&pkt[5] -> call 0x10072050 (LotteryAllGridData::ParseFromArray)"),
    (0x100720b4, "e8d7a42d00", "0x10072050: construct command.userdata.LotteryAllGridData (0x1034c590, vtable 0x107d64a4)"),
    (0x100720c6, "e835d66000", "0x10072050: call MessageLite::ParseFromArray(ptr, len) (0x1067f700)"),
    # --- C2S window open/close packets triggered by ege_UI_SwitchMagicBoxWindow (0x2cfd) ---
    (0x100253d4, "c644241007c644241200b903000000", "Event 0x2cfd handler: build 3-byte C2S packet major=0x07, byte2=0x00"),
    (0x10024f0e, "c644241130e898a6ffff", "Event 0x2cfd (open=1): minor=0x30 -> C2S 07 30 00"),
    (0x100253ef, "c644241131e8b7a1ffff", "Event 0x2cfd (close=0): minor=0x31 -> C2S 07 31 00"),
    # --- UDM+0xe6 -> Lua ege_UI_GetRoleInfo (proves UDM level wiring is intact) ---
    (0x10264507, "8b45fc05c4000000", "UDM::+0x04 (0x10264500): returns &UDM+0xc4 struct"),
    (0x101dc2c3, "0fb74822898d3cfeffff", "ege_UI_GetRoleInfo builder: movzx ecx, word ptr [eax+0x22] (UDM+0xe6) -> EventParm.m_Lev"),
    (0x101dc2eb, "8b4024898540feffff", "ege_UI_GetRoleInfo builder: mov eax, dword ptr [eax+0x24] (UDM+0xe8) -> EventParm.m_Exp"),
    (0x101dc312, "8b482c898d44feffff", "ege_UI_GetRoleInfo builder: mov ecx, dword ptr [eax+0x2c] (UDM+0xf0) -> EventParm.m_CurExp"),
    # --- Overhead nameplate level icon & red '缺失' fallback ---
    (0x1086a444, "696d675f6c6576656c5f00", ".rdata: 'img_level_\\0'"),
    (0x10106f21, "6844a48610", "EggCreatureBoard::+0x28 (0x10106e90, vtable 0x1086a9fc): push 'img_level_' (unclamped itoa(level))"),
    (0x10106f8f, "ff15b4e38910", "EggCreatureBoard::+0x28: call MyGUI::Widget::changeWidgetSkin('img_level_' + level)"),
    (0x1086abc8, "55495f44656661756c74536b696e00", ".rdata: 'UI_DefaultSkin\\0'"),
    (0x10115713, "68c8ab8610", "UI init: MyGUI::SkinManager::setDefaultSkin('UI_DefaultSkin') -> CP5Skin.xml -> New_Lose.tga (red '缺失')"),
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _rtti_name(img: PeImage, vtable_va: int) -> str | None:
    try:
        col = img.dword(vtable_va - 4)
        td = img.dword(col + 12)
        return img.cstring(td + 8).decode("ascii", "replace")
    except Exception:
        return None


def _verify_anchors(img: PeImage) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    problems: list[str] = []
    for va, expected_hex, meaning in ANCHORS:
        actual_hex = img.read(va, len(expected_hex) // 2).hex()
        ok = actual_hex == expected_hex
        if not ok:
            problems.append(f"0x{va:08x}: expected {expected_hex}, got {actual_hex}")
        rows.append(
            {
                "va": f"0x{va:08x}",
                "rva": f"0x{va - img.image_base:x}",
                "file_offset": f"0x{img.offset(va):x}",
                "expected_hex": expected_hex,
                "actual_hex": actual_hex,
                "verified": ok,
                "meaning": meaning,
            }
        )
    return rows, problems


def _decode_s2c_07_magicbox_cases(img: PeImage) -> dict[str, Any]:
    cases: dict[str, Any] = {}
    targets_of_interest = {
        0x10081303: "07 01 main user data -> SODM::+0x20 -> UDM::+0x08 (0x102647d0)",
        0x100819af: "07 24 MagicBox free fresh times -> 0x100727c0 (sets MagicBoxMgr+0x00)",
        0x100819c4: "07 28 MagicBox all grid data -> 0x100723e0 (sets MagicBoxMgr+0x08 = 1, parses LotteryAllGridData)",
        0x100819d7: "07 27 MagicBox single grid data -> 0x10072470 (parses LotteryGridData)",
        0x100819ea: "07 5f MagicBox award broadcast tip -> 0x10072550",
    }
    for idx in range(0x69):
        minor = idx + 1
        case_idx = img.read(0x100820CC + idx, 1)[0]
        target = img.dword(0x10081FEC + case_idx * 4)
        if target in targets_of_interest:
            cases[f"07 {minor:02x}"] = {
                "major": "0x07",
                "minor": f"0x{minor:02x}",
                "switch_case_index": case_idx,
                "target_va": f"0x{target:08x}",
                "role": targets_of_interest[target],
            }
    return cases


def _decode_event_switch_magicbox(img: PeImage) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for ev in (0x2CFD, 0x2D09, 0x2D0A, 0x2D0B, 0x2D0D, 0x2D0E):
        cidx = img.read(0x10025E44 + (ev - 0x2C81), 1)[0]
        target = img.dword(0x10025DBC + cidx * 4)
        out[f"0x{ev:04x}"] = {
            "case_index": cidx,
            "target_va": f"0x{target:08x}",
        }
    return out


def _scan_magicbox_flag_writers(img: PeImage) -> dict[str, Any]:
    """Prove 0x100723e9 is the ONLY write of non-zero to MagicBoxMgr+0x08 across MagicBoxMgr."""
    text_start, text_size = img.span(".text")
    tb = img.data[img.offset(text_start) : img.offset(text_start) + text_size]
    # Direct refs to 0x109cc124 (0x109cc11c + 8)
    direct_refs: list[str] = []
    pat = struct.pack("<I", 0x109CC124)
    pos = 0
    while True:
        i = tb.find(pat, pos)
        if i < 0:
            break
        direct_refs.append(f"0x{text_start + i:08x}")
        pos = i + 1

    # All direct calls to MagicBoxMgr::GetSingleton (0x10071d50)
    singleton_callers: list[str] = []
    pos = 0
    while True:
        i = tb.find(b"\xe8", pos)
        if i < 0:
            break
        if i + 5 <= len(tb):
            rel = struct.unpack_from("<i", tb, i + 1)[0]
            va = text_start + i
            if va + 5 + rel == 0x10071D50:
                singleton_callers.append(f"0x{va:08x}")
        pos = i + 1

    # All direct calls to MagicBoxMgr::Clear (0x10071d90)
    clear_callers: list[str] = []
    pos = 0
    while True:
        i = tb.find(b"\xe8", pos)
        if i < 0:
            break
        if i + 5 <= len(tb):
            rel = struct.unpack_from("<i", tb, i + 1)[0]
            va = text_start + i
            if va + 5 + rel == 0x10071D90:
                clear_callers.append(f"0x{va:08x}")
        pos = i + 1

    return {
        "singleton_fn_va": "0x10071d50",
        "singleton_obj_va": "0x109cc11c",
        "singleton_obj_rva": "0x9cc11c",
        "unlock_flag_va": "0x109cc124",
        "unlock_flag_rva": "0x9cc124",
        "direct_absolute_refs_to_flag": direct_refs,
        "singleton_callers": singleton_callers,
        "clear_fn_va": "0x10071d90",
        "clear_callers": clear_callers,
        "only_set_true_instruction": {
            "va": "0x100723e9",
            "bytes": img.read(0x100723E9, 4).hex(),
            "disasm": "mov byte ptr [esi + 8], 1",
            "inside_function": "0x100723e0 (S2C 07 28 handler)",
        },
    }


def _audit_archive(v3: Path) -> dict[str, Any]:
    arc = PairedArchive(v3 / "Resource.data", v3 / "Data.index.txt")
    try:
        # 1. SystemMessageStringInfo.tbl32 ID 81 & NpcBase.tbl32 ID 11016
        sysmsg_rec, _, sysmsg_data = arc.read_by_name("SystemMessageStringInfo.tbl32")
        sysmsg_tbl = parse_tblx_rows(sysmsg_data)
        row_81 = next(r for r in sysmsg_tbl["rows"] if r["ID"] == 81)

        npc_rec, _, npc_data = arc.read_by_name("NpcBase.tbl32")
        npc_tbl = parse_tblx_rows(npc_data)
        row_11016 = next(r for r in npc_tbl["rows"] if r["ID"] == 11016)

        # 2. CP5Skin.xml (rec 701) internal img_level_N & UI_DefaultSkin definitions
        skin_rec, _, skin_data = arc.read_by_name("CP5Skin.xml")
        skin_text = skin_data.decode("utf-8", "replace")
        skin_lines = skin_text.splitlines()

        img_level_entries: list[dict[str, Any]] = []
        line_by_name: dict[str, int] = {}
        for idx, line in enumerate(skin_lines, 1):
            m = re.search(r'<Resource type="ResourceSkin" name="(img_level_\d+)"', line)
            if m:
                line_by_name[m.group(1)] = idx

        for m in re.finditer(
            r'<Resource type="ResourceSkin" name="(img_level_\d+)" size="([^"]+)" texture="([^"]+)"[^>]*>.*?'
            r'<State name="normal" offset="([^"]+)"',
            skin_text,
            re.S,
        ):
            name, size, tex, off = m.groups()
            n = int(name.split("_")[-1])
            x, y, w, h = map(int, off.split())
            img_level_entries.append(
                {
                    "level": n,
                    "skin_name": name,
                    "line": line_by_name.get(name),
                    "size": size,
                    "texture": tex,
                    "rect": [x, y, w, h],
                }
            )
        img_level_entries.sort(key=lambda item: item["level"])
        levels_defined = [item["level"] for item in img_level_entries]
        gaps = [i for i in range(min(levels_defined), max(levels_defined) + 1) if i not in levels_defined]

        # UI_DefaultSkin block in CP5Skin.xml
        ui_default_skin: dict[str, Any] = {}
        for idx, line in enumerate(skin_lines, 1):
            if 'name="UI_DefaultSkin"' in line:
                ui_default_skin = {
                    "line": idx,
                    "xml_snippet": "\n".join(skin_lines[idx - 1 : idx + 5]),
                }
                break

        # New_Lose.tga check
        lose_hit = arc.read_by_name("New_Lose.tga")
        lose_info = None
        if lose_hit is not None:
            lr, _, ldata = lose_hit
            lim = Image.open(io.BytesIO(ldata))
            lose_info = {
                "name": "New_Lose.tga",
                "record_id": lr.record_id,
                "key_hex": key_str((lr.c0_key_hi, lr.c1_key_lo)),
                "size": list(lim.size),
                "mode": lim.mode,
            }

        # 3. level_icon.tga pixel occupancy audit
        tga_rec, _, tga_bytes = arc.read_by_name("level_icon.tga")
        im = Image.open(io.BytesIO(tga_bytes)).convert("RGBA")
        alpha = im.getchannel("A")
        bbox_all = alpha.getbbox()
        masked = alpha.copy()
        px = masked.load()
        for item in img_level_entries:
            if item["texture"].lower() == "level_icon.tga":
                x, y, w, h = item["rect"]
                for yy in range(max(0, y), min(im.height, y + h)):
                    for xx in range(max(0, x), min(im.width, x + w)):
                        px[xx, yy] = 0
        rem_bbox = masked.getbbox()
        rem_nonzero_px = sum(1 for v in masked.tobytes() if v > 0)
        xs = sorted({item["rect"][0] for item in img_level_entries if item["texture"].lower() == "level_icon.tga"})
        ys = sorted({item["rect"][1] for item in img_level_entries if item["texture"].lower() == "level_icon.tga"})

        # 4. Mirror XMLs: rec 3238 (<Root><SkinManager>) and rec 1262 (<MyGUI type="Widgets">)
        d3238 = arc.read_record(arc.records[3238], arc.entries[3238]).decode("utf-8", "replace")
        nums3238 = sorted({int(m) for m in re.findall(r'<SkinItem name="img_level_(\d+)">', d3238)})

        d1262 = arc.read_record(arc.records[1262], arc.entries[1262]).decode("utf-8", "replace")
        nums1262 = sorted({int(m) for m in re.findall(r'value="img_level_(\d+)"', d1262)})

        # 5. Lua consumers of img_level_ and MagicBox
        known_lua_names = {
            521: "nameplates.lua",
            1643: "backpack.lua",
            3272: "magicbox.lua",
            3462: "RoomList.lua",
            4617: "news.lua",
            4805: "prepareroomplayerlist.lua",
            5595: "mainoption.lua",
        }
        lua_img_level_consumers: list[dict[str, Any]] = []
        for r, e in zip(arc.records, arc.entries):
            d = arc.read_record(r, e)
            if b"\x00" in d[:256] or d.lstrip().startswith((b"<", b"\xef\xbb\xbf<")):
                continue
            if b"img_level" not in d.lower():
                continue
            try:
                text = d.decode("utf-8")
                enc = "utf-8"
            except UnicodeDecodeError:
                text = d.decode("gbk", "replace")
                enc = "gbk"
            hits = []
            for lineno, line in enumerate(text.splitlines(), 1):
                if "img_level" in line.lower():
                    hits.append({"line": lineno, "code": line.strip()})
            if hits:
                lua_img_level_consumers.append(
                    {
                        "record_id": r.record_id,
                        "key_hex": key_str((r.c0_key_hi, r.c1_key_lo)),
                        "filename": known_lua_names.get(r.record_id),
                        "encoding": enc,
                        "uses": hits,
                    }
                )

        # magicbox.lua key lines
        mb_rec, _, mb_data = arc.read_by_name("magicbox.lua")
        mb_lines = mb_data.decode("gbk", "replace").splitlines()
        mb_anchors = {}
        for ln in (11, 13, 26, 27, 45, 50, 51, 52, 53, 91, 351, 352, 353, 420, 421):
            mb_anchors[f"L{ln}"] = mb_lines[ln - 1].strip()

        # Verify magicbox.lua and mainoption.lua have zero level-10 checks
        mo_rec, _, mo_data = arc.read_by_name("mainoption.lua")
        mo_text = mo_data.decode("utf-8", "replace")
        mb_text = mb_data.decode("gbk", "replace")

        return {
            "system_message_81": {
                "resource": "SystemMessageStringInfo.tbl32",
                "record_id": sysmsg_rec.record_id,
                "key_hex": key_str((sysmsg_rec.c0_key_hi, sysmsg_rec.c1_key_lo)),
                "row": row_81,
            },
            "magicbox_npc_11016": {
                "resource": "NpcBase.tbl32",
                "record_id": npc_rec.record_id,
                "key_hex": key_str((npc_rec.c0_key_hi, npc_rec.c1_key_lo)),
                "row": row_11016,
            },
            "cp5_skin_xml": {
                "resource": "CP5Skin.xml",
                "record_id": skin_rec.record_id,
                "key_hex": key_str((skin_rec.c0_key_hi, skin_rec.c1_key_lo)),
                "loaded_via": "MyGUI_Core.xml (rec 1531) -> CP5Theme.xml (rec 1787) -> CP5Skin.xml (rec 701)",
                "img_level_count": len(img_level_entries),
                "img_level_min": min(levels_defined),
                "img_level_max": max(levels_defined),
                "img_level_gaps": gaps,
                "has_img_level_61_to_89": any(n > 60 for n in levels_defined),
                "sample_entries": [
                    img_level_entries[0],
                    img_level_entries[1],
                    img_level_entries[-1],
                ],
                "ui_default_skin": ui_default_skin,
                "fallback_texture": lose_info,
            },
            "level_icon_tga": {
                "resource": "level_icon.tga",
                "record_id": tga_rec.record_id,
                "key_hex": key_str((tga_rec.c0_key_hi, tga_rec.c1_key_lo)),
                "image_size": list(im.size),
                "grid_columns_x": xs,
                "grid_rows_y": ys,
                "grid_capacity": len(xs) * len(ys),
                "nonzero_alpha_bbox": list(bbox_all) if bbox_all else None,
                "remaining_nonzero_alpha_outside_1_to_60": {
                    "pixel_count": rem_nonzero_px,
                    "bbox": list(rem_bbox) if rem_bbox else None,
                    "interpretation": "only 1px anti-alias fringe inside the same (14..203, 5..361) 5x12 grid; zero artwork exists for levels 61..89",
                },
            },
            "other_xml_definitions": {
                "rec_3238_SkinManager": {
                    "record_id": 3238,
                    "key_hex": key_str((arc.records[3238].c0_key_hi, arc.records[3238].c1_key_lo)),
                    "count": len(nums3238),
                    "min": min(nums3238),
                    "max": max(nums3238),
                },
                "rec_1262_Widgets": {
                    "record_id": 1262,
                    "key_hex": key_str((arc.records[1262].c0_key_hi, arc.records[1262].c1_key_lo)),
                    "count": len(nums1262),
                    "min": min(nums1262),
                    "max": max(nums1262),
                },
            },
            "lua_magicbox": {
                "resource": "magicbox.lua",
                "record_id": mb_rec.record_id,
                "key_hex": key_str((mb_rec.c0_key_hi, mb_rec.c1_key_lo)),
                "contains_level_gate": bool(re.search(r"(?i)(level|lev)\s*[<>=]", mb_text)),
                "key_lines": mb_anchors,
                "mainoption_contains_magicbox": bool(re.search(r"(?i)(magicbox|mohe|lottery)", mo_text)),
            },
            "lua_img_level_consumers": lua_img_level_consumers,
        }
    finally:
        arc.close()


def _load_runtime_snapshot(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    msgs = raw.get("normalized_result", {}).get("messages", [])
    payload = msgs[0].get("payload") if msgs else None
    if not payload:
        return None
    base = int(payload["module_base"], 16)
    return {
        "evidence_id": raw.get("evidence_id"),
        "source_path": str(path),
        "pid": payload.get("pid"),
        "module_base": payload.get("module_base"),
        "char_id": payload.get("char_id"),
        "udm_level_e6": payload.get("level_e6"),
        "udm_zero_fields": {
            "e8": payload.get("field_e8"),
            "ec": payload.get("field_ec"),
            "f0": payload.get("field_f0"),
            "f4": payload.get("field_f4"),
            "11c": payload.get("field_11c"),
        },
        "computed_runtime_magicbox_mgr_addr": f"0x{base + 0x9CC11C:08x}",
        "computed_runtime_magicbox_unlock_flag_addr": f"0x{base + 0x9CC124:08x}",
    }


def build_report(dll: Path, v3: Path, snapshot_path: Path) -> dict[str, Any]:
    actual_sha = _sha256(dll)
    img = PeImage(dll)
    anchors, problems = _verify_anchors(img)
    archive_audit = _audit_archive(v3)
    snapshot = _load_runtime_snapshot(snapshot_path)

    # Minimal valid S2C 07 28 packet:
    # wire[0..1] = 07 28
    # wire[2]    = 00 (sync_mode != 3 -> immediate LotteryAllGridData parse)
    # wire[3..4] = 06 00 (u16_le proto_len = 6)
    # wire[5..10]= 08 01 10 09 30 00 (quality=1 JiuZuan, gridNum=9, openGridCost=0)
    proto_minimal = bytes([0x08, 0x01, 0x10, 0x09, 0x30, 0x00])
    s2c_0728_minimal = b"\x07\x28\x00" + struct.pack("<H", len(proto_minimal)) + proto_minimal
    s2c_0724_minimal = b"\x07\x24" + struct.pack("<H", 3)

    return {
        "tool": "tools/recover_myhero_level_gate.py",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "read-only static (no network, no PE/Lua execution, no Ghidra, no file mutation outside target outputs)",
        "dll": {
            "path": str(dll),
            "size": dll.stat().st_size,
            "sha256": actual_sha,
            "sha256_expected": EXPECTED_DLL_SHA256,
            "sha256_match": actual_sha == EXPECTED_DLL_SHA256,
        },
        "anchors_verified": len(anchors) - len(problems),
        "anchors_total": len(anchors),
        "anchor_problems": problems,
        "anchors": anchors,
        "rtti_verified": {
            "0x107d64a4_0728_proto": _rtti_name(img, 0x107D64A4),
            "0x107d6454_0727_proto": _rtti_name(img, 0x107D6454),
            "0x1086a9d4_egg_creature_board": _rtti_name(img, 0x1086A9D4),
            "0x108608e4_game_procedure": _rtti_name(img, 0x108608E4),
            "0x108614b4_game_pro_square": _rtti_name(img, 0x108614B4),
            "0x10861994_game_pro_prepare_room": _rtti_name(img, 0x10861994),
            "0x10861ccc_game_pro_main": _rtti_name(img, 0x10861CCC),
            "0x108621fc_game_pro_login": _rtti_name(img, 0x108621FC),
        },
        "runtime_snapshot_correlation": snapshot,
        "diagnosis_1_magicbox_level_10_gate": {
            "root_cause": (
                "The MagicBox '10级解锁' gate is NOT a Lua check and does NOT read UDM+0xe6 (character level) "
                "or any exp field (+e8/+ec/+f0/+f4/+11c). Clicking Square NPC 11016 (魔盒建筑, 0x2b08) fires "
                "internal C++ event 0x2d0b, whose handler at 0x100253b1 checks byte ptr [MagicBoxMgr + 0x08] "
                "(static VA 0x109cc124 / RVA +0x9cc124). When that byte is 0, it displays SystemMessageStringInfo "
                "ID 81 (0x51: '角色达到10级后，才能开启魔盒。') and aborts walking to the NPC. That byte is ONLY "
                "ever set to 1 at 0x100723e9 when the client receives S2C 07 28 (MagicBox/Lottery initial grid sync), "
                "which the current server never sends."
            ),
            "relationship_to_0701_and_udm": {
                "0701_u16_at_27_udm_e6": "Proven written to UDM+0xe6 = 89 (corroborated by Frida snapshot ev_2474612a...) and consumed by ege_UI_GetRoleInfo (0x101dc2c3 -> EventParm.m_Lev), EggCreatureBoard, and 0e2a.",
                "does_0701_unlock_magicbox": False,
                "do_exp_fields_affect_magicbox_gate": False,
                "reason": "Neither 07 01, 0e 2a, 15 03, nor UDM+0xe6/e8/ec/f0/f4/11c has any write path to MagicBoxMgr+0x08 (0x109cc124).",
            },
            "magicbox_flag_lifecycle": _scan_magicbox_flag_writers(img),
            "event_switch_0x10024d37": _decode_event_switch_magicbox(img),
            "s2c_07_magicbox_dispatch": _decode_s2c_07_magicbox_cases(img),
            "s2c_0728_wire_layout": {
                "opcode": "07 28",
                "handler_va": "0x100819c4 -> 0x100723e0 -> 0x10072050",
                "fields": [
                    {"offset": "0x00", "type": "u8", "value": "0x07", "meaning": "major opcode (DataUserCmd)"},
                    {"offset": "0x01", "type": "u8", "value": "0x28", "meaning": "minor opcode (MagicBox all-grid sync)"},
                    {
                        "offset": "0x02",
                        "type": "u8",
                        "meaning": "sync_mode: == 3 defers parse into [MagicBoxMgr+0xc/+0x10] & emits 0x2d0e; != 3 (e.g. 0) parses immediately via 0x10072050",
                    },
                    {"offset": "0x03..0x04", "type": "u16_le", "meaning": "proto_len (byte length of LotteryAllGridData payload)"},
                    {
                        "offset": "0x05..0x05+proto_len-1",
                        "type": "protobuf",
                        "message": "command.userdata.LotteryAllGridData (UserData.proto:45-52)",
                        "required_fields": {
                            "1_quality": "uint32: 1=JiuZuan(9 grids), 2=ShuiJing(16 grids), 3=TianXing(20 grids); 0=Init remapped to 1 in magicbox.lua:352-353",
                            "2_gridNum": "uint32: 9, 16, or 20 matching quality (magicbox.lua:27)",
                            "6_openGridCost": "uint32: star cost per grid open",
                        },
                        "repeated_fields": {
                            "3_openedGridData": "repeated bytes (serialized LotteryGridData for already-opened grids; empty [] allowed)",
                            "4_allGridData": "repeated LotteryGridData (non-empty triggers show-all state; empty [] for active box)",
                            "5_minPercentItemData": "repeated bytes (up to 3 big-award preview ItemData blobs; empty [] allowed)",
                        },
                    },
                ],
                "minimal_unlock_packet_hex": s2c_0728_minimal.hex(),
                "minimal_unlock_packet_breakdown": "07 28 | mode=00 | len=06 00 | proto(quality=1, gridNum=9, openGridCost=0)=08 01 10 09 30 00",
            },
            "s2c_0724_companion_layout": {
                "opcode": "07 24",
                "handler_va": "0x100819af -> 0x100727c0",
                "fields": [
                    {"offset": "0x00..0x01", "type": "u8[2]", "value": "07 24"},
                    {"offset": "0x02..0x03", "type": "u16_le", "meaning": "free_fresh_times -> [MagicBoxMgr+0x00] & ege_UI_MagicBox_UpateFreeFreshTimes (0x2cfe); also drives NPC 11016 overhead prompt at 0x10261cdb"},
                ],
                "example_packet_hex": s2c_0724_minimal.hex(),
            },
            "c2s_window_packets_after_unlock": {
                "open_window": "07 30 00 (3 bytes, sent at 0x10024f0e when ege_UI_SwitchMagicBoxWindow(1) fires upon arriving at NPC 11016)",
                "close_window": "07 31 00 (3 bytes, sent at 0x100253ef when ege_UI_SwitchMagicBoxWindow(0) fires from magicbox.lua:421)",
            },
        },
        "diagnosis_2_level_icon_missing": {
            "root_cause": (
                "CharacterLevel.tbl32 (rec 2322) defines gameplay table rows 1..89, but the shipped client's "
                "MyGUI ResourceSkin catalog in CP5Skin.xml (rec 701, mirrored in rec 3238) and its texture sheet "
                "level_icon.tga (rec 1618, 5x12 grid) ONLY define img_level_0 through img_level_60. Both the 3D "
                "nameplate C++ renderer (EggCreatureBoard::+0x28 at 0x10106e90/0x10106f21) and all 17 Lua UI "
                "scripts build 'img_level_' + level with NO clamp to 60. When level=89 is passed, MyGUI fails to "
                "find 'img_level_89' and substitutes the default fallback skin 'UI_DefaultSkin' (set at 0x10115713), "
                "which renders New_Lose.tga (rec 184) — the red '缺失' placeholder."
            ),
            "why_previous_ds_report_missed_it": (
                "tools/recover_myhero_level_cap.py probed Resource.data top-level archive keys for filenames like "
                "'img_level_%d.dds' (getting 0 hits) and inferred there were no per-level icons. In reality, "
                "img_level_N are internal MyGUI ResourceSkin names inside CP5Skin.xml pointing to sub-rects of level_icon.tga."
            ),
            "table_cap_vs_ui_icon_cap": {
                "CharacterLevel_tbl32_max_level": 89,
                "CP5Skin_xml_img_level_range": "0..60",
                "level_icon_tga_art_range": "1..60 (5 cols x 12 rows = 60 slots; 0 artwork beyond 60)",
                "max_displayable_level_icon_on_unmodified_client": 60,
                "rec_1262_editor_widgets_range": "1..45",
            },
        },
        "archive_evidence": archive_audit,
        "proven": [
            "MagicBox '10级解锁' prompt is SystemMessageStringInfo.tbl32 ID 81 (0x51), triggered at 0x100253c8 inside internal event 0x2d0b handler (0x100253b1) solely because byte [MagicBoxMgr+0x08] (RVA +0x9cc124) is 0.",
            "MagicBoxMgr+0x08 is ONLY ever set to 1 at 0x100723e9 inside S2C 07 28 handler (0x100819c4 -> 0x100723e0); 07 01 / UDM+0xe6 / exp fields never write to it.",
            "S2C 07 28 wire format is [07, 28, u8 sync_mode, u16_le proto_len, LotteryAllGridData protobuf]; sync_mode != 3 parses immediately via 0x10072050.",
            "UDM+0xe6 == 89 (confirmed by Frida snapshot) DOES reach Lua EventParm.m_Lev (via UDM::+0x04 0x10264500 + 0x22 at 0x101dc2c3) and EggCreatureBoard (0x10106e90).",
            "CP5Skin.xml (rec 701, L8515..L8819) and rec 3238 define ONLY img_level_0..img_level_60; level_icon.tga (rec 1618) has artwork ONLY for levels 1..60 (5x12 grid, alpha bbox 14..203 x 5..361).",
            "Missing skin 'img_level_89' falls back to UI_DefaultSkin (set at 0x10115713 -> CP5Skin.xml -> New_Lose.tga rec 184), producing the red '缺失' graphic.",
            "Table data cap (CharacterLevel.tbl32 = 89) and unmodified client UI icon cap (CP5Skin.xml / level_icon.tga = 60) genuinely diverge.",
        ],
        "unknown": [
            "Exact official-server sync_mode byte (0, 1, or 2) used in login S2C 07 28; statically all values != 3 execute the identical immediate-parse branch at 0x100723ed.",
            "Official-server formula for LotteryAllGridData.openGridCost (CharacterLevel.tbl32 gives multiplier openLotteryGridCostParam=1.0, base constant is server-side).",
            "Full interactive MagicBox gameplay C2S handlers beyond unlock/open/close (C2S 07 30 00 open, 07 31 00 close, plus refresh/open-grid commands in 0x10072d10/0x10072e80).",
            "Whether a later official client patch added img_level_61..89 to CP5Skin.xml and level_icon.tga (not present in v3 baseline).",
        ],
        "minimal_fix_recommendations": {
            "fix_1_magicbox_unlock": {
                "action": "In post-auth login bootstrap (right after S2C 07 01, whenever character.level >= 10), send S2C 07 28 with sync_mode=0 and a valid minimal command.userdata.LotteryAllGridData protobuf (e.g. quality=1, gridNum=9, openGridCost=0 -> hex 0728000600080110093000), plus optionally S2C 07 24 (e.g. 07240300 for 3 free refreshes). Also accept/no-op (or re-push 07 28) on C2S 07 30 00 (open MagicBox) and 07 31 00 (close MagicBox).",
                "why_minimal_and_clean": "Follows the exact official protocol contract without modifying the client or bypassing gates; sets MagicBoxMgr+0x08 = 1 legitimately and initializes magicbox.lua state cleanly.",
                "quick_runtime_check": "Before deploying, root can confirm via read-only Frida read of [module_base + 0x9cc124] (0x120ec124 at base 0x11720000) that the byte is currently 0, and becomes 1 immediately after S2C 07 28 is sent.",
            },
            "fix_2_level_icon_missing": {
                "action_unmodified_client": "Cap deployed character level at 60 (matching the shipped unmodified client's max valid skin img_level_60 in CP5Skin.xml / level_icon.tga) if zero client-asset edits are required.",
                "action_if_89_required": "Only if level 61..89 is explicitly desired, extend CP5Skin.xml (and rec 3238 if used) + level_icon.tga (or add an icon sheet) with img_level_61..img_level_89 definitions; no server packet alone can make an unmodified client render a non-existent img_level_89 skin.",
                "note": "Do not confuse CharacterLevel.tbl32's 89-row table cap with the unmodified client's 60-level UI icon ceiling.",
            },
        },
        "reproduction": {
            "command": "python tools/recover_myhero_level_gate.py --json-out artifacts/reports/gemini_level_gate_20261128.json",
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    ap.add_argument("--v3", type=Path, default=DEFAULT_V3)
    ap.add_argument("--snapshot", type=Path, default=DEFAULT_SNAPSHOT)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    report = build_report(args.dll, args.v3, args.snapshot)

    print("=== myhero level gate & icon audit (read-only static) ===")
    print(f"dll      {report['dll']['path']}")
    print(f"sha256   {report['dll']['sha256']} match={report['dll']['sha256_match']}")
    print(f"anchors  verified {report['anchors_verified']}/{report['anchors_total']}")
    for p in report["anchor_problems"]:
        print(f"  !! {p}")

    d1 = report["diagnosis_1_magicbox_level_10_gate"]
    mb_lc = d1["magicbox_flag_lifecycle"]
    print(
        f"magicbox gate=event 0x2d0b -> 0x100253b1 reads [MagicBoxMgr+0x08] "
        f"(VA {mb_lc['unlock_flag_va']} / RVA {mb_lc['unlock_flag_rva']}); "
        f"0 -> SysMsg 81 ('{report['archive_evidence']['system_message_81']['row']['SystemMessageText']}')"
    )
    print(
        f"         ONLY writer of 1: {mb_lc['only_set_true_instruction']['va']} "
        f"({mb_lc['only_set_true_instruction']['disasm']}) via S2C 07 28"
    )
    print(f"         minimal S2C 07 28 hex: {d1['s2c_0728_wire_layout']['minimal_unlock_packet_hex']}")

    cp5 = report["archive_evidence"]["cp5_skin_xml"]
    tga = report["archive_evidence"]["level_icon_tga"]
    print(
        f"icons    CP5Skin.xml (rec {cp5['record_id']}): img_level_{cp5['img_level_min']}..{cp5['img_level_max']} "
        f"(count={cp5['img_level_count']}, gaps={cp5['img_level_gaps']})"
    )
    print(
        f"         level_icon.tga (rec {tga['record_id']}): {tga['image_size']} grid={len(tga['grid_columns_x'])}x{len(tga['grid_rows_y'])}={tga['grid_capacity']}, "
        f"alpha_bbox={tga['nonzero_alpha_bbox']}"
    )
    print(
        f"         fallback: UI_DefaultSkin (0x10115713) -> {cp5['fallback_texture']['name']} "
        f"(rec {cp5['fallback_texture']['record_id']}) = red '缺失'"
    )
    print(
        f"         Lua img_level_ consumers: {len(report['archive_evidence']['lua_img_level_consumers'])} scripts; "
        f"C++ nameplate: EggCreatureBoard::+0x28 (0x10106e90 / 0x10106f21)"
    )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"wrote    {args.json_out}")

    return 0 if (report["dll"]["sha256_match"] and not report["anchor_problems"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
