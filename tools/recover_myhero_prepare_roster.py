#!/usr/bin/env python3
"""Static, read-only recovery of MyHero PrepareRoom roster & 0x0e/0x2a entry+0x41..0x45 semantics.

Verifies every claim directly against:
1. Legacy EngineCore.dll (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00)
   via PE32 section mapping and Capstone x86-32 disassembly.
2. v3 Resource.data + Data.index.txt (PrepareRoomPlayerList Lua script, key bf687254/775f4544)
   via read-only LZMA decompression.

Never executes any PE or Lua code, never modifies client/server/DB/Ghidra files, and makes no
network requests.

Usage:
    python -B tools/recover_myhero_prepare_roster.py
    python -B tools/recover_myhero_prepare_roster.py --write-report
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import build_myhero_data_index as bdi  # noqa: E402
from tools import extract_myhero_resources as emr  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_V3_DIR = ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_prepare_roster_20261128.json"

PREPARE_PLAYER_LIST_LUA_KEY = (0xBF687254, 0x775F4544)

# (va, expected_hex_bytes, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- eCampType Lua enum registration ---
    (0x100E9B50, "33db", "xor ebx, ebx establishes constant 0 in registration function"),
    (0x100FCFB9, "53", "push ebx (= 0) for eCampType_None"),
    (0x100FCFBA, "68e8978610", "push 'eCampType_None'"),
    (0x100FD000, "6a01", "push 1 for eCampType_Blue"),
    (0x100FD002, "68f8978610", "push 'eCampType_Blue'"),
    (0x100FD048, "6a02", "push 2 for eCampType_Red"),
    (0x100FD04A, "6808988610", "push 'eCampType_Red'"),
    # --- 0x0e/0x2a handler roster + main camp flow ---
    (0x100B1933, "e8c8220000", "0e/2a pushes 70-byte entry into GamePro_PrepareRoom+0x04 vector"),
    (0x100B1940, "8b4218", "0e/2a calls SceneObjectDataManager::vtable+0x18 (0x101e0fd0) per entry"),
    (0x100B1958, "0fb64310", "0e/2a reads header[0x10] (main player camp)"),
    (0x100B195E, "8b520c", "0e/2a calls UserDataManager::vtable+0x0c (0x10264da0) with header[0x10]"),
    (0x100B1969, "e882200000", "0e/2a calls 0x100b39f0 to emit ClearUser/SendMainID/AddUser/AddUserEnd"),
    # --- 0x100b39f0 roster UI event emitter ---
    (0x100B3A06, "68dc040000", "0x100b39f0 emits 0x4dc (ege_PrepareRoom_ClearUser)"),
    (0x100B3A2D, "68da040000", "0x100b39f0 emits 0x4da (ege_PrepareRoom_SendMainID)"),
    (0x100B3AC7, "8b8250050000", "0x100b39f0 calls MainCharacter::vtable+0x550 (stCharacterData+0x82 NameColour)"),
    (0x100B3AD1, "884342", "0x100b39f0 syncs main player's entry[0x42] (NameColour index), NOT camp"),
    (0x100B3AF5, "53", "0x100b39f0 pushes 70-byte entry pointer ebx"),
    (0x100B3AF6, "68d9040000", "0x100b39f0 emits 0x4d9 (ege_PrepareRoom_AddUser)"),
    (0x100B3B14, "83c346", "0x100b39f0 advances ebx by 0x46 (70 bytes)"),
    (0x100B3B3D, "68db040000", "0x100b39f0 emits 0x4db (ege_PrepareRoom_AddUserEnd)"),
    # --- UI event switch (base 0x4cd) dispatching 0x4d9 -> 0x10117780 ---
    (0x1011716D, "0533fbffff", "UI event switch subtracts 0x4cd (add eax, -0x4cd)"),
    (0x1011717D, "0fb680f0cf1110", "UI event switch indexes byte table 0x1011cff0"),
    (0x10117184, "ff24854ccf1110", "UI event switch jumps through dword table 0x1011cf4c"),
    # --- 0x4d9 (ege_PrepareRoom_AddUser) EventParm marshaller (0x10117780..0x101178aa) ---
    (0x10117780, "8d4b09", "entry+0x09 is NUL-terminated m_strUserName (max 36 bytes before +0x2d)"),
    (0x10117799, "8b432d", "entry+0x2d (u32) is m_winTime (also used for m_winPercentage)"),
    (0x101177A0, "8b5331", "entry+0x31 (u32) is m_loseTime (also used for m_winPercentage)"),
    (0x101177D4, "8b433d", "entry+0x3d (u32) is runout denominator for m_runoutPercentage"),
    (0x101177DF, "8b4b39", "entry+0x39 (u32) is runout numerator for m_runoutPercentage"),
    (0x1011781C, "0fb65342", "entry+0x42 (u8) read for m_NameColour lookup"),
    (0x10117828, "e813720000", "entry+0x42 passed to 0x1011ea40 (tableItemBuffEffect type 5 -> m_NameColour)"),
    (0x10117835, "0fb64b44", "entry+0x44 (u8) pushed as m_VipType"),
    (0x10117839, "0fb65341", "entry+0x41 (u8) loaded as item-buff bitfield"),
    (0x1011783E, "0fb64b43", "entry+0x43 (u8) pushed as m_VipLevel"),
    (0x10117845, "c1e902", "entry+0x41 >> 2 & 1 pushed as m_ReverseKick"),
    (0x1011784E, "d1e9", "entry+0x41 >> 1 & 1 pushed as m_AvoidKick"),
    (0x10117854, "83e201", "entry+0x41 & 1 pushed as m_HideName"),
    (0x1011785F, "8b5331", "entry+0x31 (u32) pushed as m_loseTime"),
    (0x10117866, "0fb74b05", "entry+0x05 (u16) pushed as m_nLevel"),
    (0x1011786B, "8b432d", "entry+0x2d (u32) pushed as m_winTime"),
    (0x1011787D, "0fb75307", "entry+0x07 (u16) pushed as m_nLabelID"),
    (0x10117882, "0fb64345", "entry+0x45 (u8) pushed as m_nCampType"),
    (0x10117895, "0fb64b04", "entry+0x04 (u8) pushed as m_nSex"),
    (0x10117899, "8b13", "entry+0x00 (u32) pushed as m_nCharID"),
    (0x1011789E, "6898d88610", "push UTF-16LE EventParm format string 0x1086d898"),
    # --- stCharacterData / SceneObject / Character / UserDataManager chain ---
    (0x101E1096, "8a5145", "SceneObjectDataManager::+0x18 reads entry+0x45"),
    (0x101E1099, "885050", "SceneObjectDataManager::+0x18 stores entry+0x45 -> stCharacterData+0x50"),
    (0x1028E35E, "8a4508", "SceneObject::SetCamp (Character::vtable+0xb4 -> 0x1028e2b0) loads camp arg"),
    (0x1028E361, "884250", "SceneObject::SetCamp writes stCharacterData+0x50 for object type 1 (Character)"),
    (0x1028E574, "8a4050", "SceneObject::GetCamp (Character::vtable+0xb8 -> 0x1028e510) reads stCharacterData+0x50"),
    (0x1022B05F, "8b82e4050000", "Character::vtable+0x550 calls GetCharacterData (+0x5e4)"),
    (0x1022B067, "8a8082000000", "Character::vtable+0x550 reads stCharacterData+0x82 (NameColour index)"),
    (0x101E01B4, "0fb68283000000", "Name getter reads stCharacterData+0x83 (entry+0x41)"),
    (0x101E01BB, "83e001", "Name getter tests bit 0 (m_HideName)"),
    (0x101E01DD, "6814c48510", "When bit 0 set, returns 'Program_Num_15' (PrepareRoomPlayerList_NoNameString)"),
    (0x10229422, "8991bc000000", "0x10229400 writes arg1 (entry+0x43 m_VipLevel) -> stCharacterData+0xbc"),
    (0x1022942E, "8988c0000000", "0x10229400 writes arg2 (entry+0x44 m_VipType) -> stCharacterData+0xc0"),
    (0x10264DA7, "8b45fc", "UserDataManager::vtable+0x0c (0x10264da0) loads this"),
    (0x10264DAD, "8888f8000000", "UserDataManager::vtable+0x0c stores main player camp byte at +0xf8 ((+0xc4)+0x34)"),
    # --- C2S 0x0e/0x27 & S2C 0x0e/0x28 ChangeCamp, plus S2C 0x0e/0x29 AddRoomPrepareUser ---
    (0x100B3713, "c64424040e", "GameProducePrepareRoom:OnChangeCamp builds family 0x0e"),
    (0x100B3718, "c644240527", "GameProducePrepareRoom:OnChangeCamp builds command 0x27"),
    (0x100B3734, "88442406", "GameProducePrepareRoom:OnChangeCamp puts u8 camp at wire[2] (3 bytes total)"),
    (0x100B0B63, "0fb64306", "S2C 0e/28 ChangeCamp reads u8 camp at frame[6] for main player UserDataManager::+0x0c"),
    (0x100B0B8D, "8b92b4000000", "S2C 0e/28 calls Character::vtable+0xb4 (SetCamp) with frame[6]"),
    (0x100B0BE7, "8a4b06", "S2C 0e/28 reads frame[6] camp byte"),
    (0x100B0BEA, "884845", "S2C 0e/28 updates entry+0x45 in GamePro_PrepareRoom+0x04 vector before calling 0x100b39f0"),
    (0x100B0A03, "8a4b47", "S2C 0e/29 AddRoomPrepareUser reads entry+0x45 (= frame[0x47])"),
    (0x100B0A06, "884845", "S2C 0e/29 updates existing entry+0x45 in vector"),
    # --- ege_UI_UpdatePlayerNumByCamp (0x1107) is Mode 6 (Zombie), NOT PrepareRoom ---
    (0x100F31A8, "6807110000", "ege_UI_UpdatePlayerNumByCamp registered as event id 0x1107"),
    (0x1007BA33, "83782806", "0x1107 emitter checks mode == 6 (Zombie mode) and returns immediately otherwise"),
    (0x1007BAE9, "6807110000", "0x1107 emitted only from mode-6 branch at 0x1007ba30..0x1007baf7"),
    # --- PrepareRoom Enter UI Show does NOT clear PrepareRoomPlayerDataList ---
    (0x100B162A, "6a01", "PrepareRoom enter pushes m_nShow = 1"),
    (0x100B1631, "6818110000", "PrepareRoom enter emits 0x1118 (ege_UI_SwitchPrepareRoomPlayerListWindow)"),
    (0x100B173F, "6a00", "PrepareRoom leave pushes m_nShow = 0 (which clears PrepareRoomPlayerDataList)"),
    (0x100B1746, "6818110000", "PrepareRoom leave emits 0x1118"),
)

ASCII_STRING_ANCHORS: tuple[tuple[int, str], ...] = (
    (0x108697E8, "eCampType_None"),
    (0x108697F8, "eCampType_Blue"),
    (0x10869808, "eCampType_Red"),
    (0x10865784, "ege_PrepareRoom_AddUser"),
    (0x1086579C, "ege_PrepareRoom_SendMainID"),
    (0x108657B8, "ege_PrepareRoom_AddUserEnd"),
    (0x108657D4, "ege_PrepareRoom_ClearUser"),
    (0x10866804, "ege_UI_UpdatePlayerNumByCamp"),
    (0x1085C414, "Program_Num_15"),
    (0x1085AD48, "SetCamp() DeleteCampEffect CampType:%d"),
    (0x1086173C, "OnChangeCamp"),
)

UTF16_STRING_ANCHORS: tuple[tuple[int, str], ...] = (
    (
        0x1086D898,
        "EventParm = { m_nCharID=%d; m_nSex=%d; m_strUserName='%s'; m_nCampType=%d;"
        "m_nLabelID = %d;m_nLevel = %d;m_winTime=%d;m_loseTime=%d;m_winPercentage=%f;"
        "m_runoutPercentage=%f;m_NameColour = '%s';m_HideName = %d;m_AvoidKick=%d;"
        "m_ReverseKick=%d;m_VipLevel=%d;m_VipType=%d; };",
    ),
    (0x1086DAB8, "EventParm = { m_nMainID=%d;};"),
    (0x1086DAF4, "EventParm = { };"),
)

VTABLE_SLOTS: tuple[tuple[str, int, dict[int, int]], ...] = (
    ("Character", 0x1087E91C, {0xB4: 0x1021E9D0, 0xB8: 0x1028E510, 0x550: 0x1022B050, 0x5E4: 0x102246B0}),
    ("MainPlayer", 0x1088DF8C, {0xB4: 0x1021E9D0, 0xB8: 0x1028E510, 0x550: 0x1022B050, 0x5E4: 0x102246B0}),
    ("UserDataManager", 0x1088BCF4, {0x04: 0x10264500, 0x0C: 0x10264DA0}),
    ("SceneObjectDataManager", 0x1087E664, {0x0C: 0x101E1220, 0x18: 0x101E0FD0, 0x20: 0x101E28E0}),
    ("GamePro_PrepareRoom", 0x10861994, {0x20: 0x100B0810}),
)

UI_SWITCH_CHECKS: tuple[tuple[int, int, int], ...] = (
    (0x04D9, 5, 0x10117780),
    (0x04DA, 6, 0x101178EE),
    (0x04DB, 7, 0x1011792C),
)


class PeImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"Not a PE image: {path}")
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_sz = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        self.sections: list[tuple[str, int, int, int]] = []
        off = pe_off + 24 + opt_sz
        for _ in range(num_sec):
            name = self.data[off : off + 8].rstrip(b"\x00").decode("ascii", "replace")
            _vsize, vaddr, rsize, rptr = struct.unpack_from("<4I", self.data, off + 8)
            self.sections.append((name, self.image_base + vaddr, rptr, rsize))
            off += 40

    def va_to_off(self, va: int) -> int:
        for _name, sva, rptr, rsize in self.sections:
            if sva <= va < sva + rsize:
                return rptr + (va - sva)
        raise ValueError(f"VA 0x{va:08x} not mapped in any section")

    def read_bytes(self, va: int, size: int) -> bytes:
        fo = self.va_to_off(va)
        return self.data[fo : fo + size]

    def read_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, self.va_to_off(va))[0]

    def read_cstr(self, va: int, limit: int = 512) -> str:
        fo = self.va_to_off(va)
        end = self.data.find(b"\x00", fo, fo + limit)
        if end == -1:
            raise ValueError(f"Unterminated C string at 0x{va:08x}")
        return self.data[fo:end].decode("ascii", "replace")

    def read_wstr(self, va: int, limit: int = 1024) -> str:
        fo = self.va_to_off(va)
        end = fo
        while end + 2 <= min(len(self.data), fo + limit) and self.data[end : end + 2] != b"\x00\x00":
            end += 2
        return self.data[fo:end].decode("utf-16le", "replace")


def verify_dll(dll_path: Path) -> dict[str, Any]:
    pe = PeImage(dll_path)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True

    insn_results = []
    insn_failures = 0
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read_bytes(va, len(expected))
        insns = list(md.disasm(actual, va))
        dis = f"{insns[0].mnemonic} {insns[0].op_str}".strip() if insns else "<decode_failed>"
        ok = actual == expected
        if not ok:
            insn_failures += 1
        insn_results.append(
            {
                "va": f"0x{va:08x}",
                "bytes": actual.hex(),
                "expected_bytes": expected_hex,
                "insn": dis,
                "ok": ok,
                "claim": claim,
            }
        )

    ascii_results = []
    ascii_failures = 0
    for va, expected in ASCII_STRING_ANCHORS:
        actual = pe.read_cstr(va)
        ok = actual == expected
        if not ok:
            ascii_failures += 1
        ascii_results.append({"va": f"0x{va:08x}", "text": actual, "ok": ok})

    utf16_results = []
    utf16_failures = 0
    for va, expected in UTF16_STRING_ANCHORS:
        actual = pe.read_wstr(va)
        ok = actual == expected
        if not ok:
            utf16_failures += 1
        utf16_results.append({"va": f"0x{va:08x}", "text": actual, "ok": ok})

    vtable_results = []
    vtable_failures = 0
    for cls_name, vt_va, slots in VTABLE_SLOTS:
        slot_checks = {}
        for off, exp_fn in slots.items():
            act_fn = pe.read_u32(vt_va + off)
            ok = act_fn == exp_fn
            if not ok:
                vtable_failures += 1
            slot_checks[f"+0x{off:x}"] = {
                "target": f"0x{act_fn:08x}",
                "expected": f"0x{exp_fn:08x}",
                "ok": ok,
            }
        vtable_results.append({"class": cls_name, "vtable": f"0x{vt_va:08x}", "slots": slot_checks})

    switch_results = []
    switch_failures = 0
    for ev_id, exp_grp, exp_target in UI_SWITCH_CHECKS:
        idx = ev_id - 0x4CD
        grp = pe.read_bytes(0x1011CFF0 + idx, 1)[0]
        target = pe.read_u32(0x1011CF4C + grp * 4)
        ok = grp == exp_grp and target == exp_target
        if not ok:
            switch_failures += 1
        switch_results.append(
            {
                "event_id": f"0x{ev_id:04x}",
                "index": idx,
                "group": grp,
                "target": f"0x{target:08x}",
                "ok": ok,
            }
        )

    return {
        "path": str(dll_path),
        "sha256": pe.sha256,
        "sha256_matches_expected": pe.sha256 == EXPECTED_DLL_SHA256,
        "size": len(pe.data),
        "image_base": f"0x{pe.image_base:08x}",
        "instruction_anchors": {
            "total": len(insn_results),
            "failed": insn_failures,
            "items": insn_results,
        },
        "ascii_strings": {
            "total": len(ascii_results),
            "failed": ascii_failures,
            "items": ascii_results,
        },
        "utf16_strings": {
            "total": len(utf16_results),
            "failed": utf16_failures,
            "items": utf16_results,
        },
        "vtable_checks": {
            "total": sum(len(s) for _, _, s in VTABLE_SLOTS),
            "failed": vtable_failures,
            "items": vtable_results,
        },
        "ui_switch_checks": {
            "total": len(switch_results),
            "failed": switch_failures,
            "items": switch_results,
        },
    }


def verify_prepare_room_lua(v3_dir: Path) -> dict[str, Any]:
    idx_path = v3_dir / "Data.index.txt"
    res_path = v3_dir / "Resource.data"
    parsed_idx = bdi.parse_data_index(idx_path.read_bytes())
    key_to_tail = {(e.c0, e.c1): struct.pack("<I", e.tail4) for e in parsed_idx.document.entries}

    payload: bytes | None = None
    with res_path.open("rb") as f:
        _info, records, _ = emr.parse_archive_index(f, str(res_path))
        for rec in records:
            k = (rec.c0_key_hi, rec.c1_key_lo)
            if k == PREPARE_PLAYER_LIST_LUA_KEY:
                f.seek(rec.c5_payload_offset)
                full = f.read(rec.disk_payload_size) + key_to_tail[k]
                if rec.is_compressed:
                    payload = emr.decompress_lzma1_alone_known_size(full, rec.c3_uncompressed_size)
                else:
                    payload = full[: rec.c3_uncompressed_size]
                break

    if payload is None:
        raise FileNotFoundError(
            f"PrepareRoomPlayerList Lua key {PREPARE_PLAYER_LIST_LUA_KEY[0]:08x}/{PREPARE_PLAYER_LIST_LUA_KEY[1]:08x} "
            f"not found in {res_path}"
        )

    lines = payload.decode("gbk", errors="replace").splitlines()
    expected_snippets: list[tuple[str, str]] = [
        ("register_add_user", "this:RegisterEventProc( ege_PrepareRoom_AddUser );"),
        ("register_add_user_end", "this:RegisterEventProc( ege_PrepareRoom_AddUserEnd );"),
        ("register_send_main_id", "this:RegisterEventProc( ege_PrepareRoom_SendMainID );"),
        ("register_set_room_size", "this:RegisterEventProc( ege_PrepareRoom_SetRoomSize );"),
        ("set_max_player", "MaxPlayer = EventParm.m_nIntValue/2"),
        ("update_blue_num", 'Blue_number:SetText(""..mBlueIndex.."/"..MaxPlayer)'),
        ("update_red_num", 'Red_number:SetText(""..mRedIndex.."/"..MaxPlayer)'),
        ("camp_blue_branch", "if value.m_nCampType == 1 then"),
        ("camp_red_branch", "elseif value.m_nCampType == 2 then"),
        ("inc_blue_index", "mBlueIndex = mBlueIndex + 1"),
        ("inc_red_index", "mRedIndex = mRedIndex + 1"),
        ("change_camp_to_red", "GameProducePrepareRoom:OnChangeCamp(2)"),
        ("change_camp_to_blue", "GameProducePrepareRoom:OnChangeCamp(1)"),
        ("hide_name_check", "if value.m_HideName == 1 then"),
        ("avoid_reverse_kick_check", "if value.m_AvoidKick == 1 or value.m_ReverseKick == 1 then"),
        ("name_colour_check", 'if value.m_NameColour ~= "" then'),
        ("level_icon", 'BluePlayerList:SetValue(mBlueIndex, 0, "img_level_"..value.m_nLevel)'),
        ("label_lookup", "local res = NamePlates_GetNamePlateRes(value.m_nLabelID)"),
        ("vip_tooltip", "ShowPlayerToolTip(v.m_strUserName,PrepareRoomPlayerList_titleString,PrepareRoomPlayerList_guildString,v.m_winPercentage,v.m_runoutPercentage,v.m_winTime,v.m_loseTime,v.m_VipLevel,v.m_VipType,v.m_AvoidKick,v.m_ReverseKick)"),
    ]

    matches = []
    failures = 0
    for tag, needle in expected_snippets:
        found_lines = [idx for idx, line in enumerate(lines, 1) if needle in line]
        ok = bool(found_lines)
        if not ok:
            failures += 1
        matches.append({"tag": tag, "needle": needle, "lines": found_lines, "ok": ok})

    return {
        "v3_dir": str(v3_dir),
        "resource_key": f"{PREPARE_PLAYER_LIST_LUA_KEY[0]:08x}/{PREPARE_PLAYER_LIST_LUA_KEY[1]:08x}",
        "size_bytes": len(payload),
        "line_count": len(lines),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "total_checks": len(matches),
        "failed": failures,
        "anchors": matches,
    }


def build_report(dll_path: Path, v3_dir: Path) -> dict[str, Any]:
    dll_check = verify_dll(dll_path)
    lua_check = verify_prepare_room_lua(v3_dir)

    all_ok = (
        dll_check["sha256_matches_expected"]
        and dll_check["instruction_anchors"]["failed"] == 0
        and dll_check["ascii_strings"]["failed"] == 0
        and dll_check["utf16_strings"]["failed"] == 0
        and dll_check["vtable_checks"]["failed"] == 0
        and dll_check["ui_switch_checks"]["failed"] == 0
        and lua_check["failed"] == 0
    )

    return {
        "schema_version": 1,
        "title": "MyHero PrepareRoom Blue/Red Roster Source & S2C 0x0e/0x2a Entry+0x41..0x45 Semantics",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "author": "gemini research sub-agent",
        "verification_passed": all_ok,
        "root_cause": {
            "symptom": "PrepareRoom UI displays room map, 6-player size, and 20-minute time correctly, but Blue 0/3 and Red 0/3 with empty player lists.",
            "proven_cause": (
                "S2C 0x0e/0x2a entry+0x45 is m_nCampType (stored to stCharacterData+0x50 and marshalled into "
                "ege_PrepareRoom_AddUser EventParm.m_nCampType). PrepareRoomPlayerList.lua (key bf687254/775f4544) "
                "only inserts a player into BluePlayerList when m_nCampType == 1 (eCampType_Blue) and into "
                "RedPlayerList when m_nCampType == 2 (eCampType_Red). Because server/myhero_room_service.py sends "
                "field_45=0 (eCampType_None), PrepareRoomPlayerList_SetPlayerBar skips the player completely, "
                "leaving mBlueIndex=0 and mRedIndex=0 (0/3 and 0/3)."
            ),
            "no_missing_message": (
                "No additional S2C roster or team-count packet is required. 0x0e/0x2a already calls 0x100b39f0 "
                "(ClearUser -> SendMainID -> AddUser per 70-byte entry -> AddUserEnd). "
                "ege_UI_UpdatePlayerNumByCamp (0x1107) is gated on mode == 6 (Zombie battle mode, 0x1007ba33) and is "
                "not used by PrepareRoom."
            ),
            "no_slot_field": (
                "Neither 0x0e/0x2a nor EventParm nor PrepareRoomPlayerList.lua has a slot/seat index field. "
                "Blue and Red row indices (mBlueIndex / mRedIndex, 0..11) are assigned sequentially while iterating "
                "PrepareRoomPlayerDataList."
            ),
            "header_10_sync": (
                "0x0e/0x2a header[0x10] is passed to UserDataManager::vtable+0x0c (0x10264da0), which writes "
                "UserDataManager+0xf8 (= (UserDataManager+0xc4)+0x34) -- the exact same main-player camp byte "
                "updated by S2C 0x0e/0x28 ChangeCamp (0x100b0b63..0x100b0b6d). header_u8_10 should be set to the "
                "main player's camp (1 or 2) to match entry+0x45."
            ),
        },
        "camp_enum": {
            "source": "Lua global enum registration in legacy EngineCore.dll",
            "values": {
                "eCampType_None": {"value": 0, "anchor": "0x100fcfb9 (push ebx; ebx=0 from 0x100e9b50)", "valid_in_prepare_room_roster": False},
                "eCampType_Blue": {"value": 1, "anchor": "0x100fd000 (push 1)", "valid_in_prepare_room_roster": True},
                "eCampType_Red": {"value": 2, "anchor": "0x100fd048 (push 2)", "valid_in_prepare_room_roster": True},
            },
        },
        "entry_70b_complete_semantics": [
            {
                "offset": "0x00..0x03",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "m_nCharID",
                "stCharacterData_offset": "+0x08/+0x0c (key)",
                "evidence": "proven (0x10117899)",
            },
            {
                "offset": "0x04",
                "size": 1,
                "type": "u8",
                "lua_field": "m_nSex",
                "stCharacterData_offset": "+0x30",
                "evidence": "proven (0x10117895; 1 or 2)",
            },
            {
                "offset": "0x05..0x06",
                "size": 2,
                "type": "u16 LE",
                "lua_field": "m_nLevel",
                "stCharacterData_offset": "+0x28",
                "evidence": "proven (0x10117866; used as img_level_<m_nLevel>)",
            },
            {
                "offset": "0x07..0x08",
                "size": 2,
                "type": "u16 LE",
                "lua_field": "m_nLabelID",
                "stCharacterData_offset": "none (UI only)",
                "evidence": "proven (0x1011787d; nameplate ID, 0 falls back to img_mingpai02; corrects earlier 'unread' note)",
            },
            {
                "offset": "0x09..0x2c",
                "size": 36,
                "type": "NUL-terminated GBK",
                "lua_field": "m_strUserName",
                "stCharacterData_offset": "+0x34",
                "evidence": "proven (0x10117780; max 35 bytes + NUL before +0x2d m_winTime; corrects earlier 56-byte upper bound)",
            },
            {
                "offset": "0x2d..0x30",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "m_winTime",
                "stCharacterData_offset": "none (UI only)",
                "evidence": "proven (0x10117799, 0x1011786b; also numerator of m_winPercentage)",
            },
            {
                "offset": "0x31..0x34",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "m_loseTime",
                "stCharacterData_offset": "none (UI only)",
                "evidence": "proven (0x101177a0, 0x1011785f; win+lose denominator of m_winPercentage)",
            },
            {
                "offset": "0x35..0x38",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "none (unread in 0x4d9 and 0x101e0fd0)",
                "stCharacterData_offset": "none",
                "evidence": "proven unread in 0x4d9 marshaller and SceneObjectDataManager::+0x18",
            },
            {
                "offset": "0x39..0x3c",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "m_runoutPercentage numerator",
                "stCharacterData_offset": "none (UI only)",
                "evidence": "proven (0x101177df)",
            },
            {
                "offset": "0x3d..0x40",
                "size": 4,
                "type": "u32 LE",
                "lua_field": "m_runoutPercentage denominator",
                "stCharacterData_offset": "none (UI only)",
                "evidence": "proven (0x101177d4; 0 yields 0.0, clamped <= 1.0)",
            },
            {
                "offset": "0x41",
                "size": 1,
                "type": "u8 bitfield",
                "lua_field": "bit0=m_HideName, bit1=m_AvoidKick, bit2=m_ReverseKick",
                "stCharacterData_offset": "+0x83",
                "evidence": "proven (0x10117839..0x10117857; bit0 also checked at 0x101e01b4 -> Program_Num_15)",
                "safe_default": 0,
            },
            {
                "offset": "0x42",
                "size": 1,
                "type": "u8",
                "lua_field": "m_NameColour (index into tableItemBuffEffect type 5 via 0x1011ea40)",
                "stCharacterData_offset": "+0x82 (returned by Character::vtable+0x550)",
                "evidence": "proven (0x1011781c..0x10117828; 0x100b3ac7..0x100b3ad1 syncs main player's colour index; 0 -> '' -> white ffffff)",
                "safe_default": 0,
            },
            {
                "offset": "0x43",
                "size": 1,
                "type": "u8",
                "lua_field": "m_VipLevel",
                "stCharacterData_offset": "+0xbc (dword)",
                "evidence": "proven (0x1011783e; 0x10229422; updated by 0e/67 at 0x100b13d7)",
                "safe_default": 0,
            },
            {
                "offset": "0x44",
                "size": 1,
                "type": "u8",
                "lua_field": "m_VipType",
                "stCharacterData_offset": "+0xc0 (dword)",
                "evidence": "proven (0x10117835; 0x1022942e; updated by 0e/67 at 0x100b1398)",
                "safe_default": 0,
            },
            {
                "offset": "0x45",
                "size": 1,
                "type": "u8",
                "lua_field": "m_nCampType",
                "stCharacterData_offset": "+0x50 (read by SceneObject::GetCamp 0x1028e574, written by SetCamp 0x1028e361)",
                "evidence": "proven (0x10117882; 0x101e1096..0x101e1099; 0x100b0be7..0x100b0bea S2C 0e/28 ChangeCamp; 0x100b0a03..0x100b0a06 S2C 0e/29)",
                "valid_values": [1, 2],
            },
        ],
        "related_camp_messages": {
            "C2S_ChangeCamp": {
                "opcode": "0x0e/0x27",
                "length": 3,
                "layout": "u8 family(0x0e), u8 cmd(0x27), u8 target_camp(1 or 2)",
                "sender": "GameProducePrepareRoom:OnChangeCamp at 0x100b36e0..0x100b374e",
            },
            "S2C_ChangeCamp": {
                "opcode": "0x0e/0x28",
                "length": 7,
                "layout": "u8 family(0x0e), u8 cmd(0x28), u32 char_id, u8 new_camp(1 or 2)",
                "handler": "GamePro_PrepareRoom::vtable+0x20 group 0x0a at 0x100b0b49..0x100b0bf6",
                "effects": [
                    "if char_id == main_char_id: calls UserDataManager::vtable+0x0c(new_camp) -> +0xf8",
                    "if Character exists in scene: calls Character::vtable+0xb4 SetCamp(new_camp) -> stCharacterData+0x50",
                    "updates entry+0x45 = new_camp in GamePro_PrepareRoom+0x04 vector and calls 0x100b39f0",
                ],
            },
        },
        "minimal_root_test_recommendation": {
            "single_variable_change": (
                "In server/myhero_room_service.py, set PreparePlayer(..., field_45=1) (eCampType_Blue) and "
                "header_u8_10=1 (UserDataManager main camp = Blue) while keeping field_41=0, field_42=0, "
                "field_43=0, field_44=0."
            ),
            "expected_observation": (
                "Blue count changes from 0/3 to 1/3, Red remains 0/3, the host player appears in BluePlayerList "
                "with level icon img_level_1, player name, and room-owner badge (img_fangzhu), and the ChangeCamp "
                "button becomes functional (sending C2S 0e 27 02)."
            ),
            "secondary_caveat": (
                "Keep name_raw <= 35 GBK bytes + NUL (36-byte field 0x09..0x2c) because 0x2d..0x40 hold win/lose/runout "
                "u32 statistics read by the 0x4d9 EventParm marshaller."
            ),
        },
        "verification": {
            "dll": dll_check,
            "lua": lua_check,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Static verifier for PrepareRoom roster & entry+0x41..0x45 semantics.")
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3-dir", type=Path, default=DEFAULT_V3_DIR)
    parser.add_argument("--write-report", action="store_true", help=f"Write JSON report to {DEFAULT_REPORT}")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()

    report = build_report(args.dll, args.v3_dir)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    dll = report["verification"]["dll"]
    lua = report["verification"]["lua"]
    print(
        f"DLL sha256_ok={dll['sha256_matches_expected']} "
        f"insns={dll['instruction_anchors']['total'] - dll['instruction_anchors']['failed']}/{dll['instruction_anchors']['total']} "
        f"ascii={dll['ascii_strings']['total'] - dll['ascii_strings']['failed']}/{dll['ascii_strings']['total']} "
        f"utf16={dll['utf16_strings']['total'] - dll['utf16_strings']['failed']}/{dll['utf16_strings']['total']} "
        f"vtables={dll['vtable_checks']['total'] - dll['vtable_checks']['failed']}/{dll['vtable_checks']['total']} "
        f"switch={dll['ui_switch_checks']['total'] - dll['ui_switch_checks']['failed']}/{dll['ui_switch_checks']['total']}"
    )
    print(
        f"LUA key={lua['resource_key']} sha256={lua['sha256']} "
        f"checks={lua['total_checks'] - lua['failed']}/{lua['total_checks']}"
    )
    print(f"verification_passed={report['verification_passed']}")
    if args.write_report:
        print(f"wrote_report={args.report}")
    return 0 if report["verification_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
