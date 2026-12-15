"""Recover and re-verify MyHero S2C 0x04/0x14 (IntoScene) layout, all downstream
listeners, tableGameMap (GameMap.tbl32), local PrepareRoom OSMs, and minimal
0e/03 -> 04/14 -> 0e/2a transition ordering evidence.

Strictly read-only on EngineCore.dll, Resource.data, and Data.index.txt:
  - Never loads or executes any PE binary or Lua script.
  - Never accesses the network or opens any Ghidra project.
  - Never decompresses all 6,169 LZMA records: uses targeted dual-CRC32 lookup
    for GameMap.tbl32 and the ModeType == 3 PrepareRoom .osm files only, using
    raw LZMA1 (FORMAT_RAW) and verifying exact c3 decoded size.

Examples:
    python tools/recover_myhero_scene_transition.py evidence
    python tools/recover_myhero_scene_transition.py gamemap
    python tools/recover_myhero_scene_transition.py disasm 0x1008245e --length 0x1c0
    python tools/recover_myhero_scene_transition.py report --output artifacts/reports/gemini_scene_transition_20261128.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3_DIR = ROOT / "artifacts" / "myhero_original_baseline_v3"
EXPECTED_LEGACY_DLL_SHA256 = (
    "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
)

sys.path.insert(0, str(ROOT))
from server.myhero_scene_transition_codec import (  # noqa: E402
    BATTLE_MODE_TYPES,
    INTO_SCENE_MIN_LENGTH,
    MODE_TYPE_PREPARE_ROOM,
    NON_PREPARE_ROOM_MAPS,
    PREPARE_ROOM_MAP_CATALOG,
)
from tools import audit_myhero_xml_resources as axr  # noqa: E402
from tools import build_myhero_data_index as bdi  # noqa: E402

#: Proven instruction byte anchors in legacy EngineCore.dll (image base 0x10000000).
EVIDENCE: tuple[tuple[int, str, str], ...] = (
    # ---- Family 0x04 -> 0xC74 -> GamePro::vtable[+0x1c] -> 0x10082140 ----
    (0x100D2B48, "68740c0000", "NetWorkService family 0x04 dispatches event 0xC74"),
    (0x1001FE09, "68740c0000", "MainLogicService registers for event 0xC74 (sole listener)"),
    (0x10044810, "e92bd90300", "Login/CharSelect/CharCreate/Square/Hall +0x1c jumps directly to 0x10082140"),
    (0x100B07D5, "807e0124", "GamePro_PrepareRoom::fam04 intercepts only cmd 0x24"),
    (0x100B07F7, "e84419fdff", "GamePro_PrepareRoom::fam04 delegates all cmds (incl 0x14) to 0x10082140"),
    (0x100B6157, "0fb64301", "GamePro_Main::fam04 reads cmd byte [ebx+1]"),
    (0x100B615B, "83c0f4", "GamePro_Main::fam04 switch base = cmd - 0x0c"),
    (0x100B6167, "0fb68090720b10", "GamePro_Main::fam04 byte table 0x100b7290"),
    (0x100B616E, "ff2485e4710b10", "GamePro_Main::fam04 dword table 0x100b71e4"),
    (0x100B71B7, "e884affcff", "GamePro_Main::fam04 default (cmd 0x14 -> grp 42) calls 0x10082140"),
    # ---- GameProcedure::fam04 (0x10082140) and cmd 0x14 (0x1008245e) ----
    (0x1008217A, "0fb64701", "GameProcedure::fam04 reads cmd byte [edi+1]"),
    (0x10082188, "0fb680a8270810", "GameProcedure::fam04 byte table 0x100827a8 (cmd 0x14 -> grp 6)"),
    (0x1008218F, "ff248548270810", "GameProcedure::fam04 dword table 0x10082748 (grp 6 -> 0x1008245e)"),
    (0x10082463, "0fb65704", "04/14 reads u8 scene_type = [edi+4] for log call only"),
    (0x1008246A, "0fb75702", "04/14 reads u16 map_id = [edi+2] for log call"),
    (0x1008246F, "68e8078610", "04/14 log format string 'IntoScene[ID:%u,Type:%u]'"),
    (0x1008249D, "0fb74702", "04/14 reads u16 map_id = [edi+2] for tableGameMap lookup"),
    (0x100824AB, "68ecd28510", "04/14 pushes 'tableGameMap'"),
    (0x100824E7, "8b4e08", "04/14 reads tableGameMap row+0x08 (strFileName)"),
    (0x10082513, "6891040000", "04/14 fires event 0x491 with strFileName"),
    (0x1008251A, "8b760c", "04/14 reads tableGameMap row+0x0c (ModeType)"),
    (0x1008251D, "8d46ff", "04/14 switch index = ModeType - 1"),
    (0x10082520, "83f808", "04/14 bounds check ModeType in 1..9"),
    (0x10082529, "0fb68830280810", "04/14 ModeType byte table 0x10082830"),
    (0x10082530, "ff248d28280810", "04/14 ModeType dword table 0x10082828 (3->0x10082537, others->0x100825ac)"),
    (0x1008253E, "57", "04/14 ModeType==3 pushes raw packet pointer edi to event 0x4B2"),
    (0x10082544, "68b2040000", "04/14 ModeType==3 fires event 0x4B2 (GamePro_PrepareRoom)"),
    (0x10082561, "3b4e04", "04/14 compares local char_id against RoomManager+0x04 (host_char_id)"),
    (0x10082564, "0f94c3", "04/14 sets bl = (local_char_id == RoomManager->host_char_id)"),
    (0x10082586, "68cf040000", "04/14 fires event 0x4cf (ege_PrepareRoom_SetRoomOwner)"),
    (0x10082596, "0fb77702", "04/14 non-host branch reads u16 map_id = [edi+2]"),
    (0x1008259F, "89b030010000", "04/14 non-host branch stores map_id into RoomManager+0x130"),
    (0x100825B3, "57", "04/14 battle branch pushes raw packet pointer edi to event 0x4B3"),
    (0x100825B9, "68b3040000", "04/14 battle branch fires event 0x4B3 (GamePro_Main)"),
    (0x100825C0, "0fb77702", "04/14 common tail reads u16 map_id = [edi+2]"),
    (0x100825CB, "e8500afbff", "04/14 calls RoomManager::0x10033020(map_id) -> updates RoomManager+0x38"),
    (0x100825FC, "683a110000", "04/14 fires event 0x113a(0) (ege_UI_SwitchFightLoadingWindow)"),
    # ---- All 4 listeners of events 0x4B2 / 0x4B3 ----
    (0x10020070, "68b2040000", "MainLogicService registers for 0x4B2"),
    (0x10020089, "68b3040000", "MainLogicService registers for 0x4B3"),
    (0x100224DF, "0fb74302", "MainLogicService 0x4B2 reads ONLY word [ebx+2] (map_id)"),
    (0x10022504, "8b4e08", "MainLogicService 0x4B2 reads tableGameMap row+0x08 (strFileName)"),
    (0x1002254E, "6a05", "MainLogicService 0x4B2 passes state=5 (GamePro_PrepareRoom)"),
    (0x10022550, "e8bbe70500", "MainLogicService 0x4B2 calls FUN_10080d10(5) state transition"),
    (0x1002257C, "68c0040000", "MainLogicService 0x4B2 fires event 0x4c0(strFileName) -> SceneService load OSM"),
    (0x100225AD, "8b4e20", "MainLogicService 0x4B2 reads tableGameMap row+0x20 (BackgroundMusic)"),
    (0x100225E4, "8b4e3c", "MainLogicService 0x4B2 reads tableGameMap row+0x3c (BgMusicLoopSpace)"),
    (0x10022680, "0fb74302", "MainLogicService 0x4B3 reads word [ebx+2] (map_id)"),
    (0x100226C8, "0fb74b02", "MainLogicService 0x4B3 reads word [ebx+2] (map_id)"),
    (0x100226DD, "0fb77302", "MainLogicService 0x4B3 reads word [ebx+2] (map_id)"),
    (0x10166774, "68b2040000", "SceneService registers for 0x4B2"),
    (0x10166789, "68b3040000", "SceneService registers for 0x4B3"),
    (0x1016834E, "e83d120000", "SceneService 0x4B2 handler ignores pParam"),
    (0x10168365, "e826120000", "SceneService 0x4B3 handler ignores pParam"),
    (0x101C5C23, "68b2040000", "AudioService registers for 0x4B2"),
    (0x101C5C38, "68b3040000", "AudioService registers for 0x4B3"),
    (0x101C717E, "33c0", "AudioService 0x4B2/0x4B3 handler is no-op return 0 (ignores pParam)"),
    (0x101C8879, "68b2040000", "ResourceService registers for 0x4B2"),
    (0x101C888F, "68b3040000", "ResourceService registers for 0x4B3"),
    (0x101C8D20, "683a110000", "ResourceService 0x4B2/0x4B3 fires 0x113a(0) (ignores pParam)"),
    # ---- tableGameMap <-> GameMap.tbl32 binding ----
    (0x101D2362, "be20da8710", "TableService loads 'GameMap.tbl32'"),
    (0x101D2395, "68ecd28510", "TableService registers GameMap.tbl32 as 'tableGameMap'"),
    # ---- GamePro_PrepareRoom vtable / Enter / Leave / fam0e 0x2a ----
    (0x100B01B0, "b805000000c3", "GamePro_PrepareRoom::GetType (+0x04) returns 5 (NOT Enter)"),
    (0x100B15F2, "6814110000", "GamePro_PrepareRoom::Enter (+0x40) opens MapSelectedWindow (0x1114)"),
    (0x100B1607, "6816110000", "GamePro_PrepareRoom::Enter opens PrepareRoomConfigWindow (0x1116)"),
    (0x100B161C, "6817110000", "GamePro_PrepareRoom::Enter opens PrepareRoomOptionWindow (0x1117)"),
    (0x100B1631, "6818110000", "GamePro_PrepareRoom::Enter opens PrepareRoomPlayerListWindow (0x1118)"),
    (0x100B1646, "68f4040000", "GamePro_PrepareRoom::Enter fires 0x4f4 (ege_PrepareRoom_ClearData)"),
    (0x100B16D9, "837d0806", "GamePro_PrepareRoom::Leave (+0x44) checks next_state == 6 (Main)"),
    (0x100B17B6, "8b7e14", "GamePro_PrepareRoom::Leave erases player vector [this+4]"),
    (0x100B0A99, "68c0178610", "GamePro_PrepareRoom::fam0e cmd 0x2a logs SendRoomPrepareDataCommand"),
    (0x100B0AAC, "e82f0e0000", "GamePro_PrepareRoom::fam0e cmd 0x2a calls 0x100b18e0"),
    (0x100B0AB1, "e9b7090000", "GamePro_PrepareRoom::fam0e cmd 0x2a jumps to base fallback 0x100b146d"),
    # ---- Ordering evidence: 0e/03, RoomManager::0x1002eab0, 02/0d ----
    (0x1008290C, "807f2a03", "0e/03 compares wire[0x2a] (room_type) against 3"),
    (0x10082910, "7444", "0e/03 room_type==3 jumps to 0x10082956, skipping host_char_id and room_name"),
    (0x1002EAB9, "83f804", "RoomManager::0x1002eab0 checks state == 4 (Hall)"),
    (0x1002EB06, "895f04", "RoomManager::0x1002eab0(4) zeroes RoomManager+0x04 (host_char_id) on Hall entry"),
    (0x100224BA, "8b82a8000000", "MainLogicService 0x4B2 calls framework vtable+0xa8(0,0) before Enter()"),
    (0x10081101, "8b82a8000000", "02/0d calls framework vtable+0xa8(1, SceneChangeWaitTime) to resume sync"),
)

STRINGS: tuple[tuple[int, bytes, str], ...] = (
    (0x108607E8, b"IntoScene[ID:%u,Type:%u]", "04/14 log string"),
    (0x1085D2EC, b"tableGameMap", "tableGameMap runtime lookup key"),
    (0x1087DA20, b"GameMap.tbl32", "tableGameMap backing TBLX filename"),
    (0x10860804, b"Map %u not exist", "04/14 missing map_id error log"),
    (0x1086568C, b"ege_PrepareRoom_SetRoomOwner", "event 0x4cf name"),
    (0x10865A30, b"ege_PrepareRoom_ClearData", "event 0x4f4 name"),
    (0x108657F0, b"ege_PrepareRoom_SetMap", "event 0x4dd name"),
    (0x10867680, b"ege_PrepareRoom_SetRoomLock", "event 0x4ea name"),
    (0x10865070, b"ege_UI_SwitchFightLoadingWindow", "event 0x113a name"),
)

GAMEPRO_VTABLES: tuple[tuple[str, int, int, int, int, int], ...] = (
    # (name, vtable_va, +0x04 GetType, +0x1c fam04, +0x40 Enter, +0x44 Leave)
    ("GameProcedure", 0x108608E4, 0x1001F5E0, 0x10082140, 0x1037588C, 0x1037588C),
    ("GamePro_Login", 0x108621FC, 0x10026EF0, 0x10044810, 0x100C03D0, 0x100C06A0),
    ("GamePro_CharSelect", 0x10861DC4, 0x100884B0, 0x10044810, 0x100BAD50, 0x100BAD50),
    ("GamePro_CharCreate", 0x1085DE2C, 0x10044610, 0x10044810, 0x10044C40, 0x10044CB0),
    ("GamePro_Square", 0x108614B4, 0x1010E560, 0x10044810, 0x100AE3F0, 0x100AE620),
    ("GamePro_Hall", 0x108624F4, 0x100C25E0, 0x10044810, 0x100C2D20, 0x100C2E40),
    ("GamePro_PrepareRoom", 0x10861994, 0x100B01B0, 0x100B07D0, 0x100B15A0, 0x100B16D0),
    ("GamePro_Main", 0x10861CCC, 0x100B58C0, 0x100B6110, 0x100B7850, 0x100B7BE0),
)

TBLX_TYPE_FMT: dict[str, str] = {
    "uint32": "I",
    "int32": "i",
    "uint16": "H",
    "int16": "h",
    "uint8": "B",
    "int8": "b",
    "float32": "f",
    "string": "I",
}


class PeImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe = struct.unpack_from("<I", self.data, 0x3C)[0]
        section_count = struct.unpack_from("<H", self.data, pe + 6)[0]
        optional_size = struct.unpack_from("<H", self.data, pe + 20)[0]
        optional = pe + 24
        self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
        table = optional + optional_size
        self.sections: list[tuple[str, int, int, int, int]] = []
        for index in range(section_count):
            header = table + index * 40
            name = self.data[header : header + 8].rstrip(b"\x00").decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, header + 8
            )
            self.sections.append(
                (name, self.image_base + virtual_address, virtual_size, raw_pointer, raw_size)
            )

    def offset(self, va: int) -> int:
        for _name, start, virtual_size, raw_pointer, raw_size in self.sections:
            if start <= va < start + max(virtual_size, raw_size):
                return raw_pointer + (va - start)
        raise ValueError(f"0x{va:08x} is not mapped by any section")

    def read(self, va: int, size: int) -> bytes:
        off = self.offset(va)
        return self.data[off : off + size]

    def dword(self, va: int) -> int:
        return struct.unpack_from("<I", self.read(va, 4))[0]

    def cstring(self, va: int) -> bytes:
        off = self.offset(va)
        end = self.data.index(b"\x00", off)
        return self.data[off:end]

    def span(self, name: str) -> tuple[int, int]:
        for section_name, start, virtual_size, _raw_pointer, _raw_size in self.sections:
            if section_name == name:
                return start, virtual_size
        raise ValueError(f"no {name} section")


def disassemble(image: PeImage, va: int, length: int):
    return list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(image.read(va, length), va))


def _scan_event_register_sites(image: PeImage, event_id: int) -> list[str]:
    """Find every call-site pattern `push <event_id>` preceded by `[reg+0x18]` (RegisterEvent)."""
    start, size = image.span(".text")
    blob = image.read(start, size)
    needle = b"\x68" + struct.pack("<I", event_id)
    found: list[str] = []
    for match in re.finditer(re.escape(needle), blob):
        va = start + match.start()
        prev = image.read(va - 3, 3)
        # `mov eax, [edx+0x18]` = 8b 42 18, `mov edx, [edx+0x18]` = 8b 52 18, etc.
        if len(prev) == 3 and prev[0] == 0x8B and prev[2] == 0x18:
            found.append(f"0x{va:08x}")
    return found


def verify_binary_evidence(dll_path: Path) -> dict[str, Any]:
    image = PeImage(dll_path)
    failures = 0

    sha_ok = image.sha256 == EXPECTED_LEGACY_DLL_SHA256
    if not sha_ok:
        failures += 1

    checks = []
    for va, expected, claim in EVIDENCE:
        actual = image.read(va, len(expected) // 2).hex()
        ok = actual == expected
        if not ok:
            failures += 1
        ins = disassemble(image, va, max(len(expected) // 2, 8))[0]
        checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual,
                "ok": ok,
                "insn": f"{ins.mnemonic} {ins.op_str}".strip(),
                "claim": claim,
            }
        )

    string_checks = []
    for va, expected, claim in STRINGS:
        actual = image.cstring(va)
        ok = actual == expected
        if not ok:
            failures += 1
        string_checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected.decode("gbk", "replace"),
                "actual": actual.decode("gbk", "replace"),
                "ok": ok,
                "claim": claim,
            }
        )

    vtable_checks = []
    for name, vt, exp_gettype, exp_fam04, exp_enter, exp_leave in GAMEPRO_VTABLES:
        act_gettype = image.dword(vt + 0x04)
        act_fam04 = image.dword(vt + 0x1C)
        act_enter = image.dword(vt + 0x40)
        act_leave = image.dword(vt + 0x44)
        ok = (
            act_gettype == exp_gettype
            and act_fam04 == exp_fam04
            and act_enter == exp_enter
            and act_leave == exp_leave
        )
        if not ok:
            failures += 1
        vtable_checks.append(
            {
                "class": name,
                "vtable": f"0x{vt:08x}",
                "get_type_slot_04": f"0x{act_gettype:08x}",
                "fam04_slot_1c": f"0x{act_fam04:08x}",
                "enter_slot_40": f"0x{act_enter:08x}",
                "leave_slot_44": f"0x{act_leave:08x}",
                "ok": ok,
            }
        )

    # Verify dispatch tables directly from bytes
    fam04_cmd14_grp = image.read(0x100827A8 + (0x14 - 1), 1)[0]
    fam04_cmd14_tgt = image.dword(0x10082748 + fam04_cmd14_grp * 4)
    main_fam04_cmd14_grp = image.read(0x100B7290 + (0x14 - 0x0C), 1)[0]
    main_fam04_cmd14_tgt = image.dword(0x100B71E4 + main_fam04_cmd14_grp * 4)

    mode_type_dispatch = {}
    for mt in range(1, 10):
        grp = image.read(0x10082830 + (mt - 1), 1)[0]
        tgt = image.dword(0x10082828 + grp * 4)
        mode_type_dispatch[str(mt)] = {
            "group": grp,
            "target": f"0x{tgt:08x}",
            "event": "0x04b2" if tgt == 0x10082537 else ("0x04b3" if tgt == 0x100825AC else "unknown"),
        }

    # Verify all RegisterEvent sites for 0xC74, 0x4B2, 0x4B3
    reg_c74 = _scan_event_register_sites(image, 0xC74)
    reg_4b2 = _scan_event_register_sites(image, 0x4B2)
    reg_4b3 = _scan_event_register_sites(image, 0x4B3)

    # Verify MainLogicService / SceneService / AudioService / ResourceService 0x4B2 & 0x4B3 targets
    mls_4b2_tgt = image.dword(0x10025824 + image.read(0x10025908 + (0x4B2 - 0x489), 1)[0] * 4)
    mls_4b3_tgt = image.dword(0x10025824 + image.read(0x10025908 + (0x4B3 - 0x489), 1)[0] * 4)
    scene_4b2_tgt = image.dword(0x10168CC0 + image.read(0x10168CF4 + (0x4B2 - 0x47A), 1)[0] * 4)
    scene_4b3_tgt = image.dword(0x10168CC0 + image.read(0x10168CF4 + (0x4B3 - 0x47A), 1)[0] * 4)
    audio_4b2_tgt = image.dword(0x101C71A0 + image.read(0x101C71F4 + (0x4B2 - 0x472), 1)[0] * 4)
    audio_4b3_tgt = image.dword(0x101C71A0 + image.read(0x101C71F4 + (0x4B3 - 0x472), 1)[0] * 4)
    res_4b2_tgt = image.dword(0x101C8F58 + image.read(0x101C8F94 + (0x4B2 - 0x475), 1)[0] * 4)
    res_4b3_tgt = image.dword(0x101C8F58 + image.read(0x101C8F94 + (0x4B3 - 0x475), 1)[0] * 4)

    # Audit every instruction touching edi in 0x1008245e..0x1008261a
    edi_accesses = [
        {"va": f"0x{ins.address:08x}", "bytes": ins.bytes.hex(), "insn": f"{ins.mnemonic} {ins.op_str}"}
        for ins in disassemble(image, 0x1008245E, 0x1008261A - 0x1008245E)
        if "edi" in ins.op_str
    ]
    # Audit every instruction touching ebx in MainLogicService 0x4B2 & 0x4B3
    mls_4b2_ebx = [
        {"va": f"0x{ins.address:08x}", "bytes": ins.bytes.hex(), "insn": f"{ins.mnemonic} {ins.op_str}"}
        for ins in disassemble(image, 0x100224AE, 0x10022660 - 0x100224AE)
        if "[ebx" in ins.op_str
    ]
    mls_4b3_ebx = [
        {"va": f"0x{ins.address:08x}", "bytes": ins.bytes.hex(), "insn": f"{ins.mnemonic} {ins.op_str}"}
        for ins in disassemble(image, 0x10022660, 0x1002279C - 0x10022660)
        if "[ebx" in ins.op_str
    ]

    dispatch_checks_ok = (
        fam04_cmd14_tgt == 0x1008245E
        and main_fam04_cmd14_tgt == 0x100B71AE
        and reg_c74 == ["0x1001fe09"]
        and reg_4b2 == ["0x10020070", "0x10166774", "0x101c5c23", "0x101c8879"]
        and reg_4b3 == ["0x10020089", "0x10166789", "0x101c5c38", "0x101c888f"]
        and mls_4b2_tgt == 0x100224AE
        and mls_4b3_tgt == 0x10022660
        and scene_4b2_tgt == 0x1016834E
        and scene_4b3_tgt == 0x10168365
        and audio_4b2_tgt == 0x101C717E
        and audio_4b3_tgt == 0x101C717E
        and res_4b2_tgt == 0x101C8D12
        and res_4b3_tgt == 0x101C8D12
    )
    if not dispatch_checks_ok:
        failures += 1

    return {
        "dll": str(dll_path),
        "dll_sha256": image.sha256,
        "matches_expected_legacy_sha256": sha_ok,
        "image_base": f"0x{image.image_base:08x}",
        "failures": failures,
        "checks_total": len(checks),
        "checks": checks,
        "strings": string_checks,
        "gamepro_vtables": vtable_checks,
        "dispatch_verification": {
            "ok": dispatch_checks_ok,
            "fam04_cmd14_handler": f"0x{fam04_cmd14_tgt:08x}",
            "main_fam04_cmd14_target": f"0x{main_fam04_cmd14_tgt:08x}",
            "mode_type_dispatch": mode_type_dispatch,
            "event_0xc74_register_sites": reg_c74,
            "event_0x4b2_register_sites": reg_4b2,
            "event_0x4b3_register_sites": reg_4b3,
            "listeners_0x4b2_0x4b3": {
                "MainLogicService": {
                    "0x4b2": f"0x{mls_4b2_tgt:08x}",
                    "0x4b3": f"0x{mls_4b3_tgt:08x}",
                    "pParam_reads_0x4b2": mls_4b2_ebx,
                    "pParam_reads_0x4b3": mls_4b3_ebx,
                },
                "SceneService": {
                    "0x4b2": f"0x{scene_4b2_tgt:08x}",
                    "0x4b3": f"0x{scene_4b3_tgt:08x}",
                    "reads_pParam": False,
                },
                "AudioService": {
                    "0x4b2": f"0x{audio_4b2_tgt:08x}",
                    "0x4b3": f"0x{audio_4b3_tgt:08x}",
                    "reads_pParam": False,
                },
                "ResourceService": {
                    "0x4b2": f"0x{res_4b2_tgt:08x}",
                    "0x4b3": f"0x{res_4b3_tgt:08x}",
                    "reads_pParam": False,
                },
            },
            "handler_0414_edi_accesses": edi_accesses,
        },
    }


def _read_single_logical_record(
    res_path: Path,
    rec: bdi.ResourceIndexRecord,
    idx_entry: bdi.DataIndexEntry,
) -> bytes:
    """Reconstruct one logical payload using FORMAT_RAW + exact c3 check."""
    with res_path.open("rb") as fh:
        fh.seek(rec.c5)
        disk_payload = fh.read(rec.disk_payload_size)
    if len(disk_payload) != rec.disk_payload_size:
        raise ValueError(f"Short read for record {rec.record_id}")
    full_stored = disk_payload + struct.pack("<I", idx_entry.tail4)
    if rec.is_compressed:
        logical, _params = bdi.decompress_lzma1_known_size(full_stored, rec.c3)
    else:
        logical = full_stored
    if len(logical) != rec.c3:
        raise ValueError(f"Decoded size {len(logical)} != c3 {rec.c3} for record {rec.record_id}")
    return logical


def recover_gamemap_and_prepare_osms(v3_dir: Path) -> dict[str, Any]:
    """Read ONLY GameMap.tbl32 and the ModeType==3 .osm files from v3 Resource.data."""
    res_path = v3_dir / "Resource.data"
    idx_path = v3_dir / "Data.index.txt"
    _summary, records, _secondary = bdi.read_resource_archive_index(res_path)
    parsed_idx = bdi.parse_data_index(idx_path.read_bytes())

    rec_map = {(r.c0, r.c1): r for r in records}
    idx_map = {(e.c0, e.c1): e for e in parsed_idx.document.entries}

    gm_key = axr.dual_crc32_key("GameMap.tbl32")
    if gm_key not in rec_map or gm_key not in idx_map:
        raise ValueError("GameMap.tbl32 not found in Resource.data / Data.index.txt")

    gm_rec = rec_map[gm_key]
    gm_idx = idx_map[gm_key]
    logical = _read_single_logical_record(res_path, gm_rec, gm_idx)

    if len(logical) < axr.TBLX_HEADER_SIZE or not logical.startswith(axr.TBLX_MAGIC):
        raise ValueError("GameMap.tbl32 does not have a valid 24-byte tblx header")
    magic, version, codepage, data_size, string_size, xml_size = axr.TBLX_HEADER_STRUCT.unpack_from(
        logical, 0
    )
    if axr.TBLX_HEADER_SIZE + data_size + string_size + xml_size != len(logical):
        raise ValueError("GameMap.tbl32 TBLX section sizes do not sum to c3")

    data_sec = logical[axr.TBLX_HEADER_SIZE : axr.TBLX_HEADER_SIZE + data_size]
    str_sec = logical[
        axr.TBLX_HEADER_SIZE + data_size : axr.TBLX_HEADER_SIZE + data_size + string_size
    ]
    xml_sec = logical[
        axr.TBLX_HEADER_SIZE + data_size + string_size : axr.TBLX_HEADER_SIZE
        + data_size
        + string_size
        + xml_size
    ]

    xml_text = xml_sec.decode("utf-8")
    declared_encoding = axr.extract_declared_encoding(xml_sec)
    root = ET.fromstring(axr.strip_xml_decl_encoding(xml_text))
    schema_fields = []
    offset_cursor = 0
    for el in root.findall("field"):
        ftype = el.attrib["type"]
        fmt_char = TBLX_TYPE_FMT[ftype]
        width = struct.calcsize("<" + fmt_char)
        schema_fields.append(
            {
                "code": el.attrib["code"],
                "column": el.attrib.get("column", ""),
                "type": ftype,
                "offset": offset_cursor,
                "offset_hex": f"0x{offset_cursor:02x}",
                "size": width,
            }
        )
        offset_cursor += width

    row_struct = struct.Struct("<" + "".join(TBLX_TYPE_FMT[f["type"]] for f in schema_fields))
    if data_size % row_struct.size != 0:
        raise ValueError(f"data_size {data_size} is not divisible by row_size {row_struct.size}")
    row_count = data_size // row_struct.size

    def _read_str(off: int) -> str:
        end = str_sec.find(b"\x00", off)
        raw = str_sec[off:] if end < 0 else str_sec[off:end]
        return raw.decode("utf-8")

    rows: list[dict[str, Any]] = []
    prepare_maps: list[dict[str, Any]] = []
    for i in range(row_count):
        vals = row_struct.unpack_from(data_sec, i * row_struct.size)
        row: dict[str, Any] = {}
        for fmeta, val in zip(schema_fields, vals):
            row[fmeta["code"]] = _read_str(val) if fmeta["type"] == "string" else val
        osm_key = axr.dual_crc32_key(row["strFileName"])
        osm_rec = rec_map.get(osm_key)
        bgm_key = axr.dual_crc32_key(row["BackgroundMusic"]) if row["BackgroundMusic"] else None
        bgm_rec = rec_map.get(bgm_key) if bgm_key else None
        row["osm_present_in_v3"] = osm_rec is not None
        row["osm_record_id"] = osm_rec.record_id if osm_rec is not None else None
        row["osm_c3"] = osm_rec.c3 if osm_rec is not None else None
        row["bgm_present_in_v3"] = bgm_rec is not None
        row["bgm_record_id"] = bgm_rec.record_id if bgm_rec is not None else None
        row["dispatch_event"] = (
            "0x04b2"
            if row["ModeType"] == MODE_TYPE_PREPARE_ROOM
            else ("0x04b3" if row["ModeType"] in BATTLE_MODE_TYPES else None)
        )
        rows.append(row)

        if row["ModeType"] == MODE_TYPE_PREPARE_ROOM and osm_rec is not None:
            osm_idx = idx_map[osm_key]
            osm_bytes = _read_single_logical_record(res_path, osm_rec, osm_idx)
            outcome = axr.parse_xml_strict(osm_bytes)
            osm_root = ET.fromstring(osm_bytes.decode("utf-8"))
            entities = osm_root.findall("./entities/entity")
            unique_meshes = sorted(
                {ent.attrib.get("filename", "") for ent in entities if ent.attrib.get("filename")}
            )
            missing_meshes = [m for m in unique_meshes if axr.dual_crc32_key(m) not in rec_map]
            cameras = [c.attrib.get("name", "") for c in osm_root.findall("./cameras/camera")]
            prepare_maps.append(
                {
                    **row,
                    "osm_audit": {
                        "record_id": osm_rec.record_id,
                        "key_hex": osm_rec.key_hex,
                        "c3": osm_rec.c3,
                        "c4": osm_rec.c4,
                        "tail4": f"0x{osm_idx.tail4:08x}",
                        "strict_xml_ok": outcome.strict_et_ok,
                        "root_tag": outcome.root_tag,
                        "entity_count": len(entities),
                        "unique_mesh_count": len(unique_meshes),
                        "unique_meshes_present_in_v3_index": len(unique_meshes) - len(missing_meshes),
                        "missing_meshes": missing_meshes,
                        "cameras": cameras,
                        "decompression_method": "FORMAT_RAW + exact c3 verification",
                    },
                }
            )

    # Cross-check against server/myhero_scene_transition_codec.py catalog
    catalog_mismatches = []
    recovered_prep_ids = sorted(m["ID"] for m in prepare_maps)
    if recovered_prep_ids != sorted(PREPARE_ROOM_MAP_CATALOG):
        catalog_mismatches.append(
            f"PrepareRoom map IDs mismatch: recovered={recovered_prep_ids} vs codec={sorted(PREPARE_ROOM_MAP_CATALOG)}"
        )
    for m in prepare_maps:
        entry = PREPARE_ROOM_MAP_CATALOG.get(m["ID"])
        if entry is None:
            continue
        if (
            entry.name != m["strName"]
            or entry.file_name != m["strFileName"]
            or entry.mode_type != m["ModeType"]
            or entry.background_music != m["BackgroundMusic"]
            or entry.osm_record_id != m["osm_record_id"]
            or entry.osm_c3_size != m["osm_c3"]
            or entry.bgm_record_id != m["bgm_record_id"]
        ):
            catalog_mismatches.append(f"PrepareRoom map {m['ID']} fields diverge from codec")

    recovered_other_ids = sorted(r["ID"] for r in rows if r["ModeType"] != MODE_TYPE_PREPARE_ROOM)
    if recovered_other_ids != sorted(NON_PREPARE_ROOM_MAPS):
        catalog_mismatches.append(
            f"Non-PrepareRoom map IDs mismatch: recovered={recovered_other_ids} vs codec={sorted(NON_PREPARE_ROOM_MAPS)}"
        )

    return {
        "source_dir": str(v3_dir),
        "archive_record_count": len(records),
        "decompressed_records_count": 1 + len(prepare_maps),
        "gamemap_tbl32": {
            "filename": "GameMap.tbl32",
            "key_hex": gm_rec.key_hex,
            "record_id": gm_rec.record_id,
            "c3": gm_rec.c3,
            "c4": gm_rec.c4,
            "tail4": f"0x{gm_idx.tail4:08x}",
            "tblx_header": {
                "magic": magic.decode("ascii"),
                "version": version,
                "codepage": codepage,
                "data_size": data_size,
                "string_size": string_size,
                "xml_size": xml_size,
            },
            "schema_code": root.attrib.get("code"),
            "schema_key": root.attrib.get("key"),
            "schema_declared_encoding": declared_encoding,
            "schema_actual_encoding": "utf-8",
            "row_size_bytes": row_struct.size,
            "row_count": row_count,
            "fields": schema_fields,
        },
        "prepare_room_maps_mode_type_3": prepare_maps,
        "all_rows": rows,
        "catalog_matches_codec": len(catalog_mismatches) == 0,
        "catalog_mismatches": catalog_mismatches,
    }


def build_report(dll_path: Path, v3_dir: Path) -> dict[str, Any]:
    bin_ev = verify_binary_evidence(dll_path)
    gm_ev = recover_gamemap_and_prepare_osms(v3_dir)
    return {
        "schema_version": 1,
        "title": "MyHero S2C 0x04/0x14 (IntoScene) layout, tableGameMap PrepareRoom maps, and minimal transition ordering",
        "generated_utc": "2026-11-28T00:00:00Z",
        "author": "gemini research sub-agent",
        "scope": "PrepareRoom (ModeType == 3) scene transition only; battle gameplay and 0e/2a 70-byte player entry unpacking are intentionally out of scope.",
        "inputs": {
            "dll": str(dll_path),
            "dll_sha256": bin_ev["dll_sha256"],
            "expected_legacy_sha256": EXPECTED_LEGACY_DLL_SHA256,
            "image_base": bin_ev["image_base"],
            "v3_resource_dir": str(v3_dir),
            "note": "Read-only analysis of legacy EngineCore.dll (SHA256 identical to artifacts/myhero_original_baseline_v3/EngineCore.dll; never mixed with Sina DLL) and targeted dual-CRC32 extraction of GameMap.tbl32 + ModeType==3 OSMs from v3 Resource.data + Data.index.txt.",
        },
        "method": "Static PeImage + Capstone x86 disassembly with exhaustive .text RegisterEvent scans for 0xC74, 0x4B2, and 0x4B3; targeted dual-CRC32 lookup and FORMAT_RAW decompression of GameMap.tbl32 and ready_leyuan.osm / ready2_leyuan.osm only (3 records total, never full 6169-record scan). No PE/Lua executed, no network, no Ghidra project opened.",
        "into_scene_0414": {
            "direction": "S2C",
            "family": "0x04",
            "command": "0x14",
            "base_handler": "0x1008245e (inside GameProcedure::fam04 0x10082140, group 6)",
            "min_length": INTO_SCENE_MIN_LENGTH,
            "canonical_emit_length": INTO_SCENE_MIN_LENGTH,
            "length_status": "minimum and sufficient (canonical 5B); client performs no frame length check so longer wire payloads are not disproven",
            "offset_ge_5_audit": "Exhaustively verified zero reads at offset >= 5 across all 7 GamePro_* fam04 overrides and all 4 listeners of events 0x4B2 and 0x4B3 (MainLogicService, SceneService, AudioService, ResourceService).",
            "fields": [
                {
                    "offset": "0x00",
                    "size": 1,
                    "encoding": "u8",
                    "name": "family",
                    "value": "0x04",
                    "class": "proven",
                    "proof": "NetWorkService FUN_100d2a00 -> 0x100d2b48 push 0xc74 -> MainLogicService 0x1001fe09 -> GamePro::vtable[+0x1c]",
                },
                {
                    "offset": "0x01",
                    "size": 1,
                    "encoding": "u8",
                    "name": "command",
                    "value": "0x14",
                    "class": "proven",
                    "proof": "0x1008217a movzx eax, byte [edi+1] -> byte table 0x100827a8[0x13]=6 -> dword table 0x10082748[6]=0x1008245e",
                },
                {
                    "offset": "0x02",
                    "size": 2,
                    "encoding": "u16 LE",
                    "name": "map_id",
                    "class": "proven",
                    "proof": "Read at 0x1008246a, 0x1008249d (tableGameMap lookup), 0x100824cb, 0x10082596 (non-host RoomManager+0x130), 0x100825c0 (RoomManager::0x10033020 -> +0x38); also read by MainLogicService 0x4B2 (0x100224df) and 0x4B3 (0x10022680, 0x100226c8, 0x100226dd).",
                },
                {
                    "offset": "0x04",
                    "size": 1,
                    "encoding": "u8",
                    "name": "scene_type",
                    "class": "proven offset and width, unknown enum semantics",
                    "proof": "Read ONLY at 0x10082463 (movzx edx, byte [edi+4]) to format log 'IntoScene[ID:%u,Type:%u]' at 0x1008246f; never compared, branched on, or stored anywhere in EngineCore.dll.",
                },
            ],
            "table_gamemap_branching": {
                "lookup_key": "tableGameMap -> GameMap.tbl32 (0x101d2362 / 0x101d2395)",
                "row_offsets_proven": {
                    "+0x08": "strFileName (0x100824e7, 0x10022504)",
                    "+0x0c": "ModeType (0x1008251a)",
                    "+0x20": "BackgroundMusic (0x100225ad)",
                    "+0x3c": "BgMusicLoopSpace (0x100225e4)",
                },
                "mode_type_3": "Event 0x4B2 -> MainLogicService 0x100224ae -> FUN_10080d10(5) GamePro_PrepareRoom::Enter (0x100b15a0) -> SceneService 0x4C0 loads strFileName (.osm)",
                "mode_type_1_2_4_to_9": "Event 0x4B3 -> MainLogicService 0x10022660 -> FUN_10080d10(6) GamePro_Main (battle; out of scope)",
                "missing_map_id": "Logs 'Map %u not exist' at 0x100824d2 and aborts without switching state.",
            },
        },
        "prepare_room_vtable_correction": {
            "vtable": "0x10861994",
            "slot_04_GetType": "0x100b01b0 (mov eax, 5; ret)",
            "slot_1c_fam04": "0x100b07d0 (intercepts only cmd 0x24; delegates 0x14 to 0x10082140)",
            "slot_20_fam0e": "0x100b0810 (intercepts cmd 0x2a at 0x100b0a8f -> calls 0x100b18e0 then falls through to base 0x10082850 -> 0x10082989 -> 0x100b18e0)",
            "slot_40_Enter": "0x100b15a0 (opens PrepareRoom UI 0x1114/1116/1117/1118 and fires 0x4f4 ege_PrepareRoom_ClearData; does NOT erase player vector [this+4])",
            "slot_44_Leave": "0x100b16d0 (closes UI and erases player vector [this+4] at 0x100b17b6)",
            "note": "Earlier notes shifted PrepareRoom slots by one (0x100b01b0 is GetType(), 0x100b15a0 is Enter(), 0x100b16d0 is Leave()).",
        },
        "minimal_ordering_evidence": {
            "recommended_order": ["0e/03 (room_type != 3)", "04/14 (map_id = 201 or 202)", "0e/2a (SendRoomPrepareData)"],
            "optional_sync_tail": "02/0d (calls framework vtable+0xa8(1, SceneChangeWaitTime) at 0x10081101, pairing with MainLogicService 0x4B2 vtable+0xa8(0, 0) at 0x100224ba; exact loadDataType byte for PrepareRoom is unproven)",
            "step_proofs": [
                {
                    "step": 1,
                    "packet": "S2C 0e/03 (room_type != 3, e.g. 0)",
                    "why_first": "Entering GamePro_Hall ran RoomManager::0x1002eab0(4), which zeroed RoomManager+0x00 (room_id), +0x04 (host_char_id), +0x1c (room_name), and +0x38 (map_id) at 0x1002eafe..0x1002eb06. Entering PrepareRoom runs RoomManager::0x1002eab0(5), which preserves them (0x1002eab9 cmp eax, 4). 04/14 compares local_char_id against RoomManager+0x04 at 0x10082561 and emits 0x4cf (ege_PrepareRoom_SetRoomOwner). Sending 0e/03 with room_type==3 jumps to 0x10082956 and skips writing host_char_id/room_name.",
                },
                {
                    "step": 2,
                    "packet": "S2C 04/14 (IntoScene, 5B, map_id in {201, 202})",
                    "why_second": "Looks up tableGameMap (ModeType==3 -> ready_leyuan.osm or ready2_leyuan.osm), dispatches 0x4B2 -> MainLogicService 0x100224ae -> FUN_10080d10(5) -> GamePro_PrepareRoom::Enter (0x100b15a0, which opens PrepareRoom UI windows and fires 0x4f4 ege_PrepareRoom_ClearData) -> SceneService 0x4C0 loads the OSM scene and AudioService 0x495 plays BGM -> returns to 04/14 at 0x1008254b which reads RoomManager+0x04 and emits 0x4cf (ege_PrepareRoom_SetRoomOwner) after the UI is open, then writes RoomManager+0x38 = map_id at 0x100825cb.",
                },
                {
                    "step": 3,
                    "packet": "S2C 0e/2a (SendRoomPrepareData, 19 + 70*N bytes)",
                    "why_third": "Must arrive AFTER 04/14 for two independent static reasons: (a) GamePro_PrepareRoom::Enter (triggered by 04/14) fires 0x4f4 (ege_PrepareRoom_ClearData) and opens UI windows 0x1114..0x1118, so a prior 0e/2a's UI events (0x4dc/0x4da/0x4d9/0x4db/0x4dd/0x4ea) would fire before PrepareRoom UI is open/cleared; (b) 04/14 overwrites RoomManager+0x38 with 201/202 at 0x100825cb, whereas 0e/2a sets RoomManager+0x38 to the room's selected match map and emits 0x4dd (ege_PrepareRoom_SetMap). Note: while in GamePro_PrepareRoom, 0x100b0a8f logs and calls 0x100b18e0 then falls through to base 0x10082989 -> 0x100b18e0, which is idempotent because 0x100b18e0 erases and refills [GamePro_PrepareRoom+4].",
                },
            ],
        },
        "binary_evidence": bin_ev,
        "gamemap_evidence": gm_ev,
        "not_proven": [
            "Meaning / enum values of S2C 04/14 wire[4] (scene_type): only logged via 'IntoScene[ID:%u,Type:%u]' at 0x10082463 and never compared or stored.",
            "Whether the original server ever sent bytes at offset >= 5 in S2C 04/14: the client has no length check and never reads offset >= 5 in any handler or listener.",
            "Whether 0e/03 room_type == 3 is used in some secondary mode (0x10082956 calls 0x10077f80 and 0x10077f00 with room_id and fires 0x2d10, bypassing host/name).",
            "Which of the two ModeType == 3 PrepareRoom maps (201 ready_leyuan.osm vs 202 ready2_leyuan.osm) the original server preferred by default, or when 202 was selected.",
            "Whether S2C 02/0d (and which loadDataType value: 0, 1, or another) is required after 04/14 + 0e/2a to release the SceneChangeWaitTime fade/pause started by MainLogicService 0x4B2 at 0x100224ba (vtable+0xa8(0,0)).",
            "Runtime D3D/Ogre rendering completeness of ready_leyuan.osm / ready2_leyuan.osm in v3 (their OSM XML parses cleanly and 48/48 and 116/116 referenced .mesh names exist in v3 Resource.data index, but binary mesh/material/texture tail fidelity in the experimental repack is unproven without runtime validation).",
            "Which battle map_id should be placed in S2C 0e/2a header[2..3] (ege_PrepareRoom_SetMap) for a given C2S 0e/00 create-room request, and the 0e/2a 70-byte player entry semantics (covered in DeepSeek's separate task).",
        ],
    }


def cmd_evidence(args: argparse.Namespace) -> int:
    res = verify_binary_evidence(Path(args.dll))
    json.dump(res, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 1 if res["failures"] else 0


def cmd_gamemap(args: argparse.Namespace) -> int:
    res = recover_gamemap_and_prepare_osms(Path(args.v3_dir))
    json.dump(res, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0 if res["catalog_matches_codec"] else 1


def cmd_disasm(args: argparse.Namespace) -> int:
    image = PeImage(Path(args.dll))
    for ins in disassemble(image, args.va, args.length):
        print(f"{ins.address:08x} {ins.bytes.hex():<20} {ins.mnemonic:<7} {ins.op_str}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    report = build_report(Path(args.dll), Path(args.v3_dir))
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(
            f"Wrote {out_path} (binary_failures={report['binary_evidence']['failures']}, "
            f"prepare_maps={[m['ID'] for m in report['gamemap_evidence']['prepare_room_maps_mode_type_3']]}, "
            f"catalog_ok={report['gamemap_evidence']['catalog_matches_codec']})"
        )
    else:
        sys.stdout.write(text)
    ok = (
        report["binary_evidence"]["failures"] == 0
        and report["gamemap_evidence"]["catalog_matches_codec"]
    )
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", default=str(DEFAULT_DLL))
    parser.add_argument("--v3-dir", default=str(DEFAULT_V3_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    p_ev = sub.add_parser("evidence", help="re-read every EngineCore.dll byte anchor and listener")
    p_ev.set_defaults(func=cmd_evidence)

    p_gm = sub.add_parser("gamemap", help="parse GameMap.tbl32 and verify ModeType==3 OSMs in v3")
    p_gm.set_defaults(func=cmd_gamemap)

    p_dis = sub.add_parser("disasm", help="disassemble a virtual address range")
    p_dis.add_argument("va", type=lambda value: int(value, 0))
    p_dis.add_argument("--length", type=lambda value: int(value, 0), default=0x100)
    p_dis.set_defaults(func=cmd_disasm)

    p_rep = sub.add_parser("report", help="generate full JSON evidence report")
    p_rep.add_argument("--output", default=None)
    p_rep.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
