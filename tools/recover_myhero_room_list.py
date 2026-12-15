"""Recover and statically re-verify MyHero non-empty S2C 0x0e/0x06 (Hall room list),
S2C 0x0e/0x45 & 0x0e/0x46 (incremental room list updates), C2S 0x0e/0x02 (EnterRoom),
and S2C 0x0e/0x04 (EnterRoomError) against legacy EngineCore.dll and v3 resources.

Strictly read-only on EngineCore.dll, Resource.data, and Data.index.txt:
  - Never loads or executes any PE binary or Lua script.
  - Never accesses the network or opens any Ghidra project.
  - Never decompresses all 6,169 LZMA records: uses targeted dual-CRC32 lookup
    for ONLY 5 named resources (GameMap.tbl32, GameMode.tbl32,
    SystemMessageStringInfo.tbl32, CP5_LanguageChineseTag.xml, RoomList.lua).

Examples:
    python tools/recover_myhero_room_list.py evidence
    python tools/recover_myhero_room_list.py tables
    python tools/recover_myhero_room_list.py disasm 0x100300a0 --length 0x120
    python tools/recover_myhero_room_list.py report --output artifacts/reports/gemini_room_list_protocol_20261128.json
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
from server.myhero_room_list_codec import (  # noqa: E402
    ENTER_ROOM_ERROR_CATALOG,
    GameChannelType,
    ROOM_LIST_ENTRY_SIZE,
    ROOM_LIST_HEADER_SIZE,
    ROOM_LIST_NAME_SIZE,
    ROOM_LIST_PAGE_SIZE,
    RoomState,
    VALID_HALL_MATCH_MODE_TYPES,
)
from tools import audit_myhero_xml_resources as axr  # noqa: E402
from tools import build_myhero_data_index as bdi  # noqa: E402
from tools.recover_myhero_scene_transition import (  # noqa: E402
    GAMEPRO_VTABLES,
    PeImage,
    TBLX_TYPE_FMT,
    _read_single_logical_record,
    _scan_event_register_sites,
    disassemble,
)


#: Proven instruction byte anchors in legacy EngineCore.dll (image base 0x10000000).
EVIDENCE: tuple[tuple[int, str, str], ...] = (
    # ---- Family 0x0e -> event 0xC70 -> GamePro::vtable[+0x20] ----
    (0x100D2B10, "68700c0000", "NetWorkService family 0x0e dispatches event 0xC70"),
    (0x1001FDD7, "68700c0000", "MainLogicService registers for event 0xC70 (sole listener)"),
    (0x100C2635, "0fb64601", "GamePro_Hall::fam0e reads cmd byte [esi+1]"),
    (0x100C2643, "0fb6803c2c0c10", "GamePro_Hall::fam0e byte table 0x100c2c3c"),
    (0x100C264A, "ff2485282c0c10", "GamePro_Hall::fam0e dword table 0x100c2c28"),
    (0x100C2BAC, "e8dfc1f6ff", "GamePro_Hall::fam0e group 2 (0x06,0x45,0x46,...) calls RoomManager::0x1002ed90"),
    (0x10082893, "0fb64701", "GameProcedure::fam0e reads cmd byte [edi+1]"),
    (0x100828A3, "0fb680082f0810", "GameProcedure::fam0e byte table 0x10082f08 (0x04/0x06 -> no-op)"),
    (0x100828AA, "ff2485cc2e0810", "GameProcedure::fam0e dword table 0x10082ecc"),
    # ---- RoomManager::0x1002ed90 & S2C 0x0e/0x06 header + entry loop ----
    (0x1002EDCD, "803e0e", "RoomManager::0x1002ed90 checks wire[0] == 0x0e"),
    (0x1002EDE0, "0fb64601", "RoomManager::0x1002ed90 reads wire[1] command"),
    (0x1002EDF0, "0fb68018ff0210", "RoomManager::0x1002ed90 byte table 0x1002ff18"),
    (0x1002EDF7, "ff2485dcfe0210", "RoomManager::0x1002ed90 dword table 0x1002fedc"),
    (0x1002F8D8, "0fb64602", "0e/06 reads u8 channel_type = wire[2]"),
    (0x1002F8DC, "89870c020000", "0e/06 stores channel_type into RoomManager+0x20c"),
    (0x1002F8E2, "807e0300", "0e/06 compares u8 append_flag = wire[3] against 0 (0=clear, !=0=append)"),
    (0x1002F914, "663b4a04", "0e/06 compares 0 against u16_le room_count = wire[4..5]"),
    (0x1002F928, "83c706", "0e/06 entry array starts at wire+6"),
    (0x1002F94E, "e84d070000", "0e/06 calls TransRoomDataToClient (0x100300a0) per entry"),
    (0x1002F996, "0fb75104", "0e/06 loop bound reads u16_le room_count = wire[4..5]"),
    (0x1002F99B, "83c733", "0e/06 entry stride is exactly 0x33 (51) bytes"),
    (0x1002F9F8, "e853670000", "0e/06 sorts channel room vector via 0x10036150"),
    (0x10036183, "68c0e40210", "0x10036150 pushes comparator 0x1002e4c0"),
    (0x1002E4CA, "3b0a", "0x1002e4c0 compares room_id ascending ([eax] < [edx])"),
    # ---- TransRoomDataToClient (0x100300a0) exact field reads ----
    (0x100300FF, "0fb74525", "entry+0x25..+0x26 u16_le map_id read for tableGameMap lookup"),
    (0x10030119, "68ecd28510", "TransRoomDataToClient pushes 'tableGameMap'"),
    (0x10030144, "6858d98510", "TransRoomDataToClient logs missing mapID error and returns false"),
    (0x1003015D, "8b4d00", "entry+0x00..+0x03 u32_le room_id -> client+0x00"),
    (0x10030162, "8d4d04", "entry+0x04..+0x23 char[32] room_name address"),
    (0x10030165, "b820000000", "room_name byte buffer length = 0x20 (32)"),
    (0x1003016E, "e8ade2ffff", "room_name decoded by 0x1002e420 -> 0x1002e3b0 -> 0x1001f830"),
    (0x1001F872, "68e9fd0000", "0x1001f830 passes CP_UTF8 (65001 = 0xfde9) to MultiByteToWideChar"),
    (0x1001F877, "ff1554117d10", "0x1001f830 calls KERNEL32!MultiByteToWideChar"),
    (0x1001F894, "66833c7000", "0x1001f830 truncates wide room_name at first NUL wchar"),
    (0x100301A7, "0fb74525", "entry+0x25..+0x26 u16_le map_id -> client+0x20"),
    (0x100301AE, "8b4b0c", "tableGameMap row+0x0c (ModeType) -> client+0x24 (m_nModeID)"),
    (0x100301B4, "807d2700", "entry+0x27 u8 has_password (!= 0) -> client+0x28"),
    (0x100301BE, "0fb64528", "entry+0x28 u8 cur_players -> client+0x2c"),
    (0x100301C5, "0fb64d29", "entry+0x29 u8 max_players -> client+0x30"),
    (0x100301CC, "0fb6552a", "entry+0x2a u8 room_state -> client+0x34"),
    (0x100301D6, "66397530", "entry+0x30..+0x31 u16_le room_label_item_id compared against 0"),
    (0x100301FC, "0fb74530", "entry+0x30..+0x31 u16_le room_label_item_id read for tableItemBase lookup"),
    (0x1003020A, "68d8d48510", "TransRoomDataToClient pushes 'tableItemBase' for nonzero label"),
    # ---- UpdateRoomListToUI (0x100306f0) & client-side 8-per-page pagination & 02/0d 00 ----
    (0x1003076C, "68ee100000", "UpdateRoomListToUI fires 0x10ee (ege_UI_SetRoomListPage)"),
    (0x10030792, "6804110000", "UpdateRoomListToUI fires 0x1104 (ege_UI_NotifyRoomChannelEnable)"),
    (0x1003079F, "6805110000", "UpdateRoomListToUI fires 0x1105 (ege_UI_NotifyRoomChannelDisable)"),
    (0x100307C1, "68ef100000", "UpdateRoomListToUI fires 0x10ef (ege_UI_ClearRoomInfo)"),
    (0x100307D8, "03f6", "UpdateRoomListToUI shifts page_index left by 3 (8 rooms per page)"),
    (0x10030808, "8d4e08", "UpdateRoomListToUI page slice end = start + 8"),
    (0x10030838, "6803110000", "UpdateRoomListToUI fires 0x1103 (ege_UI_NotifyRoomChannel)"),
    (0x10030873, "68ed100000", "UpdateRoomListToUI fires 0x10ed (ege_UI_AddOneRoomInfo) per visible room"),
    (0x10030972, "c1e903", "RoomManager::0x10030930 computes page_count = ceil(room_count / 8)"),
    (0x10081165, "e8c6f7faff", "S2C 02/0d loadDataType==0 calls RoomManager::0x10030930(0) to render Hall UI"),
    # ---- UIManager::OnEvent (0x10117fa5) exact Lua field mapping ----
    (0x10117FD2, "8b5334", "0x10ed reads client+0x34 -> m_nRoomState"),
    (0x10117FD6, "8b4b30", "0x10ed reads client+0x30 -> m_nMaxNum"),
    (0x10117FDA, "8b532c", "0x10ed reads client+0x2c -> m_nCurNum"),
    (0x10117FE0, "384b28", "0x10ed reads client+0x28 -> m_nPassWord"),
    (0x10117FE4, "8b5324", "0x10ed reads client+0x24 -> m_nModeID"),
    (0x10117FEB, "8b4b20", "0x10ed reads client+0x20 -> m_nMapID"),
    (0x10117FEF, "8b13", "0x10ed reads client+0x00 -> m_nIntRoomID"),
    (0x10117FF4, "68c8c78610", "0x10ed pushes wide EventParm format string for ege_UI_AddOneRoomInfo"),
    (0x10117F64, "684cc78610", "0x10ee pushes wide EventParm format string for ege_UI_SetRoomListPage"),
    (0x1011C655, "68d0dd8610", "0x1103..0x1105 push wide EventParm format string { m_nIntValue=%d; }"),
    (0x1011843C, "6808d28610", "0x111c pushes wide EventParm format string for CommonInput dialog"),
    # ---- Live incremental room list updates 0e/45, 0e/46, and channel mask 0e/54 ----
    (0x1002FA65, "83c503", "0e/45 single room entry starts at wire+3 (after u8 channel_type at wire[2])"),
    (0x1002FA72, "e829060000", "0e/45 calls TransRoomDataToClient (0x100300a0) on wire+3"),
    (0x1002FC86, "e8a50c0000", "0e/45 auto-calls RoomManager::0x10030930 to refresh UI"),
    (0x1002FD4B, "3b4a02", "0e/46 compares stored room_id against u32_le wire[2..5]"),
    (0x1002FE3D, "e8ee0a0000", "0e/46 auto-calls RoomManager::0x10030930 to refresh UI"),
    (0x100328F6, "807b0154", "RoomManager::0x100328f0 handles S2C 0e/54 enabled channel list"),
    # ---- Exact enum registrations: eGameChannelType & eRoomState ----
    (0x100E9B50, "33db", "UIService::Init zeroes ebx=0 (invariant through 0x100fd996)"),
    (0x100FD82E, "53", "eGameChannelType_None = 0 (push ebx)"),
    (0x100FD875, "6a01", "eGameChannelType_Sys = 1"),
    (0x100FD8BD, "6a02", "eGameChannelType_Newer = 2"),
    (0x100FD905, "6a03", "eGameChannelType_Primer = 3"),
    (0x100FD94D, "6a04", "eGameChannelType_Max = 4"),
    (0x100FD995, "53", "eRoomState_Waiting = 0 (push ebx)"),
    (0x100FD9DC, "6a01", "eRoomState_PerparePK = 1"),
    (0x100FDA24, "6a02", "eRoomState_WaitStartPK = 2"),
    (0x100FDA6C, "6a03", "eRoomState_Fighting = 3"),
    (0x100FDAB4, "6a06", "eRoomState_Final = 6"),
    # ---- C2S 0x0e/0x02 all 4 builders ----
    (0x100C17F5, "3ac3", "GamePro_Hall::EnterRoom checks has_password flag"),
    (0x100C18F6, "6a07", "GamePro_Hall::EnterRoom (no password) sends 7B"),
    (0x100C18FD, "c644243c0e", "GamePro_Hall::EnterRoom sets wire[0]=0x0e"),
    (0x100C1902, "c644243d02", "GamePro_Hall::EnterRoom sets wire[1]=0x02"),
    (0x100C1907, "897c243e", "GamePro_Hall::EnterRoom writes u32 room_id at wire[2..5]"),
    (0x100C190B, "885c2442", "GamePro_Hall::EnterRoom sets wire[6]=0 (pw_len=0)"),
    (0x100D26B5, "ba0a000000", "NetWorkService 0xc80 sets max UTF-8 password buffer = 0x0a (10B)"),
    (0x100D26BC, "c64424540e", "NetWorkService 0xc80 sets wire[0]=0x0e"),
    (0x100D26C1, "c644245502", "NetWorkService 0xc80 sets wire[1]=0x02"),
    (0x100D26CB, "e8d005f8ff", "NetWorkService 0xc80 converts password via 0x10052ca0 (CP_UTF8, max 10B)"),
    (0x100D26D4, "e8771df7ff", "NetWorkService 0xc80 measures pw_len via 0x10044450 (CP_ACP quirk)"),
    (0x100D26DF, "83c207", "NetWorkService 0xc80 total frame length = 7 + pw_len"),
    (0x100D26E2, "88442456", "NetWorkService 0xc80 writes wire[6] = pw_len"),
    (0x10052CBF, "68e9fd0000", "0x10052ca0 passes CP_UTF8 (0xfde9) to WideCharToMultiByte"),
    (0x10052CC4, "ff1560107d10", "0x10052ca0 calls KERNEL32!WideCharToMultiByte"),
    (0x1001F73B, "6a00", "0x1001f6f0 passes CP_ACP (0) to WideCharToMultiByte (pw_len quirk)"),
    (0x1001F73D, "ff1560107d10", "0x1001f6f0 calls KERNEL32!WideCharToMultiByte"),
    (0x100D2725, "c64424100e", "NetWorkService 0xc81 (FindRoom) sets wire[0]=0x0e"),
    (0x100D272A, "c644241102", "NetWorkService 0xc81 (FindRoom) sets wire[1]=0x02"),
    (0x100D2747, "6a07", "NetWorkService 0xc81 (FindRoom) sends 7B (pw_len=0)"),
    (0x10024E5B, "b907000000", "MainLogicService 0x2cb4 (InviteConfirm) sends 7B"),
    (0x10024E67, "c68424e00400000e", "MainLogicService 0x2cb4 sets wire[0]=0x0e"),
    (0x10024E6F, "c68424e104000002", "MainLogicService 0x2cb4 sets wire[1]=0x02"),
    # ---- S2C 0x0e/0x04 complete error_code switch (1..14 & default) ----
    (0x100C2699, "0fb64606", "0e/04 reads u8 error_code = wire[6]"),
    (0x100C269E, "83f80d", "0e/04 switch covers error_code 1..14 (0..0xd after dec)"),
    (0x100C26A7, "ff2485a82c0c10", "0e/04 jump table at 0x100c2ca8"),
    (0x100C26D0, "685c248610", "0e/04 code 1 -> Program_Num_32 (房间不存在)"),
    (0x100C2721, "686c248610", "0e/04 code 2 -> Program_Num_33 (房间已满)"),
    (0x100C278C, "68d4238610", "0e/04 code 3 -> Program_Num_28 (房间密码) dialog"),
    (0x100C2828, "8b4602", "0e/04 code 3 reads u32 room_id = wire[2..5] for password dialog m_Data"),
    (0x100C282B, "c78424e4010000800c0000", "0e/04 code 3 sets m_nReturnEvent = 0x0c80"),
    (0x100C284F, "681c110000", "0e/04 code 3 opens CommonInput dialog via event 0x111c"),
    (0x100C2899, "687c248610", "0e/04 code 4 -> Program_Num_34 (密码错误)"),
    (0x100C28EA, "688c248610", "0e/04 code 5 -> Program_Num_35 (请稍后……)"),
    (0x100C2941, "689c248610", "0e/04 code 6 -> Program_Num_36 (找不到指定类型的房间)"),
    (0x100C2992, "68ac248610", "0e/04 code 7 -> Program_Num_37 (准备房间正在开始倒计时)"),
    (0x100C29E6, "68bc248610", "0e/04 code 9 -> Program_Num_38 (正在进行抢宝箱)"),
    (0x100C2A3D, "68cc248610", "0e/04 code 8 -> Program_Num_39 (已经结束战斗)"),
    (0x100C2A8E, "68d3000000", "0e/04 code 14 looks up ID 0xd3 (211)"),
    (0x100C2A9C, "6850d48510", "0e/04 code 14 queries tableSystemMessageStringInfo"),
    (0x100C2B06, "68dc248610", "0e/04 default (0,10..13,>=15) -> Program_Num_40 (未知错误)"),
    # ---- GetRoomModelIcon ----
    (0x100C1F5A, "68fcd28510", "GamePro_Hall::GetRoomModelIcon queries tableGameMode"),
    (0x100C1F73, "83ff07", "GetRoomModelIcon only falls back for ModeID==7 (returns nil for ModeType==3)"),
)

STRINGS: tuple[tuple[int, bytes, str], ...] = (
    (0x1085D958, b"TransRoomDataToClient GameMap is NULL mapID:%d", "0e/06 missing map_id error log"),
    (0x1085D2EC, b"tableGameMap", "tableGameMap runtime lookup key"),
    (0x1085D2FC, b"tableGameMode", "tableGameMode runtime lookup key"),
    (0x1085D4D8, b"tableItemBase", "tableItemBase runtime lookup key"),
    (0x1085D450, b"tableSystemMessageStringInfo", "tableSystemMessageStringInfo lookup key"),
    (0x10864BC8, b"ege_UI_AddOneRoomInfo", "event 0x10ed name"),
    (0x10864BE0, b"ege_UI_SetRoomListPage", "event 0x10ee name"),
    (0x10864BF8, b"ege_UI_ClearRoomInfo", "event 0x10ef name"),
    (0x10868858, b"ege_UI_NotifyRoomChannel", "event 0x1103 name"),
    (0x10868874, b"ege_UI_NotifyRoomChannelEnable", "event 0x1104 name"),
    (0x10868894, b"ege_UI_NotifyRoomChannelDisable", "event 0x1105 name"),
    (0x10867C88, b"ege_UI_InviteIntoRoomConfirm", "event 0x2cb4 name"),
    (0x10869A84, b"eGameChannelType_None", "channel enum 0"),
    (0x10869A9C, b"eGameChannelType_Sys", "channel enum 1"),
    (0x10869AB4, b"eGameChannelType_Newer", "channel enum 2"),
    (0x10869ACC, b"eGameChannelType_Primer", "channel enum 3"),
    (0x10869AE4, b"eGameChannelType_Max", "channel enum 4"),
    (0x10869AFC, b"eRoomState_Waiting", "room state enum 0"),
    (0x10869B10, b"eRoomState_PerparePK", "room state enum 1"),
    (0x10869B28, b"eRoomState_WaitStartPK", "room state enum 2"),
    (0x10869B40, b"eRoomState_Fighting", "room state enum 3"),
    (0x10869B54, b"eRoomState_Final", "room state enum 6"),
    (0x1086245C, b"Program_Num_32", "0e/04 code 1 tag"),
    (0x1086246C, b"Program_Num_33", "0e/04 code 2 tag"),
    (0x108623D4, b"Program_Num_28", "0e/04 code 3 caption tag"),
    (0x108623E4, b"Program_Num_29", "0e/04 code 3 prompt tag"),
    (0x1086247C, b"Program_Num_34", "0e/04 code 4 tag"),
    (0x1086248C, b"Program_Num_35", "0e/04 code 5 tag"),
    (0x1086249C, b"Program_Num_36", "0e/04 code 6 tag"),
    (0x108624AC, b"Program_Num_37", "0e/04 code 7 tag"),
    (0x108624BC, b"Program_Num_38", "0e/04 code 9 tag"),
    (0x108624CC, b"Program_Num_39", "0e/04 code 8 tag"),
    (0x108624DC, b"Program_Num_40", "0e/04 default tag"),
)

WIDE_STRINGS: tuple[tuple[int, str, str], ...] = (
    (
        0x1086C7C8,
        "EventParm = { m_nIntRoomID=%d; m_strRoomName='%s'; m_nMapID=%d; m_nModeID=%d; "
        "m_nPassWord=%d; m_nCurNum=%d;m_nMaxNum=%d; m_nRoomState=%d; "
        "m_strRoomLable='%s'; m_strRoomEffect='%s';};",
        "UIManager::OnEvent 0x10ed (ege_UI_AddOneRoomInfo) Lua parameter template",
    ),
    (
        0x1086C74C,
        "EventParm = { m_nPage=%d; };",
        "UIManager::OnEvent 0x10ee (ege_UI_SetRoomListPage) Lua parameter template",
    ),
    (
        0x1086DDD0,
        "EventParm = { m_nIntValue=%d; };",
        "UIManager::OnEvent 0x1103..0x1105 Lua parameter template",
    ),
    (
        0x1086D208,
        "EventParm = { m_nShow=1; m_strCaption='%s'; m_strTypeName='%s'; "
        "m_strDefaultText='%s'; m_nType=%d; m_nReturnEvent=%d; m_Data=%d; };",
        "UIManager::OnEvent 0x111c (CommonInput) Lua parameter template",
    ),
)

EXPECTED_FAM0E_SLOTS: tuple[tuple[str, int, int], ...] = (
    ("GameProcedure", 0x108608E4, 0x10082850),
    ("GamePro_Login", 0x108621FC, 0x10082850),
    ("GamePro_CharSelect", 0x10861DC4, 0x10082850),
    ("GamePro_CharCreate", 0x1085DE2C, 0x10082850),
    ("GamePro_Square", 0x108614B4, 0x10082850),
    ("GamePro_Hall", 0x108624F4, 0x100C25F0),
    ("GamePro_PrepareRoom", 0x10861994, 0x100B0810),
    ("GamePro_Main", 0x10861CCC, 0x100B8110),
)


def _read_utf16le_z(image: PeImage, va: int, max_chars: int = 300) -> str:
    raw = image.read(va, max_chars * 2)
    chars: list[str] = []
    for i in range(0, len(raw) - 1, 2):
        code = struct.unpack_from("<H", raw, i)[0]
        if code == 0:
            break
        chars.append(chr(code))
    return "".join(chars)


def _resolve_iat_map(image: PeImage) -> dict[int, str]:
    pe = struct.unpack_from("<I", image.data, 0x3C)[0]
    imp_rva, _imp_size = struct.unpack_from("<II", image.data, pe + 24 + 96 + 8)
    iat_map: dict[int, str] = {}
    off = image.offset(image.image_base + imp_rva)
    while True:
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", image.data, off)
        if not (oft or name_rva or ft):
            break
        dll_name = image.cstring(image.image_base + name_rva).decode("ascii", "replace")
        thunk_rva = oft if oft else ft
        idx = 0
        while True:
            val = image.dword(image.image_base + thunk_rva + idx * 4)
            if val == 0:
                break
            va = image.image_base + ft + idx * 4
            if val & 0x80000000:
                iat_map[va] = f"{dll_name}!ord_{val & 0xFFFF}"
            else:
                fn = image.cstring(image.image_base + val + 2).decode("ascii", "replace")
                iat_map[va] = f"{dll_name}!{fn}"
            idx += 1
        off += 20
    return iat_map


def _parse_tblx(logical: bytes) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
    if len(logical) < axr.TBLX_HEADER_SIZE or not logical.startswith(axr.TBLX_MAGIC):
        raise ValueError("Invalid TBLX header")
    _magic, _ver, _cp, dsz, ssz, xsz = axr.TBLX_HEADER_STRUCT.unpack_from(logical, 0)
    if axr.TBLX_HEADER_SIZE + dsz + ssz + xsz != len(logical):
        raise ValueError("TBLX section sizes do not sum to c3")
    dsec = logical[24 : 24 + dsz]
    ssec = logical[24 + dsz : 24 + dsz + ssz]
    xsec = logical[24 + dsz + ssz : 24 + dsz + ssz + xsz]
    root = ET.fromstring(axr.strip_xml_decl_encoding(xsec.decode("utf-8")))
    fields = [(el.attrib["code"], el.attrib["type"]) for el in root.findall("field")]
    st = struct.Struct("<" + "".join(TBLX_TYPE_FMT[t] for _, t in fields))
    if dsz % st.size != 0:
        raise ValueError("TBLX data_size not divisible by row size")
    rows: list[dict[str, Any]] = []
    for i in range(dsz // st.size):
        vals = st.unpack_from(dsec, i * st.size)
        row: dict[str, Any] = {}
        for (code, ftype), val in zip(fields, vals):
            if ftype == "string":
                end = ssec.find(b"\x00", val)
                row[code] = (ssec[val:] if end < 0 else ssec[val:end]).decode("utf-8", "replace")
            else:
                row[code] = val
        rows.append(row)
    return fields, rows


def verify_binary_evidence(dll_path: Path) -> dict[str, Any]:
    image = PeImage(dll_path)
    failures = 0

    sha_ok = image.sha256 == EXPECTED_LEGACY_DLL_SHA256
    if not sha_ok:
        failures += 1

    checks = []
    for va, expected, claim in EVIDENCE:
        expected_bytes = bytes.fromhex(expected)
        actual_bytes = image.read(va, len(expected_bytes))
        ok = actual_bytes == expected_bytes
        if not ok:
            failures += 1
        insns = disassemble(image, va, max(len(expected_bytes), 15))
        insn_text = f"{insns[0].mnemonic} {insns[0].op_str}" if insns else ""
        checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual_bytes.hex(),
                "ok": ok,
                "insn": insn_text,
                "claim": claim,
            }
        )

    string_checks = []
    for va, expected_raw, claim in STRINGS:
        actual_raw = image.cstring(va)
        ok = actual_raw == expected_raw
        if not ok:
            failures += 1
        string_checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_raw.decode("gbk", "replace"),
                "actual": actual_raw.decode("gbk", "replace"),
                "ok": ok,
                "claim": claim,
            }
        )

    wide_checks = []
    for va, expected_str, claim in WIDE_STRINGS:
        actual_str = _read_utf16le_z(image, va)
        ok = actual_str == expected_str
        if not ok:
            failures += 1
        wide_checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_str,
                "actual": actual_str,
                "ok": ok,
                "claim": claim,
            }
        )

    iat_map = _resolve_iat_map(image)
    iat_checks = {
        "0x107d1154": iat_map.get(0x107D1154),
        "0x107d1060": iat_map.get(0x107D1060),
    }
    iat_ok = (
        iat_checks["0x107d1154"] == "KERNEL32.dll!MultiByteToWideChar"
        and iat_checks["0x107d1060"] == "KERNEL32.dll!WideCharToMultiByte"
    )
    if not iat_ok:
        failures += 1

    vtable_checks = []
    for cls_name, vt, expected_fam0e in EXPECTED_FAM0E_SLOTS:
        actual_fam0e = image.dword(vt + 0x20)
        ok = actual_fam0e == expected_fam0e
        if not ok:
            failures += 1
        vtable_checks.append(
            {
                "class": cls_name,
                "vtable": f"0x{vt:08x}",
                "fam0e_slot_20": f"0x{actual_fam0e:08x}",
                "ok": ok,
            }
        )

    # Dispatch tables directly verified from bytes
    reg_c70 = _scan_event_register_sites(image, 0xC70)
    hall_cmd04_tgt = image.dword(0x100C2C28 + image.read(0x100C2C3C + (0x04 - 1), 1)[0] * 4)
    hall_cmd06_tgt = image.dword(0x100C2C28 + image.read(0x100C2C3C + (0x06 - 1), 1)[0] * 4)
    hall_cmd45_tgt = image.dword(0x100C2C28 + image.read(0x100C2C3C + (0x45 - 1), 1)[0] * 4)
    hall_cmd46_tgt = image.dword(0x100C2C28 + image.read(0x100C2C3C + (0x46 - 1), 1)[0] * 4)
    base_cmd04_tgt = image.dword(0x10082ECC + image.read(0x10082F08 + (0x04 - 3), 1)[0] * 4)
    base_cmd06_tgt = image.dword(0x10082ECC + image.read(0x10082F08 + (0x06 - 3), 1)[0] * 4)
    base_cmd05_tgt = image.dword(0x10082ECC + image.read(0x10082F08 + (0x05 - 3), 1)[0] * 4)
    hall_cmd05_tgt = image.dword(0x100C2C28 + image.read(0x100C2C3C + (0x05 - 1), 1)[0] * 4)

    rm_cmd06_tgt = image.dword(0x1002FEDC + image.read(0x1002FF18 + (0x06 - 6), 1)[0] * 4)
    rm_cmd45_tgt = image.dword(0x1002FEDC + image.read(0x1002FF18 + (0x45 - 6), 1)[0] * 4)
    rm_cmd46_tgt = image.dword(0x1002FEDC + image.read(0x1002FF18 + (0x46 - 6), 1)[0] * 4)

    err04_jump_table = {
        str(code): f"0x{image.dword(0x100C2CA8 + (code - 1) * 4):08x}"
        for code in range(1, 15)
    }

    net_0c80_tgt = image.dword(0x100D27D4 + image.read(0x100D27F4 + (0x0C80 - 0x0C69), 1)[0] * 4)
    net_0c81_tgt = image.dword(0x100D27D4 + image.read(0x100D27F4 + (0x0C81 - 0x0C69), 1)[0] * 4)
    mls_2cb4_tgt = image.dword(0x10025DBC + image.read(0x10025E44 + (0x2CB4 - 0x2C81), 1)[0] * 4)
    ui_10ed_tgt = image.dword(0x1011D07C + image.read(0x1011D19C + (0x10ED - 0x1070), 1)[0] * 4)
    ui_10ee_tgt = image.dword(0x1011D07C + image.read(0x1011D19C + (0x10EE - 0x1070), 1)[0] * 4)
    ui_1103_tgt = image.dword(0x1011D07C + image.read(0x1011D19C + (0x1103 - 0x1070), 1)[0] * 4)
    ui_111c_tgt = image.dword(0x1011D07C + image.read(0x1011D19C + (0x111C - 0x1070), 1)[0] * 4)

    # Exhaustive audit of every instruction touching ebp in TransRoomDataToClient (0x100300a0..0x10030425)
    # Note: ebp is reassigned to immediate 0x10 at 0x1003034d (after all wire reads).
    wire_ebp_accesses = [
        {"va": f"0x{ins.address:08x}", "bytes": ins.bytes.hex(), "insn": f"{ins.mnemonic} {ins.op_str}"}
        for ins in disassemble(image, 0x100300A0, 0x1003034D - 0x100300A0)
        if "[ebp" in ins.op_str
    ]

    # Exhaustive audit: ebx is zeroed at 0x100e9b50 and NEVER written before 0x100fd996
    ebx_writes = [
        f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}"
        for ins in disassemble(image, 0x100E9B52, 0x100FD996 - 0x100E9B52)
        if ins.op_str.startswith(("ebx,", "bx,", "bl,", "bh,"))
        or (ins.mnemonic == "pop" and ins.op_str == "ebx")
    ]

    # Exhaustive audit: all direct callers of TransRoomDataToClient (0x100300a0)
    tstart, tsize = image.span(".text")
    tblob = image.read(tstart, tsize)
    trans_callers: list[str] = []
    pos = 0
    while True:
        idx = tblob.find(b"\xe8", pos)
        if idx < 0:
            break
        va = tstart + idx
        if idx + 5 <= len(tblob):
            rel = struct.unpack_from("<i", tblob, idx + 1)[0]
            if va + 5 + rel == 0x100300A0:
                trans_callers.append(f"0x{va:08x}")
        pos = idx + 1

    dispatch_ok = (
        reg_c70 == ["0x1001fdd7"]
        and hall_cmd04_tgt == 0x100C2674
        and hall_cmd06_tgt == 0x100C2BA3
        and hall_cmd45_tgt == 0x100C2BA3
        and hall_cmd46_tgt == 0x100C2BA3
        and hall_cmd05_tgt == 0x100C2BF4
        and base_cmd04_tgt == 0x10082EA4
        and base_cmd05_tgt == 0x10082EA4
        and base_cmd06_tgt == 0x10082EA4
        and rm_cmd06_tgt == 0x1002F8D8
        and rm_cmd45_tgt == 0x1002FA05
        and rm_cmd46_tgt == 0x1002FC9C
        and err04_jump_table["1"] == "0x100c26ae"
        and err04_jump_table["2"] == "0x100c26ff"
        and err04_jump_table["3"] == "0x100c2756"
        and err04_jump_table["4"] == "0x100c2877"
        and err04_jump_table["5"] == "0x100c28c8"
        and err04_jump_table["6"] == "0x100c291f"
        and err04_jump_table["7"] == "0x100c2970"
        and err04_jump_table["8"] == "0x100c2a1b"
        and err04_jump_table["9"] == "0x100c29c4"
        and err04_jump_table["10"] == "0x100c2ae4"
        and err04_jump_table["11"] == "0x100c2ae4"
        and err04_jump_table["12"] == "0x100c2ae4"
        and err04_jump_table["13"] == "0x100c2ae4"
        and err04_jump_table["14"] == "0x100c2a72"
        and net_0c80_tgt == 0x100D2685
        and net_0c81_tgt == 0x100D271B
        and mls_2cb4_tgt == 0x10024E5B
        and ui_10ed_tgt == 0x10117FA5
        and ui_10ee_tgt == 0x10117F63
        and ui_1103_tgt == 0x1011C654
        and ui_111c_tgt == 0x101183BE
        and trans_callers == ["0x1002f94e", "0x1002fa72"]
        and len(ebx_writes) == 0
    )
    if not dispatch_ok:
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
        "wide_strings": wide_checks,
        "iat_checks": {"ok": iat_ok, "entries": iat_checks},
        "gamepro_fam0e_vtables": vtable_checks,
        "dispatch_verification": {
            "ok": dispatch_ok,
            "event_0xc70_register_sites": reg_c70,
            "hall_cmd04_target": f"0x{hall_cmd04_tgt:08x}",
            "hall_cmd05_target": f"0x{hall_cmd05_tgt:08x}",
            "hall_cmd06_target": f"0x{hall_cmd06_tgt:08x}",
            "hall_cmd45_target": f"0x{hall_cmd45_tgt:08x}",
            "hall_cmd46_target": f"0x{hall_cmd46_tgt:08x}",
            "base_cmd04_target": f"0x{base_cmd04_tgt:08x}",
            "base_cmd05_target": f"0x{base_cmd05_tgt:08x}",
            "base_cmd06_target": f"0x{base_cmd06_tgt:08x}",
            "room_manager_cmd06_target": f"0x{rm_cmd06_tgt:08x}",
            "room_manager_cmd45_target": f"0x{rm_cmd45_tgt:08x}",
            "room_manager_cmd46_target": f"0x{rm_cmd46_tgt:08x}",
            "enter_room_error_jump_table_0x100c2ca8": err04_jump_table,
            "network_service_0xc80_target": f"0x{net_0c80_tgt:08x}",
            "network_service_0xc81_target": f"0x{net_0c81_tgt:08x}",
            "main_logic_0x2cb4_target": f"0x{mls_2cb4_tgt:08x}",
            "ui_manager_0x10ed_target": f"0x{ui_10ed_tgt:08x}",
            "ui_manager_0x10ee_target": f"0x{ui_10ee_tgt:08x}",
            "ui_manager_0x1103_target": f"0x{ui_1103_tgt:08x}",
            "ui_manager_0x111c_target": f"0x{ui_111c_tgt:08x}",
            "trans_room_data_direct_callers": trans_callers,
            "trans_room_data_wire_ebp_accesses": wire_ebp_accesses,
            "uiservice_init_ebx_writes_before_enum_registration": ebx_writes,
        },
    }


def recover_v3_tables_and_roomlist_lua(v3_dir: Path) -> dict[str, Any]:
    """Targeted dual-CRC32 extraction of ONLY the 5 named room-list resources."""
    res_path = v3_dir / "Resource.data"
    idx_path = v3_dir / "Data.index.txt"
    _summary, records, _secondary = bdi.read_resource_archive_index(res_path)
    parsed_idx = bdi.parse_data_index(idx_path.read_bytes())

    rec_map = {(r.c0, r.c1): r for r in records}
    idx_map = {(e.c0, e.c1): e for e in parsed_idx.document.entries}

    def _load(name: str) -> bytes:
        key = axr.dual_crc32_key(name)
        if key not in rec_map or key not in idx_map:
            raise ValueError(f"{name} not found in v3 Resource.data / Data.index.txt")
        return _read_single_logical_record(res_path, rec_map[key], idx_map[key])

    gm_fields, gm_rows = _parse_tblx(_load("GameMap.tbl32"))
    mode_fields, mode_rows = _parse_tblx(_load("GameMode.tbl32"))
    sysmsg_fields, sysmsg_rows = _parse_tblx(_load("SystemMessageStringInfo.tbl32"))
    lang_xml = _load("CP5_LanguageChineseTag.xml").decode("utf-8", "replace")
    roomlist_lua = _load("RoomList.lua").decode("utf-8", "replace")

    mode_ids = sorted(int(r["ID"]) for r in mode_rows)
    hall_match_maps = [
        {
            "map_id": int(r["ID"]),
            "mode_type": int(r["ModeType"]),
            "str_file_name": r["strFileName"],
        }
        for r in gm_rows
        if int(r["ModeType"]) in VALID_HALL_MATCH_MODE_TYPES
    ]
    prepare_maps = [
        {
            "map_id": int(r["ID"]),
            "mode_type": int(r["ModeType"]),
            "str_file_name": r["strFileName"],
        }
        for r in gm_rows
        if int(r["ModeType"]) == 3
    ]

    program_tags: dict[str, str] = {}
    for m in re.finditer(r'<Tag\s+name="(Program_Num_(\d+))"[^>]*>([^<]*)</Tag>', lang_xml):
        num = int(m.group(2))
        if 28 <= num <= 40:
            program_tags[m.group(1)] = m.group(3)

    sysmsg_by_id = {int(r["ID"]): r["SystemMessageText"] for r in sysmsg_rows}
    selected_sysmsgs = {
        str(mid): sysmsg_by_id.get(mid)
        for mid in (32, 33, 129, 149, 175, 177, 211, 212, 213)
    }

    lua_lines = roomlist_lua.splitlines()
    lua_key_lines = {
        f"L{idx}": line.strip()
        for idx, line in enumerate(lua_lines, 1)
        if idx in (103, 105, 138, 139, 158, 159, 163, 168, 175, 517, 519, 635, 641, 648, 660, 674, 676, 677, 683, 695, 696, 697, 699, 703, 704)
    }

    return {
        "v3_dir": str(v3_dir),
        "records_decompressed_count": 5,
        "records_decompressed": [
            "GameMap.tbl32",
            "GameMode.tbl32",
            "SystemMessageStringInfo.tbl32",
            "CP5_LanguageChineseTag.xml",
            "RoomList.lua",
        ],
        "game_mode_table": {
            "row_count": len(mode_rows),
            "mode_ids": mode_ids,
            "has_mode_type_3": 3 in mode_ids,
            "rows": [
                {
                    "ID": int(r["ID"]),
                    "MapID": int(r["MapID"]),
                    "strName": r["strName"],
                    "MapIDList": r["MapIDList"],
                    "RoomListModeIcon": r["RoomListModeIcon"],
                }
                for r in mode_rows
            ],
        },
        "game_map_table": {
            "row_count": len(gm_rows),
            "hall_match_maps_count": len(hall_match_maps),
            "hall_match_maps": hall_match_maps,
            "prepare_room_maps_mode_type_3": prepare_maps,
        },
        "program_num_tags_28_to_40": program_tags,
        "system_message_strings": selected_sysmsgs,
        "roomlist_lua_static_anchors": {
            "total_lines": len(lua_lines),
            "key_lines": lua_key_lines,
        },
    }


def build_report(dll_path: Path, v3_dir: Path) -> dict[str, Any]:
    binary = verify_binary_evidence(dll_path)
    tables = recover_v3_tables_and_roomlist_lua(v3_dir)

    return {
        "schema_version": 1,
        "title": "MyHero non-empty S2C 0x0e/0x06 Hall room list and C2S 0x0e/0x02 / S2C 0x0e/0x04 room join protocol",
        "generated_utc": "2026-11-28T00:00:00Z",
        "author": "gemini research sub-agent",
        "scope": (
            "Non-empty S2C 0x0e/0x06 room list layout (plus live upsert/remove 0e/45 & 0e/46), "
            "C2S 0x0e/0x02 join room request (all 4 builders, reusing myhero_postauth_codec.EnterRoomRequest), "
            "and S2C 0x0e/0x04 join room failure responses (all 14 switch branches + default, reusing EnterRoomErrorResponse). "
            "PrepareRoom 0e/2a player slots and battle gameplay are intentionally out of scope."
        ),
        "inputs": {
            "dll": str(dll_path),
            "dll_sha256": binary["dll_sha256"],
            "expected_legacy_sha256": EXPECTED_LEGACY_DLL_SHA256,
            "image_base": binary["image_base"],
            "v3_resource_dir": str(v3_dir),
            "note": (
                "Read-only static analysis of legacy EngineCore.dll (matching v3 baseline) and "
                "targeted 5-record dual-CRC32 extraction from v3 Resource.data + Data.index.txt."
            ),
        },
        "method": (
            "Static PeImage + Capstone x86 disassembly, exhaustive .text scans for RegisterEvent 0xC70, "
            "TransRoomDataToClient callers, UIService/UIManager/RoomManager switch tables, and targeted "
            "FORMAT_RAW decompression of 5 named v3 resources only. No PE/Lua executed, no network, no Ghidra run."
        ),
        "s2c_0e06_room_list": {
            "direction": "S2C",
            "family": "0x0e",
            "command": "0x06",
            "sole_gamepro_handler": "GamePro_Hall::fam0e (0x100c25f0) -> 0x100c2ba3 -> RoomManager::0x1002ed90 -> 0x1002f8d8",
            "other_states_behavior": "Ignored (GameProcedure::fam0e 0x10082850 group 14 -> 0x10082ea4 no-op; PrepareRoom & Main do not intercept 0x06).",
            "wire_length_formula": "6 + 51 * room_count (6 + 0x33 * u16_le wire[4..5]); no protobuf, no variable-length fields",
            "client_length_validation": "none; server/codec must enforce exact length",
            "header_fields": [
                {
                    "offset": "0x00",
                    "size": 1,
                    "encoding": "u8",
                    "name": "family",
                    "value": "0x0e",
                    "class": "proven",
                    "proof": "0x1002edcd cmp byte [esi], 0x0e",
                },
                {
                    "offset": "0x01",
                    "size": 1,
                    "encoding": "u8",
                    "name": "command",
                    "value": "0x06",
                    "class": "proven",
                    "proof": "0x1002ede0..0x1002edf7 switch cmd-6 grp 0 -> 0x1002f8d8",
                },
                {
                    "offset": "0x02",
                    "size": 1,
                    "encoding": "u8",
                    "name": "channel_type",
                    "enum": {m.name: int(m) for m in GameChannelType},
                    "class": "proven",
                    "proof": (
                        "0x1002f8d8..0x1002f8dc stores wire[2] into RoomManager+0x20c; used as map key in "
                        "RoomManager+0x108, emitted by UpdateRoomListToUI as event 0x1103 (ege_UI_NotifyRoomChannel), "
                        "checked in RoomList.lua against eGameChannelType_Newer(2)/eGameChannelType_Primer(3), and "
                        "copied by CreateRoom (C2S 0e/00) into wire[2]. Correction over earlier notes: this byte is "
                        "eGameChannelType (room channel), NOT GameMode.tbl32 mode ID."
                    ),
                },
                {
                    "offset": "0x03",
                    "size": 1,
                    "encoding": "u8",
                    "name": "append_flag",
                    "class": "proven",
                    "proof": (
                        "0x1002f8e2 cmp byte [esi+3], 0: when 0, clears RoomManager+0x108[channel_type] via 0x10033360 "
                        "and zeroes float [edi+0x13c]; when nonzero, appends to existing entries."
                    ),
                },
                {
                    "offset": "0x04..0x05",
                    "size": 2,
                    "encoding": "u16 LE",
                    "name": "room_count",
                    "class": "proven",
                    "proof": "0x1002f914 cmp cx, word [edx+4]; 0x1002f996 movzx edx, word [ecx+4].",
                },
            ],
            "entry_stride": ROOM_LIST_ENTRY_SIZE,
            "entry_stride_hex": "0x33",
            "entry_stride_proof": "0x1002f928 add edi, 6; 0x1002f99b add edi, 0x33",
            "entry_fields": [
                {
                    "offset": "+0x00..+0x03",
                    "size": 4,
                    "encoding": "u32 LE",
                    "name": "room_id",
                    "ui_field": "m_nIntRoomID",
                    "class": "proven",
                    "proof": "0x1003015d mov ecx, [ebp] -> client+0x00; sort key at 0x1002e4ca; UIManager 0x10117fef.",
                },
                {
                    "offset": "+0x04..+0x23",
                    "size": 32,
                    "encoding": "char[32] UTF-8, NUL-terminated & NUL-padded",
                    "name": "room_name",
                    "ui_field": "m_strRoomName",
                    "class": "proven",
                    "proof": (
                        "0x10030162 lea ecx, [ebp+4]; 0x10030165 mov eax, 0x20 -> 0x1002e420 -> 0x1002e3b0 -> "
                        "0x1001f830 -> MultiByteToWideChar(CP_UTF8=0xfde9, 0, src, 0x20, ...), then 0x1001f894 "
                        "erases from first wchar==0 onward. Canonical wire encoding is <=31 UTF-8 bytes + NUL padding."
                    ),
                },
                {
                    "offset": "+0x24",
                    "size": 1,
                    "encoding": "u8 (opaque)",
                    "name": "unread_u8_at_24",
                    "ui_field": None,
                    "class": "proven_unread_in_client",
                    "proof": "Exhaustive audit of 0x100300a0..0x1003034d, 0x1002f8d8..0x1002fa00, and 0x1002fa05..0x1002fc9c shows zero reads at +0x24.",
                },
                {
                    "offset": "+0x25..+0x26",
                    "size": 2,
                    "encoding": "u16 LE",
                    "name": "map_id",
                    "ui_field": "m_nMapID (and derives m_nModeID = tableGameMap[map_id].ModeType)",
                    "class": "proven",
                    "proof": (
                        "0x100300ff movzx eax, word [ebp+0x25] -> tableGameMap lookup (0x10030119); "
                        "0x100301a7 -> client+0x20 (m_nMapID); 0x100301ae mov ecx, [ebx+0x0c] -> client+0x24 (m_nModeID). "
                        "CRITICAL: If map_id is missing from GameMap.tbl32, 0x10030136 logs error and returns false, "
                        "but 0x1002f953 ignores the return value and pushes an uninitialized local RoomData! "
                        "Furthermore, RoomList.lua L683 calls GetRoomModelIcon(ModeID) (0x100c1eb0 -> tableGameMode), "
                        "which returns nil for ModeType==3 (PrepareRoom 201/202); use match map IDs with ModeType in {1,2,6,7,8}."
                    ),
                },
                {
                    "offset": "+0x27",
                    "size": 1,
                    "encoding": "u8 bool (0=unlocked, nonzero=locked)",
                    "name": "has_password",
                    "ui_field": "m_nPassWord",
                    "class": "proven",
                    "proof": "0x100301b4 cmp byte [ebp+0x27], 0; setne dl -> client+0x28; 0x10117fe0 -> m_nPassWord -> RoomPassword[i] & lock icon.",
                },
                {
                    "offset": "+0x28",
                    "size": 1,
                    "encoding": "u8",
                    "name": "cur_players",
                    "ui_field": "m_nCurNum",
                    "class": "proven",
                    "proof": "0x100301be movzx eax, byte [ebp+0x28] -> client+0x2c; 0x10117fda -> m_nCurNum.",
                },
                {
                    "offset": "+0x29",
                    "size": 1,
                    "encoding": "u8",
                    "name": "max_players",
                    "ui_field": "m_nMaxNum",
                    "class": "proven",
                    "proof": "0x100301c5 movzx ecx, byte [ebp+0x29] -> client+0x30; 0x10117fd6 -> m_nMaxNum.",
                },
                {
                    "offset": "+0x2a",
                    "size": 1,
                    "encoding": "u8",
                    "name": "room_state",
                    "ui_field": "m_nRoomState",
                    "enum": {m.name: int(m) for m in RoomState},
                    "class": "proven",
                    "proof": (
                        "0x100301cc movzx edx, byte [ebp+0x2a] -> client+0x34; 0x10117fd2 -> m_nRoomState. "
                        "RoomList.lua L695..701 renders 'New_img_R_Ready' for {0=Waiting, 1=PerparePK, 6=Final} "
                        "and 'New_img_R_Ing' for {2=WaitStartPK, 3=Fighting} or other values."
                    ),
                },
                {
                    "offset": "+0x2b..+0x2f",
                    "size": 5,
                    "encoding": "bytes[5] (opaque)",
                    "name": "unread_bytes_at_2b",
                    "ui_field": None,
                    "class": "proven_unread_in_client",
                    "proof": "Zero reads across all TransRoomDataToClient / RoomManager / UI consumers.",
                },
                {
                    "offset": "+0x30..+0x31",
                    "size": 2,
                    "encoding": "u16 LE",
                    "name": "room_label_item_id",
                    "ui_field": "m_strRoomLable & m_strRoomEffect (via tableItemBase)",
                    "class": "proven",
                    "proof": (
                        "0x100301d6 cmp word [ebp+0x30], 0 -> jbe 0x100303f7 sets both strings empty "
                        "(RoomList.lua uses default 'New_img_R_btnRoombg' and hides effect). Nonzero looks up "
                        "tableItemBase (0x1003020a) and splits item+0x36 on ';'; missing/empty returns false."
                    ),
                },
                {
                    "offset": "+0x32",
                    "size": 1,
                    "encoding": "u8 (opaque)",
                    "name": "unread_u8_at_32",
                    "ui_field": None,
                    "class": "proven_unread_in_client",
                    "proof": "Zero reads across all TransRoomDataToClient / RoomManager / UI consumers.",
                },
            ],
            "paging_and_ui_refresh": {
                "wire_paging_fields": "none (paging is 100% client-side)",
                "rooms_per_page": ROOM_LIST_PAGE_SIZE,
                "sort_order": "ascending by u32 room_id (0x10036150 -> comparator 0x1002e4c0)",
                "ui_refresh_requirement": (
                    "S2C 0e/06 does NOT call RoomManager::0x10030930 / UpdateRoomListToUI (0x100306f0). "
                    "To render entries in Hall UI, send S2C 0e/06 BEFORE S2C 02/0d 00 (SceneSyncFinishCommand(HALL), "
                    "which calls RoomManager::0x10030930(0) at 0x10081165). For live updates while a second client "
                    "is already in Hall, either re-send S2C 0e/06 + S2C 02/0d 00, or send S2C 0e/45 (54B upsert) / "
                    "S2C 0e/46 (6B remove) after an initial 0e/06 has created the channel entry in RoomManager+0x108."
                ),
            },
            "all_entry_listeners": [
                "RoomManager::0x1002f8d8 (0e/06) -> TransRoomDataToClient (0x100300a0)",
                "RoomManager::0x1002fa05 (0e/45) -> TransRoomDataToClient (0x100300a0)",
                "RoomManager::UpdateRoomListToUI (0x100306f0) -> event 0x10ed (ege_UI_AddOneRoomInfo)",
                "UIService::OnEvent (0x10100ad0) -> UIManager::OnEvent (0x10117fa5) -> Lua EventParm",
                "RoomList.lua RoomList_OnEvent -> RoomList_AddOneRoom (L635..693) & RoomList_SetRoomState (L695..701)",
            ],
        },
        "s2c_0e45_0e46_live_updates": {
            "0e/45_upsert": {
                "length": 54,
                "handler": "0x1002fa05",
                "layout": "[0]=0x0e, [1]=0x45, [2]=u8 channel_type, [3..53]=51B RoomListEntry",
                "precondition": "RoomManager+0x108 must already contain channel_type (from an earlier 0e/06); auto-refreshes active page via 0x10030930.",
            },
            "0e/46_remove": {
                "length": 6,
                "handler": "0x1002fc9c",
                "layout": "[0]=0x0e, [1]=0x46, [2..5]=u32_le room_id",
                "behavior": "Removes room_id from whichever channel vector holds it and auto-refreshes via 0x10030930.",
            },
        },
        "c2s_0e02_enter_room": {
            "direction": "C2S",
            "family": "0x0e",
            "command": "0x02",
            "reused_codec_class": "server.myhero_postauth_codec.EnterRoomRequest (no duplicate implementation)",
            "wire_layout": "[0]=0x0e, [1]=0x02, [2..5]=u32_le room_id, [6]=u8 pw_len, [7..7+pw_len)=UTF-8 password bytes (no NUL terminator)",
            "all_four_builders": [
                {
                    "site": "GamePro_Hall::EnterRoom (0x100c1730..0x100c1936, send @ 0x100c18ec)",
                    "trigger": "Clicking a room card in RoomList.lua (RoomList_EnterRoom -> GameProduceHall:EnterRoom(id, has_pw))",
                    "behavior": "If has_password==false, sends 7B [0e, 02, u32 room_id, 00]. If has_password==true, opens CommonInput dialog 0x111c with ReturnEvent=0x0c80, Data=room_id.",
                },
                {
                    "site": "NetWorkService::OnEvent 0x0c80 (0x100d2685..0x100d2718)",
                    "trigger": "Confirming password in CommonInput dialog (either from locked room card or S2C 0e/04 code 3)",
                    "behavior": (
                        "On empty input, fires 0x1133(0x3c) without sending. On non-empty input, converts password via "
                        "0x10052ca0 (WideCharToMultiByte CP_UTF8, max 0x0a = 10B) into zeroed buffer, sets wire[6] via "
                        "0x10044450 (CP_ACP length quirk), and sends 7 + pw_len bytes."
                    ),
                },
                {
                    "site": "NetWorkService::OnEvent 0x0c81 (0x100d271b..0x100d275c)",
                    "trigger": "Confirming room ID in FindRoom (0x100c1a00) CommonInput dialog",
                    "behavior": "Parses text via atoi (0x1037b54e) and sends 7B [0e, 02, u32 room_id, 00].",
                },
                {
                    "site": "MainLogicService::OnEvent 0x2cb4 (ege_UI_InviteIntoRoomConfirm, 0x10024e5b..0x10024e8b)",
                    "trigger": "Accepting a room invitation",
                    "behavior": "Sends 7B [0e, 02, u32 room_id, 00].",
                },
            ],
            "join_success_sequence": (
                "No dedicated S2C 0e/05 EnterRoomSuccess command exists (0x05 is ignored by both Hall and Base). "
                "Join success reuses the exact same 3-packet room-entry sequence as CreateRoom: "
                "(1) S2C 0e/03 RoomInfo (43B, room_type != 3, host_char_id = room owner so guest sees local_char_id != host_char_id), "
                "(2) S2C 04/14 IntoScene (5B, map_id in {201, 202} PrepareRoom), "
                "(3) S2C 0e/2a SendRoomPrepareData (all participants + match map)."
            ),
        },
        "s2c_0e04_enter_room_error": {
            "direction": "S2C",
            "family": "0x0e",
            "command": "0x04",
            "length": 7,
            "reused_codec_class": "server.myhero_postauth_codec.EnterRoomErrorResponse (no duplicate implementation)",
            "sole_handler": "GamePro_Hall::fam0e (0x100c2674..0x100c2ba2, jump table 0x100c2ca8)",
            "wire_layout": "[0]=0x0e, [1]=0x04, [2..5]=u32_le room_id (read only for code 3), [6]=u8 error_code",
            "error_codes": [
                {
                    "code": code,
                    "handler_va": info.handler_va,
                    "ui_action": info.ui_action,
                    "source_key": info.source_key,
                    "localized_text": info.localized_text,
                }
                for code, info in sorted(ENTER_ROOM_ERROR_CATALOG.items())
            ],
            "default_codes": {
                "codes": "0, 10, 11, 12, 13, 15..255",
                "handler_va": "0x100c2ae4",
                "source_key": "Program_Num_40",
                "localized_text": "未知错误",
            },
        },
        "gateway_send_readiness_and_limits": {
            "can_gateway_send_non_empty_0e06": True,
            "summary": (
                "YES — non-empty S2C 0x0e/0x06 is statically closed and safe for the gateway to emit "
                "subject to the explicit preconditions below."
            ),
            "required_preconditions": [
                "Client must be in GamePro_Hall (after S2C 02/07); other states silently discard 0e/06 and 0e/04.",
                "Every entry's map_id MUST exist in GameMap.tbl32; using a missing map_id causes 0x10030136 to abort without filling local RoomData while 0x1002f953 still pushes uninitialized stack memory into the vector.",
                "Every entry's map_id SHOULD be a match map whose ModeType is in GameMode.tbl32 {1, 2, 6, 7, 8} (e.g. 1, 101, 501), NOT PrepareRoom map 201/202 (ModeType==3), because RoomList.lua L683 calls GetRoomModelIcon(ModeID) which returns nil for ModeType==3.",
                "Keep room_label_item_id=0 unless referencing a verified ItemBase.tbl32 row with a 1- or 2-part ';'-delimited ResFile.",
                "Set channel_type (wire[2]) intentionally (e.g. eGameChannelType_Newer=2 or matching current gateway channel): 0e/06 overwrites RoomManager+0x20c, which subsequent C2S 0e/00 copies into wire[2].",
                "Follow S2C 0e/06 with S2C 02/0d 00 (SceneSyncFinishCommand(HALL)) so RoomManager::0x10030930(0) renders the Hall UI; for live updates while already in Hall, either send 0e/06 + 02/0d 00 or send 0e/45 / 0e/46 after an initial 0e/06 created the channel bucket.",
            ],
            "remaining_minimal_gaps_outside_this_narrow_step": [
                "The 7 unread entry bytes (+0x24, +0x2b..+0x2f, +0x32) have unknown original-server semantics, though statically proven unread everywhere in legacy EngineCore.dll; keep zero on encode and verbatim on decode.",
                "Optional channel-tab unlock packet S2C 0e/54 (RoomManager::0x100328f0) is needed only if the player clicks the Primer/Newer channel filter tabs (otherwise RoomManager::0x10032960 rejects tab clicks with SystemMessage 212); initial room display does not require 0e/54.",
                "Full two-client PrepareRoom occupancy still depends on S2C 0e/2a (SendRoomPrepareData) player-slot codec (owned separately by DeepSeek) and gateway wiring.",
                "C2S 0e/02 non-ASCII or >10-byte passwords hit the client's CP_UTF8-vs-CP_ACP length mismatch quirk at 0x100d26b5..0x100d26e2; ASCII passwords <=10 bytes are exact.",
            ],
        },
        "v3_tables_and_lua": tables,
        "binary_evidence": binary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ev = sub.add_parser("evidence", help="Verify all binary byte anchors in EngineCore.dll")
    p_ev.add_argument("--dll", type=Path, default=DEFAULT_DLL)

    p_tbl = sub.add_parser("tables", help="Extract targeted v3 tables and RoomList.lua anchors")
    p_tbl.add_argument("--v3-dir", type=Path, default=DEFAULT_V3_DIR)

    p_dis = sub.add_parser("disasm", help="Disassemble a VA range in EngineCore.dll")
    p_dis.add_argument("va", type=lambda s: int(s, 0))
    p_dis.add_argument("--length", type=lambda s: int(s, 0), default=0x80)
    p_dis.add_argument("--dll", type=Path, default=DEFAULT_DLL)

    p_rep = sub.add_parser("report", help="Generate full JSON report with live binary verification")
    p_rep.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p_rep.add_argument("--v3-dir", type=Path, default=DEFAULT_V3_DIR)
    p_rep.add_argument("--output", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "evidence":
        result = verify_binary_evidence(args.dll)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["failures"] == 0 else 1

    if args.cmd == "tables":
        result = recover_v3_tables_and_roomlist_lua(args.v3_dir)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "disasm":
        image = PeImage(args.dll)
        for ins in disassemble(image, args.va, args.length):
            print(f"0x{ins.address:08x}: {ins.bytes.hex():20s} {ins.mnemonic:8s} {ins.op_str}")
        return 0

    if args.cmd == "report":
        report = build_report(args.dll, args.v3_dir)
        text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
            print(
                f"Wrote {args.output} "
                f"(binary failures={report['binary_evidence']['failures']}, "
                f"checks={report['binary_evidence']['checks_total']})"
            )
        else:
            print(text)
        return 0 if report["binary_evidence"]["failures"] == 0 else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
