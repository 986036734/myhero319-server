#!/usr/bin/env python3
"""Static, read-only independent verification of the MyHero money protocol
(family ``0x15``: S2C ``15/03`` 14B combined snapshot and ``15/00..02`` 6B
single-currency updates).

Verifies every byte anchor, switch table, vtable slot, event registration,
UTF-16LE format string, and x87 ``fild`` instruction directly against the
legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``), and inspects the static UI resources
(``Backpack.lua`` rid 1643, ``Backpack.layout`` rid 6282, ``CP5_LayoutLoad.xml``
rid 1332, and localization tags rid 2913) read-only in memory.

Never executes PE or Lua code, makes no network calls, performs no injection,
and never opens Ghidra.

Usage:
    python -B tools/recover_myhero_money_protocol.py
    python -B tools/recover_myhero_money_protocol.py --write-report
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_money_codec import (  # noqa: E402
    CMD_SET_BIND,
    CMD_SET_CASH,
    CMD_SET_UNBIND,
    CMD_SNAPSHOT,
    MAX_WIRE_U32,
    MONEY_FAMILY,
    MONEY_SNAPSHOT_LENGTH,
    SAFE_DISPLAY_MAX_INT32,
    SINGLE_MONEY_LENGTH,
    decode_money_snapshot,
    decode_single_money,
    encode_money_snapshot,
    encode_single_money,
)
from tools.recover_myhero_prepare_room import (  # noqa: E402
    DEFAULT_DLL,
    PeImage,
    disassemble,
)

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_money_protocol_20261128.json"
DEFAULT_BACKPACK_LUA = ROOT / "artifacts" / "myhero_minimum_launch_v1" / "payloads" / "01643.lua"
DEFAULT_SINA_ARCHIVE = ROOT / "artifacts" / "myhero_official_sina_extracted" / "app" / "Resource.data"
DEFAULT_SINA_MANIFEST = ROOT / "artifacts" / "reports" / "sina_resource_manifest_fast.json"

# (va, expected_hex_bytes, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- 1. Family 0x15 -> event 0xC77 -> MainLogicService -> GameProcedure::vtable+0x34 ---
    (0x100D2A7B, "0fb607", "NetWorkService reads wire[0] family byte"),
    (0x100D2A7E, "83f818", "NetWorkService checks family <= 0x18"),
    (0x100D2A87, "ff24859c2c0d10", "NetWorkService dispatches via jump table 0x100d2c9c"),
    (0x100D2CF0, "c22b0d10", "NetWorkService table[0x15] == 0x100d2bc2"),
    (0x100D2BD4, "68770c0000", "NetWorkService family 0x15 pushes event 0x0c77"),
    (0x1001FE86, "68770c0000", "MainLogicService registers itself as listener for event 0x0c77"),
    (0x100232EC, "8d8693f3ffff", "MainLogicService::OnEvent switches on event - 0x0c6d"),
    (0x10025A2E, "0a", "MainLogicService byte table[0x0c77 - 0x0c6d = 0x0a] == group 10"),
    (0x10025A04, "e4360210", "MainLogicService jump table[10] == 0x100236e4"),
    (0x100236E7, "8b0d98ab9c10", "MainLogicService 0x0c77 loads active GameProcedure* from 0x109cab98"),
    (0x100236EF, "8b5234", "MainLogicService 0x0c77 invokes active GameProcedure->vtable+0x34"),
    # --- 2. GameProcedure::fam15 handler (0x100835e0) & switch table (0x10083710) ---
    (0x100835E5, "0fb64601", "fam15 handler reads wire[1] command byte (no length check in handler)"),
    (0x100835E9, "83f806", "fam15 handler checks cmd <= 6"),
    (0x100835F2, "ff248510370810", "fam15 handler jumps through 7-entry switch table at 0x10083710"),
    (0x10083710, "3e360810", "switch[0] == 0x1008363e (set unbind, 6B)"),
    (0x10083714, "62360810", "switch[1] == 0x10083662 (set bind, 6B)"),
    (0x10083718, "87360810", "switch[2] == 0x10083687 (set cash, 6B)"),
    (0x1008371C, "ac360810", "switch[3] == 0x100836ac (combined snapshot, 14B)"),
    (0x10083720, "f9350810", "switch[4] == 0x100835f9 (u8 notice -> 0x1003d9e0 type 3)"),
    (0x10083724, "10360810", "switch[5] == 0x10083610 (u8 notice -> 0x1003d9e0 type 1)"),
    (0x10083728, "27360810", "switch[6] == 0x10083627 (u8 notice -> 0x1003d9e0 type 2)"),
    # --- 3. cmd 0/1/2 single-currency 6B branches ---
    (0x1008363E, "8b7602", "cmd 0 reads u32_le unbind at wire+0x02"),
    (0x10083641, "e83a28fcff", "cmd 0 calls money singleton getter 0x10045e80"),
    (0x10083646, "8930", "cmd 0 stores unbind at singleton+0x00 (0x109cc164)"),
    (0x10083655, "6853050000", "cmd 0 fires UI refresh event 0x553 (ege_Money_Refresh_Unbind)"),
    (0x10083662, "8b7602", "cmd 1 reads u32_le bind at wire+0x02"),
    (0x1008366A, "897004", "cmd 1 stores bind at singleton+0x04 (0x109cc168)"),
    (0x1008367A, "6854050000", "cmd 1 fires UI refresh event 0x554 (ege_Money_Refresh_Bind)"),
    (0x10083687, "8b7602", "cmd 2 reads u32_le cash at wire+0x02"),
    (0x1008368F, "897008", "cmd 2 stores cash at singleton+0x08 (0x109cc16c)"),
    (0x1008369F, "6855050000", "cmd 2 fires UI refresh event 0x555 (ege_Money_Refresh_Cash)"),
    # --- 4. cmd 3 combined 14B snapshot branch (0x100836ac) ---
    (0x100836AD, "8b7e02", "cmd 3 reads u32_le unbind at wire+0x02"),
    (0x100836B5, "8938", "cmd 3 stores unbind at singleton+0x00 (0x109cc164)"),
    (0x100836C4, "6853050000", "cmd 3 fires event 0x553 (ege_Money_Refresh_Unbind)"),
    (0x100836CB, "8b7e06", "cmd 3 reads u32_le bind at wire+0x06"),
    (0x100836D3, "897804", "cmd 3 stores bind at singleton+0x04 (0x109cc168)"),
    (0x100836E3, "6854050000", "cmd 3 fires event 0x554 (ege_Money_Refresh_Bind)"),
    (0x100836EA, "8b760a", "cmd 3 reads u32_le cash at wire+0x0a"),
    (0x100836F2, "897008", "cmd 3 stores cash at singleton+0x08 (0x109cc16c)"),
    (0x10083702, "6855050000", "cmd 3 fires event 0x555 (ege_Money_Refresh_Cash)"),
    # --- 5. Money singleton 0x10045e80 / 0x109cc164 ---
    (0x10045E9A, "a364c19c10", "money singleton zero-inits +0x00 unbind at 0x109cc164"),
    (0x10045E9F, "a368c19c10", "money singleton zero-inits +0x04 bind at 0x109cc168"),
    (0x10045EA4, "a36cc19c10", "money singleton zero-inits +0x08 cash at 0x109cc16c"),
    (0x10045EB1, "b864c19c10", "money singleton returns static address 0x109cc164"),
    # --- 6. Event ID & eMoneyType Lua constant registrations ---
    (0x100EF7BE, "685305000068205c8610", "Lua global ege_Money_Refresh_Unbind (0x10865c20) = 0x553"),
    (0x100EF843, "6854050000683c5c8610", "Lua global ege_Money_Refresh_Bind (0x10865c3c) = 0x554"),
    (0x100EF8C8, "685505000068545c8610", "Lua global ege_Money_Refresh_Cash (0x10865c54) = 0x555"),
    (0x100FCAF3, "6a0168a0968610", "Lua global eMoneyType_BlueStone (0x108696a0) = 1"),
    (0x100FCB3B, "6a0268b8968610", "Lua global eMoneyType_Diamond (0x108696b8) = 2"),
    (0x100FCB83, "6a0368cc968610", "Lua global eMoneyType_Star (0x108696cc) = 3"),
    # --- 7. Dual signed-int32 UI formatting / Lua push proof ---
    (0x1011716D, "0533fbffff3d88000000", "UIManager::OnEvent switches on event - 0x4cd (max 0x88 == 0x555)"),
    (0x1011D076, "020202", "UIManager::OnEvent byte table[0x86..0x88] (0x553..0x555) all map to group 2"),
    (0x1011CF54, "54c61110", "UIManager::OnEvent jump table[2] == 0x1011c654"),
    (0x1011C655, "68d0dd8610", "UIManager::OnEvent pushes UTF-16LE format string 0x1086ddd0 (%d)"),
    (0x100AF2D9, "e871c62c00", "wstring format helper calls _vsnwprintf_s at 0x1037b94f"),
    (0x10084DEC, "8b4808", "Lua GetMoney(3=Star) reads cash at singleton+0x08"),
    (0x10084DFA, "8b10", "Lua GetMoney(2=Diamond) reads unbind at singleton+0x00"),
    (0x10084E07, "8b4004", "Lua GetMoney(1=BlueStone) reads bind at singleton+0x04"),
    (0x10084E11, "db442404", "Lua GetMoney pushes balance via SIGNED fild dword ptr [esp+4]"),
    # --- 8. EventManager synchronous dispatch & UIManager lazy layout load ---
    (0x103310D5, "833c17ff", "EventManager::vtable+0x1c returns immediately when event has no listener list (-1)"),
    (0x10331127, "7443", "EventManager::vtable+0x1c returns immediately when listener count == 0 (no queue)"),
    (0x101163FB, "6830ae8610", "UIManager loads CP5_LayoutLoad.xml (0x1086ae30) during UI init"),
    (0x1013BBF4, "68f8478710", "OneLayout::PreLoad runs '%s_PreLoad();' (registers ege_Money_Refresh_*)"),
    (0x1011CE69, "80be8c00000000", "UIManager::OnEvent checks OneLayout loaded flag [esi+0x8c]"),
    (0x1011CE72, "e859ee0100", "UIManager::OnEvent lazily calls OneLayout::Load (0x1013bcd0) if unloaded"),
    (0x1011CEA6, "6834368710", "UIManager::OnEvent invokes '%s_OnEvent( %d )' after setting EventParm"),
    # --- 9. C++ internal spend comparisons (unsigned, contrasting with signed Lua) ---
    (0x1003BA66, "3b056cc19c100f87", "C++ cash spend check compares unsigned (cmp + ja) against 0x109cc16c"),
    (0x1003BAFF, "3b0d64c19c10", "C++ unbind spend check compares unsigned against 0x109cc164"),
)

EXPECTED_ASCII_STRINGS: tuple[tuple[int, str], ...] = (
    (0x10865C20, "ege_Money_Refresh_Unbind"),
    (0x10865C3C, "ege_Money_Refresh_Bind"),
    (0x10865C54, "ege_Money_Refresh_Cash"),
    (0x108696A0, "eMoneyType_BlueStone"),
    (0x108696B8, "eMoneyType_Diamond"),
    (0x108696CC, "eMoneyType_Star"),
    (0x10860134, "GetMoney"),
    (0x1086AE30, "CP5_LayoutLoad.xml"),
    (0x10873634, "%s_OnEvent( %d )"),
    (0x108747F8, "%s_PreLoad();"),
)

EXPECTED_WSTRING_FORMAT_VA = 0x1086DDD0
EXPECTED_WSTRING_FORMAT = "EventParm = { m_nIntValue=%d; };"

EXPECTED_GAMEPRO_VTABLES: tuple[tuple[str, int], ...] = (
    (".?AVGameProcedure@@", 0x108608E4),
    (".?AVGamePro_CharCreate@@", 0x1085DE2C),
    (".?AVGamePro_CharSelect@@", 0x10861DC4),
    (".?AVGamePro_Login@@", 0x108621FC),
    (".?AVGamePro_Hall@@", 0x108624F4),
    (".?AVGamePro_Square@@", 0x108614B4),
    (".?AVGamePro_PrepareRoom@@", 0x10861994),
    (".?AVGamePro_Main@@", 0x10861CCC),
)


def _offset_to_va(pe: PeImage, off: int) -> int | None:
    for _name, va_start, _vsize, raw_ptr, raw_size in pe.sections:
        if raw_ptr <= off < raw_ptr + raw_size:
            return va_start + (off - raw_ptr)
    return None


def _in_section(pe: PeImage, va: int, sec_name: str) -> bool:
    for name, va_start, vsize, _raw_ptr, _raw_size in pe.sections:
        if name == sec_name and va_start <= va < va_start + vsize:
            return True
    return False


def verify_all_gamepro_vtables(pe: PeImage) -> dict[str, Any]:
    """Exhaustively scan .rdata RTTI for every GamePro* / GameProcedure vtable."""
    discovered: list[dict[str, Any]] = []
    idx = 0
    while True:
        pos = pe.data.find(b".?AVGamePro", idx)
        if pos == -1:
            break
        va = _offset_to_va(pe, pos)
        if va is not None:
            td_va = va - 8
            rtti_name = pe.cstring(va).decode("ascii", errors="replace")
            pat_td = struct.pack("<I", td_va)
            i2 = 0
            while True:
                p2 = pe.data.find(pat_td, i2)
                if p2 == -1:
                    break
                col_va = _offset_to_va(pe, p2 - 12)
                if (
                    col_va is not None
                    and _in_section(pe, col_va, ".rdata")
                    and pe.dword(col_va) == 0
                    and pe.dword(col_va + 4) == 0
                ):
                    pat_col = struct.pack("<I", col_va)
                    i3 = 0
                    while True:
                        p3 = pe.data.find(pat_col, i3)
                        if p3 == -1:
                            break
                        vt_va = _offset_to_va(pe, p3 + 4)
                        if vt_va is not None and _in_section(pe, vt_va, ".rdata"):
                            slot34 = pe.dword(vt_va + 0x34)
                            discovered.append(
                                {
                                    "rtti_name": rtti_name,
                                    "vtable_va": f"0x{vt_va:08x}",
                                    "slot_0x34_va": f"0x{vt_va + 0x34:08x}",
                                    "handler_va": f"0x{slot34:08x}",
                                    "matches_base_handler_0x100835e0": slot34 == 0x100835E0,
                                }
                            )
                        i3 = p3 + 1
                i2 = p2 + 1
        idx = pos + 1

    expected_set = {(name, f"0x{vt:08x}") for name, vt in EXPECTED_GAMEPRO_VTABLES}
    actual_set = {(item["rtti_name"], item["vtable_va"]) for item in discovered}
    all_match_base = bool(discovered) and all(
        item["matches_base_handler_0x100835e0"] for item in discovered
    )
    return {
        "count": len(discovered),
        "all_share_0x100835e0": all_match_base,
        "matches_expected_class_set": actual_set == expected_set,
        "overrides_found": [
            item for item in discovered if not item["matches_base_handler_0x100835e0"]
        ],
        "vtables": sorted(discovered, key=lambda x: x["vtable_va"]),
    }


def _decompress_sina_record(archive_path: Path, rec: dict[str, Any]) -> bytes:
    with archive_path.open("rb") as f:
        f.seek(rec["c5_payload_offset"])
        raw = f.read(rec["disk_payload_size"])
    if rec["c4_logical_stored_size"] >= rec["c3_uncompressed_size"]:
        return raw
    hdr = raw[:5] + struct.pack("<Q", rec["c3_uncompressed_size"])
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    return dec.decompress(hdr + raw[5:])


def verify_ui_resources() -> dict[str, Any]:
    """Read-only static check of Backpack.lua, Backpack.layout, CP5_LayoutLoad.xml, and tooltips."""
    result: dict[str, Any] = {
        "backpack_lua_checked": False,
        "backpack_layout_checked": False,
        "cp5_layout_load_checked": False,
        "tooltips_checked": False,
    }

    if DEFAULT_BACKPACK_LUA.is_file():
        lua_text = DEFAULT_BACKPACK_LUA.read_text(encoding="utf-8", errors="replace")
        has_reg_unbind = "RegisterEventProc( ege_Money_Refresh_Unbind )" in lua_text
        has_reg_bind = "RegisterEventProc( ege_Money_Refresh_Bind )" in lua_text
        has_reg_cash = "RegisterEventProc( ege_Money_Refresh_Cash )" in lua_text
        has_set_unbind = "UnbindMoney:SetText(tostring(EventParm.m_nIntValue))" in lua_text
        has_set_bind = "BindMoney:SetText(tostring(EventParm.m_nIntValue))" in lua_text
        has_set_cash = "Cash:SetText(tostring(EventParm.m_nIntValue))" in lua_text
        calls_get_money = "GetMoney(" in lua_text
        result["backpack_lua_checked"] = True
        result["backpack_lua"] = {
            "path": str(DEFAULT_BACKPACK_LUA.relative_to(ROOT)).replace("\\", "/"),
            "rid": 1643,
            "registers_all_three_money_events": has_reg_unbind and has_reg_bind and has_reg_cash,
            "handlers_set_textbox_from_EventParm_m_nIntValue": (
                has_set_unbind and has_set_bind and has_set_cash
            ),
            "calls_GetMoney_on_load_or_open": calls_get_money,
            "note": (
                "Backpack.lua never calls GetMoney() in Backpack_OnLoad() or "
                "ege_UI_OpenBackpackWindow; it relies exclusively on ege_Money_Refresh_* events."
            ),
        }

    if DEFAULT_SINA_ARCHIVE.is_file() and DEFAULT_SINA_MANIFEST.is_file():
        manifest = json.loads(DEFAULT_SINA_MANIFEST.read_text(encoding="utf-8"))
        records = manifest["records"]

        layout_text = _decompress_sina_record(DEFAULT_SINA_ARCHIVE, records[6282]).decode(
            "utf-8", errors="replace"
        )
        result["backpack_layout_checked"] = True
        result["backpack_layout"] = {
            "archive": str(DEFAULT_SINA_ARCHIVE.relative_to(ROOT)).replace("\\", "/"),
            "rid": 6282,
            "widgets": [
                {
                    "slot": "left",
                    "widget_name": "Cash",
                    "currency": "cash",
                    "icon_skin": "New_img_youxibi",
                    "tooltip_tag": "tips_Bk01",
                    "textbox_position": "7 1 73 20",
                    "placeholder_caption": "1 0,001",
                    "placeholder_present": 'value="1 0,001"' in layout_text,
                    "widget_present": 'name="Cash"' in layout_text,
                },
                {
                    "slot": "middle",
                    "widget_name": "BindMoney",
                    "currency": "bind",
                    "icon_skin": "New_img_bangdingbi",
                    "tooltip_tag": "tips_Bk02",
                    "textbox_position": "7 1 73 20",
                    "placeholder_caption": "111,546",
                    "placeholder_present": 'value="111,546"' in layout_text,
                    "widget_present": 'name="BindMoney"' in layout_text,
                },
                {
                    "slot": "right",
                    "widget_name": "UnbindMoney",
                    "currency": "unbind",
                    "icon_skin": "New_img_youxidaibi",
                    "tooltip_tag": "tips_Bk03",
                    "textbox_position": "6 1 73 20",
                    "placeholder_caption": "120, 002",
                    "placeholder_present": 'value="120, 002"' in layout_text,
                    "widget_present": 'name="UnbindMoney"' in layout_text,
                },
            ],
            "all_placeholders_confirmed_static_xml_captions": (
                'value="1 0,001"' in layout_text
                and 'value="111,546"' in layout_text
                and 'value="120, 002"' in layout_text
            ),
        }

        cp5_text = _decompress_sina_record(DEFAULT_SINA_ARCHIVE, records[1332]).decode(
            "utf-8", errors="replace"
        )
        result["cp5_layout_load_checked"] = True
        result["cp5_layout_load"] = {
            "rid": 1332,
            "contains_backpack_entry": '<Layout Name="Backpack"' in cp5_text,
        }

        tips_text = _decompress_sina_record(DEFAULT_SINA_ARCHIVE, records[2913]).decode(
            "utf-8", errors="replace"
        )
        tips_map: dict[str, str] = {}
        for ln in tips_text.splitlines():
            for tag in ("tips_Bk01", "tips_Bk02", "tips_Bk03"):
                if f'name="{tag}"' in ln:
                    tips_map[tag] = ln.strip()
        result["tooltips_checked"] = len(tips_map) == 3
        result["tooltips"] = {
            "rid": 2913,
            "entries": tips_map,
        }

    return result


def verify_codec_against_dll(pe: PeImage) -> dict[str, Any]:
    """Cross-check codec wire layout directly against DLL instruction operands."""
    # Disassemble the three wire loads in cmd 3 (0x100836ad, 0x100836cb, 0x100836ea)
    ins_unbind = disassemble(pe, 0x100836AD, 3)[0]
    ins_bind = disassemble(pe, 0x100836CB, 3)[0]
    ins_cash = disassemble(pe, 0x100836EA, 3)[0]

    # Distinct sentinel values to catch any cash/unbind swap
    sample_cash = 0x11223344
    sample_bind = 0x55667788
    sample_unbind = 0x99AABBCC
    frame = encode_money_snapshot(
        cash=sample_cash, bind=sample_bind, unbind=sample_unbind
    )
    decoded = decode_money_snapshot(frame)

    # Confirm byte positions match the DLL's [esi+0x02], [esi+0x06], [esi+0x0a]
    wire_at_02 = struct.unpack_from("<I", frame, 0x02)[0]
    wire_at_06 = struct.unpack_from("<I", frame, 0x06)[0]
    wire_at_0a = struct.unpack_from("<I", frame, 0x0A)[0]

    single_checks = {}
    for currency, expected_cmd, val in (
        ("unbind", CMD_SET_UNBIND, 0x01020304),
        ("bind", CMD_SET_BIND, 0x05060708),
        ("cash", CMD_SET_CASH, 0x090A0B0C),
    ):
        raw6 = encode_single_money(currency, val)
        parsed6 = decode_single_money(raw6)
        single_checks[currency] = {
            "cmd": expected_cmd,
            "hex": raw6.hex(),
            "length_ok": len(raw6) == SINGLE_MONEY_LENGTH,
            "roundtrip_ok": (
                parsed6.currency == currency
                and parsed6.command == expected_cmd
                and parsed6.amount == val
            ),
        }

    ok = (
        len(frame) == MONEY_SNAPSHOT_LENGTH
        and frame[0] == MONEY_FAMILY
        and frame[1] == CMD_SNAPSHOT
        and ins_unbind.bytes.hex() == "8b7e02"
        and ins_bind.bytes.hex() == "8b7e06"
        and ins_cash.bytes.hex() == "8b760a"
        and wire_at_02 == sample_unbind
        and wire_at_06 == sample_bind
        and wire_at_0a == sample_cash
        and decoded.cash == sample_cash
        and decoded.bind == sample_bind
        and decoded.unbind == sample_unbind
        and all(v["length_ok"] and v["roundtrip_ok"] for v in single_checks.values())
    )
    return {
        "ok": ok,
        "snapshot_sentinel_hex": frame.hex(),
        "dll_cmd3_loads": {
            "unbind_at_0x02": f"0x100836ad: {ins_unbind.mnemonic} {ins_unbind.op_str}",
            "bind_at_0x06": f"0x100836cb: {ins_bind.mnemonic} {ins_bind.op_str}",
            "cash_at_0x0a": f"0x100836ea: {ins_cash.mnemonic} {ins_cash.op_str}",
        },
        "wire_order_verified": ["unbind@+2", "bind@+6", "cash@+10"],
        "single_currency_6b_checks": single_checks,
    }


def build_report(dll_path: Path = DEFAULT_DLL) -> dict[str, Any]:
    raw_bytes = dll_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    pe = PeImage(dll_path)

    anchor_results: list[dict[str, Any]] = []
    anchor_failures: list[dict[str, Any]] = []
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read(va, len(expected))
        matched = actual == expected
        entry = {
            "va": f"0x{va:08x}",
            "expected_hex": expected_hex,
            "actual_hex": actual.hex(),
            "ok": matched,
            "claim": claim,
        }
        anchor_results.append(entry)
        if not matched:
            anchor_failures.append(entry)

    string_results: list[dict[str, Any]] = []
    string_failures: list[dict[str, Any]] = []
    for va, expected_str in EXPECTED_ASCII_STRINGS:
        actual_str = pe.cstring(va).decode("ascii", errors="replace")
        matched = actual_str == expected_str
        entry = {
            "va": f"0x{va:08x}",
            "expected": expected_str,
            "actual": actual_str,
            "ok": matched,
        }
        string_results.append(entry)
        if not matched:
            string_failures.append(entry)

    actual_wfmt = pe.wstring(EXPECTED_WSTRING_FORMAT_VA)
    wfmt_ok = actual_wfmt == EXPECTED_WSTRING_FORMAT

    gamepro_audit = verify_all_gamepro_vtables(pe)
    codec_audit = verify_codec_against_dll(pe)
    ui_audit = verify_ui_resources()

    all_ok = (
        actual_sha256 == EXPECTED_DLL_SHA256
        and pe.image_base == EXPECTED_IMAGE_BASE
        and not anchor_failures
        and not string_failures
        and wfmt_ok
        and gamepro_audit["all_share_0x100835e0"]
        and gamepro_audit["matches_expected_class_set"]
        and codec_audit["ok"]
    )

    return {
        "schema": "myhero.money_protocol.static_audit.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verification_mode": "static_read_only_no_pe_exec_no_lua_exec_no_network_no_ghidra",
        "visual_verification_performed": False,
        "all_checks_passed": all_ok,
        "binary": {
            "path": str(dll_path.relative_to(ROOT)).replace("\\", "/")
            if dll_path.is_relative_to(ROOT)
            else str(dll_path),
            "sha256": actual_sha256,
            "expected_sha256": EXPECTED_DLL_SHA256,
            "sha256_ok": actual_sha256 == EXPECTED_DLL_SHA256,
            "image_base": f"0x{pe.image_base:08x}",
        },
        "protocol_summary": {
            "family": "0x15",
            "internal_dispatch_event": "0x0c77",
            "gamepro_vtable_offset": "+0x34",
            "handler_va": "0x100835e0",
            "switch_table_va": "0x10083710",
            "client_performs_length_validation": False,
            "singleton_getter_va": "0x10045e80",
            "singleton_storage_va": "0x109cc164",
            "singleton_fields": {
                "+0x00 (0x109cc164)": "unbind (eMoneyType_Diamond=2, event 0x553 / dec 1363)",
                "+0x04 (0x109cc168)": "bind (eMoneyType_BlueStone=1, event 0x554 / dec 1364)",
                "+0x08 (0x109cc16c)": "cash (eMoneyType_Star=3, event 0x555 / dec 1365)",
            },
            "commands": {
                "0x00": {
                    "va": "0x1008363e",
                    "length_bytes": 6,
                    "wire_layout": "15 00 <u32_le unbind>@2",
                    "event_hex": "0x553",
                    "event_dec": 1363,
                    "event_name": "ege_Money_Refresh_Unbind",
                    "closed_in_codec": True,
                },
                "0x01": {
                    "va": "0x10083662",
                    "length_bytes": 6,
                    "wire_layout": "15 01 <u32_le bind>@2",
                    "event_hex": "0x554",
                    "event_dec": 1364,
                    "event_name": "ege_Money_Refresh_Bind",
                    "closed_in_codec": True,
                },
                "0x02": {
                    "va": "0x10083687",
                    "length_bytes": 6,
                    "wire_layout": "15 02 <u32_le cash>@2",
                    "event_hex": "0x555",
                    "event_dec": 1365,
                    "event_name": "ege_Money_Refresh_Cash",
                    "closed_in_codec": True,
                },
                "0x03": {
                    "va": "0x100836ac",
                    "length_bytes": 14,
                    "wire_layout": "15 03 <u32_le unbind>@2 <u32_le bind>@6 <u32_le cash>@10",
                    "events_fired_in_order": [
                        "0x553 (ege_Money_Refresh_Unbind)",
                        "0x554 (ege_Money_Refresh_Bind)",
                        "0x555 (ege_Money_Refresh_Cash)",
                    ],
                    "closed_in_codec": True,
                    "wire_order_note": (
                        "Wire order (unbind, bind, cash) is the reverse of "
                        "WalletBalance(char_id, cash, bind, unbind) and Backpack.layout "
                        "left-to-right visual slots (Cash, BindMoney, UnbindMoney)."
                    ),
                },
                "0x04..0x06": {
                    "vas": ["0x100835f9", "0x10083610", "0x10083627"],
                    "observed_behavior": (
                        "Read u8 at wire[2] and call 0x1003d9e0(wire[2], money_type) "
                        "with money_type 3/1/2 respectively to trigger notice events "
                        "0x2cfb/0x2d2c. Intentionally not modeled in balance codec."
                    ),
                    "closed_in_codec": False,
                },
            },
        },
        "gamepro_vtable_audit": gamepro_audit,
        "signed_display_risk": {
            "wire_width": "u32 (0..4294967295 / 0xFFFFFFFF)",
            "codec_enforces_u32_faithfully": True,
            "ui_safe_for_full_u32": False,
            "negative_display_threshold": 0x80000000,
            "recommended_server_max_balance": SAFE_DISPLAY_MAX_INT32,
            "recommended_server_max_balance_hex": f"0x{SAFE_DISPLAY_MAX_INT32:08x}",
            "proof_pathway_1_event_format": {
                "format_va": f"0x{EXPECTED_WSTRING_FORMAT_VA:08x}",
                "format_wstring": actual_wfmt,
                "matches_expected": wfmt_ok,
                "dispatcher_va": "0x1011716d -> 0x1011c654",
                "formatter_chain": "0x100af210 -> 0x100af290 -> 0x1037b94f (_vsnwprintf_s)",
                "effect": (
                    "%d formats the 32-bit balance as a signed int32; values >= 0x80000000 "
                    "(2,147,483,648) produce negative Lua numbers (-2147483648..-1) in "
                    "EventParm.m_nIntValue, displaying '-' in Backpack/MagicBox and breaking "
                    "Lua >= affordability checks (NamePlates, Armoury, MagicBox)."
                ),
            },
            "proof_pathway_2_lua_getmoney": {
                "function_va": "0x10084d80",
                "conversion_instruction_va": "0x10084e11",
                "instruction": "db 44 24 04 (fild dword ptr [esp + 4])",
                "effect": (
                    "GetMoney(eMoneyType) converts the 32-bit singleton dword via signed x87 "
                    "fild into a Lua double, so Shop/ShopCart/QuickBuy/SendPresent/ShortcutBuy "
                    "also observe negative values for balances >= 0x80000000."
                ),
            },
            "cpp_internal_contrast": (
                "C++ shop spend checks (0x1003ba66 cmp+ja, 0x1003baff cmp+ja, 0x10062c4e cmp+sbb) "
                "use unsigned comparisons, disagreeing with Lua UI when bit 31 is set."
            ),
            "static_layout_width_caveat": (
                "Backpack.layout (rid 6282) sizes Cash/BindMoney/UnbindMoney TextBoxes at "
                "73x20 px (SontTi2 bold, 7-char placeholder '111,546'). Even below INT32_MAX, "
                "10-digit values may visually clip; visual rendering was NOT verified in this "
                "static audit."
            ),
        },
        "ui_timing_and_resend_guidance": {
            "event_manager_buffers_unregistered_events": False,
            "event_manager_va": "0x10331090 (returns immediately at 0x103310d5 / 0x10331127 if no listeners)",
            "preload_source": "UIManager::Init (0x101153d0 -> 0x101163b0) parses CP5_LayoutLoad.xml (rid 1332) and invokes '%s_PreLoad();' (0x1013bbf4)",
            "lazy_layout_load_on_event": (
                "Once PreLoad has registered ege_Money_Refresh_*, UIManager::OnEvent checks "
                "OneLayout loaded flag [esi+0x8c] (0x1011ce69) and lazily calls OneLayout::Load "
                "(0x1013bcd0) before invoking Backpack_OnEvent(0x553/0x554/0x555), even when "
                "Backpack is hidden (no IsVisible guard in Backpack.lua lines 391-396)."
            ),
            "backpack_pulls_singleton_on_open": False,
            "other_event_only_lua_consumers": [
                "rid 1643 (Backpack.lua): updates Cash/BindMoney/UnbindMoney TextBoxes only on ege_Money_Refresh_*",
                "rid 521 (NamePlates): caches m_UnbindMoney/m_BindMoney/m_CashMoney only on ege_Money_Refresh_*",
                "rid 3272 (MagicBox): updates TotalCash / my_xingxing only on ege_Money_Refresh_Cash",
                "rid 5047 (Armoury): caches Money_Unbind/Money_BindMoney/Money_Cash only on ege_Money_Refresh_*",
                "rid 4293 (VIP): listens to ege_Money_Refresh_Unbind",
            ],
            "getmoney_polling_lua_consumers": [
                "rid 3716 (Shop), rid 1638 (ShopCart), rid 2085 (QuickBuy), rid 4024 (SendPresent), rid 4040 (ShortcutBuy)",
            ],
            "recommended_server_send_policy": (
                "1) Do NOT rely on a single 15 03 sent before UIManager PreLoad / character entry, "
                "because EventManager drops events with zero listeners and Backpack.lua never calls "
                "GetMoney() on open (leaving '1 0,001' / '111,546' / '120, 002' placeholders). "
                "2) Send 15 03 after post-auth character/UI initialization (e.g. entering Hall/Square) "
                "and safely resend the idempotent 14B 15 03 on major scene/lobby transitions "
                "(Hall/Square/PrepareRoom) and after every authoritative WalletStore mutation. "
                "3) All 8 GamePro_* states process 15 03 via 0x100835e0."
            ),
        },
        "codec_cross_check": codec_audit,
        "ui_resource_checks": ui_audit,
        "anchor_summary": {
            "total": len(anchor_results),
            "passed": len(anchor_results) - len(anchor_failures),
            "failed": len(anchor_failures),
        },
        "string_summary": {
            "total": len(string_results),
            "passed": len(string_results) - len(string_failures),
            "failed": len(string_failures),
        },
        "anchors": anchor_results,
        "strings": string_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static read-only verifier for MyHero family 0x15 money protocol."
    )
    parser.add_argument(
        "--dll",
        type=Path,
        default=DEFAULT_DLL,
        help="Path to legacy EngineCore.dll",
    )
    parser.add_argument(
        "--write-report",
        action="store_true",
        help=f"Write JSON report to {DEFAULT_REPORT}",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=DEFAULT_REPORT,
        help="Custom output path for JSON report (used with --write-report)",
    )
    args = parser.parse_args(argv)

    report = build_report(args.dll)
    if args.write_report:
        args.report_path.parent.mkdir(parents=True, exist_ok=True)
        args.report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote report: {args.report_path}")

    print(
        f"DLL SHA256 ok={report['binary']['sha256_ok']} "
        f"anchors={report['anchor_summary']['passed']}/{report['anchor_summary']['total']} "
        f"strings={report['string_summary']['passed']}/{report['string_summary']['total']} "
        f"gamepro_vtables={report['gamepro_vtable_audit']['count']} "
        f"all_share_0x100835e0={report['gamepro_vtable_audit']['all_share_0x100835e0']} "
        f"codec_ok={report['codec_cross_check']['ok']} "
        f"all_passed={report['all_checks_passed']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
