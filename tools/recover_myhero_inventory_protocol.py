"""Statically verify the MyHero S2C inventory/backpack protocol and emit a report.

Reads ``artifacts/myhero_client_extracted/app/EngineCore.dll`` (SHA256 checked,
never executed) and the v3 resource archive (``ItemBase.tbl32``,
``ShopItem.tbl32``, ``Backpack.lua``, ``Backpack.layout``, ``MainOption.lua``),
re-verifying every byte anchor from family ``0x06`` S2C dispatch through
``ItemData`` deserialization, ``PackageManager``, Lua event registration, and
the ``ItemCell`` / ``GetItemDisplayInfo`` UI consumer.

Usage::

    python tools/recover_myhero_inventory_protocol.py
    python tools/recover_myhero_inventory_protocol.py --report path/to/out.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_inventory_codec import (  # noqa: E402
    CMD_ADD_ONE_ITEM,
    CMD_ALL_ITEMS_SNAPSHOT,
    CMD_PACKAGE_CAPACITY,
    CMD_PACKAGE_SIZES,
    DEFAULT_MAIN_BAG_CAPACITY,
    INVENTORY_FAMILY,
    MAIN_BAG_GRID_SLOTS,
    ItemAttribute,
    PackageID,
    WireItem,
    build_login_snapshot_frames,
    build_purchase_grant_frames,
    decode_add_item,
    decode_all_items_snapshot,
    decode_package_capacity,
    decode_package_sizes,
    encode_add_item,
    encode_all_items_snapshot,
    encode_package_capacity,
    encode_package_sizes,
)
from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage, disassemble  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts/myhero_client_extracted/app/EngineCore.dll"
DEFAULT_ARCHIVE = REPO_ROOT / "artifacts/myhero_experimental_repack_6426_v3"
DEFAULT_REPORT = REPO_ROOT / "artifacts/reports/gemini_inventory_protocol_20261128.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

# Family 0x06 switch anchors (shared with shop report)
FAMILY06_HANDLER = 0x10082FC0
FAMILY06_INDEX_TABLE = 0x100835A4
FAMILY06_JUMP_TABLE = 0x10083548
FAMILY06_DEFAULT = 0x1008352E

# Key S2C handler VAs
CASE_01_ADD_ONE = 0x10083082
CASE_02_ALL_ITEMS = 0x10083105
CASE_1F_PACKAGE_SIZES = 0x10083030
CASE_23_PACKAGE_CAPACITY = 0x10083040
CASE_1D_OVERDUE_UPDATE = 0x100833CB

# Core PackageManager & ItemData functions
FN_PKG_SINGLETON = 0x100380F0
FN_PKG_CTOR = 0x10037F30
FN_PKG_INSERT = 0x100383B0
FN_PKG_FIND_BY_ID = 0x10038C50
FN_PKG_FIND_BY_COORD = 0x10038D30
FN_PKG_ADD_FROM_WIRE = 0x10039600
FN_PKG_CREATE_CLEAR = 0x10039FF0
FN_PKG_GET_DISPLAY_INFO = 0x1003A300
FN_PKG_RAISE_UPDATE = 0x1003B5E0
FN_PKG_INIT_SIZES = 0x1003B720
FN_PKG_HAS_OVERDUE = 0x1003C060
FN_ITEM_WIRE_DESERIALIZE = 0x1005E6C0
FN_ITEM_ATTR_CTOR = 0x1033B890
FN_ITEM_ATTR_SHARED_CTOR = 0x1033B990
FN_ITEM_ATTR_MERGE = 0x1033BC20
FN_ALL_ITEM_DATA_CTOR = 0x10349AF0
FN_PB_PARSE_FROM_ARRAY = 0x1067F700
FN_ITEM_CELL_CTOR = 0x10133840
FN_WIDGET_CREATE_ONE = 0x1014E2D0
FN_WIDGET_UPDATE_ONE = 0x1014EAC0
FN_LOGIN_RESET_PKG = 0x100C06A0

# VTables / jump tables
VT_ITEM_ATTRIBUTE = 0x107D3D94
VT_ALL_ITEM_DATA = 0x107D6364
JT_PKG_TOTAL_SLOTS = 0x1003A2DC
JT_PKG_DEFAULT_CAPS = 0x1003B860
GAMEPRO_LOGIN_VT_44 = 0x108621FC + 0x44

# ePackageID_* registration anchors (push imm8 value / push ebx for 0, then push str_va)
PACKAGE_ID_ANCHORS: tuple[tuple[int, int, str, int], ...] = (
    (0x100FCBCC, 0, "ePackageID_None", 0x108696DC),
    (0x100FCC14, 1, "ePackageID_Main", 0x108696EC),
    (0x100FCC5C, 2, "ePackageID_Time", 0x108696FC),
    (0x100FCCAF, 3, "ePackageID_Equip", 0x1086970C),
    (0x100FCCEC, 4, "ePackageID_Vip", 0x10869720),
    (0x100FCD34, 5, "ePackageID_Temp", 0x10869730),
    (0x100FCD7C, 6, "ePackageID_Main_2", 0x10869740),
    (0x100FCDC4, 7, "ePackageID_Max", 0x10869754),
)

# Verified package event registration anchors: (push_ev_va, event_id, expected_name, name_va)
EVENT_REG_ANCHORS: tuple[tuple[int, int, str, int], ...] = (
    (0x100EF311, 0x0528, "ege_Package_Clear", 0x10865B3C),
    (0x100EF396, 0x0529, "ege_Package_Create", 0x10865B50),
    (0x100EF41B, 0x052A, "ege_Package_AddOneItem", 0x10865B64),
    (0x100EF4A0, 0x052B, "ege_Package_UpdateOneItem", 0x10865B7C),
    (0x100EF5AA, 0x052C, "ege_Package_AddNewItem", 0x10865BB0),
    (0x100EF525, 0x0530, "ege_Package_DelOneItem", 0x10865B98),
    (0x100F7BE8, 0x0551, "ege_Package_UpdatePackageSize", 0x10867D88),
)


@dataclass(frozen=True, slots=True)
class _SampleStorageItem:
    instance_id: int
    char_id: int
    bag_id: int
    slot: int
    item_id: int
    quantity: int
    bound: bool
    expires_at: int


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hex(value: int) -> str:
    return f"0x{value:08x}"


def _rtti_name(pe: PeImage, vtable_va: int) -> str:
    col = pe.dword(vtable_va - 4)
    td = pe.dword(col + 12)
    return pe.cstring(td + 8).decode("ascii", "replace")


def verify_family06_cases(pe: PeImage) -> dict[str, Any]:
    index = pe.read(FAMILY06_INDEX_TABLE, 0x32)
    resolved: dict[int, int] = {}
    for cmd in (CMD_ADD_ONE_ITEM, CMD_ALL_ITEMS_SNAPSHOT, CMD_PACKAGE_SIZES, CMD_PACKAGE_CAPACITY, 0x1D):
        slot = index[cmd - 1]
        resolved[cmd] = pe.dword(FAMILY06_JUMP_TABLE + slot * 4)

    # Verify byte patterns for key wire reads
    # 0x10083045: movzx edi, byte ptr [ebx+3] (0f b6 7b 03); movzx ebx, byte ptr [ebx+2] (0f b6 5b 02)
    cmd23_reads = pe.read(0x10083045, 8)
    # 0x10083119: movzx ecx, word ptr [ebx+2] (0f b7 4b 02); push ecx (51); add ebx, 4 (83 c3 04)
    cmd02_reads = pe.read(0x10083119, 8)
    # 0x10083082: add ebx, 2 (83 c3 02)
    cmd01_reads = pe.read(0x10083082, 3)
    # 0x1003b7b0: movzx edx, byte ptr [ebx+2] (0f b6 53 02)
    cmd1f_read2 = pe.read(0x1003B7B0, 4)
    # 0x1003b7d4: movzx edx, byte ptr [ebx+9] (0f b6 53 09)
    cmd1f_read9 = pe.read(0x1003B7D4, 4)
    # 0x1003b7f5: movzx edx, byte ptr [ebx+8] (0f b6 53 08)
    cmd1f_read8 = pe.read(0x1003B7F5, 4)
    # 0x1003b81b: movzx ebx, byte ptr [ebx+3] (0f b6 5b 03)
    cmd1f_read3 = pe.read(0x1003B81B, 4)

    return {
        "handler": _hex(FAMILY06_HANDLER),
        "cases": {f"0x{cmd:02x}": _hex(va) for cmd, va in sorted(resolved.items())},
        "case_0x01_ok": resolved[CMD_ADD_ONE_ITEM] == CASE_01_ADD_ONE and cmd01_reads == b"\x83\xc3\x02",
        "case_0x02_ok": resolved[CMD_ALL_ITEMS_SNAPSHOT] == CASE_02_ALL_ITEMS and cmd02_reads == b"\x0f\xb7\x4b\x02\x51\x83\xc3\x04",
        "case_0x1f_ok": (
            resolved[CMD_PACKAGE_SIZES] == CASE_1F_PACKAGE_SIZES
            and cmd1f_read2 == b"\x0f\xb6\x53\x02"
            and cmd1f_read3 == b"\x0f\xb6\x5b\x03"
            and cmd1f_read8 == b"\x0f\xb6\x53\x08"
            and cmd1f_read9 == b"\x0f\xb6\x53\x09"
        ),
        "case_0x23_ok": resolved[CMD_PACKAGE_CAPACITY] == CASE_23_PACKAGE_CAPACITY and cmd23_reads == b"\x0f\xb6\x7b\x03\x0f\xb6\x5b\x02",
        "case_0x1d_ok": resolved[0x1D] == CASE_1D_OVERDUE_UPDATE,
    }


def verify_item_deserializer(pe: PeImage) -> dict[str, Any]:
    """Verify 0x1005e6c0 binary ItemData layout, ItemBase lookup, and protobuf RTTI."""
    # +0x00 dword, +0x04 dword (u16 item_base_id + u8 bag_type + u8 slot), +0x08 u16 attr_len, +0x0a attr_bytes
    # 0x1005e6c6: 8b 06 (mov eax, [esi])
    # 0x1005e6cd: 8b 4e 04 (mov ecx, [esi+4])
    # 0x1005e6d3: 0f b7 56 08 (movzx edx, word ptr [esi+8])
    # 0x1005e6d8: 8d 46 0a (lea eax, [esi+0xa])
    b_off0 = pe.read(0x1005E6C6, 2)
    b_off4 = pe.read(0x1005E6CD, 3)
    b_off8 = pe.read(0x1005E6D3, 4)
    b_offa = pe.read(0x1005E6D8, 3)
    table_name = pe.cstring(0x1085D4D8).decode("ascii", "replace")
    # 0x1005e762: b9 10 00 00 00 f3 a5 66 a5 -> copy 16*4 + 2 = 66 bytes (ItemBase.tbl32 row_size)
    row_copy_bytes = pe.read(0x1005E762, 9)

    rtti_item_attr = _rtti_name(pe, VT_ITEM_ATTRIBUTE)
    rtti_all_item = _rtti_name(pe, VT_ALL_ITEM_DATA)

    # Verify overdueTimeInSec epoch seconds comparison at 0x1008340a: push 0x3e8 (68 e8 03 00 00)
    epoch_div_1000 = pe.read(0x1008340A, 5) == b"\x68\xe8\x03\x00\x00"

    return {
        "fn_va": _hex(FN_ITEM_WIRE_DESERIALIZE),
        "reads_u32_instance_id_at_0x00": b_off0 == b"\x8b\x06",
        "reads_4b_baseid_bag_slot_at_0x04": b_off4 == b"\x8b\x4e\x04",
        "reads_u16_attr_len_at_0x08": b_off8 == b"\x0f\xb7\x56\x08",
        "reads_attr_bytes_at_0x0a": b_offa == b"\x8d\x46\x0a",
        "table_lookup_name": table_name,
        "table_lookup_is_tableItemBase": table_name == "tableItemBase",
        "itembase_row_copy_is_66_bytes": row_copy_bytes == b"\xb9\x10\x00\x00\x00\xf3\xa5\x66\xa5",
        "item_attribute_rtti": rtti_item_attr,
        "item_attribute_rtti_ok": rtti_item_attr == ".?AVItemAttribute@item@command@@",
        "all_item_data_rtti": rtti_all_item,
        "all_item_data_rtti_ok": rtti_all_item == ".?AVAllItemData@userdata@command@@",
        "overdue_time_compared_to_epoch_sec_ok": epoch_div_1000,
    }


def verify_package_tables_and_enums(pe: PeImage) -> dict[str, Any]:
    """Verify ePackageID_* enum, 0x10039ff0 grid sizes, 0x1003b720 defaults, and event IDs."""
    pkg_ids = []
    for str_push_va, expected_val, expected_name, expected_str_va in PACKAGE_ID_ANCHORS:
        op = pe.read(str_push_va, 5)
        str_va = struct.unpack_from("<I", op, 1)[0]
        name = pe.cstring(str_va).decode("ascii", "replace")
        # Preceding value push check
        if expected_val == 0:
            val_ok = pe.read(str_push_va - 1, 1) == b"\x53"  # push ebx (ebx=0)
        elif expected_val == 3:
            # 0x100fcca2: 6a 03 (push 3)
            val_ok = pe.read(0x100FCCA2, 2) == b"\x6a\x03"
        else:
            val_ok = pe.read(str_push_va - 2, 2) == bytes((0x6A, expected_val))
        pkg_ids.append(
            {
                "value": expected_val,
                "name": name,
                "name_va": _hex(str_va),
                "ok": op[0] == 0x68 and str_va == expected_str_va and name == expected_name and val_ok,
            }
        )

    # Verify jump table 0x1003a2dc (total grid slots for bag_type 1..6) and null-deref default at 0x1003a082
    grid_targets = [pe.dword(JT_PKG_TOTAL_SLOTS + i * 4) for i in range(6)]
    expected_grid_targets = [0x1003A05E, 0x1003A072, 0x1003A068, 0x1003A05E, 0x1003A078, 0x1003A05E]
    null_deref_default = pe.read(0x1003A082, 6) == b"\x8b\x0d\x00\x00\x00\x00"

    # Verify default capacities jump table 0x1003b860
    def_targets = [pe.dword(JT_PKG_DEFAULT_CAPS + i * 4) for i in range(6)]
    expected_def_targets = [0x1003B775, 0x1003B77C, 0x1003B780, 0x1003B77C, 0x1003B787, 0x1003B77C]
    login_vt44_calls_reset = pe.dword(GAMEPRO_LOGIN_VT_44) == FN_LOGIN_RESET_PKG

    # Verify event IDs (highlighting correction: 0x52c=AddNewItem, 0x530=DelOneItem)
    events = []
    for push_va, ev_id, expected_name, expected_str_va in EVENT_REG_ANCHORS:
        raw = pe.read(push_va, 10)
        got_ev = struct.unpack_from("<I", raw, 1)[0]
        got_str_va = struct.unpack_from("<I", raw, 6)[0]
        got_name = pe.cstring(got_str_va).decode("ascii", "replace")
        events.append(
            {
                "event": f"0x{ev_id:04x}",
                "push_va": _hex(push_va),
                "name": got_name,
                "name_va": _hex(got_str_va),
                "ok": (
                    raw[0] == 0x68
                    and raw[5] == 0x68
                    and got_ev == ev_id
                    and got_str_va == expected_str_va
                    and got_name == expected_name
                ),
            }
        )

    return {
        "ePackageID_enum": pkg_ids,
        "all_package_ids_ok": all(p["ok"] for p in pkg_ids),
        "grid_slot_jump_table": {
            "va": _hex(JT_PKG_TOTAL_SLOTS),
            "targets": [_hex(t) for t in grid_targets],
            "matches_expected": grid_targets == expected_grid_targets,
            "fixed_slots_by_bag": {str(k): v for k, v in PackageID.FIXED_GRID_SLOTS.items()},
            "out_of_range_bag_null_deref_at_0x1003a082": null_deref_default,
        },
        "default_capacity_jump_table": {
            "va": _hex(JT_PKG_DEFAULT_CAPS),
            "targets": [_hex(t) for t in def_targets],
            "matches_expected": def_targets == expected_def_targets,
            "default_capacities_by_bag": {str(k): v for k, v in PackageID.DEFAULT_CAPACITIES.items()},
            "gamepro_login_vt44_resets_defaults": login_vt44_calls_reset,
        },
        "package_events": events,
        "all_package_events_ok": all(e["ok"] for e in events),
    }


def verify_ui_consumer_and_tables(pe: PeImage, archive_dir: Path) -> dict[str, Any]:
    """Verify 0x1003a300 display provider, Backpack.lua/layout, MainOption.lua, and ItemBase.tbl32."""
    # Check 0x1003a300 reads ItemObject offsets:
    # +0x20 (ItemAttribute.overdue), +0x3c (name), +0x5b (iconName), +0x5f (desc), +0x14 (num), +0x18 (bind)
    insns = {(ins.address, ins.mnemonic, ins.op_str) for ins in disassemble(pe, FN_PKG_GET_DISPLAY_INFO, 0x2A0)}
    consumer_checks = {
        "reads_overdue_at_ebp_plus_0x20": any(m == "mov" and "[ebp + 0x20]" in op for _, m, op in insns),
        "reads_name_at_ebp_plus_0x3c": any(m == "mov" and "[ebp + 0x3c]" in op for _, m, op in insns),
        "reads_iconName_at_ebp_plus_0x5b": any(m == "mov" and "[ebp + 0x5b]" in op for _, m, op in insns),
        "reads_desc_at_ebp_plus_0x5f": any(m == "mov" and "[ebp + 0x5f]" in op for _, m, op in insns),
        "reads_num_at_ebp_plus_0x14": any(m == "mov" and "[ebp + 0x14]" in op for _, m, op in insns),
        "reads_bind_at_ebp_plus_0x18": any(m == "cmp" and "[ebp + 0x18]" in op for _, m, op in insns),
    }

    archive = PairedArchive(archive_dir / "Resource.data", archive_dir / "Data.index.txt")
    try:
        item_hit = archive.read_by_name("ItemBase.tbl32")
        shop_hit = archive.read_by_name("ShopItem.tbl32")
        bp_lua_hit = archive.read_by_name("Backpack.lua")
        bp_layout_hit = archive.read_by_name("Backpack.layout")
        main_opt_hit = archive.read_by_name("MainOption.lua")
    finally:
        archive.close()

    if item_hit is None or shop_hit is None:
        raise SystemExit("ItemBase.tbl32 or ShopItem.tbl32 missing from archive")

    item_parsed = parse_tblx_rows(item_hit[2])
    shop_parsed = parse_tblx_rows(shop_hit[2])
    item_by_id = {int(r["id"]): r for r in item_parsed["rows"]}
    shop1_rows = [r for r in shop_parsed["rows"] if int(r["ID"]) == 1]
    missing_shop1 = [int(r["itemBaseID"]) for r in shop1_rows if int(r["itemBaseID"]) not in item_by_id]

    samples = {}
    for sample_id in (10054, 18006):
        r = item_by_id[sample_id]
        samples[str(sample_id)] = {
            "id": r["id"],
            "name": r["name"],
            "Type": r["Type"],
            "subType": r["subType"],
            "subTypeDesc": r["subTypeDesc"],
            "bindType": r["bindType"],
            "maxOverlayNum": r["maxOverlayNum"],
            "overdueTimeType": r["overdueTimeType"],
            "overdueDealType": r["overdueDealType"],
            "iconName": r["iconName"],
            "objfile": r["objfile"],
        }

    bp_lua_text = bp_lua_hit[2].decode("gb18030", errors="replace") if bp_lua_hit else ""
    bp_layout_text = bp_layout_hit[2].decode("utf-8", errors="replace") if bp_layout_hit else ""
    main_opt_text = main_opt_hit[2].decode("gb18030", errors="replace") if main_opt_hit else ""

    return {
        "display_provider_va": _hex(FN_PKG_GET_DISPLAY_INFO),
        "item_cell_ctor_va": _hex(FN_ITEM_CELL_CTOR),
        "widget_create_one_va": _hex(FN_WIDGET_CREATE_ONE),
        "widget_update_one_va": _hex(FN_WIDGET_UPDATE_ONE),
        "display_consumer_checks": consumer_checks,
        "all_display_consumer_checks_ok": all(consumer_checks.values()),
        "ui_resources": {
            "Backpack.lua_rid": None if bp_lua_hit is None else bp_lua_hit[0].record_id,
            "Backpack.layout_rid": None if bp_layout_hit is None else bp_layout_hit[0].record_id,
            "MainOption.lua_rid": None if main_opt_hit is None else main_opt_hit[0].record_id,
            "baoguo_package_id_is_1": 'name="baoguo"' in bp_layout_text and '<UserString key="PackageID" value="1"/>' in bp_layout_text,
            "baoguo2_package_id_is_6": 'name="baoguo2"' in bp_layout_text and '<UserString key="PackageID" value="6"/>' in bp_layout_text,
            "baoguoVip_package_id_is_4": 'name="baoguoVip"' in bp_layout_text and '<UserString key="PackageID" value="4"/>' in bp_layout_text,
            "backpack_handles_create_and_update": (
                "ege_Package_Create" in bp_lua_text and "ege_Package_UpdateOneItem" in bp_lua_text
            ),
            "mainoption_handles_add_new_item_badge": "ege_Package_AddNewItem" in main_opt_text,
        },
        "itembase_table": {
            "record_id": item_hit[0].record_id,
            "row_size": item_parsed["row_size"],
            "row_count": len(item_parsed["rows"]),
            "shop1_row_count": len(shop1_rows),
            "shop1_missing_in_itembase": missing_shop1,
            "all_shop1_items_exist_in_itembase": len(missing_shop1) == 0,
            "samples": samples,
        },
    }


def verify_sample_roundtrips() -> dict[str, Any]:
    """Generate and roundtrip-verify concrete S2C frames for sample Shop 1 items."""
    sample_now = 1795872000  # deterministic timestamp
    expires_7d = sample_now + 604800

    # Sample 1: Shop1 (0,1,1) itemBaseID=10054 ("美国队长-头部", 7d, 500 diamonds, bound=True)
    item_10054 = _SampleStorageItem(
        instance_id=1,
        char_id=1001,
        bag_id=1,
        slot=0,
        item_id=10054,
        quantity=1,
        bound=True,
        expires_at=expires_7d,
    )
    # Sample 2: Shop1 (2,1,3) itemBaseID=18006 ("鼻涕牛", 7d, 300 diamonds, bound=True)
    item_18006 = _SampleStorageItem(
        instance_id=2,
        char_id=1001,
        bag_id=1,
        slot=1,
        item_id=18006,
        quantity=1,
        bound=True,
        expires_at=expires_7d,
    )

    login_frames = build_login_snapshot_frames(
        (item_10054, item_18006),
        main_capacity=DEFAULT_MAIN_BAG_CAPACITY,
        allowed_item_ids={10054, 18006},
    )
    grant_snapshot_frames = build_purchase_grant_frames(
        (item_10054,),
        main_capacity=DEFAULT_MAIN_BAG_CAPACITY,
        allowed_item_ids={10054, 18006},
        prefer_snapshot=True,
    )
    grant_single_frames = build_purchase_grant_frames(
        (item_18006,),
        main_capacity=DEFAULT_MAIN_BAG_CAPACITY,
        allowed_item_ids={10054, 18006},
        prefer_snapshot=False,
    )
    sizes_frame = encode_package_sizes(main_capacity=DEFAULT_MAIN_BAG_CAPACITY)

    dec_login_items = decode_all_items_snapshot(login_frames[0])
    dec_login_cap = decode_package_capacity(login_frames[1])
    dec_grant_snap = decode_all_items_snapshot(grant_snapshot_frames[0])
    dec_grant_single = decode_add_item(grant_single_frames[0])
    dec_sizes = decode_package_sizes(sizes_frame)

    ok = (
        encode_all_items_snapshot(dec_login_items) == login_frames[0]
        and encode_package_capacity(dec_login_cap.bag_type, dec_login_cap.capacity) == login_frames[1]
        and encode_all_items_snapshot(dec_grant_snap) == grant_snapshot_frames[0]
        and encode_add_item(dec_grant_single) == grant_single_frames[0]
        and encode_package_sizes(
            main_capacity=dec_sizes.main_capacity,
            time_capacity=dec_sizes.time_capacity,
            vip_capacity=dec_sizes.vip_capacity,
            main2_capacity=dec_sizes.main2_capacity,
            reserved=dec_sizes.reserved,
        )
        == sizes_frame
    )
    return {
        "roundtrip_ok": ok,
        "sample_timestamp": sample_now,
        "sample_expires_7d": expires_7d,
        "login_relogin_sequence": [
            {
                "cmd": "0x06/0x02",
                "hex": login_frames[0].hex(),
                "length": len(login_frames[0]),
                "items": [it.to_dict() for it in dec_login_items],
            },
            {
                "cmd": "0x06/0x23",
                "hex": login_frames[1].hex(),
                "length": len(login_frames[1]),
                "decoded": dec_login_cap.to_dict(),
            },
        ],
        "purchase_grant_snapshot_10054": {
            "cmd": "0x06/0x02",
            "hex": grant_snapshot_frames[0].hex(),
            "length": len(grant_snapshot_frames[0]),
            "items": [it.to_dict() for it in dec_grant_snap],
        },
        "purchase_grant_single_18006": {
            "cmd": "0x06/0x01",
            "hex": grant_single_frames[0].hex(),
            "length": len(grant_single_frames[0]),
            "item": dec_grant_single.to_dict(),
        },
        "optional_all_bag_sizes_0x1f": {
            "cmd": "0x06/0x1f",
            "hex": sizes_frame.hex(),
            "length": len(sizes_frame),
            "decoded": dec_sizes.to_dict(),
        },
    }


def build_report(dll_path: Path = DEFAULT_DLL, archive_dir: Path = DEFAULT_ARCHIVE) -> dict[str, Any]:
    if not dll_path.is_file():
        raise SystemExit(f"missing {dll_path}")
    digest = sha256_of(dll_path)
    if digest != EXPECTED_DLL_SHA256:
        raise SystemExit(f"unexpected EngineCore.dll SHA256 {digest}")
    pe = PeImage(dll_path)

    cases = verify_family06_cases(pe)
    deser = verify_item_deserializer(pe)
    tables_enums = verify_package_tables_and_enums(pe)
    consumer = verify_ui_consumer_and_tables(pe, archive_dir)
    samples = verify_sample_roundtrips()

    verification = {
        "dll_sha256_ok": True,
        "family06_cases_ok": (
            cases["case_0x01_ok"]
            and cases["case_0x02_ok"]
            and cases["case_0x1f_ok"]
            and cases["case_0x23_ok"]
            and cases["case_0x1d_ok"]
        ),
        "item_deserializer_ok": (
            deser["reads_u32_instance_id_at_0x00"]
            and deser["reads_4b_baseid_bag_slot_at_0x04"]
            and deser["reads_u16_attr_len_at_0x08"]
            and deser["reads_attr_bytes_at_0x0a"]
            and deser["table_lookup_is_tableItemBase"]
            and deser["itembase_row_copy_is_66_bytes"]
            and deser["item_attribute_rtti_ok"]
            and deser["all_item_data_rtti_ok"]
            and deser["overdue_time_compared_to_epoch_sec_ok"]
        ),
        "package_enums_and_tables_ok": (
            tables_enums["all_package_ids_ok"]
            and tables_enums["grid_slot_jump_table"]["matches_expected"]
            and tables_enums["grid_slot_jump_table"]["out_of_range_bag_null_deref_at_0x1003a082"]
            and tables_enums["default_capacity_jump_table"]["matches_expected"]
            and tables_enums["default_capacity_jump_table"]["gamepro_login_vt44_resets_defaults"]
            and tables_enums["all_package_events_ok"]
        ),
        "ui_consumer_ok": (
            consumer["all_display_consumer_checks_ok"]
            and consumer["ui_resources"]["baoguo_package_id_is_1"]
            and consumer["ui_resources"]["backpack_handles_create_and_update"]
            and consumer["ui_resources"]["mainoption_handles_add_new_item_badge"]
            and consumer["itembase_table"]["all_shop1_items_exist_in_itembase"]
        ),
        "sample_roundtrips_ok": samples["roundtrip_ok"],
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_inventory_protocol.py",
        "codec": "server/myhero_inventory_codec.py",
        "dll": {
            "path": str(dll_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "sha256": digest,
            "size": dll_path.stat().st_size,
            "image_base": _hex(pe.image_base),
        },
        "family_06_inventory_cases": cases,
        "item_data_deserializer": deser,
        "package_tables_and_events": tables_enums,
        "ui_consumer_and_itembase": consumer,
        "wire_layouts": {
            "ItemData_binary_blob": {
                "size": "10 + attr_len bytes",
                "parser_va": _hex(FN_ITEM_WIRE_DESERIALIZE),
                "note": "Used verbatim inside both 0x06/0x01 and each repeated bytes itemData=1 element of 0x06/0x02 (command.userdata.AllItemData). Empty protobuf command.userdata.ItemData is NOT used on the wire.",
                "fields": [
                    {"offset": "+0x00", "type": "u32 LE", "name": "instance_id", "required": True},
                    {"offset": "+0x04", "type": "u16 LE", "name": "item_base_id", "required": True, "note": "must exist in ItemBase.tbl32"},
                    {"offset": "+0x06", "type": "u8", "name": "bag_type", "required": True, "note": "ePackageID_* 1..6 (1=Main)"},
                    {"offset": "+0x07", "type": "u8", "name": "slot", "required": True, "note": "0-based wire cell index (< capacity <= 25 for Main)"},
                    {"offset": "+0x08", "type": "u16 LE", "name": "attr_len", "required": True},
                    {"offset": "+0x0a", "type": "bytes[attr_len]", "name": "ItemAttribute", "required": True, "note": "protobuf2 command.item.ItemAttribute; required uint32 num = 1"},
                ],
            },
            "S2C_0x06_0x01_AddOneItem": {
                "size": "2 + 10 + attr_len bytes",
                "handler_va": _hex(CASE_01_ADD_ONE),
                "live_notify_flag": 1,
                "note": "No outer bounds check in client; must send exact 12 + attr_len bytes.",
            },
            "S2C_0x06_0x02_AllItemsSnapshot": {
                "size": "4 + pb_len bytes",
                "handler_va": _hex(CASE_02_ALL_ITEMS),
                "live_notify_flag": 0,
                "note": "u16 LE pb_len at +0x02 followed by protobuf2 command.userdata.AllItemData. Upserts into PackageManager+0x08 without clearing prior entries.",
            },
            "S2C_0x06_0x23_PackageCapacity": {
                "size": "4 bytes exact",
                "handler_va": _hex(CASE_23_PACKAGE_CAPACITY),
                "fields": ["u8 0x06", "u8 0x23", "u8 bag_type (1..6)", "u8 capacity"],
                "danger": "bag_type outside 1..6 causes NULL dereference at 0x1003a082.",
            },
            "S2C_0x06_0x1f_PackageSizes": {
                "size": "10 bytes exact",
                "handler_va": _hex(CASE_1F_PACKAGE_SIZES),
                "fields": [
                    "u8 0x06",
                    "u8 0x1f",
                    "u8 main_capacity (+2)",
                    "u8 time_capacity (+3)",
                    "u8[4] unread_reserved (+4..+7, zero-filled)",
                    "u8 vip_capacity (+8)",
                    "u8 main2_capacity (+9)",
                ],
                "note": "Client reads +2, +3, +8, +9 without packet length check; must always send full 10 bytes.",
            },
        },
        "minimal_sequences": {
            "login_or_relogin_snapshot": {
                "recommended": [
                    "1. S2C 0x06/0x02 (AllItemData with all Main bag items, viewed=True, overdue=False) -- omit if 0 items",
                    "2. S2C 0x06/0x23 (bag_type=1, capacity=main_capacity [default 15, max 25]) -- sets PackageManager+0x28[1] and emits ege_Package_Clear + 25x ege_Package_Create",
                ],
                "storage_to_wire_boundary": "InventoryItem(bag_id=1, slot=0..capacity-1, item_id<=65535, expires_at=epoch_sec_or_0) maps to WireItem(bag_type=1, slot=0..capacity-1<=24). Storage capacity must not exceed 25 for ePackageID_Main.",
            },
            "live_shop_purchase_grant": {
                "recommended": [
                    "1. S2C 0x06/0x02 containing newly granted WireItem(s) with viewed=False (raises 0x52b UpdateOneItem if Backpack already opened, stores in PackageManager for later open if not yet opened, and raises 0x52c AddNewItem for HUD bag badge; skips 0x100aa720 al=1 side effect).",
                    "2. S2C 0x15 wallet balance refresh (already closed in server/myhero_money_codec.py).",
                ],
                "alternative_single_item": "S2C 0x06/0x01 per granted item (same PackageManager/0x52b/0x52c path, plus live_notify=1 calling 0x100aa720).",
            },
        },
        "corrections_to_prior_notes": [
            "Event 0x52c is ege_Package_AddNewItem (HUD new-item badge in MainOption.lua), NOT ege_Package_DelOneItem (which is 0x530 at 0x100ef525).",
            "Event 0x52a (ege_Package_AddOneItem) is an empty branch in Backpack.lua and has no raiser in EngineCore.dll; item insertion raises ege_Package_UpdateOneItem (0x52b) via 0x1003b5e0.",
        ],
        "sample_frames": samples,
        "remaining_unknowns": [
            "S2C 0x06/0x1f bytes +4..+7 are unread by 0x1003b720; zero-filled safely.",
            "Equip/use/delete/move gameplay flows (0x06/0x03, 0x09, 0x0a, 0x0b, 0x11, 0x14, 0x1d, 0x20, 0x28, 0x2a, 0x32) and C2S 0x06/0x1e are out of scope for this minimal shop-grant + relogin-snapshot slice.",
            "S2C 0x06/0x2f purchase-failure toast message table IDs remain unverified.",
            "Visual rendering in the live client has NOT been executed here (static + unit test verification only; root will integrate and test visually).",
        ],
        "verification": verification,
    }


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = build_report(args.dll, args.archive)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    checks = report["verification"]
    print(f"report -> {args.report}")
    print(
        "verify: cases={cases} deser={deser} enums_tables={et} ui_consumer={ui} roundtrip={rt}".format(
            cases=checks["family06_cases_ok"],
            deser=checks["item_deserializer_ok"],
            et=checks["package_enums_and_tables_ok"],
            ui=checks["ui_consumer_ok"],
            rt=checks["sample_roundtrips_ok"],
        )
    )
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
