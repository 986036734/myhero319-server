"""Static byte-anchor & TBLX recovery for MyHero persistent equipment protocol.

Verifies exact instruction bytes in ``artifacts/myhero_original_baseline_v3/EngineCore.dll``,
reads ``ItemBase.tblx``, ``EquipBase.tblx``, and ``ShopItem.tblx`` from the v3
paired archive via ``PairedArchive`` and ``parse_tblx_rows``, exercises codec
round-trips in ``server/myhero_equipment_codec.py``, and emits
``artifacts/reports/gemini_equipment_protocol_20261201.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_equipment_codec import (
    EquipmentCatalog,
    MoveItemRequest,
    PackageID,
    SwapItemRequest,
    build_login_inventory_and_equip_frames,
    build_merged_actor_equip_sync,
    decode_c2s_equipment_packet,
    encode_move_item_response,
    encode_swap_item_response,
)
from server.myhero_inventory import InventoryItem
from server.myhero_inventory_codec import decode_all_items_snapshot, decode_package_capacity
from server.myhero_loadout_codec import (
    EQUIP_POS_LEFT_SHIELD,
    EQUIP_POS_RIGHT_WEAPON,
    decode_actor_equip_sync,
)
from tools.probe_myhero_scene_assets import PairedArchive
from tools.recover_myhero_level_cap import parse_tblx_rows
from tools.recover_myhero_prepare_room import PeImage, disassemble


EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

KNOWN_TBLX_KEYS: dict[str, tuple[int, int]] = {
    "ItemBase": (440234037, 1481837396),
    "EquipBase": (2247741167, 1330809616),
}

INSTRUCTION_ANCHORS: tuple[dict[str, Any], ...] = (
    {
        "name": "itembox_right_click_notify_0x53d",
        "va": 0x10162DD5,
        "expected_hex": "683d050000ffd0",
        "meaning": "ItemBox notifies MainLogicService with event 0x053d",
    },
    {
        "name": "mainlogic_event_0x53d_bag_dispatch",
        "va": 0x10022920,
        "expected_hex": "e8cb570100508bcbe8c3810100",
        "meaning": "MainLogicService dispatches bag event to 0x1003aaf0",
    },
    {
        "name": "bag_switch_slot0_dblclick",
        "va": 0x1003AB78,
        "expected_hex": "8b075055e8cfe0ffff",
        "meaning": "Switch slot 0 looks up item and triggers AutoDestForDoubleClick (0x1003cb10)",
    },
    {
        "name": "dblclick_equip_guard_main_bags",
        "va": 0x1003CB38,
        "expected_hex": "807b40020f8522010000807b20007419",
        "meaning": "Checks ItemBase.Type==2 ([ebx+0x40]==2) and overdue==0 ([ebx+0x20]==0) for bags 1/4/6",
    },
    {
        "name": "dblclick_unequip_from_equip_bag",
        "va": 0x1003CBEB,
        "expected_hex": "baffff0000b801000000668916e853f3ffff",
        "meaning": "When source bag==3, searches free destination slot starting with Main(1)",
    },
    {
        "name": "c2s_06_04_swap_builder",
        "va": 0x10038E1E,
        "expected_hex": "baffff0000b90c0000008d442410c644241006",
        "meaning": "Constructs 12-byte C2S 0x06/0x04 <u32 src_id> <u32 dst_id> 0xffff",
    },
    {
        "name": "c2s_06_07_move_builder",
        "va": 0x10038F71,
        "expected_hex": "c644240806c644240907895c240a66894c240e89442410c744241408000000",
        "meaning": "Constructs 8-byte C2S 0x06/0x07 <u32 instance_id> <u8 dst_bag> <u8 dst_slot>",
    },
    {
        "name": "c2s_precheck_bag3_guard",
        "va": 0x1003C6A4,
        "expected_hex": "807e40027562807e2000755c",
        "meaning": "Client bag==3 precheck enforces ItemBase.Type==2 and overdue==0",
    },
    {
        "name": "c2s_precheck_equippos_match",
        "va": 0x1003C6FC,
        "expected_hex": "3a5424150f94c18ac15e",
        "meaning": "Client bag==3 precheck verifies EquipBase.equipPos ([eax+6]) == dst_slot",
    },
    {
        "name": "s2c_06_09_dispatch",
        "va": 0x1008324E,
        "expected_hex": "e89d4efbff0fb74b068b53025152e84f65fbff",
        "meaning": "S2C 0x06/0x09 reads u32 instance_id at +2 and u8/u16 bag,slot at +6 -> 0x100397b0",
    },
    {
        "name": "s2c_06_0b_dispatch",
        "va": 0x1008327D,
        "expected_hex": "e86e4efbff0fb7530c8b4b06520fb7530a518b4b025251e8176cfbff",
        "meaning": "S2C 0x06/0x0b reads id1(+2), id2(+6), dst1(+0xa), dst2(+0xc) -> 0x10039eb0",
    },
    {
        "name": "s2c_06_1f_clear_excludes_bag3",
        "va": 0x1003B720,
        "expected_hex": "558bec83e4f883ec0c",
        "meaning": "S2C 0x06/0x1f reset helper clears bags 1,6,4,2 only (requires 06/23(3,16) on login)",
    },
    {
        "name": "sodm_04_24_prepareroom_check",
        "va": 0x100B07D5,
        "expected_hex": "807e0124578bf97511",
        "meaning": "GamePro_PrepareRoom dispatches SODM sub-opcode 0x24",
    },
    {
        "name": "sodm_04_24_square_noop",
        "va": 0x10082724,
        "expected_hex": "b0018b4c244864890d0000000059",
        "meaning": "GameProcedure / GamePro_Square ignores SODM 0x04/0x24 without modifying visuals",
    },
    {
        "name": "sodm_04_24_clear_loop_prefix",
        "va": 0x101E67B8,
        "expected_hex": "33c966894dd033d2668955cc",
        "meaning": "SODM 0x04/0x24 zeroes local slot array before applying transmitted slot entries",
    },
    {
        "name": "sex_fallback_mesh_only",
        "va": 0x1003D100,
        "expected_hex": "83f902772685c0740f",
        "meaning": "SexType only selects naked fallback meshes (40001..40008), not cosmetic restrictions",
    },
)

PRECHECK_JUMP_TABLE_VA = 0x1003C730
EXPECTED_PRECHECK_JUMP_TARGETS = [
    0x1003C69B,  # bag 1 (Main)
    0x1003C724,  # bag 2 (Time)
    0x1003C6A4,  # bag 3 (Equip)
    0x1003C69B,  # bag 4 (Vip)
    0x1003C724,  # bag 5 (Temp)
    0x1003C69B,  # bag 6 (Main_2)
]

REQUIRED_DLL_STRINGS = (
    b"tableEquipBase",
    b"ege_Package_UpdateOneItem",
    b"ege_Package_DelOneItem",
    b"ege_Package_Clear",
    b"ege_Package_Create",
)


def _read_tblx_from_archive(archive: PairedArchive, target_codes: set[str]) -> dict[str, tuple[dict[str, Any], str]]:
    found: dict[str, tuple[dict[str, Any], str]] = {}
    for code, key in KNOWN_TBLX_KEYS.items():
        if code not in target_codes:
            continue
        pair = archive.by_key.get(key)
        if pair is not None:
            raw = archive.read_record(*pair)
            if raw.startswith(b"tblx"):
                parsed = parse_tblx_rows(raw)
                if parsed.get("root_attributes", {}).get("code") == code:
                    found[code] = (parsed, hashlib.sha256(raw).hexdigest())
    if len(found) < len(target_codes):
        for rec, ent in archive.by_key.values():
            raw = archive.read_record(rec, ent)
            if not raw.startswith(b"tblx"):
                continue
            parsed = parse_tblx_rows(raw)
            code = str(parsed.get("root_attributes", {}).get("code", ""))
            if code in target_codes and code not in found:
                found[code] = (parsed, hashlib.sha256(raw).hexdigest())
                if len(found) == len(target_codes):
                    break
    missing = sorted(target_codes - set(found))
    if missing:
        raise RuntimeError(f"missing tblx tables from archive: {missing}")
    return found


def verify_dll_anchors(dll_path: Path) -> dict[str, Any]:
    raw = dll_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != EXPECTED_DLL_SHA256:
        raise AssertionError(
            f"EngineCore.dll sha256 mismatch: expected {EXPECTED_DLL_SHA256}, got {actual_sha256}"
        )
    pe = PeImage(dll_path)
    if pe.image_base != EXPECTED_IMAGE_BASE:
        raise AssertionError(
            f"EngineCore.dll ImageBase mismatch: expected 0x{EXPECTED_IMAGE_BASE:08x}, got 0x{pe.image_base:08x}"
        )

    verified_anchors: list[dict[str, Any]] = []
    for anchor in INSTRUCTION_ANCHORS:
        va = int(anchor["va"])
        expected_bytes = bytes.fromhex(str(anchor["expected_hex"]))
        actual_bytes = pe.read(va, len(expected_bytes))
        if actual_bytes != expected_bytes:
            raise AssertionError(
                f"anchor {anchor['name']} at 0x{va:08x} mismatch: "
                f"expected {expected_bytes.hex()}, got {actual_bytes.hex()}"
            )
        insns = disassemble(pe, va, max(len(expected_bytes), 16))
        verified_anchors.append(
            {
                "name": anchor["name"],
                "va": f"0x{va:08x}",
                "bytes_hex": actual_bytes.hex(),
                "disassembly": [
                    f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}".strip()
                    for ins in insns[:4]
                ],
                "meaning": anchor["meaning"],
            }
        )

    jump_targets = [pe.dword(PRECHECK_JUMP_TABLE_VA + i * 4) for i in range(6)]
    if jump_targets != EXPECTED_PRECHECK_JUMP_TARGETS:
        raise AssertionError(
            f"precheck jump table mismatch: {[hex(x) for x in jump_targets]}"
        )

    strings_found = {}
    for needle in REQUIRED_DLL_STRINGS:
        offset = raw.find(needle)
        if offset < 0:
            raise AssertionError(f"missing DLL string {needle!r}")
        strings_found[needle.decode("ascii")] = f"0x{offset:x}"

    return {
        "dll_path": str(dll_path.as_posix()),
        "sha256": actual_sha256,
        "image_base": f"0x{pe.image_base:08x}",
        "anchors_verified": len(verified_anchors),
        "anchors": verified_anchors,
        "precheck_jump_table": {
            "va": f"0x{PRECHECK_JUMP_TABLE_VA:08x}",
            "bag_targets": {str(i + 1): f"0x{tgt:08x}" for i, tgt in enumerate(jump_targets)},
        },
        "strings": strings_found,
    }


def extract_equipment_catalog_data(archive_dir: Path) -> dict[str, Any]:
    archive = PairedArchive(archive_dir / "Resource.data", archive_dir / "Data.index.txt")
    try:
        tables = _read_tblx_from_archive(archive, {"ItemBase", "EquipBase", "ShopItem"})
    finally:
        archive.close()

    item_tbl, item_sha = tables["ItemBase"]
    equip_tbl, equip_sha = tables["EquipBase"]
    shop_tbl, shop_sha = tables["ShopItem"]

    item_fields = [f["code"] for f in item_tbl["fields"]]
    equip_fields = [f["code"] for f in equip_tbl["fields"]]
    has_sex_column = any("sex" in c.lower() for c in item_fields + equip_fields)

    item_rows = item_tbl["rows"]
    equip_rows = equip_tbl["rows"]
    shop_rows = shop_tbl["rows"]

    catalog = EquipmentCatalog.from_tblx_rows(item_rows, equip_rows)
    shop_by_item: dict[int, list[dict[str, Any]]] = {}
    for srow in shop_rows:
        item_id = int(srow["itemBaseID"])
        shop_by_item.setdefault(item_id, []).append(
            {
                "shop_id": int(srow["ID"]),
                "first_page": int(srow["firstPageID"]),
                "second_page": int(srow["secondPageID"]),
                "pos": int(srow["pos"]),
                "price": str(srow["price"]),
            }
        )

    all_specs = [spec for item_id in sorted(catalog.item_ids) if (spec := catalog.get(item_id)) is not None]
    pos_counts = Counter(spec.equip_pos for spec in all_specs)
    persistent_cosmetics = [s for s in all_specs if s.is_persistent_cosmetic]
    weapon_specs = [s for s in all_specs if s.equip_pos in (129, 130)]

    equip_entries = [
        {
            "item_id": spec.item_id,
            "name": spec.name,
            "item_type": spec.item_type,
            "equip_pos": spec.equip_pos,
            "profession_id": spec.profession_id,
            "profession_level": spec.profession_level,
            "user_level": spec.user_level,
            "attribute_name": spec.attribute_name,
            "objfile": spec.objfile,
            "equip_group_id": spec.equip_group_id,
            "is_persistent_cosmetic": spec.is_persistent_cosmetic,
            "shop_listings": shop_by_item.get(spec.item_id, []),
        }
        for spec in all_specs
    ]

    sample_shop_heads = [
        entry
        for entry in equip_entries
        if entry["equip_pos"] == 0 and entry["shop_listings"]
    ][:10]

    return {
        "tables": {
            "ItemBase": {
                "sha256": item_sha,
                "row_count": len(item_rows),
                "fields": item_fields,
            },
            "EquipBase": {
                "sha256": equip_sha,
                "row_count": len(equip_rows),
                "fields": equip_fields,
            },
            "ShopItem": {
                "sha256": shop_sha,
                "row_count": len(shop_rows),
                "fields": [f["code"] for f in shop_tbl["fields"]],
            },
        },
        "constraints": {
            "has_sex_column": has_sex_column,
            "persistent_cosmetic_count": len(persistent_cosmetics),
            "persistent_all_type_2": all(s.item_type == 2 for s in persistent_cosmetics),
            "persistent_all_profession_0": all(
                s.profession_id == 0 and s.profession_level == 0 for s in persistent_cosmetics
            ),
            "persistent_max_user_level": max((s.user_level for s in persistent_cosmetics), default=0),
            "weapon_shield_count": len(weapon_specs),
            "weapon_shield_positions": sorted({s.equip_pos for s in weapon_specs}),
            "weapon_shield_professions": sorted({s.profession_id for s in weapon_specs}),
            "equip_pos_histogram": {str(k): pos_counts[k] for k in sorted(pos_counts)},
        },
        "sample_shop_heads": sample_shop_heads,
        "equip_items": equip_entries,
    }


def verify_codec_roundtrips() -> dict[str, Any]:
    c2s_0607_raw = bytes.fromhex("06072a0000000300")
    req_move = decode_c2s_equipment_packet(c2s_0607_raw)
    assert isinstance(req_move, MoveItemRequest)
    assert (req_move.instance_id, req_move.dst_bag, req_move.dst_slot) == (42, int(PackageID.EQUIP), 0)
    assert req_move.encode() == c2s_0607_raw

    c2s_0604_raw = bytes.fromhex("06042b0000002a000000ffff")
    req_swap = decode_c2s_equipment_packet(c2s_0604_raw)
    assert isinstance(req_swap, SwapItemRequest)
    assert (req_swap.src_instance_id, req_swap.dst_instance_id, req_swap.reserved_u16) == (43, 42, 0xFFFF)
    assert req_swap.encode() == c2s_0604_raw

    s2c_0609_raw = encode_move_item_response(42, int(PackageID.EQUIP), 0)
    assert s2c_0609_raw.hex() == "06092a0000000300"
    assert s2c_0609_raw[2:] == c2s_0607_raw[2:]

    s2c_060b_raw = encode_swap_item_response(43, 42, int(PackageID.EQUIP), 0, int(PackageID.MAIN), 1)
    assert len(s2c_060b_raw) == 14
    assert s2c_060b_raw.hex() == "060b2b0000002a00000003000101"

    hat = InventoryItem(
        instance_id=101,
        char_id=7,
        bag_id=int(PackageID.MAIN),
        slot=0,
        item_id=10054,
        quantity=1,
        bound=True,
        expires_at=0,
    )
    bag_item = InventoryItem(
        instance_id=102,
        char_id=7,
        bag_id=int(PackageID.MAIN),
        slot=1,
        item_id=10006,
        quantity=1,
        bound=True,
        expires_at=0,
    )
    login_frames = build_login_inventory_and_equip_frames(
        [bag_item],
        [(hat, 0)],
        main_capacity=15,
        allowed_item_ids={10006, 10054},
        now=1_700_000_000,
    )
    assert len(login_frames) == 3
    all_items = decode_all_items_snapshot(login_frames[0])
    cap_main = decode_package_capacity(login_frames[1])
    cap_equip = decode_package_capacity(login_frames[2])

    merged_0424 = build_merged_actor_equip_sync(
        7,
        {0: 10054},
        right_weapon_item_id=11,
        left_shield_item_id=20,
    )
    decoded_0424 = decode_actor_equip_sync(merged_0424)
    by_pos = {slot.equip_pos: slot.item_base_id for slot in decoded_0424.items}
    assert by_pos[0] == 10054
    assert by_pos[EQUIP_POS_RIGHT_WEAPON] == 11
    assert by_pos[EQUIP_POS_LEFT_SHIELD] == 20

    return {
        "c2s_0607_hex": c2s_0607_raw.hex(),
        "c2s_0604_hex": c2s_0604_raw.hex(),
        "s2c_0609_hex": s2c_0609_raw.hex(),
        "s2c_060b_hex": s2c_060b_raw.hex(),
        "login_0602_item_count": len(all_items),
        "login_0623_main": {"bag_id": int(cap_main.bag_type), "capacity": cap_main.capacity},
        "login_0623_equip": {"bag_id": int(cap_equip.bag_type), "capacity": cap_equip.capacity},
        "merged_0424_slots": by_pos,
    }


def build_report(baseline_dir: Path) -> dict[str, Any]:
    dll_info = verify_dll_anchors(baseline_dir / "EngineCore.dll")
    catalog_data = extract_equipment_catalog_data(baseline_dir)
    roundtrips = verify_codec_roundtrips()
    return {
        "schema_version": 1,
        "scope": "persistent_cosmetic_equipment_g2",
        "baseline_dir": str(baseline_dir.as_posix()),
        "dll_verification": dll_info,
        "tables": catalog_data["tables"],
        "constraints": catalog_data["constraints"],
        "sample_shop_heads": catalog_data["sample_shop_heads"],
        "codec_roundtrips": roundtrips,
        "equip_items": catalog_data["equip_items"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify MyHero persistent equipment protocol anchors & tables.")
    parser.add_argument(
        "--baseline-dir",
        type=Path,
        default=ROOT / "artifacts" / "myhero_original_baseline_v3",
        help="Path to v3 original baseline directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "reports" / "gemini_equipment_protocol_20261201.json",
        help="Path to write JSON protocol report.",
    )
    args = parser.parse_args(argv)

    report = build_report(args.baseline_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"Verified {report['dll_verification']['anchors_verified']} DLL anchors, "
        f"{len(report['equip_items'])} EquipBase items ({report['constraints']['persistent_cosmetic_count']} persistent cosmetics); "
        f"wrote {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
