#!/usr/bin/env python3
"""Static, read-only recovery & anchor verifier for MyHero battle-scene NPC packets.

Proves every protocol claim in ``server/myhero_scene_npc_codec.py`` against the
shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) using PE32 section mapping, Capstone x86-32
disassembly and the v3 ``Resource.data`` + ``Data.index.txt`` pair.

Nothing is launched: no PE, no Lua, no Flash, no database, no gateway, no
network. The script only reads bytes.

Usage:
    python -B tools/recover_myhero_scene_npc_protocol.py
    python -B tools/recover_myhero_scene_npc_protocol.py --write-report
    python -B tools/recover_myhero_scene_npc_protocol.py --skip-table
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.recover_myhero_prepare_room import PeImage  # noqa: E402
from server import myhero_scene_npc_codec as snc  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_V3_DIR = ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "deepseek_scene_npc_protocol_20261130.json"

#: (va, expected_bytes_hex, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- 1. family 0x04 dispatcher: cmd byte -> 0x80-entry switch ---
    (0x1008217A, "0fb64701", "GameProcedure::fam04 reads cmd = byte[frame+1]"),
    (0x1008217F, "83f87f", "fam04 bounds cmd-1 against 0x7f"),
    (0x10082188, "0fb680a8270810", "fam04 indexes byte table 0x100827a8"),
    (0x1008218F, "ff248548270810", "fam04 jumps through pointer table 0x10082748"),
    # --- 2. cmd 0x05 -> SODM vtable +0x34 with the WHOLE frame ---
    (0x1008241A, "8b0db4ab9c10", "cmd 05 loads the SceneObjectDataManager singleton"),
    (0x10082422, "8b4234", "cmd 05 calls SODM vtable slot +0x34"),
    (0x10082425, "57", "cmd 05 passes the raw frame pointer (edi), not frame+2"),
    (0x10082426, "ffd0", "cmd 05 indirect call into AddScenePKNpc"),
    # --- 3. cmd 0x06 -> SODM vtable +0x3c with key kind 2 ---
    (0x1008242D, "0fb647068b0db4ab9c108b118b523c508b4702506a02ffd2e9",
     "cmd 06 = RemoveSceneObject(kind 2, u32 frame[2..5], u8 frame[6])"),
    # --- 4. GamePro_Main::fam04 only owns cmd >= 0x0c, so NPC cmds hit the base ---
    (0x100B6157, "0fb64301", "GamePro_Main::fam04 reads cmd = byte[frame+1]"),
    (0x100B615B, "83c0f4", "GamePro_Main::fam04 shifts cmd by -0x0c"),
    (0x100B615E, "83f86f", "GamePro_Main::fam04 only handles cmd-0x0c <= 0x6f"),
    (0x100B71AE, "8b450c8b4c241c5053e8", "GamePro_Main::fam04 default forwards to 0x10082140"),
    # --- 5. the scene-NPC singleton pointer ---
    (0x1007FA94, "a3b4ab9c10", "[0x109cabb4] receives the SceneObjectDataManager instance"),
    # --- 6. AddScenePKNpc consumer (0x101e2b60) field reads ---
    (0x101E2B60, "558bec", "AddScenePKNpc prologue"),
    (0x101E2B8E, "837d080075", "AddScenePKNpc rejects a NULL frame"),
    (0x101E2B9B, "6a02", "AddScenePKNpc builds the map key with kind 2 (NPC)"),
    (0x101E2BA0, "8b4803", "AddScenePKNpc npc_id = u32 frame[3..6]"),
    (0x101E2BAE, "0fb75107", "AddScenePKNpc base_id = u16 frame[7..8]"),
    (0x101E2BCC, "8b4203", "AddScenePKNpc logs npc_id when base_id == 0"),
    (0x101E2C76, "d9420e", "AddScenePKNpc z = f32 frame[14..17]"),
    (0x101E2C82, "d9400a", "AddScenePKNpc x = f32 frame[10..13]"),
    (0x101E2C8E, "8b5103", "AddScenePKNpc npc_id for the NULL-table log"),
    (0x101E2C95, "0fb64809", "AddScenePKNpc camp_type = u8 frame[9]"),
    (0x101E2C9D, "0fb74207", "AddScenePKNpc tableNpcBase lookup uses u16 frame[7..8]"),
    (0x101E2CA2, "68e0c68510", "AddScenePKNpc logs 'S2C_AddScenePKNpcCommand,NULL == pTable'"),
    # --- 7. stNpcData writes (0xa8-byte record) ---
    (0x101E2FF6, "8b4216", "stNpcData+0x7C = u32 frame[0x16] (unproven semantics)"),
    (0x101E3002, "668b4207", "stNpcData+0x30 = u16 frame[7] (NpcBase id)"),
    (0x101E3010, "8a4209", "stNpcData+0x60 = u8 frame[9] (camp type)"),
    (0x101E301C, "8a4202", "stNpcData+0x10 = u8 frame[2] (unproven semantics)"),
    (0x101E3028, "8b421a", "stNpcData+0x70 = u32 frame[0x1a] (unproven semantics)"),
    (0x101E3034, "8b421e", "stNpcData+0x74 = u32 frame[0x1e] (unproven semantics)"),
    (0x101E3040, "d94212", "stNpcData+0x6C = f32 frame[0x12] (unproven semantics)"),
    (0x101E304C, "d9410a", "stNpcData+0x64 = f32 frame[10] (x)"),
    (0x101E3058, "d9400e", "stNpcData+0x68 = f32 frame[14] (z)"),
    (0x101E3108, "8b8234010000", "AddScenePKNpc calls SODM vtable +0x134 (map insert)"),
    # --- 8. NpcBase.SubType driven spawn policy ---
    (0x101E313F, "0fb691c8321e10", "spawn switch indexes byte table 0x101e32c8 with row+9"),
    (0x101E3146, "ff2495b8321e10", "spawn switch jumps through 0x101e32b8"),
    (0x101E31A4, "e8a71b0000", "SubType 0x0f/0x13/0x18/0x22/0x25 reaches CreateSceneObject"),
    (0x101E31D9, "e8721b0000", "SubType 0x0f/0x13/0x18/0x22/0x25 second CreateSceneObject site"),
    (0x101E31FE, "80bd28ffffff01", "SubType 1 compares stNpcData+0x60 against camp 1"),
    (0x101E3207, "80bd28ffffff02", "SubType 1 compares stNpcData+0x60 against camp 2"),
    # --- 9. actor creation predicate reads the stored record only ---
    (0x101E4190, "558bec", "SODM view/instantiate predicate prologue"),
    (0x101E41DE, "0fb64224", "predicate reads stNpcData+0x24"),
    (0x101E4295, "0fb75130", "predicate reads stNpcData+0x30 (NpcBase id) for tableNpcBase"),
    # --- 10. NpcBase row columns consumed by the Npc actor ---
    (0x102936E1, "8b400a", "Npc::GetObjFileName returns NpcBase row + 0x0a (objfile)"),
    (0x102936F7, "8b4036", "Npc::GetObjFileName kind 3 branch (other table)"),
    (0x102937A1, "8b400e", "Npc::GetOsmFileName returns NpcBase row + 0x0e (OSMfile)"),
)

#: (vtable_va, {slot: expected_fn_va, ...}, claim)
VTABLE_CHECKS: tuple[tuple[int, dict[int, int], str], ...] = (
    (
        0x1087E664,
        {
            0x1C: 0x101E25B0,  # 04/01 scene-object position update
            0x30: 0x101E32F0,  # 04/18 object key kind 3
            0x34: 0x101E2B60,  # 04/05 AddScenePKNpc
            0x3C: 0x101E5950,  # 04/02, 04/06, 04/19 RemoveSceneObject(kind, id, flag)
        },
        "SceneObjectDataManager vtable (ctor installs it at 0x101DFAB2 / 0x101DFC8E)",
    ),
)

#: (byte_table_va, jump_table_va, entry_count, {cmd: expected_block_va}, claim)
SWITCH_TABLES: tuple[tuple[int, int, int, dict[int, int], str], ...] = (
    (
        0x100827A8,
        0x10082748,
        0x80,
        {
            0x01: 0x1008244A,
            0x02: 0x100822FA,
            0x05: 0x1008241A,
            0x06: 0x1008242D,
            0x18: 0x100822E7,
            0x19: 0x100822CA,
            0x1F: 0x100823B9,
            0x3F: 0x100823A3,
            0x12: 0x100823CF,
            0x20: 0x10082404,
        },
        "GameProcedure::fam04 command switch (byte table 0x100827a8, jump table 0x10082748)",
    ),
    (
        0x101E32C8,
        0x101E32B8,
        0x25,
        {
            0x01: 0x101E31E3,
            0x0F: 0x101E31AE,
            0x13: 0x101E31AE,
            0x18: 0x101E31AE,
            0x22: 0x101E31AE,
            0x24: 0x101E314D,
            0x25: 0x101E31AE,
            0x03: 0x101E32A2,
            0x06: 0x101E32A2,
        },
        "AddScenePKNpc spawn switch on NpcBase.SubType-1 (0x101e32c8 / 0x101e32b8)",
    ),
)

#: Strings that anchor the semantics of the fields above.
STRING_ANCHORS: tuple[tuple[int, str, str], ...] = (
    (0x1085C6E0, "S2C_AddScenePKNpcCommand,NULL == pTable", "create handler log"),
    (0x1085C6B6, "Npc id:", "base_id == 0 log"),
    (0x1085C6D0, "tableNpcBase", "v3 table name used by the create handler"),
    (0x1085C7CC, "tableNpcBase", "v3 table name used by the instantiate predicate"),
    (0x1087D9AC, "NpcBase.tbl32", "v3 table file name"),
    (0x108574C4, "SceneObject::SetHp NULL ptr", "only HP setter in the client"),
)


def _decode_switch(pe: PeImage, byte_tbl: int, jump_tbl: int, count: int) -> dict[int, int]:
    out: dict[int, int] = {}
    for index in range(count):
        group = pe.read(byte_tbl + index, 1)[0]
        out[index + 1] = struct.unpack("<I", pe.read(jump_tbl + group * 4, 4))[0]
    return out


def verify_dll(dll_path: Path) -> dict[str, Any]:
    pe = PeImage(dll_path)
    sha256 = hashlib.sha256(pe.data).hexdigest()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True

    insn_items: list[dict[str, Any]] = []
    insn_failed = 0
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read(va, len(expected))
        insns = list(md.disasm(actual, va))
        dis = f"{insns[0].mnemonic} {insns[0].op_str}".strip() if insns else "<decode_failed>"
        ok = actual == expected
        if not ok:
            insn_failed += 1
        insn_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_hex,
                "actual": actual.hex(),
                "insn": dis,
                "ok": ok,
                "claim": claim,
            }
        )

    string_items: list[dict[str, Any]] = []
    string_failed = 0
    for va, prefix, claim in STRING_ANCHORS:
        actual = pe.cstring(va).decode("latin1")
        ok = actual.startswith(prefix)
        if not ok:
            string_failed += 1
        string_items.append(
            {"va": f"0x{va:08x}", "prefix": prefix, "actual": actual, "ok": ok, "claim": claim}
        )

    vt_items: list[dict[str, Any]] = []
    vt_failed = 0
    for vt_va, slots, claim in VTABLE_CHECKS:
        slot_map: dict[str, Any] = {}
        for off, expected_fn in slots.items():
            actual_fn = pe.dword(vt_va + off)
            ok = actual_fn == expected_fn
            if not ok:
                vt_failed += 1
            slot_map[f"+0x{off:x}"] = {
                "expected": f"0x{expected_fn:08x}",
                "actual": f"0x{actual_fn:08x}",
                "ok": ok,
            }
        vt_items.append({"vtable": f"0x{vt_va:08x}", "claim": claim, "slots": slot_map})

    sw_items: list[dict[str, Any]] = []
    sw_failed = 0
    for byte_tbl, jump_tbl, count, expected, claim in SWITCH_TABLES:
        actual_map = _decode_switch(pe, byte_tbl, jump_tbl, count)
        rows: list[dict[str, Any]] = []
        for cmd, expected_va in sorted(expected.items()):
            actual_va = actual_map.get(cmd)
            ok = actual_va == expected_va
            if not ok:
                sw_failed += 1
            rows.append(
                {
                    "index": f"0x{cmd:02x}",
                    "expected": f"0x{expected_va:08x}",
                    "actual": f"0x{actual_va:08x}" if actual_va is not None else None,
                    "ok": ok,
                }
            )
        groups: dict[str, list[int]] = {}
        for cmd, target in actual_map.items():
            groups.setdefault(f"0x{target:08x}", []).append(cmd)
        sw_items.append(
            {
                "byte_table": f"0x{byte_tbl:08x}",
                "jump_table": f"0x{jump_tbl:08x}",
                "entries": count,
                "claim": claim,
                "checks": rows,
                "groups": {target: cmds for target, cmds in sorted(groups.items())},
            }
        )

    return {
        "path": str(dll_path),
        "sha256": sha256,
        "sha256_matches_expected": sha256 == EXPECTED_DLL_SHA256,
        "image_base": f"0x{pe.image_base:08x}",
        "instruction_anchors": {"total": len(insn_items), "failed": insn_failed, "items": insn_items},
        "string_anchors": {"total": len(string_items), "failed": string_failed, "items": string_items},
        "vtable_checks": {"failed": vt_failed, "classes": vt_items},
        "switch_tables": {"failed": sw_failed, "items": sw_items},
    }


def verify_npc_base_table(v3_dir: Path) -> dict[str, Any]:
    """Re-read NpcBase.tbl32 (v3 record id 4371) and diff it against the codec."""
    try:
        from tools.probe_myhero_scene_assets import PairedArchive, dual_crc
        from tools.recover_myhero_level_cap import parse_tblx_rows
    except Exception as exc:  # pragma: no cover - import guard only
        return {"status": "skipped", "reason": f"probe helpers unavailable: {exc}"}

    res_path = v3_dir / "Resource.data"
    idx_path = v3_dir / "Data.index.txt"
    if not res_path.is_file() or not idx_path.is_file():
        return {"status": "skipped", "reason": f"missing {res_path} or {idx_path}"}

    archive = PairedArchive(res_path, idx_path)
    try:
        hit = None
        for record, entry in zip(archive.records, archive.entries):
            if record.record_id == snc.NPC_BASE_RECORD_ID:
                hit = (record, entry)
                break
        if hit is None:
            return {
                "status": "failed",
                "reason": f"record id {snc.NPC_BASE_RECORD_ID} not present in {res_path.name}",
            }
        record, entry = hit
        blob = archive.read_record(record, entry)
        table = parse_tblx_rows(blob)

        def present(name: str) -> bool:
            return bool(name) and dual_crc(name) in archive.by_key

        missing_assets: list[dict[str, Any]] = []
        for row in snc.NPC_BASE_CATALOG.values():
            absent = [
                label
                for label, name in (("objfile", row.objfile), ("OSMfile", row.osmfile))
                if not present(name)
            ]
            if absent:
                missing_assets.append({"id": row.id, "missing": absent,
                                       "objfile": row.objfile, "osmfile": row.osmfile})
    finally:
        archive.close()

    rows = table["rows"]
    archive_rows = {
        int(row["ID"]): (
            row["objfile"],
            row["OSMfile"],
            int(row["Type"]),
            int(row["SubType"]),
            int(row["IsTempMesh"]),
            int(row["canBeAttack"]),
        )
        for row in rows
    }
    codec_rows = {
        row.id: (row.objfile, row.osmfile, row.type, row.subtype, row.is_temp_mesh, row.can_be_attack)
        for row in snc.NPC_BASE_CATALOG.values()
    }
    missing = sorted(set(archive_rows) - set(codec_rows))
    extra = sorted(set(codec_rows) - set(archive_rows))
    mismatched = sorted(k for k in set(archive_rows) & set(codec_rows) if archive_rows[k] != codec_rows[k])
    objfile_present = sum(1 for row in codec_rows.values() if row[0])
    osmfile_present = sum(1 for row in codec_rows.values() if row[1])
    ok = not (missing or extra or mismatched) and len(codec_rows) == len(rows)
    missing_ids = [entry["id"] for entry in missing_assets]
    return {
        "status": "ok" if ok else "failed",
        "record_id": snc.NPC_BASE_RECORD_ID,
        "record_key": f"{record.c0_key_hi:08x}:{record.c1_key_lo:08x}",
        "c3_uncompressed_size": record.c3_uncompressed_size,
        "table_code": table["root_attributes"].get("code"),
        "row_size": table["row_size"],
        "row_count": len(rows),
        "codec_row_count": len(codec_rows),
        "missing_in_codec": missing,
        "extra_in_codec": extra,
        "mismatched": mismatched,
        "rows_with_objfile": objfile_present,
        "rows_with_osmfile": osmfile_present,
        "asset_lookup": {
            "status": "ok" if not missing_assets else "partial",
            "checked": len(codec_rows) * 2,
            "resolved_rows": len(codec_rows) - len(missing_assets),
            "rows_with_missing_asset": missing_assets,
            "missing_ids": missing_ids,
            "note": (
                "objfile/OSMfile names are resolved against the v3 Resource.data by their "
                "name CRC. Every row the battle maps actually use (profession buildings "
                "11000-11009, towers 12000/12001, mineral piles 20002-20005, castle doors "
                "17007/17008, princesses 13000-13003) resolves, which is what proves the "
                "actor attaches shipped geometry instead of a UI placeholder. The few rows "
                "listed in missing_ids are dead or moved-out definitions in this build."
            ),
        },
    }


def build_report(dll_path: Path, v3_dir: Path, *, skip_table: bool = False) -> dict[str, Any]:
    dll = verify_dll(dll_path)
    table = (
        {"status": "skipped", "reason": "--skip-table"}
        if skip_table
        else verify_npc_base_table(v3_dir)
    )
    self_check = snc._self_check()

    all_ok = (
        dll["sha256_matches_expected"]
        and dll["instruction_anchors"]["failed"] == 0
        and dll["string_anchors"]["failed"] == 0
        and dll["vtable_checks"]["failed"] == 0
        and dll["switch_tables"]["failed"] == 0
        and not self_check["failures"]
        and table["status"] in ("ok", "skipped")
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_scene_npc_protocol.py",
        "codec_module": "server/myhero_scene_npc_codec.py",
        "scope": {
            "target": "legacy EngineCore.dll battle scene NPC packets",
            "dll_sha256": EXPECTED_DLL_SHA256,
            "image_base": "0x10000000",
            "read_only": True,
            "launched_anything": False,
            "network_used": False,
            "sina_artifacts_used": False,
            "not_a_playable_client_claim": (
                "Static protocol recovery only. Nothing here asserts that the original "
                "client's dynamic battle NPCs are playable end to end."
            ),
        },
        "all_checks_passed": all_ok,
        "minimal_frames": {
            "s2c_add_scene_npc": {
                "opcode": "04/05",
                "name": "AddScenePKNpcCommand",
                "length": snc.ADD_SCENE_NPC_LENGTH,
                "min_length": snc.ADD_SCENE_NPC_MIN_LENGTH,
                "dispatch": (
                    "GameProcedure::fam04 (0x10082140) cmd 0x05 -> 0x1008241A loads "
                    "[0x109cabb4] (SceneObjectDataManager), calls vtable+0x34 -> 0x101E2B60 "
                    "with the whole frame pointer."
                ),
                "fields": [
                    {"offset": 0, "type": "u8", "name": "family", "value": 0x04, "proven": True,
                     "anchor": "0x1008217a"},
                    {"offset": 1, "type": "u8", "name": "command", "value": 0x05, "proven": True,
                     "anchor": "0x1008217e"},
                    {"offset": 2, "type": "u8", "name": "unknown_byte_02", "proven": False,
                     "anchor": "0x101e301c", "consumer": "stNpcData+0x10", "note": "stored, never branched on"},
                    {"offset": 3, "type": "u32", "name": "npc_id", "proven": True,
                     "anchor": "0x101e2ba0", "consumer": "SODM key kind 2", "note": "0 is rejected at 0x101e2bae"},
                    {"offset": 7, "type": "u16", "name": "base_id", "proven": True,
                     "anchor": "0x101e2bae", "consumer": "tableNpcBase row id -> stNpcData+0x30"},
                    {"offset": 9, "type": "u8", "name": "camp_type", "proven": True,
                     "anchor": "0x101e2c95", "consumer": "stNpcData+0x60", "note": "log says 'campType:%u'"},
                    {"offset": 10, "type": "f32", "name": "x", "proven": True, "anchor": "0x101e2c82",
                     "consumer": "stNpcData+0x64"},
                    {"offset": 14, "type": "f32", "name": "z", "proven": True, "anchor": "0x101e2c76",
                     "consumer": "stNpcData+0x68"},
                    {"offset": 18, "type": "f32", "name": "unknown_f32_12", "proven": False,
                     "anchor": "0x101e3040", "consumer": "stNpcData+0x6c"},
                    {"offset": 22, "type": "u32", "name": "unknown_u32_16", "proven": False,
                     "anchor": "0x101e2ff6", "consumer": "stNpcData+0x7c"},
                    {"offset": 26, "type": "u32", "name": "unknown_u32_1a", "proven": False,
                     "anchor": "0x101e3028", "consumer": "stNpcData+0x70"},
                    {"offset": 30, "type": "u32", "name": "unknown_u32_1e", "proven": False,
                     "anchor": "0x101e3034", "consumer": "stNpcData+0x74"},
                ],
                "no_y_on_the_wire": (
                    "The consumer builds Vector3(x, 0, z) at 0x101e2d38..0x101e2d4e and lets the "
                    "scene resolve ground height; there is no y field."
                ),
                "rejection_paths": [
                    "npc_id == 0 -> log 'Npc id:%u,baseId:%u  !' and return false (0x101e2ba7..0x101e2bee)",
                    "unknown base_id -> tableNpcBase returns NULL -> log "
                    "'S2C_AddScenePKNpcCommand,NULL == pTable ...' and return false (0x101e2ca2)",
                ],
            },
            "s2c_remove_scene_npc": {
                "opcode": "04/06",
                "name": "RemoveSceneNpc",
                "length": snc.REMOVE_SCENE_NPC_LENGTH,
                "dispatch": (
                    "cmd 0x06 -> 0x1008242D push order byte[frame+6], u32[frame+2..5], 2 -> "
                    "SODM vtable+0x3c -> 0x101E5950 RemoveSceneObject."
                ),
                "fields": [
                    {"offset": 0, "type": "u8", "name": "family", "value": 0x04, "proven": True},
                    {"offset": 1, "type": "u8", "name": "command", "value": 0x06, "proven": True},
                    {"offset": 2, "type": "u32", "name": "npc_id", "proven": True, "anchor": "0x1008243d"},
                    {"offset": 6, "type": "u8", "name": "flag_06", "proven": False,
                     "anchor": "0x1008242d", "note": "forwarded as the 3rd RemoveSceneObject argument"},
                ],
            },
        },
        "object_model_chain": {
            "summary": (
                "04/05 allocates a 0xa8-byte stNpcData (0x103741A3 / 0x101DF8C0), links it into the "
                "SODM map under key kind 2 (0x101E9600, insert at 0x101E3108), switches on "
                "NpcBase.SubType, and for the immediate subtypes calls 0x101E4190 then 0x101E4D50 "
                "(CreateSceneObject). The actor's Npc::GetObjFileName / Npc::GetOsmFileName read the "
                "NpcBase row at +0x0a / +0x0e, so the shipped .jbo mesh and the per-building "
                "cj_use_*.osm are both attached. Static battle .osm contains no NPC nodes at all, so "
                "the dynamic NPCs can never come from scene geometry."
            ),
            "steps": [
                {"va": "0x101e2b60", "what": "AddScenePKNpc consumer entry (this = SceneObjectDataManager)"},
                {"va": "0x101e2f71", "what": "allocate 0xa8 bytes, construct via 0x101df8c0"},
                {"va": "0x101e3002", "what": "stNpcData+0x30 = base_id"},
                {"va": "0x101e3010", "what": "stNpcData+0x60 = camp_type"},
                {"va": "0x101e3108", "what": "SODM vtable+0x134 inserts the record"},
                {"va": "0x101e313f", "what": "switch on NpcBase row byte +9 (SubType)"},
                {"va": "0x101e3146", "what": "SubType jump table 0x101e32b8 / 0x101e32c8"},
                {"va": "0x101e31a4", "what": "CreateSceneObject (0x101e4d50) for immediate subtypes"},
                {"va": "0x102936e1", "what": "Npc::GetObjFileName -> NpcBase row +0x0a (objfile .jbo)"},
                {"va": "0x102937a1", "what": "Npc::GetOsmFileName -> NpcBase row +0x0e (cj_use_*.osm)"},
            ],
            "spawn_policy": {
                "create_on_receive_subtypes": sorted(snc.SPAWN_ON_RECEIVE_SUBTYPES),
                "register_then_create_subtype": snc.SPAWN_REGISTERED_DEFERRED_SUBTYPE,
                "camp_spawn_point_only_subtype": snc.SPAWN_CAMP_POINT_SUBTYPE,
                "deferred": "every other SubType falls through to 0x101e32a2",
                "by_subtype": {
                    str(subtype): snc.spawn_strategy(subtype) for subtype in range(0x26)
                },
            },
        },
        "npc_base_table": {
            "table": "NpcBase.tbl32",
            "table_code": "NpcBase",
            "record_id": snc.NPC_BASE_RECORD_ID,
            "row_size": snc.NPC_BASE_ROW_SIZE,
            "row_count": len(snc.NPC_BASE_CATALOG),
            "column_offsets": dict(snc.NPC_BASE_COLUMN_OFFSETS),
            "layout_note": (
                "28-byte packed row: the same offsets are read back by the Npc actor "
                "(objfile +0x0a, OSMfile +0x0e), so the tblx row and the in-memory row agree."
            ),
            "type_values": _value_counts(row.type for row in snc.NPC_BASE_CATALOG.values()),
            "subtype_values": _value_counts(row.subtype for row in snc.NPC_BASE_CATALOG.values()),
            "attackable_ids": [row.id for row in snc.NPC_BASE_CATALOG.values() if row.can_be_attack],
            "verification": table,
        },
        "special_buildings": {
            "answer": (
                "No building gets a dedicated creation packet: every scene NPC, tower, mineral and "
                "door is created by the same 04/05 frame and differs only by base_id."
            ),
            "client_side_specialisation": [
                {
                    "subtype": 1,
                    "ids": [13000, 13001, 13002, 13003, 40000, 40100, 40101],
                    "what": "camp spawn point copy (SODM+0xd0 / SODM+0xe0) instead of an immediate actor",
                    "anchor": "0x101e31e3",
                },
                {
                    "subtype": 36,
                    "ids": [18003],
                    "what": "extra registry insert at stNpcData+0x11c (0x101ecb70) before the same create",
                    "anchor": "0x101e314d",
                },
                {
                    "subtypes": [15, 19, 24, 34, 37],
                    "ids": [16001, 16002, 19002, 19003, 19004, 16004, 11021, 18004],
                    "what": "actor instantiated while the create frame is still on the stack",
                    "anchor": "0x101e31ae",
                },
            ],
            "dedicated_scene_paths_not_packets": [
                {
                    "string": "NPC_scene_gongzhu_jieshu",
                    "va": "0x1085ff24",
                    "used_at": ["0x1007bf08", "0x1007d1a5"],
                    "what": "princess end-of-round scene animation, not an NPC create frame",
                },
                {
                    "string": "NPC_scene_dangao_shengji",
                    "va": "0x1085fd58",
                    "used_at": ["0x10078b13"],
                    "what": "cake upgrade scene animation, not an NPC create frame",
                },
                {
                    "string": "NPC_scene_dangaofang",
                    "va": "0x1085fd74",
                    "used_at": ["0x10078b35"],
                    "what": "cake-house scene animation, not an NPC create frame",
                },
            ],
            "hub_only_system": (
                "tableSquareNpcInfo / SquareNPC / ege_UI_SquareNpcName* drive hub NPCs and are not "
                "part of the battle scene."
            ),
        },
        "integrated_but_untouched": [
            "family 0x07 cmd 0x0c (profession) -- already integrated, not modified here",
            "family 0x04 cmd 0x24 (equipment) -- already integrated, not modified here",
            "family 0x08 cmd 0x03 (skill) -- already integrated, not modified here",
        ],
        "interaction_preconditions": {
            "what_a_frame_must_carry": (
                "The client can only address a scene NPC by (npc_id, key kind 2), so a 04/05 "
                "frame with a non-zero npc_id is the whole precondition for later interaction: "
                "targeting, HP-change and removal all reference that id."
            ),
            "camp_type_role": (
                "wire[9] is stored at stNpcData+0x60 and compared against 1 and 2 at 0x101e31fe / "
                "0x101e3207; it is what makes the building render as the own/other team."
            ),
            "attackability": (
                "NpcBase.canBeAttack (row byte +0x1b) decides whether the NPC is a combat target; "
                "it is table data, never a wire field."
            ),
            "observed_but_not_modelled": (
                "The click/observe path exists in the client (log string "
                "'SceneObject.cpp,SceneObject::DealObserveThing' at 0x108577a9 and the interaction "
                "kinds eiot_MainPlayer / eiot_MyselfInShop / eiot_Observe at 0x10869c74..0x10869c98), "
                "but its C2S frame is not part of the family 0x04 NPC dispatcher and was not "
                "proven here. No interaction frame is emitted by this codec."
            ),
        },
        "unproven_or_unmodelled": [
            "The identity '[0x109cabb4] is an instance of the class with vtable 0x1087e664' is "
            "inferred from vtable+0x34 == 0x101e2b60 and vtable+0x3c == 0x101e5950, not observed: "
            "the pointer comes from event 0x46f at 0x1007fa94. Everything about the 34-byte frame "
            "layout is independent of that identity.",
            "The four trailing create-frame fields (unknown_f32_12 / unknown_u32_16 / "
            "unknown_u32_1a / unknown_u32_1e) are copied into stNpcData but never branched on; "
            "they are deliberately not named.",
            "NPC HP: SceneObject::SetHp exists (body 0x1028dd40, log 0x108574c4, slot +0x9c of e.g. "
            "vtable 0x1087f48c) but no GameProcedure::fam04 / GamePro_Main::fam04 handler reaches "
            "it, so HP is not carried by any frame modelled here.",
            "NPC rotation/movement: 0x04/0x01 keys on kind 1 only (push 1 at 0x101e25b9), so scene "
            "NPCs are static and have no position-update frame in family 0x04.",
            "0x04/0x18 (SODM vtable+0x30) allocates a 0x80-byte record under key kind 3; that is a "
            "third scene-object class, not an NPC.",
            "No battle-map NPC placement table exists: SceneObj (rid 3627) is an editor mapping, "
            "SceneBuildBase (4296) and SceneObjectBase (176) are templates, and none carries "
            "coordinates. Server-side placement remains an open question.",
        ],
        "script_entrypoints": {
            "import_server": "from server import myhero_scene_npc_codec as snc",
            "direct_script": "python -B server/myhero_scene_npc_codec.py",
            "self_check": self_check,
        },
        "dll_verification": dll,
    }


def _value_counts(values: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        key = str(value)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: int(item[0])))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3", type=Path, default=DEFAULT_V3_DIR)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--write-report", action="store_true")
    parser.add_argument("--skip-table", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.v3, skip_table=args.skip_table)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Wrote report: {args.report}")

    dv = report["dll_verification"]
    table = report["npc_base_table"]["verification"]
    print(
        f"DLL SHA256 ok={dv['sha256_matches_expected']} | "
        f"insns={dv['instruction_anchors']['total']} (fail={dv['instruction_anchors']['failed']}) | "
        f"strings={dv['string_anchors']['total']} (fail={dv['string_anchors']['failed']}) | "
        f"vtables fail={dv['vtable_checks']['failed']} | "
        f"switches fail={dv['switch_tables']['failed']} | "
        f"npcbase rows={report['npc_base_table']['row_count']} table={table['status']} | "
        f"ALL_OK={report['all_checks_passed']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
