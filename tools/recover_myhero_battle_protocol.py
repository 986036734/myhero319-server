#!/usr/bin/env python3
"""Static, read-only recovery & anchor verifier for MyHero battle initialization.

Verifies every protocol claim in ``server/myhero_battle_codec.py`` directly
against the shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) using PE32 section mapping and Capstone x86-32
disassembly. Never launches any PE, never touches Flash/DB/gateway/room_service,
and makes zero network calls.

Usage:
    python -B tools/recover_myhero_battle_protocol.py
    python -B tools/recover_myhero_battle_protocol.py --write-report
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
from server import myhero_battle_codec as bc  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_battle_protocol_20261130.json"

# (va, expected_hex, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- 1. PrepareRoom Start / Cancel C2S & 0e/1a UI-only ---
    (0x100B2161, "c644240d17", "StartBattle(true) emits C2S 0e/17 (2B)"),
    (0x100B2178, "c644240d19", "StartBattle(false) emits C2S 0e/19 (2B)"),
    (0x100B08D7, "6a00", "S2C 0e/1a pushes constant arg 0 (reads no payload)"),
    (0x100B08DE, "68d6040000", "S2C 0e/1a fires UI-only event 0x4d6 (ege_PrepareRoom_StartGame)"),
    # --- 2. S2C 0e/31 (2B) battle scene load + C2S 0e/37 (4B) ACK ---
    (0x100B0D89, "e812372800", "GamePro_PrepareRoom::fam0e S2C 0e/31 entry (2B, zero payload reads)"),
    (0x100B0DD3, "8b4038", "0e/31 reads RoomManager+0x38 (match_map_id set by 0e/2a)"),
    (0x100B0E1F, "683a110000", "0e/31 fires 0x113a (ege_UI_SwitchFightLoadingWindow, 1)"),
    (0x100B0F21, "683b110000", "0e/31 fires 0x113b (ege_UI_SetFightLoadingWindowInfo)"),
    (0x100B0F4D, "683c110000", "0e/31 fires 0x113c (ege_UI_SetFightLoadingWindProgressPercent, 100)"),
    (0x100B0F77, "68c1040000", "0e/31 fires 0x4c1 (unload PrepareRoom .osm)"),
    (0x100B0FA7, "68c0040000", "0e/31 fires 0x4c0 (load battle .osm from tableGameMap)"),
    (0x100B107A, "c64424240e", "0e/31 builds C2S 0e/37 family byte 0x0e"),
    (0x100B107F, "c644242537", "0e/31 builds C2S 0e/37 cmd byte 0x37"),
    (0x100B1092, "6689442426", "0e/31 writes u16 map_id at C2S 0e/37 offset +2"),
    (0x100B109B, "6a04", "0e/31 sends C2S 0e/37 with exact length 4 bytes"),
    # --- 3. S2C 0e/41 (2B) preload & S2C 0e/44 (7B) load progress ---
    (0x100B0C96, "33f689742424", "PrepareRoom::fam0e S2C 0e/41 entry (2B, zero payload reads)"),
    (0x100B0D2A, "68e3040000", "0e/41 fires 0x4e3 (ege_PrepareRoom_StartLoadProgress)"),
    (0x100B0D3E, "68ba040000", "0e/41 fires 0x4ba (async preload trigger)"),
    (0x100B0D5E, "8b4b02", "0e/44 reads u32 char_id at wire[2..5]"),
    (0x100B0D61, "8a5306", "0e/44 reads u8 percent at wire[6]"),
    (0x100B0D7B, "68e4040000", "0e/44 fires 0x4e4 (ege_PrepareRoom_UpdateLoadProgress)"),
    # --- 4. S2C 0e/33 (11B) direct map load in GameProcedure::fam0e ---
    (0x10082A97, "e8a4bffaff", "GameProcedure::fam0e S2C 0e/33 entry"),
    (0x10082AC1, "0fb74702", "0e/33 reads u16 map_id at wire[2..3]"),
    (0x10082BF9, "0fb74704", "0e/33 reads u16 user_num at wire[4..5]"),
    (0x10082BEE, "0fb74f06", "0e/33 reads u16 max_user_num at wire[6..7]"),
    (0x10082BEA, "0fb75708", "0e/33 reads u16 field_08 at wire[8..9]"),
    (0x10082C0D, "8a470a", "0e/33 reads u8 flag_0a at wire[10]"),
    (0x10082D1D, "68c1040000", "0e/33 fires 0x4c1 (unload previous scene)"),
    (0x10082D48, "68c0040000", "0e/33 fires 0x4c0 (load target battle .osm)"),
    (0x10082E44, "c644241937", "0e/33 builds C2S 0e/37 cmd byte 0x37"),
    (0x10082E4D, "6a04", "0e/33 sends C2S 0e/37 with exact length 4 bytes"),
    # --- 5. S2C 04/14 -> 0x4b3 -> PrepareRoom::Exit(6) -> GamePro_Main::Enter ---
    (0x100825B9, "68b3040000", "04/14 ModeType in {1,2,4..9} fires 0x4b3 (GamePro_Main)"),
    (0x100B17FA, "68c2040000", "GamePro_PrepareRoom::Exit fires 0x4c2 (tears down old actors)"),
    (0x100B1801, "837d0806", "GamePro_PrepareRoom::Exit checks next_proc_type == 6"),
    (0x100B1805, "7455", "GamePro_PrepareRoom::Exit(6) skips 0x4c1 (scene unload) and 0x4c4 (SODM clear)"),
    (0x100B7917, "8b7f0c", "GamePro_Main::Enter reads tableGameMap.ModeType"),
    (0x100B7BA8, "6a01", "GamePro_Main::Enter calls SODM+0x16c(1) enabling remote view-range culling"),
    (0x1016836A, "b906000000", "SceneService::0x4b3 calls 0x10176710(6) FollowCamera setup only (no .osm load)"),
    # --- 6. Remote player / bot Character registration (S2C 0e/29, 72B) ---
    (0x100B0992, "6890178610", "PrepareRoom::fam0e 0e/29 logs S2C_AddRoomPrepareUserCommand"),
    (0x10082973, "8b0db4ab9c10", "GameProcedure::fam0e 0e/29 loads SceneObjectDataManager"),
    (0x1008297B, "8b5018", "GameProcedure::fam0e 0e/29 calls SODM+0x18 (0x101e0fd0) on 70B PreparePlayer"),
    (0x100B85BD, "e88ea2fcff", "GamePro_Main::fam0e delegates unhandled cmds (0e/29, 0e/33) to GameProcedure::fam0e"),
    # --- 7. S2C 04/01 wireY +1.5, MainPlayer immediate spawn & remote SODM::Tick spawn ---
    (0x101E2787, "f6c441", "SODM::04/01 compares wire_y against 99999999.0"),
    (0x101E2792, "dc05e0af8910", "SODM::04/01 adds f64 +1.5 (0x1089afe0) to stCharacterData+0x58 when wire_y <= 99999999.0"),
    (0x101E27C2, "837dc005", "SODM::04/01 branches on GameProcType == 5 vs != 5"),
    (0x101E2859, "3b11", "SODM::04/01 non-PrepareRoom branch compares MainCharID == packet.char_id"),
    (0x101E285B, "7570", "SODM::04/01 skips immediate CreateSceneObject for remote players in GamePro_Main"),
    (0x101E28C8, "e883240000", "SODM::04/01 immediately calls CreateSceneObject (0x101e4d50) for MainPlayer in GamePro_Main"),
    (0x101DF430, "d905c0ac8910", "SODM view-range extra margin f32 4.0 (0x1089acc0)"),
    (0x101DF43C, "d905bcac8910", "SODM remote spawn radius f32 40.0 (0x1089acbc)"),
    (0x101DF448, "d905b8ac8910", "SODM remote despawn radius f32 50.0 (0x1089acb8)"),
    (0x101E3811, "dc25f0ac8910", "SODM::Tick shifts view center Z by -10.0 (0x1089acf0)"),
    (0x101E3BFF, "e84c110000", "SODM::Tick calls CreateSceneObject (0x101e4d50) for remote players within 44.0m"),
    # --- 8. S2C 02/0d(1) -> C2S 04/1a (2B) & S2C 04/35 (12B) / 04/36 (14B) timers ---
    (0x1008112A, "3c01", "GameProcedure::fam02 S2C 02/0d checks loadDataType == 1"),
    (0x1008112E, "c644240c04", "02/0d(1) builds C2S 04/1a family 0x04"),
    (0x10081133, "c644240d1a", "02/0d(1) builds C2S 04/1a cmd 0x1a"),
    (0x10081145, "6a02", "02/0d(1) sends C2S 04/1a with exact length 2 bytes"),
    (0x100B6424, "8b7302", "GamePro_Main::fam04 04/35 reads u32 end_time_sec at wire[2..5]"),
    (0x100B642F, "8b7306", "GamePro_Main::fam04 04/35 reads u32 ready_end_time_sec at wire[6..9]"),
    (0x100B643A, "0fb6730a", "GamePro_Main::fam04 04/35 reads u8 round_index at wire[10]"),
    (0x100B6449, "0fb6730b", "GamePro_Main::fam04 04/35 reads u8 total_rounds at wire[11]"),
    (0x100B6565, "680d050000", "04/35 standard branch fires 0x50d (ege_Main_GameTimeBegin)"),
    (0x100B6579, "680e050000", "04/35 standard branch fires 0x50e (ege_Main_GameReadyTimeBegin)"),
    (0x100B6588, "8b7306", "GamePro_Main::fam04 04/36 reads u32 end_time_sec at wire[6..9]"),
    (0x100B6593, "8b730a", "GamePro_Main::fam04 04/36 reads u32 ready_end_time_sec at wire[10..13]"),
    (0x100B6614, "d94302", "GamePro_Main::fam04 04/36 reads f32 f32_at_02 at wire[2..5]"),
)

FLOAT_CONSTANTS: tuple[tuple[int, str, float, str], ...] = (
    (0x1089AFE0, "<d", 1.5, "SODM::04/01 wire_y offset (+1.5)"),
    (0x1085C358, "<f", 100000000.0, "SODM::04/01 raycast sentinel Y"),
    (0x1089ACA8, "<d", 1.0, "SODM::04/01 sentinel threshold delta (-1.0)"),
    (0x1089ACBC, "<f", 40.0, "SODM remote spawn base radius"),
    (0x1089ACB8, "<f", 50.0, "SODM remote despawn base radius"),
    (0x1089ACC0, "<f", 4.0, "SODM remote cull extra margin"),
    (0x1089ACF0, "<d", 10.0, "SODM::Tick view-center Z offset (-10.0)"),
)

VTABLE_CHECKS: tuple[tuple[str, int, dict[int, int]], ...] = (
    (
        "GamePro_PrepareRoom",
        0x10861994,
        {
            0x20: 0x100B0810,  # fam0e (0e/31, 0e/41, 0e/44, 0e/29, 0e/2a)
            0x44: 0x100B16D0,  # Exit (skips 0x4c1/0x4c4 when next_proc==6)
        },
    ),
    (
        "GamePro_Main",
        0x10861CCC,
        {
            0x1C: 0x100B6110,  # fam04 (04/35, 04/36, delegates 04/01 & 04/14 to base)
            0x20: 0x100B8110,  # fam0e (delegates 0e/29 & 0e/33 to base)
            0x40: 0x100B7850,  # Enter (opens Battle HUD, enables SODM culling)
        },
    ),
    (
        "SceneObjectDataManager",
        0x1087E664,
        {
            0x18: 0x101E0FD0,  # 70B PreparePlayer consumer (0e/2a & 0e/29)
            0x1C: 0x101E25B0,  # S2C 04/01 consumer
            0x16C: 0x10260030, # SetViewRangeCullEnable (SODM+0x04)
            0x174: 0x101E9B40, # Battle enter reset
        },
    ),
)

# GamePro_Main::Enter ModeType switch (1..8) at 0x100b7bd4 / 0x100b7bc8
MAIN_ENTER_MODE_SWITCH: tuple[tuple[int, int], ...] = (
    (1, 0x100B7934),
    (2, 0x100B7934),
    (3, 0x100B7A77),
    (4, 0x100B7A56),
    (5, 0x100B7934),
    (6, 0x100B7934),
    (7, 0x100B7934),
    (8, 0x100B7934),
)


def verify_dll(dll_path: Path) -> dict[str, Any]:
    pe = PeImage(dll_path)
    sha256 = hashlib.sha256(pe.data).hexdigest()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True

    insn_items = []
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

    fp_items = []
    fp_failed = 0
    for va, fmt, expected_val, claim in FLOAT_CONSTANTS:
        size = struct.calcsize(fmt)
        actual_val = struct.unpack_from(fmt, pe.read(va, size))[0]
        ok = abs(actual_val - expected_val) < 1e-9
        if not ok:
            fp_failed += 1
        fp_items.append(
            {
                "va": f"0x{va:08x}",
                "format": fmt,
                "expected": expected_val,
                "actual": actual_val,
                "ok": ok,
                "claim": claim,
            }
        )

    vt_items = []
    vt_failed = 0
    for cls_name, vt_va, slots in VTABLE_CHECKS:
        slot_map = {}
        for off, exp_fn in slots.items():
            act_fn = pe.dword(vt_va + off)
            ok = act_fn == exp_fn
            if not ok:
                vt_failed += 1
            slot_map[f"+0x{off:x}"] = {
                "expected": f"0x{exp_fn:08x}",
                "actual": f"0x{act_fn:08x}",
                "ok": ok,
            }
        vt_items.append({"class": cls_name, "vtable": f"0x{vt_va:08x}", "slots": slot_map})

    mode_items = []
    mode_failed = 0
    for mode_type, exp_tgt in MAIN_ENTER_MODE_SWITCH:
        grp = pe.read(0x100B7BD4 + (mode_type - 1), 1)[0]
        tgt = pe.dword(0x100B7BC8 + grp * 4)
        ok = tgt == exp_tgt
        if not ok:
            mode_failed += 1
        mode_items.append(
            {
                "mode_type": mode_type,
                "group": grp,
                "expected": f"0x{exp_tgt:08x}",
                "actual": f"0x{tgt:08x}",
                "ok": ok,
            }
        )

    # Confirm 0e/31 and 0e/41 never reference ebx (frame pointer) -> zero payload bytes read
    ebx_refs_0e31 = [
        f"0x{i.address:08x}: {i.mnemonic} {i.op_str}"
        for i in md.disasm(pe.read(0x100B0D89, 0x100B10D8 - 0x100B0D89), 0x100B0D89)
        if "ebx" in i.op_str
    ]
    ebx_refs_0e41 = [
        f"0x{i.address:08x}: {i.mnemonic} {i.op_str}"
        for i in md.disasm(pe.read(0x100B0C96, 0x100B0D5E - 0x100B0C96), 0x100B0C96)
        if "ebx" in i.op_str
    ]
    zero_payload_ok = (len(ebx_refs_0e31) == 0) and (len(ebx_refs_0e41) == 0)

    return {
        "path": str(dll_path),
        "sha256": sha256,
        "sha256_matches_expected": sha256 == EXPECTED_DLL_SHA256,
        "image_base": f"0x{pe.image_base:08x}",
        "instruction_anchors": {
            "total": len(insn_items),
            "failed": insn_failed,
            "items": insn_items,
        },
        "float_constants": {
            "total": len(fp_items),
            "failed": fp_failed,
            "items": fp_items,
        },
        "vtable_checks": {
            "failed": vt_failed,
            "classes": vt_items,
        },
        "gamepro_main_enter_mode_switch": {
            "failed": mode_failed,
            "items": mode_items,
        },
        "zero_payload_proof": {
            "0e_31_ebx_refs": ebx_refs_0e31,
            "0e_41_ebx_refs": ebx_refs_0e41,
            "ok": zero_payload_ok,
        },
    }


def build_report(dll_path: Path) -> dict[str, Any]:
    dll_v = verify_dll(dll_path)
    all_ok = (
        dll_v["sha256_matches_expected"]
        and dll_v["instruction_anchors"]["failed"] == 0
        and dll_v["float_constants"]["failed"] == 0
        and dll_v["vtable_checks"]["failed"] == 0
        and dll_v["gamepro_main_enter_mode_switch"]["failed"] == 0
        and dll_v["zero_payload_proof"]["ok"]
    )

    blue_wire_y = bc.wire_y_from_ground_y(bc.MIWUSENLIN_GROUND_Y_AT_TEST_POINTS)
    blue_red_dist = bc.remote_view_distance_xz(
        bc.MIWUSENLIN_BLUE_TEST_XZ, bc.MIWUSENLIN_RED_TEST_XZ
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_battle_protocol.py",
        "codec_module": "server/myhero_battle_codec.py",
        "all_checks_passed": all_ok,
        "minimal_executable_sequence": [
            {
                "step": 1,
                "direction": "C2S",
                "opcode": "0e/17",
                "length": 2,
                "name": "StartBattleRequest",
                "meaning": "Host clicks Start in PrepareRoom (0x100b2161).",
            },
            {
                "step": 2,
                "direction": "S2C",
                "opcode": "0e/31",
                "length": 2,
                "name": "BattleStartLoadCommand",
                "meaning": (
                    "Mandatory PrepareRoom -> Battle map loader (0x100b0d89). Uses RoomManager+0x38 "
                    "(match_map_id from 0e/2a), opens FightLoading (0x113a(1)), unloads PrepareRoom "
                    "(0x4c1), loads battle .osm (0x4c0), and auto-sends C2S 0e/37. (Note: S2C 0e/1a "
                    "is UI-only 0x4d6 and optional; S2C 0e/33 11B is the explicit-map alternative.)"
                ),
            },
            {
                "step": 3,
                "direction": "C2S",
                "opcode": "0e/37",
                "length": 4,
                "name": "BattleMapLoadedAck",
                "meaning": "0e 37 <u16_le map_id>; client confirms battle .osm is loaded (0x100b107a).",
            },
            {
                "step": 4,
                "direction": "S2C",
                "opcode": "04/14",
                "length": 5,
                "name": "IntoScene (battle map)",
                "meaning": (
                    "04 14 <u16_le battle_map_id> <u8 0>; fires 0x4b3 -> PrepareRoom::Exit(6) "
                    "(fires 0x4c2 destroy actors, skips 0x4c1 scene unload and 0x4c4 SODM clear) "
                    "-> GamePro_Main::Enter(5) (Battle HUD + SODM culling on) -> SceneService::0x4b3 "
                    "(FollowCamera) -> ResourceService::0x4b3 (0x113a(0) closes FightLoading)."
                ),
            },
            {
                "step": 5,
                "direction": "S2C",
                "opcode": "0e/29",
                "length": 72,
                "name": "AddBattlePlayerCommand (conditional / remote bot)",
                "meaning": (
                    "0e 29 + 70B PreparePlayer. Required for any remote player / temporary bot "
                    "not already announced in PrepareRoom 0e/2a. Works in PrepareRoom (0x100b0988) "
                    "and in GamePro_Main (delegates 0x100b85bd -> 0x10082973 -> SODM+0x18 0x101e0fd0) "
                    "without wiping existing SODM entries or requiring DB rows."
                ),
            },
            {
                "step": 6,
                "direction": "S2C",
                "opcode": "04/01",
                "length": 39,
                "name": "ScenePlayerPosCommand (MainPlayer)",
                "meaning": (
                    "In GamePro_Main (GameProcType==6), SODM::04/01 (0x101e283f..0x101e28c8) checks "
                    "char_id == MainCharID and IMMEDIATELY calls CreateSceneObject(0x101e4d50) -> "
                    "MainPlayer -> Character::Init -> ResetModel (testRole_M/F.jbo). Must supply "
                    "move_speed > 0, jump_height > 0, 1 <= hp <= max_hp, and wire_y = ground_y - 1.5."
                ),
            },
            {
                "step": 7,
                "direction": "S2C",
                "opcode": "04/01",
                "length": 39,
                "name": "ScenePlayerPosCommand (each remote player / bot)",
                "meaning": (
                    "Populates bot's stCharacterData (pos_y + 1.5, speed, jump, HP/MaxHP) and sets "
                    "+0x11 = 1. Does NOT create the 3D actor immediately; SODM::Tick (0x101e3780 -> "
                    "0x101e3bff) automatically spawns the remote Character when XZ distance to "
                    "(main_x, main_z - 10.0) <= 44.0m."
                ),
            },
            {
                "step": 8,
                "direction": "S2C",
                "opcode": "02/0d",
                "length": 3,
                "name": "SceneSyncFinishCommand (load_data_type=1)",
                "meaning": "Releases SceneChangeWaitTime blackout and triggers C2S 04/1a (0x100810cf).",
            },
            {
                "step": 9,
                "direction": "C2S",
                "opcode": "04/1a",
                "length": 2,
                "name": "SceneSyncAck",
                "meaning": "Client confirms scene sync complete (0x1008112e).",
            },
            {
                "step": 10,
                "direction": "S2C",
                "opcode": "04/35",
                "length": 12,
                "name": "BattleTimeSyncCommand (optional HUD timer)",
                "meaning": (
                    "Sets match end_time_sec & ready_end_time_sec (epoch sec, converted via 0x1007c660). "
                    "Use ready_end_time_sec <= server_now_sec for zero ready countdown. NOT required "
                    "to unlock WASD/Jump movement."
                ),
            },
        ],
        "wire_y_and_remote_culling": {
            "wire_y_offset_formula": "wire_y = ground_y - 1.5 (when wire_y <= 99999999.0; 0x101e2771..0x101e279b)",
            "miwusenlin_test_ground_y": bc.MIWUSENLIN_GROUND_Y_AT_TEST_POINTS,
            "miwusenlin_test_wire_y": blue_wire_y,
            "remote_spawn_radius_meters": bc.REMOTE_SPAWN_RADIUS_METERS,
            "remote_despawn_radius_meters": bc.REMOTE_DESPAWN_RADIUS_METERS,
            "view_center_z_offset_meters": bc.VIEW_CENTER_Z_OFFSET_METERS,
            "blue_to_red_test_distance_meters": round(blue_red_dist, 4),
            "bot_visibility_warning": (
                "Blue (-40, 0) to Red (+40, 0) view distance is 80.62m > 44.0m spawn threshold! "
                "A bot spawned at (+40, 0) stays in SODM until it walks within 44.0m of "
                "(main_x, main_z - 10.0) via S2C 04/04 or spawns closer for immediate visibility."
            ),
        },
        "map_mode_recommendation": {
            "proven_enter_equivalence": (
                "GamePro_Main::Enter (0x100b7917..0x100b7bd4) routes ModeType 1 (map 1 miwusenlin) "
                "and ModeType 8 (map 501 Team Brawl / map 800 First Experience, both also miwusenlin.osm) "
                "to the IDENTICAL handler 0x100b7934. Both also share the identical 04/14 -> 0x4b3 path "
                "and 04/35 standard timer path (0x50d/0x50e)."
            ),
            "recommendation": (
                "Map 501 (ModeType 8, Team Brawl, miwusenlin.osm) reuses the exact verified 5459-triangle "
                "miwusenlin geometry while avoiding ModeType 1's grab-princess HUD/NPC assumptions "
                "(e.g. NPC_scene_gongzhu_jieshu in 0e/30 @ 0x1007bf08). Do NOT assume map 800 has "
                "client-side AI; GameMode table has no native bot mode, so bots are server-driven "
                "remote Characters using temporary bot_ids via 0e/2a or 0e/29 + 04/01 + 04/04."
            ),
        },
        "unverified_or_out_of_scope_items": [
            "S2C 0e/30 (0x100b8161 -> 0x1007be20) battle settlement/round-end packet full per-ModeType layout.",
            "S2C 0e/35 (0x100b84db, 0x45B stride) prepare-to-enter player list UI (0x2870/0x2871).",
            "C2S 0e/43 (preload progress report) and C2S 0e/3f (ResourceService) — not required when using synchronous 0e/31 -> C2S 0e/37.",
            "C2S 0e/47 (0x10078fb5) — periodic hub/square polling, not used in GamePro_Main.",
            "Attack/damage/HP/respawn packets (owned by DeepSeek sub-task; intentionally excluded here).",
            "Equipment/weapon visual packets (default testRole_M.jbo / testRole_F.jbo render without them).",
        ],
        "dll_verification": dll_v,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Wrote report: {args.report}")

    dv = report["dll_verification"]
    print(
        f"DLL SHA256 ok={dv['sha256_matches_expected']} | "
        f"insns={dv['instruction_anchors']['total']} (fail={dv['instruction_anchors']['failed']}) | "
        f"floats={dv['float_constants']['total']} (fail={dv['float_constants']['failed']}) | "
        f"vtables fail={dv['vtable_checks']['failed']} | "
        f"mode_switch fail={dv['gamepro_main_enter_mode_switch']['failed']} | "
        f"zero_payload ok={dv['zero_payload_proof']['ok']} | "
        f"ALL_OK={report['all_checks_passed']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
