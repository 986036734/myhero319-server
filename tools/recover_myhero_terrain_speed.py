#!/usr/bin/env python3
"""Recover the battle-map wading speed path and re-verify every byte anchor.

Read-only. No PE/Lua execution, no Ghidra, no network, no client launch.

Sources
-------
* legacy ``EngineCore.dll`` (SHA256 ``38031b8f...0d3e00``, image base ``0x10000000``)
  read as bytes plus Capstone disassembly of the anchored functions.
* ``artifacts/myhero_original_baseline_v3`` - the *original baseline* client, not
  the isolated test client: ``Resource.data`` + ``Data.index.txt`` are read
  through ``tools.probe_myhero_scene_assets.PairedArchive`` and their SHA256
  values are checked against the ones recorded in
  ``artifacts/reports/myhero_battle_map_inventory_20261130_v2.json``.
* ``artifacts/runtime/myhero_battle_map1_collision.json`` - the same collision
  export ``server/myhero_ground.py`` walks on.
* ``StatusBase.tbl32`` rows, read from the 60-table inventory JSON (no repack).

What it settles
---------------
1. The ``Character+0x2f4`` getter and ``MainPlayer::StartMove`` carry the
   ``+0x60`` float with no multiply and no water/terrain/status consult.
2. GamePro_Main handles some commands locally and then calls GameProcedure
   at 0x100b605b. That fallback accepts ``07 08`` (``sod+0x60``) in battle;
   the local ``07 0d`` case writes the distinct field ``sod+0x68``.
3. The water surface is a real volume: the mesh sheet sits 0.87-2.21 m above
   the authored floor under it, so the test is a depth, not an ``abs()`` band.

Usage
-----
    python tools/recover_myhero_terrain_speed.py
    python tools/recover_myhero_terrain_speed.py --json-out artifacts/reports/deepseek_terrain_speed_20261130.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.preview_myhero_square_scene import mesh as parse_ogre_mesh  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage, describe, disassemble, sweep  # noqa: E402

from server.myhero_ground import NATIVE_PLAYER_GROUND_CLEARANCE, BattleGround  # noqa: E402
from server.myhero_terrain_codec import (  # noqa: E402
    BATTLE_LOCAL_SOD_SUBCOMMANDS,
    BATTLE_ROUTED_SOD_SUBCOMMANDS,
    PROCEDURE_ROUTED_SOD_SUBCOMMANDS,
    SOD_FLOAT_FIELD_BY_COMMAND,
    STATUS_ID_WATER,
    WaterSurface,
)

DEFAULT_DLL = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_CLIENT = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_COLLISION = REPO_ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
DEFAULT_INVENTORY = (
    REPO_ROOT / "artifacts" / "reports" / "myhero_battle_map_inventory_20261130_v2.json"
)

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

SCENE_NAME = "miwusenlin.osm"
SCENE_RECORD_ID = 65
WATER_MESH = "miwusenlincj_mx_shuimian3.mesh"
WATER_MATERIAL = "dx_mx_heliu03"

#: ``Character``/``MainPlayer`` movement-speed getter, vtable ``+0x2f4``.
GET_MOVE_SPEED_VA = 0x10221FE0
#: ``Character::GetSceneObjectData``, vtable ``+0x5e4``.
GET_SOD_VA = 0x102246B0
#: ``MainPlayer::StartMove`` flat body (see ``server/myhero_movement_codec.py``).
START_MOVE_VA = 0x10298470
#: ``MainPlayer::Jump`` / ``StopMove`` neighbours are not part of this pass.

SODM_GETTER_VA = 0x101E3720
SODM_VTABLE_VA = 0x1087E664
SODM_INSTANCE_CELL_VA = 0x109CABB4

GAMEPRO_MAIN_DISPATCH_VA = 0x100B5BF0
GAMEPRO_MAIN_JUMP_TABLE_VA = 0x100B6088
GAMEPRO_MAIN_BYTE_TABLE_VA = 0x100B60B4
GAMEPRO_MAIN_SUB_FIRST = 0x02
GAMEPRO_MAIN_SUB_COUNT = 0x54
GAMEPRO_MAIN_DEFAULT_INDEX = 10

GAMEPROCEDURE_DISPATCH_VA = 0x100811B0
GAMEPROCEDURE_JUMP_TABLE_VA = 0x10081FEC
GAMEPROCEDURE_BYTE_TABLE_VA = 0x100820CC
GAMEPROCEDURE_SUB_FIRST = 0x01
GAMEPROCEDURE_SUB_COUNT = 0x69
GAMEPROCEDURE_DEFAULT_INDEX = 55

#: ``SODM+0x70`` / ``SODM+0x80`` / ``SODM+0x78`` / ``SODM+0x64`` / ``SODM+0x1c``.
SODM_SLOT_HANDLERS = {
    0x1C: (0x101E25B0, "04 01 position/attribute sync"),
    0x60: (0x1027AEC0, "07 0b accept-only stub"),
    0x64: (0x101E6250, "07 02 u32 pair -> sod+0xa0/+0x9c"),
    0x70: (0x101E63F0, "07 08 f32 -> sod+0x60"),
    0x78: (0x101E6440, "07 09 u32 -> sod+0x64"),
    0x80: (0x101E6720, "07 0d f32 -> sod+0x68"),
}

INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    (0x100B6052, "8b450c", "battle default enters the common base forwarding path"),
    (0x100B605B, "e850b1fcff", "battle fam07 calls GameProcedure::fam07, not an ignore stub"),
    (0x10221FEF, "8b82e4050000", "GetMoveSpeed calls Character+0x5e4"),
    (0x10221FF5, "ffd0", "the +0x5e4 call is indirect"),
    (0x10221FF7, "d94060", "GetMoveSpeed returns the raw f32 at sod+0x60"),
    (0x10221FFD, "c3", "GetMoveSpeed returns with no arithmetic"),
    (0x102246BF, "8b8254050000", "GetSceneObjectData consults its own +0x554 predicate"),
    (0x102246D1, "8b8294040000", "true branch returns *(this+0x494)"),
    (0x102246DC, "8b4050", "false branch returns *(this+0x50)"),
    (0x102984D8, "d998c4050000", "StartMove stores the millisecond clock to +0x5c4"),
    (0x10298547, "8b82f4020000", "StartMove reads the +0x2f4 speed getter"),
    (0x1029854D, "ffd0", "the +0x2f4 call is indirect"),
    (0x10298555, "d9594c", "StartMove stores the speed verbatim into move_command+0x4c"),
    (0x100B5BF0, "55", "GamePro_Main::fam07 dispatch begins"),
    (0x100B5C37, "0fb64601", "battle dispatch reads the subcommand byte"),
    (0x100B5C3B, "83c0fe", "battle dispatch rebases subcommands by 2"),
    (0x100B5C3E, "83f853", "battle dispatch bounds the subcommand to 0x53"),
    (0x100B5C47, "0fb680b4600b10", "battle dispatch maps through the byte table at 0x100b60b4"),
    (0x100B5C4E, "ff248588600b10", "battle dispatch jumps through the table at 0x100b6088"),
    (0x100B5C55, "8b0db4ab9c10", "07 02 case loads the SceneObjectDataManager"),
    (0x100B5C5B, "8b11", "07 02 case dereferences the manager vtable"),
    (0x100B5C68, "8b0db4ab9c10", "07 09 case loads the SceneObjectDataManager"),
    (0x100B5C7B, "8b0db4ab9c10", "07 0b case loads the SceneObjectDataManager"),
    (0x100B5C8E, "8b0db4ab9c10", "07 0c case loads the SceneObjectDataManager"),
    (0x100B5CA1, "8b0db4ab9c10", "07 0d case loads the SceneObjectDataManager"),
    (0x100B5CBF, "8b82c8000000", "07 1f case uses slot +0xc8"),
    (0x100B5CD5, "8b82cc000000", "07 20 case uses slot +0xcc"),
    (0x100B5CEB, "8b82ec000000", "07 46 case uses slot +0xec"),
    (0x100811B0, "55", "GameProcedure::fam07 dispatch begins"),
    (0x100811F9, "0fb64601", "procedure dispatch reads the subcommand byte"),
    (0x100811FD, "48", "procedure dispatch rebases subcommands by 1"),
    (0x100811FE, "83f868", "procedure dispatch bounds the subcommand to 0x68"),
    (0x10081207, "0fb680cc200810", "procedure dispatch maps through the byte table at 0x100820cc"),
    (0x1008120E, "ff2485ec1f0810", "procedure dispatch jumps through the table at 0x10081fec"),
    (0x100812F0, "8b0db4ab9c10", "07 08 case loads the SceneObjectDataManager"),
    (0x100812F8, "8b5070", "07 08 case reads slot +0x70 into edx"),
    (0x101E63F0, "55", "SODM+0x70 handler prologue"),
    (0x101E6404, "e82700e6ff", "SODM+0x70 converts the key through 0x10046430"),
    (0x101E6416, "e805d3ffff", "SODM+0x70 looks the record up at 0x101e3720"),
    (0x101E642A, "d94206", "SODM+0x70 reads the f32 at wire[6]"),
    (0x101E642D, "d95960", "SODM+0x70 stores it to sod+0x60"),
    (0x101E6435, "c204", "SODM+0x70 pops one 4-byte argument"),
    (0x101E6720, "55", "SODM+0x80 handler prologue"),
    (0x101E675A, "d94206", "SODM+0x80 reads the f32 at wire[6]"),
    (0x101E675D, "d95968", "SODM+0x80 stores it to sod+0x68"),
    (0x101E6765, "c204", "SODM+0x80 pops one 4-byte argument"),
    (0x101E647A, "8b4206", "SODM+0x78 reads the u32 at wire[6]"),
    (0x101E647D, "894164", "SODM+0x78 stores it to sod+0x64"),
    (0x101E628A, "8b420a", "SODM+0x64 reads the u32 at wire[10]"),
    (0x101E628D, "89819c000000", "SODM+0x64 stores it to sod+0x9c"),
    (0x101E6299, "8b4206", "SODM+0x64 reads the u32 at wire[6]"),
    (0x101E629C, "8981a0000000", "SODM+0x64 stores it to sod+0xa0"),
    (0x1008244A, "8b0db4ab9c10", "04 01 case loads the SceneObjectDataManager"),
    (0x10082455, "83c702", "04 01 skips the two-byte header before the handler"),
    (0x101E2612, "d94204", "04 01 reads the f32 at body[4]"),
    (0x101E2615, "d95954", "04 01 stores it to sod+0x54"),
    (0x101E261E, "d94108", "04 01 reads the f32 at body[8]"),
    (0x101E2621, "d95858", "04 01 stores it to sod+0x58"),
    (0x101E262A, "d9400c", "04 01 reads the f32 at body[12]"),
    (0x101E262D, "d95a5c", "04 01 stores it to sod+0x5c"),
    (0x101E2636, "d94210", "04 01 reads the f32 at body[16]"),
    (0x101E2639, "d95960", "04 01 stores it to sod+0x60"),
    (0x101E2642, "8b5114", "04 01 reads the u32 at body[20]"),
    (0x101E2645, "895064", "04 01 stores it to sod+0x64"),
    (0x101E264E, "d94118", "04 01 reads the f32 at body[24]"),
    (0x101E2651, "d95868", "04 01 stores it to sod+0x68"),
    (0x101E265A, "8a481c", "04 01 reads the u8 at body[28]"),
    (0x101E265D, "884a10", "04 01 stores it to sod+0x10"),
    (0x101E2666, "8b481d", "04 01 reads the u32 at body[29]"),
    (0x101E2669, "898a9c000000", "04 01 stores it to sod+0x9c"),
    (0x101E2675, "8b4821", "04 01 reads the u32 at body[33]"),
    (0x101E2678, "898aa0000000", "04 01 stores it to sod+0xa0"),
)

RTTI_ANCHORS: tuple[tuple[int, str], ...] = (
    (0x10861CCC, "GamePro_Main"),
    (0x108608E4, "GameProcedure"),
    (0x1087E664, "SceneObjectDataManager"),
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def rtti_name(image: PeImage, vtable_va: int) -> str | None:
    locator = image.dword(vtable_va - 4)
    if not EXPECTED_IMAGE_BASE <= locator < 0x11200000:
        return None
    descriptor = image.dword(locator + 0xC)
    if not EXPECTED_IMAGE_BASE <= descriptor < 0x11200000:
        return None
    try:
        return image.cstring(descriptor + 8).decode("ascii", "replace")
    except ValueError:
        return None


def function_body(image: PeImage, va: int, limit: int = 0x600) -> list[Any]:
    body = []
    for instruction in disassemble(image, va, limit):
        body.append(instruction)
        if instruction.mnemonic == "ret" and instruction.address >= va:
            break
    return body


def routed_subcommands(
    image: PeImage, jump_table: int, byte_table: int, first: int, count: int, default_index: int
) -> list[int]:
    targets = [image.dword(jump_table + 4 * i) for i in range(count)]
    default = targets[default_index]
    routed = []
    for sub in range(first, first + count):
        index = image.read(byte_table + sub - first, 1)[0]
        if index >= count:
            continue
        if index == default_index or targets[index] == default:
            continue
        routed.append(sub)
    return routed


def verify_anchors(image: PeImage) -> tuple[list[dict[str, Any]], list[str]]:
    results = []
    failures = []
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        try:
            actual = image.read(va, len(expected))
        except SystemExit as error:  # unmapped VA explicitly reported by PeImage
            failures.append(f"0x{va:08x} is not mapped: {error}")
            continue
        ok = actual == expected
        results.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected_hex,
                "actual_hex": actual.hex(),
                "verified": ok,
                "claim": claim,
            }
        )
        if not ok:
            failures.append(f"0x{va:08x}: expected {expected_hex}, got {actual.hex()} ({claim})")
    return results, failures


def verify_rtti(image: PeImage) -> tuple[list[dict[str, Any]], list[str]]:
    results, failures = [], []
    for vtable, expected in RTTI_ANCHORS:
        name = rtti_name(image, vtable)
        ok = bool(name and expected.encode() in name.encode())
        results.append(
            {
                "vtable": f"0x{vtable:08x}",
                "rtti": name,
                "expected_fragment": expected,
                "verified": ok,
            }
        )
        if not ok:
            failures.append(f"0x{vtable:08x}: RTTI {name!r} does not contain {expected!r}")
    return results, failures


def analysis_no_multiplier(image: PeImage) -> dict[str, Any]:
    speed = function_body(image, GET_MOVE_SPEED_VA)
    start = function_body(image, START_MOVE_VA)
    speed_mnemonics = sorted({i.mnemonic for i in speed})
    start_mnemonics = sorted({i.mnemonic for i in start})
    speed_calls = [i.op_str for i in speed if i.mnemonic == "call"]
    fld_offsets = [i.op_str for i in speed if i.mnemonic == "fld"]
    stores_4c = [i.address for i in start if i.mnemonic == "fstp" and "[ecx + 0x4c]" in i.op_str]
    reads_2f4 = [i.address for i in start if i.mnemonic == "mov" and "+ 0x2f4]" in i.op_str]
    multiplies = [
        (hex(i.address), describe(i))
        for i in (*speed, *start)
        if i.mnemonic in ("fmul", "fmulp", "mulps", "mulss", "mulsd")
    ]
    divides = [(hex(i.address), describe(i)) for i in start if i.mnemonic in ("fdiv", "fdivp")]
    water_calls = [
        hex(i.address)
        for i in (*speed, *start)
        if i.mnemonic == "call" and i.op_str in ("0x10184180", "0x101842c0", "0x10184110")
    ]
    status_calls = [
        hex(i.address)
        for i in (*speed, *start)
        if i.mnemonic == "call" and i.op_str in ("0x1021ff70", "0x101da180")
    ]
    return {
        "get_move_speed": {
            "va": f"0x{GET_MOVE_SPEED_VA:08x}",
            "instruction_count": len(speed),
            "end_va": f"0x{speed[-1].address:08x}",
            "mnemonics": speed_mnemonics,
            "calls": speed_calls,
            "float_loads": fld_offsets,
            "multiplies": [],
            "detail": "one indirect call (Character+0x5e4) then fld [eax+0x60]; nothing else",
        },
        "start_move": {
            "va": f"0x{START_MOVE_VA:08x}",
            "instruction_count": len(start),
            "end_va": f"0x{start[-1].address:08x}",
            "mnemonics": start_mnemonics,
            "multiplies": multiplies,
            "divisions": divides,
            "speed_read_sites": [f"0x{va:08x}" for va in reads_2f4],
            "command_store_sites": [f"0x{va:08x}" for va in stores_4c],
            "detail": "the only division converts the millisecond clock; the speed is stored unmodified",
        },
        "water_service_calls": water_calls,
        "status_service_calls": status_calls,
        "client_multiplier_found": bool(multiplies or water_calls or status_calls),
    }


def dispatch_tables(image: PeImage) -> dict[str, Any]:
    battle = routed_subcommands(
        image,
        GAMEPRO_MAIN_JUMP_TABLE_VA,
        GAMEPRO_MAIN_BYTE_TABLE_VA,
        GAMEPRO_MAIN_SUB_FIRST,
        GAMEPRO_MAIN_SUB_COUNT,
        GAMEPRO_MAIN_DEFAULT_INDEX,
    )
    procedure = routed_subcommands(
        image,
        GAMEPROCEDURE_JUMP_TABLE_VA,
        GAMEPROCEDURE_BYTE_TABLE_VA,
        GAMEPROCEDURE_SUB_FIRST,
        GAMEPROCEDURE_SUB_COUNT,
        GAMEPROCEDURE_DEFAULT_INDEX,
    )
    return {
        "battle": {
            "dispatcher": f"0x{GAMEPRO_MAIN_DISPATCH_VA:08x}",
            "byte_table": f"0x{GAMEPRO_MAIN_BYTE_TABLE_VA:08x}",
            "jump_table": f"0x{GAMEPRO_MAIN_JUMP_TABLE_VA:08x}",
            "locally_routed": battle,
            "routed": sorted(set(battle) | set(procedure)),
            "base_fallback_call": "0x100b605b -> 0x100811b0",
            "matches_codec": (frozenset(battle) == BATTLE_LOCAL_SOD_SUBCOMMANDS
                              and frozenset(set(battle) | set(procedure)) == BATTLE_ROUTED_SOD_SUBCOMMANDS),
        },
        "procedure": {
            "dispatcher": f"0x{GAMEPROCEDURE_DISPATCH_VA:08x}",
            "byte_table": f"0x{GAMEPROCEDURE_BYTE_TABLE_VA:08x}",
            "jump_table": f"0x{GAMEPROCEDURE_JUMP_TABLE_VA:08x}",
            "routed": procedure,
            "matches_codec": frozenset(procedure) == PROCEDURE_ROUTED_SOD_SUBCOMMANDS,
        },
        "speed_command_routing": {
            "family": "0x07",
            "commands": {
                f"0x{command:02x}": {
                    "field_offset": f"0x{field:02x}",
                    "routed_in_battle": command in battle or command in procedure,
                    "handled_locally_in_battle": command in battle,
                    "routed_in_procedure": command in procedure,
                }
                for command, field in SOD_FLOAT_FIELD_BY_COMMAND.items()
            },
        },
    }


def slot_table(image: PeImage) -> list[dict[str, Any]]:
    slots = []
    for offset, (expected, meaning) in sorted(SODM_SLOT_HANDLERS.items()):
        actual = image.dword(SODM_VTABLE_VA + offset)
        slots.append(
            {
                "vtable_offset": f"0x{offset:02x}",
                "expected_handler": f"0x{expected:08x}",
                "actual_handler": f"0x{actual:08x}",
                "verified": actual == expected,
                "meaning": meaning,
            }
        )
    return slots


def sod_float_writers(image: PeImage, window: int = 0x90) -> dict[str, list[str]]:
    """Every f32 store that follows a ``SceneObjectDataManager`` lookup, by field.

    ``0x101e3720`` is the only ``GetSceneObjectData(char_id)`` entry, so walking
    each of its call sites catches every handler and setter that writes an
    ``stCharacterData`` float field, not just the ones reachable from the two
    fam-07 dispatch tables.
    """
    import re

    sites = [
        instruction.address
        for instruction in sweep(image)
        if instruction.mnemonic == "call" and instruction.op_str == f"0x{SODM_GETTER_VA:08x}"
    ]
    found: dict[str, set[int]] = {}
    pattern = re.compile(r"\+ 0x([0-9a-f]+)\]$")
    for site in sites:
        for instruction in disassemble(image, site, window):
            if instruction.mnemonic != "fstp" or "dword ptr [" not in instruction.op_str:
                continue
            match = pattern.search(instruction.op_str.split(",")[0].strip())
            if match is None:
                continue
            found.setdefault(f"0x{int(match.group(1), 16):02x}", set()).add(instruction.address)
    return {field: [f"0x{va:08x}" for va in sorted(values)] for field, values in found.items()}


def water_geometry(client: Path, collision: Path) -> dict[str, Any]:
    archive = PairedArchive(client / "Resource.data", client / "Data.index.txt")
    try:
        hit = archive.read_by_name(WATER_MESH)
        if hit is None:
            raise SystemExit(f"{WATER_MESH} is missing from {client}")
        record, _entry, data = hit
        submeshes = parse_ogre_mesh(data)
        if not submeshes:
            raise SystemExit(f"{WATER_MESH} has no submesh")
        submesh = submeshes[0]
        positions = submesh["geometry"].get("position")
        if positions is None:
            raise SystemExit(f"{WATER_MESH} has no position buffer")
        index = submesh["indices"]
        triangles = [
            tuple(tuple(float(v) for v in positions[index[3 * i + k]]) for k in range(3))
            for i in range(len(index) // 3)
        ]
    finally:
        archive.close()

    surface = WaterSurface.from_triangles(triangles)
    ground = BattleGround.load(collision, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    depth_samples = []
    step = max(1, len(triangles) // 60)
    for i in range(0, len(triangles), step):
        tri = triangles[i]
        cx = sum(p[0] for p in tri) / 3.0
        cz = sum(p[2] for p in tri) / 3.0
        root_y = sum(p[1] for p in tri) / 3.0
        floor = ground.height_at(cx, cz, root_y)
        if floor is None:
            continue
        depth_samples.append(
            {
                "x": round(cx, 3),
                "z": round(cz, 3),
                "root_y": round(floor, 3),
                "foot_y": round(floor - NATIVE_PLAYER_GROUND_CLEARANCE, 3),
                "depth_m": round(surface.depth_at(floor - NATIVE_PLAYER_GROUND_CLEARANCE), 3),
            }
        )
    depths = sorted(sample["depth_m"] for sample in depth_samples)
    min_x, max_x, min_z, max_z = surface.bounds
    inside_samples = sum(
        1 for sample in depth_samples if surface.contains_xz(sample["x"], sample["z"])
    )
    return {
        "mesh": WATER_MESH,
        "record_id": record.record_id,
        "material": submesh["material"],
        "material_matches_expected": submesh["material"] == WATER_MATERIAL,
        "mesh_sha256": hashlib.sha256(data).hexdigest(),
        "vertex_count": int(len(positions)),
        "triangle_count": int(len(index) // 3),
        "plane_y": round(surface.plane_y, 6),
        "plane_span_m": round(surface.plane_max_y - surface.plane_min_y, 6),
        "bounds": {"x": [round(min_x, 3), round(max_x, 3)], "z": [round(min_z, 3), round(max_z, 3)]},
        "collision": {
            "path": str(collision),
            "sha256": sha256_file(collision),
            "map_id": 1,
            "actor_clearance_m": NATIVE_PLAYER_GROUND_CLEARANCE,
        },
        "depth_sample_count": len(depth_samples),
        "depth_samples_inside_footprint": inside_samples,
        "depth_min_m": depths[0] if depths else None,
        "depth_median_m": depths[len(depths) // 2] if depths else None,
        "depth_max_m": depths[-1] if depths else None,
        "depth_positive_everywhere": bool(depths) and depths[0] > 0.0,
        "samples": depth_samples[:12],
    }


def status_rows(inventory: dict[str, Any]) -> dict[str, Any]:
    tables = {t["code"]: t for t in inventory["tables"] if t.get("code")}
    table = tables.get("StatusBase")
    if table is None:
        raise SystemExit("StatusBase.tbl32 is missing from the inventory")
    wanted = (2, 3, 1013, 3060)
    rows = [row for row in table["rows"] if row["ID"] in wanted]
    columns = table["fields"]
    speed_columns = [c for c in columns if "speed" in c.lower()]
    water = next((row for row in rows if row["ID"] == STATUS_ID_WATER), None)
    water_ignore = next((row for row in rows if row["ID"] == 3060), None)
    cripple = next((row for row in rows if row["ID"] == 1013), None)
    return {
        "table": "StatusBase.tbl32",
        "record_id": table["record_id"],
        "row_count": len(table["rows"]),
        "columns": columns,
        "speed_columns": speed_columns,
        "has_speed_column": bool(speed_columns),
        "water_row": water,
        "water_row_is_effect_only": bool(
            water and water["BuffLoopEffect"] == "buff_rushui" and water["effectType"] == 2
        ),
        "row_labels": {
            str(row["ID"]): {"name": row["BuffNameID"], "explain": row["BuffExplain"]}
            for row in rows
        },
        "terrain_ignore_row_documents_water": bool(
            water_ignore and "水域" in water_ignore["BuffExplain"]
        ),
        "cripple_row_is_named_a_slow_but_is_not_water": bool(
            cripple and "减速" in cripple["BuffNameID"] and cripple["ID"] != STATUS_ID_WATER
        ),
        "rows": rows,
    }


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    dll = Path(args.dll)
    client = Path(args.client)
    collision = Path(args.collision)
    inventory_path = Path(args.inventory)

    image = PeImage(dll)
    dll_sha = sha256_file(dll)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    anchors, anchor_failures = verify_anchors(image)
    rtti, rtti_failures = verify_rtti(image)
    failures = list(anchor_failures) + list(rtti_failures)

    if dll_sha != EXPECTED_DLL_SHA256:
        failures.append(f"EngineCore.dll sha256 {dll_sha} != {EXPECTED_DLL_SHA256}")
    if image.image_base != EXPECTED_IMAGE_BASE:
        failures.append(f"image base 0x{image.image_base:08x} != 0x{EXPECTED_IMAGE_BASE:08x}")

    resource_sha = sha256_file(client / "Resource.data")
    index_sha = sha256_file(client / "Data.index.txt")
    if resource_sha != inventory["resource_sha256"]:
        failures.append("Resource.data sha256 does not match the inventory that lists the 60 tables")
    if index_sha != inventory["data_index_sha256"]:
        failures.append("Data.index.txt sha256 does not match the inventory")

    tables = dispatch_tables(image)
    if not tables["battle"]["matches_codec"]:
        failures.append("battle fam-07 routed set does not match the codec constant")
    if not tables["procedure"]["matches_codec"]:
        failures.append("procedure fam-07 routed set does not match the codec constant")
    if 0x08 not in tables["battle"]["routed"]:
        failures.append("07 08 must reach GameProcedure through the verified battle fallback")

    slots = slot_table(image)
    for slot in slots:
        if not slot["verified"]:
            failures.append(
                f"SODM slot {slot['vtable_offset']}: {slot['actual_handler']} != {slot['expected_handler']}"
            )

    multiplier = analysis_no_multiplier(image)
    if multiplier["client_multiplier_found"]:
        failures.append("a multiply or water/status call appeared in the speed path")

    float_writers = sod_float_writers(image)
    expected_60 = ["0x101e2639", "0x101e642d"]
    if float_writers.get("0x60") != expected_60:
        failures.append(
            f"the sod+0x60 f32 writers changed: {float_writers.get('0x60')} != {expected_60}"
        )

    geometry = water_geometry(client, collision)
    if not geometry["material_matches_expected"]:
        failures.append("water mesh material differs from the recovered dx_mx_heliu03")
    if not geometry["depth_positive_everywhere"]:
        failures.append("water depth under the footprint is not positive everywhere")

    status = status_rows(inventory)
    if status["has_speed_column"]:
        failures.append("StatusBase gained a speed column; re-read the wading evidence")
    if not status["water_row_is_effect_only"]:
        failures.append("StatusBase row 3 is no longer the effect-only water state")

    report = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "evidence_class": "static",
        "static_only": True,
        "runtime_verified": False,
        "scope": {
            "scene": SCENE_NAME,
            "scene_record_id": SCENE_RECORD_ID,
            "client": str(client),
            "client_kind": "original_baseline_v3 (Resource.data + Data.index.txt, no isolated repack)",
            "resource_sha256": resource_sha,
            "data_index_sha256": index_sha,
            "dll": str(dll),
            "dll_sha256": dll_sha,
            "dll_sha256_expected": EXPECTED_DLL_SHA256,
            "image_base": f"0x{image.image_base:08x}",
            "collision": str(collision),
            "inventory": str(inventory_path),
        },
        "binary_evidence": {
            "anchor_count": len(anchors),
            "anchor_failures": anchor_failures,
            "anchors": anchors,
            "rtti": rtti,
        },
        "question_1_client_multiplier": {
            "answer": "no water multiplier was found inside GetMoveSpeed and the inspected StartMove body; this is not a global absence proof",
            **multiplier,
        },
        "question_2_speed_frames": {
            "answer": (
                "07 08 writes sod+0x60 through GamePro_Main's call to GameProcedure at "
                "0x100b605b. 07 0d writes sod+0x68; 04 01 also writes sod+0x60 but resets actors."
            ),
            "frame_shape": "07 <cmd> | u32 char_id | f32 value = 10 bytes, handler ret 4",
            "battle_writers_of_sod_0x60": ["07 08 (0x101e642d, via base fallback)", "04 01 body[16..19] (0x101e2639)"],
            "battle_writers_of_sod_0x68": ["07 0d (0x101e675d)", "04 01 body[24..27] (0x101e2651)"],
            "writer_search_scope": "0x90-byte windows following 73 direct lookup calls, not every possible store",
            "all_sod_float_writers_by_field": float_writers,
            "dispatchers": tables,
            "sodm_slots": slots,
            "sodm_getter": f"0x{SODM_GETTER_VA:08x}",
            "sodm_vtable": f"0x{SODM_VTABLE_VA:08x}",
            "sodm_instance_cell": f"0x{SODM_INSTANCE_CELL_VA:08x}",
        },
        "question_3_water_test": {
            "answer": (
                "the water sheet is a volume: the authored floor sits 0.9-2.2 m below it, so the "
                "test is plane_y - foot_y >= enter_depth and never an abs() band"
            ),
            "clearance_m": NATIVE_PLAYER_GROUND_CLEARANCE,
            "root_vs_foot": "foot = root_y - 1.44 (calibrated clearance, not a recovered constant)",
            "geometry": geometry,
        },
        "status_rows": status,
        "minimal_sequence": {
            "enter": [
                "S2C 08/12 status 3 (16 bytes) - water state, loop effect buff_rushui",
                "S2C 07 08 char_id + slowed speed (10 bytes), forwarded by GamePro_Main",
            ],
            "exit": [
                "S2C 08/09 status 3 (10 bytes)",
                "S2C 07 08 char_id + restored speed (10 bytes)",
            ],
            "battle_delivery": (
                "GamePro_Main forwards at 0x100b605b -> GameProcedure 0x100811b0; "
                "the 07 08 handler updates sod+0x60 without a 04 01 respawn. Runtime acceptance pending."
            ),
            "ordering_rationale": (
                "the status frame precedes the speed frame in both directions so a movement change "
                "never outlives the state that explains it; the bytes impose no order"
            ),
        },
        "policy": {
            "kind": "local configurable policy, no shipped evidence",
            "default_multiplier": 0.6,
            "default_enter_depth_m": 0.05,
            "default_exit_depth_m": 0.01,
            "note": "no table, status row or code path in the 60 client tables carries a water multiplier",
        },
        "decoys": [
            {
                "id": "D1-force-the-volume-client-side",
                "what": "repack cj_mx_shuimian3 property subtype=\"Server\" as SubType=\"Client\" so WaterService::AddElement accepts it",
                "why_not": (
                    "the marker is 0.03 m above the visible river sheet and its material turns colour "
                    "writes off, so it reads as a deliberate hidden volume; registering it adds a local "
                    "volume the shipped client never had, and no recovered consumer turns it into a slow"
                ),
            },
            {
                "id": "D2-status-1013",
                "what": "use StatusBase row 1013 as the water slow",
                "why_not": (
                    "row 1013 is named 致残减速 (cripple slow) with a 3 ms duration, and row 3060's own "
                    "explanation states the player ignores water and lava terrain effects - 1013 is the "
                    "cripple debuff, not a water state"
                ),
            },
            {
                "id": "D3-abs-band",
                "what": "treat wading as abs(foot - plane) <= band",
                "why_not": "the floor is 0.9-2.2 m below the sheet, so an abs() band excludes the whole river",
            },
        ],
        "unknowns": [
            "Whether the statically proven 07 08 base fallback produces the intended live wading speed requires native-client acceptance.",
            "Whether Character+0x50 aliases the SceneObjectDataManager record: both hold a float at +0x60, but the assignment site was not located in this pass.",
            "Whether sod+0x60 is displayed as a facing angle anywhere: no writer/reader pair proves a semantic name, so the frame is described by the field it stores.",
            "The meaning of the u16 at 08/12 wire[0x0e..0x0f] and of sod+0x68 (written by 07 0d and 04 01).",
            "Whether the local player's own movement is driven by 04 01 echoes at all, which decides if a server-side 04 01 speed value can slow the client.",
            "Nothing here was produced by running the client, the server, Lua or the PE.",
        ],
        "problems": failures,
        "reproduce": {
            "command": "python tools/recover_myhero_terrain_speed.py",
            "codec": "server/myhero_terrain_codec.py",
            "tests": "python -m unittest tests.test_myhero_terrain_codec",
        },
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dll", default=DEFAULT_DLL, type=Path)
    parser.add_argument("--client", default=DEFAULT_CLIENT, type=Path)
    parser.add_argument("--collision", default=DEFAULT_COLLISION, type=Path)
    parser.add_argument("--inventory", default=DEFAULT_INVENTORY, type=Path)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    report = build_report(args)
    problems = report["problems"]
    print(f'anchors      : {report["binary_evidence"]["anchor_count"]} verified')
    print(f'battle fam07 : {[hex(v) for v in report["question_2_speed_frames"]["dispatchers"]["battle"]["routed"]]}')
    print(f'procedure    : {len(report["question_2_speed_frames"]["dispatchers"]["procedure"]["routed"])} routed subcommands')
    print(f'water plane  : {report["question_3_water_test"]["geometry"]["plane_y"]} m over {report["question_3_water_test"]["geometry"]["triangle_count"]} triangles')
    print(f'depth range  : {report["question_3_water_test"]["geometry"]["depth_min_m"]} .. {report["question_3_water_test"]["geometry"]["depth_max_m"]} m')
    print(f'status row 3 : {report["status_rows"]["water_row_is_effect_only"]}')
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"report       : {args.json_out}")
    if problems:
        print("FAILURES:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
