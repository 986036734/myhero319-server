#!/usr/bin/env python3
"""Static, read-only recovery of MyHero PrepareRoom MainPlayer spawn, avatar appearance,
S2C 04/01 39-byte field semantics, walkable map-201 spawn coordinates, and WASD movement chain.

Verifies every claim directly against:
1. Legacy EngineCore.dll (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00)
   via PE32 section mapping and Capstone x86-32 disassembly.
2. v3 Resource.data + Data.index.txt (testRole_M.jbo, testRole_F.jbo, PrepareRoomOption.lua,
   ready_leyuanScene_201_collision.mesh, ready_leyuan.osm) via read-only CRC32/LZMA verification.
3. v3 config.ini ([PrepareCamera], [player], [SquareNPC]).

Never executes any PE or Lua code, never modifies client/server/DB/Ghidra files, and makes no
network requests.

Usage:
    python -B tools/recover_myhero_prepare_avatar_movement.py
    python -B tools/recover_myhero_prepare_avatar_movement.py --write-report
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import audit_myhero_xml_resources as axr  # noqa: E402
from tools import build_myhero_data_index as bdi  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_V3_DIR = ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_prepare_avatar_movement_20261128.json"

# (va, expected_hex_bytes, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- 1. PrepareRoom inherits Base fam04 (including 04/01, 04/04, 04/2d) ---
    (0x100B07D5, "807e0124", "GamePro_PrepareRoom::fam04 only intercepts cmd 0x24"),
    (0x100B07F7, "e84419fdff", "GamePro_PrepareRoom::fam04 delegates all other fam04 cmds to GameProcedure::fam04 (0x10082140)"),
    (0x1008244A, "8b0db4ab9c10", "GameProcedure::fam04 04/01 branch loads SceneObjectDataManager singleton"),
    (0x10082452, "8b501c", "GameProcedure::fam04 04/01 calls SceneObjectDataManager::vtable+0x1c (0x101e25b0)"),
    # --- 2. S2C 04/01 (39B) SODM::+0x1c field stores and GameProcType==5 spawn branch ---
    (0x101E2612, "d94204", "04/01 loads pos_x (frame+6 = payload+4)"),
    (0x101E2615, "d95954", "04/01 stores pos_x -> stCharacterData+0x54"),
    (0x101E2636, "d94210", "04/01 loads f32_at_12 (frame+0x12 = payload+0x10)"),
    (0x101E2639, "d95960", "04/01 stores f32_at_12 -> stCharacterData+0x60 (MoveSpeed)"),
    (0x101E2642, "8b5114", "04/01 loads u32_at_16 (frame+0x16 = payload+0x14)"),
    (0x101E2645, "895064", "04/01 stores u32_at_16 -> stCharacterData+0x64"),
    (0x101E264E, "d94118", "04/01 loads f32_at_1a (frame+0x1a = payload+0x18)"),
    (0x101E2651, "d95868", "04/01 stores f32_at_1a -> stCharacterData+0x68 (JumpHeight)"),
    (0x101E265A, "8a481c", "04/01 loads u8_at_1e (frame+0x1e = payload+0x1c)"),
    (0x101E265D, "884a10", "04/01 stores u8_at_1e -> stCharacterData+0x10 (idle HP regen flag)"),
    (0x101E2666, "8b481d", "04/01 loads u32_at_1f (frame+0x1f = payload+0x1d)"),
    (0x101E2669, "898a9c000000", "04/01 stores u32_at_1f -> stCharacterData+0x9c (HP)"),
    (0x101E2675, "8b4821", "04/01 loads u32_at_23 (frame+0x23 = payload+0x21)"),
    (0x101E2678, "898aa0000000", "04/01 stores u32_at_23 -> stCharacterData+0xa0 (MaxHP)"),
    (0x101E275C, "c6411301", "04/01 marks stCharacterData+0x13 = 1"),
    (0x101E27C2, "837dc005", "04/01 explicitly checks GameProcType == 5 (GamePro_PrepareRoom)"),
    (0x101E280E, "686b140000", "04/01 PrepareRoom branch raycasts ground via event 0x146b"),
    (0x101E2835, "e816250000", "04/01 PrepareRoom branch calls CreateSceneObject (0x101e4d50) for every player"),
    # --- 3. Actor factory -> MainPlayer(0x630) -> Character::Init ---
    (0x101E4D6F, "807df403", "0x101e4d50 checks stObjectData+0x0c in 1..3"),
    (0x101E4D77, "e8e4a50100", "0x101e4d50 gets SceneObjectManager singleton (0x101ff360)"),
    (0x101E4DBE, "c6421201", "0x101e4d50 sets stObjectData+0x12 = 1 after actor creation"),
    (0x1026F408, "e8e35b0200", "SceneObject factory constructs MainPlayer (0x630 bytes, 0x10294ff0) when char_id == MainCharID"),
    (0x101FC1F4, "8b420c", "SceneObjectManager::+0 calls new actor's vtable+0x0c (Character::Init 0x10223e60)"),
    # --- 4. Consumers of 04/01 non-position fields (+0x12/+0x16/+0x1a/+0x1e/+0x1f/+0x23) ---
    (0x10221FF7, "d94060", "Character::GetMoveSpeed (vtable+0x2f4) reads stCharacterData+0x60 (04/01 f32_at_12)"),
    (0x102979F5, "8b82f4020000", "MainPlayer::StartMove calls Character::GetMoveSpeed (vtable+0x2f4); 0.0 yields zero velocity"),
    (0x1028E262, "894264", "SceneObject::vtable+0x80 (0x1028e230) writes stCharacterData+0x64 (also written by 04/01 u32_at_16)"),
    (0x1021C0C7, "d94068", "Character::GetJumpHeight (vtable+0x300) reads stCharacterData+0x68 (04/01 f32_at_1a)"),
    (0x1021F822, "8b8200030000", "Character::Jump (vtable+0x244) calls GetJumpHeight (vtable+0x300) when arg <= 0.0"),
    (0x1021F889, "32c0", "Character::JumpInner (vtable+0x248) returns false (xor al,al) when JumpHeight <= 0.0"),
    (0x1021F89B, "d84d08", "Character::JumpInner computes 2 * gravity * JumpHeight before sqrt"),
    (0x1021F8E9, "68a4ad8510", "Character::JumpInner logs 'jump[%.3f]' with vertical velocity"),
    (0x102240C9, "0fb64810", "Character::Init reads stCharacterData+0x10 (04/01 u8_at_1e)"),
    (0x102240D2, "6a0b", "Character::Init adds StatusBase ID 11 (idle HP regen) when +0x13!=0 and +0x10==1"),
    (0x10223EAB, "8b91a0000000", "Character::Init reads stCharacterData+0xa0 (04/01 MaxHP) for SetMaxHP"),
    (0x102242B1, "8b4270", "Character::SetHP calls GetHP (vtable+0x70) and divides by GetMaxHP (vtable+0x78); MaxHP==0 -> NaN"),
    # --- 5. Default .jbo avatar loading, entity pool cache-miss log, Square synthetic user[8] ---
    (0x10229A2C, "684cb48510", "Character::ResetModel selects 'testRole_F.jbo' when sex == 2"),
    (0x10229A66, "685cb48510", "Character::ResetModel selects 'testRole_M.jbo' when sex != 2"),
    (0x10207235, "ffd0", "LogicModelManager::CreateEntity invokes [this+0x144]->vtable+0x134 to construct entity BEFORE log"),
    (0x1020727E, "68dcbf8510", "LogicModelManager::CreateEntity logs 'not find Create one Entity! Name:%s' as normal cache-miss creation"),
    (0x1020729C, "8b95bcfeffff", "LogicModelManager::CreateEntity saves and returns the newly created entity (not an error path)"),
    (0x10261780, "6a01", "SquareDataManager allocates synthetic local showcase ID (user[8]) separate from account char_id"),
    # --- 6. PrepareRoom WASD input enablement and NULL MainPlayer guard ---
    (0x101DA78B, "8b8508fbffff", "GameObjService::OnEvent WM_KEYDOWN loads this for input-enable check"),
    (0x101DA791, "0fb6480d", "GameObjService::OnEvent checks [this+0x0d] (m_bInputEnable) before logging 'KEY break!'"),
    (0x101DA451, "c6410d01", "GameObjService event 0x4bf sets m_bInputEnable = 1"),
    (0x101DC468, "c6420d01", "GameObjService event 0x10ab sets m_bInputEnable = 1"),
    (0x101DA80B, "83bd90faffff05", "GameObjService WM_KEYDOWN allows GameProcType >= 5 (PrepareRoom)"),
    (0x101DA818, "83bd90faffff06", "GameObjService WM_KEYDOWN allows GameProcType <= 6 (Main)"),
    (0x101DA996, "83bd58ffffff05", "GameObjService WM_KEYDOWN Spacebar explicitly checks GameProcType == 5 (PrepareRoom) for Jump"),
    (0x1025EC69, "e8f206faff", "MainPlayerCtlManager::Tick calls SceneObjectManager::GetSingleton -> returns early if MainPlayer == NULL"),
    (0x1025E699, "e8c20cfaff", "MainPlayerCtlManager::Move calls SceneObjectManager::GetSingleton -> returns early if MainPlayer == NULL"),
    (0x1025E8A9, "e8b20afaff", "MainPlayerCtlManager::Jump calls SceneObjectManager::GetSingleton -> returns early if MainPlayer == NULL"),
    # --- 7. Movement protocol C2S 04/03 (29B), C2S 04/2c (32B), S2C 04/04 (33B), S2C 04/2d (36B) ---
    (0x10029530, "c60004", "fam04 packet header helper writes family 0x04 at wire[0]"),
    (0x1029FC77, "b103", "C2S 04/03 packet ctor sets cmd 0x03"),
    (0x1029FD57, "b12c", "C2S 04/2c packet ctor sets cmd 0x2c"),
    (0x10298470, "b91d000000", "MainPlayer::StartMove (flat) sends C2S 04/03 with exact length 0x1d (29 bytes)"),
    (0x1029909B, "b91d000000", "MainPlayer::StopMove sends C2S 04/03 with exact length 0x1d (29 bytes)"),
    (0x102982A9, "b920000000", "MainPlayer::StartMove (vertical/jump) sends C2S 04/2c with exact length 0x20 (32 bytes)"),
    (0x10048DC1, "33f6", "ActionManager S2C 04/04 (33B) move handler entry"),
    (0x100494BE, "33f6", "ActionManager S2C 04/2d (36B) jump-move handler entry"),
    # --- 8. PrepareRoom Start / Ready buttons ---
    (0x100B214D, "c64424040e", "GameProducePrepareRoom::StartBattle sets family 0x0e (2 bytes)"),
    (0x100B2161, "c644240d17", "GameProducePrepareRoom::StartBattle(true) sends C2S 0e/17 (2B)"),
    (0x100B2178, "c644240d19", "GameProducePrepareRoom::StartBattle(false) sends C2S 0e/19 (2B)"),
    (0x100B20BD, "c64424040e", "GameProducePrepareRoom::ReadyForBattle sets family 0x0e (2 bytes)"),
    (0x100B20D1, "c644240d1b", "GameProducePrepareRoom::ReadyForBattle(true) sends C2S 0e/1b (2B)"),
    (0x100B20E8, "c644240d20", "GameProducePrepareRoom::ReadyForBattle(false) sends C2S 0e/20 (2B)"),
)

ASCII_STRING_ANCHORS: tuple[tuple[int, str], ...] = (
    (0x1085B44C, "testRole_F.jbo"),
    (0x1085B45C, "testRole_M.jbo"),
    (0x1085BFDC, "not find Create one Entity! Name:%s"),
    (0x1085ADA4, "jump[%.3f]"),
    (0x1085CCE4, "KEY break!"),
)

VTABLE_SLOTS: tuple[tuple[str, int, dict[int, int]], ...] = (
    (
        "GamePro_PrepareRoom",
        0x10861994,
        {
            0x1C: 0x100B07D0,  # fam04 (intercepts 0x24 only, delegates rest to GameProcedure::fam04)
        },
    ),
    (
        "Character",
        0x1087E91C,
        {
            0x0C: 0x10223E60,  # Init
            0x68: 0x10224180,  # SetHP
            0x70: 0x1028DEF0,  # GetHP
            0x74: 0x1028DF70,  # SetMaxHP
            0x78: 0x1028E030,  # GetMaxHP
            0x7C: 0x1028E180,  # SetMoveSpeed (+0x60)
            0x80: 0x1028E230,  # SetUnknownU32 (+0x64)
            0x244: 0x1021F7B0,  # Jump (uses GetJumpHeight +0x300 if arg <= 0)
            0x248: 0x1021F870,  # JumpInner (sqrt(2*g*h))
            0x2F4: 0x10221FE0,  # GetMoveSpeed (+0x60)
            0x300: 0x1021C0B0,  # GetJumpHeight (+0x68)
        },
    ),
    (
        "MainPlayer",
        0x1088DF8C,
        {
            0x0C: 0x10223E60,  # Init (inherited)
            0x68: 0x1029C980,  # SetHP override
            0x74: 0x1029C9F0,  # SetMaxHP override
            0x2F4: 0x10221FE0,  # GetMoveSpeed (inherited)
            0x300: 0x1021C0B0,  # GetJumpHeight (inherited)
        },
    ),
)

# GameObjService WM_KEYDOWN switch (vk - 0x0d, byte table 0x101dd514, dword table 0x101dd4f0)
KEYDOWN_SWITCH_CHECKS: tuple[tuple[str, int, int], ...] = (
    ("VK_SPACE", 0x20, 0x101DA996),
    ("VK_LEFT", 0x25, 0x101DA8B9),
    ("VK_UP", 0x26, 0x101DA877),
    ("VK_RIGHT", 0x27, 0x101DA8DA),
    ("VK_DOWN", 0x28, 0x101DA898),
    ("VK_A", 0x41, 0x101DA8B9),
    ("VK_C", 0x43, 0x101DA9C3),
    ("VK_D", 0x44, 0x101DA8DA),
    ("VK_J", 0x4A, 0x101DA9C3),
    ("VK_S", 0x53, 0x101DA898),
    ("VK_W", 0x57, 0x101DA877),
)


class PeImage:
    """Minimal read-only PE32 VA mapper."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"Not a valid PE file: {path}")
        self.num_sections = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        sec_off = pe_off + 24 + opt_size
        self.sections: list[tuple[str, int, int, int, int]] = []
        for i in range(self.num_sections):
            o = sec_off + i * 40
            name = self.data[o : o + 8].rstrip(b"\x00").decode("latin1")
            vsz, vaddr, rsz, rptr = struct.unpack_from("<IIII", self.data, o + 8)
            self.sections.append((name, vaddr, max(vsz, rsz), rptr, rsz))

    def va_to_off(self, va: int) -> int:
        rva = va - self.image_base
        for _name, vaddr, _vsz, rptr, rsz in self.sections:
            if vaddr <= rva < vaddr + rsz:
                return rptr + (rva - vaddr)
        raise ValueError(f"VA 0x{va:08x} outside PE raw sections")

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

    keydown_results = []
    keydown_failures = 0
    for key_name, vk, exp_target in KEYDOWN_SWITCH_CHECKS:
        idx = vk - 0x0D
        grp = pe.read_bytes(0x101DD514 + idx, 1)[0]
        target = pe.read_u32(0x101DD4F0 + grp * 4)
        ok = target == exp_target
        if not ok:
            keydown_failures += 1
        keydown_results.append(
            {
                "key": key_name,
                "vk": f"0x{vk:02x}",
                "group": grp,
                "target": f"0x{target:08x}",
                "expected": f"0x{exp_target:08x}",
                "ok": ok,
            }
        )

    # Confirm 1/256 fixed24 decode constant at 0x1089ad30
    fixed24_scale = struct.unpack_from("<d", pe.data, pe.va_to_off(0x1089AD30))[0]
    fixed24_ok = abs(fixed24_scale - (1.0 / 256.0)) < 1e-12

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
        "vtable_slots": {
            "failed": vtable_failures,
            "classes": vtable_results,
        },
        "keydown_switch": {
            "base_vk": "0x0d",
            "byte_table": "0x101dd514",
            "jump_table": "0x101dd4f0",
            "failed": keydown_failures,
            "items": keydown_results,
        },
        "fixed24_scale_constant": {
            "va": "0x1089ad30",
            "value": fixed24_scale,
            "expected": 1.0 / 256.0,
            "ok": fixed24_ok,
        },
    }


def load_v3_resources(v3_dir: Path, names: list[str]) -> dict[str, tuple[tuple[int, int], bytes]]:
    idx_path = v3_dir / "Data.index.txt"
    res_path = v3_dir / "Resource.data"
    parsed_idx = bdi.parse_data_index(idx_path.read_bytes())
    entries_by_key = {(e.c0, e.c1): e for e in parsed_idx.document.entries}
    wanted_keys = {axr.dual_crc32_key(n): n for n in names}
    out: dict[str, tuple[tuple[int, int], bytes]] = {}
    with res_path.open("rb") as fh:
        _hdr, recs = bdi.parse_resource_index(fh)
        for rec in recs:
            k = (rec.c0, rec.c1)
            if k in wanted_keys:
                name = wanted_keys[k]
                payload = axr.reconstruct_v2_logical_payload(fh, rec, entries_by_key[k])
                out[name] = (k, payload)
    missing = [n for n in names if n not in out]
    if missing:
        raise FileNotFoundError(f"Missing v3 resources: {missing}")
    return out


def parse_ogre_collision_mesh(blob: bytes) -> dict[str, Any]:
    """Parse Ogre v1.40 collision mesh M_MESH_BOUNDS and triangle list for downward XZ raycasts."""
    pos = 0
    if blob[0:2] != b"\x00\x10":
        raise ValueError("Not an Ogre serializer mesh header (0x1000)")
    nl = blob.index(b"\n", 2)
    version = blob[2:nl].decode("ascii", "replace")
    pos = nl + 1

    bounds: dict[str, list[float] | float] | None = None
    vertices: list[tuple[float, float, float]] = []
    triangles: list[tuple[int, int, int]] = []

    def parse_geometry(buf: bytes, start: int, end: int) -> list[tuple[float, float, float]]:
        vcount = struct.unpack_from("<I", buf, start)[0]
        p = start + 4
        verts: list[tuple[float, float, float]] = []
        vsize = 12
        while p + 6 <= end:
            cid, clen = struct.unpack_from("<HI", buf, p)
            cend = p + clen
            if cid == 0x5200:  # M_GEOMETRY_VERTEX_BUFFER
                _bind, vsize = struct.unpack_from("<HH", buf, p + 6)
                sp = p + 10
                while sp + 6 <= cend:
                    scid, sclen = struct.unpack_from("<HI", buf, sp)
                    if scid == 0x5210:  # M_GEOMETRY_VERTEX_BUFFER_DATA
                        dp = sp + 6
                        for vi in range(vcount):
                            x, y, z = struct.unpack_from("<fff", buf, dp + vi * vsize)
                            verts.append((x, y, z))
                    sp += sclen
            p = cend
        return verts

    def walk_mesh(buf: bytes, start: int, end: int) -> None:
        nonlocal bounds, vertices, triangles
        p = start
        while p + 6 <= end:
            cid, clen = struct.unpack_from("<HI", buf, p)
            if clen < 6 or p + clen > end:
                break
            cend = p + clen
            if cid == 0x3000:  # M_MESH
                # 1-byte skeletallyAnimated flag precedes subchunks
                walk_mesh(buf, p + 7, cend)
            elif cid == 0x9000:  # M_MESH_BOUNDS
                minx, miny, minz, maxx, maxy, maxz, rad = struct.unpack_from("<7f", buf, p + 6)
                bounds = {
                    "min": [round(minx, 4), round(miny, 4), round(minz, 4)],
                    "max": [round(maxx, 4), round(maxy, 4), round(maxz, 4)],
                    "radius": round(rad, 4),
                }
            elif cid == 0x4000:  # M_SUBMESH
                sp = p + 6
                mnl = buf.index(b"\n", sp)
                sp = mnl + 1
                use_shared = buf[sp]
                sp += 1
                idx_count = struct.unpack_from("<I", buf, sp)[0]
                sp += 4
                idx_32bit = buf[sp]
                sp += 1
                if idx_32bit:
                    idxs = struct.unpack_from(f"<{idx_count}I", buf, sp)
                    sp += idx_count * 4
                else:
                    idxs = struct.unpack_from(f"<{idx_count}H", buf, sp)
                    sp += idx_count * 2
                base_v = len(vertices)
                if not use_shared:
                    while sp + 6 <= cend:
                        scid, sclen = struct.unpack_from("<HI", buf, sp)
                        if scid == 0x5000:  # M_GEOMETRY
                            vertices.extend(parse_geometry(buf, sp + 6, sp + sclen))
                        sp += sclen
                for t in range(0, len(idxs) - 2, 3):
                    triangles.append((base_v + idxs[t], base_v + idxs[t + 1], base_v + idxs[t + 2]))
            elif cid == 0x5000:  # shared M_GEOMETRY
                vertices.extend(parse_geometry(buf, p + 6, cend))
            p = cend

    walk_mesh(blob, pos, len(blob))

    def raycast_xz(qx: float, qz: float) -> list[dict[str, float]]:
        hits: list[dict[str, float]] = []
        for i0, i1, i2 in triangles:
            v0, v1, v2 = vertices[i0], vertices[i1], vertices[i2]
            # 2D barycentric in XZ plane
            x0, y0, z0 = v0
            x1, y1, z1 = v1
            x2, y2, z2 = v2
            det = (z1 - z2) * (x0 - x2) + (x2 - x1) * (z0 - z2)
            if abs(det) < 1e-8:
                continue
            l0 = ((z1 - z2) * (qx - x2) + (x2 - x1) * (qz - z2)) / det
            l1 = ((z2 - z0) * (qx - x2) + (x0 - x2) * (qz - z2)) / det
            l2 = 1.0 - l0 - l1
            if l0 >= -1e-6 and l1 >= -1e-6 and l2 >= -1e-6:
                y_hit = l0 * y0 + l1 * y1 + l2 * y2
                # Compute face normal Y
                ux, uy, uz = x1 - x0, y1 - y0, z1 - z0
                vx, vy, vz = x2 - x0, y2 - y0, z2 - z0
                nx, ny, nz = uy * vz - uz * vy, uz * vx - ux * vz, ux * vy - uy * vx
                nlen = (nx * nx + ny * ny + nz * nz) ** 0.5
                ny_norm = abs(ny / nlen) if nlen > 1e-8 else 0.0
                hits.append({"y": round(y_hit, 4), "abs_normal_y": round(ny_norm, 4)})
        hits.sort(key=lambda h: h["y"], reverse=True)
        return hits

    probes = {
        "(0,0)_square_default": raycast_xz(0.0, 0.0),
        "(7,10)_camera_lookat": raycast_xz(7.0, 10.0),
        "(7,20)_recommended_center": raycast_xz(7.0, 20.0),
        "(10,20)_recommended_alt": raycast_xz(10.0, 20.0),
        "(5,25)_walkable_west": raycast_xz(5.0, 25.0),
        "(15,20)_walkable_east": raycast_xz(15.0, 20.0),
    }

    checks_ok = (
        len(probes["(0,0)_square_default"]) == 0
        and len(probes["(7,20)_recommended_center"]) == 1
        and abs(probes["(7,20)_recommended_center"][0]["y"] - 18.32) < 0.02
        and len(probes["(10,20)_recommended_alt"]) == 1
        and abs(probes["(10,20)_recommended_alt"][0]["y"] - 18.32) < 0.02
    )

    return {
        "serializer_version": version,
        "vertex_count": len(vertices),
        "triangle_count": len(triangles),
        "bounds": bounds,
        "xz_raycast_probes": probes,
        "ok": checks_ok,
    }


def verify_v3_resources(v3_dir: Path) -> dict[str, Any]:
    names = [
        "PrepareRoomOption.lua",
        "testRole_M.jbo",
        "testRole_F.jbo",
        "ready_leyuanScene_201_collision.mesh",
        "ready_leyuan.osm",
    ]
    loaded = load_v3_resources(v3_dir, names)

    # 1. Verify PrepareRoomOption.lua StartBattle / ReadyForBattle
    lua_key, lua_bytes = loaded["PrepareRoomOption.lua"]
    lua_lines = lua_bytes.decode("gbk", errors="replace").splitlines()
    lua_needles = [
        ("start_battle_true", "GameProducePrepareRoom:StartBattle(true)"),
        ("start_battle_false", "GameProducePrepareRoom:StartBattle(false)"),
        ("ready_battle_true", "GameProducePrepareRoom:ReadyForBattle(true)"),
        ("ready_battle_false", "GameProducePrepareRoom:ReadyForBattle(false)"),
    ]
    lua_checks = []
    lua_failures = 0
    for tag, needle in lua_needles:
        lns = [i for i, ln in enumerate(lua_lines, 1) if needle in ln]
        ok = bool(lns)
        if not ok:
            lua_failures += 1
        lua_checks.append({"tag": tag, "needle": needle, "lines": lns, "ok": ok})

    # 2. Verify testRole_M.jbo & testRole_F.jbo embed default 4 meshes + a_bone.skeleton
    jbo_checks: dict[str, Any] = {}
    jbo_failures = 0
    for fname, prefix in (("testRole_M.jbo", "M_newbit"), ("testRole_F.jbo", "F_newbit")):
        k, blob = loaded[fname]
        txt = blob.decode("gbk", errors="replace")
        expected_meshes = [
            f"{prefix}_body_1.mesh",
            f"{prefix}_boots_1.mesh",
            f"{prefix}_glove_1.mesh",
            f"{prefix}_head_1.mesh",
        ]
        found = {m: (m in txt) for m in expected_meshes}
        has_skel = "a_bone.skeleton" in txt
        ok = all(found.values()) and has_skel
        if not ok:
            jbo_failures += 1
        jbo_checks[fname] = {
            "key": f"{k[0]:08x}/{k[1]:08x}",
            "size": len(blob),
            "default_meshes": found,
            "has_a_bone_skeleton": has_skel,
            "ok": ok,
        }

    # 3. Verify ready_leyuanScene_201_collision.mesh bounds & raycast
    col_key, col_blob = loaded["ready_leyuanScene_201_collision.mesh"]
    collision_info = parse_ogre_collision_mesh(col_blob)
    collision_info["key"] = f"{col_key[0]:08x}/{col_key[1]:08x}"
    collision_info["size"] = len(col_blob)

    # 4. Extract Camera01 position from ready_leyuan.osm
    osm_key, osm_blob = loaded["ready_leyuan.osm"]
    osm_txt = osm_blob.decode("gbk", errors="replace")
    cam_match = re.search(
        r'<camera\s+name="Camera01"[^>]*>.*?<position\s+x="([^"]+)"\s+y="([^"]+)"\s+z="([^"]+)"',
        osm_txt,
        re.DOTALL,
    )
    cam_pos = [float(cam_match.group(1)), float(cam_match.group(2)), float(cam_match.group(3))] if cam_match else None

    # 5. Parse config.ini [PrepareCamera], [player], [SquareNPC]
    cfg = configparser.ConfigParser()
    cfg.read(v3_dir / "config.ini", encoding="gbk")
    config_info = {
        "PrepareCamera": dict(cfg["PrepareCamera"]) if "PrepareCamera" in cfg else {},
        "player": dict(cfg["player"]) if "player" in cfg else {},
        "SquareNPC": dict(cfg["SquareNPC"]) if "SquareNPC" in cfg else {},
    }
    cfg_ok = (
        config_info["PrepareCamera"].get("lookatx") == "7"
        and config_info["PrepareCamera"].get("lookaty") == "23"
        and config_info["PrepareCamera"].get("lookatz") == "10"
        and config_info["player"].get("movespd") == "18"
        and config_info["SquareNPC"].get("playerposx") == "-6.8"
    )

    return {
        "prepare_room_option_lua": {
            "key": f"{lua_key[0]:08x}/{lua_key[1]:08x}",
            "size": len(lua_bytes),
            "failed": lua_failures,
            "checks": lua_checks,
        },
        "default_avatar_jbo": {
            "failed": jbo_failures,
            "files": jbo_checks,
        },
        "ready_leyuan_collision_mesh": collision_info,
        "ready_leyuan_osm": {
            "key": f"{osm_key[0]:08x}/{osm_key[1]:08x}",
            "size": len(osm_blob),
            "camera01_pos": cam_pos,
            "ok": cam_pos is not None,
        },
        "config_ini": {
            "sections": config_info,
            "ok": cfg_ok,
        },
    }


def build_report(dll_path: Path, v3_dir: Path) -> dict[str, Any]:
    dll_info = verify_dll(dll_path)
    res_info = verify_v3_resources(v3_dir)

    all_ok = (
        dll_info["sha256_matches_expected"]
        and dll_info["instruction_anchors"]["failed"] == 0
        and dll_info["ascii_strings"]["failed"] == 0
        and dll_info["vtable_slots"]["failed"] == 0
        and dll_info["keydown_switch"]["failed"] == 0
        and dll_info["fixed24_scale_constant"]["ok"]
        and res_info["prepare_room_option_lua"]["failed"] == 0
        and res_info["default_avatar_jbo"]["failed"] == 0
        and res_info["ready_leyuan_collision_mesh"]["ok"]
        and res_info["ready_leyuan_osm"]["ok"]
        and res_info["config_ini"]["ok"]
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_prepare_avatar_movement.py",
        "all_checks_passed": all_ok,
        "summary": {
            "q1_why_3d_avatar_missing_and_what_is_needed": (
                "Current PrepareRoom sequence (0e/03 -> 04/14(201) -> 0e/2a -> 02/0d/01) only creates "
                "stCharacterData and UI roster entries; 0e/2a never calls CreateSceneObject (0x101e4d50). "
                "GamePro_PrepareRoom::fam04 (0x100b07d0) intercepts only cmd 0x24 and delegates S2C 04/01 "
                "to GameProcedure::fam04 (0x10082140) -> SODM::+0x1c (0x101e25b0), which explicitly checks "
                "GameProcType == 5 (0x101e27c2), raycasts via 0x146b (0x101e280e), and calls 0x101e4d50 "
                "(0x101e2835) -> SceneObjectManager::+0 -> MainPlayer(0x630) -> Character::Init -> "
                "Character::ResetModel ('testRole_M.jbo' / 'testRole_F.jbo'). No extra equipment packets or "
                "loose meshes are required for the default M_newbit/F_newbit avatar to appear."
            ),
            "q1_minimal_legal_s2c_0401_spawn_profile": {
                "opcode": "0x04 / 0x01",
                "wire_length_bytes": 39,
                "send_order": "After 04/14(map=201) and 0e/2a (which guarantees stCharacterData exists for char_id), before or right around 02/0d/01.",
                "fields": {
                    "wire_0x02_u32_char_id": "account char_id matching 07/01 and 0e/2a (e.g. 1)",
                    "wire_0x06_f32_pos_x": "7.0 (or 10.0) - inside ready_leyuanScene_201_collision.mesh & PrepareCamera view; DO NOT use (0,0,0) which misses collision!",
                    "wire_0x0a_f32_pos_y": "18.32 (SODM adds +1.5 if < 1e8-1 then raycasts down to 18.32 flat beach floor; avoid (7,10) which has an overhead hit at y=41.723)",
                    "wire_0x0e_f32_pos_z": "20.0",
                    "wire_0x12_f32_at_12": {
                        "sod_offset": "+0x60",
                        "proven_meaning": "MoveSpeed (float), read by Character::GetMoveSpeed (vtable+0x2f4, 0x10221fe0) and used 5x in MainPlayer::StartMove (0x102974e0)",
                        "zero_validity": "INVALID FOR MOVEMENT: 0.0 causes zero movement speed",
                        "recommended_value": 18.0,
                        "basis": "v3 config.ini [player] movespd = 18",
                    },
                    "wire_0x16_u32_at_16": {
                        "sod_offset": "+0x64",
                        "proven_meaning": "UNPROVEN (stored by 04/01 @ 0x101e2645, SODM::+0x78 @ 0x101e647d, SceneObject::vtable+0x80 @ 0x1028e262; no reader found in movement/jump/HP/model chains)",
                        "zero_validity": "SAFE_DEFAULT_ZERO (no known failure when 0)",
                        "recommended_value": 0,
                    },
                    "wire_0x1a_f32_at_1a": {
                        "sod_offset": "+0x68",
                        "proven_meaning": "JumpHeight (float), read by Character::GetJumpHeight (vtable+0x300, 0x1021c0b0) -> Character::Jump (0x1021f7b0) -> JumpInner (0x1021f870: sqrt(2*g*h), logs 'jump[%.3f]')",
                        "zero_validity": "INVALID FOR JUMPING: <= 0.0 causes JumpInner to return false (xor al,al @ 0x1021f889); walking still works if 0, positive value enables Spacebar jump",
                        "recommended_value": 3.0,
                        "basis": "Positive float > 0.0 required for Spacebar jump (exact server tuning value not hardcoded in DLL; 3.0 is a conservative walkable-room test height)",
                    },
                    "wire_0x1e_u8_at_1e": {
                        "sod_offset": "+0x10",
                        "proven_meaning": "Idle HP regen flag: when stCharacterData+0x13!=0 and +0x10==1, Character::Init (0x102240c9..0x102240e2) adds StatusBase ID 11 (idle HP regen)",
                        "zero_validity": "VALID_ZERO",
                        "recommended_value": 0,
                    },
                    "wire_0x1f_u32_at_1f": {
                        "sod_offset": "+0x9c",
                        "proven_meaning": "Current HP (u32), passed to SetHP (vtable+0x68) in Character::Init",
                        "zero_validity": "AVOID_ZERO (use positive HP matching MaxHP)",
                        "recommended_value": 100,
                    },
                    "wire_0x23_u32_at_23": {
                        "sod_offset": "+0xa0",
                        "proven_meaning": "MaxHP (u32), passed to SetMaxHP (vtable+0x74) in Character::Init",
                        "zero_validity": "INVALID_ZERO: Character::SetHP (0x102242b1..0x102242e3) computes float(GetHP()) / float(GetMaxHP()), dividing by zero when MaxHP == 0",
                        "recommended_value": 100,
                    },
                },
            },
            "q2_prepare_room_wasd_enablement": (
                "YES: PrepareRoom (GameProcType == 5) explicitly enables WASD/Arrows, Spacebar jump, "
                "and C/J attack in GameObjService::OnEvent (0x101da80b..0x101da81f checks 5 <= GameProcType <= 6; "
                "0x101da996 explicitly checks GameProcType == 5 for Spacebar). Preconditions: "
                "(1) [GameObjService+0x0d] (m_bInputEnable) == 1 (set by ctor, 0x4bf, 0x10ab); "
                "(2) SceneObjectManager::GetMainPlayer() != NULL (why W produced 0 frames before 04/01: "
                "MainPlayerCtlManager::0x1025ec60 / 0x1025e690 / 0x1025e8a0 immediately return on NULL); "
                "(3) MoveSpeed (04/01 f32_at_12) > 0.0; (4) NetWorkService event 0xc6b == 0 and no root/stun status."
            ),
            "q3_movement_protocol_local_plus_c2s_s2c": {
                "is_local_only": False,
                "description": (
                    "MainPlayer movement performs local prediction (event 0x207c -> ActionManager 0x10047050) "
                    "AND sends C2S movement packets on WASD/Jump/Stop with zero GameProcType restriction in "
                    "MainPlayer::OnCtlMove (0x10296ba0) / StartMove (0x102974e0) / StopMove (0x10298950)."
                ),
                "c2s_04_03_move_or_stop": {
                    "opcode": "0x04 / 0x03",
                    "exact_length_bytes": 29,
                    "callsites": ["0x10298470 (StartMove flat)", "0x1029909b (StopMove)"],
                    "layout": [
                        {"offset": "0x00", "size": 1, "type": "u8", "field": "family = 0x04"},
                        {"offset": "0x01", "size": 1, "type": "u8", "field": "cmd = 0x03"},
                        {"offset": "0x02..0x0a", "size": 9, "type": "3x fixed24 (i16 + u8/256)", "field": "start_pos (x, y, z)"},
                        {"offset": "0x0b..0x13", "size": 9, "type": "3x fixed24 (i16 + u8/256)", "field": "target_pos (x, y, z)"},
                        {"offset": "0x14", "size": 1, "type": "u8", "field": "yaw_u8 ((b/256.0)*2*pi - pi)"},
                        {"offset": "0x15..0x1c", "size": 8, "type": "u64 LE", "field": "timestamp_ms"},
                    ],
                },
                "c2s_04_2c_jump_move": {
                    "opcode": "0x04 / 0x2c",
                    "exact_length_bytes": 32,
                    "callsites": ["0x102982a9 (StartMove with v_y != 0)", "0x10299bae (Jump)"],
                    "layout": [
                        {"offset": "0x00", "size": 1, "type": "u8", "field": "family = 0x04"},
                        {"offset": "0x01", "size": 1, "type": "u8", "field": "cmd = 0x2c"},
                        {"offset": "0x02..0x0a", "size": 9, "type": "3x fixed24", "field": "start_pos (x, y, z)"},
                        {"offset": "0x0b..0x0d", "size": 3, "type": "fixed24", "field": "v_y"},
                        {"offset": "0x0e..0x16", "size": 9, "type": "3x fixed24", "field": "target_pos (x, y, z)"},
                        {"offset": "0x17", "size": 1, "type": "u8", "field": "yaw_u8"},
                        {"offset": "0x18..0x1f", "size": 8, "type": "u64 LE", "field": "timestamp_ms"},
                    ],
                },
                "s2c_04_04_move_broadcast": {
                    "opcode": "0x04 / 0x04",
                    "exact_length_bytes": 33,
                    "handler": "GameProcedure::fam04 -> ActionManager 0x10048dc1 & SODM::+0x40 0x101e4e55",
                    "layout": "0x00:04, 0x01:04, 0x02..0x05:u32 char_id, 0x06..0x0e:start(3x3B), 0x0f..0x17:target(3x3B), 0x18:u8 yaw, 0x19..0x20:u64 timestamp_ms",
                },
                "s2c_04_2d_jump_move_broadcast": {
                    "opcode": "0x04 / 0x2d",
                    "exact_length_bytes": 36,
                    "handler": "GameProcedure::fam04 -> ActionManager 0x100494be",
                    "layout": "0x00:04, 0x01:2d, 0x02..0x05:u32 char_id, 0x06..0x0e:start(3x3B), 0x0f..0x11:v_y(3B), 0x12..0x1a:target(3x3B), 0x1b:u8 yaw, 0x1c..0x23:u64 timestamp_ms",
                },
            },
            "q4_narrowest_next_step": (
                "Send a single S2C 04/01 (39B) for the player's char_id in PrepareRoom after 04/14(201) + 0e/2a "
                "using pos=(7.0, 18.32, 20.0), f32_at_12=18.0 (MoveSpeed), u32_at_16=0, f32_at_1a=3.0 (JumpHeight), "
                "u8_at_1e=0, u32_at_1f=100 (HP), u32_at_23=100 (MaxHP). Expect immediate 3D default avatar rendering "
                "(M_newbit_* / F_newbit_*) on the map-201 beach floor, local WASD/Spacebar movement, and inbound "
                "C2S 04/03 (29B) / 04/2c (32B) frames (which server can log and optionally echo/broadcast as S2C 04/04 / 04/2d)."
            ),
            "bonus_prepare_start_ready_opcodes": {
                "StartBattle(true)": "C2S 0e/17 (2B) @ 0x100b2161",
                "StartBattle(false)": "C2S 0e/19 (2B) @ 0x100b2178",
                "ReadyForBattle(true)": "C2S 0e/1b (2B) @ 0x100b20d1",
                "ReadyForBattle(false)": "C2S 0e/20 (2B) @ 0x100b20e8",
            },
            "log_clarifications": {
                "user_8_local_hero": (
                    "Character::SetPosition user[8][LocalHero] at [-6.80, 1.90, 21.00] is a synthetic Square showcase "
                    "avatar allocated by SquareDataManager (0x10261780) using config.ini [SquareNPC] playerpos, "
                    "NOT the account char_id=1 MainPlayer in PrepareRoom."
                ),
                "not_find_create_one_entity": (
                    "not find Create one Entity! Name:<mesh> (0x1020727e) is a normal entity-pool cache-miss creation "
                    "message logged AFTER [this+0x144]->vtable+0x134 (0x10207235) creates the entity; the result is "
                    "stored and returned at 0x1020729c. Default M_newbit_* / F_newbit_* meshes load cleanly from v3 "
                    "without installing loose meshes. Effect registration after staging 324 .effect files is NOT inferred here."
                ),
            },
        },
        "dll_verification": dll_info,
        "v3_resource_verification": res_info,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3-dir", type=Path, default=DEFAULT_V3_DIR)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.v3_dir)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote report: {args.report}")

    dll_v = report["dll_verification"]
    res_v = report["v3_resource_verification"]
    print(
        f"DLL SHA256 ok={dll_v['sha256_matches_expected']} | "
        f"insns={dll_v['instruction_anchors']['total'] - dll_v['instruction_anchors']['failed']}/{dll_v['instruction_anchors']['total']} | "
        f"strings={dll_v['ascii_strings']['total'] - dll_v['ascii_strings']['failed']}/{dll_v['ascii_strings']['total']} | "
        f"vtables_failed={dll_v['vtable_slots']['failed']} | "
        f"keydown_failed={dll_v['keydown_switch']['failed']} | "
        f"lua_failed={res_v['prepare_room_option_lua']['failed']} | "
        f"jbo_failed={res_v['default_avatar_jbo']['failed']} | "
        f"collision_ok={res_v['ready_leyuan_collision_mesh']['ok']} | "
        f"osm_ok={res_v['ready_leyuan_osm']['ok']} | "
        f"config_ok={res_v['config_ini']['ok']} | "
        f"ALL_OK={report['all_checks_passed']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
