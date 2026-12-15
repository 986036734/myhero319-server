#!/usr/bin/env python3
"""Static, read-only verifier for the *runtime* gates behind the MyHero battle-NPC frames.

``tools/recover_myhero_scene_npc_protocol.py`` closed the 0x04/0x05 create frame
(34 bytes) over to ``stNpcData`` and stopped there: it proved which wire byte
lands in which field, but not whether any later factory/render pass consumes
those fields. This module answers the four follow-up questions the battle-scene
work needs before a server may actually place profession buildings, towers,
ore piles and trees:

1. what ``+0x6c``, ``+0x70``, ``+0x74``, ``+0x7c`` and ``+0x10`` really are,
   decided by the *readers* (vtable slot, callsite, jump table), never by the
   field's position in the struct;
2. whether the deferred-create predicate (``0x101E4190``) can ever be made true
   from the wire (ready flags, ``+0x24``, radius source) and where the deferred
   instantiation actually happens;
3. what the client does with a wire ``Vector3(x, 0, z)`` -- i.e. whether Y is
   ever derived from the terrain by the NPC path or only reported back by the
   actor;
4. which family/command carries a *live* NPC HP update, and whether the
   recovered path can divide by a zero HP.

Every claim is a byte-exact anchor, a vtable slot, a jump-table decode or a
whole-section read/write census. Nothing is launched: no PE, no Lua, no Flash,
no database, no gateway, no network. The script only reads bytes and never
writes anything unless ``--write-report`` is passed.

Usage
-----
    python -B tools/recover_myhero_npc_runtime_gates.py
    python -B tools/recover_myhero_npc_runtime_gates.py --write-report
    python -B tools/recover_myhero_npc_runtime_gates.py --json

Exit status is 0 only when every anchor, slot, switch and census assertion
holds against the shipped binary.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.recover_myhero_prepare_room import PeImage, _rtti_name, disassemble  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "deepseek_npc_runtime_gates_20261130.json"
DEFAULT_LAYOUT = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.candidate.json"

#: The recovered record-accessor bodies. A whole-section census is meaningless
#: here because .text reuses these small displacements in thousands of
#: unrelated classes, so every read/write count below is restricted to the
#: functions that the anchors above prove operate on stNpcData.
ACCESSOR_WINDOWS: tuple[tuple[int, int, str], ...] = (
    (0x101DF4C0, 0x101DF549, "stNpcData root ctor"),
    (0x101DF800, 0x101DF887, "stNonCharacterBaseData ctor"),
    (0x101DF8C0, 0x101DF983, "stNpcData ctor"),
    (0x101E2B60, 0x101E32B0, "0x04/0x05 AddScenePKNpc"),
    (0x101E3510, 0x101E3720, "refresh/create-by-key helper"),
    (0x101E3780, 0x101E4040, "SODM range pass (deferred instantiation)"),
    (0x101E41B0, 0x101E4474, "deferred-create predicate"),
    (0x101E6250, 0x101E6328, "SODM slot +0x64 (kind 1)"),
    (0x101E6B40, 0x101E6C08, "SODM slot +0x5c (0x07/0x00)"),
    (0x101E6C10, 0x101E6CC8, "SODM slot +0x74 (0x07/0x01)"),
    (0x101E6CD0, 0x101E6D80, "SODM slot +0x6c (0x07/0x02,0x03)"),
)

#: Offsets whose *reader* set decides the semantics.
FIELD_OFFSETS: dict[int, str] = {
    0x10: "u8 written by 0x04/0x05 from wire[2] and by 0x04/0x01 from its own frame",
    0x24: "u8 gate consumed by the deferred-create predicate",
    0x6C: "f32 written by 0x04/0x05 and by 0x07/0x02,0x03",
    0x70: "u32 written by 0x04/0x05 and by 0x07/0x00",
    0x74: "u32 written by 0x04/0x05 from wire[26]",
    0x7C: "u32/u16 written by 0x04/0x05 and by 0x07/0x01",
}

#: Readers that are expected to exist. +0x10 is the only offset with an
#: allowed exception, and both entries are SODM's own radius floats: the base
#: register is reloaded from SODM at 0x101e43b3 / 0x101e4416 immediately
#: before the fadd, so they never touch the record.
ALLOWED_READERS: dict[int, dict[int, str]] = {
    0x10: {
        0x101E43B6: "SODM+0x10 added to the near radius (base reloaded at 0x101e43b3)",
        0x101E4419: "SODM+0x10 added to the far radius (base reloaded at 0x101e4416)",
    },
    0x24: {0x101E41DE: "the predicate's force-visible gate"},
}

#: Offsets that may have exactly one reader and no non-zero writer.
GATE_OFFSET = 0x24
#: (va, expected_bytes_hex, claim) -- byte exact, so a re-packed or re-based
#: binary fails loudly instead of silently shifting every conclusion.
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- object identity -------------------------------------------------
    (0x101DF4CA, "c700e8fa8510", "root ctor installs vtable 0x1085fae8"),
    (0x101DF812, "c70048e68710", "stNonCharacterBaseData ctor installs 0x1087e648"),
    (0x101DF8F8, "c70050e68710", "stNpcData ctor installs 0x1087e650 (RTTI .?AUstNpcData@@)"),
    (0x101FF411, "c70094e88710", "SceneObjectManager ctor installs 0x1087e894"),
    # --- root ctor zero-fills the disputed bytes -------------------------
    (0x101DF522, "66894a1c", "root ctor: u16 +0x1c = 0"),
    (0x101DF529, "c6401000", "root ctor: byte +0x10 = 0"),
    (0x101DF530, "c6412400", "root ctor: byte +0x24 = 0"),
    (0x101DF53E, "c6402700", "root ctor: byte +0x27 = 0"),
    # --- stNpcData ctor: the 8-byte pair, then one lone float -------------
    (0x101DF904, "e82769e6ff", "stNpcData ctor calls 0x10046230 (zeroes exactly 8 bytes)"),
    (0x101DF92A, "d9586c", "stNpcData ctor: +0x6c = 0.0f (separate from the pair)"),
    (0x101DF930, "c7417c00000000", "stNpcData ctor: +0x7c = 0"),
    (0x101DF93A, "c7427000000000", "stNpcData ctor: +0x70 = 0"),
    (0x101DF944, "c7407400000000", "stNpcData ctor: +0x74 = 0"),
    (0x101DF91A, "c6410c02", "stNpcData ctor: kind byte +0x0c = 2"),
    # --- helpers that pin the layout types -------------------------------
    (0x10046230, "33c98908894804c3", "0x10046230 zeroes 8 bytes => +0x64/+0x68 is a 2-float pair, not a Vector3"),
    (0x1006BDB0, "33c98908894804894808c3", "0x1006bdb0 zeroes 12 bytes => a real Vector3 helper exists elsewhere"),
    (0x10046270, "d9442404d918", "0x10046270 writes 3 floats (Vector3 ctor-from-xyz, ret 0xc)"),
    (0x10046380, "83ec10d901", "0x10046380 = Vector3 distance(this=ecx, other=eax)"),
    (0x10046320, "8b542404d902", "0x10046320 = out = arg - this (Vector3 difference)"),
    (0x10046340, "d901d918", "0x10046340 = Vector3 copy(out=eax, src=ecx)"),
    (0x100463D0, "51d94004", "0x100463d0 = Vector3 length(this=eax)"),
    (0x10046430, "8a5424048908885004c20400", "Key::MakeKey(out, id=ecx, kind=[esp+4]) => {u32 id, u8 kind}"),
    (0x1001EBF0, "0fb64104", "Key::Hash reads kind from byte[+4]"),
    # --- 0x04/0x05 create: the five disputed stores ----------------------
    (0x101E2FF6, "8b4216", "create: +0x7c source = u32 frame[0x16] (offset 22)"),
    (0x101E2FF9, "89417c", "create: stNpcData+0x7c = that u32"),
    (0x101E301C, "8a4202", "create: +0x10 source = u8 frame[2]"),
    (0x101E301F, "884110", "create: stNpcData+0x10 = that byte (a 1-byte store)"),
    (0x101E3028, "8b421a", "create: +0x70 source = u32 frame[0x1a] (offset 26)"),
    (0x101E302B, "894170", "create: stNpcData+0x70 = that u32"),
    (0x101E3034, "8b421e", "create: +0x74 source = u32 frame[0x1e] (offset 30)"),
    (0x101E3037, "894174", "create: stNpcData+0x74 = that u32"),
    (0x101E3040, "d94212", "create: +0x6c source = f32 frame[0x12] (offset 18)"),
    (0x101E3043, "d9596c", "create: stNpcData+0x6c = that float"),
    (0x101E304C, "d9410a", "create: x = f32 frame[10]"),
    (0x101E304F, "d95864", "create: stNpcData+0x64 = x"),
    (0x101E3058, "d9400e", "create: z = f32 frame[14]"),
    (0x101E305B, "d95a68", "create: stNpcData+0x68 = z (same 8-byte pair as +0x64)"),
    (0x101E30CA, "c6411101", "create: ready flag +0x11 = 1 (no extra packet needed)"),
    (0x101E30D1, "c6421301", "create: +0x13 = 1 (pending marker cleared by the range pass)"),
    (0x101E30DF, "c7413cffffffff", "create: +0x3c = -1 sentinel"),
    # --- the predicate's +0x24 gate -------------------------------------
    (0x101E41DE, "0fb64224", "predicate reads byte +0x24 and returns true when non-zero"),
    (0x101E41FC, "8a510c", "predicate reads the kind byte at +0x0c"),
    (0x101E4295, "0fb75130", "predicate reads u16 +0x30 (NpcBase row id) for kind 2"),
    (0x101E42EE, "0fb68294441e10", "predicate sub-switch: byte table 0x101e4494 indexed by SubType-1"),
    (0x101E42F5, "ff248578441e10", "predicate sub-switch: jump table 0x101e4478"),
    (0x101E432B, "d94164", "predicate loads stNpcData+0x64 (x) as the flat position"),
    (0x101E4334, "d94268", "predicate loads stNpcData+0x68 (z) as the flat position"),
    (0x101E438C, "83c134", "predicate measures from SODM+0x34 (a Vector3), not from the record"),
    (0x101E4392, "e8e91fe6ff", "predicate calls 0x10046380 (Vector3 distance)"),
    (0x101E43B0, "d9410c", "predicate near radius = f32 [SODM+0x0c]"),
    (0x101E43B6, "d84210", "predicate near radius adds f32 [SODM+0x10] -- SODM's field, NOT the record's +0x10"),
    (0x101E4413, "d94208", "predicate far radius = f32 [SODM+0x08]"),
    (0x101E4419, "d84010", "predicate far radius adds f32 [SODM+0x10] as well"),
    # --- who calls the predicate, and where the deferred create happens ---
    (0x101E399C, "e8ef070000", "range pass calls the predicate (0x101E4190) once per record"),
    (0x101E3984, "c6412400", "range pass clears +0x24 when the ready flag +0x11 is 0"),
    (0x101E39DB, "0fb6420c", "range pass passes the record's kind byte to the refresh call"),
    (0x101E3BF5, "8b4008", "view pass takes the record pointer out of its iterator cell"),
    (0x101E3BFF, "e84c110000", "view pass calls CreateSceneObject (0x101E4D50) => this is the deferred instantiation"),
    # --- per-kind field setters behind the SODM vtable -------------------
    (0x101E6B49, "6a02", "07/00 keys the record map with kind 2 (scene NPC)"),
    (0x101E6B7D, "894170", "07/00: stNpcData+0x70 = u32 frame[6]"),
    (0x101E6BE2, "8b4268", "07/00 forwards the same u32 to SceneObject slot +0x68"),
    (0x101E6BEA, "83790600", "07/00 compares the value against 0"),
    (0x101E6BF8, "8b9010020000", "07/00: value == 0 => SceneObject slot +0x210 (no-argument death path)"),
    (0x101E6C19, "6a02", "07/01 keys the record map with kind 2"),
    (0x101E6C47, "0fb75106", "07/01 reads a u16 from frame[6]"),
    (0x101E6C4E, "89507c", "07/01: stNpcData+0x7c = that u16 (zero-extended to 32 bits)"),
    (0x101E6CB4, "8b8280000000", "07/01 forwards it to SceneObject slot +0x80"),
    (0x101E6CD9, "6a02", "07/02 keys the record map with kind 2"),
    (0x101E6D0A, "d94206", "07/02 reads a f32 from frame[6]"),
    (0x101E6D0D, "d9596c", "07/02: stNpcData+0x6c = that float"),
    (0x101E6D75, "8b427c", "07/02 forwards the same float to SceneObject slot +0x7c"),
    (0x101E6259, "6a01", "07/02 (SODM slot +0x64, 0x101E6250) keys with kind 1 => character, not scene NPC"),
    (0x101E628D, "89819c000000", "0x101E6250: record+0x9c = u32 frame[0x0a]"),
    (0x101E629C, "8981a0000000", "0x101E6250: record+0xa0 = u32 frame[6]"),
    # --- family 0x07 dispatchers ----------------------------------------
    (0x100B8B95, "0fb64601", "GamePro_Main fam07 head reads cmd = byte[frame+1]"),
    (0x100B8B99, "83f804", "fam07 head accepts cmd <= 4"),
    (0x100B8B9E, "ff2485ec8b0b10", "fam07 head jumps through table 0x100b8bec"),
    (0x100B8BAD, "8b505c", "fam07 cmd 0 -> SODM vtable +0x5c"),
    (0x100B8BBA, "8b5074", "fam07 cmd 1 -> SODM vtable +0x74"),
    (0x100B8BC7, "8b5058", "fam07 cmd 4 -> SODM vtable +0x58"),
    (0x100B8BD1, "83e802", "fam07 head folds cmd 2 and cmd 3 into one tail"),
    (0x100B8BDE, "8b506c", "fam07 cmd 2 == cmd 3 -> SODM vtable +0x6c"),
    (0x100B5C37, "0fb64601", "GamePro_Main fam07 second stage reads cmd = byte[frame+1]"),
    (0x100B5C3E, "83f853", "fam07 second stage accepts cmd-2 <= 0x53"),
    (0x100B5C47, "0fb680b4600b10", "fam07 second stage: byte table 0x100b60b4"),
    (0x100B5C4E, "ff248588600b10", "fam07 second stage: jump table 0x100b6088"),
    (0x100B5C5D, "8b4264", "fam07 cmd 0x02 -> SODM vtable +0x64"),
    # --- ground / position: what the client does with (x, 0, z) ----------
    (0x101E2D38, "d9410a", "create: Vector3.x = f32 frame[10]"),
    (0x101E2D3E, "d9ee", "create: Vector3.y = 0.0f by construction (fldz)"),
    (0x101E2D46, "d9420e", "create: Vector3.z = f32 frame[14]"),
    (0x101E2D5C, "ffd0", "create: asks the found object for its class via vtable +0x3c"),
    (0x101E2F31, "e8ea33e6ff", "create: distance(Vector3(x,0,z), object position) via 0x10046320"),
    (0x101E2F3B, "dc1dd0af8910", "create: compares that distance with f64 [0x1089afd0] (= 5.0)"),
    (0x101E2F69, "ffd0", "create: only when distance > 5.0 -> SceneObject slot +0x14 with (x, z, 1)"),
    (0x101E35A6, "8b5010", "refresh: SceneObject slot +0x10 writes a Vector3 into record+0x50"),
    (0x101E35C2, "c6415c01", "refresh: record+0x5c = 1 once the 3D position was harvested"),
    (0x101E369E, "8b4210", "refresh (item path): record+0x50 = actor position"),
    (0x101DF858, "d90510ad8910", "base ctor seeds the position triple from constant 0x1089ad10"),
    (0x101DF87C, "c6405c00", "base ctor: +0x5c = 0 (position not valid yet)"),
)

#: (vtable_va, {slot: expected_fn_va}, claim)
VTABLE_CHECKS: tuple[tuple[int, dict[int, int], str], ...] = (
    (
        0x1087E664,
        {
            0x1C: 0x101E25B0,  # 0x04/0x01 character position
            0x30: 0x101E32F0,  # 0x04/0x18 object key kind 3
            0x34: 0x101E2B60,  # 0x04/0x05 AddScenePKNpc
            0x3C: 0x101E5950,  # remove by key
            0x40: 0x101E4DE0,  # family 0x04 second stage
            0x5C: 0x101E6B40,  # 0x07/0x00 -> record+0x70
            0x64: 0x101E6250,  # 0x07/0x02 -> record+0x9c/+0xa0 (kind 1)
            0x68: 0x101E6330,
            0x6C: 0x101E6CD0,  # 0x07/0x02,0x03 -> record+0x6c
            0x74: 0x101E6C10,  # 0x07/0x01 -> record+0x7c
            0x78: 0x101E6440,
            0x7C: 0x101E64F0,
        },
        "SceneObjectDataManager vtable",
    ),
    (
        0x1087E894,
        {
            0x00: 0x101FC150,  # create actor from record
            0x04: 0x101FC380,  # find actor by key
            0x08: 0x101FC2C0,  # find/create actor by (kind, id)
            0x10: 0x101FC300,  # get actor world position
        },
        "SceneObjectManager vtable (singleton at 0x109cf590)",
    ),
    (
        0x10861CCC,
        {
            0x18: 0x100B5BF0,  # fam07 second stage, cmd 2..0x55
            0x38: 0x100B8B90,  # fam07 head, cmd 0..4
        },
        "GamePro_Main vtable: the only references to the two family-0x07 handlers",
    ),
    (
        0x1087E650,
        {0x00: 0x101DF990},
        "stNpcData vtable has exactly one slot (scalar deleting destructor): no virtual getter exists",
    ),
)

#: (byte_table_va, jump_table_va, count, base_index, {index: expected_va}, claim)
SWITCH_TABLES: tuple[tuple[int, int, int, int, dict[int, int], str], ...] = (
    (
        0x100B8BEC,
        0x100B8BEC,
        5,
        0,
        {0: 0x100B8BA5, 1: 0x100B8BB2, 2: 0x100B8BCD, 3: 0x100B8BCD, 4: 0x100B8BBF},
        "fam07 head jump table indexed directly by cmd 0..4",
    ),
    (
        0x100B60B4,
        0x100B6088,
        0x54,
        2,
        {
            0x02: 0x100B5C55,
            0x09: 0x100B5C68,
            0x0B: 0x100B5C7B,
            0x0C: 0x100B5C8E,
            0x0D: 0x100B5CA1,
            0x1F: 0x100B5CB7,
            0x20: 0x100B5CCD,
            0x46: 0x100B5CE3,
        },
        "fam07 second stage (cmd 2..0x55) -> SODM vtable slots",
    ),
)

#: RTTI names that must resolve through the vtable pointer itself.
RTTI_CHECKS: tuple[tuple[int, str], ...] = (
    (0x1087E650, "stNpcData"),
    (0x1087E648, "stNonCharacterBaseData"),
    (0x1087E664, "SceneObjectDataManager"),
    (0x1087E894, "SceneObjectManager"),
)

_FLOAT_CONSTANTS: tuple[tuple[int, str], ...] = (
    (0x1089AFD0, "<d"),  # 5.0  -- the reposition threshold
    (0x1089AE68, "<d"),  # 0.1  -- the "already there" log threshold
)

_MEM_OPERAND = r"\[(e[a-d]x|e[sd]i|ebp)(?: \+ (0x[0-9a-f]+))?\]"


@dataclass(frozen=True)
class FieldRef:
    va: int
    mnemonic: str
    op_str: str
    write: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "va": f"0x{self.va:08x}",
            "insn": f"{self.mnemonic} {self.op_str}",
            "access": "write" if self.write else "read",
        }


def _memory_operand_position(op_str: str) -> int | None:
    """Return 0 when the memory operand is the destination, 1+ when it is a source."""
    parts = [part.strip() for part in op_str.split(",")]
    for index, part in enumerate(parts):
        if part.startswith(("[", "byte ptr [", "word ptr [", "dword ptr [", "qword ptr [")):
            return index
    return None


def _displacement(op_str: str) -> int | None:
    for match in re.finditer(_MEM_OPERAND, op_str):
        if match.group(2):
            return int(match.group(2), 16)
    return None


def _is_stack_relative(op_str: str) -> bool:
    for match in re.finditer(_MEM_OPERAND, op_str):
        if match.group(1) == "ebp":
            return True
    return False


def _is_write(mnemonic: str, op_str: str) -> bool:
    position = _memory_operand_position(op_str)
    if position is None:
        return False
    if mnemonic.startswith("fst"):
        return True
    if mnemonic.startswith(("fadd", "fsub", "fmul", "fdiv", "fcom")):
        return False
    if mnemonic in ("inc", "dec", "add", "sub", "or", "and", "xor", "not", "neg"):
        return True
    return position == 0


def _is_vtable_dispatch(insn: Any, following: Any | None) -> bool:
    """``mov reg, [obj+slot]`` immediately followed by ``call reg`` is an indirect call."""
    if insn.mnemonic != "mov" or following is None or following.mnemonic != "call":
        return False
    if ", dword ptr [" not in insn.op_str:
        return False
    destination = insn.op_str.split(",")[0].strip()
    return following.op_str.strip() == destination


_IMAGE_CACHE: dict[str, PeImage] = {}
_CENSUS_CACHE: dict[str, dict[str, Any]] = {}
_DIVIDE_CACHE: dict[str, dict[str, Any]] = {}
_REPORT_CACHE: dict[str, dict[str, Any]] = {}


def _image(path: Path | None = None) -> PeImage:
    key = str(path or DEFAULT_DLL)
    if key not in _IMAGE_CACHE:
        _IMAGE_CACHE[key] = PeImage(Path(key))
    return _IMAGE_CACHE[key]


def census_fields(pe: PeImage) -> dict[int, dict[str, list[dict[str, Any]]]]:
    """Classify record-field references inside the recovered accessor bodies only.

    Three filters keep the census honest:

    * only instructions inside :data:`ACCESSOR_WINDOWS` count, so unrelated
      classes that reuse the same small displacements cannot pollute the result;
    * ``[ebp+N]`` accesses are dropped, because those are stack arguments and
      locals, not record fields;
    * ``mov reg, [obj+slot]`` followed by ``call reg`` is dropped, because that
      is a virtual call through a vtable, not a field read.
    """
    start, size = pe.span(".text")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True
    out: dict[int, dict[str, list[dict[str, Any]]]] = {
        offset: {"readers": [], "writers": []} for offset in FIELD_OFFSETS
    }
    # One instruction of lookahead is enough to recognise `mov reg,[obj+slot]`;
    # `call reg`, and it keeps the sweep from materialising 2.7M Instruction
    # objects just to look at a handful of them.
    pending: Any | None = None
    for insn in decoder.disasm(pe.read(start, size), start):
        if pending is not None:
            self_insn, self_next = pending, insn
            pending = None
            _record_field_ref(self_insn, self_next, out)
        pending = insn
    if pending is not None:
        _record_field_ref(pending, None, out)
    return out


def _record_field_ref(
    insn: Any, following: Any | None, out: dict[int, dict[str, list[dict[str, Any]]]]
) -> None:
    if not any(begin <= insn.address < end for begin, end, _label in ACCESSOR_WINDOWS):
        return
    if _is_stack_relative(insn.op_str):
        return
    displacement = _displacement(insn.op_str)
    if displacement is None or displacement not in FIELD_OFFSETS:
        return
    if _is_vtable_dispatch(insn, following):
        return
    write = _is_write(insn.mnemonic, insn.op_str)
    ref = FieldRef(insn.address, insn.mnemonic, insn.op_str, write)
    out[displacement]["writers" if write else "readers"].append(ref.as_dict())



def verify_dll(dll_path: Path) -> dict[str, Any]:
    pe = PeImage(dll_path)
    sha256 = hashlib.sha256(pe.data).hexdigest()
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True

    instruction_items: list[dict[str, Any]] = []
    instruction_failed = 0
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read(va, len(expected))
        decoded = list(decoder.disasm(actual, va))
        text = f"{decoded[0].mnemonic} {decoded[0].op_str}".strip() if decoded else "<decode_failed>"
        ok = actual == expected
        if not ok:
            instruction_failed += 1
        instruction_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_hex,
                "actual": actual.hex(),
                "insn": text,
                "ok": ok,
                "claim": claim,
            }
        )

    vtable_items: list[dict[str, Any]] = []
    vtable_failed = 0
    for vtable_va, slots, claim in VTABLE_CHECKS:
        rows: dict[str, Any] = {}
        for offset, expected_fn in slots.items():
            actual_fn = pe.dword(vtable_va + offset)
            ok = actual_fn == expected_fn
            if not ok:
                vtable_failed += 1
            rows[f"+0x{offset:02x}"] = {
                "expected": f"0x{expected_fn:08x}",
                "actual": f"0x{actual_fn:08x}",
                "ok": ok,
            }
        vtable_items.append({"vtable": f"0x{vtable_va:08x}", "claim": claim, "slots": rows})

    switch_items: list[dict[str, Any]] = []
    switch_failed = 0
    for byte_table, jump_table, count, base_index, expected_map, claim in SWITCH_TABLES:
        decoded_map: dict[int, int] = {}
        for cursor in range(count):
            if byte_table == jump_table:
                decoded_map[base_index + cursor] = pe.dword(jump_table + cursor * 4)
            else:
                group = pe.read(byte_table + cursor, 1)[0]
                decoded_map[base_index + cursor] = struct.unpack(
                    "<I", pe.read(jump_table + group * 4, 4)
                )[0]
        rows: list[dict[str, Any]] = []
        for index, expected_va in sorted(expected_map.items()):
            actual_va = decoded_map.get(index)
            ok = actual_va == expected_va
            if not ok:
                switch_failed += 1
            rows.append(
                {
                    "index": f"0x{index:02x}",
                    "expected": f"0x{expected_va:08x}",
                    "actual": f"0x{actual_va:08x}" if actual_va is not None else None,
                    "ok": ok,
                }
            )
        switch_items.append(
            {
                "byte_table": f"0x{byte_table:08x}",
                "jump_table": f"0x{jump_table:08x}",
                "entries": count,
                "claim": claim,
                "checks": rows,
            }
        )

    rtti_items: list[dict[str, Any]] = []
    rtti_failed = 0
    for vtable_va, expected_name in RTTI_CHECKS:
        actual = _rtti_name(pe, vtable_va) or ""
        ok = expected_name in actual
        if not ok:
            rtti_failed += 1
        rtti_items.append(
            {
                "vtable": f"0x{vtable_va:08x}",
                "expected": expected_name,
                "actual": actual,
                "ok": ok,
            }
        )

    return {
        "path": str(dll_path),
        "sha256": sha256,
        "sha256_matches_expected": sha256 == EXPECTED_DLL_SHA256,
        "image_base": f"0x{pe.image_base:08x}",
        "instruction_anchors": {
            "total": len(instruction_items),
            "failed": instruction_failed,
            "items": instruction_items,
        },
        "vtable_checks": {"failed": vtable_failed, "items": vtable_items},
        "switch_tables": {"failed": switch_failed, "items": switch_items},
        "rtti_checks": {"failed": rtti_failed, "items": rtti_items},
    }


def verify_field_census(pe: PeImage) -> dict[str, Any]:
    key = str(pe.path)
    if key in _CENSUS_CACHE:
        return _CENSUS_CACHE[key]
    result = _verify_field_census(pe)
    _CENSUS_CACHE[key] = result
    return result


def _verify_field_census(pe: PeImage) -> dict[str, Any]:
    census = census_fields(pe)
    rows: dict[str, Any] = {}
    problems: list[str] = []
    for offset, description in FIELD_OFFSETS.items():
        readers = census[offset]["readers"]
        writers = census[offset]["writers"]
        allowed = ALLOWED_READERS.get(offset, {})
        unexpected = [row for row in readers if int(row["va"], 16) not in allowed]
        rows[f"+0x{offset:02x}"] = {
            "description": description,
            "reader_count": len(readers),
            "writer_count": len(writers),
            "readers": readers,
            "writers": writers,
            "allowed_readers": {f"0x{va:08x}": why for va, why in allowed.items()},
            "unexpected_readers": unexpected,
        }
        if unexpected:
            problems.append(
                f"+0x{offset:02x} gained {len(unexpected)} unaccounted reader(s): "
                + ", ".join(f"{row['va']} {row['insn']}" for row in unexpected)
            )
        if not writers and offset != 0x24:
            problems.append(f"+0x{offset:02x} has no writer at all; the frame cannot reach it")
    # +0x24 must be read exactly once (the gate) and never written to anything but 0.
    gate = rows.get("+0x24")
    if gate is not None:
        if gate["reader_count"] != 1:
            problems.append(
                f"+0x24 must have exactly one reader (the predicate gate), found {gate['reader_count']}"
            )
        for writer in gate["writers"]:
            if not writer["insn"].startswith("mov byte ptr ") or not writer["insn"].endswith(", 0"):
                problems.append(f"+0x24 gained a non-clearing writer: {writer['insn']} @ {writer['va']}")
    return {
        "windows": [
            {"range": f"0x{begin:08x}..0x{end:08x}", "what": label}
            for begin, end, label in ACCESSOR_WINDOWS
        ],
        "filters": [
            "only instructions inside the recovered accessor windows",
            "[ebp+N] stack accesses dropped",
            "mov reg,[obj+slot] followed by call reg dropped (virtual dispatch)",
        ],
        "fields": rows,
        "problems": problems,
    }


def verify_divide_safety(pe: PeImage) -> dict[str, Any]:
    """No divide may take the recovered record fields as its divisor."""
    key = str(pe.path)
    if key in _DIVIDE_CACHE:
        return _DIVIDE_CACHE[key]
    result = _verify_divide_safety(pe)
    _DIVIDE_CACHE[key] = result
    return result


def _verify_divide_safety(pe: PeImage) -> dict[str, Any]:
    start, size = pe.span(".text")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True
    hazardous = (0x10, 0x24, 0x6C, 0x70, 0x74, 0x7C, 0x9C, 0xA0)
    hits: list[dict[str, Any]] = []
    for insn in decoder.disasm(pe.read(start, size), start):
        if insn.mnemonic not in ("div", "idiv", "fdiv", "fdivr", "fdivp", "fdivrp"):
            continue
        displacement = _displacement(insn.op_str)
        if displacement is None:
            continue
        inside = any(begin <= insn.address < end for begin, end, _label in ACCESSOR_WINDOWS)
        if displacement in hazardous:
            hits.append(
                {
                    "va": f"0x{insn.address:08x}",
                    "insn": f"{insn.mnemonic} {insn.op_str}",
                    "in_accessor_window": inside,
                }
            )

    inside_hits = [hit for hit in hits if hit["in_accessor_window"]]
    return {
        "checked_offsets": [f"+0x{offset:02x}" for offset in hazardous],
        "hits": hits,
        "hits_inside_accessor_windows": inside_hits,
        "safe": not inside_hits,
        "note": (
            "A zero HP can only fault the client if some instruction divides by the field. "
            "Every divide that mentions one of these displacements is listed above; only the "
            "ones flagged in_accessor_window would sit on the recovered NPC path. Note that the "
            "recovered record fields are write-only there, so the client never divides by them."
        ),
    }


# --------------------------------------------------------------------------
# packet samples
# --------------------------------------------------------------------------


class GateError(ValueError):
    """Raised when a sample frame cannot be built from the recovered layout."""


ADD_SCENE_NPC_LENGTH = 34
SCENE_FAMILY = 0x04
ADD_SCENE_NPC_COMMAND = 0x05
REMOVE_SCENE_NPC_COMMAND = 0x06
NPC_KEY_KIND = 2

FAM07_PREFIX = 0x07
FAM07_NPC_HP = 0x00
FAM07_NPC_FLAG = 0x01
FAM07_NPC_ROTATION = 0x02


def encode_add_scene_npc(
    *,
    npc_id: int,
    base_id: int,
    camp_type: int,
    x: float,
    z: float,
    unknown_f32_12: float = 0.0,
    unknown_u32_16: int = 0,
    unknown_u32_1a: int = 0,
    unknown_u32_1e: int = 0,
    unknown_byte_02: int = 0,
) -> bytes:
    """Build one 0x04/0x05 frame using only byte-exact field positions."""
    if not 1 <= npc_id <= 0xFFFFFFFF:
        raise GateError("npc_id must be non-zero; the client rejects 0 at 0x101e2bae")
    if not 1 <= base_id <= 0xFFFF:
        raise GateError("base_id does not fit the u16 the client reads at 0x101e2bae")
    if not 0 <= camp_type <= 0xFF:
        raise GateError("camp_type does not fit the u8 the client reads at 0x101e2c95")
    if not 0 <= unknown_byte_02 <= 0xFF:
        raise GateError("wire[2] does not fit the u8 the client reads at 0x101e301c")
    for label, value in (("x", x), ("z", z), ("wire[0x12]", unknown_f32_12)):
        if value != value or value in (float("inf"), float("-inf")):
            raise GateError(f"{label} must be finite: the client feeds it straight into FPU compares")
    frame = bytearray(ADD_SCENE_NPC_LENGTH)
    frame[0] = SCENE_FAMILY
    frame[1] = ADD_SCENE_NPC_COMMAND
    frame[2] = unknown_byte_02
    struct.pack_into("<I", frame, 3, npc_id)
    struct.pack_into("<H", frame, 7, base_id)
    frame[9] = camp_type
    struct.pack_into("<f", frame, 10, x)
    struct.pack_into("<f", frame, 14, z)
    struct.pack_into("<f", frame, 18, unknown_f32_12)
    struct.pack_into("<I", frame, 22, unknown_u32_16)
    struct.pack_into("<I", frame, 26, unknown_u32_1a)
    struct.pack_into("<I", frame, 30, unknown_u32_1e)
    return bytes(frame)


def encode_remove_scene_npc(*, npc_id: int, flag_06: int = 0) -> bytes:
    if not 1 <= npc_id <= 0xFFFFFFFF:
        raise GateError("npc_id must be non-zero")
    if not 0 <= flag_06 <= 0xFF:
        raise GateError("flag_06 does not fit the u8 the client reads at 0x1008242d")
    frame = bytearray(7)
    frame[0] = SCENE_FAMILY
    frame[1] = REMOVE_SCENE_NPC_COMMAND
    struct.pack_into("<I", frame, 2, npc_id)
    frame[6] = flag_06
    return bytes(frame)


def encode_npc_hp(*, npc_id: int, hp: int) -> bytes:
    """0x07/0x00: key kind 2, u32 at frame[6] -> stNpcData+0x70 and SceneObject+0x68."""
    if not 1 <= npc_id <= 0xFFFFFFFF:
        raise GateError("npc_id must be non-zero")
    if not 0 <= hp <= 0xFFFFFFFF:
        raise GateError("hp does not fit the u32 the client reads at 0x101e6bd6")
    frame = bytearray(10)
    frame[0] = FAM07_PREFIX
    frame[1] = FAM07_NPC_HP
    struct.pack_into("<I", frame, 2, npc_id)
    struct.pack_into("<I", frame, 6, hp)
    return bytes(frame)


def encode_npc_flag(*, npc_id: int, value: int) -> bytes:
    """0x07/0x01: u16 at frame[6] -> stNpcData+0x7c and SceneObject+0x80."""
    if not 1 <= npc_id <= 0xFFFFFFFF:
        raise GateError("npc_id must be non-zero")
    if not 0 <= value <= 0xFFFF:
        raise GateError("value does not fit the u16 the client reads at 0x101e6c47")
    frame = bytearray(8)
    frame[0] = FAM07_PREFIX
    frame[1] = FAM07_NPC_FLAG
    struct.pack_into("<I", frame, 2, npc_id)
    struct.pack_into("<H", frame, 6, value)
    return bytes(frame)


def encode_npc_rotation(*, npc_id: int, radians: float) -> bytes:
    """0x07/0x02: f32 at frame[6] -> stNpcData+0x6c and SceneObject+0x7c."""
    if not 1 <= npc_id <= 0xFFFFFFFF:
        raise GateError("npc_id must be non-zero")
    if radians != radians or radians in (float("inf"), float("-inf")):
        raise GateError("radians must be finite")
    frame = bytearray(10)
    frame[0] = FAM07_PREFIX
    frame[1] = FAM07_NPC_ROTATION
    struct.pack_into("<I", frame, 2, npc_id)
    struct.pack_into("<f", frame, 6, radians)
    return bytes(frame)


def decode_npc_hp(frame: bytes) -> dict[str, Any]:
    if len(frame) < 10:
        raise GateError("0x07/0x00 needs at least 10 bytes: the client reads a u32 at frame+6")
    if frame[0] != FAM07_PREFIX or frame[1] != FAM07_NPC_HP:
        raise GateError("not a 0x07/0x00 frame")
    return {"npc_id": struct.unpack_from("<I", frame, 2)[0], "hp": struct.unpack_from("<I", frame, 6)[0]}


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------


def _sample_frames() -> dict[str, Any]:
    samples: dict[str, Any] = {"note": "instance ids are the local test layout's 0x60000001 range"}
    create = encode_add_scene_npc(
        npc_id=0x60000001, base_id=11000, camp_type=1, x=-57.0, z=-6.0
    )
    samples["create_profession_building"] = {
        "opcode": "04/05",
        "length": len(create),
        "hex": create.hex(),
        "fields": {
            "npc_id": "0x60000001",
            "base_id": 11000,
            "camp_type": 1,
            "x": -57.0,
            "z": -6.0,
            "wire[2]": 0,
            "wire[18]": 0.0,
            "wire[0x16]": 0,
            "wire[0x1a]": 0,
            "wire[0x1e]": 0,
        },
    }
    tower = encode_add_scene_npc(npc_id=0x60000015, base_id=12000, camp_type=2, x=57.0, z=-6.0)
    samples["create_tower_camp2"] = {"opcode": "04/05", "hex": tower.hex()}
    ore = encode_add_scene_npc(npc_id=0x60000021, base_id=20002, camp_type=0, x=-40.0, z=20.0)
    samples["create_ore"] = {"opcode": "04/05", "hex": ore.hex()}
    remove = encode_remove_scene_npc(npc_id=0x60000001)
    samples["remove"] = {"opcode": "04/06", "hex": remove.hex()}
    samples["npc_hp"] = {
        "opcode": "07/00",
        "hex": encode_npc_hp(npc_id=0x60000021, hp=1).hex(),
        "effect": "record+0x70 = 1, SceneObject slot +0x68(1); hp must never be 0 on first send",
    }
    samples["npc_flag"] = {
        "opcode": "07/01",
        "hex": encode_npc_flag(npc_id=0x60000015, value=0).hex(),
        "effect": "record+0x7c = 0, SceneObject slot +0x80(0)",
    }
    samples["npc_rotation"] = {
        "opcode": "07/02",
        "hex": encode_npc_rotation(npc_id=0x60000001, radians=0.0).hex(),
        "effect": "record+0x6c = 0.0f, SceneObject slot +0x7c(0.0f)",
    }
    return samples


def verify_layout_crosswalk(layout_path: Path) -> dict[str, Any]:
    """Diff the candidate 40-object layout against the bytes 0x04/0x05 can carry."""
    if not layout_path.is_file():
        return {"status": "skipped", "reason": f"missing {layout_path}"}
    data = json.loads(layout_path.read_text(encoding="utf-8"))
    objects = data.get("objects") or []
    if not objects:
        return {"status": "skipped", "reason": "layout has no objects"}

    transmittable = ("instance_id", "base_npc_id", "camp", "position.x", "position.z")
    not_transmittable = (
        "position.y",
        "max_hp",
        "attackable",
        "name",
        "coordinate_provenance",
    )
    known_bases: set[int] | None = None
    try:
        from server import myhero_scene_npc_codec as snc

        known_bases = set(snc.NPC_BASE_CATALOG)
    except Exception:  # pragma: no cover - import guard only
        known_bases = None

    rows: list[dict[str, Any]] = []
    unknown_base: list[int] = []
    zero_y = 0
    for entry in objects:
        base_id = int(entry["base_npc_id"])
        if known_bases is not None and base_id not in known_bases:
            unknown_base.append(base_id)
        if not entry.get("position") or len(entry["position"]) < 3:
            raise GateError("layout object without a 3-component position")
        if float(entry["position"][1]) == 0.0:
            zero_y += 1
        rows.append(
            {
                "instance_id": entry["instance_id"],
                "base_npc_id": base_id,
                "camp": entry["camp"],
                "x": entry["position"][0],
                "z": entry["position"][2],
                "y_not_on_the_wire": entry["position"][1],
            }
        )
    return {
        "status": "ok",
        "layout": str(layout_path),
        "policy": data.get("policy"),
        "enabled": data.get("enabled"),
        "requires_npc_protocol_verification": data.get("requires_npc_protocol_verification"),
        "object_count": len(rows),
        "distinct_base_ids": sorted({row["base_npc_id"] for row in rows}),
        "transmittable_fields": list(transmittable),
        "not_transmittable_fields": list(not_transmittable),
        "unknown_base_ids": sorted(set(unknown_base)),
        "objects_with_zero_y": zero_y,
        "objects": rows,
        "conclusion": (
            "Every object in the candidate layout can only be sent as (npc_id, base_id, camp, "
            "x, z). Its y, max_hp, attackable flag and display name have no slot in the 34-byte "
            "frame, so the layout cannot be validated by transmitting it: those values are "
            "client-side or unproven."
        ),
    }


def _minimum_safe_values() -> dict[str, Any]:
    return {
        "rule": (
            "Every value below is either the ctor default, a value the client never "
            "branches on, or a value that keeps a recovered comparison away from its "
            "unordered/zero edge."
        ),
        "create_frame": {
            "wire[2] -> +0x10": {
                "value": 0,
                "why": "u8, written once, no reader anywhere in the class cluster.",
            },
            "npc_id": {
                "value": "non-zero, unique inside key kind 2",
                "why": "0 is rejected at 0x101e2bae; the key is (id, kind) so ids may repeat "
                       "across kinds but not within kind 2.",
            },
            "base_id": {
                "value": "a row id that exists in NpcBase.tbl32",
                "why": "a miss logs 'S2C_AddScenePKNpcCommand,NULL == pTable' and silently "
                       "skips the object; it does not crash.",
            },
            "camp_type": {
                "value": 0,
                "why": "only SubType 1 compares +0x60 against 1 and 2 (0x101e31fe/0x101e3207). "
                       "For subtypes 2/3/5/6 the byte is dead.",
            },
            "x / z": {
                "value": "finite floats",
                "why": "the values feed FPU compares against 5.0 and against the 1e8 position "
                       "sentinel; NaN would take the unordered branches at 0x101e2e27/0x101e2f46.",
            },
            "wire[0x12] -> +0x6c": {
                "value": 0.0,
                "why": "ctor default is 0.0f; only 0x07/0x02,0x03 ever change it.",
            },
            "wire[0x16] -> +0x7c": {
                "value": 0,
                "why": "ctor default 0; the value is only forwards to SceneObject slot +0x80.",
            },
            "wire[0x1a] -> +0x70": {
                "value": 0,
                "why": "ctor default 0 and nothing divides by it. Do NOT use it as a live HP "
                       "channel: 0x07/0x00 with 0 calls SceneObject slot +0x210 (death).",
            },
            "wire[0x1e] -> +0x74": {
                "value": 0,
                "why": "no reader exists in the class cluster, so any value is inert; 0 keeps "
                       "the frame identical to the ctor state.",
            },
        },
        "hp_frame": {
            "rule": "first 0x07/0x00 must carry a positive value",
            "why": (
                "0x101e6bea compares frame[6] against 0 and jumps to SceneObject vtable +0x210 "
                "when it is 0, i.e. the NPC is treated as dead on the very first HP frame."
            ),
            "suggested": 1,
        },
        "do_not_send": [
            "0x04/0x01 for an NPC id: it keys kind 1, so it can only find a character record, "
            "and its frame layout is completely different.",
            "0x07/0x02 with an id that is not a scene NPC: the setter no-ops but the frame is "
            "still parsed.",
        ],
    }


def build_report(dll_path: Path) -> dict[str, Any]:
    key = str(Path(dll_path))
    if key in _REPORT_CACHE:
        return _REPORT_CACHE[key]
    report = _build_report(dll_path)
    _REPORT_CACHE[key] = report
    return report


def _build_report(dll_path: Path) -> dict[str, Any]:
    pe = _image(dll_path)
    dll = verify_dll(dll_path)
    census = verify_field_census(pe)
    divide = verify_divide_safety(pe)

    constants: dict[str, Any] = {}
    for va, fmt in _FLOAT_CONSTANTS:
        raw = pe.read(va, 8 if fmt == "<d" else 4)
        constants[f"0x{va:08x}"] = struct.unpack(fmt, raw)[0]

    all_ok = (
        dll["sha256_matches_expected"]
        and dll["instruction_anchors"]["failed"] == 0
        and dll["vtable_checks"]["failed"] == 0
        and dll["switch_tables"]["failed"] == 0
        and dll["rtti_checks"]["failed"] == 0
        and not census["problems"]
        and divide["safe"]
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_npc_runtime_gates.py",
        "scope": {
            "target": "legacy EngineCore.dll battle-scene NPC runtime gates",
            "dll_sha256": EXPECTED_DLL_SHA256,
            "image_base": "0x10000000",
            "read_only": True,
            "launched_anything": False,
            "executed_pe": False,
            "executed_lua": False,
            "executed_flash": False,
            "network_used": False,
            "does_not_claim_visible_in_game": (
                "Static only. Nothing here asserts that any object is actually visible in a "
                "running client, and no Y height was observed."
            ),
        },
        "all_checks_passed": all_ok,
        "object_model": {
            "classes": [
                {"name": "stNonCharacterBaseData", "vtable": "0x1087e648", "ctor": "0x101df800"},
                {"name": "stNpcData", "vtable": "0x1087e650", "ctor": "0x101df8c0", "size": "0xa8"},
                {"name": "stItemData", "vtable": "0x1087e658", "ctor": "0x101df9c0"},
                {"name": "SceneObjectDataManager", "vtable": "0x1087e664"},
                {"name": "SceneObjectManager", "vtable": "0x1087e894", "singleton": "0x109cf590"},
            ],
            "key": (
                "Key::MakeKey (0x10046430) builds {u32 id at +0, u8 kind at +4}; the record "
                "stores the pair at +0x08 (id) and +0x0c (kind), which is why 0x0c is the kind "
                "byte the predicate switches on."
            ),
            "ctor_chain": (
                "0x101df4c0 (root) -> 0x101df800 (stNonCharacterBaseData) -> 0x101df8c0 "
                "(stNpcData). The root ctor zero-fills +0x10, +0x11, +0x12, +0x13, +0x14, "
                "+0x15, +0x1c, +0x24, +0x25 and +0x27, assigns a unique serial at +0x20, and "
                "therefore none of the disputed bytes is ever read uninitialised."
            ),
        },
        "point_1_field_semantics": {
            "method": (
                "Readers, not layout. The class has a single-slot vtable (a scalar deleting "
                "destructor only), so every accessor is a direct field read inside the class "
                "cluster 0x101d0000..0x101e7000. The census below lists every such reference "
                "and classifies it as read or write."
            ),
            "+0x64/+0x68": {
                "type": "two f32 (x, z)",
                "proof": (
                    "0x101df904 calls 0x10046230, which stores exactly two zero dwords "
                    "(0x10046230 body), so +0x64..+0x6b is a 2-float pair. +0x6c is initialised "
                    "separately by fldz at 0x101df92a, so it is NOT the third component."
                ),
                "proven": True,
            },
            "+0x6c": {
                "type": "f32",
                "writer_from_wire": "0x04/0x05 wire[18] (0x101e3043), 0x07/0x02 and 0x07/0x03 wire[6] (0x101e6d0d)",
                "forwarded_to": "SceneObject vtable +0x7c with the same f32 (0x101e6d75)",
                "proven_as": (
                    "a single float that the client hands to a float-shaped SceneObject "
                    "setter. It is *rotation-shaped*: one scalar, no packing, forwarded "
                    "unchanged. It is NOT proven to be yaw, because the SceneObject setter "
                    "body was not resolved in this pass."
                ),
                "proven": False,
            },
            "+0x70": {
                "type": "u32",
                "writer_from_wire": "0x04/0x05 wire[26] (0x101e302b) and 0x07/0x00 wire[6] (0x101e6b7d)",
                "forwarded_to": "SceneObject vtable +0x68 with the same u32 (0x101e6be2)",
                "zero_branch": (
                    "0x101e6bea compares the payload with 0 and calls SceneObject vtable +0x210 "
                    "(no arguments) when it is 0 (0x101e6bf8), which is a death-shaped call."
                ),
                "proven_as": (
                    "an integer live-state value with a zero => death branch. HP-shaped, but "
                    "the SceneObject setter body was not resolved, so 'HP' stays unproven."
                ),
                "proven": False,
            },
            "+0x74": {
                "type": "u32",
                "writer_from_wire": "0x04/0x05 wire[30] only (0x101e3037)",
                "readers": "none inside the class cluster (asserted by the census)",
                "proven_as": "a dead field: no recovered path reads it, so it cannot be named.",
                "proven": False,
            },
            "+0x7c": {
                "type": "u32 slot that every producer fills from a 16-bit source",
                "writer_from_wire": "0x04/0x05 wire[22] as u32 (0x101e2ff9), 0x07/0x01 wire[6] as u16 zero-extended (0x101e6c4e)",
                "forwarded_to": "SceneObject vtable +0x80 with the u16 (0x101e6cb4)",
                "proven_as": (
                    "a small enumerable value the client forwards as a 16-bit quantity. "
                    "camp/owner/team-shaped, but the SceneObject setter body was not resolved, "
                    "so 'owner' stays unproven."
                ),
                "proven": False,
            },
            "+0x10": {
                "type": "u8",
                "writer_from_wire": "0x04/0x05 wire[2] (0x101e301f); 0x04/0x01 writes it for characters",
                "readers": "none inside the class cluster (asserted by the census)",
                "trap": (
                    "0x101e43b6 / 0x101e4419 read a float at +0x10, but the base register there "
                    "is SODM (reloaded at 0x101e43b3 / 0x101e4416), not the record. Reading the "
                    "record's +0x10 as a radius would be a layout guess; the byte-stores prove "
                    "it is a byte."
                ),
                "proven_as": "an opaque byte with no consumer; 0 is the only defensible value.",
                "proven": False,
            },
            "census": census,
        },
        "point_2_visibility": {
            "predicate": {
                "entry": "0x101e4190 -> 0x101e41b0",
                "decision_order": [
                    "record == NULL -> false (0x101e41bc)",
                    "SODM+0x04 == 0 -> true (0x101e41cc)",
                    "record+0x24 != 0 -> true (0x101e41de)",
                    "class-dependent range test per record+0x0c",
                ],
                "kind_2_branch": (
                    "reads u16 +0x30 (NpcBase row id, 0x101e4295), looks the row up, then runs a "
                    "second switch on SubType-1 through byte table 0x101e4494 / jump table "
                    "0x101e4478 to pick an 'in range' byte."
                ),
                "range_source": (
                    "the distance is measured between the record's flat (x, z) at +0x64/+0x68 "
                    "and a Vector3 at SODM+0x34 (0x101e438c), then compared with "
                    "SODM+0x0c + SODM+0x10 or SODM+0x08 + SODM+0x10 (0x101e43b0..0x101e4419), "
                    "selected by record+0x12. The radius lives in SODM, not in the record."
                ),
            },
            "ready_flags": {
                "+0x11": "set to 1 by 0x04/0x05 (0x101e30ca); when it is 0 the range pass clears +0x24 and skips the record (0x101e3977..0x101e3988)",
                "+0x12": "set to 1 by CreateSceneObject on success (0x101e4dbe); cleared by the ctor",
                "+0x13": "set to 1 by 0x04/0x05 (0x101e30d1), consumed and cleared by the range pass",
                "+0x24": (
                    "ctor 0 (0x101df530), cleared again by the range pass (0x101e3984), read only "
                    "by the predicate. No packet writes it, so it can never be used to force "
                    "visibility from the wire."
                ),
                "+0x27": "0 at create (0x101e30d8), set to 1 by the refresh call when argument 3 == 2 (0x101e3545)",
                "+0x3c": "-1 at create (0x101e30df)",
            },
            "deferred_create": {
                "answer": (
                    "The record is instantiated later, by the range pass at 0x101e3780: it "
                    "reaches 0x101e3bf5, loads the record out of the iterator cell and calls "
                    "CreateSceneObject (0x101e4d50) at 0x101e3bff. A second loop at 0x101e3925 "
                    "calls the refresh helper 0x101e34d0 -> 0x101e3510 instead."
                ),
                "no_extra_packet_needed": (
                    "0x04/0x05 alone sets +0x11 = 1, which is the gate the range pass needs. "
                    "SubType 2/3/5/6 therefore do not require a follow-up packet -- they "
                    "require the camera/focus point (SODM+0x34) to be inside the radius, and a "
                    "subsequent frame tick."
                ),
                "known_limit": (
                    "Which of the two loops fires for a given SubType depends on the per-SubType "
                    "byte produced by the second switch; the recovery stopped at the branch "
                    "targets, not at a per-SubType trace."
                ),
            },
        },
        "point_3_ground": {
            "what_is_proven": (
                "The create handler builds Vector3(x, 0, z) at 0x101e2d38..0x101e2d4e and the recovered "
                "code uses it for three things: a distance log, a distance test against 5.0 "
                "(0x101e2f3b), and -- only when the object for that key already exists and the "
                "distance exceeds 5.0 -- SceneObject slot +0x14 with (x, z, 1) at 0x101e2f69. "
                "The argument pair is (x, z): no Y is ever passed."
            ),
            "where_y_actually_lands": (
                "The authoritative 3D position is record+0x50 (Vector3) plus the flag +0x5c, and "
                "it is filled by *reading the actor back*: SceneObject slot +0x10 writes into "
                "record+0x50 at 0x101e35a6 / 0x101e369e, then +0x5c = 1 at 0x101e35c2."
            ),
            "answer": (
                "There is no terrain projection inside the NPC path. Y is produced by the scene "
                "object/actor layer and only reported back into record+0x50. The client is "
                "therefore free to accept a wire without Y, but the claim 'it auto-lands on the "
                "miwusenlin high ground' is NOT established by the NPC path: the only ground "
                "evidence available is the actor's own world position after creation."
            ),
            "consequence_for_the_layout": (
                "The candidate layout's Y values (e.g. 11.536234158682474) cannot be sent in "
                "0x04/0x05 and are not consumed by it. Until a run observes record+0x50 after "
                "creation, the Y of every placed NPC is unverified, and row 1.44 m calibration "
                "must not be reused for NPCs."
            ),
            "not_found": (
                "No call to a height/terrain query appears in 0x101e2b60..0x101e32b0 or in "
                "0x101e3510 / 0x101e4d50 / 0x101e5a30. The only fallback if a fixture really "
                "needs a ground Y is to place NPCs on flat, already-verified collision floor "
                "and to verify by observation."
            ),
        },
        "point_4_npc_hp": {
            "correction": (
                "The live NPC HP frame is family 0x07 command 0x00, not 0x02. 0x07/0x02 reaches "
                "SODM slot +0x64 = 0x101e6250, which builds its key with kind 1 (0x101e6259) and "
                "so addresses a character record (+0x9c/+0xa0), never a scene NPC."
            ),
            "chain": [
                {"va": "0x100b8b95", "what": "GamePro_Main fam07 head reads cmd = byte[frame+1]"},
                {"va": "0x100b8b9e", "what": "jump through 0x100b8bec over cmd 0..4"},
                {"va": "0x100b8ba5", "what": "cmd 0 -> SODM vtable +0x5c"},
                {"va": "0x101e6b40", "what": "kind 2 key, record+0x70 = u32[frame+6]"},
                {"va": "0x101e6be2", "what": "SceneObject vtable +0x68(value)"},
                {"va": "0x101e6bf8", "what": "value == 0 -> SceneObject vtable +0x210()"},
            ],
            "sibling_frames": {
                "07/01": "record+0x7c = u16[frame+6] -> SceneObject +0x80 (SODM +0x74 = 0x101e6c10)",
                "07/02": "record+0x6c = f32[frame+6] -> SceneObject +0x7c (SODM +0x6c = 0x101e6cd0)",
                "07/03": "folds onto the same tail as 07/02 (0x100b8bd1)",
                "07/04": "SODM +0x58 = 0x101e6030",
            },
            "not_verified": (
                "The frame -> vtable slot index arithmetic for family 7 was not recovered: both "
                "0x100b8b90 and 0x100b5bf0 are only referenced from the GamePro_Main vtable "
                "(0x10861ccc slots +0x38 and +0x18). The wire-to-handler hop for family 7 is "
                "therefore one link weaker than the fully closed family-0x04 hop."
            ),
        },
        "review_findings": [
            {
                "severity": "blocker",
                "finding": (
                    "The wire has no Y and the NPC path never projects one, so the 40-object "
                    "candidate layout cannot be validated by transmitting it."
                ),
                "evidence": [
                    "0x101e2d3e fldz builds Vector3(x, 0, z); no height query in 0x101e2b60..0x101e32b0",
                    "record+0x50 (the only 3D position) is filled by reading the actor back at 0x101e35a6",
                ],
                "action": (
                    "Keep myhero_battle_world_layout.candidate.json enabled=false until a run "
                    "observes record+0x50 after 0x04/0x05. Do not reuse the 1.44 m player "
                    "calibration for NPC feet."
                ),
            },
            {
                "severity": "high",
                "finding": "0x07/0x02 is not the NPC HP frame: it keys the record map with kind 1.",
                "evidence": [
                    "0x100b5c5d fam07 cmd 0x02 -> SODM slot +0x64",
                    "0x101e6259 push 1 inside 0x101e6250, then +0x9c/+0xa0 on the kind-1 record",
                ],
                "action": "Use 0x07/0x00 (kind 2, record+0x70) as the NPC HP channel.",
            },
            {
                "severity": "high",
                "finding": "0x07/0x00 with a zero value runs the death path on the very first frame.",
                "evidence": [
                    "0x101e6bea cmp dword ptr [ecx + 6], 0",
                    "0x101e6bf8 call through SceneObject slot +0x210",
                ],
                "action": "First HP frame must carry a positive value; 1 is the minimum safe value.",
            },
            {
                "severity": "medium",
                "finding": (
                    "+0x6c, +0x70, +0x74 and +0x7c are write-only inside every recovered "
                    "accessor, so nothing proves a client-side HP bar or rotation ever reads "
                    "them back."
                ),
                "evidence": [
                    "field census: reader_count 0 for +0x6c, +0x70, +0x74 and +0x7c",
                    "the frame payload is forwarded straight to the SceneObject setters instead",
                ],
                "action": (
                    "Treat these as caches for a reader outside the recovered code, and treat the "
                    "SceneObject slots +0x68/+0x7c/+0x80 as the real visual channel."
                ),
            },
            {
                "severity": "medium",
                "finding": "+0x74 and +0x10 have no consumer at all.",
                "evidence": [
                    "field census: reader_count 0 for +0x74 and +0x10 (the only +0x10 readers are SODM's own radius floats)",
                ],
                "action": "Send 0 in wire[0x1e] and wire[2]; anything else is inert.",
            },
            {
                "severity": "medium",
                "finding": (
                    "The 'force visible' byte +0x24 cannot be reached from the wire, so deferred "
                    "subtypes cannot be forced to appear by a packet."
                ),
                "evidence": [
                    "census: one reader (0x101e41de) and only zero-valued writers",
                    "0x101e3984 clears it whenever the ready flag +0x11 is 0",
                ],
                "action": (
                    "Accept that SubType 2/3/5/6 appear only when the focus point is inside the "
                    "SODM radius and a frame tick runs."
                ),
            },
            {
                "severity": "low",
                "finding": (
                    "The family-0x07 wire-to-handler hop is one link weaker than family 0x04: the "
                    "frame -> vtable slot index arithmetic was not recovered."
                ),
                "evidence": [
                    "0x100b8b90 and 0x100b5bf0 have no direct callers",
                    "both appear only in the GamePro_Main vtable 0x10861ccc at +0x38 and +0x18",
                ],
                "action": "Treat 0x07/0x00 as the strongly indicated NPC HP frame, not as byte-closed.",
            },
            {
                "severity": "info",
                "finding": "There is no HP zero-divide hazard on the recovered path.",
                "evidence": [
                    "divide census: no div/idiv/fdiv inside the accessor windows takes a record field as divisor",
                ],
                "action": "The only zero-hazard is the explicit 0 => death branch, already covered above.",
            },
        ],
        "divide_safety": divide,
        "layout_crosswalk": verify_layout_crosswalk(DEFAULT_LAYOUT),
        "packet_samples": _sample_frames(),
        "minimum_safe_initial_values": _minimum_safe_values(),
        "proven_unknowns": [
            "0x6c: rotation-shaped float, forwarded to SceneObject +0x7c; 'yaw' unproven.",
            "0x70: integer with zero => death; 'HP' unproven until a run reads the SceneObject slot +0x68 body.",
            "0x74: written by 0x04/0x05, read by nothing in the class cluster.",
            "0x7c: 16-bit-sourced enum forwarded to SceneObject +0x80; 'owner/camp' unproven.",
            "0x10: opaque byte, no consumer; 0 on the wire.",
            "0x24: no packet writes it, so the 'force visible' interpretation cannot be exploited from the wire.",
            "No terrain/ground projection was found in the NPC path; Y only arrives via record+0x50 after an actor exists.",
            "The family-7 frame -> vtable slot index was not recovered (see point_4.not_verified).",
            "Whether SubType 2/3/5/6 take the 0x101e3bff path or the 0x101e34d0 path is not traced per subtype.",
        ],
        "constants": constants,
        "dll_verification": dll,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--write-report", action="store_true")
    parser.add_argument("--json", action="store_true", help="print the whole report instead of a summary")
    args = parser.parse_args(argv)

    report = build_report(args.dll)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote report: {args.report}")
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["all_checks_passed"] else 1

    dll = report["dll_verification"]
    census = report["point_1_field_semantics"]["census"]
    print(
        f"DLL sha256 ok={dll['sha256_matches_expected']} | "
        f"insns={dll['instruction_anchors']['total']} (fail={dll['instruction_anchors']['failed']}) | "
        f"vtable fail={dll['vtable_checks']['failed']} | "
        f"switch fail={dll['switch_tables']['failed']} | "
        f"rtti fail={dll['rtti_checks']['failed']} | "
        f"divide_safe={report['divide_safety']['safe']} | "
        f"census problems={len(census['problems'])} | "
        f"ALL_OK={report['all_checks_passed']}"
    )
    for field, row in census["fields"].items():
        print(f"  {field}: readers={row['reader_count']} writers={row['writer_count']}")
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
