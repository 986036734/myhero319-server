#!/usr/bin/env python3
"""Static, read-only review of the MyHero NPC dispatch family and of the first
0x04/0x05 ground placement.

``tools/recover_myhero_npc_runtime_gates.py`` (report
``artifacts/reports/deepseek_npc_runtime_gates_20261130.json``) closed the
record fields but named the HP family ``0x07`` and concluded that the NPC path
never projects a height. Both statements came from a search boundary, not from
the binary:

* A. the handler at ``0x100b8b90`` is reachable from ``GamePro_Main`` vtable
  ``+0x38``, and that slot is what the ``MainLogicService`` event switch
  reaches for event ``0xC78``. Event ``0xC78`` is what the ``NetWorkService``
  family table entry ``[9]`` pushes. So the family is ``0x09``, not ``0x07``.
  Family ``0x07`` owns vtable slot ``+0x18`` instead (event ``0xC73``).
* B. the create path does post an event (``0x146b``), and the first placement
  is a *template* placement in ``0x101e5a30``, not the ``(x, z, 1)`` call the
  2026-11-30 report inspected. Neither the record ``+0x50`` read-back nor the
  template placement resolves a height inside the reviewed windows, but the
  concrete ``SceneObject`` slot bodies are resolved at run time through
  ``SceneObjectManager``, so "no terrain projection anywhere" stays unproven.
* C. ``GamePro_Main`` family ``0x07`` forwards its default sub-command
  (``0x100b6052``) to the generic handler ``0x100811b0`` at ``0x100b605b``, so
  ``07/08`` is still processed in battle.

Everything below is a byte comparison, a jump-table decode or a vtable slot
read against the shipped ``EngineCore.dll``. Nothing is launched: no PE, no
Lua, no Flash, no database, no gateway, no network. The module only reads
bytes and writes nothing unless ``--write-report`` is passed.

Usage
-----
    python -B tools/recover_myhero_npc_dispatch_ground_review.py
    python -B tools/recover_myhero_npc_dispatch_ground_review.py --write-report
    python -B tools/recover_myhero_npc_dispatch_ground_review.py --json

Exit status is 0 only when every anchor, table entry and vtable slot resolves.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Iterable

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
DEFAULT_REPORT = (
    ROOT / "artifacts" / "reports" / "deepseek_npc_dispatch_ground_review_20261201.json"
)

#: ``NetWorkService`` family table. The dispatcher loads ``frame[0]`` into eax,
#: bounds-checks it against 0x18 and jumps through this table, so the index *is*
#: the family byte.
FAMILY_TABLE = 0x100D2C9C
FAMILY_TABLE_MAX = 0x18

MAIN_LOGIC_EVENT_BASE = 0xC6D
MAIN_LOGIC_EVENT_SPAN = 0x1A
MAIN_LOGIC_EVENT_BYTES = 0x10025A24
MAIN_LOGIC_EVENT_JUMPS = 0x100259DC

GAME_PRO_MAIN_VTABLE = 0x10861CCC
SCENE_OBJECT_DATA_MANAGER_VTABLE = 0x1087E664

NPC_FAMILY = 0x09
NPC_EVENT = 0xC78
NPC_HEAD = 0x100B8B90

SPEED_FAMILY = 0x07
SPEED_EVENT = 0xC73
SPEED_HEAD = 0x100B5BF0
SPEED_DEFAULT = 0x100B6052
SPEED_GENERIC_HANDLER = 0x100811B0

#: ``SceneObjectDataManager`` slots reached by the family-0x09 head.
NODM_SLOT_HP = 0x5C
NODM_SLOT_VALUE_F32 = 0x6C
NODM_SLOT_FLAG = 0x74
NODM_HP_HANDLER = 0x101E6B40
NODM_FLAG_HANDLER = 0x101E6C10
NODM_VALUE_F32_HANDLER = 0x101E6CD0

#: (va, expected_bytes_hex, claim, reused_from_20261130)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str, bool], ...] = (
    # --- NetWorkService: frame[0] is the family index ---------------------
    (0x100D2A40, "0fb64701", "receive log reads frame[1] as the sub-command", False),
    (0x100D2A4A, "0fb60f", "receive log reads frame[0] as the family", False),
    (0x100D2A7B, "0fb607", "dispatcher reloads frame[0] into eax", False),
    (0x100D2A7E, "83f818", "dispatcher bounds-checks family <= 0x18", False),
    (0x100D2A87, "ff24859c2c0d10", "dispatcher jumps through table 0x100d2c9c", False),
    (0x100D2BDB, "897c240c", "family 0x09 handler starts (table entry [9])", False),
    (0x100D2BED, "68780c0000", "family 0x09 pushes event 0xC78", False),
    (0x100D2BD4, "68770c0000", "family 0x15 pushes event 0xC77 (cross-check: same shape)", False),
    # --- MainLogicService: event 0xC78 -> GamePro_Main vtable +0x38 -------
    (0x100232EC, "8d8693f3ffff", "event switch computes event - 0xC6D", False),
    (0x100232F2, "83f81a", "event switch bounds-checks the delta against 0x1a", False),
    (0x100232FB, "0fb680245a0210", "event switch byte table 0x10025a24", False),
    (0x10023302, "ff2485dc590210", "event switch jump table 0x100259dc", False),
    (0x100236FD, "8b5304", "event 0xC78 loads the frame argument", False),
    (0x10023700, "8b0d98ab9c10", "event 0xC78 loads the GamePro_Main singleton", False),
    (0x10023708, "8b4038", "event 0xC78 selects GamePro_Main vtable slot +0x38", False),
    (0x1002370F, "ffd0", "event 0xC78 calls the selected slot", False),
    # --- the family-0x09 head -------------------------------------------
    (0x100B8B91, "8b742408", "family 0x09 head loads frame from its first argument", False),
    (0x100B8B95, "0fb64601", "family 0x09 head reads cmd = frame[1]", False),
    (0x100B8B99, "83f804", "family 0x09 head accepts cmd <= 4", False),
    (0x100B8B9E, "ff2485ec8b0b10", "family 0x09 head jumps through table 0x100b8bec", False),
    (0x100B8BA5, "8b0db4ab9c10", "cmd 0 loads the SceneObjectDataManager singleton", False),
    (0x100B8BAD, "8b505c", "cmd 0 selects SODM slot +0x5c", False),
    (0x100B8BBA, "8b5074", "cmd 1 selects SODM slot +0x74", False),
    (0x100B8BC7, "8b5058", "cmd 4 selects SODM slot +0x58", False),
    (0x100B8BD1, "83e802", "the tail folds cmd-2", False),
    (0x100B8BD4, "750e", "only cmd == 2 survives the fold", False),
    (0x100B8BDE, "8b506c", "cmd 2 selects SODM slot +0x6c", False),
    (0x100B8BE7, "c20800", "family 0x09 head is __stdcall with two arguments", False),
    # --- 09/00: u32 id at +2, u32 value at +6 ----------------------------
    (0x101E6B49, "6a02", "09/00 keys the record map with kind 2", False),
    (0x101E6B4E, "8b4802", "09/00 reads the u32 id at frame+2", False),
    (0x101E6B7A, "8b4206", "09/00 reads the u32 value at frame+6", False),
    (0x101E6B7D, "894170", "09/00 caches the value at record+0x70", False),
    (0x101E6B9B, "686b040000", "09/00 posts event 0x46b with the key", False),
    (0x101E6BA8, "8b501c", "the 0x46b post goes through vtable +0x1c", False),
    (0x101E6BC5, "8b4204", "09/00 resolves the SceneObject through vtable +0x04", False),
    (0x101E6BE2, "8b4268", "09/00 forwards the value to SceneObject +0x68", False),
    (0x101E6BEA, "83790600", "09/00 compares the raw frame value with zero", False),
    (0x101E6BF8, "8b9010020000", "09/00 zero value -> SceneObject +0x210 death path", False),
    (0x101E6C05, "c20400", "09/00 is __stdcall with one argument", False),
    # --- 09/01: u32 id at +2, u16 flag at +6 ----------------------------
    (0x101E6C19, "6a02", "09/01 keys the record map with kind 2", False),
    (0x101E6C1E, "8b4802", "09/01 reads the u32 id at frame+2", False),
    (0x101E6C47, "0fb75106", "09/01 reads a 16-bit value at frame+6", False),
    (0x101E6C4E, "89507c", "09/01 caches the flag at record+0x7c", False),
    (0x101E6C6C, "686b040000", "09/01 posts event 0x46b", False),
    (0x101E6CB4, "8b8280000000", "09/01 forwards the flag to SceneObject +0x80", False),
    # --- 09/02: u32 id at +2, f32 at +6 ---------------------------------
    (0x101E6CD9, "6a02", "09/02 keys the record map with kind 2", False),
    (0x101E6CDE, "8b4802", "09/02 reads the u32 id at frame+2", False),
    (0x101E6D0A, "d94206", "09/02 reads the f32 at frame+6", False),
    (0x101E6D0D, "d9596c", "09/02 stores it at record+0x6c", False),
    (0x101E6D2B, "686b040000", "09/02 posts event 0x46b", False),
    (0x101E6D75, "8b427c", "09/02 forwards the float to SceneObject +0x7c", False),
    # --- family 0x07 default sub-command --------------------------------
    (0x100B5C37, "0fb64601", "family 0x07 head reads cmd = frame[1]", False),
    (0x100B5C3B, "83c0fe", "family 0x07 head biases cmd by -2", False),
    (0x100B5C3E, "83f853", "family 0x07 head accepts cmd-2 <= 0x53", False),
    (0x100B5C41, "0f870b040000", "out-of-range cmd falls to the default at 0x100b6052", False),
    (0x100B5C47, "0fb680b4600b10", "family 0x07 byte table 0x100b60b4", False),
    (0x100B5C4E, "ff248588600b10", "family 0x07 jump table 0x100b6088", False),
    (0x100B6052, "8b450c", "family 0x07 default loads its second argument", False),
    (0x100B605B, "e850b1fcff", "family 0x07 default calls the generic handler 0x100811b0", False),
    # --- ground: what the create path really does -----------------------
    (0x101E2E8A, "8b4210", "create asks the existing object for its world position (+0x10)", False),
    (0x101E2E9A, "c745ac03000000", "the position message carries the tag 3", False),
    (0x101E2EB0, "686b140000", "create posts event 0x146b with that position", False),
    (0x101E2EC3, "8b501c", "the 0x146b post goes through vtable +0x1c (outbound)", False),
    (0x101E2F08, "d9410e", "create takes z from frame+0x0e", False),
    (0x101E2F12, "d9420a", "create takes x from frame+0x0a", False),
    (0x101E2F20, "8b4214", "create selects SceneObject slot +0x14", False),
    (0x101E2F69, "ffd0", "create only calls slot +0x14 for an existing, moved object", True),
    (0x101E35A6, "8b5010", "refresh harvests the 3D position through slot +0x10 into record+0x50", True),
    (0x101E35C2, "c6415c01", "refresh marks record+0x5c once the position was harvested", True),
    (0x101E4DC9, "e8620c0000", "CreateSceneObject hands the record to 0x101e5a30 after instantiating", False),
    (0x101E5A4D, "807ddc02", "0x101e5a30 only places kind 2 (scene NPC) records", False),
    (0x101E5A6C, "83c140", "0x101e5a30 resolves the template through SODM+0x40", False),
    (0x101E5AB6, "8b4208", "0x101e5a30 looks the object up through SceneObjectManager +0x08", False),
    (0x101E5AD5, "83f802", "0x101e5a30 branches on object class == 2", False),
    (0x101E5AE7, "83f807", "0x101e5a30 also branches on object class == 7", False),
    (0x101E5B2C, "8b827c010000", "class 2/7 placement goes through vtable +0x17c", False),
    (0x101E5B36, "6a01", "every other class is placed with a trailing 1", False),
    (0x101E5B40, "8b4810", "template float at +0x10", False),
    (0x101E5B4C, "8b500c", "template float at +0x0c", False),
    (0x101E5B58, "8b825c010000", "placement selects vtable +0x15c", False),
    (0x101E5B74, "8b9094010000", "template dword at +0x04 -> vtable +0x194", False),
    (0x101E5B90, "8b8298010000", "template dword at +0x08 -> vtable +0x198", False),
    (0x101E5BAD, "8b9060010000", "template byte at +0x14 -> vtable +0x160", False),
)

#: (va, expected_dword, claim) -- tables and vtable slots.
DATA_CHECKS: tuple[tuple[int, int, str], ...] = (
    (FAMILY_TABLE + 4 * 9, 0x100D2BDB, "NetWorkService family table [9] -> 0x100d2bdb"),
    (FAMILY_TABLE + 4 * 7, 0x100D2B1A, "NetWorkService family table [7] -> 0x100d2b1a"),
    (MAIN_LOGIC_EVENT_JUMPS + 4 * 0x0B, 0x100236FD, "event jump table [0x0b] -> 0x100236fd"),
    (GAME_PRO_MAIN_VTABLE + 0x38, NPC_HEAD, "GamePro_Main vtable +0x38 -> 0x100b8b90"),
    (GAME_PRO_MAIN_VTABLE + 0x18, SPEED_HEAD, "GamePro_Main vtable +0x18 -> 0x100b5bf0"),
    (0x100B8BEC + 0x00, 0x100B8BA5, "family 0x09 jump table cmd 0 -> +0x5c path"),
    (0x100B8BEC + 0x04, 0x100B8BB2, "family 0x09 jump table cmd 1 -> +0x74 path"),
    (0x100B8BEC + 0x08, 0x100B8BCD, "family 0x09 jump table cmd 2 -> the shared tail"),
    (0x100B8BEC + 0x0C, 0x100B8BCD, "family 0x09 jump table cmd 3 -> the shared tail"),
    (0x100B8BEC + 0x10, 0x100B8BBF, "family 0x09 jump table cmd 4 -> +0x58 path"),
    (SCENE_OBJECT_DATA_MANAGER_VTABLE + 0x5C, NODM_HP_HANDLER, "SODM +0x5c -> 0x101e6b40"),
    (SCENE_OBJECT_DATA_MANAGER_VTABLE + 0x6C, NODM_VALUE_F32_HANDLER, "SODM +0x6c -> 0x101e6cd0"),
    (SCENE_OBJECT_DATA_MANAGER_VTABLE + 0x74, NODM_FLAG_HANDLER, "SODM +0x74 -> 0x101e6c10"),
    (0x100B6088 + 4 * 0x0A, SPEED_DEFAULT, "family 0x07 jump table [0x0a] -> the default"),
)

_BYTE_CHECKS: tuple[tuple[int, str, str], ...] = (
    (MAIN_LOGIC_EVENT_BYTES + 0x0B, "0b", "event byte table [0x0b] selects jump index 0x0b"),
    (0x100B60B4 + 6, "0a", "family 0x07 byte table [6] (cmd 0x08) -> the default bucket"),
    (0x100B60B4 + 0, "00", "family 0x07 byte table [0] (cmd 0x02) -> jump index 0"),
)

#: Frame header: family byte, sub-command byte, then a u32 record id.
FRAME_HEADER = 2
FRAME_ID_OFFSET = 2
FRAME_VALUE_OFFSET = 6

#: The three closed frames. Widths follow the readers below, not the senders:
#: the widest read on 09/00 and 09/02 is a dword at +6, on 09/01 a word at +6.
NPC_FRAME_WIDTHS = {"09/00": 10, "09/01": 8, "09/02": 10}

_TEMPFILE_IMAGE_CACHE: dict[str, PeImage] = {}
_REPORT_CACHE: dict[str, dict[str, Any]] = {}


class ReviewError(ValueError):
    """Raised when a caller asks for a frame the binary cannot route."""


def _image(path: Path | None = None) -> PeImage:
    key = str(path or DEFAULT_DLL)
    if key not in _TEMPFILE_IMAGE_CACHE:
        _TEMPFILE_IMAGE_CACHE[key] = PeImage(Path(key))
    return _TEMPFILE_IMAGE_CACHE[key]


def _decoder() -> Cs:
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.skipdata = True
    return decoder


def _disasm(pe: PeImage, va: int, size: int) -> list[Any]:
    return list(_decoder().disasm(pe.read(va, size), va))


def _push_immediates(pe: PeImage, va: int, size: int) -> list[int]:
    out: list[int] = []
    for insn in _disasm(pe, va, size):
        if insn.mnemonic != "push":
            continue
        try:
            out.append(int(insn.op_str, 16))
        except ValueError:
            continue
    return out


def _vtable_slot_at(pe: PeImage, va: int, size: int) -> int | None:
    """Resolve ``mov r32, [r32 + 0xNN]`` ... ``call r32`` including one jmp hop.

    The dispatch stubs are not straight-line: cmd 0 loads the slot, jumps to a
    shared tail, and only calls it there (``0x100b8bad`` -> ``0x100b8bcb``).
    A linear scan would hit the next stub's reload of the same register first,
    so the jump target is followed explicitly.
    """
    insns = _disasm(pe, va, size)
    for index, insn in enumerate(insns):
        if insn.mnemonic != "mov":
            continue
        parts = [part.strip() for part in insn.op_str.split(",")]
        if len(parts) != 2 or "dword ptr [" not in parts[1]:
            continue
        offset = parts[1].split("+")[-1] if "+" in parts[1] else "0x0"
        if "+" not in parts[1]:
            # ``mov eax, dword ptr [ecx]`` loads the vtable pointer itself, not a slot.
            continue
        try:
            slot = int(offset.rstrip("] "), 16)
        except ValueError:
            continue
        if slot == 0:
            continue
        destination = parts[0]
        tail = insns[index + 1 : index + 6]
        for follower in tail:
            if follower.mnemonic == "call" and follower.op_str.strip() == destination:
                return slot
            if follower.mnemonic == "mov" and follower.op_str.split(",")[0].strip() == destination:
                break
            if follower.mnemonic == "jmp":
                try:
                    target = int(follower.op_str, 16)
                except ValueError:
                    continue
                for hop in _disasm(pe, target, 0x18):
                    if hop.mnemonic == "call" and hop.op_str.strip() == destination:
                        return slot
                    if hop.mnemonic == "mov" and hop.op_str.split(",")[0].strip() == destination:
                        break
    return None


def verify_dll(dll_path: Path) -> dict[str, Any]:
    """Compare every anchor, table entry and slot against the shipped image."""
    pe = _image(dll_path)
    digest = hashlib.sha256(Path(dll_path).read_bytes()).hexdigest()

    anchor_items: list[dict[str, Any]] = []
    for va, expected, claim, reused in INSTRUCTION_ANCHORS:
        actual = pe.read(va, len(expected) // 2).hex()
        anchor_items.append(
            {
                "va": f"0x{va:08x}",
                "expected_bytes": expected,
                "actual_bytes": actual,
                "ok": actual == expected,
                "reused_from_20261130": reused,
                "claim": claim,
            }
        )

    data_items: list[dict[str, Any]] = []
    for va, expected, claim in DATA_CHECKS:
        actual = pe.dword(va)
        data_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": f"0x{expected:08x}",
                "actual": f"0x{actual:08x}",
                "ok": actual == expected,
                "claim": claim,
            }
        )

    byte_items: list[dict[str, Any]] = []
    for va, expected, claim in _BYTE_CHECKS:
        actual = pe.read(va, len(expected) // 2).hex()
        byte_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual,
                "ok": actual == expected,
                "claim": claim,
            }
        )

    new_anchors = [item for item in anchor_items if not item["reused_from_20261130"]]
    failed = (
        [item for item in anchor_items if not item["ok"]]
        + [item for item in data_items if not item["ok"]]
        + [item for item in byte_items if not item["ok"]]
    )
    return {
        "sha256": digest,
        "sha256_expected": EXPECTED_DLL_SHA256,
        "sha256_ok": digest == EXPECTED_DLL_SHA256,
        "image_base": pe.image_base,
        "instruction_anchors": {
            "total": len(anchor_items),
            "new": len(new_anchors),
            "reused": len(anchor_items) - len(new_anchors),
            "failed": sum(1 for item in anchor_items if not item["ok"]),
            "items": anchor_items,
        },
        "data_checks": {
            "total": len(data_items),
            "failed": sum(1 for item in data_items if not item["ok"]),
            "items": data_items,
        },
        "byte_checks": {
            "total": len(byte_items),
            "failed": sum(1 for item in byte_items if not item["ok"]),
            "items": byte_items,
        },
        "failures": failed,
        "ok": not failed and digest == EXPECTED_DLL_SHA256,
    }


def resolve_npc_dispatch(dll_path: Path | None = None) -> dict[str, Any]:
    """Walk family 0x09 from the wire byte to the three record writers.

    Every hop is decoded from the image instead of being asserted, so a repack
    that moves the handler fails instead of silently reporting the old chain.
    """
    pe = _image(dll_path)
    problems: list[str] = []

    family = NPC_FAMILY
    family_handler = pe.dword(FAMILY_TABLE + 4 * family)
    family_push = _push_immediates(pe, family_handler, 0x20)
    events = [value for value in family_push if 0xC00 <= value <= 0xDFF]
    event = events[0] if events else None
    if event != NPC_EVENT:
        problems.append(f"family 0x{family:02x} pushes {event}, expected 0x{NPC_EVENT:04x}")

    delta = NPC_EVENT - MAIN_LOGIC_EVENT_BASE
    byte_index = pe.read(MAIN_LOGIC_EVENT_BYTES + delta, 1)[0]
    jump_target = pe.dword(MAIN_LOGIC_EVENT_JUMPS + 4 * byte_index)
    if jump_target != 0x100236FD:
        problems.append(f"event 0x{NPC_EVENT:04x} resolves to 0x{jump_target:08x}")

    event_slot = _vtable_slot_at(pe, jump_target, 0x18)
    head = pe.dword(GAME_PRO_MAIN_VTABLE + (event_slot or 0))
    if event_slot != 0x38 or head != NPC_HEAD:
        problems.append(f"event slot 0x{event_slot} -> 0x{head:08x}, expected 0x38 -> 0x100b8b90")

    sub_slots: dict[str, Any] = {}
    sub_table = 0x100B8BEC
    shared_tail = 0x100B8BCD
    #: cmd 3 shares the cmd-2 tail, and that tail re-tests cmd-2, so cmd 3
    #: reaches the tail and dispatches nothing.
    tail_folds = pe.read(0x100B8BD1, 3).hex() == "83e802" and pe.read(0x100B8BD4, 2).hex() == "750e"
    if not tail_folds:
        problems.append("the shared tail no longer folds cmd-2")
    for command in range(5):
        target = pe.dword(sub_table + 4 * command)
        if command == 3 and target == shared_tail and tail_folds:
            sub_slots["0x03"] = {
                "jump_target": f"0x{target:08x}",
                "slot": None,
                "handler": None,
                "dispatches": False,
                "why": "the shared tail subtracts 2 and only cmd == 2 survives",
            }
            continue
        slot = _vtable_slot_at(pe, target, 0x18)
        if slot is None:
            problems.append(f"cmd {command} does not resolve a SceneObjectDataManager slot")
            continue
        handler = pe.dword(SCENE_OBJECT_DATA_MANAGER_VTABLE + slot)
        sub_slots[f"0x{command:02x}"] = {
            "jump_target": f"0x{target:08x}",
            "slot": f"0x{slot:02x}",
            "handler": f"0x{handler:08x}",
            "dispatches": True,
        }

    for command, slot, handler in (
        ("0x00", NODM_SLOT_HP, NODM_HP_HANDLER),
        ("0x01", NODM_SLOT_FLAG, NODM_FLAG_HANDLER),
        ("0x02", NODM_SLOT_VALUE_F32, NODM_VALUE_F32_HANDLER),
    ):
        row = sub_slots.get(command, {})
        if row.get("slot") != f"0x{slot:02x}" or row.get("handler") != f"0x{handler:08x}":
            problems.append(f"{command} does not resolve to slot 0x{slot:02x} / 0x{handler:08x}")

    return {
        "family": f"0x{family:02x}",
        "family_handler": f"0x{family_handler:08x}",
        "family_event": f"0x{event:04x}" if event is not None else None,
        "event_index": f"0x{delta:02x}",
        "event_byte_index": f"0x{byte_index:02x}",
        "event_jump_target": f"0x{jump_target:08x}",
        "game_pro_vtable": f"0x{GAME_PRO_MAIN_VTABLE:08x}",
        "game_pro_slot": f"0x{event_slot:02x}" if event_slot is not None else None,
        "head": f"0x{head:08x}",
        "sub_commands": sub_slots,
        "problems": problems,
        "ok": not problems,
    }


def resolve_speed_default(dll_path: Path | None = None) -> dict[str, Any]:
    """Prove that family 0x07 cmd 0x08 lands on the generic handler."""
    pe = _image(dll_path)
    problems: list[str] = []

    family = SPEED_FAMILY
    family_handler = pe.dword(FAMILY_TABLE + 4 * family)
    events = [value for value in _push_immediates(pe, family_handler, 0x20) if 0xC00 <= value <= 0xDFF]
    event = events[0] if events else None
    if event != SPEED_EVENT:
        problems.append(f"family 0x{family:02x} pushes {event}, expected 0x{SPEED_EVENT:04x}")

    delta = SPEED_EVENT - MAIN_LOGIC_EVENT_BASE
    byte_index = pe.read(MAIN_LOGIC_EVENT_BYTES + delta, 1)[0]
    jump_target = pe.dword(MAIN_LOGIC_EVENT_JUMPS + 4 * byte_index)
    slot = _vtable_slot_at(pe, jump_target, 0x18)
    head = pe.dword(GAME_PRO_MAIN_VTABLE + (slot or 0))
    if slot != 0x18 or head != SPEED_HEAD:
        problems.append(f"family 0x07 resolves to slot 0x{slot} / 0x{head:08x}")

    command = 0x08
    index = command - 2
    bucket = pe.read(0x100B60B4 + index, 1)[0]
    target = pe.dword(0x100B6088 + 4 * bucket)
    if target != SPEED_DEFAULT:
        problems.append(f"07/{command:02x} bucket 0x{bucket:02x} -> 0x{target:08x}")

    call = _disasm(pe, 0x100B605B, 5)
    callee = None
    if call and call[0].mnemonic == "call":
        callee = int(call[0].op_str, 16)
    if callee != SPEED_GENERIC_HANDLER:
        problems.append(f"default tail calls 0x{callee or 0:08x}, expected 0x100811b0")

    return {
        "family": f"0x{family:02x}",
        "family_event": f"0x{event:04x}" if event is not None else None,
        "slot": f"0x{slot:02x}" if slot is not None else None,
        "head": f"0x{head:08x}",
        "command": f"07/{command:02x}",
        "bucket_index": f"0x{index:02x}",
        "bucket": f"0x{bucket:02x}",
        "default": f"0x{target:08x}",
        "generic_handler": f"0x{callee:08x}" if callee is not None else None,
        "problems": problems,
        "ok": not problems,
    }


def encode_npc_hp(*, npc_id: int, hp: int) -> bytes:
    """09/00: header, u32 id at +2, u32 value at +6."""
    if not 0 <= npc_id <= 0xFFFFFFFF:
        raise ReviewError("npc_id must fit in 32 bits")
    if not 0 <= hp <= 0xFFFFFFFF:
        raise ReviewError("hp must fit in 32 bits")
    return (
        bytes((NPC_FAMILY, 0x00))
        + struct.pack("<I", npc_id)
        + struct.pack("<I", hp)
    )


def encode_npc_flag(*, npc_id: int, flag: int) -> bytes:
    """09/01: header, u32 id at +2, u16 value at +6."""
    if not 0 <= npc_id <= 0xFFFFFFFF:
        raise ReviewError("npc_id must fit in 32 bits")
    if not 0 <= flag <= 0xFFFF:
        raise ReviewError("flag must fit in 16 bits")
    return (
        bytes((NPC_FAMILY, 0x01))
        + struct.pack("<I", npc_id)
        + struct.pack("<H", flag)
    )


def encode_npc_value_f32(*, npc_id: int, value: float) -> bytes:
    """09/02: header, u32 id at +2, f32 value at +6."""
    if not 0 <= npc_id <= 0xFFFFFFFF:
        raise ReviewError("npc_id must fit in 32 bits")
    return bytes((NPC_FAMILY, 0x02)) + struct.pack("<I", npc_id) + struct.pack("<f", value)


def decode_npc_frame(frame: bytes) -> dict[str, Any]:
    """Decode a family-0x09 frame the way the three handlers read it."""
    if len(frame) < FRAME_HEADER + 4:
        raise ReviewError("a family-0x09 frame needs the 2-byte header and the u32 id")
    if frame[0] != NPC_FAMILY:
        raise ReviewError(f"family byte is 0x{frame[0]:02x}, not 0x{NPC_FAMILY:02x}")
    command = frame[1]
    npc_id = struct.unpack_from("<I", frame, FRAME_ID_OFFSET)[0]
    decoded: dict[str, Any] = {
        "family": frame[0],
        "command": command,
        "npc_id": npc_id,
        "width": len(frame),
    }
    if command == 0x00:
        if len(frame) < 10:
            raise ReviewError("09/00 needs 10 bytes")
        decoded["hp"] = struct.unpack_from("<I", frame, FRAME_VALUE_OFFSET)[0]
        decoded["minimum_width"] = 10
    elif command == 0x01:
        if len(frame) < 8:
            raise ReviewError("09/01 needs 8 bytes")
        decoded["flag"] = struct.unpack_from("<H", frame, FRAME_VALUE_OFFSET)[0]
        decoded["minimum_width"] = 8
    elif command == 0x02:
        if len(frame) < 10:
            raise ReviewError("09/02 needs 10 bytes")
        decoded["value_f32"] = struct.unpack_from("<f", frame, FRAME_VALUE_OFFSET)[0]
        decoded["minimum_width"] = 10
    else:
        decoded["minimum_width"] = None
        decoded["note"] = "cmd 3 and cmd > 4 reach the shared tail and dispatch nothing"
    return decoded


def verify_ground_path(dll_path: Path | None = None) -> dict[str, Any]:
    """Summarise what the create path really does with (x, z) and where Y lives."""
    pe = _image(dll_path)
    problems: list[str] = []

    # 0x101e5a30 is the post-instantiation placement, reached from 0x101e4d50.
    if pe.read(0x101E4DC9, 5).hex() != "e8620c0000":
        problems.append("CreateSceneObject no longer calls 0x101e5a30")
    if pe.read(0x101E5A4D, 4).hex() != "807ddc02":
        problems.append("0x101e5a30 no longer gates on kind 2")

    placements = {
        "class_2_or_7": {
            "slot": "vtable +0x17c",
            "arguments": [
                "byte template+0x15",
                "f32 template+0x18",
                "f32 template+0x1c",
                "byte template+0x20",
            ],
            "anchors": ["0x101e5b1f", "0x101e5b2c"],
        },
        "other_classes": {
            "slot": "vtable +0x15c",
            "arguments": ["f32 template+0x0c", "f32 template+0x10", "1"],
            "anchors": ["0x101e5b36", "0x101e5b4c", "0x101e5b40", "0x101e5b58"],
            "follow_ups": [
                "vtable +0x194 <- template+0x04 (0x101e5b74)",
                "vtable +0x198 <- template+0x08 (0x101e5b90)",
                "vtable +0x160 <- template+0x14 (0x101e5bad)",
            ],
        },
    }

    return {
        "create_stores": {
            "x": "record+0x64 <- f32 frame+0x0a (0x101e2f12 / 0x101e2d38)",
            "z": "record+0x68 <- f32 frame+0x0e (0x101e2f08 / 0x101e2d46)",
            "y": "never present on the wire; the local Vector3 is built with fldz (0x101e2d3e)",
        },
        "wire_xz_uses": [
            "distance log and the 5.0 test against the existing object",
            "SceneObject slot +0x14 with (x, z, 1) only when the object exists and moved",
        ],
        "first_placement": {
            "entry": "0x101e4d50 CreateSceneObject -> 0x101e5a30(record) after SceneObjectManager +0x00",
            "template_lookup": "SODM+0x40 keyed by record+0x08 (0x101e5a6c), resolved by 0x10200120",
            "shape": placements,
            "wire_xz_used": False,
            "conclusion": (
                "the first placement takes its coordinates from the template record resolved "
                "through SODM+0x40, not from frame+0x0a/+0x0e; the wire pair only feeds the "
                "record caches and the 'has the object moved' reposition call"
            ),
        },
        "event_0x146b": {
            "direction": "outbound",
            "what": "create reads the object world position through slot +0x10, tags it 3 and posts 0x146b",
            "anchors": ["0x101e2e8a", "0x101e2e9a", "0x101e2eb0", "0x101e2ec3"],
            "therefore": (
                "0x146b carries a position that already exists; it cannot be the query that "
                "produces Y for a record that has no object yet"
            ),
        },
        "y_materialisation": {
            "only_3d_consumer": "record+0x50 (Vector3) + flag record+0x5c",
            "writer": "SceneObject slot +0x10 read-back at 0x101e35a6, flag at 0x101e35c2",
            "observation_rule": (
                "observe record+0x50 after CreateSceneObject, or call SceneObjectManager "
                "vtable +0x10 for the object; do not reuse the 1.44 m player offset"
            ),
        },
        "unknowns": [
            "the concrete SceneObject vtable is resolved at run time through SceneObjectManager, "
            "so the bodies of slot +0x14, +0x15c and +0x17c were not identified here",
            "whether any of those bodies consults a terrain height / scene ray is therefore open; "
            "the absence of a height call in 0x101e2b60..0x101e32b0, 0x101e4d50 and 0x101e5a30 "
            "does not prove the object layer lacks one",
            "the two template floats at +0x0c/+0x10 (and +0x18/+0x1c for class 2/7) were not "
            "typed as x/z, yaw or scale; only their load sites are anchored",
        ],
        "problems": problems,
        "ok": not problems,
    }


def build_report(dll_path: Path | None = None) -> dict[str, Any]:
    path = Path(dll_path or DEFAULT_DLL)
    key = str(path)
    if key in _REPORT_CACHE:
        return _REPORT_CACHE[key]

    verification = verify_dll(path)
    dispatch = resolve_npc_dispatch(path)
    speed = resolve_speed_default(path)
    ground = verify_ground_path(path)

    checks = {
        "dll": verification["ok"],
        "npc_dispatch": dispatch["ok"],
        "speed_default": speed["ok"],
        "ground_path": ground["ok"],
    }
    report = {
        "schema_version": "1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": "tools/recover_myhero_npc_dispatch_ground_review.py",
        "scope": {
            "target": str(path.relative_to(ROOT)).replace("\\", "/"),
            "dll_sha256": verification["sha256"],
            "image_base": f"0x{verification['image_base']:08x}",
            "read_only": True,
            "launched_anything": False,
            "executed_pe": False,
            "executed_lua": False,
            "executed_flash": False,
            "network_used": False,
            "supersedes": "artifacts/reports/deepseek_npc_runtime_gates_20261130.json (partially)",
            "narrow_scope_note": (
                "no whole-.text census and no repeat of the 2026-11-30 anchor set; the reused "
                "anchors are flagged with reused_from_20261130"
            ),
        },
        "corrections": {
            "A_family": {
                "old": "0x07/0x00 was named the NPC HP frame",
                "new": "the NPC attribute family is 0x09; 0x100b8b90 is its head, reached from GamePro_Main vtable +0x38",
                "why_the_old_name_was_wrong": (
                    "the 2026-11-30 report matched the handler by body shape (cmd <= 4, SODM slots) "
                    "and never walked family -> event -> slot; family 0x07 uses slot +0x18 instead"
                ),
            },
            "B_ground": {
                "old": "no terrain projection in the NPC path, layout Y cannot be verified",
                "new": (
                    "the create path does post event 0x146b, and the first placement is the "
                    "template placement in 0x101e5a30, which the old report never inspected; "
                    "the wire still carries no Y"
                ),
                "status": "partially closed, see ground_review.unknowns",
            },
            "C_speed": {
                "old": "07/08 was treated as unhandled in battle",
                "new": "07/08 -> byte bucket 0x0a -> default 0x100b6052 -> call 0x100811b0 at 0x100b605b",
            },
        },
        "npc_dispatch": dispatch,
        "npc_frames": {
            "09/00": {
                "name": "npc.hp",
                "reader": "0x101e6b40 via SODM +0x5c",
                "fields": {
                    "id": "u32 at frame+2 (0x101e6b4e)",
                    "value": "u32 at frame+6 (0x101e6b7a)",
                },
                "record_cache": "record+0x70 (0x101e6b7d)",
                "forwarded_to": "SceneObject vtable +0x68 (0x101e6be2)",
                "side_effects": [
                    "posts event 0x46b with the kind-2 key (0x101e6b9b)",
                    "value == 0 runs SceneObject vtable +0x210 (0x101e6bf8)",
                ],
                "minimum_width": NPC_FRAME_WIDTHS["09/00"],
                "width_source": "widest read is a dword at frame+6",
            },
            "09/01": {
                "name": "npc.flag",
                "reader": "0x101e6c10 via SODM +0x74",
                "fields": {
                    "id": "u32 at frame+2 (0x101e6c1e)",
                    "value": "u16 at frame+6 (0x101e6c47)",
                },
                "record_cache": "record+0x7c (0x101e6c4e)",
                "forwarded_to": "SceneObject vtable +0x80 (0x101e6cb4)",
                "side_effects": ["posts event 0x46b (0x101e6c6c)"],
                "minimum_width": NPC_FRAME_WIDTHS["09/01"],
                "width_source": "widest read is a word at frame+6",
            },
            "09/02": {
                "name": "npc.value_f32",
                "reader": "0x101e6cd0 via SODM +0x6c",
                "fields": {
                    "id": "u32 at frame+2 (0x101e6cde)",
                    "value": "f32 at frame+6 (0x101e6d0a)",
                },
                "record_cache": "record+0x6c (0x101e6d0d)",
                "forwarded_to": "SceneObject vtable +0x7c (0x101e6d75)",
                "side_effects": ["posts event 0x46b (0x101e6d2b)"],
                "minimum_width": NPC_FRAME_WIDTHS["09/02"],
                "width_source": "widest read is a dword at frame+6",
            },
        },
        "frame_notes": [
            "tail field names stay neutral: 09/01 and 09/02 keep the caller-defined meaning",
            "09/03 reaches the shared tail and dispatches nothing (0x100b8bd1 / 0x100b8bd4)",
            "09/04 selects SODM +0x58 and is outside this review",
            "no length gate exists in the reviewed hops (0x100d2a7b..0x100d2a87, "
            "0x100d2bdb..0x100d2bf2, 0x100b8b90..0x100b8be7): the frame travels with its "
            "length but the head never reads the second argument, so the widths above are "
            "what the readers dereference",
            "every sample frame here is 10/8/10 bytes and carries the kind-2 record id, never a character id",
        ],
        "speed_default": speed,
        "ground_review": ground,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "evidence": {
            "instruction_anchors": verification["instruction_anchors"]["items"],
            "data_checks": verification["data_checks"]["items"],
            "byte_checks": verification["byte_checks"]["items"],
        },
        "dll_verification": {
            "sha256": verification["sha256"],
            "sha256_expected": verification["sha256_expected"],
            "sha256_ok": verification["sha256_ok"],
            "instruction_anchors": {
                key_: verification["instruction_anchors"][key_]
                for key_ in ("total", "new", "reused", "failed")
            },
            "data_checks": {
                "total": verification["data_checks"]["total"],
                "failed": verification["data_checks"]["failed"],
            },
            "byte_checks": {
                "total": verification["byte_checks"]["total"],
                "failed": verification["byte_checks"]["failed"],
            },
            "failures": [
                f"{item.get('va')}: expected {item.get('expected', item.get('expected_bytes'))}"
                for item in verification["failures"]
            ],
        },
        "proven_unknowns": [
            "the concrete SceneObject bodies behind vtable +0x14 / +0x15c / +0x17c are not resolved; "
            "a terrain height / scene ray inside them is neither proven nor excluded",
            "the template floats used by the first placement are not typed (x/z, yaw or scale)",
            "record+0x70, +0x7c and +0x6c still have no reader inside the recovered cluster, so whether "
            "a client-side bar reads the cache or only the SceneObject slot is open",
            "event 0x46b and event 0x146b handlers were not located; only the posting sites are anchored",
            "the family-0x04 deferred instantiation per subtype is outside this review",
        ],
    }
    _REPORT_CACHE[key] = report
    return report


def _samples() -> dict[str, Any]:
    frames = {
        "09/00 hp=1200": encode_npc_hp(npc_id=0x0000002A, hp=1200),
        "09/01 flag=3": encode_npc_flag(npc_id=0x0000002A, flag=3),
        "09/02 value=1.5": encode_npc_value_f32(npc_id=0x0000002A, value=1.5),
    }
    return {
        name: {"hex": frame.hex(" "), "width": len(frame), "decoded": decode_npc_frame(frame)}
        for name, frame in frames.items()
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--write-report", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--samples", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll)
    if args.write_report:
        DEFAULT_REPORT.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {DEFAULT_REPORT}")

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["all_checks_passed"] else 1

    if args.samples:
        print(json.dumps(_samples(), indent=2))

    verification = verify_dll(args.dll)
    print(f"dll sha256 {verification['sha256']}")
    print(
        "anchors {total} ({new} new, {reused} reused), data {data}, bytes {byts}, "
        "failures {failed}".format(
            total=verification["instruction_anchors"]["total"],
            new=verification["instruction_anchors"]["new"],
            reused=verification["instruction_anchors"]["reused"],
            data=verification["data_checks"]["total"],
            byts=verification["byte_checks"]["total"],
            failed=(
                verification["instruction_anchors"]["failed"]
                + verification["data_checks"]["failed"]
                + verification["byte_checks"]["failed"]
            ),
        )
    )
    for label, block in (
        ("npc dispatch", report["npc_dispatch"]),
        ("speed default", report["speed_default"]),
        ("ground path", report["ground_review"]),
    ):
        print(f"{label}: {'ok' if block['ok'] else 'FAILED'}")
        for problem in block["problems"]:
            print(f"  - {problem}")
    print(f"all checks passed: {report['all_checks_passed']}")
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
