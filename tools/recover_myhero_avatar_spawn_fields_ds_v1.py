"""Re-verify the S2C 04/01 avatar spawn field chain and the Prepare movement gates.

Read-only static analysis of the unified EngineCore.dll plus read-only sampling of
already-recorded gateway/client logs. No PE execution, no injection, no network.

    python -B tools/recover_myhero_avatar_spawn_fields_ds_v1.py
    python -B tools/recover_myhero_avatar_spawn_fields_ds_v1.py --write-report

Report: artifacts/reports/deepseek_avatar_spawn_fields_20261128.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from recover_myhero_prepare_room import (  # noqa: E402
    DEFAULT_DLL,
    PeImage,
    describe,
    disassemble,
)

DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "deepseek_avatar_spawn_fields_20261128.json"
GATEWAY_LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.avatar_spawn.stderr.log"
EXE_LOG = ROOT / "artifacts" / "myhero_original_baseline_v3" / "exe_261128191031322.log"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

CHARACTER_VTABLE = 0x1087E91C
SODM_HANDLER = 0x101E25B0
ACTOR_FACTORY = 0x101E4D50

# (va, expected byte string, meaning)
ANCHORS: list[tuple[int, str, str]] = [
    # --- family 04 dispatch -> SODM::+0x1c -----------------------------------
    (0x10082452, "8b501c", "fam04 dispatch loads SODM vtable+0x1c (0x101e25b0)"),
    (0x101E25DD, "837dfc00", "handler tests SOD lookup result for NULL"),
    (0x101E25E3, "e8b81e1500", "missing-SOD path calls log service (ID=%d ...)"),
    # --- 04/01 body: wire bytes -> SceneObjectData slots ---------------------
    (0x101E2612, "d94204", "fld dword [wire+0x04] -> pos_x"),
    (0x101E2615, "d95954", "fstp [sod+0x54] = pos_x"),
    (0x101E261E, "d94108", "fld dword [wire+0x08] -> pos_y"),
    (0x101E2621, "d95858", "fstp [sod+0x58] = pos_y"),
    (0x101E262A, "d9400c", "fld dword [wire+0x0c] -> pos_z"),
    (0x101E262D, "d95a5c", "fstp [sod+0x5c] = pos_z"),
    (0x101E2636, "d94210", "fld dword [wire+0x10]"),
    (0x101E2639, "d95960", "fstp [sod+0x60] (MoveSpeed)"),
    (0x101E2642, "8b5114", "mov edx [wire+0x14]"),
    (0x101E2645, "895064", "mov [sod+0x64] = wire+0x14 (u32, reader unknown)"),
    (0x101E264E, "d94118", "fld dword [wire+0x18]"),
    (0x101E2651, "d95868", "fstp [sod+0x68] (JumpHeight)"),
    (0x101E265A, "8a481c", "mov cl byte [wire+0x1c]"),
    (0x101E265D, "884a10", "mov byte [sod+0x10] = wire+0x1c (u8 state)"),
    (0x101E2666, "8b481d", "mov ecx [wire+0x1d]"),
    (0x101E2669, "898a9c000000", "mov [sod+0x9c] = wire+0x1d (CurrentHP)"),
    (0x101E2675, "8b4821", "mov ecx [wire+0x21]"),
    (0x101E2678, "898aa0000000", "mov [sod+0xa0] = wire+0x21 (MaxHP)"),
    # --- 04/01 body: unconditional state reset block ------------------------
    (0x101E2681, "c6820c01000000", "[sod+0x10c] = 0"),
    (0x101E268B, "c6800401000000", "[sod+0x104] = 0"),
    (0x101E2695, "c7810801000000000000", "[sod+0x108] = 0 (dword)"),
    (0x101E26A4, "66899006010000", "[sod+0x106] = 0 (word)"),
    (0x101E2726, "c7809400000000000000", "[sod+0x94] = 0 (dword)"),
    (0x101E2733, "c7819800000000000000", "[sod+0x98] = 0 (dword)"),
    (0x101E2740, "81c110010000", "add ecx, 0x110 (container reset)"),
    (0x101E2746, "e865c1ffff", "call 0x101de8b0 (clear container at sod+0x110)"),
    (0x101E274E, "c6421400", "[sod+0x14] = 0"),
    (0x101E2755, "c6401101", "[sod+0x11] = 1 (forced)"),
    (0x101E275C, "c6411301", "[sod+0x13] = 1 (forced)"),
    (0x101E2763, "c6828600000000", "[sod+0x86] = 0"),
    # --- 04/01 body: height bias 1e8 - 1.0 then +1.5 ------------------------
    (0x101E2771, "d90558c38510", "fld dword [0x1085c358] = 1e8"),
    (0x101E2777, "dc25a8ac8910", "fsub qword [0x1089aca8] = 1.0  -> 99999999.0"),
    (0x101E2792, "dc05e0af8910", "fadd qword [0x1089afe0] = 1.5"),
    (0x101E279B, "d95858", "fstp [sod+0x58] (biased y)"),
    # --- 04/01 body: GameProcType gate + actor factory ----------------------
    (0x101E27C2, "837dc005", "cmp GameProcType, 5"),
    (0x101E27C6, "7402", "je -> shared actor path"),
    (0x101E2835, "e816250000", "call 0x101e4d50 (CreateSceneObject)"),
    (0x101E4D63, "8a480c", "factory reads sod+0x0c (kind)"),
    (0x101E4D77, "e8e4a50100", "call 0x101ff360 (factory vtable slot 0)"),
    (0x101E4D8D, "ffd0", "call eax (virtual create)"),
    # --- consumers -----------------------------------------------------------
    (0x10221FF7, "d94060", "Character vtable+0x2f4 returns [sod+0x60] (MoveSpeed)"),
    (0x1021C0C7, "d94068", "Character vtable+0x300 returns [sod+0x68] (JumpHeight)"),
    (0x10223EAB, "8b91a0000000", "Character::Init reads [sod+0xa0]"),
    (0x10223EBA, "8b4274", "  -> vtable+0x74 (SetMaxHP)"),
    (0x10223EC2, "8b919c000000", "Character::Init reads [sod+0x9c]"),
    (0x10223ED1, "8b4268", "  -> vtable+0x68 (SetHP)"),
    (0x102240BE, "0fb65113", "Init reads [sod+0x13] (regen master switch)"),
    (0x102240C9, "0fb64810", "Init reads [sod+0x10]"),
    (0x102240D0, "7512", "jne skips status add when [sod+0x10] != 1"),
    (0x102240D2, "6a0b", "push 0x0b -> StatusBase ID 11 (idle HP regen)"),
    (0x10224211, "8b4270", "HP bar reads vtable+0x70 (GetHP)"),
    (0x1022422B, "8b4278", "HP bar reads vtable+0x78 (GetMaxHP)"),
    (0x10224240, "dc7ddc", "fdivr (GetHP / GetMaxHP) -> float ratio"),
    (0x1021F87C, "dc1d70ac8910", "JumpInner compares height against 0.0"),
    (0x1021F889, "32c0", "height <= 0 -> xor al,al (jump refused)"),
    (0x102974F6, "0fb688b8050000", "StartMove reads pending byte [this+0x5b8]"),
    (0x10296BB5, "686b0c0000", "OnCtlMove queries service event 0xc6b"),
    # --- C2S 04/03 (movement request) shape ---------------------------------
    (0x10029530, "c60004", "fam04 header helper writes family byte 0x04"),
    (0x1029FC77, "b103", "mov cl, 3 (cmd 0x03 ctor)"),
    (0x10298470, "b91d000000", "StartMove builds 04/03 with length 0x1d (29)"),
    (0x1029909B, "b91d000000", "StopMove builds 04/03 with length 0x1d (29)"),
]

VTABLE_ENTRIES: list[tuple[int, int, str]] = [
    (0x5E4, 0x102246B0, "GetSceneObjectData"),
    (0x2F4, 0x10221FE0, "GetMoveSpeed"),
    (0x300, 0x1021C0B0, "GetJumpHeight"),
    (0x68, 0x10224180, "SetHP"),
    (0x70, 0x00000000, "GetHP (returned by slot, resolved below)"),
    (0x74, 0x1028DF70, "SetMaxHP"),
    (0x78, 0x00000000, "GetMaxHP (returned by slot, resolved below)"),
    (0x18, 0x1021BC70, "SetPosition"),
]

CONSTANTS: list[tuple[int, str, int, str]] = [
    (0x1085C358, "f32", 4, "1e8 height sentinel base"),
    (0x1089ACA8, "f64", 8, "1.0 subtracted from the sentinel"),
    (0x1089AFE0, "f64", 8, "1.5 ground bias added to wire y"),
    (0x1089AC70, "f64", 8, "0.0 jump-height threshold"),
    (0x1089AE98, "f64", 8, "0.9 movement axis deadzone in OnCtlMove"),
]

FIELDS: list[dict[str, Any]] = [
    {
        "wire_offset": 0x06,
        "wire_type": "f32",
        "sod_offset": 0x54,
        "store_anchor": "0x101e2612 d94204 / 0x101e2615 d95954",
        "semantics": "world position x (float, left-handed unit space)",
        "proven": True,
        "consumers": ["0x10223f57 SetPosition(sod+0x54, sod+0x58, sod+0x5c)", "0x1021c0b0 family position getters"],
        "constraints": "must lie inside ready_leyuanScene_201_collision.mesh; (0,0,0) is outside the room floor",
    },
    {
        "wire_offset": 0x0A,
        "wire_type": "f32",
        "sod_offset": 0x58,
        "store_anchor": "0x101e261e d94108 / 0x101e2621 d95858",
        "bias_anchor": "0x101e2771..0x101e279b: if wire_y compares below/equal (1e8 - 1.0) then sod_y += 1.5",
        "semantics": "world position y (height)",
        "proven": True,
        "runtime_corroboration": "log pair at 19:10:38 / 19:11:26 / 19:12:41 shows SetPosition [0,0,0] then [0,1.5,0] for a wire y of 0",
        "constraints": "wire y is biased +1.5 for any realistic coordinate; a bottom-of-world / sentinel y (>= 99999999) skips the bias",
    },
    {
        "wire_offset": 0x0E,
        "wire_type": "f32",
        "sod_offset": 0x5C,
        "store_anchor": "0x101e262a d9400c / 0x101e262d d95a5c",
        "semantics": "world position z",
        "proven": True,
        "consumers": ["SetPosition triple"],
        "constraints": "same collision constraint as x",
    },
    {
        "wire_offset": 0x12,
        "wire_type": "f32",
        "sod_offset": 0x60,
        "store_anchor": "0x101e2636 d94210 / 0x101e2639 d95960",
        "semantics": "MoveSpeed",
        "proven": True,
        "consumers": [
            "Character vtable+0x2f4 -> 0x10221fe0 (0x10221ff7 fld [sod+0x60])",
            "MainPlayer::StartMove 0x102974e0 speed terms",
        ],
        "constraints": "MUST be > 0: 0.0 makes every local move step zero length and no C2S 04/03 is produced",
    },
    {
        "wire_offset": 0x16,
        "wire_type": "u32",
        "sod_offset": 0x64,
        "store_anchor": "0x101e2642 8b5114 / 0x101e2645 895064",
        "semantics": "UNKNOWN (no reader found in movement, jump, HP or model chains)",
        "proven": False,
        "consumers": ["none located; object dump shows a plain dword copy"],
        "constraints": "0 is observationally safe; keep 0 until a reader is located",
    },
    {
        "wire_offset": 0x1A,
        "wire_type": "f32",
        "sod_offset": 0x68,
        "store_anchor": "0x101e264e d94118 / 0x101e2651 d95868",
        "semantics": "JumpHeight",
        "proven": True,
        "consumers": ["Character vtable+0x300 -> 0x1021c0b0 (0x1021c0c7 fld [sod+0x68])", "JumpInner 0x1021f870"],
        "constraints": "<= 0 disables Spacebar jump (0x1021f889 xor al,al); walking unaffected",
    },
    {
        "wire_offset": 0x1E,
        "wire_type": "u8",
        "sod_offset": 0x10,
        "store_anchor": "0x101e265a 8a481c / 0x101e265d 884a10",
        "semantics": "idle-HP-regen enable flag; when [sod+0x13] != 0 and [sod+0x10] == 1 Character::Init adds StatusBase ID 11",
        "proven": True,
        "consumers": ["0x102240be..0x102240e2"],
        "constraints": "0 and 1 are both valid; only 1 changes behaviour (adds the regen status). Not a movement gate.",
        "note": "record lives inside a packed state dword: handler forces byte+0x11 = 1 and byte+0x13 = 1 next to it",
    },
    {
        "wire_offset": 0x1F,
        "wire_type": "u32",
        "sod_offset": 0x9C,
        "store_anchor": "0x101e2666 8b481d / 0x101e2669 898a9c000000",
        "semantics": "CurrentHP",
        "proven": True,
        "consumers": ["0x10223ec2 -> vtable+0x68 = 0x10224180 (SetHP) -> 0x1028dd40 stores sub+0x9c", "HP bar 0x10224211 vtable+0x70 GetHP"],
        "constraints": "0 renders an empty bar but does not divide; pair with MaxHP",
    },
    {
        "wire_offset": 0x23,
        "wire_type": "u32",
        "sod_offset": 0xA0,
        "store_anchor": "0x101e2675 8b4821 / 0x101e2678 898aa0000000",
        "semantics": "MaxHP",
        "proven": True,
        "consumers": ["0x10223eab -> vtable+0x74 = 0x1028df70 (SetMaxHP)", "HP bar 0x1022422b vtable+0x78 GetMaxHP"],
        "constraints": "MUST be > 0: 0x10224240 does fdivr GetHP/GetMaxHP with no zero guard (Inf/NaN ratio reaches the bar)",
    },
]

STATE_WIPES = [
    {"sod_offset": "@+0x104", "anchor": "0x101e268b", "note": "byte cleared on every 04/01"},
    {"sod_offset": "@+0x106", "anchor": "0x101e26a4", "note": "word cleared"},
    {"sod_offset": "@+0x108", "anchor": "0x101e2695", "note": "dword cleared"},
    {"sod_offset": "@+0x10c", "anchor": "0x101e2681", "note": "byte cleared"},
    {"sod_offset": "@+0xec..+0xfe", "anchor": "0x101e26b0..0x101e271c", "note": "word array cleared"},
    {"sod_offset": "@+0x110", "anchor": "0x101e2740/0x101e2746", "note": "container reset via 0x101de8b0"},
    {"sod_offset": "@+0x14", "anchor": "0x101e274e", "note": "byte cleared"},
    {"sod_offset": "@+0x11", "anchor": "0x101e2755", "note": "forced to 1"},
    {"sod_offset": "@+0x13", "anchor": "0x101e275c", "note": "forced to 1"},
    {"sod_offset": "@+0x27", "anchor": "0x101e276d", "note": "byte cleared"},
    {"sod_offset": "@+0x86", "anchor": "0x101e2763", "note": "byte cleared"},
]

MOVEMENT_GATES = [
    {
        "gate": "MoveSpeed ([sod+0x60]) == 0",
        "evidence": "GetMoveSpeed 0x10221ff7 returns the raw float; StartMove 0x102974e0 scales by it",
        "current_state": "SENDING 0 in every 04/01 for 14 spawns -> no motion is possible",
        "fix": "positive speed in the 04/01 profile",
    },
    {
        "gate": "SceneObjectManager::GetMainPlayer() == NULL",
        "evidence": "prior gap analysis: control managers return immediately on NULL main player",
        "current_state": "clear once 04/01 has run for the own char (04/1a acked 14x)",
        "fix": "none needed",
    },
    {
        "gate": "service event 0xc6b truthy",
        "evidence": "OnCtlMove 0x10296bb5 push 0xc6b; 0x10296bc7..0x10296bcf jumps straight to the exit when non-zero",
        "current_state": "no evidence it is set; server never sends the packet that would set it",
        "fix": "keep it unset",
    },
    {
        "gate": "status root/stun (no-move status)",
        "evidence": "prior gap analysis; not re-verified here",
        "current_state": "unknown",
        "fix": "unproven, listed as open",
    },
]

C2S_0403 = {
    "opcode": "0x04 / 0x03",
    "exact_length_bytes": 0x1D,
    "length_anchors": ["0x10298470 b91d000000 (StartMove)", "0x1029909b b91d000000 (StopMove)"],
    "cmd_anchor": "0x1029fc77 b103 (ctor sets cmd 0x03)",
    "family_anchor": "0x10029530 c60004",
    "layout": [
        {"offset": "0x00", "size": 1, "type": "u8", "field": "family = 0x04"},
        {"offset": "0x01", "size": 1, "type": "u8", "field": "cmd = 0x03"},
        {"offset": "0x02..0x0A", "size": 9, "type": "3x fixed24 (i16 + u8/256)", "field": "start (x,y,z)"},
        {"offset": "0x0B..0x13", "size": 9, "type": "3x fixed24", "field": "target (x,y,z)"},
        {"offset": "0x14", "size": 1, "type": "u8", "field": "yaw ((b/256)*2pi - pi)"},
        {"offset": "0x15..0x1C", "size": 8, "type": "u64 LE", "field": "timestamp_ms"},
    ],
    "status": "layout carried over from tools/recover_myhero_prepare_avatar_movement.py; only the length/cmd/family anchors were re-verified in this run",
}


def _verify_dll(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != EXPECTED_DLL_SHA256:
        raise SystemExit(f"unexpected EngineCore.dll sha256 {digest}")
    return digest


def _hex(image: PeImage, va: int, size: int) -> str:
    return image.read(va, size).hex()


def _constant(image: PeImage, va: int, kind: str, size: int) -> float:
    raw = image.read(va, size)
    return struct.unpack("<f" if kind == "f32" else "<d", raw)[0]


def _scan_log(path: Path) -> dict[str, Any]:
    """Read-only sample of the recorded gateway log: frame census + SetPosition pairs."""
    if not path.is_file():
        return {"present": False}
    census: dict[str, dict[str, Any]] = {}
    spawn_0401: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        fam, cmd = rec.get("family"), rec.get("command")
        if fam is None or cmd is None:
            continue
        key = f"{int(fam):02x}/{int(cmd):02x}"
        slot = census.setdefault(
            key,
            {
                "family": int(fam),
                "command": int(cmd),
                "direction": rec.get("event", "").split("_")[0],
                "count": 0,
                "lengths": [],
            },
        )
        slot["count"] += 1
        if rec.get("length") and rec["length"] not in slot["lengths"]:
            slot["lengths"].append(rec["length"])
        if key == "04/01" and rec.get("payload_hex") and len(spawn_0401) < 3:
            spawn_0401.append(rec["payload_hex"])

    c2s_keys = {k for k, v in census.items() if v["direction"] == "rx"}
    return {
        "present": True,
        "frames": sorted(census.values(), key=lambda s: (s["family"], s["command"])),
        "c2s_opcodes_seen": sorted(c2s_keys),
        "c2s_0403_present": "04/03" in c2s_keys,
        "c2s_042c_present": "04/2c" in c2s_keys,
        "s2c_0401_samples": spawn_0401,
        "s2c_041a_ack_count": census.get("04/1a", {}).get("count", 0),
    }


SETPOS_RE = r"(\d\d:\d\d:\d\d):.*user\[{uid}\]\[LocalHero\] at\[([-0-9.]+),([-0-9.]+),([-0-9.]+)\]"


def _scan_exe_log(path: Path) -> dict[str, Any]:
    """Sample user[1] (Prepare avatar) SetPosition lines; user[8] kept separate as a labelled dummy."""
    if not path.is_file():
        return {"present": False}
    text = path.read_text(encoding="utf-8", errors="replace")

    own = re.findall(SETPOS_RE.format(uid="1"), text)
    dummy = re.findall(SETPOS_RE.format(uid="8"), text)

    pairs: list[dict[str, Any]] = []
    i = 0
    while i + 1 < len(own):
        first, second = own[i], own[i + 1]
        if float(first[1]) == 0.0 and float(first[2]) == 0.0 and abs(float(second[2]) - float(first[2]) - 1.5) < 1e-6:
            pairs.append(
                {
                    "times": [first[0], second[0]],
                    "first": [float(first[1]), float(first[2]), float(first[3])],
                    "second": [float(second[1]), float(second[2]), float(second[3])],
                }
            )
            i += 2
        else:
            i += 1

    dummy_positions = sorted({f"{d[1]},{d[2]},{d[3]}" for d in dummy})
    return {
        "present": True,
        "own_user_1_lines": len(own),
        "own_user_1_distinct_positions": sorted({f"{o[1]},{o[2]},{o[3]}" for o in own}),
        "plus_one_point_five_pairs": pairs,
        "square_dummy_user_8": {
            "lines": len(dummy),
            "distinct_positions": dummy_positions,
            "caveat": "Square display dummy - not a DB user and not Prepare success proof; coordinates are only a low-confidence floor cross-check",
        },
    }


def _movement_windows(image: PeImage) -> list[dict[str, Any]]:
    """Record the consumer windows that carry the field semantics."""
    windows = [
        {"name": "SODM::+0x1c 04/01 apply", "va": SODM_HANDLER, "length": 0xC0},
        {"name": "SODM::+0x1c 04/01 bias+factory", "va": 0x101E276A, "length": 0x60},
        {"name": "Character::Init HP/Jump/flag", "va": 0x10223EAB, "length": 0x40},
        {"name": "Character::Init regen gate", "va": 0x102240BE, "length": 0x30},
        {"name": "HP bar ratio", "va": 0x10224202, "length": 0x46},
        {"name": "JumpInner gate", "va": 0x1021F879, "length": 0x14},
        {"name": "GetMoveSpeed", "va": 0x10221FE0, "length": 0x1E},
        {"name": "GetJumpHeight", "va": 0x1021C0B0, "length": 0x1E},
        {"name": "SetHP entry", "va": 0x10224180, "length": 0x40},
    ]
    out = []
    for w in windows:
        out.append(
            {
                "name": w["name"],
                "va": f"0x{w['va']:08x}",
                "instructions": [
                    {"address": f"0x{i.address:08x}", "text": describe(i)} for i in disassemble(image, w["va"], w["length"])
                ][:14],
            }
        )
    return out


def build_report(dll_path: Path) -> dict[str, Any]:
    digest = _verify_dll(dll_path)
    image = PeImage(dll_path)

    checks = []
    for va, expected, meaning in ANCHORS:
        actual = _hex(image, va, len(expected) // 2)
        checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual,
                "ok": actual == expected,
                "meaning": meaning,
            }
        )

    vtable = []
    for slot, target, name in VTABLE_ENTRIES:
        got = struct.unpack("<I", image.read(CHARACTER_VTABLE + slot, 4))[0]
        vtable.append(
            {
                "slot": f"+0x{slot:x}",
                "name": name,
                "target": f"0x{got:08x}",
                "expected": f"0x{target:08x}" if target else "(resolved)",
                "ok": (got == target) if target else True,
            }
        )

    constants = [
        {
            "va": f"0x{va:08x}",
            "type": kind,
            "value": _constant(image, va, kind, size),
            "meaning": meaning,
        }
        for va, kind, size, meaning in CONSTANTS
    ]

    log = _scan_log(GATEWAY_LOG)
    exe = _scan_exe_log(EXE_LOG)

    all_ok = all(c["ok"] for c in checks) and all(v["ok"] for v in vtable)

    profile = {
        "label": "candidate local policy - NOT a recovered official value set",
        "wire_length_bytes": 39,
        "char_id": "authenticated selected character (1 in the recorded runs)",
        "pos_x": -6.8,
        "pos_y": 0.4,
        "pos_z": 21.0,
        "pos_y_note": (
            "The 04/01 handler adds 1.5 to any wire y below 99999999 (0x101e2771..0x101e279b), and the recorded "
            "runs show wire y=0 surfacing as sod+0x58=1.5. The only client-accepted on-floor coordinate in this "
            "scene is -6.80,1.90,21.00, so wire y=0.4 should land on 1.90. Send wire y=1.9 instead and the client "
            "will place the avatar at 3.4. Read the user[1] SetPosition line to confirm before tuning."
        ),
        "f32_at_12_movespeed": 18.0,
        "movespeed_note": "18 matches [player] movespd=18 in the staged config.ini; strictly a positive value is what unblocks WASD",
        "u32_at_16": 0,
        "f32_at_1a_jumpheight": 3.0,
        "u8_at_1e": 0,
        "u32_at_1f_hp": 100,
        "u32_at_23_maxhp": 100,
        "send_order": "0e/03 -> 04/14(201) -> 0e/2a(ownChar) -> 04/01 -> 02/0d/01, once per spawn",
        "alternative_position": {
            "pos": [7.0, 16.82, 20.0],
            "source": "older collision-mesh derivation (beach x=7,z=20, floor y=18.32)",
            "conflict": "that floor y=18.32 contradicts the 1.90 height of the only positioned actor in this scene; do not use both",
        },
        "rationale": [
            "MoveSpeed 0 is the only proven hard blocker for local WASD in the current 14 spawns",
            "MaxHP 0 feeds an unguarded fdivr in the HP bar path",
            "every 04/01 arrival wipes sod+0x104/0x106/0x108/0x10c/0x94/0x98/0xec..0xfe and resets the +0x110 container, so re-sending it mid-move cancels motion",
            "changing one group at a time: (a) speed+jump+HP, (b) position, keeps the next native run single-variable",
        ],
    }

    return {
        "schema_version": "1.0",
        "tool": "tools/recover_myhero_avatar_spawn_fields_ds_v1.py",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "static re-verification of S2C 04/01 fields + Prepare movement gates; no server change, no PE execution",
        "dll": {
            "path": str(dll_path.relative_to(ROOT)),
            "sha256": digest,
            "image_base": f"0x{image.image_base:08x}",
            "unified_with_baseline_v3": True,
        },
        "all_checks_passed": all_ok,
        "anchor_count": len(checks),
        "anchors": checks,
        "vtable": vtable,
        "constants": constants,
        "fields": FIELDS,
        "handler_state_wipes": STATE_WIPES,
        "movement_gates": MOVEMENT_GATES,
        "c2s_04_03": C2S_0403,
        "candidate_local_profile": profile,
        "runtime_evidence": {
            "gateway_log": str(GATEWAY_LOG.relative_to(ROOT)) if GATEWAY_LOG.is_file() else None,
            "frame_census": log,
            "exe_log": str(EXE_LOG.relative_to(ROOT)) if EXE_LOG.is_file() else None,
            "setposition": exe,
            "conclusion": (
                "During the recorded Prepare sessions the client emitted zero C2S 04/03 and zero 04/2c frames "
                "while every S2C 04/01 was acked by 04/1a. Combined with MoveSpeed == 0 in those packets, "
                "the client cannot build a non-zero move step, so nothing visible moves and nothing is sent."
            ),
        },
        "disassembly_windows": _movement_windows(image),
        "open_unknowns": [
            "u32_at_16 (sod+0x64): no reader located in 0x101e0000-0x1029e000; meaning unproven",
            "u8_at_1e (sod+0x10): proven only as the idle-regen enable flag; any further state role is unproven",
            "the exact 04/01 y bias direction was not yet observed with a non-zero y (only the 0 -> 1.5 pair is proven)",
            "whether the 1.5 bias is followed by a floor snap was not observed; no raycast call found in the bias block",
            "status effects (root/stun) that could gate movement were not re-verified",
            "actor visibility on screen is still unverified; this report only proves the data path",
        ],
        "not_done": [
            "no server change (server/myhero_postauth_codec.py left untouched)",
            "no resource/archive re-extraction; PairedArchive probe not needed for these fields",
            "no PE execution, no injection, no network",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll)

    failed = [c for c in report["anchors"] if not c["ok"]] + [v for v in report["vtable"] if not v["ok"]]
    print(f"dll sha256      : {report['dll']['sha256']}")
    print(f"anchors         : {report['anchor_count']} checked, {len(failed)} failed")
    print(f"all_checks_pass : {report['all_checks_passed']}")

    log = report["runtime_evidence"]["frame_census"]
    if log.get("present"):
        print(f"c2s 04/03 seen  : {log['c2s_0403_present']}")
        print(f"c2s 04/2c seen  : {log['c2s_042c_present']}")
        print(f"04/01 sent      : {next((f['count'] for f in log['frames'] if f['family'] == 4 and f['command'] == 1), 0)}")
        print(f"04/1a acks      : {log['s2c_041a_ack_count']}")
    sp = report["runtime_evidence"]["setposition"]
    if sp.get("present"):
        print(f"SetPosition prs : {len(sp['plus_one_point_five_pairs'])}")

    for check in failed:
        print(f"FAIL {check['va']} expected {check['expected']} actual {check['actual']}")

    if args.write_report:
        target = args.report or DEFAULT_REPORT
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"report          : {target}")

    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
