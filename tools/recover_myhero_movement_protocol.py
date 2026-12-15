#!/usr/bin/env python3
"""Static, read-only re-verification of the MyHero movement protocol:
C2S 04/03 (29B) <-> S2C 04/04 (33B) and C2S 04/2c (32B) <-> S2C 04/2d (36B).

Verifies every byte anchor, switch table, vtable slot, and floating-point
constant directly against the unified legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``), and samples exactly 3 representative 29B C2S
``04/03`` frames (including a ``target == start`` stop frame and the prompt's
reference sample) from ``artifacts/runtime/myhero_gateway.floor_spawn.stderr.log``.

Never executes PE or Lua code, makes no network calls, performs no injection,
and never runs Ghidra.

Usage:
    python -B tools/recover_myhero_movement_protocol.py
    python -B tools/recover_myhero_movement_protocol.py --write-report
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.myhero_movement_codec import (  # noqa: E402
    CMD_C2S_JUMP_MOVE,
    CMD_C2S_MOVE,
    CMD_S2C_JUMP_MOVE,
    CMD_S2C_MOVE,
    decode_fixed24,
    decode_movement_request,
    decode_movement_response,
    encode_fixed24_client,
    encode_movement_response,
)
from tools.recover_myhero_prepare_room import (  # noqa: E402
    DEFAULT_DLL,
    PeImage,
    describe,
    disassemble,
)

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000
DEFAULT_LOG = ROOT / "artifacts" / "runtime" / "myhero_gateway.floor_spawn.stderr.log"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_movement_protocol_20261128.json"

PROMPT_REFERENCE_0403_HEX = "04030800331300c21800cc0800331300c21d004c800cba3722a2010000"

# (va, expected_hex_bytes, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # --- 1. PrepareRoom -> GameProcedure::fam04 -> ActionManager + SODM::+0x40 ---
    (0x100B07D5, "807e0124", "GamePro_PrepareRoom::fam04 intercepts only cmd 0x24"),
    (0x100B07F7, "e84419fdff", "GamePro_PrepareRoom::fam04 forwards all other fam04 cmds to GameProcedure::fam04 (0x10082140)"),
    (0x1008217A, "0fb64701", "GameProcedure::fam04 reads wire[1] command byte"),
    (0x10082188, "0fb680a8270810", "GameProcedure::fam04 indirect switch byte table at 0x100827a8 (cmd - 1)"),
    (0x1008218F, "ff248548270810", "GameProcedure::fam04 jump table at 0x10082748"),
    (0x100822AE, "e87d5ffcff", "fam04 group 0x02 (04/04, 04/2d, ...) calls ActionManager::0x10048230"),
    (0x100822B3, "8b0db4ab9c10", "fam04 group 0x02 loads SceneObjectDataManager singleton (0x109cabb4)"),
    (0x100822BE, "8b5240", "fam04 group 0x02 invokes SODM::vtable+0x40 (0x101e4de0)"),
    # --- 2. fixed24 reader (0x10046740) and writer (0x10046790 -> 0x100467a0) ---
    (0x10046741, "0fb701", "fixed24_read loads word [ecx] (signed16 integer part)"),
    (0x10046744, "0fb64902", "fixed24_read loads byte [ecx+2] (unsigned8 fraction magnitude)"),
    (0x10046748, "6685c0", "fixed24_read tests signed16 ax against 0"),
    (0x1004674B, "7e1f", "fixed24_read jle 0x1004676c: i16 <= 0 subtracts frac/256; i16 > 0 adds frac/256"),
    (0x10046759, "dc0d30ad8910", "fixed24_read positive branch multiplies frac by f64 [0x1089ad30] (1/256)"),
    (0x10046762, "dec1", "fixed24_read positive branch computes i16 + frac/256 (faddp)"),
    (0x10046779, "dc0d30ad8910", "fixed24_read non-positive branch multiplies frac by f64 [0x1089ad30] (1/256)"),
    (0x1004677F, "dee9", "fixed24_read non-positive branch computes i16 - frac/256 (fsubp)"),
    (0x100467AF, "f6c441", "fixed24_write compares float against 0.0 (C3|C0 -> x <= 0.0)"),
    (0x100467B2, "753e", "fixed24_write jumps to 0x100467f2 when x <= 0.0"),
    (0x100467B4, "e877373300", "fixed24_write positive branch truncates float to i16 via _ftol2_sse (0x10379f30)"),
    (0x100467D8, "dc0d20ad8910", "fixed24_write positive branch scales remainder by f64 [0x1089ad20] (+256.0)"),
    (0x100467F2, "e839373300", "fixed24_write non-positive branch truncates float to i16 via _ftol2_sse"),
    (0x10046818, "dc0d38ad8910", "fixed24_write non-positive branch scales negative remainder by f64 [0x1089ad38] (-256.0)"),
    # --- 3. yaw reader (0x10046840) and writer (0x10046870) ---
    (0x1004684A, "dc0d30ad8910", "yaw_read multiplies u8 by 1/256 ([0x1089ad30])"),
    (0x10046850, "dc0d28ad8910", "yaw_read multiplies by 2*pi ([0x1089ad28])"),
    (0x10046856, "dc2560cf8510", "yaw_read subtracts pi ([0x1085cf60])"),
    (0x10046875, "dc0560cf8510", "yaw_write adds pi ([0x1085cf60])"),
    (0x1004687F, "dc3528ad8910", "yaw_write divides by 2*pi ([0x1089ad28])"),
    (0x10046892, "dc0d20ad8910", "yaw_write multiplies by 256.0 ([0x1089ad20]) and truncates to u8"),
    # --- 4. C2S 04/03 (29B) ctors and producers (StartMove flat + StopMove) ---
    (0x10029530, "c60004", "fam04 packet header helper writes wire[0] = 0x04"),
    (0x10029533, "884801", "fam04 packet header helper writes wire[1] = cl"),
    (0x1029FC77, "b103", "C2S 04/03 packet ctor sets cmd = 0x03"),
    (0x1029868A, "e8e1750000", "C2S 04/03 struct ctor thunk calls 0x1029fc70 and zero-inits 6x fixed24 + yaw"),
    (0x102983E7, "8db562feffff", "StartMove 04/03 writes start.x at buf+0x02 (ebp-0x19e, base ebp-0x1a0)"),
    (0x1029841D, "8db56bfeffff", "StartMove 04/03 writes target.x at buf+0x0b (ebp-0x195)"),
    (0x10298453, "8d8d74feffff", "StartMove 04/03 writes yaw u8 at buf+0x14 (ebp-0x18c)"),
    (0x10298461, "898d75feffff", "StartMove 04/03 writes timestamp_lo at buf+0x15 (ebp-0x18b)"),
    (0x1029846A, "899579feffff", "StartMove 04/03 writes timestamp_hi at buf+0x19 (ebp-0x187)"),
    (0x10298470, "b91d000000", "StartMove 04/03 sends exact length 0x1d (29 bytes)"),
    (0x1029901E, "e85df6ffff", "StopMove constructs C2S 04/03 via 0x10298680 at ebp-0x80"),
    (0x10299087, "8d4d94", "StopMove 04/03 writes yaw u8 at buf+0x14 (ebp-0x6c)"),
    (0x10299092, "894595", "StopMove 04/03 writes timestamp_lo at buf+0x15 (ebp-0x6b)"),
    (0x10299098, "894d99", "StopMove 04/03 writes timestamp_hi at buf+0x19 (ebp-0x67)"),
    (0x1029909B, "b91d000000", "StopMove 04/03 sends exact length 0x1d (29 bytes)"),
    # --- 5. C2S 04/2c (32B) ctor and producers (StartMove vertical + Jump) ---
    (0x1029FD57, "b12c", "C2S 04/2c packet ctor sets cmd = 0x2c"),
    (0x1029861A, "e831770000", "C2S 04/2c struct ctor thunk calls 0x1029fd50 and zero-inits 7x fixed24 + yaw"),
    (0x1029820E, "8db58efeffff", "StartMove 04/2c writes start.x at buf+0x02 (ebp-0x172, base ebp-0x174)"),
    (0x10298244, "8db597feffff", "StartMove 04/2c writes vertical_velocity at buf+0x0b (ebp-0x169)"),
    (0x10298256, "8db59afeffff", "StartMove 04/2c writes target.x at buf+0x0e (ebp-0x166)"),
    (0x1029828C, "8d8da3feffff", "StartMove 04/2c writes yaw u8 at buf+0x17 (ebp-0x15d)"),
    (0x1029829A, "8995a4feffff", "StartMove 04/2c writes timestamp_lo at buf+0x18 (ebp-0x15c)"),
    (0x102982A3, "8985a8feffff", "StartMove 04/2c writes timestamp_hi at buf+0x1c (ebp-0x158)"),
    (0x102982A9, "b920000000", "StartMove 04/2c sends exact length 0x20 (32 bytes)"),
    (0x10299BAE, "e85deaffff", "Jump constructs C2S 04/2c via 0x10298610 at ebp-0x118"),
    (0x10299C29, "8db5f3feffff", "Jump 04/2c writes sqrt(2*g*h) vertical_velocity at buf+0x0b (ebp-0x10d)"),
    (0x10299C3B, "8d8dfffeffff", "Jump 04/2c writes yaw u8 at buf+0x17 (ebp-0x101)"),
    (0x10299C49, "899500ffffff", "Jump 04/2c writes timestamp_lo at buf+0x18 (ebp-0x100)"),
    (0x10299C52, "898504ffffff", "Jump 04/2c writes timestamp_hi at buf+0x1c (ebp-0xfc)"),
    (0x10299C58, "b920000000", "Jump 04/2c sends exact length 0x20 (32 bytes)"),
    # --- 6. S2C 04/04 (33B) consumers: ActionManager (0x10048dc1) + SODM (0x101e4e55) ---
    (0x10048DB3, "0fb688109e0410", "ActionManager fam04 switch byte table at 0x10049e10 (cmd - 4)"),
    (0x10048DC1, "33f6", "ActionManager S2C 04/04 handler entry"),
    (0x10048DE5, "8b5702", "ActionManager 04/04 reads u32 char_id at wire+0x02"),
    (0x10048DFB, "8b82a4010000", "ActionManager 04/04 checks actor->vtable+0x1a4 (IsMainPlayer)"),
    (0x10048E28, "8b4f1d", "ActionManager 04/04 MainPlayer branch reads timestamp_hi at wire+0x1d"),
    (0x10048E2B, "8b5719", "ActionManager 04/04 MainPlayer branch reads timestamp_lo at wire+0x19"),
    (0x10048E31, "e80a4c0000", "ActionManager 04/04 MainPlayer branch calls 0x1004da40 with u64 timestamp"),
    (0x10048E39, "8b9024050000", "ActionManager 04/04 MainPlayer branch invokes actor->vtable+0x524"),
    (0x10048F1F, "e89c420000", "ActionManager 04/04 MainPlayer time-drift branch calls 0x1004d1c0 (sends 02/09)"),
    (0x10048F46, "8d4f06", "ActionManager 04/04 remote path reads start.x fixed24 at wire+0x06"),
    (0x10048F67, "8d4f0f", "ActionManager 04/04 remote path reads target.x fixed24 at wire+0x0f"),
    (0x10048F7D, "8d4f15", "ActionManager 04/04 remote path reads target.z fixed24 at wire+0x15"),
    (0x10048FB3, "8b4f19", "ActionManager 04/04 remote path reads timestamp_lo at wire+0x19"),
    (0x10048FB9, "8b571d", "ActionManager 04/04 remote path reads timestamp_hi at wire+0x1d"),
    (0x10048FBC, "8d4718", "ActionManager 04/04 remote path reads yaw u8 at wire+0x18"),
    (0x1004901F, "e82ce0ffff", "ActionManager 04/04 remote path enqueues action via 0x10047050"),
    (0x101E4E47, "0fb682cc581e10", "SODM::+0x40 switch byte table at 0x101e58cc (cmd - 4)"),
    (0x101E4E5E, "8b4202", "SODM 04/04 reads u32 char_id at wire+0x02"),
    (0x101E4E6B, "83c10f", "SODM 04/04 reads target.x fixed24 at wire+0x0f"),
    (0x101E4E79, "83c115", "SODM 04/04 reads target.z fixed24 at wire+0x15"),
    (0x101E4EAD, "686b140000", "SODM 04/04 raycasts target Y via event 0x146b"),
    (0x101E4EFE, "83c018", "SODM 04/04 reads yaw u8 at wire+0x18"),
    # --- 7. S2C 04/2d (36B) consumers: ActionManager (0x100494be) + SODM (0x101e53f0) ---
    (0x100494BE, "33f6", "ActionManager S2C 04/2d jump-move handler entry"),
    (0x100494E2, "8b5702", "ActionManager 04/2d reads u32 char_id at wire+0x02"),
    (0x10049519, "8d4f0f", "ActionManager 04/2d reads vertical_velocity fixed24 at wire+0x0f"),
    (0x10049524, "8d4f06", "ActionManager 04/2d reads start.x fixed24 at wire+0x06"),
    (0x10049545, "8d4f12", "ActionManager 04/2d reads target.x fixed24 at wire+0x12"),
    (0x1004955B, "8d4f18", "ActionManager 04/2d reads target.z fixed24 at wire+0x18"),
    (0x10049566, "8b4f1c", "ActionManager 04/2d reads timestamp_lo at wire+0x1c"),
    (0x1004956C, "8b5720", "ActionManager 04/2d reads timestamp_hi at wire+0x20"),
    (0x1004956F, "8d471b", "ActionManager 04/2d reads yaw u8 at wire+0x1b"),
    (0x100495BA, "0f844efaffff", "ActionManager 04/2d remote branch jumps to 0x1004900e enqueue"),
    (0x100495C6, "e91dfbffff", "ActionManager 04/2d MainPlayer branch jumps to 0x100490e8 (0x1004da40 + vtable+0x524)"),
    (0x101E53FF, "8b4202", "SODM 04/2d reads u32 char_id at wire+0x02"),
    (0x101E540F, "83c112", "SODM 04/2d reads target.x fixed24 at wire+0x12"),
    (0x101E5420, "83c115", "SODM 04/2d reads target.y fixed24 at wire+0x15"),
    (0x101E5431, "83c118", "SODM 04/2d reads target.z fixed24 at wire+0x18"),
    (0x101E546D, "83c01b", "SODM 04/2d reads yaw u8 at wire+0x1b"),
    # --- 8. MainPlayer self-ack timestamp reconciliation & Tick active-action timeout ---
    (0x1004DB4B, "81c1c8000000", "ActionManager 0x1004da40 compares active_action.ts + 200ms (0xc8) <= wire_ts"),
    (0x1004DCFB, "8b442410", "ActionManager 0x1004da40 calls SetPosition (vtable+0x18) then removes completed action via 0x1004d550"),
    (0x1004C34D, "81c1f4010000", "ActionManager::Tick 0x1004c200 expires active_action when action.ts + 500ms (0x1f4) < now_ms"),
    (0x10046514, "d9412c", "MoveAction::vtable+0x08 (0x10046510) returns [action+0x2c..+0x34] (target_pos, NOT start_pos)"),
    (0x100465E4, "d94134", "JumpAction::vtable+0x08 (0x100465e0) returns [action+0x34..+0x3c] (target_pos, NOT start_pos)"),
)

FLOAT_CONSTANTS: tuple[tuple[int, str, float, str], ...] = (
    (0x1089AD30, "f64", 1.0 / 256.0, "fixed24_read & yaw_read 1/256 scale"),
    (0x1089AD20, "f64", 256.0, "fixed24_write positive & yaw_write +256 scale"),
    (0x1089AD38, "f64", -256.0, "fixed24_write non-positive -256 scale"),
    (0x1089AD28, "f64", 6.2831854820251465, "yaw 2*pi constant"),
    (0x1085CF60, "f64", 3.1415927410125732, "yaw pi constant"),
    (0x1089ADB0, "f32", 30.0, "ActionManager 04/04 default frame_ms when fps <= 0"),
    (0x1089AE8C, "f32", 15.0, "ActionManager 0x1004d1c0 02/09 time-sync cooldown seconds"),
)

VTABLE_CHECKS: tuple[tuple[str, int, dict[int, int]], ...] = (
    ("GamePro_PrepareRoom", 0x10861994, {0x1C: 0x100B07D0}),
    ("SceneObjectDataManager", 0x1087E664, {0x40: 0x101E4DE0, 0x18C: 0x101E9460, 0x190: 0x101E95A0}),
    ("Character", 0x1087E91C, {0x1A4: 0x1021B2B0, 0x2BC: 0x10228B60, 0x524: 0x1022AC40}),
    ("MainPlayer", 0x1088DF8C, {0x1A4: 0x1021B2B0, 0x2BC: 0x10228B60, 0x524: 0x1029FB20}),
)

SWITCH_CHECKS: tuple[tuple[str, int, int, int, int, int], ...] = (
    # (name, cmd, base_sub, byte_table, dword_table, expected_target)
    ("GameProcedure::fam04 04/04", 0x04, 1, 0x100827A8, 0x10082748, 0x100822A6),
    ("GameProcedure::fam04 04/2d", 0x2D, 1, 0x100827A8, 0x10082748, 0x100822A6),
    ("ActionManager::fam04 04/04", 0x04, 4, 0x10049E10, 0x10049DD8, 0x10048DC1),
    ("ActionManager::fam04 04/2d", 0x2D, 4, 0x10049E10, 0x10049DD8, 0x100494BE),
    ("SODM::+0x40 04/04", 0x04, 4, 0x101E58CC, 0x101E5890, 0x101E4E55),
    ("SODM::+0x40 04/2d", 0x2D, 4, 0x101E58CC, 0x101E5890, 0x101E53F0),
)


def verify_dll(dll_path: Path) -> dict[str, Any]:
    image = PeImage(dll_path)
    digest = hashlib.sha256(image.data).hexdigest()

    anchor_items = []
    anchor_failures = 0
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        nbytes = len(expected_hex) // 2
        actual_hex = image.read(va, nbytes).hex()
        insns = disassemble(image, va, max(nbytes, 1))
        dis_text = describe(insns[0]) if insns else "<decode_failed>"
        ok = actual_hex == expected_hex
        if not ok:
            anchor_failures += 1
        anchor_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_hex,
                "actual": actual_hex,
                "insn": dis_text,
                "ok": ok,
                "claim": claim,
            }
        )

    constant_items = []
    constant_failures = 0
    for va, kind, expected_val, meaning in FLOAT_CONSTANTS:
        raw = image.read(va, 8 if kind == "f64" else 4)
        actual_val = struct.unpack("<d" if kind == "f64" else "<f", raw)[0]
        ok = abs(actual_val - expected_val) < 1e-12
        if not ok:
            constant_failures += 1
        constant_items.append(
            {
                "va": f"0x{va:08x}",
                "type": kind,
                "actual": actual_val,
                "expected": expected_val,
                "ok": ok,
                "meaning": meaning,
            }
        )

    vtable_items = []
    vtable_failures = 0
    for cls_name, vt_va, slots in VTABLE_CHECKS:
        slot_out = {}
        for off, exp_fn in sorted(slots.items()):
            act_fn = image.dword(vt_va + off)
            ok = act_fn == exp_fn
            if not ok:
                vtable_failures += 1
            slot_out[f"+0x{off:x}"] = {
                "actual": f"0x{act_fn:08x}",
                "expected": f"0x{exp_fn:08x}",
                "ok": ok,
            }
        vtable_items.append({"class": cls_name, "vtable": f"0x{vt_va:08x}", "slots": slot_out})

    switch_items = []
    switch_failures = 0
    for label, cmd, base_sub, btab, dtab, exp_tgt in SWITCH_CHECKS:
        grp = image.read(btab + (cmd - base_sub), 1)[0]
        tgt = image.dword(dtab + grp * 4)
        ok = tgt == exp_tgt
        if not ok:
            switch_failures += 1
        switch_items.append(
            {
                "name": label,
                "command": f"0x{cmd:02x}",
                "group": grp,
                "actual_target": f"0x{tgt:08x}",
                "expected_target": f"0x{exp_tgt:08x}",
                "ok": ok,
            }
        )

    # Verify fixed24 negative & boundary semantics in pure Python against the proven instructions.
    fixed24_proof_vectors = [
        ("positive_integer", 7.0, "070000", 7.0),
        ("positive_fractional", 19.7578125, "1300c2", 19.7578125),
        ("negative_fractional", -6.796875, "faffcc", -6.796875),
        ("negative_small_below_minus_one", -1.5, "ffff80", -1.5),
        ("negative_sub_unit", -0.5, "000080", -0.5),
        ("zero", 0.0, "000000", 0.0),
        # Client quirk: +0.5 encodes to (0, 0x80) which reader 0x10046740 (test ax,ax; jle) decodes as -0.5.
        ("positive_sub_unit_client_quirk", 0.5, "000080", -0.5),
    ]
    fixed24_checks = []
    fixed24_failures = 0
    for name, val, exp_hex, exp_decoded in fixed24_proof_vectors:
        enc = encode_fixed24_client(val)
        dec = decode_fixed24(enc)
        ok = enc.hex() == exp_hex and dec == exp_decoded
        if not ok:
            fixed24_failures += 1
        fixed24_checks.append(
            {
                "case": name,
                "input": val,
                "encoded_hex": enc.hex(),
                "expected_hex": exp_hex,
                "decoded_by_0x10046740": dec,
                "expected_decoded": exp_decoded,
                "ok": ok,
            }
        )

    return {
        "path": str(dll_path.relative_to(ROOT)) if dll_path.is_relative_to(ROOT) else str(dll_path),
        "sha256": digest,
        "sha256_matches_expected": digest == EXPECTED_DLL_SHA256,
        "image_base": f"0x{image.image_base:08x}",
        "image_base_matches_expected": image.image_base == EXPECTED_IMAGE_BASE,
        "instruction_anchors": {
            "total": len(anchor_items),
            "failed": anchor_failures,
            "items": anchor_items,
        },
        "constants": {
            "total": len(constant_items),
            "failed": constant_failures,
            "items": constant_items,
        },
        "vtables": {
            "failed": vtable_failures,
            "classes": vtable_items,
        },
        "switches": {
            "total": len(switch_items),
            "failed": switch_failures,
            "items": switch_items,
        },
        "fixed24_semantics_proof": {
            "reader_va": "0x10046740",
            "writer_va": "0x10046790",
            "rule": (
                "Sign-magnitude fractional split (NOT two's complement i16 + u8/256): "
                "i16 = trunc_toward_zero(x); frac = trunc(|x - i16| * 256) using +256.0 (0x1089ad20) "
                "for x > 0 and -256.0 (0x1089ad38) for x <= 0. Reader 0x10046740 tests signed16 ax "
                "with jle 0x1004676c: i16 > 0 => i16 + frac/256, i16 <= 0 => i16 - frac/256. "
                "Note: 0.0 < x < 1.0 encodes as i16=0, frac>0 and reads back negative in client DLL, "
                "reinforcing why server S2C responses must copy raw C2S body bytes verbatim."
            ),
            "failed": fixed24_failures,
            "vectors": fixed24_checks,
        },
    }


def sample_gateway_log(log_path: Path) -> dict[str, Any]:
    """Select exactly 3 representative 29B C2S 04/03 samples from the floor_spawn log."""
    if not log_path.is_file():
        return {"present": False, "path": str(log_path), "samples": []}

    rx_0403: list[dict[str, Any]] = []
    rx_042c_count = 0
    unclosed_0403_count = 0

    for line_no, raw_line in enumerate(log_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw_line.strip()
        if line.startswith("[UNCLOSED C2S]") and "fam=0x04 cmd=0x03" in line:
            unclosed_0403_count += 1
            continue
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("event") == "rx_frame" and rec.get("family") == 4:
            if rec.get("command") == 3 and isinstance(rec.get("payload_hex"), str):
                rx_0403.append(
                    {
                        "line": line_no,
                        "conn_id": rec.get("conn_id"),
                        "length": rec.get("length"),
                        "hex": rec["payload_hex"].lower(),
                    }
                )
            elif rec.get("command") == 44:
                rx_042c_count += 1

    first_move = next((r for r in rx_0403 if len(r["hex"]) == 58 and r["hex"][4:22] != r["hex"][22:40]), None)
    prompt_ref = next((r for r in rx_0403 if r["hex"] == PROMPT_REFERENCE_0403_HEX), None)
    first_stop = next((r for r in rx_0403 if len(r["hex"]) == 58 and r["hex"][4:22] == r["hex"][22:40]), None)

    chosen: list[tuple[str, dict[str, Any]]] = []
    for role, item in (
        ("first_move_from_spawn", first_move),
        ("prompt_reference_move", prompt_ref),
        ("first_stop_target_eq_start", first_stop),
    ):
        if item is not None:
            chosen.append((role, item))

    samples = []
    all_samples_ok = len(chosen) == 3
    for role, item in chosen:
        raw = bytes.fromhex(item["hex"])
        req = decode_movement_request(raw)
        # Verify S2C 04/04 insertion using a sample char_id=1 only for codec self-check.
        s2c = encode_movement_response(req, char_id=1)
        resp = decode_movement_response(s2c)
        ok = (
            len(s2c) == 33
            and s2c[:2] == b"\x04\x04"
            and s2c[2:6] == b"\x01\x00\x00\x00"
            and s2c[6:] == raw[2:]
            and resp.start_position == req.start_position
            and resp.target_position == req.target_position
            and resp.yaw == req.yaw
            and resp.timestamp_ms == req.timestamp_ms
        )
        if not ok:
            all_samples_ok = False
        samples.append(
            {
                "role": role,
                "line": item["line"],
                "conn_id": item["conn_id"],
                "c2s_hex": item["hex"],
                "decoded_request": req.to_dict(),
                "sample_s2c_0404_char_id_1_hex": s2c.hex(),
                "codec_roundtrip_ok": ok,
            }
        )

    stop_count = sum(1 for r in rx_0403 if len(r["hex"]) == 58 and r["hex"][4:22] == r["hex"][22:40])
    return {
        "present": True,
        "path": str(log_path.relative_to(ROOT)) if log_path.is_relative_to(ROOT) else str(log_path),
        "total_rx_0403_frames": len(rx_0403),
        "total_rx_0403_stop_frames": stop_count,
        "total_unclosed_0403_lines": unclosed_0403_count,
        "total_rx_042c_frames": rx_042c_count,
        "selected_sample_count": len(samples),
        "all_samples_ok": all_samples_ok,
        "samples": samples,
    }


def build_report(dll_path: Path, log_path: Path) -> dict[str, Any]:
    dll_info = verify_dll(dll_path)
    log_info = sample_gateway_log(log_path)

    all_ok = (
        dll_info["sha256_matches_expected"]
        and dll_info["image_base_matches_expected"]
        and dll_info["instruction_anchors"]["failed"] == 0
        and dll_info["constants"]["failed"] == 0
        and dll_info["vtables"]["failed"] == 0
        and dll_info["switches"]["failed"] == 0
        and dll_info["fixed24_semantics_proof"]["failed"] == 0
        and (not log_info.get("present") or log_info.get("all_samples_ok", False))
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_movement_protocol.py",
        "scope": "static read-only verification of MyHero movement protocol (04/03->04/04 and 04/2c->04/2d)",
        "all_checks_passed": all_ok,
        "protocol_summary": {
            "dispatch_chain": (
                "GamePro_PrepareRoom::fam04 (0x100b07d0) intercepts only cmd 0x24 and forwards "
                "all other family 0x04 frames to GameProcedure::fam04 (0x10082140). Both 04/04 "
                "and 04/2d route through group 0x02 (0x100822a6) to ActionManager::0x10048230 "
                "(0x10048dc1 / 0x100494be) and then SODM::+0x40 (0x101e4de0 -> 0x101e4e55 / 0x101e53f0)."
            ),
            "closed_loop_pairs": {
                "flat_move_and_stop": {
                    "c2s": {"opcode": f"0x04/0x{CMD_C2S_MOVE:02x}", "exact_length": 29},
                    "s2c": {"opcode": f"0x04/0x{CMD_S2C_MOVE:02x}", "exact_length": 33},
                    "transform": "04 04 + u32_le(authoritative_char_id) + c2s_payload[2:29]",
                    "closed_loop_proven": True,
                },
                "jump_move": {
                    "c2s": {"opcode": f"0x04/0x{CMD_C2S_JUMP_MOVE:02x}", "exact_length": 32},
                    "s2c": {"opcode": f"0x04/0x{CMD_S2C_JUMP_MOVE:02x}", "exact_length": 36},
                    "transform": "04 2d + u32_le(authoritative_char_id) + c2s_payload[2:32]",
                    "closed_loop_proven": True,
                },
            },
            "main_player_self_response_path": {
                "04_04": (
                    "ActionManager 0x10048dc1 looks up char_id at wire+0x02, checks IsMainPlayer "
                    "(vtable+0x1a4 = 0x1021b2b0). For MainPlayer it does NOT enqueue a remote move action; "
                    "instead it stores current time to [ActionManager+0xe4], calls 0x1004da40 with u64 "
                    "timestamp wire+0x19..0x20 (checking active_action.ts + 200ms <= wire_ts at 0x1004db4b, "
                    "finishing expired active actions at target_pos via MoveAction::vtable+0x08 and draining "
                    "the pending queue at [ActionManager+0x80]), calls MainPlayer::vtable+0x524 (0x1029fb20 -> "
                    "Character::0x1022ac40), and if v524 returns true checks whether (now_ms - wire_ts) > "
                    "2*ping + frame_ms (default 30ms), triggering 0x1004d1c0 (sends 2B C2S 02/09 time-sync with "
                    "15s cooldown). Afterward SODM 0x101e4e55 updates cached target XZ (raycasting Y via 0x146b) "
                    "and yaw via vtable+0x18c/+0x190."
                ),
                "04_2d": (
                    "ActionManager 0x100494be parses start/v_y/target/yaw/ts into a 0x58 action, then checks "
                    "IsMainPlayer (vtable+0x1a4). For MainPlayer it jumps to 0x100490e8 (calls 0x1004da40 "
                    "with u64 timestamp wire+0x1c..0x23 and MainPlayer::vtable+0x524, skipping remote enqueue). "
                    "Afterward SODM 0x101e53f0 updates cached target XYZ (no raycast) and yaw via vtable+0x18c/+0x190."
                ),
                "rubberband_caveat": (
                    "ActionManager::Tick (0x1004c200) expires active actions after 500ms (0x1004c34d) by "
                    "snapping to action->vtable+0x08 = target_pos (0x10046510 / 0x100465e0) and zeroing velocity, "
                    "NOT snapping back to start_pos. Absence of S2C 04/04 leaves [ActionManager+0x80] undrained "
                    "and SODM cached position/yaw stale, which may interact with subsequent resyncs, while "
                    "repeated S2C 04/01 frames also hard-reset sod+0x54..0x5c to spawn coordinates. Do NOT assume "
                    "missing 04/04 is the sole cause of 'move then snap back' without live verification after "
                    "wiring S2C 04/04 and ensuring 04/01 is not re-sent mid-movement."
                ),
            },
            "open_uncertainties_and_caveats": [
                "Client handlers in ActionManager and SODM perform no wire length checks; server codec strictly enforces 29/32/33/36 bytes.",
                "Client fixed24 writer (0x100467a0) and reader (0x10046740) disagree on 0.0 < x < 1.0 because i16==0 takes the jle negative branch in 0x10046740; preserving raw C2S bytes avoids introducing any server-side distortion.",
                "MainPlayer self-response reconciliation through 0x1004da40 and Character::vtable+0x524 (events 0x2072/0x206f/0x207b) is statically traced; live visual/rubberband behavior under real-time self-echo still requires runtime confirmation after root wires the server.",
                "C2S 04/2c -> S2C 04/2d is statically closed-loop verified in EngineCore.dll, but myhero_gateway.floor_spawn.stderr.log contains 0 C2S 04/2c frames (Spacebar jump was not recorded in that log).",
                "Zeroing timestamp_ms in S2C 04/04 would cause (now_ms - wire_ts) to exceed 2*ping + frame_ms and trigger C2S 02/09 time-sync spam; the codec preserves all u64 timestamps verbatim.",
            ],
        },
        "dll_verification": dll_info,
        "runtime_log_samples": log_info,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.log)
    if args.write_report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote report: {args.report}")

    dll_v = report["dll_verification"]
    log_v = report["runtime_log_samples"]
    print(
        f"DLL SHA256 ok={dll_v['sha256_matches_expected']} | "
        f"anchors={dll_v['instruction_anchors']['total']} (fail={dll_v['instruction_anchors']['failed']}) | "
        f"consts={dll_v['constants']['total']} (fail={dll_v['constants']['failed']}) | "
        f"vtables_fail={dll_v['vtables']['failed']} | "
        f"switches_fail={dll_v['switches']['failed']} | "
        f"fixed24_fail={dll_v['fixed24_semantics_proof']['failed']} | "
        f"log_samples={log_v.get('selected_sample_count', 0)} (ok={log_v.get('all_samples_ok')}) | "
        f"all_ok={report['all_checks_passed']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
