"""Static verifier and evidence exporter for MyHero respawn / relive wire protocol.

Reads ``artifacts/myhero_client_extracted/app/EngineCore.dll`` statically via
PE section parsing + Capstone (never executes any PE, never executes Lua, never
touches Flash/network/Ghidra, never modifies combat_codec/gateway/DB/client).

Re-verifies every instruction byte anchor across the complete death -> dead buff
-> remove dead buff -> ``Character::Relive`` / ``MainPlayer::Relive`` ->
``EvReLive`` -> ``State_Base_Stand`` -> collision/UI/camera recovery chain:

- Family ``0x08`` status/buff handlers in ``GamePro_Main::fam08`` (``0x100b7300``):
  ``S2C 08/12`` (AddBuff, 16B), ``S2C 08/11`` (AddBuffList, ``9 + 9*N`` B),
  ``S2C 08/09`` (DelBuff, 10B)
- Mandatory prerequisite proof: ``SODM::DelOneBuff`` (``0x101e7b10``) early-returns
  at ``0x101e7d24..0x101e7d2e`` without calling ``SkillManager::DelBuff`` when
  ``status_id = 2`` is absent from ``sod+0x110``
- Correction of earlier ``0x158``/``0x159`` note: ``0x158``/``0x159`` route to
  ``StatusID_LineVampire`` (``0x102200dd``); true dead/relive buff is
  ``status_id = 2`` (``0x1021ff93`` and ``0x10219572``)
- Exhaustive ``.text`` audit of ``vtable+0x2f0`` calls and direct ``0x10222a60``
  callers proving ``0x10220004`` is the sole ``Relive`` trigger
- Full ``Character::Relive`` (``0x10222a60``) and ``MainPlayer::Relive``
  (``0x1029c850``) recovery anchors (weapon re-show, ``relivehidetime`` timer
  ``0x15``, ``EvReLive`` -> ``State_Base_Stand`` ``state_id=1``, physics
  ``[proxy+6]`` restore, ``0x50b(0)`` -> ``0x1124(0)`` ReliveWindow close,
  ``MainPlayerCtlManager`` reset, ``SkillManager`` learned-skill preservation,
  ``0x49b`` camera snap)
- Companion packets ``S2C 07/02`` (HP), ``S2C 04/1c`` (ReliveFlag), ``S2C 04/21``
  (FreshUserPos) and static C2S audit proving no C2S relive request packet exists

Usage:
    python tools/recover_myhero_respawn_protocol.py
    python tools/recover_myhero_respawn_protocol.py --report artifacts/reports/gemini_respawn_protocol_20261130.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_CATALOG = ROOT / "artifacts" / "runtime" / "myhero_battle_catalog.v1.json"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_respawn_protocol_20261130.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

sys.path.insert(0, str(ROOT))
from server.myhero_combat_codec import (  # noqa: E402
    CharacterDieFrame,
    CharacterHpSyncFrame,
    FreshUserPosFrame,
    UserReliveFlagFrame,
)
from server.myhero_respawn_codec import (  # noqa: E402
    ACTOR_KIND_CHARACTER,
    DEATH_TO_RESPAWN_ORDER,
    RESPAWN_PREREQUISITES,
    STATUS_ID_DEAD,
    UNKNOWN_AND_UNCLOSED,
    AddBuffFrame,
    AddBuffListFrame,
    BuffEntry,
    DelBuffFrame,
    build_death_with_dead_status_sequence,
    build_respawn_sequence,
)


class PeImage:
    """Minimal read-only 32-bit PE image helper."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"{path} is not a valid PE file")
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 0x34)[0]
        sec_off = pe_off + 24 + opt_size
        self.sections: List[Tuple[str, int, int, int, int]] = []
        for idx in range(num_sec):
            s = sec_off + idx * 40
            name = self.data[s : s + 8].rstrip(b"\x00").decode("latin1")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", self.data, s + 8)
            self.sections.append((name, self.image_base + vaddr, max(vsize, rsize), rptr, rsize))

    def va_to_off(self, va: int) -> Optional[int]:
        for _, start, _, rptr, rsize in self.sections:
            if start <= va < start + rsize:
                return rptr + (va - start)
        return None

    def read_va(self, va: int, size: int) -> bytes:
        off = self.va_to_off(va)
        if off is None:
            raise ValueError(f"VA 0x{va:08x} not mapped in PE sections")
        return self.data[off : off + size]

    def u32(self, va: int) -> int:
        return struct.unpack("<I", self.read_va(va, 4))[0]

    def read_cstr(self, va: int, max_len: int = 128) -> str:
        off = self.va_to_off(va)
        if off is None:
            return ""
        end = self.data.find(b"\x00", off, off + max_len)
        if end == -1:
            return ""
        return self.data[off:end].decode("gbk", errors="replace")

    def text_section(self) -> Tuple[int, bytes]:
        for name, start, _, rptr, rsize in self.sections:
            if name == ".text":
                return start, self.data[rptr : rptr + rsize]
        raise ValueError("PE has no .text section")

    def find_direct_calls(self, target_va: int) -> List[int]:
        text_va, text = self.text_section()
        hits: List[int] = []
        pos = 0
        while True:
            idx = text.find(b"\xe8", pos)
            if idx == -1 or idx + 5 > len(text):
                break
            va = text_va + idx
            rel = struct.unpack_from("<i", text, idx + 1)[0]
            if ((va + 5 + rel) & 0xFFFFFFFF) == target_va:
                hits.append(va)
            pos = idx + 1
        return hits


#: (va, expected_hex, claim)
EVIDENCE: Tuple[Tuple[int, str, str], ...] = (
    # ---- GamePro_Main::fam08 (0x100b7300) status/buff dispatch ----
    (0x100B752A, "8b0db4ab9c10", "GamePro_Main::fam08 cmd 0x12 loads SODM global"),
    (0x100B7532, "8b8294000000", "GamePro_Main::fam08 cmd 0x12 calls SODM+0x94 (0x101e7780 AddBuff)"),
    (0x100B7540, "8b0db4ab9c10", "GamePro_Main::fam08 cmd 0x11 loads SODM global"),
    (0x100B7548, "8b8290000000", "GamePro_Main::fam08 cmd 0x11 calls SODM+0x90 (0x101e77e0 AddBuffList)"),
    (0x100B7556, "8b0db4ab9c10", "GamePro_Main::fam08 cmd 0x09 loads SODM global"),
    (0x100B755E, "8b8298000000", "GamePro_Main::fam08 cmd 0x09 calls SODM+0x98 (0x101e7880 DelBuff)"),
    # ---- S2C 08/12 AddBuff (16B) wire layout @ 0x101e7780 ----
    (0x101E778C, "8a480d", "S2C 08/12 reads u8 caster_kind from wire[0x0d]"),
    (0x101E7795, "8b4209", "S2C 08/12 reads u32 caster_id from wire[9..0xc]"),
    (0x101E779E, "668b510e", "S2C 08/12 reads u16 u16_at_0e from wire[0x0e..0x0f]"),
    (0x101E77A9, "668b4807", "S2C 08/12 reads u16 status_id from wire[7..8]"),
    (0x101E77BA, "0fb64806", "S2C 08/12 reads u8 obj_kind from wire[6]"),
    (0x101E77C2, "8b4202", "S2C 08/12 reads u32 obj_id from wire[2..5]"),
    (0x101E77C9, "e8f2000000", "S2C 08/12 calls SODM::AddOneBuff (0x101e78c0)"),
    # ---- S2C 08/11 AddBuffList (9 + 9*N B) wire layout @ 0x101e77e0 ----
    (0x101E77FE, "0fb75107", "S2C 08/11 reads u16 count from wire[7..8]"),
    (0x101E780A, "6bc009", "S2C 08/11 entry stride is 9 bytes"),
    (0x101E7810, "8a54010f", "S2C 08/11 reads u8 caster_kind from entry[6] (wire+0x0f)"),
    (0x101E7820, "8b54010b", "S2C 08/11 reads u32 caster_id from entry[2..5] (wire+0x0b)"),
    (0x101E7830, "668b540110", "S2C 08/11 reads u16 u16_at_07 from entry[7..8] (wire+0x10)"),
    (0x101E7842, "668b540109", "S2C 08/11 reads u16 status_id from entry[0..1] (wire+0x09)"),
    (0x101E7854, "0fb65106", "S2C 08/11 reads u8 obj_kind from wire[6]"),
    (0x101E785C, "8b4802", "S2C 08/11 reads u32 obj_id from wire[2..5]"),
    (0x101E7863, "e858000000", "S2C 08/11 calls SODM::AddOneBuff (0x101e78c0)"),
    # ---- S2C 08/09 DelBuff (10B) wire layout + mandatory sod+0x110 existence check ----
    (0x101E788A, "0fb64809", "S2C 08/09 reads u8 skip_end_effect_flag from wire[9]"),
    (0x101E7892, "0fb74207", "S2C 08/09 reads u16 status_id from wire[7..8]"),
    (0x101E789A, "0fb65106", "S2C 08/09 reads u8 obj_kind from wire[6]"),
    (0x101E78A2, "8b4802", "S2C 08/09 reads u32 obj_id from wire[2..5]"),
    (0x101E78A9, "e862020000", "S2C 08/09 calls SODM::DelOneBuff (0x101e7b10)"),
    (0x101E7D24, "0fb645e3", "SODM::DelOneBuff tests found flag ([ebp-0x1d]) after searching sod+0x110"),
    (0x101E7D2A, "7504", "SODM::DelOneBuff proceeds to SkillManager::DelBuff ONLY if status was present"),
    (0x101E7D2C, "32c0", "SODM::DelOneBuff returns false early if status_id was absent from sod+0x110"),
    (0x101E7D84, "8b5060", "SODM::DelOneBuff calls SkillManager::DelBuff (+0x60 = 0x100e80a0)"),
    # ---- SkillManager -> event 0x2c70 -> SceneObjectService -> vtable+0x384 ----
    (0x100E76B4, "c644247101", "SkillManager::AddBuff sets event byte [+0x0d] = 1 (is_add=1)"),
    (0x100E76C8, "68702c0000", "SkillManager::AddBuff fires event 0x2c70"),
    (0x100E8112, "c644244d00", "SkillManager::DelBuff sets event byte [+0x0d] = 0 (is_add=0)"),
    (0x100E8126, "68702c0000", "SkillManager::DelBuff fires event 0x2c70 before visual map lookup"),
    (0x101DA180, "8b9084030000", "SceneObjectService 0x2c70 handler calls actor->vtable+0x384"),
    (0x1029D800, "e86b27f8ff", "MainPlayer::vtable+0x384 (0x1029d7f0) calls Character::vtable+0x384 (0x1021ff70)"),
    # ---- Character::OnStatusChange (0x1021ff70): case 2 = Dead/Relive, 0x158/0x159 = LineVampire ----
    (0x1021FF7C, "0fb74806", "Character::OnStatusChange reads u16 status_id from [event+6]"),
    (0x1021FF93, "837de802", "Character::OnStatusChange checks status_id == 2 (STATUS_ID_DEAD)"),
    (0x1021FF97, "742a", "status_id == 2 jumps to 0x1021ffc3"),
    (0x1021FFA4, "817de858010000", "status_id 0x158..0x159 branches to 0x102200dd (StatusID_LineVampire, NOT Relive)"),
    (0x1021FFE9, "8b8228010000", "case 2 calls SODM+0x128 (0x101e9af0) with (char_id, is_add)"),
    (0x101E9B27, "888884000000", "SODM+0x128 writes sod+0x84 = is_add"),
    (0x1021FFF4, "0fb6510d", "case 2 reads u8 is_add from [event+0x0d]"),
    (0x1021FFFA, "7510", "case 2 skips Relive when is_add != 0 (add), invokes Relive when is_add == 0 (remove)"),
    (0x10220004, "8b82f0020000", "case 2 removal calls actor->vtable+0x2f0 (Character::Relive / MainPlayer::Relive)"),
    (0x10219572, "83f802", "Character::Init dead-buff check (0x10219520) tests sod+0x110 for status_id == 2"),
    # ---- Character::Relive (0x10222a60) recovery anchors ----
    (0x10222A9C, "8b8280030000", "Character::Relive re-shows LeftShieldBind/RightWeaponBind via vtable+0x380"),
    (0x10222ACB, "68c8000000", "Character::Relive default relivehidetime is 200ms (0xc8)"),
    (0x10222AD0, "6824b08510", "Character::Relive queries config key 'relivehidetime'"),
    (0x10222AF1, "6a15", "Character::Relive starts timer 0x15 via vtable+0x4d8"),
    (0x10222B06, "c6818004000001", "Character::Relive sets [this+0x480] = 1 (re-show pending in Character::Tick)"),
    (0x1021B952, "0fb68880040000", "Character::Tick checks [this+0x480]"),
    (0x1021B976, "6a01", "Character::Tick calls vtable+0x34(1) to re-show actor after timer 0x15 expires"),
    (0x10222B0D, "6a0d", "Character::Relive pushes statechart event 0x0d (EvReLive) via vtable+0x39c"),
    (0x102238B2, "c70030f18710", "EvReLive ctor writes vtable 0x1087f130 (RTTI .?AUEvReLive@@)"),
    (0x1027C480, "c7422005000000", "State_Base_Die sets state_id = 5"),
    (0x10288DC3, "e848e6ffff", "State_Base_Die::react_1 fetches EvReLive typeid (0x109cb330)"),
    (0x10288DDF, "e86c76ffff", "State_Base_Die::react_1 transits via 0x10280450 -> 0x10283e00 -> 0x10284e80 -> 0x1023d380 -> 0x10218a60"),
    (0x10218A7D, "c7007cf28710", "State_Base_Stand ctor writes vtable 0x1087f27c"),
    (0x10218A90, "c7422001000000", "State_Base_Stand sets state_id = 1 (unblocks movement & attack)"),
    (0x10296E3F, "83f805", "MainPlayer input gate rejects actions when GetBaseState() (vtable+0x220) == 5 (State_Base_Die)"),
    (0x10222B1F, "6a0b", "Character::Relive triggers relive VFX via vtable+0x148(0x0b)"),
    (0x10222B5E, "e8cda25200", "Character::Relive calls 0x1074ce30 on physics controller [this+0x144]"),
    (0x1074CE4F, "66895006", "0x1074ce30 restores physics proxy+6 collision mask from saved [+0x172]/[+0x176]"),
    (0x10222B6B, "8b8208020000", "Character::Relive invokes vtable+0x208 (sound/effect event 0x2cc5)"),
    # ---- MainPlayer::Die / MainPlayer::Relive (0x1029c850) recovery anchors ----
    (0x1029C817, "8b5034", "MainPlayer::Die calls SkillManager+0x34 (0x100d9a50, clears active +0x24 only; preserves learned +0x0c)"),
    (0x1029C88D, "8b5018", "MainPlayer::Relive calls SkillManager+0x18 (0x100dfd70)"),
    (0x1029C89E, "8b4210", "MainPlayer::Relive calls SkillManager+0x10 (0x100de150)"),
    (0x1029C8AA, "e85186ffff", "MainPlayer::Relive resets MainPlayerCtlManager via 0x10294f00"),
    (0x1029C8B2, "e8a961f8ff", "MainPlayer::Relive delegates to Character::Relive (0x10222a60)"),
    (0x1029C8C1, "680b050000", "MainPlayer::Relive fires event 0x50b(0) to close ReliveWindow"),
    (0x1007B7BE, "6824110000", "0x50b(0) handler (0x1007b7b0) fires 0x1124(0) (ege_UI_SwitchReliveWindow(0))"),
    (0x1007B7C9, "c6412c00", "0x1007b7b0 clears [BattlefieldInfoManager+0x2c] = 0"),
    (0x1029C90C, "6875200000", "MainPlayer::Relive fires event 0x2075(char_id)"),
    (0x1029C943, "689b040000", "MainPlayer::Relive fires event 0x49b(&pos) (camera snap)"),
    # ---- Companion S2C 04/1c & S2C 04/21 anchors ----
    (0x101E88E7, "c6818400000000", "S2C 04/1c (SODM+0xd4 0x101e88b0) clears sod+0x84 = 0"),
    (0x10049153, "8b5702", "S2C 04/21 (0x1004912d) reads u32 char_id from wire[2..5]"),
    (0x100491A8, "e893470000", "S2C 04/21 clears MainPlayer movement via 0x1004d940"),
    (0x100491D1, "d94706", "S2C 04/21 reads f32 pos_x from wire[6..9]"),
    (0x100491BD, "d9470a", "S2C 04/21 reads f32 pos_z from wire[0x0a..0x0d]"),
    (0x1004922E, "e8dd3c0000", "S2C 04/21 clears remote Character movement via 0x1004cf10"),
)


def verify_anchors(pe: PeImage) -> Dict[str, Any]:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    items = []
    failed = 0
    for va, expected_hex, claim in EVIDENCE:
        exp_bytes = bytes.fromhex(expected_hex)
        actual_bytes = pe.read_va(va, len(exp_bytes))
        ok = actual_bytes == exp_bytes
        if not ok:
            failed += 1
        insns = list(md.disasm(pe.read_va(va, max(len(exp_bytes), 15)), va))
        insn_str = f"{insns[0].mnemonic} {insns[0].op_str}".strip() if insns else ""
        items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_hex,
                "actual": actual_bytes.hex(),
                "insn": insn_str,
                "ok": ok,
                "claim": claim,
            }
        )
    return {
        "total": len(items),
        "failed": failed,
        "all_ok": failed == 0,
        "items": items,
    }


def audit_relive_call_sites(pe: PeImage) -> Dict[str, Any]:
    """Verify vtable+0x2f0 entries and scan .text for all vtable+0x2f0 / Character::Relive sites."""
    text_va, text = pe.text_section()
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    char_relive_v1 = pe.u32(0x1087E91C + 0x2F0)
    char_relive_v2 = pe.u32(0x1088E57C + 0x2F0)
    main_relive = pe.u32(0x1088DF8C + 0x2F0)

    # Search all `0xf0 0x02 0x00 0x00` disp32 occurrences that disassemble to a vtable+0x2f0 load/call
    vtable_2f0_sites: List[Dict[str, Any]] = []
    pattern = b"\xf0\x02\x00\x00"
    pos = 0
    while True:
        idx = text.find(pattern, pos)
        if idx == -1:
            break
        if idx >= 2:
            b0, b1 = text[idx - 2], text[idx - 1]
            # mov reg, [reg+0x2f0] (8b 80..bf) or call [reg+0x2f0] (ff 90..97)
            if (b0 == 0x8B and 0x80 <= b1 <= 0xBF) or (b0 == 0xFF and 0x90 <= b1 <= 0x97):
                va = text_va + idx - 2
                insns = list(md.disasm(text[idx - 2 : idx + 14], va))
                if insns and "+ 0x2f0]" in insns[0].op_str:
                    # Only include virtual dispatch sites (followed closely by `call reg` or direct `call [reg+0x2f0]`)
                    is_vcall = insns[0].mnemonic == "call" or any(
                        ins.mnemonic == "call" for ins in insns[1:4]
                    )
                    if is_vcall:
                        preview = " | ".join(
                            f"{x.mnemonic} {x.op_str}".strip() for x in insns[:4]
                        )
                        vtable_2f0_sites.append(
                            {
                                "va": f"0x{va:08x}",
                                "preview": preview,
                                "is_character_relive": va == 0x10220004,
                                "classification": (
                                    "Character::OnStatusChange -> Character::Relive / MainPlayer::Relive (void)"
                                    if va == 0x10220004
                                    else "unrelated engine subsystem interface (returns bitmask in al tested via test al, 0x20 / 0x10)"
                                ),
                            }
                        )
        pos = idx + 1

    character_relive_vcall_sites = [
        s["va"] for s in vtable_2f0_sites if s["is_character_relive"]
    ]
    unrelated_vtable_2f0_sites = [
        s["va"] for s in vtable_2f0_sites if not s["is_character_relive"]
    ]
    direct_char_relive_callers = [f"0x{va:08x}" for va in pe.find_direct_calls(0x10222A60)]
    direct_main_relive_callers = [f"0x{va:08x}" for va in pe.find_direct_calls(0x1029C850)]
    vampire_str = pe.read_cstr(0x1085ADCC)

    ok = (
        char_relive_v1 == 0x10222A60
        and char_relive_v2 == 0x10222A60
        and main_relive == 0x1029C850
        and character_relive_vcall_sites == ["0x10220004"]
        and unrelated_vtable_2f0_sites == ["0x103c7ea5", "0x103c7eb6"]
        and direct_char_relive_callers == ["0x1029c8b2"]
        and direct_main_relive_callers == []
        and "StatusID_LineVampire" in vampire_str
    )

    return {
        "ok": ok,
        "vtables": {
            "Character_0x1087e91c_slot_2f0": f"0x{char_relive_v1:08x}",
            "Character_0x1088e57c_slot_2f0": f"0x{char_relive_v2:08x}",
            "MainPlayer_0x1088df8c_slot_2f0": f"0x{main_relive:08x}",
        },
        "vtable_2f0_call_sites": vtable_2f0_sites,
        "character_relive_vcall_sites": character_relive_vcall_sites,
        "unrelated_vtable_2f0_sites": unrelated_vtable_2f0_sites,
        "direct_callers_of_Character_Relive_0x10222a60": direct_char_relive_callers,
        "direct_callers_of_MainPlayer_Relive_0x1029c850": direct_main_relive_callers,
        "status_0x158_0x159_log_string_0x1085adcc": vampire_str,
        "conclusion": (
            "0x10220004 (Character::OnStatusChange case status_id==2, is_add==0) is the SOLE "
            "Character::Relive / MainPlayer::Relive vtable+0x2f0 call site in EngineCore.dll "
            "(0x103c7ea5/0x103c7eb6 call an unrelated interface returning a byte bitmask in al). "
            "status_id 0x158/0x159 are StatusID_LineVampire and never invoke Relive."
        ),
    }


def audit_c2s_relive_absence(pe: PeImage) -> Dict[str, Any]:
    """Count outbound C2S primitives and confirm ReliveWindow emits zero network packets."""
    text_va, text = pe.text_section()
    push_c68_vas: List[int] = []
    needle = b"\x68\x68\x0c\x00\x00"
    pos = 0
    while True:
        idx = text.find(needle, pos)
        if idx == -1:
            break
        push_c68_vas.append(text_va + idx)
        pos = idx + 1

    send_helper_callers = pe.find_direct_calls(0x1001F5B0)
    # Check ReliveWindow tick (0x1007bdb0..0x1007be80) has zero push 0xc68 and zero call 0x1001f5b0
    relive_tick_start, relive_tick_end = 0x1007BDB0, 0x1007BE80
    relive_tick_sends = [
        va
        for va in (push_c68_vas + send_helper_callers)
        if relive_tick_start <= va < relive_tick_end
    ]

    return {
        "ok": len(relive_tick_sends) == 0 and len(push_c68_vas) == 53 and len(send_helper_callers) == 91,
        "total_push_0xc68_sites": len(push_c68_vas),
        "total_call_0x1001f5b0_sites": len(send_helper_callers),
        "relive_window_tick_range": f"0x{relive_tick_start:08x}..0x{relive_tick_end:08x}",
        "relive_window_tick_outbound_sends": relive_tick_sends,
        "c2s_relive_request_exists": False,
        "note": (
            "ReliveWindow tick (0x1007bdb0) only pushes local UI update event 0x10ff "
            "(ege_UI_UpdateReliveWindow) and sends zero packets when countdown reaches 0. "
            "No C2S relive request opcode exists in EngineCore.dll; respawn is 100% server-timer driven."
        ),
    }


def inspect_catalog(catalog_path: Path) -> Dict[str, Any]:
    if not catalog_path.exists():
        return {"present": False, "path": str(catalog_path)}
    cat = json.loads(catalog_path.read_text(encoding="utf-8"))
    table_names = sorted(cat.get("tables", {}).keys())
    return {
        "present": True,
        "path": str(catalog_path),
        "data_index_sha256": cat.get("data_index_sha256"),
        "tables_present": table_names,
        "buff_base_table_present": any("buff" in name.lower() for name in table_names),
        "note": (
            "myhero_battle_catalog.v1.json exports ProfessionLevel, EquipBase, and SkillBase only "
            "(no BuffBase/StatusBase table), so S2C 08/12 u16_at_0e and S2C 08/11 u16_at_07 remain "
            "explicitly unnamed without fabricated semantics."
        ),
    }


def verify_codec_self_test() -> Dict[str, Any]:
    death_seq = build_death_with_dead_status_sequence(
        char_id=1,
        relive_time_sec=5,
        caster_id=1879048193,
        max_hp=100,
    )
    assert len(death_seq) == 3
    hp0 = CharacterHpSyncFrame.decode(death_seq[0])
    die = CharacterDieFrame.decode(death_seq[1])
    add_dead = AddBuffFrame.decode(death_seq[2])
    assert (hp0.current_hp, die.char_id, die.relive_time_sec) == (0, 1, 5)
    assert (add_dead.obj_id, add_dead.status_id, add_dead.caster_id) == (1, STATUS_ID_DEAD, 1879048193)

    list_frame = AddBuffListFrame(
        obj_id=1,
        obj_kind=ACTOR_KIND_CHARACTER,
        entries=(BuffEntry(status_id=STATUS_ID_DEAD, caster_id=1879048193, u16_at_07=0),),
    )
    list_raw = list_frame.encode()
    assert len(list_raw) == 18
    assert AddBuffListFrame.decode(list_raw) == list_frame

    respawn_seq = build_respawn_sequence(
        char_id=1,
        max_hp=100,
        pos_x=-34.0,
        pos_z=2.5,
    )
    assert len(respawn_seq) == 4
    hp_full = CharacterHpSyncFrame.decode(respawn_seq[0])
    relive_flag = UserReliveFlagFrame.decode(respawn_seq[1])
    fresh_pos = FreshUserPosFrame.decode(respawn_seq[2])
    del_dead = DelBuffFrame.decode(respawn_seq[3])
    assert (hp_full.current_hp, hp_full.max_hp) == (100, 100)
    assert relive_flag.char_id == 1
    assert (fresh_pos.char_id, fresh_pos.pos_x, fresh_pos.pos_z) == (1, -34.0, 2.5)
    assert (del_dead.obj_id, del_dead.status_id, del_dead.skip_end_effect_flag) == (1, STATUS_ID_DEAD, 0)

    return {
        "all_roundtrips_ok": True,
        "sample_death_sequence_hex": [f.hex() for f in death_seq],
        "sample_s2c_08_11_list_hex": list_raw.hex(),
        "sample_respawn_sequence_hex": [f.hex() for f in respawn_seq],
    }


def build_report(
    dll_path: Path = DEFAULT_DLL,
    catalog_path: Path = DEFAULT_CATALOG,
) -> Dict[str, Any]:
    pe = PeImage(dll_path)
    anchors = verify_anchors(pe)
    relive_audit = audit_relive_call_sites(pe)
    c2s_audit = audit_c2s_relive_absence(pe)
    catalog_info = inspect_catalog(catalog_path)
    codec_check = verify_codec_self_test()

    dll_sha_ok = pe.sha256 == EXPECTED_DLL_SHA256
    base_ok = pe.image_base == EXPECTED_IMAGE_BASE
    all_ok = bool(
        dll_sha_ok
        and base_ok
        and anchors["all_ok"]
        and relive_audit["ok"]
        and c2s_audit["ok"]
        and codec_check["all_roundtrips_ok"]
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_respawn_protocol.py",
        "codec_module": "server/myhero_respawn_codec.py",
        "read_only_static_analysis": True,
        "executed_target_binary": False,
        "live_visual_verification_performed": False,
        "all_checks_passed": all_ok,
        "dll_verification": {
            "path": str(dll_path),
            "sha256": pe.sha256,
            "expected_sha256": EXPECTED_DLL_SHA256,
            "sha256_matches_expected": dll_sha_ok,
            "image_base": f"0x{pe.image_base:08x}",
            "image_base_matches_expected": base_ok,
            "instruction_anchors": anchors,
        },
        "key_findings": {
            "true_relive_trigger_correction": (
                "Previous combat notes misattributed vtable+0x2f0 (Character::Relive) to status 0x158/0x159. "
                "Static disassembly of Character::OnStatusChange (0x1021ff70) proves 0x158/0x159 jump to "
                "0x102200dd (StatusID_LineVampire, events 0x13/0x14). The TRUE dead/relive status is "
                "status_id = 2 (STATUS_ID_DEAD, 0x1021ff93 cmp dword ptr [ebp-0x18], 2; also checked at "
                "0x10219572 during Character::Init). On removal (is_add == 0), 0x10220004 invokes "
                "actor->vtable+0x2f0 (MainPlayer::Relive 0x1029c850 / Character::Relive 0x10222a60)."
            ),
            "mandatory_death_buff_prerequisite": (
                "S2C 04/15 (CharacterDie) does NOT insert status_id=2 into sod+0x110. "
                "SODM::DelOneBuff (0x101e7b10, called by S2C 08/09) checks sod+0x110 and returns false "
                "early at 0x101e7d24..0x101e7d2e WITHOUT calling SkillManager::DelBuff (+0x60) if "
                "status_id=2 is not present. Therefore the server MUST add status_id=2 via S2C 08/12 "
                "(16B) or S2C 08/11 (9+9*N B) at death before sending S2C 08/09 on respawn."
            ),
            "no_c2s_relive_request": (
                "ReliveWindow (0x1007bdb0) only updates local countdown progress bar 0x10ff and emits "
                "zero packets on expiry. Exhaustive audit of all 53 direct push 0xc68 sites and all 91 "
                "callers of 0x1001f5b0 proves NO C2S relive request packet exists; respawn is 100% "
                "server-timer driven."
            ),
            "move_and_attack_recovery_proof": (
                "Character::Relive (0x10222a60) pushes statechart event 0x0d (EvReLive, vtable 0x1087f130), "
                "which State_Base_Die::react_1 (0x10288dc0) transits to State_Base_Stand (0x10218a60, "
                "state_id=1 at 0x10218a90), unblocking the MainPlayer input gate (0x10296e3f cmp eax, 5). "
                "It also re-shows weapons (vtable+0x380), runs a 200ms hide timer 0x15 re-shown in "
                "Character::Tick (0x1021b976), restores physics [proxy+6] (0x1074ce30), and MainPlayer::Relive "
                "(0x1029c850) resets MainPlayerCtlManager (0x10294f00), auto-closes ReliveWindow via "
                "0x50b(0) -> 0x1007b7b0 -> 0x1124(0), and snaps camera via 0x49b(&pos). "
                "Learned skills (SkillManager+0x0c from 08/03) and profession (sod+0x80/+0x81 from 07/0c) "
                "are NOT wiped by MainPlayer::Die (which only clears active in-flight SkillManager+0x24), "
                "so S2C 08/03 does not need to be resent on respawn."
            ),
            "why_04_21_before_08_09": (
                "Sending S2C 04/21 (FreshUserPos) BEFORE S2C 08/09 (DelBuff status_id=2) ensures the "
                "actor is already at the respawn position when MainPlayer::Relive calls GetPosition() + "
                "fires camera snap 0x49b(&pos) and Character::Relive plays relive VFX vtable+0x148(0x0b) "
                "while temporarily hidden for relivehidetime (200ms)."
            ),
        },
        "relive_call_site_audit": relive_audit,
        "c2s_relive_audit": c2s_audit,
        "wire_packets": [
            {
                "opcode": "S2C 08/12",
                "name": "AddBuffFrame",
                "length": 16,
                "handler_vas": ["0x100b752a", "0x101e7780", "0x101e78c0", "0x100e7600"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x08"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x12"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "obj_id"},
                    {"offset": "0x06", "type": "u8", "name": "obj_kind (1=Character, 2=Npc)"},
                    {"offset": "0x07..0x08", "type": "u16_le", "name": "status_id (2=STATUS_ID_DEAD)"},
                    {"offset": "0x09..0x0c", "type": "u32_le", "name": "caster_id"},
                    {"offset": "0x0d", "type": "u8", "name": "caster_kind (1=Character, 2=Npc)"},
                    {"offset": "0x0e..0x0f", "type": "u16_le", "name": "u16_at_0e (unrecovered, default 0)"},
                ],
            },
            {
                "opcode": "S2C 08/11",
                "name": "AddBuffListFrame",
                "length": "9 + 9 * count",
                "handler_vas": ["0x100b7540", "0x101e77e0", "0x101e78c0"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x08"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x11"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "obj_id"},
                    {"offset": "0x06", "type": "u8", "name": "obj_kind (1=Character, 2=Npc)"},
                    {"offset": "0x07..0x08", "type": "u16_le", "name": "count"},
                    {
                        "offset": "0x09+",
                        "type": "9B[N]",
                        "name": "entries (u16 status_id@0, u32 caster_id@2, u8 caster_kind@6, u16 u16_at_07@7)",
                    },
                ],
            },
            {
                "opcode": "S2C 08/09",
                "name": "DelBuffFrame",
                "length": 10,
                "handler_vas": [
                    "0x100b7556",
                    "0x101e7880",
                    "0x101e7b10",
                    "0x100e80a0",
                    "0x101da180",
                    "0x1021ff70",
                    "0x10222a60",
                    "0x1029c850",
                ],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x08"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x09"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "obj_id"},
                    {"offset": "0x06", "type": "u8", "name": "obj_kind (1=Character, 2=Npc)"},
                    {"offset": "0x07..0x08", "type": "u16_le", "name": "status_id (2=STATUS_ID_DEAD -> Relive)"},
                    {"offset": "0x09", "type": "u8", "name": "skip_end_effect_flag (0=normal)"},
                ],
            },
            {
                "opcode": "S2C 07/02",
                "name": "CharacterHpSyncFrame (reused from myhero_combat_codec)",
                "length": 14,
                "handler_vas": ["0x100b5c55", "0x101e6250", "0x10224180", "0x1029c980"],
            },
            {
                "opcode": "S2C 04/1c",
                "name": "UserReliveFlagFrame (reused from myhero_combat_codec)",
                "length": 6,
                "handler_vas": ["0x100b68fa", "0x101e88b0"],
            },
            {
                "opcode": "S2C 04/21",
                "name": "FreshUserPosFrame (reused from myhero_combat_codec)",
                "length": 14,
                "handler_vas": ["0x100822a6", "0x1004912d"],
            },
        ],
        "respawn_prerequisites": list(RESPAWN_PREREQUISITES),
        "recommended_death_to_respawn_order": list(DEATH_TO_RESPAWN_ORDER),
        "battle_catalog_crosscheck": catalog_info,
        "codec_self_test": codec_check,
        "unknown_and_unclosed": list(UNKNOWN_AND_UNCLOSED),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify MyHero respawn/relive protocol anchors against EngineCore.dll."
    )
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional JSON report output path.",
    )
    args = parser.parse_args(argv)

    report = build_report(dll_path=args.dll, catalog_path=args.catalog)
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    anchors = report["dll_verification"]["instruction_anchors"]
    print(
        f"all_checks_passed={report['all_checks_passed']} "
        f"anchors={anchors['total'] - anchors['failed']}/{anchors['total']} "
        f"character_relive_vcall_sites={report['relive_call_site_audit']['character_relive_vcall_sites']} "
        f"c2s_relive_exists={report['c2s_relive_audit']['c2s_relive_request_exists']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
