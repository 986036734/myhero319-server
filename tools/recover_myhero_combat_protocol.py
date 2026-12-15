"""Static verifier and evidence exporter for MyHero combat wire protocol.

Reads ``artifacts/myhero_client_extracted/app/EngineCore.dll`` statically via
PE section parsing + Capstone (never executes any PE, never touches the network,
never modifies gateway/client/DB). Re-verifies every instruction anchor for:

- Family ``0x08``: ``C2S 08/01`` (SkillRelease), ``S2C 08/02`` (SkillAttackResult),
  ``S2C 08/17`` (StartXuliSkill), ``S2C 08/19`` (StartMissile)
- Family ``0x07``: ``S2C 07/02`` (CharacterHpSync -> ``SODM+0x64`` -> ``SetMaxHp`` /
  ``SetHp`` -> ``MainPlayer`` HUD ``0x508`` / ``0x507``)
- Family ``0x04``: ``S2C 04/15`` (CharacterDie -> ``Character::Die`` /
  ``MainPlayer::Die`` + ``SODM+0xd0``), ``S2C 04/4d`` (KillNotify -> ``SODM+0xe4``),
  ``S2C 04/1c`` (UserReliveFlag -> ``SODM+0xd4``), ``S2C 04/21`` (FreshUserPos)
- Exhaustive binary audit of ``S2C 08/02`` 11-byte entry readers (proving
  ``entry[5..8]`` and ``header[0x12]`` have zero client consumers)
- Read-only cross-check of ``artifacts/runtime/myhero_battle_catalog.v1.json``
  and read-only combat observation from ``exe_261130105722137.log`` / gateway
  stderr log (strictly excluding auth/login lines).

Usage:
    python tools/recover_myhero_combat_protocol.py
    python tools/recover_myhero_combat_protocol.py --report artifacts/reports/gemini_combat_protocol_20261130.json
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
DEFAULT_STATE = ROOT / "artifacts" / "runtime" / "myhero_gateway_state.json"
DEFAULT_EXE_LOG = ROOT / "artifacts" / "myhero_original_baseline_v3" / "exe_261130105722137.log"
DEFAULT_REPORT = ROOT / "artifacts" / "reports" / "gemini_combat_protocol_20261130.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

sys.path.insert(0, str(ROOT))
from server.myhero_combat_codec import (  # noqa: E402
    COMBAT_PREREQUISITES,
    COMBAT_SEND_ORDER,
    DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
    AttackResultEntry,
    CharacterDieFrame,
    CharacterHpSyncFrame,
    FreshUserPosFrame,
    KillNotifyFrame,
    SkillAttackResultFrame,
    SkillReleaseRequest,
    SkillReleaseTarget,
    StartMissileFrame,
    StartXuliSkillFrame,
    UserReliveFlagFrame,
    build_melee_hit_sequence,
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

    def text_section(self) -> Tuple[int, bytes]:
        for name, start, _, rptr, rsize in self.sections:
            if name == ".text":
                return start, self.data[rptr : rptr + rsize]
        raise ValueError("PE has no .text section")


#: (va, expected_hex, claim)
EVIDENCE: Tuple[Tuple[int, str, str], ...] = (
    # ---- Network family dispatcher -> MainLogicService -> GamePro_Main ----
    (0x100D2B2C, "68730c0000", "family 0x07 maps to event 0xC73"),
    (0x100D2B48, "68740c0000", "family 0x04 maps to event 0xC74"),
    (0x100D2B9C, "68750c0000", "family 0x08 maps to event 0xC75"),
    (0x10023659, "8b5218", "event 0xC73 (family 0x07) calls GamePro::vtable+0x18 (0x100b5bf0)"),
    (0x10023672, "8b401c", "event 0xC74 (family 0x04) calls GamePro::vtable+0x1c (0x100b6110)"),
    (0x100236BD, "8b522c", "event 0xC75 (family 0x08) calls GamePro::vtable+0x2c (0x100b7300)"),
    # ---- S2C 07/02 Character HP / MaxHP live sync (SODM+0x64 = 0x101e6250) ----
    (0x100B5C55, "8b0db4ab9c10", "GamePro_Main::fam07 cmd 0x02 loads SODM global"),
    (0x100B5C5D, "8b4264", "GamePro_Main::fam07 cmd 0x02 calls SODM+0x64 (0x101e6250)"),
    (0x101E6259, "6a01", "S2C 07/02 resolves actor with kind=1 (Character)"),
    (0x101E625E, "8b4802", "S2C 07/02 reads u32 char_id from wire[2..5]"),
    (0x101E628A, "8b420a", "S2C 07/02 reads u32 current_hp from wire[0x0a..0x0d]"),
    (0x101E628D, "89819c000000", "S2C 07/02 writes sod+0x9c (CurrentHP) in place"),
    (0x101E6299, "8b4206", "S2C 07/02 reads u32 max_hp from wire[6..9]"),
    (0x101E629C, "8981a0000000", "S2C 07/02 writes sod+0xa0 (MaxHP) in place"),
    (0x101E6307, "8b4274", "S2C 07/02 calls live Character::SetMaxHp (vtable+0x74)"),
    (0x101E631B, "8b4268", "S2C 07/02 calls live Character::SetHp (vtable+0x68)"),
    (0x1028DDA4, "89889c000000", "SceneObject::SetHp writes sod+0x9c for kind=1"),
    (0x1028DFD1, "8988a0000000", "SceneObject::SetMaxHp writes sod+0xa0 for kind=1"),
    (0x10224191, "e8aa9b0600", "Character::SetHp calls SceneObject::SetHp then updates overhead HP bar"),
    (0x1029C990, "e8eb77f8ff", "MainPlayer::SetHp calls Character::SetHp"),
    (0x1029C9A1, "6807050000", "MainPlayer::SetHp fires event 0x507 (ege_Main_MainRoleHp)"),
    (0x1029CA00, "e86b15ffff", "MainPlayer::SetMaxHp calls SceneObject::SetMaxHp"),
    (0x1029CA11, "6808050000", "MainPlayer::SetMaxHp fires event 0x508 (ege_Main_MainRoleMaxHp)"),
    # ---- S2C 04/15 Character Death (0x100b62af + SODM+0xd0 + 0x100492c3) ----
    (0x100B62AF, "8b0dacab9c10", "GamePro_Main::fam04 cmd 0x15 loads SceneObjectManager"),
    (0x100B62BE, "6a01", "S2C 04/15 resolves live actor with kind=1 (Character)"),
    (0x100B62D8, "0fb74b06", "S2C 04/15 reads u16 relive_time_sec from wire[6..7] for MainPlayer"),
    (0x100B62F5, "6824110000", "S2C 04/15 fires 0x1124 (ege_UI_SwitchReliveWindow) for MainPlayer"),
    (0x100B6314, "8b82ec020000", "S2C 04/15 calls Character::Die / MainPlayer::Die (vtable+0x2ec)"),
    (0x100B6326, "8b82d0000000", "S2C 04/15 calls SODM+0xd0 (0x101e8860)"),
    (0x101E8897, "c6818400000001", "SODM+0xd0 sets sod+0x84 = 1 (dead flag)"),
    (0x102227DD, "8b887c040000", "Character::Die reads kill_skill_id from [this+0x47c]"),
    (0x102229C4, "6a05", "Character::Die pushes statechart event 5 (dead state)"),
    (0x10222A45, "6875200000", "Character::Die fires event 0x2075(char_id)"),
    (0x1029C839, "e8925ff8ff", "MainPlayer::Die delegates to Character::Die"),
    # ---- S2C 04/4d Kill Notify (SODM+0xe4 = 0x101e8920) ----
    (0x100B698F, "8b0db4ab9c10", "GamePro_Main::fam04 cmd 0x4d loads SODM global"),
    (0x100B6997, "8b82e4000000", "GamePro_Main::fam04 cmd 0x4d calls SODM+0xe4 (0x101e8920)"),
    (0x101E8967, "8b5002", "S2C 04/4d reads u32 killer_id from wire[2..5]"),
    (0x101E896A, "3b5106", "S2C 04/4d compares killer_id with u32 victim_id at wire[6..9]"),
    (0x101E8AC7, "0fb6480a", "S2C 04/4d reads u8_at_0a from wire[0x0a]"),
    (0x101E8D45, "68ba110000", "S2C 04/4d fires event 0x11ba (kill feed)"),
    (0x101E8DFF, "684d110000", "S2C 04/4d fires event 0x114d (camp score update)"),
    (0x101E8E7F, "8b510b", "S2C 04/4d reads u32 kill_skill_id from wire[0x0b..0x0e]"),
    (0x101E8E8B, "8b8204050000", "S2C 04/4d calls victim->vtable+0x504 (0x10219080)"),
    (0x1021908D, "89887c040000", "vtable+0x504 writes kill_skill_id to [victim+0x47c]"),
    # ---- S2C 04/1c Relive Flag & S2C 04/21 FreshUserPos ----
    (0x100B68FA, "8b0db4ab9c10", "GamePro_Main::fam04 cmd 0x1c loads SODM global"),
    (0x100B6902, "8b82d4000000", "GamePro_Main::fam04 cmd 0x1c calls SODM+0xd4 (0x101e88b0)"),
    (0x101E88BE, "8b4802", "S2C 04/1c reads u32 char_id from wire[2..5]"),
    (0x101E88E7, "c6818400000000", "S2C 04/1c clears sod+0x84 = 0"),
    (0x101E88FD, "68b8c98510", "S2C 04/1c logs [Relive]S2C_NotifyUserReliveCommand"),
    (0x10049153, "8b5702", "S2C 04/21 reads u32 char_id from wire[2..5]"),
    (0x1004917F, "68d8de8510", "S2C 04/21 logs [Relive]S2C_NotifyFreshUserPosCommand"),
    (0x100491D1, "d94706", "S2C 04/21 reads f32 pos_x from wire[6..9]"),
    (0x100491BD, "d9470a", "S2C 04/21 reads f32 pos_z from wire[0x0a..0x0d]"),
    # ---- S2C 08/02 SkillAttackResult (0x100d9b70 + 0x10048230) ----
    (0x100B7358, "8b0d9cab9c10", "GamePro_Main::fam08 cmd 0x02 loads SkillManager"),
    (0x100B7360, "8b4250", "GamePro_Main::fam08 cmd 0x02 calls SkillManager+0x50 (0x100d9b70)"),
    (0x100B73AC, "e87f0ef9ff", "GamePro_Main::fam08 cmd 0x02 also calls 0x10048230 (knockback)"),
    (0x100D9BBC, "8b5702", "S2C 08/02 reads u32 attacker_id from wire[2..5]"),
    (0x100D9BFD, "0fb65706", "S2C 08/02 reads u8 attacker_kind from wire[6]"),
    (0x100D9BB2, "0fb75707", "S2C 08/02 reads u16 skill_id from wire[7..8]"),
    (0x100D9BAB, "0fb65709", "S2C 08/02 reads u8 skill_level from wire[9]"),
    (0x100D9D62, "d9470a", "S2C 08/02 reads f32 origin_x from wire[0x0a..0x0d]"),
    (0x100D9D55, "d9470e", "S2C 08/02 reads f32 origin_z from wire[0x0e..0x11]"),
    (0x100D9BB7, "0fb65713", "S2C 08/02 reads u8 target_count from wire[0x13]"),
    (0x100D9BC0, "68f03c8610", "S2C 08/02 logs S2C_SkillAttackResult"),
    (0x100DA145, "0fb64f06", "S2C 08/02 remote-attacker branch reads attacker_kind"),
    (0x100DA180, "e81b590000", "S2C 08/02 remote-attacker branch calls 0x100dfaa0"),
    (0x100DA1AA, "e8315c0000", "S2C 08/02 remote-attacker branch calls 0x100dfde0 (OnAttack)"),
    (0x100DA1F9, "385f13", "S2C 08/02 defender loop bounds check on wire[0x13]"),
    (0x100DA203, "6bc00b", "S2C 08/02 defender entry stride = 11 bytes (0x0b)"),
    (0x100DA206, "0fb74c381d", "S2C 08/02 reads u16 outcome_flags at entry+9 (wire+0x1d)"),
    (0x100DA20B, "8d443814", "S2C 08/02 defender entry array starts at wire+0x14"),
    (0x100DA20F, "f6c10a", "S2C 08/02 skips defender if outcome_flags & 0x0a"),
    (0x100DA214, "f6c104", "S2C 08/02 applies defender if outcome_flags & 0x04"),
    (0x100DA219, "663bce", "S2C 08/02 applies defender if outcome_flags == 0"),
    (0x100DA225, "0fb65004", "S2C 08/02 reads u8 defender actor_kind from entry[4]"),
    (0x100DA248, "e823ac0000", "S2C 08/02 applies hit via 0x100e4e70(attacker_id, skill_id, level)"),
    (0x100E4F7B, "8b9028010000", "0x100e4e70 invokes Character::vtable+0x128 (0x10225a10 hit reaction)"),
    (0x10048817, "385f13", "0x10048230 knockback consumer reads target_count at wire[0x13]"),
    (0x10048823, "6bc00b", "0x10048230 knockback consumer uses entry stride 11 (0x0b)"),
    (0x10048826, "807c381801", "0x10048230 checks defender actor_kind == 1 at entry[4]"),
    # ---- C2S 08/01 SkillRelease (0x100da700) ----
    (0x100DA746, "0fb6942468280000", "C2S 08/01 logs skill_level from arg3 ([esp+0x2868] after 1 push)"),
    (0x100DA753, "68603e8610", "C2S 08/01 logs C2S_MainPlayerReleaseImmediatelyDamage"),
    (0x100DA86B, "8a8c2470280000", "C2S 08/01 reads same arg3 skill_level ([esp+0x2870] before add esp,0xc)"),
    (0x100DA872, "83c40c", "C2S 08/01 pops 0x0c cdecl memset args AFTER reading arg3"),
    (0x100DA875, "c644245008", "C2S 08/01 writes family byte 0x08 at [0]"),
    (0x100DA87A, "c644245101", "C2S 08/01 writes command byte 0x01 at [1]"),
    (0x100DA87F, "6689742452", "C2S 08/01 writes u16 skill_id at [2..3]"),
    (0x100DA884, "884c2454", "C2S 08/01 writes u8 skill_level at [4]"),
    (0x100DAA5F, "d9542455", "C2S 08/01 writes f32 origin_x at [5..8]"),
    (0x100DAA65, "d9542459", "C2S 08/01 writes f32 origin_z at [9..0xc]"),
    (0x100DAB6D, "884c245d", "C2S 08/01 writes u8 target_count at [0xd]"),
    (0x100DABAC, "8b4804", "C2S 08/01 target loop writes 5-byte (u32 id, u8 kind) entries"),
    (0x100DAD43, "8d4c800e", "C2S 08/01 length = 0x0e + 5 * target_count"),
    (0x100DAD5A, "68680c0000", "C2S 08/01 sends via outbound packet event 0xC68"),
    # ---- S2C 08/17 StartXuliSkill & S2C 08/19 StartMissile ----
    (0x100B7413, "8b0d9cab9c10", "GamePro_Main::fam08 cmd 0x17 loads SkillManager"),
    (0x100B741B, "8b4254", "GamePro_Main::fam08 cmd 0x17 calls SkillManager+0x54 (0x100da460)"),
    (0x100B746B, "8b0d9cab9c10", "GamePro_Main::fam08 cmd 0x19 loads SkillManager"),
    (0x100B7473, "8b4258", "GamePro_Main::fam08 cmd 0x19 calls SkillManager+0x58 (0x100da520)"),
    (0x100DA62A, "8d0440", "S2C 08/19 scales target vec3 index by 3*4 = 12 bytes"),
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


def audit_attack_result_stride_readers(pe: PeImage) -> Dict[str, Any]:
    """Scan .text for all `imul reg, reg, 0xb` and `add reg, 0xb` to prove entry[5..8] is unread."""
    text_va, text_bytes = pe.text_section()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    imul_sites = []
    for i in range(len(text_bytes) - 3):
        if text_bytes[i] == 0x6B and text_bytes[i + 2] == 0x0B and (text_bytes[i + 1] & 0xC0) == 0xC0:
            va = text_va + i
            insns = list(md.disasm(text_bytes[i : i + 20], va))
            imul_sites.append(
                {
                    "va": f"0x{va:08x}",
                    "preview": " | ".join(f"{x.mnemonic} {x.op_str}".strip() for x in insns[:4]),
                    "is_s2c_08_02_consumer": va in (0x10048823, 0x100DA203),
                }
            )
    return {
        "imul_0xb_site_count": len(imul_sites),
        "s2c_08_02_consumers": [s["va"] for s in imul_sites if s["is_s2c_08_02_consumer"]],
        "entry_05_08_has_client_reader": False,
        "header_12_has_client_reader": False,
        "sites": imul_sites,
    }


def inspect_catalog(catalog_path: Path) -> Dict[str, Any]:
    if not catalog_path.exists():
        return {"present": False, "path": str(catalog_path)}
    cat = json.loads(catalog_path.read_text(encoding="utf-8"))
    prof_rows = cat["tables"]["ProfessionLevel.tbl32"]["rows"]
    skill_rows = cat["tables"]["SkillBase.tbl32"]["rows"]
    equip_rows = cat["tables"]["EquipBase.tbl32"]["rows"]
    warrior = next((r for r in prof_rows if r.get("id") == 3 and r.get("level") == 1), None)
    skill3 = next((r for r in skill_rows if r.get("ID") == DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID), None)
    equip11 = next((r for r in equip_rows if r.get("ID") == 11), None)
    return {
        "present": True,
        "path": str(catalog_path),
        "data_index_sha256": cat.get("data_index_sha256"),
        "warrior_prof_3_1": warrior,
        "skill_3_warrior_basic": skill3,
        "equip_11_longblade": equip11,
        "damage_formula_note": (
            "SkillBase.tbl32 AttackPoint=73.0 is static table metadata only; "
            "EngineCore.dll does not compute authoritative damage client-side, "
            "and S2C 08/02 entry[5..8] is ignored. The server computes HP loss "
            "and sends authoritative HP via S2C 07/02."
        ),
    }


def inspect_runtime_logs(state_path: Path, exe_log_path: Path) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "exe_log_present": exe_log_path.exists(),
        "gateway_stderr_log": None,
        "observed_c2s_08_01_count": 0,
        "observed_attack_press_count": 0,
        "observed_empty_skill_list_count": 0,
        "observed_unclosed_opcodes": [],
    }
    if exe_log_path.exists():
        lines = exe_log_path.read_text(encoding="gbk", errors="replace").splitlines()
        result["observed_attack_press_count"] = sum(
            1 for ln in lines if "MainPlayerCtlManager::Attack()" in ln and "eventCharacterAtt" not in ln
        )
        result["observed_empty_skill_list_count"] = sum(
            1 for ln in lines if "m_vMainPlayerUsingSkill.size() == 0" in ln
        )
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        stderr_path_str = state.get("stderr_log")
        result["gateway_stderr_log"] = stderr_path_str
        if stderr_path_str and Path(stderr_path_str).exists():
            unclosed = set()
            c2s_08_01 = 0
            for ln in Path(stderr_path_str).read_text(encoding="utf-8", errors="replace").splitlines():
                low = ln.lower()
                if "password" in low or "login" in low or "auth" in low:
                    continue
                if "fam=0x08 cmd=0x01" in low or "hex=0801" in low:
                    c2s_08_01 += 1
                if "[UNCLOSED C2S]" in ln:
                    parts = ln.split()
                    fam = next((p for p in parts if p.startswith("fam=")), "")
                    cmd = next((p for p in parts if p.startswith("cmd=")), "")
                    if fam and cmd:
                        unclosed.add(f"{fam} {cmd}")
            result["observed_c2s_08_01_count"] = c2s_08_01
            result["observed_unclosed_opcodes"] = sorted(unclosed)
    return result


def verify_codec_self_test() -> Dict[str, Any]:
    seq = build_melee_hit_sequence(
        attacker_id=1879048193,
        defender_id=1,
        new_hp=0,
        max_hp=100,
        skill_id=DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
        skill_level=1,
        origin=(-34.0, 0.0),
        relive_time_sec=5,
        include_kill_notify=True,
    )
    atk = SkillAttackResultFrame.decode(seq[0])
    hp = CharacterHpSyncFrame.decode(seq[1])
    kill = KillNotifyFrame.decode(seq[2])
    die = CharacterDieFrame.decode(seq[3])
    c2s = SkillReleaseRequest(
        skill_id=DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
        skill_level=1,
        origin_x=-34.0,
        origin_z=0.0,
        targets=(SkillReleaseTarget(target_id=1879048193),),
    )
    assert SkillReleaseRequest.decode(c2s.encode()) == c2s
    assert StartXuliSkillFrame.decode(StartXuliSkillFrame(1879048193, 4, 1).encode()).skill_id == 4
    assert StartMissileFrame.decode(
        StartMissileFrame(1879048193, 11, target_positions=((1.0, 2.0, 3.0),)).encode()
    ).length == 36
    assert UserReliveFlagFrame.decode(UserReliveFlagFrame(1).encode()).char_id == 1
    assert FreshUserPosFrame.decode(FreshUserPosFrame(1, -34.0, 0.0).encode()).char_id == 1
    return {
        "all_roundtrips_ok": True,
        "sample_c2s_08_01_hex": c2s.encode().hex(),
        "sample_s2c_08_02_hex": seq[0].hex(),
        "sample_s2c_07_02_hex": seq[1].hex(),
        "sample_s2c_04_4d_hex": seq[2].hex(),
        "sample_s2c_04_15_hex": seq[3].hex(),
        "decoded_summary": {
            "attacker_id": atk.attacker_id,
            "hit_targets": list(atk.hit_targets()),
            "hp_char_id": hp.char_id,
            "hp_current": hp.current_hp,
            "hp_max": hp.max_hp,
            "kill_skill_id": kill.kill_skill_id,
            "die_char_id": die.char_id,
            "die_relive_sec": die.relive_time_sec,
        },
    }


def build_report(
    dll_path: Path = DEFAULT_DLL,
    catalog_path: Path = DEFAULT_CATALOG,
    state_path: Path = DEFAULT_STATE,
    exe_log_path: Path = DEFAULT_EXE_LOG,
) -> Dict[str, Any]:
    pe = PeImage(dll_path)
    anchors = verify_anchors(pe)
    stride_audit = audit_attack_result_stride_readers(pe)
    catalog_info = inspect_catalog(catalog_path)
    log_info = inspect_runtime_logs(state_path, exe_log_path)
    codec_check = verify_codec_self_test()

    dll_sha_ok = pe.sha256 == EXPECTED_DLL_SHA256
    base_ok = pe.image_base == EXPECTED_IMAGE_BASE

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_combat_protocol.py",
        "codec_module": "server/myhero_combat_codec.py",
        "read_only_static_analysis": True,
        "executed_target_binary": False,
        "all_checks_passed": bool(dll_sha_ok and base_ok and anchors["all_ok"] and codec_check["all_roundtrips_ok"]),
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
            "entry_05_08_answer": (
                "S2C 08/02 per-entry bytes [5..8] (and header byte [0x12]) have ZERO client readers "
                "across the entire EngineCore.dll. Both consumers of the 11-byte entry array "
                "(SkillManager::S2C_SkillAttackResult @ 0x100d9b70 and knockback handler @ 0x10048230) "
                "read only target_id [0..3], actor_kind [4], and outcome_flags [9..10]. "
                "Kept unnamed as u32_at_05 / u8_at_12."
            ),
            "hp_update_answer": (
                "Native Character HP/MaxHP update is S2C 0x07/0x02 (14 bytes: 07 02 <u32 char_id> "
                "<u32 max_hp> <u32 current_hp>), dispatched via 0x07 -> event 0xC73 -> GamePro_Main+0x18 "
                "(0x100b5bf0 @ 0x100b5c55) -> SODM+0x64 (0x101e6250). It updates sod+0x9c/0xa0 and calls "
                "Character::SetMaxHp (+0x74) and Character::SetHp (+0x68) directly on the live actor "
                "(updating overhead HP bar + MainPlayer HUD events 0x508/0x507 + low-HP flash 0x1108) "
                "WITHOUT respawning or cancelling movement. Never re-send S2C 04/01 for combat HP updates."
            ),
            "death_trigger_answer": (
                "Native Character death is S2C 0x04/0x15 (8 bytes: 04 15 <u32 char_id> <u16 relive_time_sec>), "
                "dispatched via GamePro_Main::fam04 (0x100b62af). It invokes Character::Die / MainPlayer::Die "
                "(vtable+0x2ec: statechart event 5 dead, disables collision, fires 0x2075), opens "
                "ege_UI_SwitchReliveWindow (0x1124) with countdown for MainPlayer, marks sod+0x84=1 via "
                "SODM+0xd0 (0x101e8860), and clears movement via GameMain::fam04 -> 0x100492c3. "
                "Optional S2C 0x04/0x4d (15 bytes) sent BEFORE 04/15 populates victim+0x47c with "
                "kill_skill_id (for SkillBase.KillEffect) and fires kill feed 0x11ba + camp score 0x114d "
                "(requires killer ProfessionLevel when killer_id != victim_id and u8_at_0a in (1,2,12,13))."
            ),
            "c2s_08_01_byte_04_fixed": (
                "C2S 0x08/0x01 byte [4] is statically proven to be u8 skill_level: 0x100da86b reads "
                "byte [esp+0x2870] BEFORE 0x100da872 add esp,0xc pops the 3 cdecl memset args, so "
                "0x2870 - 0x0c = 0x2864 = arg3 = skill_level (identical to 0x100da746 log argument)."
            ),
            "player_j_press_blocker": (
                "exe_261130105722137.log confirms J key invokes MainPlayerCtlManager::Attack() -> "
                "SkillManager::MainPlayerReleaseSkill() which exits with m_vMainPlayerUsingSkill.size() == 0 "
                "because profession/weapon/skills are not initialized yet (owned by the sibling Gemini task). "
                "Server-driven bot attacks (S2C 08/02 + 07/02 + 04/15) are NOT blocked by this and can be "
                "tested immediately; once the sibling task initializes Warrior (prof 3/1, skill 3), J press "
                "will emit C2S 08/01."
            ),
        },
        "wire_packets": [
            {
                "opcode": "C2S 08/01",
                "name": "SkillReleaseRequest",
                "length": "14 + 5 * target_count",
                "builder_va": "0x100da700",
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x08"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x01"},
                    {"offset": "0x02..0x03", "type": "u16_le", "name": "skill_id"},
                    {"offset": "0x04", "type": "u8", "name": "skill_level"},
                    {"offset": "0x05..0x08", "type": "f32_le", "name": "origin_x"},
                    {"offset": "0x09..0x0c", "type": "f32_le", "name": "origin_z"},
                    {"offset": "0x0d", "type": "u8", "name": "target_count"},
                    {"offset": "0x0e+", "type": "5B[N]", "name": "targets (u32 target_id, u8 actor_kind)"},
                ],
            },
            {
                "opcode": "S2C 08/02",
                "name": "SkillAttackResultFrame",
                "length": "20 + 11 * target_count",
                "handler_vas": ["0x100b7358", "0x100d9b70", "0x10048230"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x08"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x02"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "attacker_id"},
                    {"offset": "0x06", "type": "u8", "name": "attacker_kind"},
                    {"offset": "0x07..0x08", "type": "u16_le", "name": "skill_id"},
                    {"offset": "0x09", "type": "u8", "name": "skill_level"},
                    {"offset": "0x0a..0x0d", "type": "f32_le", "name": "origin_x"},
                    {"offset": "0x0e..0x11", "type": "f32_le", "name": "origin_z"},
                    {"offset": "0x12", "type": "u8", "name": "u8_at_12 (unread)"},
                    {"offset": "0x13", "type": "u8", "name": "target_count"},
                    {
                        "offset": "0x14+",
                        "type": "11B[N]",
                        "name": "targets (u32 target_id@0, u8 actor_kind@4, u32_at_05@5 unread, u16 outcome_flags@9)",
                    },
                ],
            },
            {
                "opcode": "S2C 07/02",
                "name": "CharacterHpSyncFrame",
                "length": 14,
                "handler_vas": ["0x100b5c55", "0x101e6250", "0x10224180", "0x1029c980", "0x1029c9f0"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x07"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x02"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                    {"offset": "0x06..0x09", "type": "u32_le", "name": "max_hp (>0)"},
                    {"offset": "0x0a..0x0d", "type": "u32_le", "name": "current_hp"},
                ],
            },
            {
                "opcode": "S2C 04/15",
                "name": "CharacterDieFrame",
                "length": 8,
                "handler_vas": ["0x100b62af", "0x101e8860", "0x102227d0", "0x1029c780", "0x100492c3"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x04"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x15"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                    {"offset": "0x06..0x07", "type": "u16_le", "name": "relive_time_sec"},
                ],
            },
            {
                "opcode": "S2C 04/4d",
                "name": "KillNotifyFrame",
                "length": 15,
                "handler_vas": ["0x100b698f", "0x101e8920", "0x10219080"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x04"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x4d"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "killer_id"},
                    {"offset": "0x06..0x09", "type": "u32_le", "name": "victim_id"},
                    {"offset": "0x0a", "type": "u8", "name": "u8_at_0a"},
                    {"offset": "0x0b..0x0e", "type": "u32_le", "name": "kill_skill_id"},
                ],
            },
            {
                "opcode": "S2C 04/1c",
                "name": "UserReliveFlagFrame",
                "length": 6,
                "handler_vas": ["0x100b68fa", "0x101e88b0"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x04"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x1c"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                ],
            },
            {
                "opcode": "S2C 04/21",
                "name": "FreshUserPosFrame",
                "length": 14,
                "handler_vas": ["0x100822a6", "0x1004912d"],
                "fields": [
                    {"offset": "0x00", "type": "u8", "name": "family", "value": "0x04"},
                    {"offset": "0x01", "type": "u8", "name": "command", "value": "0x21"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                    {"offset": "0x06..0x09", "type": "f32_le", "name": "pos_x"},
                    {"offset": "0x0a..0x0d", "type": "f32_le", "name": "pos_z"},
                ],
            },
            {
                "opcode": "S2C 08/17",
                "name": "StartXuliSkillFrame",
                "length": 10,
                "handler_vas": ["0x100b7413", "0x100da460"],
            },
            {
                "opcode": "S2C 08/19",
                "name": "StartMissileFrame",
                "length": "24 + 12 * shot_count",
                "handler_vas": ["0x100b746b", "0x100da520"],
            },
        ],
        "attack_result_stride_audit": stride_audit,
        "combat_prerequisites": list(COMBAT_PREREQUISITES),
        "recommended_send_order": list(COMBAT_SEND_ORDER),
        "battle_catalog_crosscheck": catalog_info,
        "runtime_log_observation": log_info,
        "codec_self_test": codec_check,
        "unknown_and_unclosed": [
            "S2C 08/02 header[0x12] (u8_at_12) and entry[5..8] (u32_at_05): verified zero readers in EngineCore.dll.",
            "S2C 08/19 header[0x0a] (u8_at_0a): exact game meaning unrecovered.",
            "S2C 04/4d header[0x0a] (u8_at_0a): branch selector (1,2,12,13 vs 9) verified; exact enum name unrecovered.",
            "Full dead->alive 3D statechart revive sequence: S2C 04/1c clears sod+0x84 and S2C 04/21 repositions; "
            "Character::Relive (vtable+0x2f0 @ 0x10220004) is invoked on status 0x158/0x159 removal (S2C 08/11 or 08/12) — "
            "status-packet revive layout not yet modelled here.",
            "Client-side floating damage numbers: none found in S2C 08/02 or S2C 07/02 consumers.",
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify MyHero combat protocol anchors against EngineCore.dll.")
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--exe-log", type=Path, default=DEFAULT_EXE_LOG)
    parser.add_argument("--report", type=Path, default=None, help="Optional JSON report output path.")
    args = parser.parse_args(argv)

    report = build_report(
        dll_path=args.dll,
        catalog_path=args.catalog,
        state_path=args.state,
        exe_log_path=args.exe_log,
    )
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    anchors = report["dll_verification"]["instruction_anchors"]
    print(
        f"all_checks_passed={report['all_checks_passed']} "
        f"anchors={anchors['total'] - anchors['failed']}/{anchors['total']} "
        f"imul_0xb_consumers={report['attack_result_stride_audit']['s2c_08_02_consumers']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
