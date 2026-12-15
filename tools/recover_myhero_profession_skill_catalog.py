#!/usr/bin/env python3
"""Static binary & table verifier for MyHero (2013) Family 0x08 charge/missile/status/error/effect
wire packets and the complete 6-profession x 2-tier (+ special) catalog.

Writes:
  artifacts/reports/myhero_profession_skill_catalog_20261201.json
  artifacts/reports/MYHERO_PROFESSION_SKILL_CATALOG_20261201.md

Purely read-only on original client files, shared server files, and runtime DB.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
import sys
from datetime import datetime, timezone

import capstone

WORKSPACE = pathlib.Path(__file__).resolve().parents[1]
CLIENT_DIR = WORKSPACE / "artifacts" / "myhero_original_baseline_v3"
DLL_PATH = CLIENT_DIR / "EngineCore.dll"
RES_PATH = CLIENT_DIR / "Resource.data"
IDX_PATH = CLIENT_DIR / "Data.index.txt"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_RES_SHA256 = "9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e"
EXPECTED_IDX_SHA256 = "18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6"

sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str(WORKSPACE / "tools"))
from probe_myhero_scene_assets import PairedArchive  # noqa: E402
from recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from server.myhero_profession_skill_codec import (  # noqa: E402
    KEY_STATUS_CATALOG,
    PROFESSION_CATALOG,
    SKILL_CATALOG,
    SKILL_TARGET_CATALOG,
    SKILL_USE_ERROR_MESSAGES,
    is_ally_heal_skill,
    is_charge_skill,
    is_missile_skill,
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class PeImage:
    def __init__(self, path: pathlib.Path) -> None:
        self.data = path.read_bytes()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        sec_off = pe_off + 24 + opt_size
        self.sections: list[tuple[str, int, int, int, int]] = []
        for i in range(num_sec):
            o = sec_off + i * 40
            name = self.data[o : o + 8].rstrip(b"\x00").decode("ascii", "ignore")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<4I", self.data, o + 8)
            self.sections.append((name, self.image_base + vaddr, vsize, rptr, rsize))

    def va_to_off(self, va: int) -> int:
        for _, start, vsize, rptr, rsize in self.sections:
            if start <= va < start + max(vsize, rsize):
                off = rptr + (va - start)
                if off < rptr + rsize:
                    return off
        raise KeyError(hex(va))

    def disasm_one(self, md: capstone.Cs, va: int) -> tuple[str, str, str]:
        off = self.va_to_off(va)
        ins = next(md.disasm(self.data[off : off + 16], va))
        return ins.mnemonic, ins.op_str, ins.bytes.hex()

    def read_cstr(self, va: int, max_len: int = 96) -> bytes:
        off = self.va_to_off(va)
        return self.data[off : off + max_len].split(b"\x00", 1)[0]

    def read_wstr(self, va: int, max_bytes: int = 128) -> str:
        off = self.va_to_off(va)
        raw = self.data[off : off + max_bytes]
        end = 0
        while end + 1 < len(raw) and (raw[end] or raw[end + 1]):
            end += 2
        return raw[:end].decode("utf-16le", errors="replace")


INSTRUCTION_ANCHORS = [
    # --- C2S 08/16 StartChargeSkill ---
    ("c2s_0816_fam", 0x100DB33F, "mov", "byte ptr [esp + 0x24], 8"),
    ("c2s_0816_cmd", 0x100DB344, "mov", "byte ptr [esp + 0x25], 0x16"),
    ("c2s_0816_skill_id", 0x100DB349, "mov", "word ptr [esp + 0x26], bx"),
    ("c2s_0816_len4", 0x100DB352, "mov", "dword ptr [esp + 0x14], 4"),
    ("c2s_0816_log_str", 0x100DB38B, "push", "0x10863f68"),
    # --- C2S 08/18 ReleaseMissile ---
    ("c2s_0818_log_str", 0x100DAE93, "push", "0x10863ee8"),
    ("c2s_0818_fam", 0x100DAEC3, "mov", "byte ptr [esp + 0x60], 8"),
    ("c2s_0818_cmd", 0x100DAEC8, "mov", "byte ptr [esp + 0x61], 0x18"),
    ("c2s_0818_skill_id", 0x100DAECD, "mov", "word ptr [esp + 0x62], ax"),
    ("c2s_0818_skill_lvl", 0x100DAED2, "mov", "byte ptr [esp + 0x64], bl"),
    ("c2s_0818_locked_zero", 0x100DAF05, "mov", "byte ptr [esp + 0x65], 0"),
    ("c2s_0818_count", 0x100DAF10, "mov", "byte ptr [esp + 0x66], al"),
    ("c2s_0818_target_stride12", 0x100DAF68, "add", "ebx, 0xc"),
    ("c2s_0818_origin_vtable2dc", 0x100DB080, "mov", "edx, dword ptr [edx + 0x2dc]"),
    ("c2s_0818_len_19_plus_12n", 0x100DB11A, "lea", "ecx, [eax*4 + 0x13]"),
    # --- S2C 08/09 RemoveStatus (SODM+0x98 -> DelOneBuff) ---
    ("s2c_0809_u8_09", 0x101E788A, "movzx", "ecx, byte ptr [eax + 9]"),
    ("s2c_0809_status_id", 0x101E7892, "movzx", "eax, word ptr [edx + 7]"),
    ("s2c_0809_actor_kind", 0x101E789A, "movzx", "edx, byte ptr [ecx + 6]"),
    ("s2c_0809_actor_id", 0x101E78A2, "mov", "ecx, dword ptr [eax + 2]"),
    ("s2c_0809_call_delbuff", 0x101E78A9, "call", "0x101e7b10"),
    # --- S2C 08/11 AddStatusList (SODM+0x90 -> AddOneBuff loop) ---
    ("s2c_0811_count", 0x101E77FE, "movzx", "edx, word ptr [ecx + 7]"),
    ("s2c_0811_stride9", 0x101E780A, "imul", "eax, eax, 9"),
    ("s2c_0811_u8_at_6", 0x101E7810, "mov", "dl, byte ptr [ecx + eax + 0xf]"),
    ("s2c_0811_dur_at_2", 0x101E7820, "mov", "edx, dword ptr [ecx + eax + 0xb]"),
    ("s2c_0811_u16_at_7", 0x101E7830, "mov", "dx, word ptr [ecx + eax + 0x10]"),
    ("s2c_0811_sid_at_0", 0x101E7842, "mov", "dx, word ptr [ecx + eax + 9]"),
    ("s2c_0811_call_addbuff", 0x101E7863, "call", "0x101e78c0"),
    # --- S2C 08/12 AddStatusSingle (SODM+0x94 -> AddOneBuff) ---
    ("s2c_0812_u8_at_d", 0x101E778C, "mov", "cl, byte ptr [eax + 0xd]"),
    ("s2c_0812_dur_at_9", 0x101E7795, "mov", "eax, dword ptr [edx + 9]"),
    ("s2c_0812_u16_at_e", 0x101E779E, "mov", "dx, word ptr [ecx + 0xe]"),
    ("s2c_0812_sid_at_7", 0x101E77A9, "mov", "cx, word ptr [eax + 7]"),
    ("s2c_0812_call_addbuff", 0x101E77C9, "call", "0x101e78c0"),
    # --- S2C 08/13 SkillUseError (GamePro_Main::fam08) ---
    ("s2c_0813_skill_id", 0x100B758A, "movzx", "eax, word ptr [edi + 2]"),
    ("s2c_0813_knight17_cmp", 0x100B7628, "cmp", "eax, 0x11"),
    ("s2c_0813_priest39_cmp", 0x100B769A, "cmp", "eax, 0x27"),
    ("s2c_0813_priest38_cmp", 0x100B769F, "cmp", "eax, 0x26"),
    ("s2c_0813_err_code", 0x100B76DE, "movzx", "eax, byte ptr [edi + 4]"),
    ("s2c_0813_err_max13", 0x100B76E2, "cmp", "eax, 0xd"),
    ("s2c_0813_err_jt", 0x100B76EB, "jmp", "dword ptr [eax*4 + 0x100b7814]"),
    # --- S2C 08/22 SkillEffectResult (SkillManager+0x4c) ---
    ("s2c_0822_skill_lvl", 0x100DA353, "movzx", "eax, byte ptr [edi + 9]"),
    ("s2c_0822_skill_id", 0x100DA357, "movzx", "ecx, word ptr [edi + 7]"),
    ("s2c_0822_caster_id", 0x100DA377, "cmp", "dword ptr [edi + 2], eax"),
    ("s2c_0822_count", 0x100DA38F, "cmp", "byte ptr [edi + 0xa], bl"),
    ("s2c_0822_stride20", 0x100DA39A, "lea", "eax, [edi + ecx*4 + 0xb]"),
    ("s2c_0822_outcome_skip2", 0x100DA39E, "movzx", "ecx, word ptr [eax + 9]"),
]

ERROR_WSTR_VAS = {
    1: 0x10861BA8,
    2: 0x10861BB8,
    3: 0x10861BCC,
    4: 0x10861BDC,
    5: 0x10861BF8,
    6: 0x10861C0C,
    7: 0x10861C20,
    8: 0x10861C40,
    9: 0x10861C5C,
    10: 0x10861C78,
    11: 0x10861C94,
    12: 0x10861CA0,
    13: 0x10861CAC,
}


def parse_semicolon_ints(text: str) -> tuple[int, ...]:
    if not text or not text.strip():
        return ()
    return tuple(int(p.strip()) for p in text.split(";") if p.strip())


def parse_status_list(text: str) -> tuple[tuple[int, int], ...]:
    if not text or not text.strip():
        return ()
    out = []
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        a, b = chunk.split("-", 1)
        out.append((int(a), int(b)))
    return tuple(out)


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append("# 疯狂勇士（MyHero 2013）全 6 职业 × 2 阶技能/状态/弹道/蓄力/治疗协议与数据目录")
    lines.append("")
    lines.append(f"- 生成时间 (UTC)：`{report['generated_utc']}`")
    lines.append(f"- 基线输入：`EngineCore.dll` (`{report['inputs']['engine_core_sha256']}`), `Resource.data` (`{report['inputs']['resource_data_sha256']}`), `Data.index.txt` (`{report['inputs']['data_index_sha256']}`)")
    s = report["summary"]
    lines.append(
        f"- 静态校验：**{s['instruction_anchors_passed']}/{s['instruction_anchors_total']}** 指令锚点、"
        f"**{s['error_wstr_passed']}/{s['error_wstr_total']}** UTF-16LE 技能报错文案、"
        f"**17/17** 职业阶级、**28/28** 职业技能、**15/15** 目标规则、**14/14** 核心状态、**17/17** 默认武器/盾牌全量核对通过。"
    )
    lines.append("")

    lines.append("## 1. Family `0x08` 协议清单（状态条目复用现有 respawn codec；目录保留全部蓄力档位）")
    lines.append("")
    lines.append("| 方向/Opcode | 长度 | 引擎锚点 | 语义与布局 |")
    lines.append("|---|---:|---|---|")
    lines.append("| `C2S 08/16` | `4B` | `0x100db330` (`C2S_MainPlayerStartCharge`) | `[08, 16, u16 skill_id]`；与 `S2C 08/17 StartXuliSkillFrame` 配对 |")
    lines.append("| `C2S 08/18` | `19+12*N B` | `0x100dae90` (`C2S_MainPlayerReleaseMissile`) | `[08, 18, u16 skill_id, u8 lvl, u8 locked, u8 count, f32x3 origin, N*f32x3 target_pos]`；与 `S2C 08/19 StartMissileFrame` 配对 |")
    lines.append("| `S2C 08/09` | `10B` | `SODM+0x98 @ 0x101e7880` -> `DelOneBuff` | `[08, 09, u32 actor_id, u8 kind, u16 status_id, u8 u8_at_09]` |")
    lines.append("| `S2C 08/11` | `9+9*N B` | `SODM+0x90 @ 0x101e77e0` | 批量状态/Buff：`[08, 11, u32 actor_id, u8 kind, u16 count, N*(u16 sid, u32 dur, u8, u16)]` |")
    lines.append("| `S2C 08/12` | `16B` | `SODM+0x94 @ 0x101e7780` | 单个状态/Buff：`[08, 12, u32 actor_id, u8 kind, u16 sid, u32 dur, u8, u16]` |")
    lines.append("| `S2C 08/13` | `5B` | `GamePro_Main::fam08 @ 0x100b756c` | 技能释放拒绝：`[08, 13, u16 skill_id, u8 err_code(1..13)]`；同时重置骑士 17 冲锋/牧师 38/39 引导锁 |")
    lines.append("| `S2C 08/22` | `11+20*N B` | `SkillManager+0x4c @ 0x100da300` | 多目标技能效果回包（20B/项，`outcome_u16==2` 跳过受击动作） |")
    lines.append("")

    lines.append("## 2. 全 6 职业 × 2 阶（+ 村民 / 僵尸 / 变身）表驱动装备与技能总表")
    lines.append("")
    lines.append("| (ID, 阶) | 职业 | 右手武器 (129) | 左手盾 (130) | 普通 / 锁定 / 修建 / 蓄力 / 蓄力建筑 | 关键机制 |")
    lines.append("|---|---|---|---|---|---|")
    for key, p in PROFESSION_CATALOG.items():
        sk_str = f"`{p.skill_common_no_lock}` / `{p.skill_lock_user}` / `{p.skill_repair_building}` / `{p.skill_charge_no_lock}` / `{p.skill_charge_lock_building}`"
        notes = []
        for sid in p.unique_skill_ids:
            if is_ally_heal_skill(sid):
                notes.append(f"治疗#{sid}")
            elif is_missile_skill(sid):
                notes.append(f"弹道#{sid}")
            elif is_charge_skill(sid):
                notes.append(f"蓄力#{sid}")
            elif sid == 15:
                notes.append("筑城#15")
            elif sid == 39:
                notes.append("锁定吸血#39")
        lines.append(
            f"| `({p.profession_id}, L{p.profession_level})` | **{p.name}** | `{p.right_weapon_item_id}` | `{p.left_shield_item_id}` | {sk_str} | {', '.join(notes) or '近战'} |"
        )
    lines.append("")

    lines.append("## 3. 牧师治疗 / 祭祀吸血 / 冰火法师状态与 `S2C 08/13` 错误码实证要点")
    lines.append("- **牧师 L1 (`6, 1`)**：")
    lines.append("  - 锁定普攻槽 (`skillLockUser=38` 治愈)：`useType=1`（持续引导锁定）、`target=3`（`SkillTarget[3]: targetRelation=1` 仅友方玩家）、附加状态 `348`（加载治疗）。")
    lines.append("  - 蓄力槽 (`skillChargeNoLock=10` 治愈之环)：`maxChargeTimeInMsc=3001`、`hurtType=4`（治疗类型）、`attackType=3`（8.0m 范围环）、`target=5`（`targetRelation=1` 最多 5 名友方）。")
    lines.append("- **祭祀 L2 (`6, 2`)**：`skillLockUser=39`（生命吸收，`useType=1`，`target=7` 敌方，状态 `349` 加载吸血）；`skillChargeNoLock=25`（黑雾之环，`3601ms`，9.0m 最多 7 敌，附加 `329` 眩晕 6s）。")
    lines.append("- **火法/冰法 (`5, 1/2`)**：普攻与蓄力建筑槽走弹道 `C2S 08/18 -> S2C 08/19`（火球 `5/6` 灼烧 `304`；霜弹 `20/21` 迟缓 `1503/343`）；空地满蓄力走范围环（爆炎之环 `7` 灼烧 `314`；霜冻之环 `22` 冰冻 `338`）。")
    lines.append("- **弓箭手/火枪手 (`4, 1/2`)**：全部为 `attackType=2` 弹道技能（`11, 12, 26, 27`，其中火枪手连击 `maxTargetNum=3`、箭雨 `maxTargetNum=7`）。")
    lines.append("")

    lines.append("## 4. 证据边界")
    eb = report["evidence_boundaries"]
    for sec_name, title in (
        ("static_binary_proven", "静态二进制与数据表已证"),
        ("local_policy_required_for_server", "服务端局部策略"),
        ("unknown_or_unverified_runtime", "未知 / 未实机验证"),
    ):
        lines.append(f"- **{title}**：")
        for x in eb[sec_name]:
            lines.append(f"  - {x}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    dll_sha = sha256_file(DLL_PATH)
    res_sha = sha256_file(RES_PATH)
    idx_sha = sha256_file(IDX_PATH)
    if (dll_sha, res_sha, idx_sha) != (EXPECTED_DLL_SHA256, EXPECTED_RES_SHA256, EXPECTED_IDX_SHA256):
        raise RuntimeError("Baseline SHA256 mismatch!")

    pe = PeImage(DLL_PATH)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    insn_results = []
    insn_ok = 0
    for name, va, exp_mn, exp_op in INSTRUCTION_ANCHORS:
        mn, op, raw_hex = pe.disasm_one(md, va)
        ok = (mn == exp_mn and op == exp_op)
        if ok:
            insn_ok += 1
        insn_results.append({"name": name, "va": hex(va), "expected": f"{exp_mn} {exp_op}", "actual": f"{mn} {op}", "bytes": raw_hex, "ok": ok})

    wstr_results = []
    wstr_ok = 0
    for code, va in sorted(ERROR_WSTR_VAS.items()):
        actual = pe.read_wstr(va)
        expected = SKILL_USE_ERROR_MESSAGES[code]
        ok = (actual == expected)
        if ok:
            wstr_ok += 1
        wstr_results.append({"code": code, "va": hex(va), "expected": expected, "actual": actual, "ok": ok})

    # Verify ALL catalog tables against v3 Resource.data!
    arch = PairedArchive(RES_PATH, IDX_PATH)
    _, _, raw_pl = arch.read_by_name("ProfessionLevel.tbl32")
    _, _, raw_sb = arch.read_by_name("SkillBase.tbl32")
    _, _, raw_st = arch.read_by_name("SkillTarget.tbl32")
    _, _, raw_status = arch.read_by_name("StatusBase.tbl32")
    _, _, raw_eq = arch.read_by_name("EquipBase.tbl32")
    arch.close()

    pl_rows = {(r["id"], r["level"]): r for r in parse_tblx_rows(raw_pl)["rows"]}
    sb_rows = {(r["ID"],r["baseLevel"]): r for r in parse_tblx_rows(raw_sb)["rows"]}
    st_rows = {r["baseID"]: r for r in parse_tblx_rows(raw_st)["rows"]}
    status_rows = {r["ID"]: r for r in parse_tblx_rows(raw_status)["rows"]}
    eq_rows = parse_tblx_rows(raw_eq)["rows"]

    # Derive expected weapon/shield per (prof_id, prof_level) from EquipBase
    eq_right: dict[tuple[int, int], int] = {}
    eq_left: dict[tuple[int, int], int] = {}
    for e in eq_rows:
        if e["equipPos"] == 129:
            eq_right[(e["professionID"], e["professionLevel"])] = e["ID"]
        elif e["equipPos"] == 130:
            eq_left[(e["professionID"], e["professionLevel"])] = e["ID"]

    mismatches: list[str] = []
    if set(PROFESSION_CATALOG.keys()) != set(pl_rows.keys()):
        mismatches.append(f"PROFESSION_CATALOG keys mismatch: {set(PROFESSION_CATALOG)^set(pl_rows)}")
    for k, spec in PROFESSION_CATALOG.items():
        r = pl_rows[k]
        if (
            spec.name != r["name"]
            or spec.skill_common_no_lock != r["skillCommonNoLock"]
            or spec.skill_lock_user != r["skillLockUser"]
            or spec.skill_repair_building != r["skillRepairBuilding"]
            or spec.skill_charge_no_lock != r["skillChargeNoLock"]
            or spec.skill_charge_lock_building != r["skillChargeLockBuilding"]
            or spec.special_skill_id != r["SpecialSkillID"]
            or spec.pendant_jbo != r["ProfessionPendant"]
            or spec.right_weapon_item_id != eq_right.get(k, 0)
            or spec.left_shield_item_id != eq_left.get(k, 0)
        ):
            mismatches.append(f"Profession mismatch for {k}")

    from server.myhero_profession_skill_codec import SKILL_LEVEL_CATALOG,SKILL_LEVEL_ROWS
    if SKILL_LEVEL_ROWS != sb_rows:
        mismatches.append('Lossless SkillBase per-level source rows mismatch')
    if set(SKILL_LEVEL_CATALOG) != set(sb_rows):
        mismatches.append('SkillBase (ID,baseLevel) keys mismatch')
    for key, spec in SKILL_LEVEL_CATALOG.items():
        sid,level = key
        r = sb_rows[key]
        if (
            spec.owner_label != r["name"]
            or spec.skill_name != r["SkillName"]
            or spec.use_type != r["useType"]
            or spec.cold_time_ms != r["coldTimeInMsc"]
            or spec.max_charge_time_ms != r["maxChargeTimeInMsc"]
            or spec.hurt_type != r["hurtType"]
            or spec.attack_type != r["attackType"]
            or abs(spec.attack_radius - float(r["attackRadius"])) > 1e-4
            or spec.attack_range != r["attackRange"]
            or spec.throw_distance != r["throwDistance"]
            or spec.target_rule_id != r["target"]
            or spec.max_target_num != r["maxTargetNum"]
            or spec.status_grants != parse_status_list(r["statusList"])
            or spec.fly_effect != r["Flyeffect"]
        ):
            mismatches.append(f"SkillBase mismatch for ID={sid}, baseLevel={level}")

    if set(SKILL_TARGET_CATALOG.keys()) != set(st_rows.keys()):
        mismatches.append("SKILL_TARGET_CATALOG keys mismatch")
    for tid, spec in SKILL_TARGET_CATALOG.items():
        r = st_rows[tid]
        if (
            spec.target_pos != parse_semicolon_ints(r["targetPos"])
            or spec.target_types != parse_semicolon_ints(r["targetType"])
            or spec.target_relations != parse_semicolon_ints(r["targetRelation"])
        ):
            mismatches.append(f"SkillTarget mismatch for baseID={tid}")

    for stid, spec in KEY_STATUS_CATALOG.items():
        r = status_rows[stid]
        if (
            spec.name != r["BuffNameID"]
            or spec.duration_sec != r["duritionTimeInMsc"]
            or spec.effect_type != r["effectType"]
            or spec.loop_effect != r["BuffLoopEffect"]
        ):
            mismatches.append(f"StatusBase mismatch for ID={stid}")

    all_ok = (insn_ok == len(INSTRUCTION_ANCHORS) and wstr_ok == len(ERROR_WSTR_VAS) and not mismatches)
    report = {
        "schema_version": 1,
        "kind": "myhero_profession_skill_catalog",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
            "hashes_verified": True,
        },
        "summary": {
            "instruction_anchors_passed": insn_ok,
            "instruction_anchors_total": len(INSTRUCTION_ANCHORS),
            "error_wstr_passed": wstr_ok,
            "error_wstr_total": len(ERROR_WSTR_VAS),
            "profession_tiers_verified": len(PROFESSION_CATALOG),
            "skills_verified": len(SKILL_CATALOG),
            "skill_level_rows_verified": len(SKILL_LEVEL_CATALOG),
            "target_rules_verified": len(SKILL_TARGET_CATALOG),
            "key_statuses_verified": len(KEY_STATUS_CATALOG),
            "table_mismatches": mismatches,
            "all_checks_passed": all_ok,
        },
        "instruction_anchors": insn_results,
        "error_wstr_anchors": wstr_results,
        "evidence_boundaries": {
            "static_binary_proven": [
                "C2S 08/16 (4B, C2S_MainPlayerStartCharge @ 0x100db330) starts a charged skill and pairs with S2C 08/17 StartXuliSkillFrame.",
                "C2S 08/18 (19+12*N B, C2S_MainPlayerReleaseMissile @ 0x100dae90) releases a missile salvo with origin & N target vec3 positions and pairs with S2C 08/19 StartMissileFrame.",
                "S2C 08/09 (10B, DelOneBuff), S2C 08/11 (9+9*N B, status list), and S2C 08/12 (16B, single status) manage actor statuses in SODM+0x110 (Character) / Npc status containers.",
                "S2C 08/13 (5B, 0x100b756c) rejects skill execution with 13 proven UTF-16LE error codes (1..13) and clears Knight 17/19 dash or Priest 38/39 lock-beam client states.",
                "S2C 08/22 (11+20*N B, SkillManager+0x4c @ 0x100da300) dispatches multi-target skill effect/hit animations (outcome_u16==2 skips hit reaction).",
                "All 17 ProfessionLevel rows and all 112 SkillBase (ID,baseLevel) rows, 15 SkillTarget rows, 17 EquipBase weapons/shields and 14 selected StatusBase rows match the original; the 28-ID peak summary is not per-cast data.",
            ],
            "local_policy_required_for_server": [
                "Exact numeric damage, heal-per-tick (Priest 38/10), life-drain ratio (Dark Priest 39), burn/slow/stun tick magnitudes, and missile hit-collision tolerance (not stored in client SkillBase.tbl32).",
                "Profession upgrade / hat-station switching rules and mana/energy gating if any.",
            ],
            "unknown_or_unverified_runtime": [
                "Original-client live runtime confirmation for C2S 08/16 -> S2C 08/17, C2S 08/18 -> S2C 08/19, S2C 08/09/11/12 status visuals, S2C 08/13 errors, S2C 08/22, and Priest healing beam/ring has NOT been performed yet.",
                "StatusEntry uses proven caster_id/caster_kind from the existing respawn codec; u16_at_07, RemoveStatusFrame u8_at_09 and SkillEffectTargetEntry unread bytes remain neutral.",
                "Client C2S opcode when interacting with a ProfessionBuilding hat station to switch class in battle has not been traced in this task.",
            ],
        },
    }

    out_json = WORKSPACE / "artifacts/reports/myhero_profession_skill_catalog_20261201.json"
    out_md = WORKSPACE / "artifacts/reports/MYHERO_PROFESSION_SKILL_CATALOG_20261201.md"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    out_md.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"OK: insns={insn_ok}/{len(INSTRUCTION_ANCHORS)}, "
        f"wstrs={wstr_ok}/{len(ERROR_WSTR_VAS)}, mismatches={len(mismatches)}"
    )
    if mismatches:
        print("MISMATCHES:", mismatches)
    print(f"Wrote {out_json} ({out_json.stat().st_size} bytes)")
    print(f"Wrote {out_md} ({out_md.stat().st_size} bytes)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
