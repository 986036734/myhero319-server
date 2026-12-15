#!/usr/bin/env python3
"""Static binary & archive verifier for MyHero (2013) G4 building/tower/skill-15 protocol.

Re-verifies exact instruction anchors in EngineCore.dll (SHA256 38031b8f...) and
table rows in Resource.data / Data.index.txt, then writes:
  artifacts/reports/myhero_build_protocol_20261201.json

Purely read-only on original client files and runtime DB.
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

sys.path.insert(0, str(WORKSPACE / "tools"))
from probe_myhero_scene_assets import PairedArchive  # noqa: E402
from recover_myhero_level_cap import parse_tblx_rows  # noqa: E402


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

    def read_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.data, self.va_to_off(va))[0]

    def read_u8(self, va: int) -> int:
        return self.data[self.va_to_off(va)]

    def disasm_one(self, md: capstone.Cs, va: int) -> tuple[str, str, str]:
        off = self.va_to_off(va)
        ins = next(md.disasm(self.data[off : off + 16], va))
        return ins.mnemonic, ins.op_str, ins.bytes.hex()


# Exact instruction anchors verified against EngineCore.dll (ImageBase 0x10000000)
INSTRUCTION_ANCHORS = [
    ("c2s_043e_family", 0x100A1167, "mov", "byte ptr [esp + 0x24], 4"),
    ("c2s_043e_cmd", 0x100A116C, "mov", "byte ptr [esp + 0x25], 0x3e"),
    ("c2s_043e_len", 0x100A1191, "mov", "ecx, 0x13"),
    ("c2s_0413_family", 0x100A11A3, "mov", "byte ptr [esp + 0x24], 4"),
    ("c2s_0413_cmd", 0x100A11A8, "mov", "byte ptr [esp + 0x25], 0x13"),
    ("c2s_0413_len", 0x100A11DA, "mov", "ecx, 0x14"),
    ("c2s_onreshit_send", 0x100A11F3, "call", "0x1001f5b0"),
    ("s2c_0e0b_wood", 0x100B81E5, "call", "0x1007b360"),
    ("s2c_0e0b_stone", 0x100B81F3, "call", "0x1007b500"),
    ("s2c_0e0b_sodm_e8", 0x100B8200, "mov", "edx, dword ptr [eax + 0xe8]"),
    ("s2c_0e0c_wood_arg", 0x100B8297, "mov", "ecx, dword ptr [ebx + 2]"),
    ("s2c_0e0c_wood_call", 0x100B829B, "call", "0x1007b360"),
    ("s2c_0e0d_stone_arg", 0x100B82AA, "mov", "ecx, dword ptr [ebx + 2]"),
    ("s2c_0e0d_stone_call", 0x100B82AE, "call", "0x1007b500"),
    ("s2c_0433_req_wood", 0x101E5CE8, "movzx", "esi, word ptr [ecx + 6]"),
    ("s2c_0433_req_stone", 0x101E5D0B, "movzx", "esi, word ptr [eax + 8]"),
    ("s2c_0433_call_194", 0x101E5D84, "mov", "edx, dword ptr [eax + 0x194]"),
    ("s2c_0433_call_198", 0x101E5D9C, "mov", "edx, dword ptr [eax + 0x198]"),
    ("s2c_0440_set_flag", 0x101E5DE3, "mov", "byte ptr [eax + 0x10], 1"),
    ("s2c_0440_call_160", 0x101E5E44, "mov", "eax, dword ptr [edx + 0x160]"),
    ("s2c_042f_cur_prog", 0x101E5E88, "movzx", "esi, word ptr [ecx + 6]"),
    ("s2c_042f_max_prog", 0x101E5EAC, "movzx", "esi, word ptr [eax + 8]"),
    ("s2c_042f_call_15c", 0x101E5F2F, "mov", "eax, dword ptr [edx + 0x15c]"),
    ("s2c_0904_camp_store", 0x101E606D, "mov", "byte ptr [ecx + 0x60], al"),
    ("s2c_0904_call_b4", 0x101E60D3, "mov", "eax, dword ptr [edx + 0xb4]"),
    ("s2c_0904_call_20c", 0x101E60FE, "mov", "eax, dword ptr [edx + 0x20c]"),
    ("s2c_0901_u16_store", 0x101E6C4E, "mov", "dword ptr [eax + 0x7c], edx"),
    ("s2c_0902_f32_store", 0x101E6D0D, "fstp", "dword ptr [ecx + 0x6c]"),
    ("build_gate_ac_min", 0x10291245, "cmp", "dword ptr [ebp - 8], 2"),
    ("build_gate_ac_max", 0x1029124B, "cmp", "dword ptr [ebp - 8], 3"),
    ("build_query_wood_ev", 0x10291341, "push", "0x504"),
    ("build_query_stone_ev", 0x10291365, "push", "0x4ff"),
    ("build_check_worker_prof", 0x102913D2, "cmp", "ecx, 2"),
    ("build_check_worker_lv1", 0x102913EE, "cmp", "eax, 1"),
    ("selector_check_ally_ac", 0x1029676D, "mov", "edx, dword ptr [eax + 0xac]"),
    ("selector_pick_repair_skill", 0x1029677F, "movzx", "edx, word ptr [ecx + 0xd]"),
    ("selector_fallback_common", 0x102967AB, "movzx", "edx, word ptr [ecx + 9]"),
    ("profbldg_lvup_mesh", 0x10256F34, "push", "0x10858be8"),
    ("profbldg_weapon_create", 0x102570B1, "push", "0x10858c10"),
]

VTABLE_ANCHORS = [
    ("SODM+0x44 (04/40)", 0x1087E664 + 0x44, 0x101E5DB0),
    ("SODM+0x48 (04/33)", 0x1087E664 + 0x48, 0x101E5CC0),
    ("SODM+0x4c (04/2f)", 0x1087E664 + 0x4C, 0x101E5E60),
    ("SODM+0x50 (04/34)", 0x1087E664 + 0x50, 0x101E5CC0),
    ("SODM+0x58 (09/04)", 0x1087E664 + 0x58, 0x101E6030),
    ("SODM+0x6c (09/02)", 0x1087E664 + 0x6C, 0x101E6CD0),
    ("SODM+0x74 (09/01)", 0x1087E664 + 0x74, 0x101E6C10),
    ("SODM+0xbc (04/31)", 0x1087E664 + 0xBC, 0x101E8490),
    ("SODM+0xe8 (0e/0b)", 0x1087E664 + 0xE8, 0x101E8F50),
    ("Build+0xac (CanRepair)", 0x1088CE34 + 0xAC, 0x10291230),
    ("Build+0xb4 (SetCamp)", 0x1088CE34 + 0xB4, 0x10291020),
    ("Build+0x150 (SetBuildState)", 0x1088CE34 + 0x150, 0x10291510),
    ("Build+0x15c (SetProgress)", 0x1088CE34 + 0x15C, 0x10291660),
    ("Build+0x160 (SetHpRepairMode)", 0x1088CE34 + 0x160, 0x10291720),
    ("Build+0x178 (OnHpUpdate)", 0x1088CE34 + 0x178, 0x10291830),
    ("Build+0x194 (SetReqWood)", 0x1088CE34 + 0x194, 0x102917F0),
    ("Build+0x198 (SetReqStone)", 0x1088CE34 + 0x198, 0x10291810),
    ("Build+0x20c (OnCampNonZero)", 0x1088CE34 + 0x20C, 0x102929E0),
    ("Build+0x210 (OnHpZero)", 0x1088CE34 + 0x210, 0x10292AA0),
    ("ProfBldg+0x144 (LvUpFx)", 0x1087F424 + 0x144, 0x10256EC0),
    ("ProfBldg+0x180 (AttachWeapon)", 0x1087F424 + 0x180, 0x10257010),
    ("NeutralTower+0x144 (Init)", 0x1088831C + 0x144, 0x1025B330),
]


def main() -> int:
    dll_sha = sha256_file(DLL_PATH)
    res_sha = sha256_file(RES_PATH)
    idx_sha = sha256_file(IDX_PATH)
    hashes_ok = (
        dll_sha == EXPECTED_DLL_SHA256
        and res_sha == EXPECTED_RES_SHA256
        and idx_sha == EXPECTED_IDX_SHA256
    )
    if not hashes_ok:
        raise RuntimeError("Baseline SHA256 mismatch!")

    pe = PeImage(DLL_PATH)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    insn_results = []
    insn_pass = 0
    for name, va, exp_mn, exp_op in INSTRUCTION_ANCHORS:
        mn, op, raw_hex = pe.disasm_one(md, va)
        ok = (mn == exp_mn and op == exp_op)
        if ok:
            insn_pass += 1
        insn_results.append(
            {
                "name": name,
                "va": hex(va),
                "expected": f"{exp_mn} {exp_op}",
                "actual": f"{mn} {op}",
                "bytes": raw_hex,
                "ok": ok,
            }
        )

    vt_results = []
    vt_pass = 0
    for name, slot_va, exp_fn in VTABLE_ANCHORS:
        actual_fn = pe.read_u32(slot_va)
        ok = actual_fn == exp_fn
        if ok:
            vt_pass += 1
        vt_results.append(
            {
                "name": name,
                "slot_va": hex(slot_va),
                "expected": hex(exp_fn),
                "actual": hex(actual_fn),
                "ok": ok,
            }
        )

    # Verify archive tables
    arch = PairedArchive(RES_PATH, IDX_PATH)
    _, _, raw_pl = arch.read_by_name("ProfessionLevel.tbl32")
    _, _, raw_sk = arch.read_by_name("SkillBase.tbl32")
    _, _, raw_st = arch.read_by_name("SkillTarget.tbl32")
    _, _, raw_npc = arch.read_by_name("NpcBase.tbl32")
    _, _, raw_sbb = arch.read_by_name("SceneBuildBase.tbl32")
    arch.close()

    worker_row = next(r for r in parse_tblx_rows(raw_pl)["rows"] if r.get("id") == 2 and r.get("level") == 1)
    skill15_row = next(r for r in parse_tblx_rows(raw_sk)["rows"] if r.get("ID") == 15)
    target10_row = next(r for r in parse_tblx_rows(raw_st)["rows"] if r.get("baseID") == 10)
    npc_rows = {r["ID"]: r for r in parse_tblx_rows(raw_npc)["rows"]}
    sbb_rows = parse_tblx_rows(raw_sbb)["rows"]

    table_checks = {
        "worker_skillRepairBuilding_is_15": worker_row.get("skillRepairBuilding") == 15,
        "skill15_name_and_target10": (
            skill15_row.get("SkillName") == "筑城之术" and skill15_row.get("target") == 10
        ),
        "skillTarget10_ally_relation": target10_row.get("targetRelation") == "1",
        "npc_towers_present": all(k in npc_rows for k in (12000, 12001, 12002)),
        "npc_prof_upgrade_pairs_present": all(
            a in npc_rows and b in npc_rows
            for a, b in [(11000, 11001), (11002, 11003), (11004, 11005), (11006, 11007), (11008, 11009)]
        ),
        "npc_unbuilt_pairs_present": all(
            a in npc_rows and b in npc_rows
            for a, b in [(17001, 17000), (17003, 17002), (17004, 17005), (17009, 17007), (17010, 17008), (17013, 17012), (18002, 18000)]
        ),
        "sceneBuildBase_3_rows_present": len(sbb_rows) == 3,
    }

    report = {
        "schema_version": 1,
        "kind": "myhero_g4_build_protocol_recovery",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "engine_core_sha256": dll_sha,
            "resource_data_sha256": res_sha,
            "data_index_sha256": idx_sha,
            "hashes_verified": hashes_ok,
        },
        "summary": {
            "instruction_anchors_passed": insn_pass,
            "instruction_anchors_total": len(INSTRUCTION_ANCHORS),
            "vtable_anchors_passed": vt_pass,
            "vtable_anchors_total": len(VTABLE_ANCHORS),
            "table_checks_all_passed": all(table_checks.values()),
        },
        "instruction_anchors": insn_results,
        "vtable_anchors": vt_results,
        "table_checks": table_checks,
        "evidence_boundaries": {
            "static_binary_proven": [
                "Team wood/stone pool updated by S2C 0e/0c (6B), 0e/0d (6B), and 0e/0b (19B) in GamePro_Main Fam 0x0E.",
                "Building resource requirements set by S2C 04/33 and 04/34 (10B, identical SODM handler 0x101e5cc0).",
                "Building progress bar set by S2C 04/2f (10B, SODM+0x4c 0x101e5e60), forcing Build+0x1ac=3 when max_progress>0.",
                "Building HP-repair mode enabled by S2C 04/40 (6B, SODM+0x44 0x101e5db0), switching progress bar to HP/MaxHP.",
                "NPC/tower camp and material switch driven by S2C 09/04 (7B, SODM+0x58 0x101e6030 -> Build+0xb4 & +0x20c).",
                "Worker Lv1 skill selector (0x10296735) picks skillRepairBuilding=15 (筑城之术) ONLY when targeting an ally NPC whose Build::+0xac (0x10291230) returns true (2 <= Build+0x1ac <= 3).",
                "Carried resource hitting an ally building (OnResHitAllyBuilding 0x100a10d0) sends C2S 04/13 (20B, sub-kind 1) or C2S 04/3e (19B, sub-kind 2).",
                "ProfessionBuilding::+0x144 (0x10256ec0) plays cj_use_buildlvup.mesh ('up') upon building creation/upgrade spawn.",
            ],
            "local_policy_required_for_server": [
                "Exact wood/stone cost per building/upgrade (e.g. Lv1->Lv2 profession building, gate, bridge, ladder, springboard) is server-authoritative and not in client tables.",
                "Exact progress increment per Skill 15 hammer hit and HP repair per hit are server-authoritative.",
                "Exact resource yield added to team wood/stone pool when C2S 04/13 or 04/3e arrives.",
            ],
            "unknown_or_unverified_runtime": [
                "SceneBuildBase.tbl32 has 3 rows in archive but no EngineCore.dll literal consumer was found; do not assume it drives live battlefield building costs.",
                "Exact semantics of 0e/0b fields at offsets +11 and +15 (passed to SODM+0x17c) require further tracing before using non-zero values.",
                "Runtime visual confirmation on original client for C2S 04/13, C2S 04/3e, Skill 15 cast, and 04/2f->04/06->04/05 building upgrade has NOT been performed yet.",
            ],
        },
    }

    out_path = WORKSPACE / "artifacts/reports/myhero_build_protocol_20261201.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"OK: insns={insn_pass}/{len(INSTRUCTION_ANCHORS)}, "
        f"vtables={vt_pass}/{len(VTABLE_ANCHORS)}, "
        f"tables={all(table_checks.values())}"
    )
    print(f"Wrote {out_path}")
    if insn_pass != len(INSTRUCTION_ANCHORS) or vt_pass != len(VTABLE_ANCHORS) or not all(table_checks.values()):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
