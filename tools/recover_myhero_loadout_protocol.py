#!/usr/bin/env python3
"""Static verifier for the MyHero battle loadout (profession/weapon/skill) protocol.

Pure read-only static verification against:
  1. Legacy ``EngineCore.dll`` (SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``)
  2. Exported battle catalog ``artifacts/runtime/myhero_battle_catalog.v1.json``
  3. Shipped v3 ``Resource.data`` + ``Data.index.txt`` via ``PairedArchive``
  4. ``server/myhero_loadout_codec.py`` round-trip checks

Never executes any PE, never touches Flash, never accesses network, and never
modifies existing files (writes only when ``--json-out`` is passed).

Pure ASCII source file (GBK strings expressed with unicode escapes).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server import myhero_loadout_codec as lc  # noqa: E402
from tools.probe_myhero_scene_assets import PairedArchive  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

DEFAULT_DLL = REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3_DIR = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_CATALOG = REPO_ROOT / "artifacts" / "runtime" / "myhero_battle_catalog.v1.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

#: (va, expected_hex, claim)
INSTRUCTION_ANCHORS: tuple[tuple[int, str, str], ...] = (
    # ---- S2C 07/0c: ProfessionSyncCommand -----------------------------------
    (0x100B5C8E, "8b0db4ab9c10", "GamePro_Main::fam07 cmd 0x0c loads SceneObjectDataManager"),
    (0x100B5C96, "8b427c", "GamePro_Main::fam07 cmd 0x0c calls SODM+0x7c (0x101e64f0)"),
    (0x100B5C9C, "e9b1030000", "GamePro_Main::fam07 cmd 0x0c returns after SODM+0x7c"),
    (0x101E64FE, "8b4802", "SODM::07/0c reads u32 char_id at wire[2..5]"),
    (0x101E6547, "8a4806", "SODM::07/0c reads u8 profession_id at wire[6]"),
    (0x101E654A, "888a80000000", "SODM::07/0c writes profession_id to stCharacterData+0x80"),
    (0x101E6556, "8a4807", "SODM::07/0c reads u8 profession_level at wire[7]"),
    (0x101E6559, "888a81000000", "SODM::07/0c writes profession_level to stCharacterData+0x81"),
    (0x101E6569, "83f833", "SODM::07/0c checks profession_id == 0x33 (Zombie special flag +0x87=1)"),
    (0x101E65D4, "8b8204030000", "SODM::07/0c calls live actor vtable+0x304 (OnProfessionChanged)"),
    (0x101E65E4, "8b8294020000", "SODM::07/0c calls live actor vtable+0x294 (UpdateWeapon)"),
    (0x101E10F7, "c6808000000000", "SODM+0x18 (0e/2a & 0e/29) zeroes stCharacterData+0x80 (profession_id)"),
    (0x101E1101, "c6818100000000", "SODM+0x18 (0e/2a & 0e/29) zeroes stCharacterData+0x81 (profession_level)"),
    # ---- S2C 04/24: ActorEquipSyncCommand -----------------------------------
    (0x100B63F8, "8b0db4ab9c10", "GamePro_Main::fam04 cmd 0x24 loads SceneObjectDataManager"),
    (0x100B6400, "8b9084000000", "GamePro_Main::fam04 cmd 0x24 calls SODM+0x84 (0x101e6770)"),
    (0x100B6406, "53", "GamePro_Main::fam04 cmd 0x24 passes raw frame pointer"),
    (0x100B07D5, "807e0124", "GamePro_PrepareRoom::fam04 also accepts S2C 04/24"),
    (0x100B07E6, "8b9084000000", "GamePro_PrepareRoom::fam04 dispatches 04/24 to SODM+0x84"),
    (0x101E677E, "8b4802", "SODM::04/24 reads u32 char_id at wire[2..5]"),
    (0x101E6809, "0fb64806", "SODM::04/24 reads u8 count at wire[6]"),
    (0x101E6819, "6bd203", "SODM::04/24 entry stride is 3 bytes"),
    (0x101E681F, "8d4c1007", "SODM::04/24 entry array starts at wire[7]"),
    (0x101E6829, "0fb602", "SODM::04/24 reads u8 equip_pos at entry[0]"),
    (0x101E682F, "817db482000000", "SODM::04/24 switch upper bound is equip_pos <= 0x82 (130)"),
    (0x101E683F, "0fb691bc6a1e10", "SODM::04/24 equip_pos index table at 0x101e6abc"),
    (0x101E6846, "ff24958c6a1e10", "SODM::04/24 equip_pos jump table at 0x101e6a8c"),
    (0x101E6850, "668b4801", "SODM::04/24 equip_pos=129 (0x81) reads u16 item_id at entry[1..2]"),
    (0x101E6854, "66894dce", "SODM::04/24 equip_pos=129 stores item_id into local slot +0x02 (-> +0xee)"),
    (0x101E6860, "668b4201", "SODM::04/24 equip_pos=130 (0x82) reads u16 item_id at entry[1..2]"),
    (0x101E6864, "668945d0", "SODM::04/24 equip_pos=130 stores item_id into local slot +0x04 (-> +0xf0)"),
    (0x101E68F7, "0fb791ee000000", "SODM::04/24 compares new RightWeaponObj against stCharacterData+0xee"),
    (0x101E698F, "81c1ec000000", "SODM::04/24 copies full 22B equip snapshot into stCharacterData+0xec..+0x100"),
    (0x101E6A1C, "8b908c020000", "SODM::04/24 calls live actor vtable+0x28c on armor change"),
    (0x101E6A36, "8b8294020000", "SODM::04/24 calls live actor vtable+0x294 on weapon/shield change"),
    (0x101E6A6C, "837dbc06", "SODM::04/24 checks GameProcType == 6"),
    (0x101E6A7A, "8b9004030000", "SODM::04/24 calls live actor vtable+0x304 in GamePro_Main or on change"),
    # ---- Character spawn & weapon attachment chain --------------------------
    (0x1021A267, "e8f4bb0800", "Character ctor invokes 0x102a5e60 for initial model & equipment build"),
    (0x102A5EA0, "8b828c020000", "Character::0x102a5e60 calls vtable+0x28c (0x10227110) on spawn"),
    (0x102271A6, "e865250000", "Character+0x28c calls ResetModel (0x10229710)"),
    (0x102271C6, "8b8294020000", "Character+0x28c calls vtable+0x294 (UpdateWeapon 0x10227420)"),
    (0x102271DC, "8b8298020000", "Character+0x28c calls vtable+0x298 (UpdateArmor 0x10227a30)"),
    (0x102274D0, "0fb780ee000000", "Character+0x294 reads u16 weapon item_id from stCharacterData+0xee"),
    (0x10227508, "68c0b18510", "Character+0x294 looks up weapon item_id in tableItemBase"),
    (0x10227553, "0fb788f0000000", "Character+0x294 reads u16 shield item_id from stCharacterData+0xf0"),
    (0x10227638, "68e0b18510", "Character+0x294 attaches weapon ItemBase.objfile (+0x36) to RightWeaponObj"),
    (0x1022774E, "6810b28510", "Character+0x294 attaches shield ItemBase.objfile (+0x36) to LeftShieldObj"),
    (0x10227883, "83bda8feffff06", "Character+0x294 empty-weapon fallback requires GameProcType == 6"),
    (0x102278A9, "83f901", "Character+0x294 empty-weapon fallback applies ONLY to profession_id == 1 (Villager)"),
    (0x102278B2, "6840b28510", "Character+0x294 Villager fallback attaches hardcoded Wepon_shuzhi_Z_01.jbo"),
    (0x102279F4, "e8b72e0000", "Character+0x294 calls 0x1022a8b0 to attach ProfessionPendant on hipboneObj"),
    (0x102283C7, "8a8080000000", "Character::GetProfessionID (+0x36c) returns stCharacterData+0x80"),
    (0x102283F7, "8a8081000000", "Character::GetProfessionLevel (+0x370) returns stCharacterData+0x81"),
    # ---- MainPlayer profession -> tableProfessionLevel -> SkillManager ------
    (0x1029F3FA, "e8712df8ff", "MainPlayer+0x304 calls Character::0x10222170"),
    (0x1029F415, "e82671ffff", "MainPlayer+0x304 calls MainPlayer::UserSelectSkill (0x10296540)"),
    (0x1029F41D, "e88e74ffff", "MainPlayer+0x304 calls MainPlayer charge skill selector (0x102968b0)"),
    (0x10296650, "68106a8510", "MainPlayer::UserSelectSkill looks up (prof_id, prof_level) in tableProfessionLevel"),
    (0x10296729, "0fb7510b", "UserSelectSkill reads tableProfessionLevel.skillLockUser (+0x0b)"),
    (0x1029677F, "0fb7510d", "UserSelectSkill reads tableProfessionLevel.skillRepairBuilding (+0x0d)"),
    (0x102967AB, "0fb75109", "UserSelectSkill reads tableProfessionLevel.skillCommonNoLock (+0x09)"),
    (0x1029682C, "8b4210", "UserSelectSkill selects active skill via SkillManager+0x10 (0x100de150)"),
    (0x10296B55, "0fb7480f", "Charge selector reads tableProfessionLevel.skillChargeNoLock (+0x0f)"),
    (0x10296B75, "8b5008", "Charge selector calls SkillManager+0x08 (MainPlayerReadytoUseSkill 0x100d9690)"),
    # ---- S2C 08/03 & 08/04: SkillManager learned skill list -----------------
    (0x100B74CD, "663b4f02", "GamePro_Main::fam08 cmd 0x03 reads u16 count at wire[2..3]"),
    (0x100B74E9, "8d14c500000000", "GamePro_Main::fam08 cmd 0x03 computes index * 8"),
    (0x100B74F0, "2bd0", "GamePro_Main::fam08 cmd 0x03 subtracts index -> 7-byte entry stride"),
    (0x100B74F2, "0fb65c3a06", "GamePro_Main::fam08 cmd 0x03 reads u8 skill_level at entry+2 (wire[6+7*i])"),
    (0x100B74FA, "0fb74004", "GamePro_Main::fam08 cmd 0x03 reads u16 skill_id at entry+0 (wire[4+7*i])"),
    (0x100B7500, "8b5240", "GamePro_Main::fam08 cmd 0x03 calls SkillManager+0x40 (0x100db4d0)"),
    (0x100B7519, "0fb75702", "GamePro_Main::fam08 cmd 0x04 reads u16 skill_id at wire[2..3]"),
    (0x100B751F, "8b4044", "GamePro_Main::fam08 cmd 0x04 calls SkillManager+0x44 (0x100db590)"),
    (0x100DB4D9, "668b4508", "SkillManager+0x40 takes u16 skill_id arg1"),
    (0x100DB4DD, "8a550c", "SkillManager+0x40 takes u8 skill_level arg2"),
    (0x100D96C1, "e83a210000", "MainPlayerReadytoUseSkill calls 0x100db800 (HasSkill in SkillManager+0x0c)"),
    (0x100DB80E, "e85d330000", "HasSkill validates skill_id in tableSkillBase via 0x100deb70"),
    (0x100DB845, "66390e", "HasSkill matches u16 skill_id against SkillManager+0x0c vector"),
    (0x100DB84A, "807e0201", "HasSkill requires learned entry skill_level == 1"),
    (0x100DB878, "be01000000", "HasSkill sets SkillLastError = 1 when skill is missing from 08/03 list"),
    (0x100DFC12, "68c8438610", "SkillLastError=1 logs 'SetSkillLastError: not learned' (GBK)"),
    (0x100DEBB6, "6860df8510", "SkillManager::0x100deb70 queries tableSkillBase"),
    # ---- Disambiguation: live C2S 0e/5e, 0e/60, 0e/62 are SendPlayerAction --
    (0x10030504, "c64424040e", "0x100304fb builds C2S 0e/5e (SendPlayerAction, 2B)"),
    (0x10030509, "c64424055e", "0x100304fb writes cmd 0x5e (player action/emote, NOT profession)"),
    (0x10030525, "c644240560", "0x10030517 writes cmd 0x60 (player action/emote, NOT profession)"),
    (0x10030541, "c644240562", "0x10030533 writes cmd 0x62 (player action/emote, NOT profession)"),
    (0x10030559, "6888d98510", "0x100304fb..0x1003054e belong to SendPlayerAction (log 'SendPlayerAction(NULL)')"),
)

#: (va, expected_bytes, description)
STRING_ANCHORS: tuple[tuple[int, bytes, str], ...] = (
    (0x1085B1C0, b"tableItemBase\x00", "Character+0x294 item lookup table name"),
    (0x1085B1E0, b"RightWeaponObj\x00", "Character+0x294 right-hand weapon attach locator"),
    (0x1085B210, b"LeftShieldObj\x00", "Character+0x294 left-hand shield attach locator"),
    (0x1085B240, b"Wepon_shuzhi_Z_01.jbo\x00", "Villager empty-weapon fallback model"),
    (0x10856A10, b"tableProfessionLevel\x00", "MainPlayer::UserSelectSkill profession table name"),
    (0x1085DF60, b"tableSkillBase\x00", "SkillManager::0x100deb70 skill table name"),
    (
        0x108643C8,
        b"SetSkillLastError: " + "\u6ca1\u5b66".encode("gbk") + b"\x00",
        "SkillLastError=1 string emitted when skill is absent from S2C 08/03",
    ),
    (0x1085D988, b"SendPlayerAction(NULL)\x00", "Owner of C2S 0e/5a, 0e/5c, 0e/5e, 0e/60, 0e/62"),
)

#: (class_name, vtable_va, {slot_offset: expected_fn_va})
VTABLE_CHECKS: tuple[tuple[str, int, dict[int, int]], ...] = (
    (
        "GamePro_Main",
        0x10861CCC,
        {0x18: 0x100B5BF0, 0x1C: 0x100B6110, 0x20: 0x100B8110, 0x2C: 0x100B7300},
    ),
    (
        "SceneObjectDataManager",
        0x1087E664,
        {0x18: 0x101E0FD0, 0x7C: 0x101E64F0, 0x84: 0x101E6770},
    ),
    (
        "SkillManager",
        0x108646CC,
        {0x08: 0x100D9690, 0x10: 0x100DE150, 0x14: 0x100DF490, 0x40: 0x100DB4D0, 0x44: 0x100DB590},
    ),
    (
        "Character",
        0x1087E91C,
        {
            0x28C: 0x10227110,
            0x294: 0x10227420,
            0x298: 0x10227A30,
            0x304: 0x10222170,
            0x36C: 0x102283B0,
            0x370: 0x102283E0,
        },
    ),
    (
        "MainPlayer",
        0x1088DF8C,
        {
            0x28C: 0x10227110,
            0x294: 0x10227420,
            0x298: 0x10227A30,
            0x304: 0x1029F3F0,
            0x36C: 0x102283B0,
            0x370: 0x102283E0,
        },
    ),
)

#: Expected switch target VA per valid equip_pos in SODM::04/24 (0x101e6abc / 0x101e6a8c).
EQUIP_POS_SWITCH_TARGETS: dict[int, tuple[int, int]] = {
    0: (0x101E686A, 0xEC),
    1: (0x101E6877, 0xF2),
    2: (0x101E6884, 0xF4),
    3: (0x101E6891, 0xF6),
    4: (0x101E689E, 0xF8),
    5: (0x101E68AB, 0xFA),
    6: (0x101E68B8, 0xFC),
    7: (0x101E68C5, 0xFE),
    8: (0x101E68D2, 0x100),
    129: (0x101E684D, 0xEE),
    130: (0x101E685D, 0xF0),
}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_dll(dll_path: Path) -> dict[str, Any]:
    sha = _sha256(dll_path)
    img = PeImage(dll_path)
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    insn_items: list[dict[str, Any]] = []
    insn_failed = 0
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        actual = img.read(va, len(expected_hex) // 2)
        ins = next(md.disasm(actual, va), None)
        ok = actual.hex() == expected_hex
        if not ok:
            insn_failed += 1
        insn_items.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected_hex,
                "actual": actual.hex(),
                "insn": f"{ins.mnemonic} {ins.op_str}".strip() if ins else "",
                "ok": ok,
                "claim": claim,
            }
        )

    str_items: list[dict[str, Any]] = []
    str_failed = 0
    for va, expected_bytes, claim in STRING_ANCHORS:
        actual = img.read(va, len(expected_bytes))
        ok = actual == expected_bytes
        if not ok:
            str_failed += 1
        str_items.append(
            {
                "va": f"0x{va:08x}",
                "expected_hex": expected_bytes.hex(),
                "actual_hex": actual.hex(),
                "ok": ok,
                "claim": claim,
            }
        )

    vtable_items: list[dict[str, Any]] = []
    vtable_failed = 0
    for cls_name, vt_va, slots in VTABLE_CHECKS:
        slot_res: dict[str, Any] = {}
        for off, exp_fn in slots.items():
            act_fn = img.dword(vt_va + off)
            ok = act_fn == exp_fn
            if not ok:
                vtable_failed += 1
            slot_res[f"+0x{off:x}"] = {
                "expected": f"0x{exp_fn:08x}",
                "actual": f"0x{act_fn:08x}",
                "ok": ok,
            }
        vtable_items.append({"class": cls_name, "vtable": f"0x{vt_va:08x}", "slots": slot_res})

    # Verify all 131 entries (0..0x82) of SODM::04/24 equip_pos switch table
    switch_items: list[dict[str, Any]] = []
    switch_failed = 0
    for pos in range(0x83):
        slot = img.read(0x101E6ABC + pos, 1)[0]
        target = img.dword(0x101E6A8C + slot * 4)
        if pos in EQUIP_POS_SWITCH_TARGETS:
            exp_target, sod_off = EQUIP_POS_SWITCH_TARGETS[pos]
            ok = target == exp_target and lc.EQUIP_POS_TO_SOD_OFFSET.get(pos) == sod_off
            if not ok:
                switch_failed += 1
            switch_items.append(
                {
                    "equip_pos": pos,
                    "equip_pos_hex": f"0x{pos:02x}",
                    "sod_offset": f"+0x{sod_off:x}",
                    "expected_target": f"0x{exp_target:08x}",
                    "actual_target": f"0x{target:08x}",
                    "ok": ok,
                }
            )
        else:
            if target != 0x101E68DD:
                switch_failed += 1
                switch_items.append(
                    {
                        "equip_pos": pos,
                        "equip_pos_hex": f"0x{pos:02x}",
                        "expected_target": "0x101e68dd",
                        "actual_target": f"0x{target:08x}",
                        "ok": False,
                    }
                )

    return {
        "path": str(dll_path),
        "sha256": sha,
        "sha256_matches_expected": sha == EXPECTED_DLL_SHA256,
        "image_base": f"0x{img.image_base:08x}",
        "instruction_anchors": {
            "total": len(insn_items),
            "failed": insn_failed,
            "items": insn_items,
        },
        "string_anchors": {
            "total": len(str_items),
            "failed": str_failed,
            "items": str_items,
        },
        "vtable_checks": {
            "failed": vtable_failed,
            "classes": vtable_items,
        },
        "equip_pos_switch_04_24": {
            "table_va": "0x101e6abc",
            "jump_table_va": "0x101e6a8c",
            "failed": switch_failed,
            "handled_positions": switch_items,
        },
    }


def verify_catalog_and_assets(catalog_path: Path, v3_dir: Path) -> dict[str, Any]:
    cat = json.loads(catalog_path.read_text(encoding="utf-8"))
    prof_rows = {
        (r["id"], r["level"]): r for r in cat["tables"]["ProfessionLevel.tbl32"]["rows"]
    }
    equip_rows = {r["ID"]: r for r in cat["tables"]["EquipBase.tbl32"]["rows"]}
    skill_rows = {
        (r["ID"], r["baseLevel"]): r for r in cat["tables"]["SkillBase.tbl32"]["rows"]
    }

    arc = PairedArchive(v3_dir / "Resource.data", v3_dir / "Data.index.txt")
    try:
        ib_hit = arc.read_by_name("ItemBase.tbl32")
        if ib_hit is None:
            raise RuntimeError("ItemBase.tbl32 missing from v3 archive")
        item_rows = {r["id"]: r for r in parse_tblx_rows(ib_hit[2])["rows"]}

        presets_report: list[dict[str, Any]] = []
        failed = 0
        for preset in lc.VERIFIED_BASE_PRESETS.values():
            prow = prof_rows.get((preset.profession_id, preset.profession_level))
            w_equip = equip_rows.get(preset.weapon_item_id) if preset.weapon_item_id else None
            w_item = item_rows.get(preset.weapon_item_id) if preset.weapon_item_id else None
            s_equip = equip_rows.get(preset.shield_item_id) if preset.shield_item_id else None
            s_item = item_rows.get(preset.shield_item_id) if preset.shield_item_id else None

            w_jbo_hit = arc.read_by_name(preset.weapon_jbo) if preset.weapon_jbo else None
            s_jbo_hit = arc.read_by_name(preset.shield_jbo) if preset.shield_jbo else None

            skills_verified = []
            skills_ok = True
            for sid in preset.skill_ids:
                srow = skill_rows.get((sid, preset.skill_level))
                ok_s = srow is not None
                if not ok_s:
                    skills_ok = False
                skills_verified.append(
                    {
                        "skill_id": sid,
                        "base_level": preset.skill_level,
                        "present": ok_s,
                        "skill_name": srow["SkillName"] if srow else None,
                        "cold_time_ms": srow["coldTimeInMsc"] if srow else None,
                        "global_cd_ms": srow["GlobalCDTime"] if srow else None,
                        "attack_radius": srow["attackRadius"] if srow else None,
                        "attack_range": srow["attackRange"] if srow else None,
                        "max_target_num": srow["maxTargetNum"] if srow else None,
                        "skill_word_name": srow["SkillWordName"] if srow else None,
                        "release_effect": srow["ReleaseEffect"] if srow else None,
                        "hit_effect": srow["HitEffect"] if srow else None,
                    }
                )

            prof_ok = prow is not None
            if preset.weapon_item_id:
                weapon_ok = (
                    w_equip is not None
                    and w_equip["professionID"] == preset.profession_id
                    and w_equip["professionLevel"] == preset.profession_level
                    and w_equip["equipPos"] == lc.EQUIP_POS_RIGHT_WEAPON
                    and w_item is not None
                    and w_item["objfile"] == preset.weapon_jbo
                    and w_jbo_hit is not None
                )
            else:
                weapon_ok = w_jbo_hit is not None

            if preset.shield_item_id:
                shield_ok = (
                    s_equip is not None
                    and s_equip["professionID"] == preset.profession_id
                    and s_equip["professionLevel"] == preset.profession_level
                    and s_equip["equipPos"] == lc.EQUIP_POS_LEFT_SHIELD
                    and s_item is not None
                    and s_item["objfile"] == preset.shield_jbo
                    and s_jbo_hit is not None
                )
            else:
                shield_ok = True

            if prow is not None:
                prof_skill_set = {
                    v
                    for v in (
                        prow["skillCommonNoLock"],
                        prow["skillLockUser"],
                        prow["skillRepairBuilding"],
                        prow["skillChargeNoLock"],
                        prow["skillChargeLockBuilding"],
                    )
                    if v > 0
                }
                prof_skills_match = set(preset.skill_ids) == prof_skill_set
            else:
                prof_skills_match = False

            preset_ok = prof_ok and weapon_ok and shield_ok and skills_ok and prof_skills_match
            if not preset_ok:
                failed += 1

            presets_report.append(
                {
                    "preset": preset.name,
                    "ok": preset_ok,
                    "profession_id": preset.profession_id,
                    "profession_level": preset.profession_level,
                    "profession_name": prow["name"] if prow else None,
                    "profession_pendant": prow["ProfessionPendant"] if prow else None,
                    "weapon_item_id": preset.weapon_item_id,
                    "weapon_equip_pos": lc.EQUIP_POS_RIGHT_WEAPON if preset.weapon_item_id else None,
                    "weapon_name": w_item["name"] if w_item else None,
                    "weapon_jbo": preset.weapon_jbo,
                    "weapon_jbo_bytes": len(w_jbo_hit[2]) if w_jbo_hit else None,
                    "shield_item_id": preset.shield_item_id or None,
                    "shield_equip_pos": lc.EQUIP_POS_LEFT_SHIELD if preset.shield_item_id else None,
                    "shield_name": s_item["name"] if s_item else None,
                    "shield_jbo": preset.shield_jbo or None,
                    "shield_jbo_bytes": len(s_jbo_hit[2]) if s_jbo_hit else None,
                    "skills": skills_verified,
                    "profession_table_skills_match": prof_skills_match,
                }
            )
    finally:
        arc.close()

    return {
        "catalog_path": str(catalog_path),
        "data_index_sha256": cat.get("data_index_sha256"),
        "failed": failed,
        "recommended_preset": lc.WARRIOR_L1_PRESET.name,
        "presets": presets_report,
    }


def verify_codec_self_test() -> dict[str, Any]:
    main_frames = lc.build_actor_loadout_frames(
        1, lc.WARRIOR_L1_PRESET, is_main_player=True, include_shield=True
    )
    bot_frames = lc.build_actor_loadout_frames(
        0x70000001, lc.WARRIOR_L1_PRESET, is_main_player=False, include_shield=False
    )
    p_main = lc.decode_profession_sync(main_frames[0])
    e_main = lc.decode_actor_equip_sync(main_frames[1])
    s_main = lc.decode_skill_list_sync(main_frames[2])
    p_bot = lc.decode_profession_sync(bot_frames[0])
    e_bot = lc.decode_actor_equip_sync(bot_frames[1])
    rm_raw = lc.encode_skill_remove(3)
    rm_dec = lc.decode_skill_remove(rm_raw)

    ok = (
        p_main.encode() == main_frames[0]
        and (p_main.char_id, p_main.profession_id, p_main.profession_level) == (1, 3, 1)
        and e_main.encode() == main_frames[1]
        and e_main.items == (lc.EquipSlotItem(129, 11), lc.EquipSlotItem(130, 20))
        and s_main.encode() == main_frames[2]
        and [(x.skill_id, x.skill_level) for x in s_main.skills] == [(3, 1), (4, 1)]
        and p_bot.encode() == bot_frames[0]
        and (p_bot.char_id, p_bot.profession_id, p_bot.profession_level) == (0x70000001, 3, 1)
        and e_bot.encode() == bot_frames[1]
        and e_bot.items == (lc.EquipSlotItem(129, 11),)
        and rm_dec.skill_id == 3
        and rm_dec.encode() == rm_raw
    )
    return {
        "ok": ok,
        "sample_frames_hex": {
            "main_07_0c": main_frames[0].hex(),
            "main_04_24_with_shield": main_frames[1].hex(),
            "main_08_03": main_frames[2].hex(),
            "bot_07_0c": bot_frames[0].hex(),
            "bot_04_24_weapon_only": bot_frames[1].hex(),
            "skill_remove_08_04": rm_raw.hex(),
        },
    }


def build_report(dll_path: Path, catalog_path: Path, v3_dir: Path) -> dict[str, Any]:
    dll_res = verify_dll(dll_path)
    cat_res = verify_catalog_and_assets(catalog_path, v3_dir)
    codec_res = verify_codec_self_test()

    all_ok = (
        dll_res["sha256_matches_expected"]
        and dll_res["instruction_anchors"]["failed"] == 0
        and dll_res["string_anchors"]["failed"] == 0
        and dll_res["vtable_checks"]["failed"] == 0
        and dll_res["equip_pos_switch_04_24"]["failed"] == 0
        and cat_res["failed"] == 0
        and codec_res["ok"]
    )

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "tools/recover_myhero_loadout_protocol.py",
        "codec_module": "server/myhero_loadout_codec.py",
        "all_checks_passed": all_ok,
        "key_conclusions": {
            "profession_source_not_in_07_01": (
                "S2C 07/01 does NOT carry battle profession. Profession is stored in "
                "stCharacterData+0x80 (u8 profession_id) and +0x81 (u8 profession_level), "
                "zeroed by every 0e/2a and 0e/29 snapshot (0x101e10f7/0x101e1101), and set "
                "inside GamePro_Main (6) by S2C 07/0c (8B, 0x100b5c8e -> SODM+0x7c 0x101e64f0)."
            ),
            "weapon_and_equip_sync": (
                "S2C 04/24 (7 + 3*N B, 0x100b63f8 / 0x100b07d5 -> SODM+0x84 0x101e6770) "
                "writes a full 11-slot u16 equipment snapshot into stCharacterData+0xec..+0x100 "
                "(equipPos 129=0x81 -> +0xee RightWeaponObj, 130=0x82 -> +0xf0 LeftShieldObj). "
                "Character::vtable+0x294 (0x10227420) attaches ItemBase[+0xee].objfile to "
                "RightWeaponObj; when +0xee==0, ONLY Villager (id=1 in GamePro_Main) gets a "
                "hardcoded fallback (Wepon_shuzhi_Z_01.jbo at 0x102278b2), while all other "
                "professions clear weapon slots to empty string."
            ),
            "skill_activation_and_08_03": (
                "MainPlayer::UserSelectSkill (0x10296540) and charge selector (0x102968b0) "
                "read ProfessionLevel.tbl32 using (GetProfessionID(), GetProfessionLevel()) "
                "and immediately abort if profession_id/level are 0 (explaining why zero C2S 08/01 "
                "frames were sent previously). Furthermore, MainPlayerReadytoUseSkill (0x100d9690) "
                "calls 0x100db800, which requires (skill_id, level==1) to be present in "
                "SkillManager+0x0c (populated by S2C 08/03, 4+7*N B, 0x100b74c9 -> 0x100db4d0); "
                "otherwise it logs 'SetSkillLastError: not learned' (0x100dfc12)."
            ),
            "live_c2s_0e_5e_60_62_disambiguation": (
                "Observed C2S 0e/5e, 0e/60, 0e/62 (2B each) in gateway stderr_log are NOT "
                "profession list/select requests. Static verification at 0x100304fb..0x10030559 "
                "(log 'SendPlayerAction(NULL)') and RoomManager::0x1002ed90 (0e/59,5b,5d -> "
                "0x100305a0 -> Character+0x4e8; 0e/5f,61,63 -> 0x10030620 -> Character+0x4ec) "
                "proves they are player action/emote commands."
            ),
        },
        "recommended_minimal_loadout": {
            "preset": "warrior_l1",
            "profession_id": 3,
            "profession_level": 1,
            "profession_name": "\u6218\u58eb",
            "right_weapon": {
                "equip_pos": 129,
                "item_base_id": 11,
                "item_name": "\u957f\u5200",
                "objfile": "Wepon_changdao_Z_01.jbo",
            },
            "optional_left_shield": {
                "equip_pos": 130,
                "item_base_id": 20,
                "item_name": "\u76fe",
                "objfile": "Wepon_dunpai_Z_01.jbo",
            },
            "skills_for_08_03": [
                {"skill_id": 3, "skill_level": 1, "name": "\u6218\u58eb\u666e\u901a\u653b\u51fb"},
                {"skill_id": 4, "skill_level": 1, "name": "\u56de\u65cb\u65a9"},
            ],
            "note_on_attack_point": (
                "SkillBase.AttackPoint (e.g. 73.0 for skill 3) is recorded as table metadata "
                "only; final combat damage formula is server-side / combat-task scope and is "
                "NOT asserted here."
            ),
        },
        "minimal_integration_packet_order": [
            {
                "step": idx + 1,
                "description": step,
            }
            for idx, step in enumerate(lc.LOADOUT_INIT_ORDER)
        ],
        "wire_protocols": [
            {
                "direction": "S2C",
                "opcode": "07/0c",
                "name": "ProfessionSyncCommand",
                "length": "8B fixed",
                "dispatch_procedures": ["GamePro_Main (6) ONLY"],
                "handler": "0x100b5c8e -> SODM+0x7c (0x101e64f0)",
                "fields": [
                    {"offset": "0x00..0x01", "type": "u8[2]", "name": "header", "value": "07 0c"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                    {"offset": "0x06", "type": "u8", "name": "profession_id", "sod_offset": "+0x80"},
                    {"offset": "0x07", "type": "u8", "name": "profession_level", "sod_offset": "+0x81"},
                ],
            },
            {
                "direction": "S2C",
                "opcode": "04/24",
                "name": "ActorEquipSyncCommand",
                "length": "7 + 3 * count B",
                "dispatch_procedures": ["GamePro_PrepareRoom (5)", "GamePro_Main (6)"],
                "handler": "0x100b63f8 / 0x100b07d5 -> SODM+0x84 (0x101e6770)",
                "fields": [
                    {"offset": "0x00..0x01", "type": "u8[2]", "name": "header", "value": "04 24"},
                    {"offset": "0x02..0x05", "type": "u32_le", "name": "char_id"},
                    {"offset": "0x06", "type": "u8", "name": "count"},
                    {
                        "offset": "0x07 + 3*i",
                        "type": "u8",
                        "name": "equip_pos",
                        "valid_values": [0, 1, 2, 3, 4, 5, 6, 7, 8, 129, 130],
                    },
                    {"offset": "0x08 + 3*i .. 0x09 + 3*i", "type": "u16_le", "name": "item_base_id"},
                ],
            },
            {
                "direction": "S2C",
                "opcode": "08/03",
                "name": "SkillListSyncCommand",
                "length": "4 + 7 * count B",
                "dispatch_procedures": ["GamePro_Main (6) ONLY"],
                "handler": "0x100b74c9 -> SkillManager+0x40 (0x100db4d0)",
                "fields": [
                    {"offset": "0x00..0x01", "type": "u8[2]", "name": "header", "value": "08 03"},
                    {"offset": "0x02..0x03", "type": "u16_le", "name": "count"},
                    {"offset": "0x04 + 7*i .. 0x05 + 7*i", "type": "u16_le", "name": "skill_id"},
                    {"offset": "0x06 + 7*i", "type": "u8", "name": "skill_level"},
                    {
                        "offset": "0x07 + 7*i .. 0x0a + 7*i",
                        "type": "u32_le",
                        "name": "u32_at_03",
                        "status": "unread_by_client_preserved_as_0",
                    },
                ],
            },
            {
                "direction": "S2C",
                "opcode": "08/04",
                "name": "SkillRemoveCommand",
                "length": "4B fixed",
                "dispatch_procedures": ["GamePro_Main (6) ONLY"],
                "handler": "0x100b7513 -> SkillManager+0x44 (0x100db590)",
                "fields": [
                    {"offset": "0x00..0x01", "type": "u8[2]", "name": "header", "value": "08 04"},
                    {"offset": "0x02..0x03", "type": "u16_le", "name": "skill_id"},
                ],
            },
        ],
        "unknowns_and_unverified_items": [
            "S2C 08/03 per-entry trailing 4 bytes (entry[3..6], u32_at_03) are skipped by 0x100b74c9 (7B stride); semantic meaning unknown, encoded as 0 and preserved verbatim on decode.",
            "S2C 04/24 armor slots equip_pos 0..8 exact cosmetic slot labels (head/hair/body/etc.) beyond their stCharacterData+0xec/+0xf2..+0x100 offsets were not needed for weapon init and are kept as neutral SLOT_0..SLOT_8.",
            "In-battle profession switching C2S packet (e.g., picking up a profession hat from a map building) and backpack C2S equip/unequip item packets are out of scope for minimal initial loadout.",
            "S2C 07/13 (Arsenal/Armoury unlocked profession UI list, 0x100ba3f0) and S2C 07/14 (ChallengeProfessionSuccess, 0x100ba4b0) are out-of-battle UI commands and not required for battle 501 profession/weapon/skill init.",
            "PassiveSkill / Talent protobuf packets (PassiveSkillBinary) are not required for basic normal/charge attacks and were not modeled.",
            "NOT dynamically verified in a live client yet (pure static analysis; root gateway/battle_service integration and live test are required before claiming playable).",
        ],
        "dll_verification": dll_res,
        "catalog_and_asset_verification": cat_res,
        "codec_self_test": codec_res,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify MyHero battle loadout protocol statically.")
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--v3-dir", type=Path, default=DEFAULT_V3_DIR)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.catalog, args.v3_dir)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    print(
        f"all_checks_passed={report['all_checks_passed']} "
        f"insn={report['dll_verification']['instruction_anchors']['total']}"
        f"/{report['dll_verification']['instruction_anchors']['failed']}fail "
        f"str={report['dll_verification']['string_anchors']['total']}"
        f"/{report['dll_verification']['string_anchors']['failed']}fail "
        f"vt_fail={report['dll_verification']['vtable_checks']['failed']} "
        f"sw_fail={report['dll_verification']['equip_pos_switch_04_24']['failed']} "
        f"cat_fail={report['catalog_and_asset_verification']['failed']} "
        f"codec_ok={report['codec_self_test']['ok']}"
    )
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
