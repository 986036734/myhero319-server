"""Static recovery and anchor verification tool for MyHero ground weapon pickup protocol.

Read-only static analysis against legacy ``EngineCore.dll`` and v3 TBL32/asset archives:
- Verifies SHA256 (``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``)
  and ``ImageBase = 0x10000000`` on both ``EngineCore.dll`` copies.
- Verifies byte-exact x86 instruction anchors, switch tables, vtable slots,
  string/float constants, and call-site exclusivity (E/X-key pickup vs Q/V separate
  ``08/1c``, zero proximity auto-pickup) via ``PeImage`` + ``Capstone``.
- Reads v3 ``ItemBase.tbl32``, ``EquipBase.tbl32``, ``ProfessionLevel.tbl32``, and
  verifies ``.jbo`` / ``.osm`` asset records via ``PairedArchive`` + ``parse_tblx_rows``.
- Exercises pure-data round-trips on ``server/myhero_world_pickup_codec.py``.
- Writes ``artifacts/reports/gemini_world_pickup_protocol_20261201.json`` when
  ``--write-report`` is passed.

Does NOT execute any PE/Lua/Flash binary, start/stop services, or access network/DB.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Dict, List, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_loadout_codec import (  # noqa: E402
    VILLAGER_L1_PRESET,
    WARRIOR_L1_PRESET,
    WORKER_L1_PRESET,
)
from server.myhero_world_pickup_codec import (  # noqa: E402
    AXE_WORKER_SPEC,
    LONGSWORD_WARRIOR_SPEC,
    OBJECT_KIND_NON_CHARACTER,
    build_weapon_pickup_transition_plan,
    decode_add_non_character,
    decode_attach_building_weapon,
    decode_carry_pickup_request,
    decode_pickup_carry_release,
    decode_remove_non_character,
    encode_attach_building_weapon,
    encode_carry_pickup_request,
    encode_pickup_carry_release,
    encode_remove_non_character,
    make_visible_ground_weapon_spawn,
)
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

EXPECTED_DLL_SHA256 = (
    "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
)
EXPECTED_IMAGE_BASE = 0x10000000

DLL_PATHS: Tuple[Path, ...] = (
    REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll",
    REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll",
)
V3_DIR = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT_PATH = (
    REPO_ROOT / "artifacts" / "reports" / "gemini_world_pickup_protocol_20261201.json"
)

# Exact byte anchors verified directly against EngineCore.dll (ImageBase 0x10000000)
INSTRUCTION_ANCHORS: Tuple[Tuple[int, str, str], ...] = (
    (0x100B6157, "0fb64301", "GamePro_Main::fam04 loads cmd byte [ebx+1]"),
    (
        0x100822E7,
        "8b0db4ab9c108b118b423057ffd0",
        "GameProcedure::fam04 0x18 -> SODM+0x30 (HandleAddNonCharacter)",
    ),
    (0x101DF9F1, "c6410c03", "stNonCharacterBaseData ctor sets kind = 3"),
    (
        0x101E3306,
        "6a038b45088b48038d45f4",
        "SODM+0x30 lookup key (kind=3, obj_id=u32[pkt+3])",
    ),
    (
        0x101E33BE,
        "8a42028841608b4dfc8b5508668b4207668941308b4dfc8b5508",
        "SODM+0x30 stores pkt[2]->+0x60, pkt[7..8]->+0x30 item_base_id",
    ),
    (
        0x101E33E4,
        "d94209d959648b45fc8b4d08",
        "SODM+0x30 stores f32[pkt+9]->+0x64 (x)",
    ),
    (
        0x101E3434,
        "8b45088a4802884a628b55fc",
        "SODM+0x30 copies pkt[2]->+0x62",
    ),
    (
        0x101E347D,
        "8a4202884110",
        "SODM+0x30 copies pkt[2]->+0x10",
    ),
    (
        0x101E34A8,
        "807ddc017404eb09eb07",
        "SODM+0x30 sets +0x15=1 (SetVisible(0) hidden) when pkt[2]==1",
    ),
    (
        0x101E433C,
        "8b45088945d48b4dd4d94164d95df4",
        "SODM::IsInSpawnRange kind==3 reads (+0x64, +0x68)",
    ),
    (0x1025AEE9, "8b4df4e80f700300", "WuQi::Init delegates to ItemObject::Init (0x10291f00)"),
    (
        0x1025AEFA,
        "8b55fc0fb6426083f8010f8587000000",
        "WuQi::Init checks +0x60==1 for orientation & building position sync",
    ),
    (
        0x1025AF79,
        "8b4dfc0fb65163528b45f48b10",
        "WuQi::Init passes +0x63 (camp_type) to SetCampType (+0xb4)",
    ),
    (
        0x100822CA,
        "0fb657068b0db4ab9c108b018b403c528b5702",
        "GameProcedure::fam04 0x19 -> push flag[pkt+6], obj_id[pkt+2], kind=3 -> SODM+0x3c",
    ),
    (
        0x101E3552,
        "807de402740f807de403",
        "SODM::RemoveSceneObject kind==2/3 branch",
    ),
    (
        0x101E36EC,
        "0fb64d1085c974078b55fc",
        "RemoveSceneObject delete_flag != 0 clears +0x11 = 0",
    ),
    (
        0x100B640E,
        "8b0db4ab9c108b018b90bc00000053ffd2",
        "GamePro_Main::fam04 0x31 -> SODM+0xbc (AttachBuildingWeapon)",
    ),
    (
        0x101E8499,
        "6a038b45088b48028d45f8e887dfe5ff",
        "SODM+0xbc 04/31 reads weapon obj_id[pkt+2] with kind=3",
    ),
    (
        0x10082346,
        "8b47028b0dacab9c108b118b5208500fb6470650",
        "GameProcedure::fam04 0x2e -> SceneObjectManager+0x08(kind[pkt+6], id[pkt+2])",
    ),
    (
        0x10082382,
        "8b168b82f40400006a018bceffd0",
        "GameProcedure::fam04 0x2e -> MainPlayer+0x4f4(1) unlocking +0x5f4",
    ),
    (
        0x101DADEE,
        "83e809898548faffff81bd48faffffb70000000f877c0700008b8d48faffff",
        "Keyboard WM handler switch base vk - 9 (max 0xb7)",
    ),
    (0x101DB219, "e8523008008bc8", "VK 0x45 ('E') triggers 0x1025e8e0"),
    (0x101DB24F, "e81c3008008bc8", "VK 0x58 ('X') triggers 0x1025e8e0"),
    (
        0x1025E904,
        "8b4dfc81c110010000e88e00f8ff",
        "0x1025e8e0 emits InputMgr+0x110 signal via 0x101de9a0",
    ),
    (
        0x10295855,
        "68b06d29108d9534feffff",
        "MainPlayer ctor binds 0x10296db0 onto InputMgr+0x110",
    ),
    (
        0x1028E6F0,
        "807dbc037405e9c0000000",
        "Object carry eligibility (+0xa8) accepts kind==3 ground objects",
    ),
    (0x102970B4, "e8e7200000", "MainPlayer::0x10296db0 sole direct caller of 0x102991a0"),
    (
        0x102991AE,
        "8b4de88b82f8040000ffd0",
        "0x102991a0 gates send on MainPlayer+0x4f8() (+0x5f4 != 0)",
    ),
    (
        0x102991C4,
        "6a008b55e88b028b4de88b90f4040000",
        "0x102991a0 immediately sets MainPlayer+0x4f4(0) (+0x5f4 = 0) before send",
    ),
    (
        0x102991E6,
        "8b4250ffd08945fa8b4d088b11",
        "0x102991a0 writes obj+0x50 (obj_id) and obj+0x40 (kind) into 7B frame",
    ),
    (0x1029FCF7, "b1108b45fc", "C2S 04/10 command id = 0x10 -> 0x10029530"),
    (0x10029530, "c60004884801c3", "Family 0x04 C2S header writer (mov [eax],4; mov [eax+1],cl)"),
    (
        0x101DB18F,
        "e8dc3008008bc8e815510800",
        "VK 0x51 ('Q') / 0x56 ('V') -> separate chain 0x102602b0 (C2S 08/1c)",
    ),
    (
        0x101DE817,
        "b11c8b45fce86fc5e9ff",
        "Q/V chain sets cmd=0x1c via family 0x08 builder 0x1007ad90",
    ),
    (0x1007AD90, "c60008884801c3", "Family 0x08 C2S header writer (mov [eax],8; mov [eax+1],cl)"),
    (0x10295234, "c681f405000001", "MainPlayer ctor initializes +0x5f4 = 1"),
    (
        0x1029FA97,
        "8b45fc8a4d088888f4050000",
        "MainPlayer::+0x4f4 setter writes +0x5f4 = arg",
    ),
    (
        0x100B74CD,
        "663b4f020f83c4020000eb078da42400000000",
        "GamePro_Main::fam08 08/03 additive SkillManager+0x40 loop (stride 7)",
    ),
)


def _find_direct_e8_callers(pe: PeImage, target_va: int) -> List[int]:
    """Return all direct relative ``call`` (0xE8) sites in ``.text`` targeting ``target_va``."""
    text_secs = [s for s in pe.sections if s[0] == ".text"]
    if not text_secs:
        raise RuntimeError(".text section missing from EngineCore.dll")
    t_va, t_sz = text_secs[0][1], text_secs[0][2]
    code = pe.read(t_va, t_sz)
    callers: List[int] = []
    for off in range(len(code) - 5):
        if code[off] == 0xE8:
            rel = int.from_bytes(code[off + 1 : off + 5], "little", signed=True)
            if t_va + off + 5 + rel == target_va:
                callers.append(t_va + off)
    return callers


def verify_static_anchors() -> Dict[str, Any]:
    """Run all read-only binary, TBL32, asset, and codec verifications."""
    dll_hashes: Dict[str, Any] = {}
    for dll_path in DLL_PATHS:
        if not dll_path.exists():
            raise FileNotFoundError(f"Missing required EngineCore.dll: {dll_path}")
        raw_bytes = dll_path.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        pe_tmp = PeImage(dll_path)
        if sha != EXPECTED_DLL_SHA256:
            raise AssertionError(f"{dll_path} SHA256 mismatch: {sha} != {EXPECTED_DLL_SHA256}")
        if pe_tmp.image_base != EXPECTED_IMAGE_BASE:
            raise AssertionError(
                f"{dll_path} ImageBase mismatch: 0x{pe_tmp.image_base:08x}"
            )
        dll_hashes[str(dll_path.relative_to(REPO_ROOT)).replace("\\", "/")] = {
            "sha256": sha,
            "image_base": f"0x{pe_tmp.image_base:08x}",
            "size_bytes": len(raw_bytes),
        }

    pe = PeImage(DLL_PATHS[0])
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    # 1. Exact instruction anchors
    anchor_results = []
    for va, expected_hex, label in INSTRUCTION_ANCHORS:
        expected_bytes = bytes.fromhex(expected_hex)
        actual_bytes = pe.read(va, len(expected_bytes))
        if actual_bytes != expected_bytes:
            raise AssertionError(
                f"Instruction anchor mismatch at 0x{va:08x} ({label}): "
                f"expected {expected_hex}, got {actual_bytes.hex()}"
            )
        disasm = [
            f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}".strip()
            for ins in md.disasm(actual_bytes, va)
        ]
        anchor_results.append(
            {
                "va": f"0x{va:08x}",
                "bytes_hex": expected_hex,
                "label": label,
                "disasm": disasm,
                "matched": True,
            }
        )

    # 2. Switch table checks
    def _gp_fam04_target(cmd: int) -> int:
        idx = pe.read(0x100827A8 + (cmd - 1), 1)[0]
        return pe.dword(0x10082748 + idx * 4)

    def _main_fam04_target(cmd: int) -> int:
        idx = pe.read(0x100B7290 + (cmd - 0x0C), 1)[0]
        return pe.dword(0x100B71E4 + idx * 4)

    def _vk_switch_target(vk: int) -> int:
        idx = pe.read(0x101DD688 + (vk - 9), 1)[0]
        return pe.dword(0x101DD640 + idx * 4)

    switch_expectations = {
        "GameProcedure::fam04 0x07 (NPC move, NOT item spawn)": (_gp_fam04_target(0x07), 0x100822A6),
        "GameProcedure::fam04 0x09 (Char move, NOT item spawn)": (_gp_fam04_target(0x09), 0x100822A6),
        "GameProcedure::fam04 0x18 (AddNonCharacter kind=3)": (_gp_fam04_target(0x18), 0x100822E7),
        "GameProcedure::fam04 0x19 (RemoveSceneObject kind=3)": (_gp_fam04_target(0x19), 0x100822CA),
        "GameProcedure::fam04 0x1f (Carry attach SODM+0x9c)": (_gp_fam04_target(0x1F), 0x100823B9),
        "GameProcedure::fam04 0x2e (CarryRelease MainPlayer+0x4f4(1))": (_gp_fam04_target(0x2E), 0x10082346),
        "GamePro_Main::fam04 0x18 -> forwards to base 0x100b71ae": (_main_fam04_target(0x18), 0x100B71AE),
        "GamePro_Main::fam04 0x19 -> forwards to base 0x100b71ae": (_main_fam04_target(0x19), 0x100B71AE),
        "GamePro_Main::fam04 0x24 -> SODM+0x84": (_main_fam04_target(0x24), 0x100B63F8),
        "GamePro_Main::fam04 0x31 -> SODM+0xbc": (_main_fam04_target(0x31), 0x100B640E),
        "Keyboard VK_E (0x45) -> 0x101db219": (_vk_switch_target(0x45), 0x101DB219),
        "Keyboard VK_X (0x58) -> 0x101db24f": (_vk_switch_target(0x58), 0x101DB24F),
        "Keyboard VK_Q (0x51) -> 0x101db18f (separate 08/1c)": (_vk_switch_target(0x51), 0x101DB18F),
        "Keyboard VK_V (0x56) -> 0x101db18f (separate 08/1c)": (_vk_switch_target(0x56), 0x101DB18F),
    }
    switch_results: Dict[str, Any] = {}
    for name, (actual, expected) in switch_expectations.items():
        if actual != expected:
            raise AssertionError(
                f"Switch target mismatch for {name}: 0x{actual:08x} != 0x{expected:08x}"
            )
        switch_results[name] = f"0x{actual:08x}"

    # 3. Vtable checks
    vtable_specs = [
        ("SODM+0x30 (HandleAddNonCharacter)", 0x1087E664 + 0x30, 0x101E32F0),
        ("SODM+0x3c (RemoveSceneObject)", 0x1087E664 + 0x3C, 0x101E5950),
        ("SODM+0x9c (04/1f CarrySync)", 0x1087E664 + 0x9C, 0x101E7DA0),
        ("SODM+0xbc (04/31 AttachBuildingWeapon)", 0x1087E664 + 0xBC, 0x101E8490),
        ("SODM+0x130 (CheckCooldownMap)", 0x1087E664 + 0x130, 0x101E73D0),
        ("SODM+0x134 (EraseCooldownMap)", 0x1087E664 + 0x134, 0x101E7420),
        ("WuQi+0x00 (dtor)", 0x108860CC + 0x00, 0x1025AE90),
        ("WuQi+0x0c (Init)", 0x108860CC + 0x0C, 0x1025AEE0),
        ("ItemObject+0x0c (Init)", 0x1088D3EC + 0x0C, 0x10291F00),
        ("WuQi+0x34 (SetVisible)", 0x108860CC + 0x34, 0x1028B4D0),
        ("WuQi+0x40 (GetKind)", 0x108860CC + 0x40, 0x1028FB00),
        ("WuQi+0x50 (GetObjectID)", 0x108860CC + 0x50, 0x1028FAE0),
        ("MainPlayer+0x148 (PlayEffect)", 0x1088DF8C + 0x148, 0x1021F910),
        ("MainPlayer+0x1c0 (GetCarryCountOrId)", 0x1088DF8C + 0x1C0, 0x1021BE90),
        ("MainPlayer+0x254 (OnCarry)", 0x1088DF8C + 0x254, 0x1021C710),
        ("MainPlayer+0x4f4 (SetCanCarryFlag)", 0x1088DF8C + 0x4F4, 0x1029FA90),
        ("MainPlayer+0x4f8 (GetCanCarryFlag)", 0x1088DF8C + 0x4F8, 0x1029FAB0),
    ]
    vtable_results: Dict[str, str] = {}
    for label, slot_va, expected in vtable_specs:
        actual = pe.dword(slot_va)
        if actual != expected:
            raise AssertionError(
                f"Vtable mismatch for {label} (0x{slot_va:08x}): "
                f"0x{actual:08x} != 0x{expected:08x}"
            )
        vtable_results[label] = f"0x{actual:08x}"

    # 4. String & float checks
    string_specs = [
        (0x10857BD4, "wuqi"),
        (0x1085805C, "weopen"),
        (0x10858C00, "tableItemBase"),
        (0x10858C10, "WeaponCreate"),
        (0x10858C30, "generate"),
        (0x10856ABC, "CarryUpTime"),
        (0x10858A70, "Keytime"),
        (0x1085AA54, "Character::OnCarry"),
        (0x1085C760, "HandleAddNonCharacter 服务器发来的未知Item!!!"),
        (0x10856A70, "尝试抱起距离过远的物件(%.2f)"),
    ]
    string_results: Dict[str, str] = {}
    for va, expected in string_specs:
        actual = pe.cstring(va).decode("gbk", errors="strict")
        if actual != expected:
            raise AssertionError(
                f"String mismatch at 0x{va:08x}: {actual!r} != {expected!r}"
            )
        string_results[f"0x{va:08x}"] = actual

    max_pickup_dist = struct.unpack("<d", pe.read(0x10856900, 8))[0]
    cooldown_sec = struct.unpack("<d", pe.read(0x1089ACB0, 8))[0]
    if max_pickup_dist != 20.0 or cooldown_sec != 3.0:
        raise AssertionError(
            f"Float constant mismatch: dist={max_pickup_dist}, cd={cooldown_sec}"
        )

    # 5. Call-site exclusivity: verify C2S 04/10 has NO auto-pickup path
    callers_91a0 = _find_direct_e8_callers(pe, 0x102991A0)
    callers_fcf0 = _find_direct_e8_callers(pe, 0x1029FCF0)
    if callers_91a0 != [0x102970B4]:
        raise AssertionError(
            f"Unexpected callers of 0x102991a0: {[hex(x) for x in callers_91a0]}"
        )
    if callers_fcf0 != [0x1029926A]:
        raise AssertionError(
            f"Unexpected callers of 0x1029fcf0: {[hex(x) for x in callers_fcf0]}"
        )

    # 6. TBL32 & Resource.data verification
    arch = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        item_rows = {
            r["id"]: r
            for r in parse_tblx_rows(arch.read_record(*arch.by_key[dual_crc("ItemBase.tbl32")]))["rows"]
        }
        equip_rows = {
            r["ID"]: r
            for r in parse_tblx_rows(arch.read_record(*arch.by_key[dual_crc("EquipBase.tbl32")]))["rows"]
        }
        prof_rows = {
            (r["id"], r["level"]): r
            for r in parse_tblx_rows(
                arch.read_record(*arch.by_key[dual_crc("ProfessionLevel.tbl32")])
            )["rows"]
        }

        asset_summary: Dict[str, Any] = {}
        for asset_name in (
            "Wepon_changdao_Z_01.jbo",
            "Wepon_changdao_Z_01.osm",
            "Wepon_futou_Z_01.jbo",
            "Wepon_futou_Z_01.osm",
            "Wepon_shuzhi_Z_01.jbo",
            "Wepon_shuzhi_Z_01.osm",
            "Jbo_worker_01.jbo",
        ):
            rec, entry = arch.by_key[dual_crc(asset_name)]
            payload = arch.read_record(rec, entry)
            asset_summary[asset_name] = {
                "record_id": rec.record_id,
                "size_bytes": len(payload),
            }

        verified_items: Dict[str, Any] = {}
        for spec in (AXE_WORKER_SPEC, LONGSWORD_WARRIOR_SPEC):
            ir = item_rows[spec.item_base_id]
            er = equip_rows[spec.equip_base_id]
            pr = prof_rows[(spec.profession_id, spec.profession_level)]
            assert ir["name"] == spec.name
            assert ir["Type"] == spec.item_type and ir["subType"] == spec.item_subtype
            assert ir["objfile"] == spec.objfile and ir["osmfile"] == spec.osmfile
            assert er["equipPos"] == spec.equip_pos
            assert er["professionID"] == spec.profession_id
            assert er["professionLevel"] == spec.profession_level
            assert pr["name"] == spec.profession_name
            assert pr["ProfessionPendant"] == spec.profession_pendant
            verified_items[str(spec.item_base_id)] = {
                "ItemBase": ir,
                "EquipBase": er,
                "ProfessionLevel": pr,
                "loadout_preset": {
                    "name": spec.loadout_preset.name,
                    "profession_id": spec.loadout_preset.profession_id,
                    "profession_level": spec.loadout_preset.profession_level,
                    "weapon_item_id": spec.loadout_preset.weapon_item_id,
                    "skill_ids": list(spec.loadout_preset.skill_ids),
                },
            }
    finally:
        arch.close()

    # 7. Codec round-trip sanity checks
    spawn_longsword = make_visible_ground_weapon_spawn(
        obj_id=9001, item_base_id=11, x=12.5, z=24.25, camp_type=0
    )
    assert len(spawn_longsword) == 19
    dec_spawn = decode_add_non_character(spawn_longsword)
    assert dec_spawn.obj_id == 9001 and dec_spawn.item_base_id == 11
    assert dec_spawn.unknown_flag_02 == 0 and dec_spawn.x == 12.5 and dec_spawn.z == 24.25

    pickup_req = encode_carry_pickup_request(9001, OBJECT_KIND_NON_CHARACTER)
    assert pickup_req == bytes.fromhex("04102923000003")
    dec_req = decode_carry_pickup_request(pickup_req)
    assert dec_req.obj_id == 9001 and dec_req.obj_kind == 3

    rem_pkt = encode_remove_non_character(9001, delete_record_flag=1)
    assert len(rem_pkt) == 7 and decode_remove_non_character(rem_pkt).delete_record_flag == 1

    unlock_pkt = encode_pickup_carry_release(9001, OBJECT_KIND_NON_CHARACTER)
    assert len(unlock_pkt) == 7 and decode_pickup_carry_release(unlock_pkt).obj_kind == 3

    attach_pkt = encode_attach_building_weapon(9001, 5001)
    assert len(attach_pkt) == 10 and decode_attach_building_weapon(attach_pkt).building_npc_id == 5001

    plan_warrior = build_weapon_pickup_transition_plan(
        char_id=1001,
        weapon_obj_id=9001,
        item_base_id=11,
        prev_skill_ids=VILLAGER_L1_PRESET.skill_ids,
        is_main_player=True,
    )
    plan_worker = build_weapon_pickup_transition_plan(
        char_id=1001,
        weapon_obj_id=9002,
        item_base_id=10,
        prev_skill_ids=WARRIOR_L1_PRESET.skill_ids,
        is_main_player=True,
    )

    return {
        "schema_version": "1.0",
        "workline": "G1",
        "scope_note": (
            "Static binary/TBL32 evidence and pure-data codec validation only; "
            "NOT live Flash/gateway verification."
        ),
        "dll_verification": dll_hashes,
        "object_kind_ground_item": OBJECT_KIND_NON_CHARACTER,
        "pickup_trigger_mode": {
            "auto_pickup_found": False,
            "trigger_type": "keyboard_E_or_X",
            "vk_codes": {"VK_E": "0x45", "VK_X": "0x58"},
            "c2s_0410_sole_caller": [hex(x) for x in callers_91a0],
            "c2s_0410_header_sole_caller": [hex(x) for x in callers_fcf0],
            "q_key_separation": {
                "vk_codes": {"VK_Q": "0x51", "VK_V": "0x56"},
                "c2s_packet": "08/1c (2B)",
                "cooldown_string": "Keytime (1000ms = 0x3e8)",
                "belongs_to_ground_pickup": False,
                "disposition": "leave_for_followup",
            },
        },
        "protocol_packets": [
            {
                "direction": "S2C",
                "family": "0x04",
                "command": "0x18",
                "length_bytes": 19,
                "dispatch": "GamePro_Main::fam04(default 0x100b71ae) -> GameProcedure::fam04(0x100822e7) -> SODM+0x30(0x101e32f0)",
                "state_gates": [
                    "obj_id != 0 and item_base_id != 0",
                    "unknown_flag_02 (pkt[2]) must be 0 (!= 1) for plain visible ground drop; 1 sets +0x15=1 (hidden)",
                    "SODM::Tick spawns WuQi within 40.0m view radius ([ecx+8])",
                ],
                "layout": "04 18 <u8 flag_02> <u32 obj_id> <u16 item_base_id> <f32 x> <f32 z> <u8 u8_11> <u8 camp_type>",
            },
            {
                "direction": "C2S",
                "family": "0x04",
                "command": "0x10",
                "length_bytes": 7,
                "construction": "MainPlayer::0x10296db0 -> 0x102970b4 -> 0x102991a0 -> 0x10299260 -> 0x1029fcf0 -> 0x10029530",
                "state_gates": [
                    "MainPlayer alive (+0xf4==0), enabled (+0x360==0), not zombie, action state +0x220 not in {2,3,5}",
                    "Not already carrying (+0x1fc==0, else E sends C2S 04/42)",
                    "Nearest object via 0x10297190 (ev 0x46b): kind=3 passes +0xa8 when +0x14==0 and not in SODM+0x60 cooldown",
                    "Distance <= 20.0 (0x10856900), MainPlayer+0x10c == 1",
                    "MainPlayer+0x5f4 != 0 (+0x4f8); immediately set to 0 (+0x4f4(0)) before sending 04/10",
                ],
                "layout": "04 10 <u32 obj_id> <u8 obj_kind=3>",
            },
            {
                "direction": "S2C",
                "family": "0x04",
                "command": "0x19",
                "length_bytes": 7,
                "dispatch": "GamePro_Main::fam04(default 0x100b71ae) -> GameProcedure::fam04(0x100822ca) -> SODM+0x3c(0x101e5950 -> 0x101e3510, kind=3)",
                "state_gates": ["delete_record_flag != 0 (1) required to set +0x11=0 and erase SODM+0x40"],
                "layout": "04 19 <u32 obj_id> <u8 delete_record_flag>",
            },
            {
                "direction": "S2C",
                "family": "0x04",
                "command": "0x2e",
                "length_bytes": 7,
                "dispatch": "GameProcedure::fam04(0x10082346)",
                "state_gates": [
                    "Looks up (obj_kind, obj_id); if present calls obj+0x34(1)",
                    "Unconditionally calls MainPlayer+0x4f4(1) (restoring +0x5f4=1) and MainPlayer+0x148(0x1f)",
                ],
                "layout": "04 2e <u32 obj_id> <u8 obj_kind>",
            },
            {
                "direction": "S2C",
                "family": "0x04",
                "command": "0x31",
                "length_bytes": 10,
                "dispatch": "GamePro_Main::fam04(0x100b640e) -> SODM+0xbc(0x101e8490)",
                "state_gates": ["Optional building-spawn attach: binds kind=3 weapon spawned with flag_02=1 to kind=2 ProfessionBuilding"],
                "layout": "04 31 <u32 weapon_obj_id> <u32 building_npc_id>",
            },
        ],
        "disambiguated_non_ground_spawn_packets": {
            "S2C 04/07": "0x100822a6 -> SODM+0x40 (0x101e5701): kind=2 NPC state/pos update",
            "S2C 04/09": "0x100822a6 -> SODM+0x40 (0x101e4f2d): kind=1 Character pos update",
            "06/xx": "Backpack / inventory / shop packets; unrelated to map ground weapons",
        },
        "anchor_verification": {
            "instruction_anchors_checked": len(anchor_results),
            "instruction_anchors": anchor_results,
            "switch_tables": switch_results,
            "vtables": vtable_results,
            "strings": string_results,
            "float_constants": {
                "pickup_max_distance_0x10856900": max_pickup_dist,
                "cooldown_sec_0x1089acb0": cooldown_sec,
            },
        },
        "v3_tbl32_and_assets": {
            "assets": asset_summary,
            "weapons": verified_items,
        },
        "root_wiring_plan": {
            "ground_spawn_example_11_hex": spawn_longsword.hex(),
            "c2s_0410_example_hex": pickup_req.hex(),
            "longsword_to_warrior_steps": [
                {"stage": s.stage, "hex": s.frame.hex(), "len": len(s.frame)}
                for s in plan_warrior.steps
            ],
            "axe_to_worker_steps": [
                {"stage": s.stage, "hex": s.frame.hex(), "len": len(s.frame)}
                for s in plan_worker.steps
            ],
        },
        "earliest_unknown_points": [
            {
                "id": "EUP-1_mainplayer_0x5f4_reset_on_weapon_pickup",
                "summary": (
                    "0x102991ce clears MainPlayer+0x5f4=0 before sending C2S 04/10. "
                    "Neither S2C 04/19, 07/0c, 04/24, 08/03, nor 08/04 sets +0x5f4=1. "
                    "Only S2C 04/2e (0x10082386) and S2C 04/1f (0x101e7e53) call +0x4f4(1). "
                    "Live client verification is needed to confirm whether sending 04/2e after "
                    "04/19 is required/clean (and whether effect 0x1f in MainPlayer+0x148 is benign) "
                    "for repeated E-key pickups."
                ),
            },
            {
                "id": "EUP-2_building_weapon_spawner_vs_bare_ground_drop",
                "summary": (
                    "Profession building spawn intervals, weapon cap per building, and pickup "
                    "validation rules (distance/line-of-sight/team) are server-authoritative and "
                    "not present in EngineCore.dll."
                ),
            },
        ],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-report",
        action="store_true",
        help=f"Write JSON report to {DEFAULT_REPORT_PATH}",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help="Override JSON output path",
    )
    args = parser.parse_args(argv)

    report = verify_static_anchors()
    if args.write_report:
        args.report_path.parent.mkdir(parents=True, exist_ok=True)
        args.report_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote static pickup protocol report: {args.report_path}")

    print(
        "Verified:",
        f"{report['anchor_verification']['instruction_anchors_checked']} instruction anchors,",
        f"{len(report['anchor_verification']['switch_tables'])} switch targets,",
        f"{len(report['anchor_verification']['vtables'])} vtable slots,",
        f"{len(report['v3_tbl32_and_assets']['assets'])} v3 assets,",
        "sole C2S 04/10 caller =",
        report["pickup_trigger_mode"]["c2s_0410_sole_caller"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
