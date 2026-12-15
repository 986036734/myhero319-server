"""Static recovery and anchor verification for the MyHero gather (采集) loop.

Read-only analysis of the shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) plus the paired v3 ``Resource.data`` /
``Data.index.txt`` archive. Nothing here executes a PE, a Lua/Flash script, a
service, the network, or a database.

What is verified
----------------
1. ``C2S 08/01`` writer: family/command, caster 2D origin, target count, and
   the per-target ``u32 id``/``u8 kind`` copy.
2. ``SkillBase.target`` lives at row offset ``0x23`` and is fed into
   ``tableSkillTarget``; only skills 13 (斧劈) and 14 (猛砍) carry ``target=1``,
   and their ``SkillTarget`` row allows one extra object class that ordinary
   attacks do not.
3. ``09/00`` is the NPC/node HP channel (kind ``2``, death on zero) and ``07/02``
   is the character HP channel -- the two are never interchangeable.
4. ``07/08`` reaches the base family-07 dispatcher through the ``GamePro_Main``
   default branch and ultimately ``SceneObjectManager+0x70``, which keys kind
   ``1`` and writes an ``f32``; it is neither a missing handler nor an NPC HP
   frame.
5. The ``E``/``X`` carry path rejects NpcBase subtypes ``5``/``6``/``19``/``21``,
   so a tree or ore heap cannot be picked up and the harvest must be a skill.
6. ``NpcBase`` gather rows (20000/20002..20006/20008), their stump rows, the
   worker ``SkillBase`` rows, the ``ArsenalData`` worker row and the
   ``ItemBase`` produce rows all resolve byte-exactly in the archive and match
   ``server/myhero_gather_codec.py``.
7. The codec round-trips and ``server/myhero_gather_service.py`` closes one
   harvest (2 hits -> 1 produce) and refuses every modelled error case.

Usage::

    python tools/recover_myhero_gather_protocol.py
    python tools/recover_myhero_gather_protocol.py --write-report
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_gather_codec import (  # noqa: E402
    AXE_ITEM_BASE_ID,
    GATHER_ATTACK_RADIUS,
    GATHER_COOLDOWN_MS,
    GATHER_NODE_SPECS,
    GATHER_SKILL_IDS,
    GATHER_TARGET_COLUMN_OFFSET,
    GATHER_TARGET_TYPE_SCENE_OBJECT,
    INTEGRATION_PARAMETERS,
    ITEM_MUSHROOM_WOOD,
    ITEM_ORE,
    ITEM_PALM_WOOD,
    ITEM_WOOD,
    NPC_BASE_CATALOG,
    OBJECT_KIND_NPC,
    PROFESSION_WORKER,
    SUBTYPE_ORE,
    SUBTYPE_STUMP,
    SUBTYPE_TREE,
    WORKER_BUILD_SKILL_ID,
    GatherRequest,
    GatherTarget,
    decode_gather_request,
    encode_gather_node_hp,
    encode_gather_node_remove,
    encode_gather_node_spawn,
    encode_gather_produce_grant,
    stump_base_for,
)
from server.myhero_gather_service import (  # noqa: E402
    GatherActor,
    GatherPolicy,
    GatherService,
)
from server.myhero_inventory_codec import decode_add_item  # noqa: E402
from server.myhero_scene_npc_codec import (  # noqa: E402
    decode_add_scene_npc,
    decode_remove_scene_npc,
    NpcHpUpdate,
)
from tools.probe_myhero_scene_assets import PairedArchive, dual_crc  # noqa: E402
from tools.recover_myhero_level_cap import parse_tblx_rows  # noqa: E402
from tools.recover_myhero_prepare_room import PeImage  # noqa: E402

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"
EXPECTED_IMAGE_BASE = 0x10000000

DLL_PATHS: Tuple[Path, ...] = (
    REPO_ROOT / "artifacts" / "myhero_original_baseline_v3" / "EngineCore.dll",
    REPO_ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll",
)
V3_DIR = REPO_ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_REPORT_PATH = REPO_ROOT / "artifacts" / "reports" / "deepseek_gather_protocol_20261201.json"

#: (va, exact bytes, claim). Every anchor is re-read from the shipped DLL.
INSTRUCTION_ANCHORS: Tuple[Tuple[int, str, str], ...] = (
    (0x100B5C37, "0fb64601", "GamePro_Main::fam07 loads cmd byte [frame+1]"),
    (
        0x100B6052,
        "8b450c8b4c24145056e850b1fcff",
        "fam07 common tail forwards EVERY cmd (incl. 0x08) to base 0x100811b0",
    ),
    (0x100812F0, "8b0db4ab9c108b018b507056ffd2", "base fam07 0x08 -> SODM+0x70"),
    (0x101E63F0, "558bec83ec10894df06a018b45088b4802", "SODM+0x70 prologue, keys kind 1"),
    (0x101E6424, "8b4df48b5508d94206d95960", "SODM+0x70 stores f32[frame+6] at record+0x60"),
    (0x101E6250, "558bec83ec20894de46a018b", "SODM+0x64 (07/02) keys kind 1 = character HP"),
    (0x101E6B40, "558bec83ec20894de46a028b45088b4802", "09/00 prologue, keys kind 2"),
    (0x101E6B7A, "8b4206894170", "09/00 reads u32[frame+6] into record+0x70"),
    (0x101E6BE2, "8b4268ffd0", "09/00 forwards the value to SceneObject+0x68"),
    (0x101E6BEA, "83790600", "09/00 compares the raw value with zero"),
    (0x101E6BF8, "8b9010020000ffd2", "09/00 zero -> SceneObject+0x210 death path"),
    (0x101E6C05, "c20400", "09/00 is __stdcall with one argument"),
    (0x1028E6EA, "807dbc027417807dbc03", "carry eligibility: kind 2 -> NPC branch, kind 3 -> item"),
    (0x1028E7A0, "837dac1877", "NPC branch caps SubType-1 at 0x18"),
    (0x1028E7A9, "0fb682cce72810", "NPC branch reads the SubType acceptance byte table"),
    (0x100DE576, "8b4623", "SkillBase row +0x23 is the `target` u32"),
    (0x100DE583, "6814418610", "`target` indexes the `tableSkillTarget` literal"),
    (0x100DE6FE, "57e883a52900", "SkillTarget string token -> atoi"),
    (0x100DE70A, "ba01000000d3e2", "token -> 1 << value bitmask"),
    (0x100DA875, "c644245008c644245101", "C2S 08/01 writer sets family 08 / command 01"),
    (0x100DABAC, "8b4804894bfc8a5008", "C2S 08/01 target = u32[+4] then u8[+8] (kind)"),
)

#: ``(byte_table_va, dword_table_va, base_cmd, max_cmd, {cmd: expected_block})``
SWITCH_TABLES: Tuple[Tuple[int, int, int, int, Dict[int, int], str], ...] = (
    (
        0x100B60B4,
        0x100B6088,
        0x02,
        0x55,
        {0x02: 0x100B5C55, 0x08: 0x100B6052, 0x0C: 0x100B5C8E},
        "GamePro_Main::fam07 (cmd-2 table): 07/02 char HP, 07/08 default tail",
    ),
    (
        0x100820CC,
        0x10081FEC,
        0x01,
        0x69,
        {0x08: 0x100812F0, 0x01: 0x10081303, 0x0A: 0x100812DD},
        "base fam07 (cmd-1 table): 07/08 -> SODM+0x70",
    ),
)

SODM_VTABLE = 0x1087E664
SODM_SLOT_EXPECTATIONS: Dict[int, int] = {
    0x30: 0x101E32F0,  # 04/18 kind 3
    0x64: 0x101E6250,  # 07/02 character HP
    0x70: 0x101E63F0,  # 07/08 character f32 (kind 1)
}

#: ``(byte_table_va, dword_table_va, cap)`` for the E/X carry subtype switch.
CARRY_SUBTYPE_SWITCH = (0x1028E7CC, 0x1028E7C4, 0x18)
CARRY_ACCEPT_BLOCK = 0x1028E7B7

EXPECTED_CARRY_REJECTED_SUBTYPES = (SUBTYPE_TREE, SUBTYPE_ORE, 19, SUBTYPE_STUMP)

SKILL_TARGET_TABLE = "SkillTarget.tbl32"
SKILL_BASE_TABLE = "SkillBase.tbl32"
NPC_BASE_TABLE = "NpcBase.tbl32"
ITEM_BASE_TABLE = "ItemBase.tbl32"
ARSENAL_TABLE = "ArsenalData.tbl32"

EXPECTED_PRODUCE_ITEMS = {
    ITEM_WOOD: ("木材", "木材", "mucai.jbo"),
    ITEM_ORE: ("矿石", "矿石", "kuangshi.jbo"),
    ITEM_MUSHROOM_WOOD: ("蘑菇木材", "木材", "mucai_mogu.jbo"),
    ITEM_PALM_WOOD: ("椰子木材", "椰子木材", "mucai_yezi.jbo"),
}


class VerifyError(RuntimeError):
    """Raised when an anchor, table row, or codec expectation does not match."""


# ---------------------------------------------------------------------------
# Binary verification
# ---------------------------------------------------------------------------

def _disasm(pe: PeImage, va: int, length: int) -> List[str]:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    return [
        f"0x{ins.address:08x}: {ins.mnemonic} {ins.op_str}".strip()
        for ins in md.disasm(pe.read(va, length), va)
    ]


def verify_binary() -> Dict[str, Any]:
    """Verify DLL identity, instruction anchors, switch tables and vtable slots."""
    dlls: Dict[str, Any] = {}
    for path in DLL_PATHS:
        if not path.exists():
            raise VerifyError(f"missing required EngineCore.dll: {path}")
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        image = PeImage(path)
        if sha != EXPECTED_DLL_SHA256:
            raise VerifyError(f"{path} sha256 {sha} != {EXPECTED_DLL_SHA256}")
        if image.image_base != EXPECTED_IMAGE_BASE:
            raise VerifyError(f"{path} image base 0x{image.image_base:08x} != 0x10000000")
        dlls[str(path.relative_to(REPO_ROOT)).replace("\\", "/")] = {
            "sha256": sha,
            "image_base": f"0x{image.image_base:08x}",
            "size_bytes": len(raw),
        }

    pe = PeImage(DLL_PATHS[0])

    anchors: List[Dict[str, Any]] = []
    for va, expected_hex, claim in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(expected_hex)
        actual = pe.read(va, len(expected))
        if actual != expected:
            raise VerifyError(
                f"anchor 0x{va:08x} ({claim}): expected {expected_hex}, got {actual.hex()}"
            )
        anchors.append(
            {
                "va": f"0x{va:08x}",
                "bytes_hex": expected_hex,
                "claim": claim,
                "disasm": _disasm(pe, va, len(expected))[:3],
                "matched": True,
            }
        )

    switches: List[Dict[str, Any]] = []
    for byte_table, dword_table, base_cmd, max_cmd, expectations, claim in SWITCH_TABLES:
        resolved: Dict[str, str] = {}
        for cmd in range(base_cmd, max_cmd + 1):
            index = pe.read(byte_table + (cmd - base_cmd), 1)[0]
            resolved[f"{cmd:02x}"] = f"0x{pe.dword(dword_table + index * 4):08x}"
        for cmd, expected in expectations.items():
            got = resolved[f"{cmd:02x}"]
            if int(got, 16) != expected:
                raise VerifyError(f"switch 0x{byte_table:08x} cmd {cmd:02x}: {got} != 0x{expected:08x}")
        switches.append(
            {
                "byte_table": f"0x{byte_table:08x}",
                "jump_table": f"0x{dword_table:08x}",
                "claim": claim,
                "checked_commands": {f"{c:02x}": f"0x{e:08x}" for c, e in expectations.items()},
                "resolved_count": len(resolved),
            }
        )

    slots: Dict[str, Any] = {}
    for slot, expected in SODM_SLOT_EXPECTATIONS.items():
        actual = pe.dword(SODM_VTABLE + slot)
        if actual != expected:
            raise VerifyError(
                f"vtable 0x{SODM_VTABLE:08x}+0x{slot:02x}: 0x{actual:08x} != 0x{expected:08x}"
            )
        slots[f"0x{slot:02x}"] = f"0x{actual:08x}"

    carry_byte_table, carry_dword_table, cap = CARRY_SUBTYPE_SWITCH
    accepted: Dict[int, bool] = {}
    for subtype in range(1, cap + 2):
        index = pe.read(carry_byte_table + (subtype - 1), 1)[0]
        target = pe.dword(carry_dword_table + index * 4)
        accepted[subtype] = target == CARRY_ACCEPT_BLOCK
    for subtype in EXPECTED_CARRY_REJECTED_SUBTYPES:
        if accepted[subtype]:
            raise VerifyError(f"carry eligibility unexpectedly accepts NpcBase subtype {subtype}")

    return {
        "dlls": dlls,
        "instruction_anchors": anchors,
        "switch_tables": switches,
        "sodm_vtable_slots": {"vtable": f"0x{SODM_VTABLE:08x}", "slots": slots},
        "carry_eligibility": {
            "byte_table": f"0x{carry_byte_table:08x}",
            "jump_table": f"0x{carry_dword_table:08x}",
            "accepted_subtypes": sorted(s for s, ok in accepted.items() if ok),
            "rejected_subtypes": sorted(s for s, ok in accepted.items() if not ok),
            "claim": "E/X carry path refuses 树木(5)/矿堆(6)/石块(19)/树桩(21): harvest is not a pickup",
        },
    }


# ---------------------------------------------------------------------------
# Table verification (paired archive)
# ---------------------------------------------------------------------------

def _table(archive: PairedArchive, name: str) -> Tuple[Any, Dict[str, Any]]:
    key = dual_crc(name)
    if key not in archive.by_key:
        raise VerifyError(f"{name} is missing from the paired archive")
    record, entry = archive.by_key[key]
    return record, parse_tblx_rows(archive.read_record(record, entry))


def verify_tables() -> Dict[str, Any]:
    """Re-read every gather-relevant row from the v3 archive."""
    archive = PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        npc_record, npc = _table(archive, NPC_BASE_TABLE)
        npc_rows = {row["ID"]: row for row in npc["rows"]}
        nodes: List[Dict[str, Any]] = []
        for base_id, spec in GATHER_NODE_SPECS.items():
            row = npc_rows.get(base_id)
            if row is None:
                raise VerifyError(f"NpcBase {base_id} missing from the archive")
            if row["SubType"] != spec.subtype:
                raise VerifyError(f"NpcBase {base_id} subtype {row['SubType']} != {spec.subtype}")
            if row["objfile"] != spec.objfile:
                raise VerifyError(f"NpcBase {base_id} objfile {row['objfile']} != {spec.objfile}")
            if bool(row["canBeAttack"]) != spec.can_be_attack:
                raise VerifyError(f"NpcBase {base_id} canBeAttack mismatch")
            if base_id not in NPC_BASE_CATALOG:
                raise VerifyError(f"NpcBase {base_id} missing from the codec catalog")
            stump = row.get("ObjList", "")
            nodes.append(
                {
                    "base_id": base_id,
                    "name": row["name"],
                    "subtype": row["SubType"],
                    "can_be_attack": bool(row["canBeAttack"]),
                    "objfile": row["objfile"],
                    "osmfile": row["OSMfile"],
                    "obj_list": stump,
                    "stump_base_id": spec.stump_base_id,
                    "produce_item_id": spec.produce_item_id,
                    "produce_evidence": spec.produce_evidence,
                }
            )
        stumps: List[Dict[str, Any]] = []
        for base_id in sorted({s.stump_base_id for s in GATHER_NODE_SPECS.values() if s.stump_base_id}):
            row = npc_rows.get(base_id)
            if row is None:
                raise VerifyError(f"stump NpcBase {base_id} missing from the archive")
            if row["SubType"] != SUBTYPE_STUMP:
                raise VerifyError(f"stump NpcBase {base_id} subtype {row['SubType']} != {SUBTYPE_STUMP}")
            stumps.append(
                {
                    "base_id": base_id,
                    "name": row["name"],
                    "subtype": row["SubType"],
                    "objfile": row["objfile"],
                    "can_be_attack": bool(row["canBeAttack"]),
                }
            )

        skill_record, skills = _table(archive, SKILL_BASE_TABLE)
        gather_skills: List[Dict[str, Any]] = []
        for row in skills["rows"]:
            if row["ID"] in GATHER_SKILL_IDS + (WORKER_BUILD_SKILL_ID,) and row["baseLevel"] == 1:
                gather_skills.append(
                    {
                        "ID": row["ID"],
                        "baseLevel": row["baseLevel"],
                        "SkillName": row["SkillName"],
                        "profession": row["name"],
                        "target": row["target"],
                        "attackRadius": row["attackRadius"],
                        "attackRange_degrees": row["attackRange"],
                        "coldTimeInMsc": row["coldTimeInMsc"],
                        "GlobalCDTime": row["GlobalCDTime"],
                        "NeedGlobalCD": row["NeedGlobalCD"],
                        "maxTargetNum": row["maxTargetNum"],
                        "HitEffect": row["HitEffect"],
                        "ReleaseEffect": row["ReleaseEffect"],
                    }
                )
        by_id = {row["ID"]: row for row in gather_skills}
        for skill_id in GATHER_SKILL_IDS:
            row = by_id.get(skill_id)
            if row is None:
                raise VerifyError(f"SkillBase row {skill_id} missing")
            if row["target"] != GATHER_TARGET_TYPE_SCENE_OBJECT:
                raise VerifyError(f"SkillBase {skill_id} target {row['target']} != 1")
            if abs(row["attackRadius"] - GATHER_ATTACK_RADIUS) > 1e-9:
                raise VerifyError(f"SkillBase {skill_id} attackRadius {row['attackRadius']} != {GATHER_ATTACK_RADIUS}")
            if row["coldTimeInMsc"] != GATHER_COOLDOWN_MS:
                raise VerifyError(f"SkillBase {skill_id} coldTimeInMsc {row['coldTimeInMsc']} != {GATHER_COOLDOWN_MS}")
        build_row = by_id.get(WORKER_BUILD_SKILL_ID)
        if build_row is None or build_row["target"] == GATHER_TARGET_TYPE_SCENE_OBJECT:
            raise VerifyError("SkillBase 15 must stay a non-gather (target 10) build skill")

        target_record, targets = _table(archive, SKILL_TARGET_TABLE)
        target_rows = {row["baseID"]: row for row in targets["rows"]}
        row_one = target_rows.get(GATHER_TARGET_TYPE_SCENE_OBJECT)
        row_two = target_rows.get(2)
        if row_one is None or row_two is None:
            raise VerifyError("SkillTarget rows 1 and 2 must both exist")
        types_one = {int(t) for t in str(row_one["targetType"]).split(";") if t.strip()}
        types_two = {int(t) for t in str(row_two["targetType"]).split(";") if t.strip()}
        extra = sorted(types_one - types_two)
        if not extra:
            raise VerifyError("SkillTarget row 1 must allow an object class row 2 does not")

        item_record, items = _table(archive, ITEM_BASE_TABLE)
        item_rows = {row["id"]: row for row in items["rows"]}
        produce: List[Dict[str, Any]] = []
        for item_id, (name, sub_type_desc, objfile) in EXPECTED_PRODUCE_ITEMS.items():
            row = item_rows.get(item_id)
            if row is None:
                raise VerifyError(f"ItemBase {item_id} missing from the archive")
            if row["name"] != name or row["subTypeDesc"] != sub_type_desc or row["objfile"] != objfile:
                raise VerifyError(
                    f"ItemBase {item_id} is {row['name']}/{row['subTypeDesc']}/{row['objfile']}, "
                    f"expected {name}/{sub_type_desc}/{objfile}"
                )
            produce.append(
                {
                    "item_base_id": item_id,
                    "name": row["name"],
                    "subType": row["subType"],
                    "subTypeDesc": row["subTypeDesc"],
                    "objfile": row["objfile"],
                }
            )

        arsenal_record, arsenal = _table(archive, ARSENAL_TABLE)
        worker_arsenal = next(
            (
                row
                for row in arsenal["rows"]
                if row["ID"] == PROFESSION_WORKER and row["Level"] == 1
            ),
            None,
        )
        if worker_arsenal is None:
            raise VerifyError("ArsenalData worker level 1 row missing")
        if "采集" not in str(worker_arsenal["BuildName"]):
            raise VerifyError("ArsenalData worker build name lost its 采集 marker")

        return {
            "archive": {
                "resource_data": str((V3_DIR / "Resource.data").relative_to(REPO_ROOT)).replace("\\", "/"),
                "data_index": str((V3_DIR / "Data.index.txt").relative_to(REPO_ROOT)).replace("\\", "/"),
            },
            "npc_base": {
                "record_id": npc_record.record_id,
                "table_code": npc["root_attributes"].get("code"),
                "row_size": npc.get("row_size"),
                "row_count": len(npc["rows"]),
                "gather_nodes": nodes,
                "stumps": stumps,
            },
            "skill_base": {
                "record_id": skill_record.record_id,
                "table_code": skills["root_attributes"].get("code"),
                "row_size": skills.get("row_size"),
                "target_column_offset": GATHER_TARGET_COLUMN_OFFSET,
                "rows": gather_skills,
            },
            "skill_target": {
                "record_id": target_record.record_id,
                "table_code": targets["root_attributes"].get("code"),
                "row_1": row_one,
                "row_2": row_two,
                "row_1_only_object_classes": extra,
                "claim": "target=1 (worker chop) admits an object class plain attacks cannot",
            },
            "item_base": {
                "record_id": item_record.record_id,
                "produce_rows": produce,
                "claim": "produce items correlate by name/objfile only; no column joins node to item",
            },
            "arsenal_data": {
                "record_id": arsenal_record.record_id,
                "worker_level_1": {
                    "WeaponRes": worker_arsenal["WeaponRes"],
                    "BuildName": worker_arsenal["BuildName"],
                    "BuildDest": worker_arsenal["BuildDest"],
                    "Skill1Name": worker_arsenal["Skill1Name"],
                    "Skill2Name": worker_arsenal["Skill2Name"],
                },
                "claim": "工人 is the 采集者 profession; 猛砍 is its second skill, 筑城之术 its build skill",
            },
        }
    finally:
        archive.close()


# ---------------------------------------------------------------------------
# Codec + service exercise
# ---------------------------------------------------------------------------

def verify_codec_and_service() -> Dict[str, Any]:
    """Round-trip every frame and run one closed harvest plus every refusal."""
    node_id = 0x70000001
    spawn = encode_gather_node_spawn(node_id, 20000, -12.5, 33.25)
    parsed_spawn = decode_add_scene_npc(spawn)
    if (parsed_spawn.npc_id, parsed_spawn.base_id) != (node_id, 20000):
        raise VerifyError("04/05 round-trip lost the node identity")

    hp_frame = encode_gather_node_hp(node_id, 120)
    if NpcHpUpdate.decode(hp_frame).hp != 120:
        raise VerifyError("09/00 round-trip lost the HP value")

    remove = encode_gather_node_remove(node_id)
    if decode_remove_scene_npc(remove).npc_id != node_id:
        raise VerifyError("04/06 round-trip lost the node id")

    grant = encode_gather_produce_grant(ITEM_WOOD, instance_id=0x0BADF00D)
    if decode_add_item(grant).item_base_id != ITEM_WOOD:
        raise VerifyError("06/01 round-trip lost the item id")

    request = GatherRequest(
        skill_id=13,
        skill_level=1,
        origin_x=-12.5,
        origin_z=4.5,
        targets=(GatherTarget(node_id, OBJECT_KIND_NPC),),
    )
    encoded = request.encode()
    if decode_gather_request(encoded) != request:
        raise VerifyError("C2S 08/01 round-trip mismatch")
    if len(encoded) != 19:
        raise VerifyError(f"C2S 08/01 must be 19B for one target, got {len(encoded)}B")

    policy = GatherPolicy()
    service = GatherService(policy)
    service.add_node(node_id, 20000, -12.0, 4.0)
    actor = GatherActor(1, PROFESSION_WORKER, AXE_ITEM_BASE_ID, (13, 14, 15), -12.5, 4.5)
    service.attach_actor(actor)

    first = service.handle_frame(encoded, now_s=100.0)
    if not first.accepted or first.hp_after != policy.node_max_hp - policy.damage_skill_13:
        raise VerifyError(f"first hit did not land: {first.to_dict()}")
    if first.produce:
        raise VerifyError("first hit must not produce")

    second = service.handle_frame(encoded, now_s=100.0 + policy.cooldown_s)
    if not second.accepted or not second.depleted:
        raise VerifyError(f"second hit did not deplete the node: {second.to_dict()}")
    if len(second.produce) != 1 or second.produce[0].item_base_id != ITEM_WOOD:
        raise VerifyError(f"depletion must produce exactly one 木材: {second.to_dict()}")
    if len(second.frames) != 4:
        raise VerifyError(f"depletion must emit 4 frames, got {len(second.frames)}")

    again = service.handle_frame(encoded, now_s=200.0)
    if again.accepted or again.produce or again.frames:
        raise VerifyError(f"a depleted node must refuse silently: {again.to_dict()}")

    respawn_frames = service.tick(100.0 + policy.cooldown_s * 2 + policy.respawn_s)
    if len(respawn_frames) != 3:
        raise VerifyError(f"respawn must emit remove-stump/spawn/hp, got {len(respawn_frames)}")

    refusals = {
        "target_not_npc": GatherRequest(
            skill_id=13, skill_level=1, origin_x=-12.5, origin_z=4.5,
            targets=(GatherTarget(node_id, 1),),
        ),
        "unknown_node": GatherRequest(
            skill_id=13, skill_level=1, origin_x=-12.5, origin_z=4.5,
            targets=(GatherTarget(0x7000FFFF, OBJECT_KIND_NPC),),
        ),
        "skill_not_gather": GatherRequest(
            skill_id=3, skill_level=1, origin_x=-12.5, origin_z=4.5,
            targets=(GatherTarget(node_id, OBJECT_KIND_NPC),),
        ),
        "target_count": GatherRequest(
            skill_id=13, skill_level=1, origin_x=-12.5, origin_z=4.5, targets=(),
        ),
    }
    fresh = GatherService(policy)
    fresh.add_node(node_id, 20000, -12.0, 4.0)
    fresh.attach_actor(actor)
    refusal_results = {}
    for expected_code, bad_request in refusals.items():
        outcome = fresh.handle_frame(bad_request.encode(), now_s=10.0)
        if outcome.accepted or outcome.reason_code != expected_code or outcome.frames or outcome.produce:
            raise VerifyError(f"{expected_code}: got {outcome.to_dict()}")
        refusal_results[expected_code] = outcome.to_dict()

    far = GatherService(policy)
    far.add_node(node_id, 20000, 100.0, 100.0)
    far.attach_actor(actor)
    distance_outcome = far.handle_frame(encoded, now_s=10.0)
    if distance_outcome.reason_code != "out_of_range":
        raise VerifyError(f"distance guard failed: {distance_outcome.to_dict()}")
    refusal_results["out_of_range"] = distance_outcome.to_dict()

    wrong_profession = GatherService(policy)
    wrong_profession.add_node(node_id, 20000, -12.0, 4.0)
    wrong_profession.attach_actor(
        GatherActor(2, 3, 11, (3, 4), -12.5, 4.5)
    )
    profession_outcome = wrong_profession.handle_frame(encoded, now_s=10.0)
    if profession_outcome.reason_code != "profession_not_worker":
        raise VerifyError(f"profession guard failed: {profession_outcome.to_dict()}")
    refusal_results["profession_not_worker"] = profession_outcome.to_dict()

    cooldown_service = GatherService(policy)
    cooldown_service.add_node(node_id, 20000, -12.0, 4.0)
    cooldown_service.attach_actor(actor)
    cooldown_service.handle_frame(encoded, now_s=10.0)
    cooldown_outcome = cooldown_service.handle_frame(encoded, now_s=10.01)
    if cooldown_outcome.reason_code != "cooldown":
        raise VerifyError(f"cooldown guard failed: {cooldown_outcome.to_dict()}")
    refusal_results["cooldown"] = cooldown_outcome.to_dict()

    ore_service = GatherService(policy)
    ore_service.add_node(0x70000009, 20002, 0.0, 0.0)
    ore_service.attach_actor(GatherActor(3, PROFESSION_WORKER, AXE_ITEM_BASE_ID, (13, 14), 0.5, 0.5))
    ore_request = GatherRequest(
        skill_id=14, skill_level=1, origin_x=0.5, origin_z=0.5,
        targets=(GatherTarget(0x70000009, OBJECT_KIND_NPC),),
    )
    ore_hits = [
        ore_service.handle_frame(ore_request.encode(), now_s=5.0 + i * policy.cooldown_s)
        for i in range(2)
    ]
    if not ore_hits[-1].depleted or ore_hits[-1].produce[0].item_base_id != ITEM_ORE:
        raise VerifyError(f"ore node did not yield 矿石: {ore_hits[-1].to_dict()}")
    if len(ore_hits[-1].frames) != 3:
        raise VerifyError("ore heaps have no stump row, so depletion emits 3 frames")

    return {
        "frames": {
            "node_spawn_04_05": spawn.hex(),
            "node_hp_09_00": hp_frame.hex(),
            "node_remove_04_06": remove.hex(),
            "produce_grant_06_01": grant.hex(),
            "client_request_08_01": encoded.hex(),
        },
        "closed_loop": {
            "hit_1": first.to_dict(),
            "hit_2_deplete": second.to_dict(),
            "after_depletion": again.to_dict(),
            "respawn_frames": [f.hex() for f in respawn_frames],
            "ore_depletion_frames": [f.hex() for f in ore_hits[-1].frames],
        },
        "refusals": refusal_results,
        "policy": policy.to_dict(),
        "stump_ids": {base: stump_base_for(base) for base in sorted(GATHER_NODE_SPECS)},
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_flow(codec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One closed loop, frame by frame, in the exact order the wire carries it."""
    frames = codec["frames"]
    deplete = codec["closed_loop"]["hit_2_deplete"]
    return [
        {
            "step": 1,
            "dir": "S2C",
            "frame": "04/05",
            "bytes": len(bytes.fromhex(frames["node_spawn_04_05"])),
            "hex": frames["node_spawn_04_05"],
            "note": "预置：把树木(20000)作为 kind 2 场景 NPC 下发",
        },
        {
            "step": 2,
            "dir": "S2C",
            "frame": "09/00",
            "bytes": len(bytes.fromhex(frames["node_hp_09_00"])),
            "hex": frames["node_hp_09_00"],
            "note": "预置：节点初始血量（唯一被证实的场景对象血量通道）",
        },
        {
            "step": 3,
            "dir": "C2S",
            "frame": "08/01",
            "bytes": len(bytes.fromhex(frames["client_request_08_01"])),
            "hex": frames["client_request_08_01"],
            "note": "工人按技能 13 斧劈，目标 (node_id, kind=2)，携带施法者 x/z",
        },
        {
            "step": 4,
            "dir": "S2C",
            "frame": "09/00",
            "bytes": len(bytes.fromhex(deplete["frames_hex"][0])),
            "hex": deplete["frames_hex"][0],
            "note": "校验通过后先掉血（此帧为第二刀后的 0）",
        },
        {
            "step": 5,
            "dir": "S2C",
            "frame": "04/06",
            "bytes": len(bytes.fromhex(deplete["frames_hex"][1])),
            "hex": deplete["frames_hex"][1],
            "note": "归零后移除倒下的节点",
        },
        {
            "step": 6,
            "dir": "S2C",
            "frame": "04/05",
            "bytes": len(bytes.fromhex(deplete["frames_hex"][2])),
            "hex": deplete["frames_hex"][2],
            "note": "同坐标生成该树种的树桩（20000->20001；矿堆无树桩行）",
        },
        {
            "step": 7,
            "dir": "S2C",
            "frame": "06/01",
            "bytes": len(bytes.fromhex(deplete["frames_hex"][3])),
            "hex": deplete["frames_hex"][3],
            "note": "一次产出：木材 7 入主背包（数量/槽位为 local_policy）",
        },
    ]


def build_report() -> Dict[str, Any]:
    binary = verify_binary()
    tables = verify_tables()
    codec = verify_codec_and_service()

    claims = [
        {
            "id": "G1",
            "zh": "C2S 08/01 的每个目标由 u32 对象 id 与 u8 kind 组成，kind 与 04/10、04/18、09/00 共用同一套场景对象键（1 角色/2 NPC/3 非角色）。",
            "evidence": "0x100dabac mov ecx,[eax+4] / mov [ebx-4],ecx / mov dl,[eax+8] / mov [ebx],dl",
            "confidence": "proven",
        },
        {
            "id": "G2",
            "zh": "工人技能 13 斧劈、14 猛砍 的 SkillBase.target=1；target 列位于行偏移 0x23，并被送去查 tableSkillTarget。",
            "evidence": "0x100de576 mov ecx,[esi+0x23] -> 0x100de583 push 0x10864114 (tableSkillTarget)",
            "confidence": "proven",
        },
        {
            "id": "G3",
            "zh": "SkillTarget 第 1 行比普通攻击第 2 行多允许一类目标对象，说明斧劈/猛砍确实打的是普通攻击无法选中的对象类别。",
            "evidence": "SkillTarget.tbl32 targetType row1 vs row2 set difference",
            "confidence": "proven",
        },
        {
            "id": "G4",
            "zh": "节点血量只能走 09/00（kind 2，零值进入 +0x210 死亡路径）；07/02 是角色血量，两者不可互换。",
            "evidence": "0x101e6b40/0x101e6b7a/0x101e6be2/0x101e6bf8 (kind 2) vs 0x101e6250 (kind 1)",
            "confidence": "proven",
        },
        {
            "id": "G5",
            "zh": "07/08 在 GamePro_Main 默认分支仍转发基类，基类解析到 SODM+0x70；它按 kind 1 取记录并写 f32[+0x60]，既不是缺失处理器，也不是 NPC 血量。",
            "evidence": "0x100b6052 -> 0x100811b0 -> 0x100812f0 -> 0x101e63f0",
            "confidence": "proven",
        },
        {
            "id": "G6",
            "zh": "E/X 拾取路径按 NpcBase.SubType 白名单判断，树木(5)、矿堆(6)、石块(19)、树桩(21) 全部被拒绝，所以采集不可能是 04/10。",
            "evidence": "0x1028e6ea kind 分支 + 0x1028e7a0/0x1028e7ac SubType 跳表",
            "confidence": "proven",
        },
        {
            "id": "G7",
            "zh": "树木/矿堆的存活态与树桩态分别是不同 NpcBase 行（20000-20008），砍倒后换树桩是表驱动而非自造。",
            "evidence": "NpcBase.tbl32 SubType 5/6/21 rows + objfile shuzhuang*",
            "confidence": "proven",
        },
        {
            "id": "G8",
            "zh": "客户端的砍树请求确实带 kind=2 的目标——这一点由共用对象键推断，尚未在实机上抓到原版报文。",
            "evidence": "G1 + G2 + G6 的交集",
            "confidence": "inferred_needs_runtime_packet",
        },
        {
            "id": "G9",
            "zh": "木材/矿石/蘑菇木材/椰子木材 与 节点 objfile 只是命名对应，没有任何列把节点和产出连起来。",
            "evidence": "NpcBase.objfile vs ItemBase.objfile/subTypeDesc",
            "confidence": "naming_correlated",
        },
    ]

    return {
        "schema_version": 1,
        "kind": "myhero_gather_protocol_recovery",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": "D3",
        "scope": "one worker harvests one ore/tree node: request -> validation -> node state -> single produce",
        "source": {
            "dll": binary["dlls"],
            "archive": tables["archive"],
        },
        "claims": claims,
        "binary": {
            "instruction_anchors": binary["instruction_anchors"],
            "switch_tables": binary["switch_tables"],
            "sodm_vtable_slots": binary["sodm_vtable_slots"],
            "carry_eligibility": binary["carry_eligibility"],
        },
        "tables": tables,
        "frames": codec["frames"],
        "flow": build_flow(codec),
        "integration": {
            "parameters": INTEGRATION_PARAMETERS,
            "api": [
                "service = GatherService(policy=None)",
                "service.add_node(node_id, base_id, x, z, hp=None) -> GatherNode",
                "service.attach_actor(GatherActor.from_loadout(actor_id, main_loadout, x, z))",
                "service.spawn_frames() -> tuple[bytes, ...]  # 04/05 + 09/00 per alive node",
                "outcome = service.handle_frame(raw_c2s_08_01, now_s=..., actor=None) -> GatherOutcome",
                "service.tick(now_s) -> tuple[bytes, ...]     # respawn frames",
                "service.snapshot() -> dict                   # node/actor/policy dump",
            ],
            "outcome": {
                "accepted": "bool",
                "reason_code": "one of REASON_CODES; 'ok' only on an applied hit",
                "frames": "already encoded S2C frames in send order",
                "produce": "tuple[ProduceAward(item_base_id, count, instance_id, slot)]; the caller applies it",
                "hp_before": "int | None",
                "hp_after": "int | None",
                "next_allowed_at": "float | None (global cooldown)",
            },
            "never_mutates": "the service owns only its node table; a refused request returns no frames and no produce",
        },
        "closed_loop": codec["closed_loop"],
        "refusals": codec["refusals"],
        "policy": codec["policy"],
        "stump_ids": codec["stump_ids"],
        "not_closed": [
            {
                "id": "N1",
                "zh": "没有在原版客户端里抓到 08/01 的实机报文，kind=2 的目标仍属推断；需要一次实机采矿抓包。",
            },
            {
                "id": "N2",
                "zh": "节点血量、单次伤害、产出数量、刷新时间在原版表里没有列，全部是 local_policy。",
            },
            {
                "id": "N3",
                "zh": "木材/矿石与节点的对应是命名对应，不是表关联。",
            },
            {
                "id": "N4",
                "zh": "搬运（04/31）、造塔（SkillBase 15 筑城之术 / SceneBuildBase）未接入，留到下一阶段。",
            },
            {
                "id": "N5",
                "zh": "采集后客户端的模型换装（NpcBase.ObjList 的 90-shumuB.jbo 这类条目）没有解析出阈值消费点，未作声明。",
            },
            {
                "id": "N6",
                "zh": "静态锚点全通过不等于实机已采矿：客户端是否接受 09/00 掉血与 04/06/04/05 换桩仍需实机确认。",
            },
        ],
        "test_command": "python -m unittest tests.test_myhero_gather_flow -v",
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write-report",
        nargs="?",
        const=str(DEFAULT_REPORT_PATH),
        default=None,
        help="write the evidence report JSON (default path shown above)",
    )
    args = parser.parse_args(argv)

    report = build_report()
    binary = report["binary"]
    nodes = report["tables"]["npc_base"]["gather_nodes"]
    print(
        "anchors={anchors} switches={switches} carry_rejected={carry} nodes={nodes} "
        "skills={skills} closed_loop_produce={produce}".format(
            anchors=len(binary["instruction_anchors"]),
            switches=len(binary["switch_tables"]),
            carry=binary["carry_eligibility"]["rejected_subtypes"],
            nodes=len(nodes),
            skills=[row["ID"] for row in report["tables"]["skill_base"]["rows"]],
            produce=[a["item_base_id"] for a in report["closed_loop"]["hit_2_deplete"]["produce"]],
        )
    )
    print("refusals:", sorted(report["refusals"]))
    print("frames:", {k: len(bytes.fromhex(v)) for k, v in report["frames"].items()})

    if args.write_report:
        path = Path(args.write_report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
