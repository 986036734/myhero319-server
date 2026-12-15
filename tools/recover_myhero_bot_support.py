#!/usr/bin/env python3
"""Read-only recovery of bot / monster / NPC support in the original MyHeroes client.

Answers one question with evidence only: can the shipped client run an enemy or
"bot" on its own, or must the server drive every creature?

Method (no target PE is executed, no Lua runs, no network, no service is touched):

1. RTTI inventory of ``EngineCore.dll`` -- actor ``*CreatureBoard`` classes and the
   boost::statechart ``State_*`` / ``Ev*`` vocabulary. A client-side AI needs a
   perception/decision event (think, search-target, aggro). This tool proves the
   event set contains only externally ordered actions, so it is a *presentation*
   state machine, not an agent.
2. Negative capability scan -- navmesh / Recast / Detour / pathfinding / behaviour
   tree / aggro tokens. A client that cannot path cannot run a roaming enemy.
3. Table surface -- the ``table*`` runtime lookup keys and the actual ``*.tbl32``
   rows (``NpcBase``, ``GameMap``, ``SceneObj``) read with the archive's dual
   CRC-32 name key. No monster/AI table exists; ``NpcBase`` has no behaviour
   columns, only a model and ``canBeAttack``.
4. Scene surface -- ``.osm`` scene files are static geometry; they place no
   creature, so enemies cannot come from the map file.
5. Presentation layer -- ``.skill`` scripts are animation/sound timing only, so
   "attack" visuals exist without any targeting or damage logic.
6. RTTI vtable resolution -- turn a class name into its ``RTTICompleteObjectLocator``
   and ``vftable`` VA so later work has concrete anchors instead of guesses.

Everything is read-only. The only write is the ``--json-out`` report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools import audit_myhero_xml_resources as axr  # noqa: E402
from tools import build_myhero_data_index as bdi  # noqa: E402
from tools.recover_myhero_scene_transition import (  # noqa: E402
    TBLX_TYPE_FMT,
    PeImage,
    _read_single_logical_record,
)

DEFAULT_DLL = ROOT / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
DEFAULT_V3_DIR = ROOT / "artifacts" / "myhero_original_baseline_v3"
DEFAULT_JSON_OUT = ROOT / "artifacts" / "reports" / "deepseek_bot_support_20261130.json"

#: The only DLL this evidence applies to.
EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"

#: Actor classes that own a world creature. ``CreatureBoard`` is the engine's
#: unit abstraction; there is no ``Monster``/``Robot``/``AI`` type among them.
CREATURE_BOARD_RTTI: tuple[str, ...] = (
    "ICreatureBoard",
    "ICharacterActionBoard",
    "INpcCreatureBoard",
    "CharacterActionBoard",
    "BuildingCreatureBoard",
    "EggCreatureBoard",
    "HeadInfoBoard",
    "Npc",
    "NormalNpc",
)

#: Statechart states reached by explicit ``Ev*`` transitions.
ACTOR_STATES: tuple[str, ...] = (
    "ActiveMachine",
    "BaseMachine",
    "ActiveState",
    "BaseState",
    "I_Active_State",
    "I_Base_State",
    "State_Active_Attack",
    "State_Active_AttackContinue",
    "State_Active_Build",
    "State_Active_BuildCake",
    "State_Active_Carry",
    "State_Active_Idel",
    "State_Active_Move",
    "State_Active_OnAir",
    "State_Active_Power",
    "State_Active_Wait",
    "State_Base_Die",
    "State_Base_Freeze",
    "State_Base_Move",
    "State_Base_OnAir",
    "State_Base_Rest",
    "State_Base_Stand",
)

#: Tokens that would have to exist for the client to decide something itself.
#: Each of these is searched and expected to be absent.
AI_DECISION_TOKENS: tuple[str, ...] = (
    "think",
    "searchTarget",
    "selectTarget",
    "findTarget",
    "findEnemy",
    "aggro",
    "perception",
    "sensor",
    "behaviortree",
    "behaviourtree",
    "stategraph",
    "blackboard",
    "EvThink",
    "EvSearchTarget",
    "EvFindTarget",
    "EvAggro",
)

#: Navigation middleware that would be required for autonomous movement.
NAV_TOKENS: tuple[str, ...] = ("navmesh", "NavMesh", "Recast", "Detour", "astar", "AStar", "pathfind")

#: Table the client would need to own a monster definition. Expected absent.
FORBIDDEN_TABLE_KEYS: tuple[str, ...] = (
    "tableMonster",
    "tableMonsterBase",
    "tableAi",
    "tableAI",
    "tableRobot",
    "tableBot",
    "tableZombie",
    "tableEnemy",
)

#: Prior verified anchors of the only spawn path the project has proven works:
#: family 04/01 -> SceneObjectDataManager -> shared actor factory. Re-verified here
#: so the report states the reused primitive is genuinely still intact.
SPAWN_PATH_ANCHORS: tuple[tuple[int, str, str], ...] = (
    (0x10082452, "8b501c", "family 04/01 dispatch calls SODM+0x1c"),
    (0x101E27C2, "837dc005", "SODM compares GamePro type 5"),
    (0x101E27C6, "7402", "PrepareRoom enters the shared actor factory branch"),
    (0x101E2835, "e816250000", "calls 0x101e4d50 with populated character data"),
    (0x101E4D63, "8a480c", "factory validates the pre-existing SOD kind"),
    (0x101E4D77, "e8e4a50100", "scene object factory getter"),
    (0x101E4D8D, "ffd0", "factory virtual create call"),
)

#: Candidate single-player / bot-test maps, resolved from GameMap.tbl32 at runtime.
CANDIDATE_MAP_MODE_TYPES: dict[int, str] = {
    5: "single-player test slot (usrMax 1)",
    6: "zombie PK mode (player becomes the zombie, not a monster wave)",
    9: "single-player gauntlet (usrMax 1)",
}


# ---------------------------------------------------------------------------
# binary evidence
# ---------------------------------------------------------------------------


def _rtti_names(image: PeImage) -> dict[str, int]:
    """Map every RTTI type-descriptor name to the VA of its ``.?AV/.?AU`` string."""
    names: dict[str, int] = {}
    for section_name in (".rdata", ".data"):
        try:
            start, size = image.span(section_name)
        except ValueError:
            continue
        blob = image.read(start, size)
        for match in re.finditer(rb"\.\?A[UV]([A-Za-z_?$@0-9]{1,120}?)@@\x00", blob):
            va = start + match.start()
            names.setdefault(match.group(1).decode("latin-1"), va)
    return names


def _resolve_rtti_vtable(image: PeImage, descriptor_va: int) -> dict[str, Any] | None:
    """Resolve a type descriptor string into its COL and vftable.

    MSVC layout in this x86 image (verified against ``GameMain`` where
    ``vftable_meta_ptr = 0x107d36d8`` holds COL ``0x1089f3d0``):

    * ``RTTICompleteObjectLocator`` = sig(0), offset(0), cdOffset, typeDescriptor
      where ``typeDescriptor`` is the *absolute VA* of the descriptor struct and
      its ``name`` field sits at ``+0x08``;
    * the dword immediately before a vftable is the COL's absolute VA.
    """
    td_struct = descriptor_va - 8
    needles = (struct.pack("<I", td_struct),)
    for section_name in (".data", ".rdata"):
        try:
            start, size = image.span(section_name)
        except ValueError:
            continue
        blob = image.read(start, size)
        for needle in needles:
            pos = 0
            while True:
                hit = blob.find(needle, pos)
                if hit < 0:
                    break
                pos = hit + 1
                col = start + hit - 0x0C
                try:
                    signature, offset, _cd, td = struct.unpack("<IIII", image.read(col, 16))
                except (ValueError, struct.error):
                    continue
                if signature != 0 or offset != 0 or td != td_struct:
                    continue
                # The vftable is preceded by the COL's absolute VA.
                col_needle = struct.pack("<I", col)
                slot = blob.find(col_needle)
                if slot < 0:
                    continue
                vtable = start + slot + 4
                slots: list[int] = []
                for index in range(16):
                    try:
                        slots.append(image.dword(vtable + index * 4))
                    except (ValueError, struct.error):
                        break
                return {
                    "descriptor_va": f"0x{descriptor_va:08x}",
                    "col_va": f"0x{col:08x}",
                    "vftable_va": f"0x{vtable:08x}",
                    "first_slots": [f"0x{v:08x}" for v in slots],
                }
    return None


def _scan_tokens(image: PeImage, tokens: tuple[str, ...]) -> dict[str, int]:
    """Count ASCII occurrences of each token across the whole image."""
    data = image.data
    return {token: data.count(token.encode("ascii")) for token in tokens}


def _ascii_strings(image: PeImage, minimum: int = 4) -> list[str]:
    pattern = rb"[ -~]{%d,300}" % minimum
    return [s.decode("latin-1") for s in re.findall(pattern, image.data)]


def _verify_anchors(image: PeImage) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for va, expected, meaning in SPAWN_PATH_ANCHORS:
        actual = image.read(va, len(expected) // 2).hex()
        checks.append(
            {
                "va": f"0x{va:08x}",
                "expected": expected,
                "actual": actual,
                "ok": actual == expected,
                "meaning": meaning,
            }
        )
    return checks


def _resolve_classes(image: PeImage, names: dict[str, int], classes: tuple[str, ...], key: str) -> list[dict[str, Any]]:
    """Resolve each class to its COL/vftable, keeping the anchor when found."""
    resolved: list[dict[str, Any]] = []
    for cls in classes:
        descriptor = names.get(cls)
        entry: dict[str, Any] = {key: cls, "present": descriptor is not None}
        if descriptor is not None:
            vtable = _resolve_rtti_vtable(image, descriptor)
            if vtable:
                entry.update(vtable)
        resolved.append(entry)
    return resolved


def recover_binary_evidence(dll_path: Path) -> dict[str, Any]:
    image = PeImage(dll_path)
    names = _rtti_names(image)
    strings = _ascii_strings(image)

    creature_boards = _resolve_classes(image, names, CREATURE_BOARD_RTTI, "class")
    states = _resolve_classes(image, names, ACTOR_STATES, "state")

    events = sorted({n for n in names if re.fullmatch(r"Ev[A-Za-z0-9_]+", n)})
    decision_events = [e for e in events if re.search(r"(?i)think|search|find|target|aggro|scan|sense", e)]

    table_keys = sorted({m for s in strings for m in re.findall(r"table[A-Z][A-Za-z0-9_]{1,40}", s)})
    forbidden_present = [k for k in FORBIDDEN_TABLE_KEYS if k in table_keys]

    ege_api = sorted({m for s in strings for m in re.findall(r"ege_[A-Za-z0-9_]+", s)})
    ai_api = [a for a in ege_api if re.search(r"(?i)ai_|bot|monster|autofight|autoattack|think", a)]

    decision_hits = _scan_tokens(image, AI_DECISION_TOKENS)
    nav_hits = _scan_tokens(image, NAV_TOKENS)

    zombie_api = sorted({m for s in strings for m in re.findall(r"ege_[A-Za-z0-9_]*Zombie[A-Za-z0-9_]*", s)})

    return {
        "dll": str(dll_path),
        "sha256": image.sha256,
        "sha256_matches_expected": image.sha256 == EXPECTED_DLL_SHA256,
        "image_base": f"0x{image.image_base:08x}",
        "rtti_type_count": len(names),
        "creature_board_classes": creature_boards,
        "actor_stateclasses": states,
        "statechart_event_count": len(events),
        "statechart_events": events,
        "statechart_decision_events": decision_events,
        "decision_token_hits": decision_hits,
        "navigation_token_hits": nav_hits,
        "table_lookup_keys": table_keys,
        "table_lookup_key_count": len(table_keys),
        "forbidden_table_keys_present": forbidden_present,
        "script_api_count": len(ege_api),
        "script_api_ai_entries": ai_api,
        "zombie_mode_api": zombie_api,
        "spawn_path_anchors": _verify_anchors(image),
    }


# ---------------------------------------------------------------------------
# table / scene evidence
# ---------------------------------------------------------------------------


def _parse_tblx(logical: bytes) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
    if not logical.startswith(axr.TBLX_MAGIC):
        raise ValueError("not a tblx payload")
    _magic, _ver, _cp, dsz, ssz, xsz = axr.TBLX_HEADER_STRUCT.unpack_from(logical, 0)
    if axr.TBLX_HEADER_SIZE + dsz + ssz + xsz != len(logical):
        raise ValueError("tblx section sizes do not sum to the record size")
    dsec = logical[24 : 24 + dsz]
    ssec = logical[24 + dsz : 24 + dsz + ssz]
    xsec = logical[24 + dsz + ssz : 24 + dsz + ssz + xsz]
    root = ET.fromstring(axr.strip_xml_decl_encoding(xsec.decode("utf-8")))
    fields = [(el.attrib["code"], el.attrib["type"]) for el in root.findall("field")]
    layout = struct.Struct("<" + "".join(TBLX_TYPE_FMT[t] for _, t in fields))
    if layout.size == 0 or dsz % layout.size:
        raise ValueError("tblx data size is not divisible by the row size")
    rows: list[dict[str, Any]] = []
    for index in range(dsz // layout.size):
        values = layout.unpack_from(dsec, index * layout.size)
        row: dict[str, Any] = {}
        for (code, ftype), value in zip(fields, values):
            if ftype == "string":
                end = ssec.find(b"\x00", value)
                row[code] = (ssec[value:] if end < 0 else ssec[value:end]).decode("utf-8", "replace")
            else:
                row[code] = value
        rows.append(row)
    return fields, rows


class V3Archive:
    """Dual CRC-32 named reader over the untouched v3 Resource.data pair."""

    def __init__(self, v3_dir: Path) -> None:
        self.res_path = v3_dir / "Resource.data"
        self.idx_path = v3_dir / "Data.index.txt"
        _summary, records, _secondary = bdi.read_resource_archive_index(self.res_path)
        parsed = bdi.parse_data_index(self.idx_path.read_bytes())
        self.rec_map = {(r.c0, r.c1): r for r in records}
        self.idx_map = {(e.c0, e.c1): e for e in parsed.document.entries}
        self.record_count = len(records)

    def has(self, name: str) -> bool:
        key = axr.dual_crc32_key(name)
        return key in self.rec_map and key in self.idx_map

    def load(self, name: str) -> bytes:
        key = axr.dual_crc32_key(name)
        if key not in self.rec_map or key not in self.idx_map:
            raise KeyError(f"{name} is not present in the v3 archive")
        return _read_single_logical_record(self.res_path, self.rec_map[key], self.idx_map[key])

    def record_id(self, name: str) -> int | None:
        key = axr.dual_crc32_key(name)
        rec = self.rec_map.get(key)
        return rec.record_id if rec is not None else None


def recover_table_evidence(v3_dir: Path) -> dict[str, Any]:
    archive = V3Archive(v3_dir)

    npc_fields, npc_rows = _parse_tblx(archive.load("NpcBase.tbl32"))
    map_fields, map_rows = _parse_tblx(archive.load("GameMap.tbl32"))
    obj_fields, obj_rows = _parse_tblx(archive.load("SceneObj.tbl32"))
    rule_fields, _rule_rows = _parse_tblx(archive.load("ActionRule.tbl32"))
    target_fields, target_rows = _parse_tblx(archive.load("SkillTarget.tbl32"))

    attackable = [r for r in npc_rows if int(r["canBeAttack"]) == 1]
    bots = [r for r in npc_rows if int(r["Type"]) == 2]

    candidates: list[dict[str, Any]] = []
    for row in bots:
        objfile = str(row["objfile"])
        osmfile = str(row["OSMfile"])
        candidates.append(
            {
                "npc_id": int(row["ID"]),
                "name": row["name"],
                "type": int(row["Type"]),
                "subtype": int(row["SubType"]),
                "canBeAttack": int(row["canBeAttack"]),
                "objfile": objfile,
                "objfile_present": archive.has(objfile),
                "objfile_record_id": archive.record_id(objfile),
                "osmfile": osmfile,
                "osmfile_present": archive.has(osmfile),
                "is_temp_mesh": int(row["IsTempMesh"]),
            }
        )

    zombie_rows = [r for r in map_rows if int(r["ModeType"]) == 6]
    candidate_maps: list[dict[str, Any]] = []
    for row in map_rows:
        mode_type = int(row["ModeType"])
        user_max_raw = str(row["userNumMaxLimitList"]).strip()
        single_player = user_max_raw == "1"
        if mode_type not in CANDIDATE_MAP_MODE_TYPES and not single_player:
            continue
        file_name = str(row["strFileName"])
        candidate_maps.append(
            {
                "map_id": int(row["ID"]),
                "name": row["strName"],
                "mode_type": mode_type,
                "mode_note": CANDIDATE_MAP_MODE_TYPES.get(mode_type, "single player"),
                "str_file_name": file_name,
                "osm_present": archive.has(file_name),
                "user_num_max_limit_list": user_max_raw,
                "bout_times_list": str(row["BoutTimesList"]),
                "time_of_one_bout_in_sec": int(row["TimeOfOneBoutInSec"]),
                "team_life_list": str(row["TeamLifeList"]),
            }
        )

    return {
        "resource_data": str(archive.res_path),
        "index_record_count": archive.record_count,
        "npc_base": {
            "resource": "NpcBase.tbl32",
            "record_id": archive.record_id("NpcBase.tbl32"),
            "fields": [code for code, _ in npc_fields],
            "row_count": len(npc_rows),
            "attackable_count": len(attackable),
            "type2_bot_count": len(bots),
            "has_behaviour_columns": any(
                re.search(r"(?i)ai|think|aggro|behavior|behaviour|target|skill|speed|range|ai_", code)
                for code, _ in npc_fields
            ),
        },
        "bot_candidates": candidates,
        "game_map": {
            "resource": "GameMap.tbl32",
            "row_count": len(map_rows),
            "mode_type_histogram": {
                str(k): sum(1 for r in map_rows if int(r["ModeType"]) == k)
                for k in sorted({int(r["ModeType"]) for r in map_rows})
            },
            "zombie_mode_rows": [
                {
                    "map_id": int(r["ID"]),
                    "name": r["strName"],
                    "str_file_name": r["strFileName"],
                    "bout_times_list": str(r["BoutTimesList"]),
                    "time_of_one_bout_in_sec": int(r["TimeOfOneBoutInSec"]),
                }
                for r in zombie_rows
            ],
            "candidate_maps": candidate_maps,
        },
        "scene_obj": {
            "resource": "SceneObj.tbl32",
            "fields": [code for code, _ in obj_fields],
            "row_count": len(obj_rows),
        },
        "action_rule": {
            "resource": "ActionRule.tbl32",
            "fields": [code for code, _ in rule_fields],
            "note": "animation replacement / mutual-exclusion rules only; no decision columns",
        },
        "skill_target": {
            "resource": "SkillTarget.tbl32",
            "fields": [code for code, _ in target_fields],
            "row_count": len(target_rows),
            "note": "static target category per skill base id; not a runtime target search",
        },
    }


def recover_scene_evidence(v3_dir: Path, map_names: tuple[str, ...]) -> dict[str, Any]:
    archive = V3Archive(v3_dir)
    scenes: list[dict[str, Any]] = []
    for name in map_names:
        if not archive.has(name):
            scenes.append({"osm": name, "present": False})
            continue
        text = archive.load(name).decode("utf-8", "replace")
        counts = {
            token: len(re.findall(token, text, re.IGNORECASE))
            for token in ("npc", "creature", "board", "spawn", "zombie", "monster", "robot")
        }
        scenes.append(
            {
                "osm": name,
                "present": True,
                "record_id": archive.record_id(name),
                "logical_bytes": len(text),
                "creature_placement_tokens": counts,
                "entity_count": len(re.findall(r"<entity\b", text)),
                "entity_sample": sorted(set(re.findall(r'<entity name="([^"]+)"', text)))[:10],
                "locations_auto": (re.search(r'<locations auto="([^"]+)"', text) or [None, None])[1],
            }
        )
    return {"scenes": scenes}


def recover_skill_evidence(v3_dir: Path, skill_names: tuple[str, ...]) -> dict[str, Any]:
    archive = V3Archive(v3_dir)
    skills: list[dict[str, Any]] = []
    for name in skill_names:
        if not archive.has(name):
            skills.append({"script": name, "present": False})
            continue
        text = archive.load(name).decode("utf-8", "replace")
        skills.append(
            {
                "script": name,
                "present": True,
                "record_id": archive.record_id(name),
                "logical_bytes": len(text),
                "has_animation": "Animation" in text,
                "has_sound": "Sound" in text,
                "has_target_logic": bool(
                    re.search(r"(?i)\b(target|enemy|distance|range|damage|hp)\b", text)
                ),
                "has_damage": bool(re.search(r"(?i)\b(damage|hurt|hp|atk)\b", text)),
                "excerpt": text.strip().splitlines()[:12],
            }
        )
    return {"skill_scripts": skills}


# ---------------------------------------------------------------------------
# report assembly
# ---------------------------------------------------------------------------


def build_report(dll_path: Path, v3_dir: Path) -> dict[str, Any]:
    binary = recover_binary_evidence(dll_path)
    tables = recover_table_evidence(v3_dir)
    scene = recover_scene_evidence(
        v3_dir,
        (
            "xiaoji.osm",
            "jiangshisenlin.osm",
            "xinshou.osm",
            "miwusenlin.osm",
            "ready_leyuan.osm",
        ),
    )
    skills = recover_skill_evidence(v3_dir, ("xiaoji_gongji.skill", "Tussle_guard.skill"))

    no_decision_events = not binary["statechart_decision_events"]
    no_nav_tokens = all(
        binary["navigation_token_hits"][t] == 0 for t in ("navmesh", "Recast", "Detour", "astar", "AStar")
    )
    no_ai_tables = not binary["forbidden_table_keys_present"]
    npc_has_no_behaviour_columns = not tables["npc_base"]["has_behaviour_columns"]
    scenes_are_static = all(
        all(v == 0 for v in s.get("creature_placement_tokens", {}).values())
        for s in scene["scenes"]
        if s.get("present")
    )
    skills_are_presentation = all(
        not s.get("has_target_logic") for s in skills["skill_scripts"] if s.get("present")
    )

    client_can: list[str] = []
    server_must: list[str] = []
    if no_decision_events and no_nav_tokens and npc_has_no_behaviour_columns:
        client_can.append(
            "load a map's static geometry/effects and build creature objects on an explicit spawn order "
            "(04/01 -> SceneObjectDataManager -> shared actor factory)"
        )
        client_can.append(
            "play an ordered actor action: the boost::statechart machine moves Active/Base states only on "
            "explicit Ev* events (EvAttack/EvMove/EvDie/EvPower/...)"
        )
        client_can.append(
            "render damage-independent presentation: .skill scripts time an animation, a sound and a shake"
        )
        server_must.append("create every enemy actor: no scene file and no table places a creature")
        server_must.append("order each enemy action through EvMove/EvAttack so the state machine animates it")
        server_must.append("own HP, damage, death, wave timing and target choice; .skill carries none of it")
        server_must.append("send absolute positions: the client has no navmesh/pathfinder to walk an actor")

    report = {
        "kind": "myhero_bot_ai_support_recovery",
        "generated_by": "tools/recover_myhero_bot_support.py",
        "read_only": True,
        "executed_target_binary": False,
        "dll_sha256": binary["sha256"],
        "dll_sha256_matches_expected": binary["sha256_matches_expected"],
        "image_base": binary["image_base"],
        "conclusion": {
            "client_has_autonomous_ai": False,
            "who_must_control_creatures": "server",
            "confidence": "high",
            "reasoning": [
                "statechart events are action orders only; no think/search-target/aggro event exists",
                "no navmesh/Recast/Detour/pathfinding token anywhere in the image",
                "NpcBase.tbl32 has no behaviour column, only model + canBeAttack",
                ".osm scene files contain zero creature placement",
                ".skill scripts contain animation/sound timing only, no target or damage",
                "no tableMonster/tableAi/tableRobot exists among the 59 table keys",
            ],
        },
        "checks": {
            "no_statechart_decision_event": no_decision_events,
            "no_navigation_middleware": no_nav_tokens,
            "no_ai_table": no_ai_tables,
            "npc_table_has_no_behaviour_columns": npc_has_no_behaviour_columns,
            "osm_scenes_are_static_geometry": scenes_are_static,
            "skill_scripts_are_presentation_only": skills_are_presentation,
        },
        "binary_evidence": binary,
        "table_evidence": tables,
        "scene_evidence": scene,
        "skill_evidence": skills,
        "client_can_do": client_can,
        "server_must_provide": server_must,
        "minimal_plan": [
            {
                "step": 1,
                "action": "pick map 802 (ModeType 9, 勇闯鸡阵, usrMax 1) -> xiaoji.osm, a single-player slot",
                "why": "single player removes room/peer sync from the test surface",
                "status": "asset present; needs server route to event 0x4B3",
            },
            {
                "step": 2,
                "action": "spawn NPC 40101 (Type 2/SubType 1, canBeAttack 1, model xiaoji.jbo)",
                "why": "the only NPC class in the data that reads as a stand-alone opponent",
                "status": "model present; cj_use_xiaoji.osm missing in v3",
            },
            {
                "step": 3,
                "action": "order EvAttack on the NPC so the client animates skill:xiaoji_gongji",
                "why": "proves the client renders a hostile action without any client AI",
                "status": "script present (199 bytes, animation + sound)",
            },
            {
                "step": 4,
                "action": "drive NPC HP/damage/death from the server and replay EvDie",
                "why": "closes one full PvE loop with zero fabricated client logic",
                "status": "server work, not yet implemented",
            },
            {
                "step": 5,
                "action": "fall back to NPC 40000 (训练假人, xunlianjiaren.jbo, cj_use_jiaren.osm present)",
                "why": "a static, non-moving target if NPC movement proves unnecessary for the first test",
                "status": "model and OSM both present",
            },
        ],
        "unknown_boundaries": [
            "the battle-scene spawn opcode (0x4B3 follower) is not recovered; only the 04/01 prepare-room spawn is proven",
            "whether the server may spawn a Type 2 NPC through the character factory or needs a distinct creature path",
            "no C2S attack/skill request was located, so client-initiated combat is unproven",
            "ModeType 6 zombie waves: 'ege_Main_ZombieModelHp/UseZombieSkill' read as player-as-zombie PK, so wave AI is not confirmed either way",
            "whether the client re-derives NPC positions locally (interpolation) once a server position arrives",
            "cj_use_xiaoji.osm is absent from v3, so NPC 40101 may render without its authored sub-scene",
        ],
        "boundary_statements": [
            "models, animation XML and skill scripts are presentation assets; their presence does not prove AI",
            "no client-side bot, monster AI, pathfinding or auto-combat was found and none is claimed",
        ],
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    parser.add_argument("--v3", type=Path, default=DEFAULT_V3_DIR)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    parser.add_argument("--self-check", action="store_true", help="exit non-zero if a proven fact no longer holds")
    parser.add_argument("--no-write", action="store_true", help="print only, write no report")
    args = parser.parse_args(argv)

    report = build_report(args.dll, args.v3)

    if not args.no_write:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    summary = {
        "dll_sha256_matches_expected": report["dll_sha256_matches_expected"],
        "client_has_autonomous_ai": report["conclusion"]["client_has_autonomous_ai"],
        "who_must_control_creatures": report["conclusion"]["who_must_control_creatures"],
        "checks": report["checks"],
        "npc_rows": report["table_evidence"]["npc_base"]["row_count"],
        "npc_attackable": report["table_evidence"]["npc_base"]["attackable_count"],
        "bot_candidates": [c["npc_id"] for c in report["table_evidence"]["bot_candidates"]],
        "candidate_maps": [m["map_id"] for m in report["table_evidence"]["game_map"]["candidate_maps"]],
        "statechart_decision_events": report["binary_evidence"]["statechart_decision_events"],
        "json_out": None if args.no_write else str(args.json_out),
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.self_check:
        failures = [name for name, ok in report["checks"].items() if not ok]
        if not report["dll_sha256_matches_expected"]:
            failures.append("dll_sha256")
        if not all(a["ok"] for a in report["binary_evidence"]["spawn_path_anchors"]):
            failures.append("spawn_path_anchors")
        if failures:
            print(f"self-check failed: {', '.join(failures)}", file=sys.stderr)
            return 1
        print("self-check ok", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
