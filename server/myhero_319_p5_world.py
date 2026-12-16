"""3.19 P5 Subsystem: Interactive World (Maya Gold City ID 3 vs TeamPK ID 503),
Neutral Resource Harvesting, Cross-Team Weapon Pickup (1.5s anim delay),
Watchtower 15s Capture (+1 score/sec + heal + teleport), Princess E-Carry & Rescue,
Match Settlement & FightBox Draw, Cake Rest Room (ID 301), and Extended Modes.

Evidence & policy boundaries:
- Wire formats for 04/05, 04/06, 04/10, 04/11->04/12, 04/13, 04/18, 04/19, 04/1d,
  04/1f, 04/20, 04/21, 04/22, 04/2e, 04/32, 04/34, 04/3d->04/3f, 04/3e, 04/40, 04/52,
  04/55..57, 04/65, 04/6f, 04/76..7a, 04/a3, 07/0c, 0e/09, 0e/0b..0d, 0e/30, 0e/3b..3e,
  0e/47->0e/48, 0e/56 are [原版已验证] directly from `myhero_319_protocol_spec.json`.
- NpcBase IDs (`11000..11009` weapon buildings, `12000` tower, `13000` princess, `17014` portal,
  `20000->20001` tree->stump, `20002->20003->20004->20005` ore stages), ItemBase scene IDs
  (`7` wood, `8` ore, `10..19` profession weapons), `FightBox.tbl32`, and `CharacterLevel.tbl32`
  (`expNeeded`, `warResultAwardParam`) are [原版已验证] from 3.19 tables.
- Dynamic building/resource coordinates (when not yet hand-tuned via `/ed`), exact tower capture
  tick rate (15s, +1/s), 1.5s weapon pickup animation delay, and match-award formulas are
  explicitly marked [重构版自定].
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
import math
from pathlib import Path
import random
import struct
import time
from typing import Any

from server import myhero_postauth_codec as post
from server import myhero_319_scene as scene319
from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_map_editor import BUILDING_KINDS, MAX_EDITOR_NPCS, MapLayoutStore319, validate_entity_specs
from server.myhero_319_map_geometry import MapGeometry319, default_map_geometry319
from server.myhero_319_p4_combat import (
    BOMB_SKILLS,
    BattleCombat319,
    ENTITY_NPC,
    ENTITY_USER,
    REPAIR_SKILLS,
    STATUS_REVIVE_INVINCIBLE,
    STATUS_SUITE_PORTAL_BUFF,
    encode_attack_skill_down,
    encode_defencer_result,
)
from server.myhero_319_p2 import encode_money_snapshot, encode_system_message

# [原版已验证] ItemBase.tbl32 weapon itemID -> (professionID, professionLevel)
WEAPON_ITEM_TO_PROF: dict[int, tuple[int, int]] = {
    10: (2, 1),  # 斧头 -> 建筑专家
    15: (2, 2),  # 小炸弹 -> 爆破专家
    11: (3, 1),  # 长刀 -> 巨剑近卫
    16: (3, 2),  # 长枪 -> 长枪近卫
    12: (4, 1),  # 单手弩 -> 弓箭手
    17: (4, 2),  # 火枪 -> 火枪手
    13: (5, 1),  # 火法杖 -> 烈焰法师
    18: (5, 2),  # 冰法杖 -> 寒霜法师
    14: (6, 1),  # 治疗权杖 -> 光明祭司
    19: (6, 2),  # 黑暗法仗 -> 黑暗祭司
}

# [原版已验证] Lv1 -> Lv2 profession weapon upgrade mapping (when building reaches Lv2 via wood/ore)
LV1_TO_LV2_WEAPON: dict[int, int] = {
    10: 15,  # 斧头(2,1) -> 小炸弹(2,2)
    11: 16,  # 长刀(3,1) -> 长枪(3,2)
    12: 17,  # 单手弩(4,1) -> 火枪(4,2)
    13: 18,  # 火法杖(5,1) -> 冰法杖(5,2)
    14: 19,  # 治疗权杖(6,1) -> 黑暗法杖(6,2)
}

# [原版已验证] Ranged expedition monster NPC base IDs (NpcBase.tbl32)
RANGED_PVE_MONSTERS = frozenset({
    40107, 40108, 40109, 40110,  # 海贼弓手/法师/术士/爆破兵 (Diff 1)
    40119, 40120, 40121, 40122,  # 海贼弓手/法师/术士/爆破兵 (Diff 2)
    40128, 40129, 40130, 40131,  # 海贼弓手/法师/术士/爆破兵 (Diff 3)
    40137, 40138, 40139, 40141,  # 火/水/风领主 & 元素暴君
})
# Only true final bosses (Pirate Rat King tiers + Elemental Tyrant) count toward bossNum
BOSS_PVE_MONSTERS = frozenset({40114, 40126, 40135, 40141})
EXPEDITION_MODES = frozenset({15, 16})
MAX_PVE_AI_ENTITIES = 64

ITEM_WOOD = 7
ITEM_ORE = 8

NPC_TREE = 20000
NPC_STUMP = 20001
ORE_STAGES = (20002, 20003, 20004, 20005)
NPC_TOWER = 12000
NPC_PRINCESS = 13000
NPC_PORTAL = 17014

CARRY_OBJ_NPC = 2
CARRY_OBJ_ITEM = 3

# [重构版自定] Gameplay tuning constants aligned to user requirements
TOWER_CAPTURE_SECONDS = 15.0
TOWER_HEAL_AMOUNT = 30
TOWER_HEAL_COOLDOWN_SEC = 2.0
TOWER_INTERACT_RANGE = 12.0
BUILDING_DELIVER_RANGE = 15.0
WEAPON_PICKUP_ANIM_SECONDS = 1.5
ORE_CARRY_SPEED_FACTOR = 0.72
PRINCESS_CARRY_SPEED_FACTOR = 0.68
RESOURCE_RESPAWN_SECONDS = 30.0
WAR_BOX_WINDOW_SECONDS = 12


@dataclass
class WorldNpc319:
    npc_id: int
    kind: str
    base_id: int
    camp: int
    x: float
    y: float
    z: float
    cur_hp: int
    max_hp: int
    weapon_item_id: int = 0
    pair_id: int = 0
    # Watchtower capture state
    capturing_camp: int = 0
    occupy_progress: float = 0.0  # 0.0 .. TOWER_CAPTURE_SECONDS
    last_score_sec: int = 0
    # Resource stage / respawn
    ore_stage: int = 0
    respawn_at: float = 0.0
    # Princess state: 0=in prison, 1=carried, 2=dropped, 3=rescued
    princess_state: int = 0
    carrier_id: int = 0
    # Weapon building spawn & upgrade tracking
    spawned_item_id: int = 0
    building_level: int = 1
    need_wood: int = 2
    need_ore: int = 2
    # Expedition PVE monster AI timers
    last_ai_move_at: float = 0.0
    last_ai_attack_at: float = 0.0
    # Cake rest room degree
    cake_degree: int = 0
    # Kick-off physics velocity & trigger dedup (SceneObject.cpp:4086-4302, CollisionEventManager.cpp:2087-2113)
    lv_x: float = 0.0
    lv_y: float = 0.0
    lv_z: float = 0.0
    kick_stopped: bool = True
    last_trigger_npc_id: int = 0
    # Blueprint / wave template identity (preserves per-boss killed state across undo/restore)
    template_id: int = 0
    # 3D facing angle in degrees (0..360), sent via verified 3.19 04/a4 S2C_NotifyNpcTurnCommand
    yaw_deg: float = 0.0


@dataclass
class SceneItem319:
    item_id: int
    base_id: int
    x: float
    y: float
    z: float
    owner_type: int = 0
    camp: int = 0
    source_npc_id: int = 0
    carried_by: int = 0
    lv_x: float = 0.0
    lv_y: float = 0.0
    lv_z: float = 0.0
    kick_stopped: bool = True
    last_trigger_npc_id: int = 0


@dataclass
class FlyObjProxy319:
    """Tracked proxy projectile for 04/aa S2C_StartFlyObjCommand -> 04/ab C2S_EndFlyObjProxyCommand."""
    operation_id: int
    owner_char_id: int
    skill_id: int
    skill_level: int = 1
    created_at: float = 0.0
    dest_x: float = 0.0
    dest_y: float = 0.0
    dest_z: float = 0.0


@dataclass
class PendingWeaponPickup:
    char_id: int
    item_id: int
    weapon_item_id: int
    prof_id: int
    prof_level: int
    complete_at: float


class BattleWorld319:
    """Authoritative interactive scene state for a single 3.19 match."""

    def __init__(
        self,
        map_id: int,
        map_name: str,
        osm_file: str,
        mode_type: int,
        combat: BattleCombat319,
        *,
        layout_store: MapLayoutStore319 | None = None,
        map_geometry: MapGeometry319 | None = None,
        pickup_delay_sec: float = WEAPON_PICKUP_ANIM_SECONDS,
        tower_capture_sec: float = TOWER_CAPTURE_SECONDS,
    ):
        self.map_id = map_id
        self.map_name = map_name
        self.osm_file = osm_file
        self.mode_type = mode_type
        self.combat = combat
        self.geometry = map_geometry or default_map_geometry319()
        self.pickup_delay_sec = pickup_delay_sec
        self.tower_capture_sec = tower_capture_sec
        self._next_npc_id = 9500
        self._next_item_id = 30001
        self.npcs: dict[int, WorldNpc319] = {}
        self.items: dict[int, SceneItem319] = {}
        self.camp_wood: dict[int, int] = {1: 0, 2: 0}
        self.camp_mineral: dict[int, int] = {1: 0, 2: 0}
        self.camp_scores: dict[int, int] = {1: 0, 2: 0}
        self.camp_anchors: dict[str, list[float]] = {
            "blue_throne": [-65.006, 16.053, -43.531],
            "red_throne": [66.122, 19.452, -43.564],
            "blue_prison": [-34.465, 7.949, -9.028],
            "red_prison": [36.784, 7.949, -8.652],
        }
        # char_id -> (obj_type, obj_id, base_id, camp)
        self.carrying: dict[int, tuple[int, int, int, int]] = {}
        self.pending_pickups: dict[int, PendingWeaponPickup] = {}
        self._next_fly_op_id: int = 1
        self.active_fly_objs: dict[int, FlyObjProxy319] = {}
        # Match end / box draw state
        self.finished: bool = False
        self.win_camp: int = 0
        self.box_openers: set[int] = set()
        self.war_end_box_npcs: set[int] = set()
        self.return_prepare_at: float = 0.0
        # Zombie mode (Mode 6) & Extended Mode state
        self.zombie_chars: set[int] = set()
        self.zombie_bout: int = 1
        self.human_wins: int = 0
        self.zombie_wins: int = 0
        self.mother_zombie_at: float = (time.monotonic() + 15.0) if mode_type == 6 else 0.0
        self.freepk_leader_id: int = 0
        self.pve_wave: int = 1
        self.pve_total_waves: int = 3
        self.pve_killed_bosses: int = 0
        self.pve_killed_boss_template_ids: set[int] = set()
        self.trial_wave: int = 1
        self._pve_wave_templates: list[dict[str, Any]] = []
        self._tower_heal_cd: dict[int, float] = {}
        # Static editor blueprint strictly separated from live combat NPC state
        self.layout_revision: int = 0
        self.layout_existed_on_disk: bool = False
        self.collab_revision: int = 0
        self.editor_peace_mode: bool = False
        self._editor_mutation_seq: int = 0
        self._editor_blueprint: dict[int, dict[str, Any]] = {}

        if layout_store is not None:
            self._load_layout(layout_store)

    @staticmethod
    def _entity_spec_dict(
        nid: int, kind: str, base_id: int, camp: int, x: float, y: float, z: float,
        hp: int, weapon_item_id: int = 0, pair_id: int = 0, yaw_deg: float = 0.0,
    ) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": int(nid),
            "kind": str(kind),
            "base_id": int(base_id),
            "camp": int(camp),
            "x": round(float(x), 3),
            "y": round(float(y), 3),
            "z": round(float(z), 3),
            "hp": int(hp),
        }
        if weapon_item_id:
            d["weapon_item_id"] = int(weapon_item_id)
        if pair_id:
            d["pair_id"] = int(pair_id)
        yaw_norm = round(float(yaw_deg) % 360.0, 2)
        if abs(yaw_norm) > 1e-6 and abs(yaw_norm - 360.0) > 1e-6:
            d["yaw_deg"] = yaw_norm
        return d

    def _load_layout(self, store: MapLayoutStore319) -> None:
        data = store.load(self.map_id, self.osm_file)
        if data is None:
            self.layout_existed_on_disk = False
            return
        self.layout_existed_on_disk = True
        self.layout_revision = int(data.get("revision", 0))
        if data.get("camp_anchors"):
            self.camp_anchors = dict(data["camp_anchors"])
        self._editor_blueprint.clear()
        self._pve_wave_templates.clear()
        parsed_specs: list[dict[str, Any]] = []
        for ent in data.get("entities", []):
            nid = int(ent["id"])
            base_id = int(ent["base_id"])
            # [原版已验证] GameProcedure.cpp:1386-1394 & CharacterService.cpp:1021-1058:
            # Skip server 04/05 duplicate spawn for client-locally pooled NPCs (mode 7/map 206 -> 16008;
            # mode 17/maps 207,208 -> 40144,40145; square map 0 -> 11011..11019).
            if self.geometry is not None and self.geometry.is_client_local_npc(self.mode_type, self.map_id, base_id):
                continue
            self._advance_next_npc_id(nid)
            spec = self._entity_spec_dict(
                nid, str(ent["kind"]), base_id, int(ent.get("camp", 0)),
                float(ent["x"]), float(ent.get("y", 10.0)), float(ent["z"]),
                min(0xFFFFFFFF, max(1, int(ent.get("hp", 500)))),
                int(ent.get("weapon_item_id", 0)),
                int(ent.get("pair_id", 0)),
                float(ent.get("yaw_deg", 0.0)),
            )
            self._editor_blueprint[nid] = dict(spec)
            if spec["kind"] == "monster":
                self._pve_wave_templates.append(dict(spec))
            parsed_specs.append(spec)
        if self.mode_type in EXPEDITION_MODES:
            has_boss = any(int(s["base_id"]) in BOSS_PVE_MONSTERS for s in self._pve_wave_templates)
            has_non_boss = any(int(s["base_id"]) not in BOSS_PVE_MONSTERS for s in self._pve_wave_templates)
            self.pve_total_waves = 3 if (len(self._pve_wave_templates) >= 3 and has_boss and has_non_boss) else 1
        else:
            self.pve_total_waves = 1
        for spec in parsed_specs:
            # In 3-wave Expedition, Wave 1 spawns non-boss vanguard ONLY; Bosses spawn exclusively in Wave 3!
            if self.pve_total_waves == 3 and spec["kind"] == "monster" and int(spec["base_id"]) in BOSS_PVE_MONSTERS:
                continue
            npc = WorldNpc319(
                npc_id=int(spec["id"]),
                kind=spec["kind"],
                base_id=int(spec["base_id"]),
                camp=spec["camp"],
                x=spec["x"],
                y=spec["y"],
                z=spec["z"],
                cur_hp=spec["hp"],
                max_hp=spec["hp"],
                weapon_item_id=spec.get("weapon_item_id", 0),
                pair_id=spec.get("pair_id", 0),
                template_id=int(spec["id"]),
                yaw_deg=float(spec.get("yaw_deg", 0.0)),
            )
            self.npcs[npc.npc_id] = npc
            if npc.kind == "weapon_building" and npc.weapon_item_id:
                self._spawn_building_weapon(npc)

    def _advance_next_npc_id(self, used_id: int) -> None:
        """Advance NPC ID cursor without ever exceeding uint32 max (wraps cleanly to 9500)."""
        if 1 <= used_id < 0xFFFFFFFF:
            self._next_npc_id = max(self._next_npc_id, used_id + 1)
            if self._next_npc_id > 0xFFFFFFFF:
                self._next_npc_id = 9500
        elif used_id >= 0xFFFFFFFF:
            self._next_npc_id = 9500

    def _alloc_npc_id(self, reserved: set[int] | None = None) -> int:
        """Allocate a guaranteed unused NPC ID in [1, 0xFFFFFFFF], wrapping cleanly on overflow."""
        used = set(self.npcs.keys()) | set(self._editor_blueprint.keys())
        if reserved:
            used |= reserved
        cand = self._next_npc_id
        if not (1 <= cand <= 0xFFFFFFFF):
            cand = 9500
        for _ in range(len(used) + 4):
            if cand not in used:
                self._next_npc_id = (cand + 1) if cand < 0xFFFFFFFF else 9500
                return cand
            cand = (cand + 1) if cand < 0xFFFFFFFF else 1
        raise ValueError("NPC ID space exhausted")

    @staticmethod
    def _peek_alloc_item_id(cursor: int, used: set[int]) -> tuple[int, int]:
        """Pure functional uint32 item ID allocator (supports atomic pre-build before scene mutation)."""
        cand = cursor if (1 <= cursor <= 0xFFFFFFFF) else 30001
        for _ in range(len(used) + 4):
            if cand not in used:
                next_cur = (cand + 1) if cand < 0xFFFFFFFF else 30001
                return cand, next_cur
            cand = (cand + 1) if cand < 0xFFFFFFFF else 1
        raise ValueError("Item ID space exhausted")

    def _alloc_item_id(self) -> int:
        used = set(self.items.keys()) | {p.item_id for p in self.pending_pickups.values()}
        iid, next_cur = self._peek_alloc_item_id(self._next_item_id, used)
        self._next_item_id = next_cur
        return iid

    def _spawn_building_weapon(self, bld: WorldNpc319) -> SceneItem319:
        iid = self._alloc_item_id()
        # Cross-team pickable: owner_type=0, camp=0 so any team can pick up enemy profession weapons!
        item = SceneItem319(
            item_id=iid,
            base_id=bld.weapon_item_id,
            x=bld.x + (2.0 if bld.camp == 1 else -2.0),
            y=bld.y,
            z=bld.z,
            owner_type=0,
            camp=0,
            source_npc_id=bld.npc_id,
        )
        self.items[iid] = item
        bld.spawned_item_id = iid
        return item

    # ---- Wire encoders ([原版已验证] 3.19 spec) ----

    @staticmethod
    def encode_add_npc(n: WorldNpc319, create_type: int = 0) -> bytes:
        return struct.pack(
            "<BBBIHBfffIII",
            4, 5, create_type, n.npc_id, n.base_id & 0xFFFF, n.camp & 0xFF,
            n.x, n.z, 0.0, 0, min(0xFFFFFFFF, max(0, n.cur_hp)), min(0xFFFFFFFF, max(1, n.max_hp)),
        )

    @staticmethod
    def encode_remove_npc(npc_id: int, remove_type: int = 0) -> bytes:
        return struct.pack("<BBIB", 4, 6, npc_id, remove_type)

    @staticmethod
    def encode_npc_pos(npc_id: int, x: float, z: float) -> bytes:
        return struct.pack("<BBIff", 4, 0x22, npc_id, x, z)

    @staticmethod
    def encode_npc_turn(npc_id: int, yaw_deg: float) -> bytes:
        """[原版已验证] 3.19 04/a4 S2C_NotifyNpcTurnCommand (7B: <BBIB, angle_byte 0..255 -> 0..360°)."""
        angle_byte = int(round((float(yaw_deg) % 360.0) / 360.0 * 256.0)) & 0xFF
        return struct.pack("<BBIB", 4, 0xA4, npc_id, angle_byte)

    @staticmethod
    def encode_add_item(it: SceneItem319, add_type: int = 0) -> bytes:
        return struct.pack(
            "<BBBIHffBB",
            4, 0x18, add_type, it.item_id, it.base_id & 0xFFFF,
            it.x, it.z, it.owner_type & 0xFF, it.camp & 0xFF,
        )

    @staticmethod
    def encode_remove_item(item_id: int, remove_type: int = 0) -> bytes:
        return struct.pack("<BBIB", 4, 0x19, item_id, remove_type)

    @staticmethod
    def encode_set_carry(char_id: int, obj_id: int, obj_type: int, base_id: int, camp: int) -> bytes:
        return struct.pack("<BBIIBH B".replace(" ", ""), 4, 0x1F, char_id, obj_id, obj_type, base_id & 0xFFFF, camp & 0xFF)

    @staticmethod
    def encode_clear_carry(char_id: int) -> bytes:
        return struct.pack("<BBI", 4, 0x20, char_id)

    @staticmethod
    def encode_fail_carry(target_id: int, target_type: int) -> bytes:
        return struct.pack("<BBIB", 4, 0x2E, target_id, target_type)

    @staticmethod
    def encode_tower_occupy(n: WorldNpc319, speed: float = 0.0) -> bytes:
        pct = min(1.0, max(0.0, n.occupy_progress / max(0.1, 15.0)))
        state = 1 if n.capturing_camp else 0
        return struct.pack("<BBIBBff", 4, 0x32, n.npc_id, n.camp & 0xFF, state, pct, speed)

    @staticmethod
    def encode_prof_building(npc_id: int, need_wood: int = 0, need_mineral: int = 0) -> bytes:
        return struct.pack("<BBIHH", 4, 0x34, npc_id, need_wood, need_mineral)

    @staticmethod
    def encode_profession(char_id: int, prof_id: int, prof_level: int) -> bytes:
        return struct.pack("<BBIBB", 7, 0x0C, char_id, prof_id & 0xFF, prof_level & 0xFF)

    @staticmethod
    def encode_fresh_user_pos(char_id: int, x: float, z: float) -> bytes:
        return struct.pack("<BBIff", 4, 0x21, char_id, x, z)

    @staticmethod
    def encode_into_secret_passage(line_name: str, duration_sec: int = 2, show_player: int = 1) -> bytes:
        """[原版已验证] family_04_scene.cpp:761 04/29 S2C_NotifyIntoSecretPassageCommand."""
        raw = line_name.encode("utf-8")
        return struct.pack("<BBIBH", 4, 0x29, max(1, duration_sec), show_player & 0xFF, len(raw)) + raw

    @staticmethod
    def encode_leave_secret_passage(obj_type: int, obj_id: int, effect_id: int = 0) -> bytes:
        """[原版已验证] family_04_scene.cpp:801 9B 04/2a S2C_NotifyLeaveSecretPassageCommand."""
        return struct.pack("<BBBIH", 4, 0x2A, obj_type & 0xFF, obj_id, effect_id & 0xFFFF)

    @staticmethod
    def encode_big_spring_compress(npc_id: int) -> bytes:
        """[原版已验证] family_04_scene.cpp:882 6B 04/3a S2C_NotifyBigSpringCompressCommand."""
        return struct.pack("<BBI", 4, 0x3A, npc_id)

    @staticmethod
    def encode_big_spring_start_shoot(
        spring_npc_id: int, obj_id: int, obj_type: int, fly_ms: int, dest_x: float, dest_z: float, line_name: str
    ) -> bytes:
        """[原版已验证] family_04_scene.cpp:885 04/3c S2C_StartShootFromBigSpringCommand."""
        raw = line_name.encode("utf-8")
        return struct.pack(
            "<BBIIIIffH", 4, 0x3C, spring_npc_id, obj_id, obj_type, max(100, fly_ms),
            float(dest_x), float(dest_z), len(raw),
        ) + raw

    @staticmethod
    def encode_big_spring_end_shoot(obj_type: int, obj_id: int, line_name: str) -> bytes:
        """[原版已验证] family_04_scene.cpp:911 04/45 S2C_EndShootFromBigSpringCommand."""
        raw = line_name.encode("utf-8")
        return struct.pack("<BBBIH", 4, 0x45, obj_type & 0xFF, obj_id, len(raw)) + raw

    @staticmethod
    def encode_construct_degree(npc_id: int, cur_deg: int, full_deg: int = 100) -> bytes:
        """[原版已验证] family_04_scene.cpp:815 10B 04/2f S2C_FreshConstructDegreeCommand."""
        return struct.pack("<BBIHH", 4, 0x2F, npc_id, cur_deg & 0xFFFF, full_deg & 0xFFFF)

    @staticmethod
    def encode_assist_building(npc_id: int, need_wood: int, need_mineral: int) -> bytes:
        """[原版已验证] family_04_scene.cpp:830 10B 04/33 S2C_SendAssistBuildingDataCommand."""
        return struct.pack("<BBIHH", 4, 0x33, npc_id, need_wood & 0xFFFF, need_mineral & 0xFFFF)

    @staticmethod
    def encode_npc_move(npc_id: int, src: tuple[float, float, float], dst: tuple[float, float, float], ts_ms: int = 0) -> bytes:
        """[原版已验证] family_04_scene.cpp:111 32B 04/07 S2C_NotifyNpcMoveCommand (fixed24 Coordinates, /255 symmetric)."""
        def _c24(v: float) -> bytes:
            i = math.floor(v)
            f = max(0, min(255, int(round((v - i) * 255.0))))
            return struct.pack("<hB", max(-32768, min(32767, i)), f)
        return (
            struct.pack("<BBI", 4, 7, npc_id)
            + _c24(src[0]) + _c24(src[1]) + _c24(src[2])
            + _c24(dst[0]) + _c24(dst[1]) + _c24(dst[2])
            + struct.pack("<Q", ts_ms or int(time.time() * 1000))
        )

    @staticmethod
    def encode_end_user_jump(char_id: int, pos_x: float, pos_z: float, ts_ms: int = 0) -> bytes:
        """[原版已验证] family_04_scene.cpp:113 22B 04/0b S2C_NotifyEndUserJumpCommand."""
        return struct.pack("<BBIffQ", 4, 0x0B, char_id, float(pos_x), float(pos_z), ts_ms or int(time.time() * 1000))

    @staticmethod
    def encode_move_fail(x: float, z: float) -> bytes:
        """[原版已验证] family_04_scene.cpp:114 10B 04/17 S2C_RequestMoveFailCommand."""
        return struct.pack("<BBff", 4, 0x17, float(x), float(z))

    @staticmethod
    def encode_guide_move_pos(pos_x: float, pos_z: float, radius: float = 5.0) -> bytes:
        """[原版已验证] family_18_guide.cpp:108 14B 18/01 S2C_StartGuideToMoveToPosCommand."""
        return struct.pack("<BBfff", 0x18, 0x01, float(pos_x), float(pos_z), float(radius))

    @staticmethod
    def encode_guide_kill_npc(npc_id: int) -> bytes:
        """[原版已验证] family_18_guide.cpp:118 6B 18/04 S2C_StartGuideToKillNpcCommand."""
        return struct.pack("<BBI", 0x18, 0x04, npc_id)

    @staticmethod
    def encode_guide_carry_npc(npc_id: int) -> bytes:
        """[原版已验证] family_18_guide.cpp:121 6B 18/05 S2C_StartGuideToCarryNpcCommand."""
        return struct.pack("<BBI", 0x18, 0x05, npc_id)

    @staticmethod
    def encode_clear_guide_kill_npc(npc_id: int) -> bytes:
        """[原版已验证] family_18_guide.cpp:127 6B 18/07 S2C_ClearGuideToKillNpcCommand."""
        return struct.pack("<BBI", 0x18, 0x07, npc_id)

    @staticmethod
    def encode_clear_guide_carry_npc(npc_id: int) -> bytes:
        """[原版已验证] family_18_guide.cpp:130 6B 18/08 S2C_ClearGuideToCarryNpcCommand."""
        return struct.pack("<BBI", 0x18, 0x08, npc_id)

    def encode_camp_data(self, camp: int) -> bytes:
        bt = self.camp_anchors.get("blue_throne", [-65.0, 16.0, -43.5])
        rt = self.camp_anchors.get("red_throne", [66.1, 19.4, -43.5])
        bp = self.camp_anchors.get("blue_prison", [-34.4, 7.9, -9.0])
        rp = self.camp_anchors.get("red_prison", [36.7, 7.9, -8.6])
        throne = bt if camp == 1 else rt
        prison = bp if camp == 1 else rp
        return struct.pack(
            "<BBBIIIIffff",
            14, 0x0B, camp & 0xFF,
            self.camp_wood.get(camp, 0),
            self.camp_mineral.get(camp, 0),
            self.camp_scores.get(1, 0),
            self.camp_scores.get(2, 0),
            float(throne[0]), float(throne[2]),
            float(prison[0]), float(prison[2]),
        )

    def encode_princess_data(self) -> bytes:
        red_p = next((n for n in self.npcs.values() if n.kind == "princess" and n.camp == 2), None)
        blue_p = next((n for n in self.npcs.values() if n.kind == "princess" and n.camp == 1), None)
        return struct.pack(
            "<BBBfBfIII",
            14, 0x56,
            red_p.princess_state if red_p else 0,
            red_p.x if red_p else 0.0,
            blue_p.princess_state if blue_p else 0,
            blue_p.x if blue_p else 0.0,
            0, 0, 1200,
        )

    def _count_alive_pve_monsters(self) -> int:
        return sum(1 for n in self.npcs.values() if n.kind == "monster" and n.cur_hp > 0)

    def _pve_boss_total(self) -> int:
        tpl_bosses = sum(1 for s in self._pve_wave_templates if int(s["base_id"]) in BOSS_PVE_MONSTERS)
        if tpl_bosses > 0:
            return tpl_bosses
        return sum(1 for n in self.npcs.values() if n.kind == "monster" and n.base_id in BOSS_PVE_MONSTERS)

    def encode_haizei_scene_data(self, now_sec: int) -> bytes:
        """Exact 22B 04/a0 S2C_SendHaiZeiSceneDataCommand for Pirate (15) & Elemental (16) PVE."""
        m_cnt = self._count_alive_pve_monsters()
        boss_total = self._pve_boss_total()
        next_wave_ts = (now_sec + 60) if self.pve_wave < self.pve_total_waves else 0
        return struct.pack(
            "<BBBBBBBBIIIH",
            4, 0xA0, 0, 1, self.pve_killed_bosses & 0xFF, boss_total & 0xFF,
            self.pve_wave & 0xFF, self.pve_total_waves & 0xFF,
            now_sec + 8, now_sec + 1208, next_wave_ts, m_cnt & 0xFFFF,
        )

    def encode_haizei_fresh(self, now_sec: int) -> bytes:
        """Exact 11B 04/a2 S2C_FreshHaiZeiSceneDataCommand."""
        m_cnt = self._count_alive_pve_monsters()
        next_wave_ts = (now_sec + 60) if self.pve_wave < self.pve_total_waves else 0
        return struct.pack(
            "<BBBBBIH",
            4, 0xA2, 0, self.pve_killed_bosses & 0xFF,
            self.pve_wave & 0xFF, next_wave_ts, m_cnt & 0xFFFF,
        )

    def _spawn_next_pve_wave(self, now_sec: int) -> list[bytes]:
        """Advance Expedition wave (1 -> 2 -> 3) and spawn fresh wave monsters with 04/05 + 04/a2."""
        self.pve_wave += 1
        frames: list[bytes] = []
        include_boss = (self.pve_wave >= self.pve_total_waves)
        templates = [
            s for s in self._pve_wave_templates
            if include_boss or int(s["base_id"]) not in BOSS_PVE_MONSTERS
        ] or list(self._pve_wave_templates)
        hp_scale = 1.0 + 0.15 * (self.pve_wave - 1)
        for tpl in templates:
            tpl_id = int(tpl.get("id", 0))
            if int(tpl["base_id"]) in BOSS_PVE_MONSTERS and tpl_id in self.pve_killed_boss_template_ids:
                continue
            nid = self._alloc_npc_id()
            scaled_hp = min(0xFFFFFFFF, max(50, int(round(int(tpl["hp"]) * hp_scale))))
            npc = WorldNpc319(
                npc_id=nid,
                kind="monster",
                base_id=int(tpl["base_id"]),
                camp=int(tpl.get("camp", 2)) or 2,
                x=float(tpl["x"]),
                y=float(tpl.get("y", 10.0)),
                z=float(tpl["z"]),
                cur_hp=scaled_hp,
                max_hp=scaled_hp,
                template_id=tpl_id,
            )
            self.npcs[nid] = npc
            frames.append(self.encode_add_npc(npc, 0))
        frames.append(self.encode_haizei_fresh(now_sec))
        frames.append(encode_system_message(f"远征第 {self.pve_wave}/{self.pve_total_waves} 波敌人已抵达！"))
        return frames

    def initial_scene_frames(self, char_id: int, camp: int, now_sec: int) -> list[bytes]:
        """Frames sent on 04/1a acknowledge_scene for full P5/Batch-C interactive world (all 10 GameModes)."""
        frames: list[bytes] = []
        if self.mode_type == 1:
            frames.append(self.encode_camp_data(camp or 1))
            frames.append(self.encode_princess_data())
        elif self.mode_type == 6:
            frames.append(struct.pack("<BBIIB", 4, 0x57, now_sec + 5, now_sec + 185, self.zombie_bout))
            frames.append(struct.pack("<BBI", 4, 0x6F, now_sec + 15))
            h_cnt = max(0, len(self.combat.combatants) - len(self.zombie_chars))
            frames.append(struct.pack("<BBBB", 4, 0xA3, h_cnt, len(self.zombie_chars)))
        elif self.mode_type in (7, 17):
            frames.append(struct.pack("<BBII", 4, 0x68, now_sec + 308, now_sec + 8))
        elif self.mode_type in (15, 16):
            frames.append(self.encode_haizei_scene_data(now_sec))
        elif self.mode_type in (5, 9, 10, 11, 12, 13):
            comb = self.combat.combatants.get(char_id)
            frames.append(struct.pack(
                "<BBBBIIIIBBI", 4, 0x86,
                comb.prof_id if comb else 1, comb.prof_level if comb else 1,
                now_sec + 8, now_sec + 608, 0, 0, 1, 3, 5,
            ))
        for npc in self.npcs.values():
            # Never spawn already-dead monsters or destroyed towers/buildings on initial/reconnect sync
            if npc.cur_hp <= 0 and npc.kind in ("monster", "tower", "weapon_building", "gold", "box"):
                continue
            frames.append(self.encode_add_npc(npc))
            if abs(float(getattr(npc, "yaw_deg", 0.0))) > 1e-3:
                frames.append(self.encode_npc_turn(npc.npc_id, npc.yaw_deg))
            if npc.kind == "weapon_building":
                frames.append(struct.pack("<BBI", 4, 0x40, npc.npc_id))
                frames.append(self.encode_prof_building(npc.npc_id, npc.need_wood, npc.need_ore))
            elif npc.kind == "tower":
                frames.append(self.encode_tower_occupy(npc))
        for it in self.items.values():
            if not it.carried_by:
                frames.append(self.encode_add_item(it))
        return frames

    # ---- Resource Harvesting, Building Repair, PVE Monsters & GrabGold ----

    def handle_npc_hit(self, attacker_id: int, npc_id: int, damage: int, skill_id: int = 0) -> tuple[list[bytes], bool]:
        """Apply melee/skill hit to trees, ores, buildings (repair/damage), PVE monsters, gold & boxes.

        Returns `(broadcast_frames, triggered_victory)`.
        """
        npc = self.npcs.get(npc_id)
        if npc is None or npc.cur_hp <= 0:
            return [], False
        now = time.monotonic()
        attacker = self.combat.combatants.get(attacker_id)
        frames: list[bytes] = []
        if npc.kind == "tree":
            if npc.base_id == NPC_STUMP:
                return [], False
            npc.cur_hp = max(0, npc.cur_hp - max(20, damage))
            drop = self._spawn_resource_drop(ITEM_WOOD, npc.x + 1.5, npc.y, npc.z)
            frames.append(self.encode_add_item(drop))
            if npc.cur_hp == 0:
                npc.base_id = NPC_STUMP
                npc.respawn_at = now + RESOURCE_RESPAWN_SECONDS
                frames.append(self.encode_remove_npc(npc.npc_id, 0))
                frames.append(self.encode_add_npc(npc, 0))
            return frames, False

        if npc.kind == "ore":
            if npc.ore_stage >= len(ORE_STAGES) - 1:
                return [], False
            npc.cur_hp = max(0, npc.cur_hp - max(20, damage))
            npc.ore_stage = min(len(ORE_STAGES) - 1, npc.ore_stage + 1)
            npc.base_id = ORE_STAGES[npc.ore_stage]
            drop = self._spawn_resource_drop(ITEM_ORE, npc.x - 1.5, npc.y, npc.z)
            frames.append(self.encode_add_item(drop))
            frames.append(self.encode_remove_npc(npc.npc_id, 0))
            frames.append(self.encode_add_npc(npc, 0))
            if npc.ore_stage >= len(ORE_STAGES) - 1:
                npc.cur_hp = 0
                npc.respawn_at = now + RESOURCE_RESPAWN_SECONDS
            return frames, False

        # Friendly building repair (Worker Skill 15: skillRepairBuilding) -> 04/2f construct degree + 04/33 assist data
        if npc.kind in ("weapon_building", "tower", "bunker") and skill_id in REPAIR_SKILLS and attacker is not None and npc.camp == attacker.camp:
            if npc.cur_hp < npc.max_hp:
                npc.cur_hp = min(npc.max_hp, npc.cur_hp + max(40, damage * 2))
                pct = min(100, int(round(npc.cur_hp * 100 / max(1, npc.max_hp))))
                frames.append(self.encode_add_npc(npc, 0))
                frames.append(struct.pack("<BBI", 4, 0x40, npc.npc_id))
                frames.append(self.encode_construct_degree(npc.npc_id, pct, 100))
                frames.append(self.encode_assist_building(npc.npc_id, 0, 0))
            return frames, False

        # Enemy building / watchtower damage
        if npc.kind in ("weapon_building", "tower") and attacker is not None and npc.camp in (1, 2) and npc.camp != attacker.camp:
            npc.cur_hp = max(0, npc.cur_hp - max(15, damage))
            if npc.cur_hp == 0:
                npc.respawn_at = now + 20.0
                frames.append(self.encode_remove_npc(npc.npc_id, 0))
            else:
                frames.append(self.encode_add_npc(npc, 0))
            return frames, False

        # PVE Monsters & Bosses (Pirate Invasion 40106..40135 & Elemental Throne 40137..40143)
        if npc.kind == "monster":
            npc.cur_hp = max(0, npc.cur_hp - max(20, damage))
            if npc.cur_hp == 0:
                frames.append(struct.pack("<BBI", 4, 0x30, npc.npc_id))  # S2C_NotifyNpcDieCommand
                frames.append(self.encode_remove_npc(npc.npc_id, 0))
                if attacker is not None:
                    attacker.kills += 1
                    attacker.score += 50 if npc.base_id in BOSS_PVE_MONSTERS else 15
                if npc.base_id in BOSS_PVE_MONSTERS:
                    self.pve_killed_bosses += 1
                    tid = npc.template_id or npc.npc_id
                    if tid:
                        self.pve_killed_boss_template_ids.add(tid)
                if self.mode_type in EXPEDITION_MODES:
                    now_sec = int(time.time())
                    if self._count_alive_pve_monsters() == 0 and not self.finished:
                        if self.pve_wave < self.pve_total_waves:
                            frames.extend(self._spawn_next_pve_wave(now_sec))
                        else:
                            # Co-op Expedition team victory (all players share camp 1)
                            frames.append(self.encode_haizei_fresh(now_sec))
                            self.win_camp = 1
                            self.finished = True
                            return frames, True
                    else:
                        frames.append(self.encode_haizei_fresh(now_sec))
            else:
                frames.append(self.encode_add_npc(npc, 0))
            return frames, False

        # GrabGold / Treasure Box collection (16008 Gold NPC, 16007 Box)
        if npc.kind in ("gold", "box"):
            npc.cur_hp = 0
            npc.respawn_at = now + 15.0
            frames.append(self.encode_remove_npc(npc.npc_id, 0))
            if attacker is not None:
                pts = 20 if npc.kind == "gold" else 10
                attacker.score += pts
                if attacker.camp in (1, 2):
                    self.camp_scores[attacker.camp] = self.camp_scores.get(attacker.camp, 0) + pts
                if self.mode_type in (7, 17) and attacker.score >= 100 and not self.finished:
                    self.win_camp = attacker.camp or 1
                    self.finished = True
                    return frames, True
            return frames, False

        return [], False

    def _spawn_resource_drop(self, base_item_id: int, x: float, y: float, z: float) -> SceneItem319:
        iid = self._alloc_item_id()
        it = SceneItem319(item_id=iid, base_id=base_item_id, x=x, y=y, z=z, owner_type=0, camp=0)
        self.items[iid] = it
        return it

    # ---- Carry / Pickup / PutDown / Throw (Princess, Wood, Ore, Cross-Team Weapons) ----

    def handle_carry_request(
        self, char_id: int, target_id: int, target_type: int, now: float | None = None
    ) -> tuple[list[bytes], list[bytes]]:
        """Handle C2S 04/10 (`targetID`, `targetType`). Returns `(broadcast, self_private)`."""
        t = time.monotonic() if now is None else now
        c = self.combat.combatants.get(char_id)
        if c is None or not c.alive or char_id in self.carrying:
            return [], [self.encode_fail_carry(target_id, target_type)]

        # Case A: Princess carry (targetType == 2, or legacy unspecified type matching an NPC; NEVER intercept CARRY_OBJ_ITEM!)
        if target_type == CARRY_OBJ_NPC or (target_type != CARRY_OBJ_ITEM and target_id in self.npcs):
            npc = self.npcs.get(target_id)
            if npc is None or npc.kind != "princess" or npc.carrier_id:
                return [], [self.encode_fail_carry(target_id, target_type)]
            npc.carrier_id = char_id
            npc.princess_state = 1
            self.carrying[char_id] = (CARRY_OBJ_NPC, npc.npc_id, npc.base_id, npc.camp)
            c.carry_speed_factor = PRINCESS_CARRY_SPEED_FACTOR
            c.recompute_move_speed()
            bc = [
                self.encode_set_carry(char_id, npc.npc_id, CARRY_OBJ_NPC, npc.base_id, npc.camp),
                struct.pack("<BBBBf", 14, 9, npc.camp & 0xFF, 1, npc.x),
            ]
            return bc, []

        # Case B: Scene item (weapon 10..19, neutral wood 7, neutral ore 8)
        item = self.items.get(target_id)
        if item is None or item.carried_by:
            return [], [self.encode_fail_carry(target_id, target_type)]

        # Cross-team profession weapon pickup: 1.5s animation delay before applying profession/HP/skills!
        if item.base_id in WEAPON_ITEM_TO_PROF:
            prof_id, prof_lv = WEAPON_ITEM_TO_PROF[item.base_id]
            item.carried_by = char_id
            self.pending_pickups[char_id] = PendingWeaponPickup(
                char_id=char_id,
                item_id=item.item_id,
                weapon_item_id=item.base_id,
                prof_id=prof_id,
                prof_level=prof_lv,
                complete_at=t + self.pickup_delay_sec,
            )
            bc = [
                self.encode_remove_item(item.item_id, 1),
                self.encode_set_carry(char_id, item.item_id, CARRY_OBJ_ITEM, item.base_id, 0),
            ]
            return bc, []

        # Neutral wood (7) or ore (8): any team can carry; ore applies slowdown via unified carry_speed_factor
        item.carried_by = char_id
        self.carrying[char_id] = (CARRY_OBJ_ITEM, item.item_id, item.base_id, 0)
        if item.base_id == ITEM_ORE:
            c.carry_speed_factor = ORE_CARRY_SPEED_FACTOR
            c.recompute_move_speed()
        bc = [
            self.encode_remove_item(item.item_id, 1),
            self.encode_set_carry(char_id, item.item_id, CARRY_OBJ_ITEM, item.base_id, 0),
        ]
        return bc, []

    def _release_carry_state(self, char_id: int) -> list[bytes]:
        """Unified carry cleanup: pop carrying map, restore carry_speed_factor=1.0 via recompute_move_speed, emit 04/20."""
        self.carrying.pop(char_id, None)
        c = self.combat.combatants.get(char_id)
        if c is not None:
            c.carry_speed_factor = 1.0
            c.recompute_move_speed()
        return [self.encode_clear_carry(char_id)]

    def handle_putdown_end(
        self,
        char_id: int,
        dest_x: float,
        dest_z: float,
        dest_npc_id: int,
        *,
        actor_pos: tuple[float, float, float] | None = None,
    ) -> tuple[list[bytes], bool]:
        """Handle C2S 04/3e (put down / deliver). Validates finite coords & server position."""
        if not (math.isfinite(dest_x) and math.isfinite(dest_z)):
            return [], False
        carried = self.carrying.get(char_id)
        if carried is None:
            return [], False
        obj_type, obj_id, base_id, camp = carried
        c = self.combat.combatants.get(char_id)
        frames: list[bytes] = self._release_carry_state(char_id)
        if obj_type == CARRY_OBJ_NPC:
            npc = self.npcs.get(obj_id)
            if npc is not None and npc.kind == "princess":
                npc.carrier_id = 0
                npc.x, npc.z = dest_x, dest_z
                npc.princess_state = 2
                frames.append(self.encode_npc_pos(npc.npc_id, dest_x, dest_z))
                frames.append(struct.pack("<BBBBf", 14, 9, npc.camp & 0xFF, 2, dest_x))
                # Check if player brought princess to own camp's throne -> SavePrincess victory!
                if c is not None and c.camp in (1, 2):
                    throne = self.camp_anchors.get("blue_throne" if c.camp == 1 else "red_throne")
                    if throne and math.hypot(dest_x - throne[0], dest_z - throne[2]) <= 15.0:
                        npc.princess_state = 3
                        self.win_camp = c.camp
                        self.finished = True
                        frames.append(struct.pack("<BBBBf", 14, 9, npc.camp & 0xFF, 3, dest_x))
                        return frames, True
            return frames, False

        # Delivered Wood/Ore to camp building (unified with 04/64 trigger path) or dropped on ground
        item = self.items.get(obj_id)
        if item is not None:
            near_bld = self.npcs.get(dest_npc_id) if dest_npc_id else None
            if near_bld is None and c is not None and base_id in (ITEM_WOOD, ITEM_ORE):
                cands = [
                    n for n in self.npcs.values()
                    if n.kind in ("weapon_building", "bunker")
                    and n.cur_hp > 0
                    and n.camp == c.camp
                    and math.hypot(n.x - dest_x, n.z - dest_z) <= BUILDING_DELIVER_RANGE
                ]
                if cands:
                    near_bld = min(cands, key=lambda n: math.hypot(n.x - dest_x, n.z - dest_z))
            if near_bld is not None:
                deliv = self._deliver_material_to_building(
                    char_id, obj_id, near_bld, drop_pos=(dest_x, dest_z), actor_pos=actor_pos
                )
                if deliv:
                    frames.extend(deliv)
                    return frames, False
            # Otherwise drop back on ground at a validated position (never teleport item to forged far coords!)
            drop_x, drop_z = dest_x, dest_z
            if actor_pos is not None and math.hypot(dest_x - actor_pos[0], dest_z - actor_pos[2]) > BUILDING_DELIVER_RANGE:
                drop_x, drop_z = actor_pos[0], actor_pos[2]
            item.carried_by = 0
            item.x, item.z = drop_x, drop_z
            frames.append(self.encode_add_item(item, 0))
        return frames, False

    def _deliver_material_to_building(
        self,
        char_id: int,
        item_id: int,
        bld: WorldNpc319,
        *,
        drop_pos: tuple[float, float] | None = None,
        actor_pos: tuple[float, float, float] | None = None,
    ) -> list[bytes]:
        """Unified Wood/Ore building delivery used by BOTH C2S 04/3e (putdown) and C2S 04/64 (trigger).

        Validates finite coordinates, actor camp == building camp, building alive, item is Wood/Ore,
        and proximity <= 15m for both drop/item position and authoritative actor server position (if provided).
        """
        it = self.items.get(item_id)
        if it is None or it.base_id not in (ITEM_WOOD, ITEM_ORE):
            return []
        if bld.kind not in ("weapon_building", "bunker") or bld.cur_hp <= 0:
            return []
        actor = self.combat.combatants.get(char_id)
        if actor is None or not actor.alive or actor.camp not in (1, 2) or bld.camp != actor.camp:
            return []
        check_x, check_z = drop_pos if drop_pos is not None else (it.x, it.z)
        if not (math.isfinite(check_x) and math.isfinite(check_z)):
            return []
        if math.hypot(check_x - bld.x, check_z - bld.z) > BUILDING_DELIVER_RANGE:
            return []
        if actor_pos is not None:
            if not (math.isfinite(actor_pos[0]) and math.isfinite(actor_pos[2])):
                return []
            if math.hypot(actor_pos[0] - bld.x, actor_pos[2] - bld.z) > BUILDING_DELIVER_RANGE:
                return []
        camp = actor.camp
        if it.base_id == ITEM_WOOD:
            self.camp_wood[camp] = self.camp_wood.get(camp, 0) + 1
            if bld.need_wood > 0:
                bld.need_wood -= 1
            res_frame = struct.pack("<BBI", 14, 0x0C, self.camp_wood[camp])
        else:
            self.camp_mineral[camp] = self.camp_mineral.get(camp, 0) + 1
            if bld.need_ore > 0:
                bld.need_ore -= 1
            res_frame = struct.pack("<BBI", 14, 0x0D, self.camp_mineral[camp])
        self.items.pop(item_id, None)
        total_need = max(1, bld.need_wood + bld.need_ore)
        deg_pct = 100 if (bld.need_wood == 0 and bld.need_ore == 0) else min(90, (4 - total_need) * 25)
        out_frames: list[bytes] = [
            self.encode_remove_item(item_id, 4),  # eRemoveSceneObjType_OnBeAccept = 4
            struct.pack("<BBI", 4, 0x65, bld.npc_id),
            res_frame,
            self.encode_prof_building(bld.npc_id, bld.need_wood, bld.need_ore),
            self.encode_construct_degree(bld.npc_id, max(25, deg_pct), 100),
            self.encode_assist_building(bld.npc_id, bld.need_wood, bld.need_ore),
            self.encode_camp_data(camp),
        ]
        if bld.kind == "weapon_building" and bld.need_wood == 0 and bld.need_ore == 0 and bld.building_level < 2:
            bld.building_level = 2
            out_frames.append(struct.pack("<BBI", 4, 0x40, bld.npc_id))
            upgraded_weapon = LV1_TO_LV2_WEAPON.get(bld.weapon_item_id)
            if upgraded_weapon:
                bld.weapon_item_id = upgraded_weapon
                if bld.spawned_item_id and bld.spawned_item_id in self.items:
                    old_iid = bld.spawned_item_id
                    self.items.pop(old_iid, None)
                    out_frames.append(self.encode_remove_item(old_iid, 0))
                new_w = self._spawn_building_weapon(bld)
                out_frames.append(self.encode_add_item(new_w))
                out_frames.append(encode_system_message("职业建筑已升级至 2 级，已刷新进阶武器！"))
        return out_frames

    def handle_throw_start(self, char_id: int, payload: bytes) -> list[bytes]:
        if len(payload) < 22 or char_id not in self.carrying:
            return []
        dx, dz, ux, uy, uz = struct.unpack_from("<fffff", payload, 2)
        return [struct.pack("<BBIfffffBI", 4, 0x12, char_id, dx, dz, ux, uy, uz, 0, 0)]

    def handle_throw_end(
        self, char_id: int, payload: bytes, *, actor_pos: tuple[float, float, float] | None = None
    ) -> tuple[list[bytes], bool]:
        if len(payload) < 20:
            return [], False
        _otype, _oid, dx, dz, _dotype, dest_id = struct.unpack_from("<BIffBI", payload, 2)
        return self.handle_putdown_end(char_id, dx, dz, dest_id, actor_pos=actor_pos)

    # ---- Watchtower (15s capture +1/s + friendly heal + teleport) & Portals ----

    def handle_into_tower(
        self, char_id: int, npc_id: int, positions: dict[int, tuple[float, float, float]]
    ) -> list[bytes]:
        """Handle C2S 04/1d (enter watchtower): validate alive, <=12m distance, camp & heal CD."""
        c = self.combat.combatants.get(char_id)
        if c is None or not c.alive:
            return []
        pos = positions.get(char_id)
        if pos is None:
            return []
        npc = self.npcs.get(npc_id)
        if npc is None:
            # Fallback: nearest ALIVE watchtower within 12m (handles client trigger collider ID variance)
            towers = [
                n for n in self.npcs.values()
                if n.kind == "tower" and n.cur_hp > 0 and math.hypot(n.x - pos[0], n.z - pos[2]) <= TOWER_INTERACT_RANGE
            ]
            if towers:
                npc = min(towers, key=lambda n: math.hypot(n.x - pos[0], n.z - pos[2]))
        if npc is None or npc.cur_hp <= 0:
            return []
        if math.hypot(npc.x - pos[0], npc.z - pos[2]) > TOWER_INTERACT_RANGE:
            return []
        frames: list[bytes] = []
        if npc.kind == "tower":
            if npc.camp == c.camp and c.camp in (1, 2):
                # Friendly alive watchtower within 12m: heal (with 2s CD) + launch onto roof or cycle allied alive tower
                now = time.monotonic()
                if c.cur_hp < c.max_hp and (now - self._tower_heal_cd.get(char_id, 0.0)) >= TOWER_HEAL_COOLDOWN_SEC:
                    self._tower_heal_cd[char_id] = now
                    c.cur_hp = min(c.max_hp, c.cur_hp + TOWER_HEAL_AMOUNT)
                    frames.append(self.combat.encode_hp(c))
                allied = [
                    n for n in self.npcs.values()
                    if n.kind == "tower" and n.cur_hp > 0 and n.camp == c.camp and n.npc_id != npc.npc_id
                ]
                already_on_top = pos[1] >= (npc.y + 3.5) and math.hypot(pos[0] - npc.x, pos[2] - npc.z) <= 5.0
                if allied and already_on_top:
                    dst = allied[0]
                    positions[char_id] = (dst.x, dst.y + 6.0, dst.z)
                    frames.append(struct.pack("<BBIfff", 4, 0x28, char_id, 10.0, dst.x, dst.z))
                    frames.append(self.encode_fresh_user_pos(char_id, dst.x, dst.z))
                else:
                    # Boost player cleanly up onto the watchtower platform
                    positions[char_id] = (npc.x, npc.y + 6.0, npc.z)
                    frames.append(struct.pack("<BBIfff", 4, 0x28, char_id, 12.0, npc.x, npc.z))
                    frames.append(self.encode_fresh_user_pos(char_id, npc.x, npc.z))
            elif c.camp in (1, 2):
                # Enemy/neutral alive watchtower within 12m: begin 15s capture!
                npc.capturing_camp = c.camp
                frames.append(self.encode_tower_occupy(npc, speed=1.0 / max(1.0, self.tower_capture_sec)))
                frames.append(self.encode_camp_data(c.camp))
            return frames
        if npc.kind == "weapon_building":
            # Direct interact with alive profession building -> auto-pickup its weapon if available
            if npc.spawned_item_id and npc.spawned_item_id in self.items and char_id not in self.carrying:
                bc_c, _priv_c = self.handle_carry_request(char_id, npc.spawned_item_id, CARRY_OBJ_ITEM)
                return bc_c
            return []
        if npc.kind == "portal":
            return self.handle_portal_trigger(char_id, npc.npc_id, positions)
        return frames

    def _apply_portal_suite_3040(self, char_id: int) -> list[bytes]:
        """Suite 3040 (橄榄球员/洛克人套装): using any portal/spring grants a random beneficial buff."""
        c = self.combat.combatants.get(char_id)
        if c is None or STATUS_SUITE_PORTAL_BUFF not in c.suite_buffs:
            return []
        out: list[bytes] = []
        if c.cur_hp < c.max_hp:
            c.cur_hp = min(c.max_hp, c.cur_hp + 25)
            out.append(self.combat.encode_hp(c))
        now = time.monotonic()
        c.statuses[STATUS_REVIVE_INVINCIBLE] = (char_id, now + 2.0, now + 999.0)
        out.append(self.combat.encode_add_status(char_id, STATUS_REVIVE_INVINCIBLE, char_id, 2))
        return out

    def handle_portal_trigger(
        self, char_id: int, npc_id: int, positions: dict[int, tuple[float, float, float]]
    ) -> list[bytes]:
        npc = self.npcs.get(npc_id)
        if npc is None or npc.kind != "portal":
            return []
        dst = self.npcs.get(npc.pair_id)
        if dst is None:
            others = [n for n in self.npcs.values() if n.kind == "portal" and n.npc_id != npc.npc_id]
            dst = others[0] if others else None
        if dst is None:
            return []
        positions[char_id] = (dst.x, dst.y, dst.z)
        return [self.encode_fresh_user_pos(char_id, dst.x, dst.z), *self._apply_portal_suite_3040(char_id)]

    def on_player_death(
        self, victim_id: int, killer_id: int, positions: dict[int, tuple[float, float, float]]
    ) -> tuple[list[bytes], dict[int, list[bytes]], bool]:
        """Drop any carried princess/ore/wood on death and update Mode 2/6/8 win state machines."""
        bc: list[bytes] = []
        priv: dict[int, list[bytes]] = {}
        won = False
        # 1. Auto-drop carried object on death so Princess/Ore/Wood never gets stuck!
        if victim_id in self.carrying:
            vpos = positions.get(victim_id, (0.0, 10.0, 0.0))
            drop_bc, _ = self.handle_putdown_end(victim_id, vpos[0], vpos[2], 0)
            bc.extend(drop_bc)
        # 2. Mode 8 (TeamPK): broadcast remaining team lives 04/5b; 0 lives -> opponent wins!
        if self.mode_type == 8:
            b_lives = max(0, self.combat.camp_lives.get(1, 0))
            r_lives = max(0, self.combat.camp_lives.get(2, 0))
            bc.append(struct.pack("<BBHHH", 4, 0x5B, 50, b_lives, r_lives))
            if not self.finished and (b_lives == 0 or r_lives == 0):
                self.win_camp = 2 if b_lives == 0 else 1
                self.finished = True
                won = True
        # 3. Mode 2 (FreePK): notify first-rank leader 04/94; 15 kills wins!
        elif self.mode_type == 2 and killer_id in self.combat.combatants and killer_id != victim_id:
            top = max(self.combat.combatants.values(), key=lambda x: x.kills)
            if top.kills > 0 and top.char_id != self.freepk_leader_id:
                self.freepk_leader_id = top.char_id
                bc.append(struct.pack("<BBI", 4, 0x94, top.char_id))
            if top.kills >= 15 and not self.finished:
                self.win_camp = top.camp or 1
                self.finished = True
                won = True
        # 4. Mode 6 (Zombie): zombie killing human infects them into zombie!
        elif self.mode_type == 6 and killer_id in self.zombie_chars and victim_id not in self.zombie_chars:
            z_bc, z_priv, z_won = self._infect_zombie(victim_id)
            bc.extend(z_bc)
            for k, v in z_priv.items():
                priv.setdefault(k, []).extend(v)
            won = won or z_won
        return bc, priv, won

    def _infect_zombie(self, char_id: int) -> tuple[list[bytes], dict[int, list[bytes]], bool]:
        if char_id in self.zombie_chars:
            return [], {}, False
        self.zombie_chars.add(char_id)
        comb = self.combat.combatants.get(char_id)
        bc: list[bytes] = []
        priv: dict[int, list[bytes]] = {}
        if comb is not None:
            comb.camp = 2
            comb.apply_profession(51, 1, keep_ratio=False)
            bc.append(struct.pack("<BBIBB", 4, 0x55, char_id, 1, 0))
            bc.append(self.encode_profession(char_id, 51, 1))
            bc.append(self.combat.encode_hp(comb))
            priv[char_id] = [self.combat.encode_skills(self.combat.catalog.skills_for_profession(51, 1))]
        h_cnt = max(0, len(self.combat.combatants) - len(self.zombie_chars))
        bc.append(struct.pack("<BBBB", 4, 0xA3, h_cnt, len(self.zombie_chars)))
        won = False
        if h_cnt == 0 and len(self.combat.combatants) >= 2 and not self.finished:
            self.zombie_wins += 1
            self.win_camp = 2
            self.finished = True
            won = True
        return bc, priv, won

    def tick(
        self, dt: float, positions: dict[int, tuple[float, float, float]], now: float | None = None
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Advance pending 1.5s weapon pickups, 15s watchtower captures (+1 score/sec), and resource respawns."""
        t = time.monotonic() if now is None else now
        broadcast: list[bytes] = []
        private: dict[int, list[bytes]] = {}

        # 1. Delayed 1.5s weapon pickup completion -> profession switch + HP/stats recalc + skill list
        for cid, pend in list(self.pending_pickups.items()):
            if t >= pend.complete_at:
                self.pending_pickups.pop(cid, None)
                self.items.pop(pend.item_id, None)
                bc_prof, priv_prof = self.combat.handle_change_profession_level(cid, pend.prof_id, pend.prof_level)
                broadcast.append(self.encode_clear_carry(cid))
                broadcast.append(self.encode_profession(cid, pend.prof_id, pend.prof_level))
                broadcast.extend(bc_prof)
                private.setdefault(cid, []).extend(priv_prof)
                # Respawn weapon at building so next player (any team) can pick it up
                for bld in self.npcs.values():
                    if bld.kind == "weapon_building" and bld.spawned_item_id == pend.item_id:
                        new_it = self._spawn_building_weapon(bld)
                        broadcast.append(self.encode_add_item(new_it))
                        break

        # 2. Watchtower 15s capture progression (+1 score/sec continuous during capture) & destroyed tower respawn
        for npc in self.npcs.values():
            if npc.kind == "tower":
                if npc.cur_hp <= 0:
                    if npc.capturing_camp:
                        npc.capturing_camp = 0
                        npc.occupy_progress = 0.0
                        npc.last_score_sec = 0
                    if npc.respawn_at and t >= npc.respawn_at:
                        npc.respawn_at = 0.0
                        npc.cur_hp = npc.max_hp
                        npc.occupy_progress = 0.0
                        npc.last_score_sec = 0
                        broadcast.append(self.encode_add_npc(npc, 0))
                        broadcast.append(self.encode_tower_occupy(npc, speed=0.0))
                    continue
                # Check if any alive player is standing within 8m of the alive tower
                present_camps: set[int] = set()
                for cid, pos in positions.items():
                    comb = self.combat.combatants.get(cid)
                    if comb and comb.alive and comb.camp in (1, 2):
                        if math.hypot(pos[0] - npc.x, pos[2] - npc.z) <= 8.0:
                            present_camps.add(comb.camp)
                if len(present_camps) == 1:
                    only_camp = next(iter(present_camps))
                    if only_camp != npc.camp:
                        if npc.capturing_camp != only_camp:
                            npc.capturing_camp = only_camp
                            npc.occupy_progress = 0.0
                            npc.last_score_sec = 0
                        npc.occupy_progress = min(self.tower_capture_sec, npc.occupy_progress + dt)
                        whole_sec = int(npc.occupy_progress)
                        if whole_sec > npc.last_score_sec:
                            delta_pts = whole_sec - npc.last_score_sec
                            npc.last_score_sec = whole_sec
                            self.camp_scores[only_camp] = self.camp_scores.get(only_camp, 0) + delta_pts
                            broadcast.append(self.encode_tower_occupy(npc, speed=1.0 / max(1.0, self.tower_capture_sec)))
                            broadcast.append(self.encode_camp_data(only_camp))
                        if npc.occupy_progress >= self.tower_capture_sec:
                            npc.camp = only_camp
                            npc.capturing_camp = 0
                            npc.occupy_progress = 0.0
                            npc.last_score_sec = 0
                            broadcast.append(self.encode_tower_occupy(npc, speed=0.0))
                elif npc.capturing_camp and not present_camps:
                    npc.capturing_camp = 0
                    broadcast.append(self.encode_tower_occupy(npc, speed=0.0))

            # 3. Depleted tree/ore/gold/box/building respawn
            elif npc.kind in ("tree", "ore", "gold", "box", "weapon_building") and npc.respawn_at and t >= npc.respawn_at:
                npc.respawn_at = 0.0
                npc.cur_hp = npc.max_hp
                npc.ore_stage = 0
                if npc.kind == "tree":
                    npc.base_id = NPC_TREE
                elif npc.kind == "ore":
                    npc.base_id = ORE_STAGES[0]
                broadcast.append(self.encode_remove_npc(npc.npc_id, 0))
                broadcast.append(self.encode_add_npc(npc, 0))

        # 4. Mode 6 (Zombie): auto-infect initial Mother Zombie after countdown
        if self.mode_type == 6 and not self.zombie_chars and self.mother_zombie_at and t >= self.mother_zombie_at:
            self.mother_zombie_at = 0.0
            cids = sorted(self.combat.combatants)
            if cids:
                z_bc, z_priv, _ = self._infect_zombie(cids[-1])
                broadcast.extend(z_bc)
                for k, v in z_priv.items():
                    private.setdefault(k, []).extend(v)

        # 5. Expedition PVE Monster AI (Mode 15 Pirate / Mode 16 Elemental only):
        #    Actively chase nearest alive player (04/07 + 04/a4) & attack in range (32B 08/02 ENTITY_NPC + 07/02)
        if not self.finished and self.mode_type in EXPEDITION_MODES:
            ai_bc, ai_priv = self._tick_pve_monsters(t, positions)
            broadcast.extend(ai_bc)
            for k, v in ai_priv.items():
                private.setdefault(k, []).extend(v)

        return broadcast, private

    def _tick_pve_monsters(
        self, now: float, positions: dict[int, tuple[float, float, float]]
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """[重构版自定] Expedition PVE AI: co-op monsters chase & attack ALL alive players with 12B DefencerResult."""
        if self.editor_peace_mode:
            return [], {}
        broadcast: list[bytes] = []
        private: dict[int, list[bytes]] = {}
        now_ms = int(time.time() * 1000)
        processed = 0
        for npc in self.npcs.values():
            if npc.kind != "monster" or npc.cur_hp <= 0:
                continue
            processed += 1
            if processed > MAX_PVE_AI_ENTITIES:
                break
            # Re-filter live targets on every monster so a player killed earlier in this tick is never hit again
            alive_targets = [
                (cid, comb, positions[cid])
                for cid, comb in self.combat.combatants.items()
                if comb.alive and cid in positions
            ]
            if not alive_targets:
                break
            target_cid, target_c, tpos = min(
                alive_targets,
                key=lambda item: math.hypot(item[2][0] - npc.x, item[2][2] - npc.z),
            )
            dx = tpos[0] - npc.x
            dz = tpos[2] - npc.z
            dist = math.hypot(dx, dz)
            is_ranged = npc.base_id in RANGED_PVE_MONSTERS
            is_boss = npc.base_id in BOSS_PVE_MONSTERS
            atk_range = 12.0 if is_ranged else 4.5
            move_step = 4.5 if is_boss else 3.8

            yaw_rad = math.atan2(dx, dz) if dist > 0.05 else 0.0
            yaw_byte = int(((yaw_rad + math.pi) / (2.0 * math.pi)) * 255.0) & 0xFF

            if dist > atk_range and (now - npc.last_ai_move_at) >= 0.75:
                npc.last_ai_move_at = now
                step = min(move_step, max(0.5, dist - atk_range * 0.75))
                nx = npc.x + (dx / max(0.01, dist)) * step
                nz = npc.z + (dz / max(0.01, dist)) * step
                ny = self._resolve_server_y(nx, nz, npc.y)
                src_pos = (npc.x, npc.y, npc.z)
                npc.x, npc.y, npc.z = nx, ny, nz
                broadcast.append(struct.pack("<BBIB", 4, 0xA4, npc.npc_id, yaw_byte))
                broadcast.append(self.encode_npc_move(npc.npc_id, src_pos, (nx, ny, nz), now_ms))
            elif dist <= atk_range + 0.5 and (now - npc.last_ai_attack_at) >= (1.5 if is_boss else 2.0):
                npc.last_ai_attack_at = now
                if STATUS_REVIVE_INVINCIBLE in target_c.statuses:
                    continue
                base_dmg = 22 if is_boss else (14 if is_ranged else 16)
                dmg = max(5, base_dmg - max(0, target_c.defence // 3))
                blocked = bool(target_c.shielding)
                if blocked:
                    dmg = max(2, dmg // 3)
                skill_id = 5 if is_ranged else 2
                target_c.cur_hp = max(0, target_c.cur_hp - dmg)
                # [原版已验证] 32B 08/02 S2C_AttackSkillDownUserCommand with 12B DefencerResult (<IB?IH)
                def_entry = encode_defencer_result(target_cid, ENTITY_USER, blocked, dmg, 1)
                atk_frame = encode_attack_skill_down(
                    npc.npc_id, ENTITY_NPC, skill_id, 1, tpos[0], tpos[2], yaw_byte, [def_entry]
                )
                broadcast.append(struct.pack("<BBIB", 4, 0xA4, npc.npc_id, yaw_byte))
                broadcast.append(atk_frame)
                broadcast.append(self.combat.encode_hp(target_c))
                if target_c.cur_hp == 0 and target_c.alive:
                    k_bc, k_priv = self.combat.kill_combatant_by_npc(target_cid, npc.npc_id, skill_id, now)
                    broadcast.extend(k_bc)
                    for k, v in k_priv.items():
                        private.setdefault(k, []).extend(v)
        return broadcast, private

    # ---- Admin Map Editor live mutations (strictly synced with static blueprint) ----

    def editor_blueprint_specs(self) -> list[dict[str, Any]]:
        """Return static layout blueprint specs (unaffected by live AI moves, captures, or upgrades)."""
        return [dict(v) for v in self._editor_blueprint.values()]

    def editor_get_blueprint_spec(self, npc_id: int) -> dict[str, Any] | None:
        spec = self._editor_blueprint.get(npc_id)
        return dict(spec) if spec is not None else None

    def editor_place_npc(
        self, *, kind: str, base_id: int, camp: int, x: float, y: float, z: float, hp: int = 500, weapon_item_id: int = 0, yaw_deg: float = 0.0
    ) -> tuple[WorldNpc319, list[bytes]]:
        # Pre-allocate, build, and encode EVERY wire frame BEFORE mutating self.npcs / self.items!
        nid = self._alloc_npc_id()
        clamped_hp = min(0xFFFFFFFF, max(1, int(hp)))
        yaw_norm = round(float(yaw_deg) % 360.0, 2)
        if abs(yaw_norm - 360.0) < 1e-6 or abs(yaw_norm) < 1e-6:
            yaw_norm = 0.0
        npc = WorldNpc319(
            npc_id=nid, kind=kind, base_id=base_id, camp=camp,
            x=x, y=y, z=z, cur_hp=clamped_hp, max_hp=clamped_hp, weapon_item_id=weapon_item_id,
            template_id=nid, yaw_deg=yaw_norm,
        )
        frames = [self.encode_add_npc(npc)]
        if abs(yaw_norm) > 1e-3:
            frames.append(self.encode_npc_turn(nid, yaw_norm))
        new_item: SceneItem319 | None = None
        next_item_cursor = self._next_item_id
        if kind == "weapon_building":
            frames.append(struct.pack("<BBI", 4, 0x40, nid))
            frames.append(self.encode_prof_building(nid, npc.need_wood, npc.need_ore))
            if weapon_item_id:
                used_items = set(self.items.keys()) | {p.item_id for p in self.pending_pickups.values()}
                iid, next_item_cursor = self._peek_alloc_item_id(self._next_item_id, used_items)
                new_item = SceneItem319(
                    item_id=iid,
                    base_id=weapon_item_id,
                    x=npc.x + (2.0 if npc.camp == 1 else -2.0),
                    y=npc.y,
                    z=npc.z,
                    owner_type=0,
                    camp=0,
                    source_npc_id=nid,
                )
                npc.spawned_item_id = iid
                frames.append(self.encode_add_item(new_item))
        elif kind == "tower":
            frames.append(self.encode_tower_occupy(npc))
        # Commit only after all allocations and wire encodings succeeded
        self.npcs[nid] = npc
        if new_item is not None:
            self.items[new_item.item_id] = new_item
            self._next_item_id = next_item_cursor
        self._editor_blueprint[nid] = self._entity_spec_dict(
            nid, kind, base_id, camp, x, y, z, clamped_hp, weapon_item_id=weapon_item_id, yaw_deg=yaw_norm,
        )
        return npc, frames

    def editor_restore_one(self, ent: dict[str, Any], *, add_to_blueprint: bool = True) -> list[bytes]:
        """Targeted single-entity restore (used by undo of `/ed del` without touching other live combat state).

        Validates capacity (`MAX_EDITOR_NPCS`) and ID uniqueness BEFORE mutating scene state.
        """
        nid = int(ent["id"])
        kind = str(ent["kind"])
        base_id = int(ent["base_id"])
        clamped_hp = min(0xFFFFFFFF, max(1, int(ent.get("hp", 500))))
        tpl_id = int(ent.get("_template_id", 0) or nid)
        yaw_norm = round(float(ent.get("yaw_deg", 0.0)) % 360.0, 2)
        if abs(yaw_norm - 360.0) < 1e-6 or abs(yaw_norm) < 1e-6:
            yaw_norm = 0.0
        if not (1 <= nid <= 0xFFFFFFFF):
            raise ValueError(f"invalid npc id: {nid}")
        if nid in self.npcs or (add_to_blueprint and nid in self._editor_blueprint):
            raise ValueError(f"npc id {nid} already exists in current scene/blueprint")
        if len(self.npcs) >= MAX_EDITOR_NPCS or (add_to_blueprint and len(self._editor_blueprint) >= MAX_EDITOR_NPCS):
            raise ValueError(f"entity count reached limit ({MAX_EDITOR_NPCS})")
        # Never resurrect an already-killed Expedition boss (or a Wave 1/2 held boss) via `/ed del` + `/ed undo`
        if self.mode_type in EXPEDITION_MODES and kind == "monster" and base_id in BOSS_PVE_MONSTERS:
            held_early = (self.pve_total_waves == 3 and self.pve_wave < self.pve_total_waves)
            if held_early or tpl_id in self.pve_killed_boss_template_ids or bool(ent.get("_was_dead")):
                self._advance_next_npc_id(nid)
                if add_to_blueprint:
                    self._editor_blueprint[nid] = self._entity_spec_dict(
                        nid, kind, base_id, int(ent.get("camp", 0)),
                        float(ent["x"]), float(ent.get("y", 10.0)), float(ent["z"]), clamped_hp,
                        weapon_item_id=int(ent.get("weapon_item_id", 0)), pair_id=int(ent.get("pair_id", 0)), yaw_deg=yaw_norm,
                    )
                return []
        npc = WorldNpc319(
            npc_id=nid,
            kind=kind,
            base_id=base_id,
            camp=int(ent.get("camp", 0)),
            x=float(ent["x"]),
            y=float(ent.get("y", 10.0)),
            z=float(ent["z"]),
            cur_hp=clamped_hp,
            max_hp=clamped_hp,
            weapon_item_id=int(ent.get("weapon_item_id", 0)),
            pair_id=int(ent.get("pair_id", 0)),
            template_id=tpl_id,
            yaw_deg=yaw_norm,
        )
        frames = [self.encode_add_npc(npc)]
        if abs(yaw_norm) > 1e-3:
            frames.append(self.encode_npc_turn(nid, yaw_norm))
        new_item: SceneItem319 | None = None
        next_item_cursor = self._next_item_id
        if npc.kind == "weapon_building":
            frames.append(struct.pack("<BBI", 4, 0x40, nid))
            frames.append(self.encode_prof_building(nid, npc.need_wood, npc.need_ore))
            if npc.weapon_item_id:
                used_items = set(self.items.keys()) | {p.item_id for p in self.pending_pickups.values()}
                iid, next_item_cursor = self._peek_alloc_item_id(self._next_item_id, used_items)
                new_item = SceneItem319(
                    item_id=iid,
                    base_id=npc.weapon_item_id,
                    x=npc.x + (2.0 if npc.camp == 1 else -2.0),
                    y=npc.y,
                    z=npc.z,
                    owner_type=0,
                    camp=0,
                    source_npc_id=nid,
                )
                npc.spawned_item_id = iid
                frames.append(self.encode_add_item(new_item))
        elif npc.kind == "tower":
            frames.append(self.encode_tower_occupy(npc))
        self._advance_next_npc_id(nid)
        self.npcs[nid] = npc
        if new_item is not None:
            self.items[new_item.item_id] = new_item
            self._next_item_id = next_item_cursor
        if add_to_blueprint:
            self._editor_blueprint[nid] = self._entity_spec_dict(
                nid, npc.kind, npc.base_id, npc.camp, npc.x, npc.y, npc.z, npc.max_hp,
                weapon_item_id=npc.weapon_item_id, pair_id=npc.pair_id, yaw_deg=yaw_norm,
            )
        return frames

    def editor_restore_snapshot(self, specs: list[dict[str, Any]]) -> list[bytes]:
        """Restore world NPCs atomically from a snapshot.

        Phase 1 runs the unified `validate_entity_specs` validator, pre-builds EVERY WorldNpc319,
        pre-allocates EVERY real SceneItem319 ID, and pre-encodes EVERY wire frame BEFORE touching
        `self.npcs` / `self.items` / `self._editor_blueprint`. Also preserves Wave 1/2 boss hold AND
        specific per-boss killed identity (`pve_killed_boss_template_ids`) + total boss cap!
        """
        validated = validate_entity_specs(specs)
        new_templates = [dict(e) for e in validated if e["kind"] == "monster"]
        if self.mode_type in EXPEDITION_MODES:
            has_boss = any(int(s["base_id"]) in BOSS_PVE_MONSTERS for s in new_templates)
            has_non_boss = any(int(s["base_id"]) not in BOSS_PVE_MONSTERS for s in new_templates)
            new_total_waves = 3 if (len(new_templates) >= 3 and has_boss and has_non_boss) else 1
            boss_total = sum(1 for s in new_templates if int(s["base_id"]) in BOSS_PVE_MONSTERS)
            # Count killed bosses strictly against templates present in THIS blueprint so deleting a dead boss's
            # corpse never subtracts from an unrelated surviving boss on single-wave multi-boss maps!
            killed_in_specs = sum(
                1 for s in new_templates
                if int(s["base_id"]) in BOSS_PVE_MONSTERS and int(s["id"]) in self.pve_killed_boss_template_ids
            )
            bosses_allowed = (
                0 if (new_total_waves == 3 and self.pve_wave < new_total_waves)
                else max(0, boss_total - killed_in_specs)
            )
        else:
            new_total_waves = 1
            bosses_allowed = 999999

        # Phase 1: Pure pre-build & pre-encode with real planned IDs (ZERO mutation to self!)
        new_npcs: dict[int, WorldNpc319] = {}
        new_items: dict[int, SceneItem319] = {}
        new_blueprint: dict[int, dict[str, Any]] = {}
        spawn_frames: list[bytes] = []
        planned_next_npc_id = self._next_npc_id
        planned_next_item_id = self._next_item_id
        # Pending items after editor_clear_all(): existing self.items are cleared, only planned new_items occupy IDs
        used_item_ids: set[int] = set()
        bosses_instantiated = 0

        for ent in validated:
            nid = int(ent["id"])
            kind = str(ent["kind"])
            base_id = int(ent["base_id"])
            camp = int(ent["camp"])
            ex, ey, ez = float(ent["x"]), float(ent["y"]), float(ent["z"])
            hp = int(ent["hp"])
            wid = int(ent["weapon_item_id"])
            pid = int(ent["pair_id"])
            yaw_norm = float(ent.get("yaw_deg", 0.0))
            clean_spec = self._entity_spec_dict(nid, kind, base_id, camp, ex, ey, ez, hp, weapon_item_id=wid, pair_id=pid, yaw_deg=yaw_norm)
            new_blueprint[nid] = dict(clean_spec)
            if 1 <= nid < 0xFFFFFFFF:
                planned_next_npc_id = max(planned_next_npc_id, nid + 1)
                if planned_next_npc_id > 0xFFFFFFFF:
                    planned_next_npc_id = 9500
            elif nid >= 0xFFFFFFFF:
                planned_next_npc_id = 9500

            is_boss = (kind == "monster" and base_id in BOSS_PVE_MONSTERS)
            should_spawn = True
            if self.mode_type in EXPEDITION_MODES and is_boss:
                if nid in self.pve_killed_boss_template_ids or bosses_instantiated >= bosses_allowed:
                    should_spawn = False
                else:
                    bosses_instantiated += 1
            if not should_spawn:
                continue

            npc = WorldNpc319(
                npc_id=nid, kind=kind, base_id=base_id, camp=camp,
                x=ex, y=ey, z=ez, cur_hp=hp, max_hp=hp, weapon_item_id=wid, pair_id=pid,
                template_id=nid, yaw_deg=yaw_norm,
            )
            spawn_frames.append(self.encode_add_npc(npc))
            if abs(yaw_norm) > 1e-3:
                spawn_frames.append(self.encode_npc_turn(nid, yaw_norm))
            if kind == "weapon_building":
                spawn_frames.append(struct.pack("<BBI", 4, 0x40, nid))
                spawn_frames.append(self.encode_prof_building(nid, npc.need_wood, npc.need_ore))
                if wid:
                    iid, planned_next_item_id = self._peek_alloc_item_id(planned_next_item_id, used_item_ids)
                    used_item_ids.add(iid)
                    it = SceneItem319(
                        item_id=iid,
                        base_id=wid,
                        x=npc.x + (2.0 if npc.camp == 1 else -2.0),
                        y=npc.y,
                        z=npc.z,
                        owner_type=0,
                        camp=0,
                        source_npc_id=nid,
                    )
                    npc.spawned_item_id = iid
                    new_items[iid] = it
                    spawn_frames.append(self.encode_add_item(it))
            elif kind == "tower":
                spawn_frames.append(self.encode_tower_occupy(npc))
            new_npcs[nid] = npc

        # Phase 2: Atomic swap (zero allocations/encodings that can fail!)
        _, clear_frames = self.editor_clear_all()
        self.npcs = new_npcs
        self.items.update(new_items)
        self._editor_blueprint = new_blueprint
        self._pve_wave_templates = new_templates
        self.pve_total_waves = new_total_waves
        self._next_npc_id = planned_next_npc_id
        self._next_item_id = planned_next_item_id
        return clear_frames + spawn_frames

    def editor_move_npc(
        self,
        npc_id: int,
        x: float,
        y: float,
        z: float,
        *,
        blueprint_pos: tuple[float, float, float] | None = None,
        update_blueprint: bool = True,
    ) -> list[bytes]:
        npc = self.npcs.get(npc_id)
        if npc is None:
            return []
        npc.x, npc.y, npc.z = x, y, z
        if update_blueprint and npc_id in self._editor_blueprint:
            bx, by, bz = blueprint_pos if blueprint_pos is not None else (x, y, z)
            self._editor_blueprint[npc_id]["x"] = round(float(bx), 3)
            self._editor_blueprint[npc_id]["y"] = round(float(by), 3)
            self._editor_blueprint[npc_id]["z"] = round(float(bz), 3)
        return [self.encode_npc_pos(npc_id, x, z)]

    def editor_set_camp(
        self,
        npc_id: int,
        camp: int,
        *,
        blueprint_camp: int | None = None,
        update_blueprint: bool = True,
    ) -> list[bytes]:
        """Change an existing entity's camp live (preserving separate runtime vs static blueprint camp on undo)."""
        npc = self.npcs.get(npc_id)
        if npc is None or camp not in (0, 1, 2):
            return []
        if blueprint_camp is not None and blueprint_camp not in (0, 1, 2):
            raise ValueError(f"invalid blueprint camp: {blueprint_camp}")
        # Phase 1: Pre-encode frames with a probe copy BEFORE mutating live NPC or blueprint
        probe = dataclasses.replace(npc, camp=int(camp))
        frames = [self.encode_remove_npc(npc_id, 0), self.encode_add_npc(probe)]
        if abs(float(getattr(probe, "yaw_deg", 0.0))) > 1e-3:
            frames.append(self.encode_npc_turn(npc_id, probe.yaw_deg))
        if npc.kind == "weapon_building":
            frames.append(struct.pack("<BBI", 4, 0x40, npc_id))
            frames.append(self.encode_prof_building(npc_id, npc.need_wood, npc.need_ore))
        elif npc.kind == "tower":
            frames.append(self.encode_tower_occupy(probe))
        # Phase 2: Commit state
        npc.camp = int(camp)
        if update_blueprint and npc_id in self._editor_blueprint:
            self._editor_blueprint[npc_id]["camp"] = int(blueprint_camp if blueprint_camp is not None else camp)
        return frames

    def editor_rotate_npc(
        self,
        npc_id: int,
        yaw_deg: float,
        *,
        blueprint_yaw: float | None = None,
        update_blueprint: bool = True,
    ) -> list[bytes]:
        """Rotate an existing NPC/building live via 3.19 `04/a4` S2C_NotifyNpcTurnCommand."""
        npc = self.npcs.get(npc_id)
        if npc is None:
            return []
        yaw_norm = round(float(yaw_deg) % 360.0, 2)
        if abs(yaw_norm - 360.0) < 1e-6 or abs(yaw_norm) < 1e-6:
            yaw_norm = 0.0
        frame = self.encode_npc_turn(npc_id, yaw_norm)
        npc.yaw_deg = yaw_norm
        if update_blueprint and npc_id in self._editor_blueprint:
            bp_y = round(float(blueprint_yaw if blueprint_yaw is not None else yaw_norm) % 360.0, 2)
            if abs(bp_y) < 1e-6 or abs(bp_y - 360.0) < 1e-6:
                self._editor_blueprint[npc_id].pop("yaw_deg", None)
            else:
                self._editor_blueprint[npc_id]["yaw_deg"] = bp_y
        return [frame]

    def editor_delete_npcs(self, npc_ids: list[int]) -> list[bytes]:
        """Atomically delete one or more NPCs: pre-encodes ALL frames BEFORE mutating scene/carry/items."""
        ordered_ids = list(dict.fromkeys(int(nid) for nid in npc_ids))
        live_npcs = [self.npcs[nid] for nid in ordered_ids if nid in self.npcs]
        if not live_npcs and not any(nid in self._editor_blueprint for nid in ordered_ids):
            return []
        # Phase 1: Pre-encode ALL carry-clear, remove-npc, and remove-item frames BEFORE mutating any state!
        carriers_to_release = [
            n.carrier_id for n in live_npcs if n.carrier_id and n.carrier_id in self.carrying
        ]
        carriers_to_release = list(dict.fromkeys(carriers_to_release))
        item_ids_to_remove = [
            n.spawned_item_id for n in live_npcs if n.spawned_item_id and n.spawned_item_id in self.items
        ]
        item_ids_to_remove = list(dict.fromkeys(item_ids_to_remove))
        carry_frames = [self.encode_clear_carry(cid) for cid in carriers_to_release]
        npc_frames = [self.encode_remove_npc(n.npc_id, 0) for n in live_npcs]
        item_frames = [self.encode_remove_item(iid, 0) for iid in item_ids_to_remove]
        # Phase 2: Commit state mutations (zero wire encoding left that can fail)
        for cid in carriers_to_release:
            entry = self.carrying.pop(cid, None)
            if entry is not None:
                obj_type, obj_id, _bid, _camp = entry
                if obj_type == CARRY_OBJ_NPC and obj_id in self.npcs:
                    cn = self.npcs[obj_id]
                    cn.carrier_id = 0
                    if cn.princess_state == 1:
                        cn.princess_state = 2
                elif obj_id in self.items:
                    self.items[obj_id].carried_by = 0
            comb = self.combat.combatants.get(cid)
            if comb is not None:
                comb.carry_speed_factor = 1.0
                comb.recompute_move_speed()
        for nid in ordered_ids:
            self.npcs.pop(nid, None)
            self._editor_blueprint.pop(nid, None)
        for iid in item_ids_to_remove:
            self.items.pop(iid, None)
        return carry_frames + npc_frames + item_frames

    def editor_delete_npc(self, npc_id: int) -> list[bytes]:
        return self.editor_delete_npcs([npc_id])

    def editor_set_peace_mode(self, enabled: bool) -> None:
        """Toggle co-building peace mode (disables PvP & PVE monster damage inside this room only)."""
        flag = bool(enabled)
        self.editor_peace_mode = flag
        self.combat.peace_mode = flag

    def editor_merge_buildings(
        self,
        incoming_specs: list[dict[str, Any]],
        *,
        min_dist: float = 1.0,
    ) -> tuple[list[int], int, list[bytes]]:
        """Atomically merge ONLY `BUILDING_KINDS` entities from another draft into this world.

        Skips buildings within `min_dist` meters of an existing same-(base_id, camp) building,
        allocates guaranteed non-colliding uint32 IDs, and pre-encodes ALL frames before mutating.
        Returns `(added_npc_ids, skipped_duplicates, spawn_frames)`.
        """
        validated = validate_entity_specs(incoming_specs)
        candidates = [e for e in validated if e["kind"] in BUILDING_KINDS]
        existing_blds = [
            (n.base_id, n.camp, n.x, n.z)
            for n in self.npcs.values()
            if n.kind in BUILDING_KINDS
        ]
        to_add: list[dict[str, Any]] = []
        skipped_dup = 0
        for ent in candidates:
            bid = int(ent["base_id"])
            camp = int(ent["camp"])
            ex, ez = float(ent["x"]), float(ent["z"])
            if any(eb == bid and ec == camp and math.hypot(ex - ox, ez - oz) < min_dist for eb, ec, ox, oz in existing_blds):
                skipped_dup += 1
                continue
            existing_blds.append((bid, camp, ex, ez))
            to_add.append(ent)
        if not to_add:
            return [], skipped_dup, []
        if len(self.npcs) + len(to_add) > MAX_EDITOR_NPCS or len(self._editor_blueprint) + len(to_add) > MAX_EDITOR_NPCS:
            raise ValueError(f"合并后实体数将超过上限 ({MAX_EDITOR_NPCS})")
        # Phase 1: Pre-allocate non-colliding IDs & pre-encode ALL frames
        used_npc_ids = set(self.npcs.keys()) | set(self._editor_blueprint.keys())
        used_item_ids = set(self.items.keys()) | {p.item_id for p in self.pending_pickups.values()}
        planned_npc_cur = self._next_npc_id
        planned_item_cur = self._next_item_id
        new_npcs: dict[int, WorldNpc319] = {}
        new_items: dict[int, SceneItem319] = {}
        new_bp: dict[int, dict[str, Any]] = {}
        added_ids: list[int] = []
        frames: list[bytes] = []
        for ent in to_add:
            cand = planned_npc_cur if (1 <= planned_npc_cur <= 0xFFFFFFFF) else 9500
            for _ in range(len(used_npc_ids) + 4):
                if cand not in used_npc_ids:
                    break
                cand = (cand + 1) if cand < 0xFFFFFFFF else 1
            else:
                raise ValueError("NPC ID space exhausted")
            nid = cand
            used_npc_ids.add(nid)
            planned_npc_cur = (nid + 1) if nid < 0xFFFFFFFF else 9500
            kind = str(ent["kind"])
            bid = int(ent["base_id"])
            camp = int(ent["camp"])
            ex, ey, ez = float(ent["x"]), float(ent["y"]), float(ent["z"])
            ey = self._resolve_server_y(ex, ez, ey)
            hp = int(ent["hp"])
            wid = int(ent["weapon_item_id"])
            pid = int(ent["pair_id"])
            yaw_norm = float(ent.get("yaw_deg", 0.0))
            npc = WorldNpc319(
                npc_id=nid, kind=kind, base_id=bid, camp=camp,
                x=ex, y=ey, z=ez, cur_hp=hp, max_hp=hp, weapon_item_id=wid, pair_id=pid,
                template_id=nid, yaw_deg=yaw_norm,
            )
            frames.append(self.encode_add_npc(npc))
            if abs(yaw_norm) > 1e-3:
                frames.append(self.encode_npc_turn(nid, yaw_norm))
            if kind == "weapon_building":
                frames.append(struct.pack("<BBI", 4, 0x40, nid))
                frames.append(self.encode_prof_building(nid, npc.need_wood, npc.need_ore))
                if wid:
                    iid, planned_item_cur = self._peek_alloc_item_id(planned_item_cur, used_item_ids)
                    used_item_ids.add(iid)
                    it = SceneItem319(
                        item_id=iid, base_id=wid,
                        x=npc.x + (2.0 if npc.camp == 1 else -2.0), y=npc.y, z=npc.z,
                        owner_type=0, camp=0, source_npc_id=nid,
                    )
                    npc.spawned_item_id = iid
                    new_items[iid] = it
                    frames.append(self.encode_add_item(it))
            elif kind == "tower":
                frames.append(self.encode_tower_occupy(npc))
            new_npcs[nid] = npc
            new_bp[nid] = self._entity_spec_dict(nid, kind, bid, camp, ex, ey, ez, hp, weapon_item_id=wid, pair_id=pid, yaw_deg=yaw_norm)
            added_ids.append(nid)
        # Phase 2: Atomic commit
        self.npcs.update(new_npcs)
        self.items.update(new_items)
        self._editor_blueprint.update(new_bp)
        self._next_npc_id = planned_npc_cur
        self._next_item_id = planned_item_cur
        return added_ids, skipped_dup, frames

    def editor_clear_buildings(self) -> tuple[int, list[bytes]]:
        """Clear ONLY building entities (`weapon_building`/`tower`/`bunker`) atomically without touching non-buildings or carry state."""
        target_ids = [nid for nid, n in list(self.npcs.items()) if n.kind in BUILDING_KINDS]
        bp_target_ids = [nid for nid, sp in list(self._editor_blueprint.items()) if str(sp.get("kind", "")) in BUILDING_KINDS]
        all_ids = list(dict.fromkeys([*target_ids, *bp_target_ids]))
        if not all_ids:
            return 0, []
        frames = self.editor_delete_npcs(all_ids)
        return len(all_ids), frames

    def editor_restore_buildings(self, specs: list[dict[str, Any]]) -> list[bytes]:
        """Atomically restore ONLY a building layer without touching existing non-building entities, carrying, or pending_pickups."""
        validated = validate_entity_specs(specs)
        for ent in validated:
            if ent["kind"] not in BUILDING_KINDS:
                raise ValueError(f"restore_buildings only accepts building kinds, got {ent['kind']!r}")
        if len(self.npcs) + len(validated) > MAX_EDITOR_NPCS or len(self._editor_blueprint) + len(validated) > MAX_EDITOR_NPCS:
            raise ValueError(f"restoring {len(validated)} buildings would exceed MAX_EDITOR_NPCS ({MAX_EDITOR_NPCS})")
        for ent in validated:
            nid = int(ent["id"])
            if nid in self.npcs or nid in self._editor_blueprint:
                raise ValueError(f"building id {nid} collides with existing entity")
        # Phase 1: Pure pre-build & pre-encode with real planned item IDs
        new_npcs: dict[int, WorldNpc319] = {}
        new_items: dict[int, SceneItem319] = {}
        new_blueprint: dict[int, dict[str, Any]] = {}
        spawn_frames: list[bytes] = []
        planned_next_npc_id = self._next_npc_id
        planned_next_item_id = self._next_item_id
        used_item_ids = set(self.items.keys()) | {p.item_id for p in self.pending_pickups.values()}
        for ent in validated:
            nid = int(ent["id"])
            kind = str(ent["kind"])
            base_id = int(ent["base_id"])
            camp = int(ent["camp"])
            ex, ey, ez = float(ent["x"]), float(ent["y"]), float(ent["z"])
            hp = int(ent["hp"])
            wid = int(ent["weapon_item_id"])
            pid = int(ent["pair_id"])
            yaw_norm = float(ent.get("yaw_deg", 0.0))
            if 1 <= nid < 0xFFFFFFFF:
                planned_next_npc_id = max(planned_next_npc_id, nid + 1)
                if planned_next_npc_id > 0xFFFFFFFF:
                    planned_next_npc_id = 9500
            elif nid >= 0xFFFFFFFF:
                planned_next_npc_id = 9500
            npc = WorldNpc319(
                npc_id=nid, kind=kind, base_id=base_id, camp=camp,
                x=ex, y=ey, z=ez, cur_hp=hp, max_hp=hp, weapon_item_id=wid, pair_id=pid,
                template_id=nid, yaw_deg=yaw_norm,
            )
            spawn_frames.append(self.encode_add_npc(npc))
            if abs(yaw_norm) > 1e-3:
                spawn_frames.append(self.encode_npc_turn(nid, yaw_norm))
            if kind == "weapon_building":
                spawn_frames.append(struct.pack("<BBI", 4, 0x40, nid))
                spawn_frames.append(self.encode_prof_building(nid, npc.need_wood, npc.need_ore))
                if wid:
                    iid, planned_next_item_id = self._peek_alloc_item_id(planned_next_item_id, used_item_ids)
                    used_item_ids.add(iid)
                    it = SceneItem319(
                        item_id=iid,
                        base_id=wid,
                        x=npc.x + (2.0 if npc.camp == 1 else -2.0),
                        y=npc.y,
                        z=npc.z,
                        owner_type=0,
                        camp=0,
                        source_npc_id=nid,
                    )
                    npc.spawned_item_id = iid
                    new_items[iid] = it
                    spawn_frames.append(self.encode_add_item(it))
            elif kind == "tower":
                spawn_frames.append(self.encode_tower_occupy(npc))
            new_npcs[nid] = npc
            new_blueprint[nid] = self._entity_spec_dict(nid, kind, base_id, camp, ex, ey, ez, hp, weapon_item_id=wid, pair_id=pid, yaw_deg=yaw_norm)
        # Phase 2: Atomic insert (zero touches to existing non-buildings / carrying / pending_pickups)
        self.npcs.update(new_npcs)
        self.items.update(new_items)
        self._editor_blueprint.update(new_blueprint)
        self._next_npc_id = planned_next_npc_id
        self._next_item_id = planned_next_item_id
        return spawn_frames

    def editor_clear_all(self) -> tuple[int, list[bytes]]:
        count = len(self.npcs)
        # Phase 1: Pre-encode ALL carry-clear (04/20), remove-npc (04/06), and remove-item (04/0a) frames
        # BEFORE mutating carrying, carrier_id, move_speed, npcs, or items!
        carried_cids = list(self.carrying)
        carry_clear_frames = [self.encode_clear_carry(cid) for cid in carried_cids]
        remove_npc_frames = [self.encode_remove_npc(nid, 0) for nid in list(self.npcs)]
        remove_item_frames = [self.encode_remove_item(iid, 0) for iid in list(self.items)]
        # Phase 2: Commit state release & clear (cannot fail mid-way)
        for cid in carried_cids:
            entry = self.carrying.pop(cid, None)
            if entry is not None:
                obj_type, obj_id, _bid, _camp = entry
                if obj_type == CARRY_OBJ_NPC and obj_id in self.npcs:
                    cn = self.npcs[obj_id]
                    cn.carrier_id = 0
                    if cn.princess_state == 1:
                        cn.princess_state = 2
                elif obj_id in self.items:
                    self.items[obj_id].carried_by = 0
            comb = self.combat.combatants.get(cid)
            if comb is not None:
                comb.carry_speed_factor = 1.0
                comb.recompute_move_speed()
        self.npcs.clear()
        self._editor_blueprint.clear()
        self.items.clear()
        self.carrying.clear()
        self.pending_pickups.clear()
        return count, carry_clear_frames + remove_npc_frames + remove_item_frames

    def reload_from_layout(self, store: MapLayoutStore319) -> list[bytes]:
        _, frames = self.editor_clear_all()
        self._load_layout(store)
        for npc in self.npcs.values():
            frames.append(self.encode_add_npc(npc))
            if abs(float(getattr(npc, "yaw_deg", 0.0))) > 1e-3:
                frames.append(self.encode_npc_turn(npc.npc_id, npc.yaw_deg))
            if npc.kind == "weapon_building":
                frames.append(struct.pack("<BBI", 4, 0x40, npc.npc_id))
                frames.append(self.encode_prof_building(npc.npc_id, npc.need_wood, npc.need_ore))
            elif npc.kind == "tower":
                frames.append(self.encode_tower_occupy(npc))
        for it in self.items.values():
            frames.append(self.encode_add_item(it))
        return frames

    # ---- Batch A / Deep-1: source-aligned scene item/NPC physics sync, trigger NPC (subtypes 7/20/26) & fly-obj lifecycle ----

    def _resolve_server_y(self, x: float, z: float, y_hint: float) -> float:
        """Resolve Y from server scene geometry (never read posY from 04/50 or 04/51's lvY velocity field)."""
        wi = getattr(self.combat, "world", None)
        if wi is not None and self.osm_file:
            stem = self.osm_file[:-4] if self.osm_file.lower().endswith(".osm") else self.osm_file
            try:
                h = wi.height_at(stem, x, z, y_hint)
                if h is not None and math.isfinite(h):
                    return float(h)
            except KeyError:
                pass
        return y_hint

    @staticmethod
    def _parse_phy_move_54b(payload: bytes) -> tuple[int, float, float, float, float, float] | None:
        """[原版已验证] SceneObject.cpp:4262-4295 54B 04/50 & 04/51: (id, posX, posZ, lvX, lvY, lvZ).
        Rejects NaN/Inf or out-of-bounds positions; lvY is linear velocity Y, never position Y.
        """
        if len(payload) != 54:
            return None
        obj_id, px, pz, lv_x, lv_y, lv_z, av_x, av_y, av_z, ox, oy, oz, ow = struct.unpack_from("<I12f", payload, 2)
        if not all(math.isfinite(v) for v in (px, pz, lv_x, lv_y, lv_z, av_x, av_y, av_z, ox, oy, oz, ow)):
            return None
        if abs(px) > 600.0 or abs(pz) > 600.0:
            return None
        return obj_id, px, pz, lv_x, lv_y, lv_z

    def handle_scene_item_pos(self, item_id: int, pos_x: float, pos_z: float, raw_payload: bytes | None = None) -> list[bytes]:
        """Handle C2S 04/51 (54B, SceneObject.cpp:4280-4295) -> validate physics state & broadcast 04/23 (14B)."""
        lv_x = lv_y = lv_z = 0.0
        if raw_payload is not None:
            parsed = self._parse_phy_move_54b(raw_payload)
            if parsed is None:
                return []
            item_id, pos_x, pos_z, lv_x, lv_y, lv_z = parsed
        elif not (math.isfinite(pos_x) and math.isfinite(pos_z)) or abs(pos_x) > 600.0 or abs(pos_z) > 600.0:
            return []
        it = self.items.get(item_id)
        if it is not None:
            it.x = pos_x
            it.z = pos_z
            it.y = self._resolve_server_y(pos_x, pos_z, it.y)
            it.lv_x, it.lv_y, it.lv_z = lv_x, lv_y, lv_z
            it.kick_stopped = (lv_x * lv_x + lv_y * lv_y + lv_z * lv_z) < 0.0004
            return [struct.pack("<BBIff", 4, 0x23, item_id, it.x, it.z)]
        return [struct.pack("<BBIff", 4, 0x23, item_id, pos_x, pos_z)]

    def handle_npc_pos(self, npc_id: int, pos_x: float, pos_z: float, raw_payload: bytes | None = None) -> list[bytes]:
        """Handle C2S 04/50 (54B, SceneObject.cpp:4263-4277) -> validate physics state & broadcast 04/22 (14B)."""
        lv_x = lv_y = lv_z = 0.0
        if raw_payload is not None:
            parsed = self._parse_phy_move_54b(raw_payload)
            if parsed is None:
                return []
            npc_id, pos_x, pos_z, lv_x, lv_y, lv_z = parsed
        elif not (math.isfinite(pos_x) and math.isfinite(pos_z)) or abs(pos_x) > 600.0 or abs(pos_z) > 600.0:
            return []
        npc = self.npcs.get(npc_id)
        if npc is not None:
            npc.x = pos_x
            npc.z = pos_z
            npc.y = self._resolve_server_y(pos_x, pos_z, npc.y)
            npc.lv_x, npc.lv_y, npc.lv_z = lv_x, lv_y, lv_z
            npc.kick_stopped = (lv_x * lv_x + lv_y * lv_y + lv_z * lv_z) < 0.0004
            return [struct.pack("<BBIff", 4, 0x22, npc_id, npc.x, npc.z)]
        return [struct.pack("<BBIff", 4, 0x22, npc_id, pos_x, pos_z)]

    def handle_trigger_npc(
        self, char_id: int, obj_id: int, obj_type: int, npc_id: int, positions: dict[int, tuple[float, float, float]]
    ) -> list[bytes]:
        """[原版已验证] Handle C2S 04/64 (11B, CollisionEventManager.cpp:2087-2113):
        - objType=3 (SceneItem) or objType=2 (NPC) hitting trigger NPC subtypes 7 (Bunker/building), 20 (JingKou), 26 (Passage)
          with per-object dedup (last_trigger_npc_id) and 04/65 S2C_NotifyBuildingAcceptObjCommand.
        - objType=1 (Player) interacting with tower/portal/passage/spring/gold/box.
        """
        npc = self.npcs.get(npc_id)
        if npc is None:
            return []

        # SceneItem (objType=3) kicked/thrown into Bunker(7)/weapon_building or JingKou(20)/Passage(26)
        if obj_type == 3:
            it = self.items.get(obj_id)
            if it is None or it.last_trigger_npc_id == npc_id:
                return []
            if npc.kind in ("weapon_building", "bunker"):
                if it.base_id in (ITEM_WOOD, ITEM_ORE):
                    # Validate actor camp, building alive & authoritative actor proximity (both carried & ground items!)
                    if it.carried_by and it.carried_by != char_id:
                        return []
                    was_carried = (it.carried_by == char_id)
                    actor_pos = positions.get(char_id)
                    deliv = self._deliver_material_to_building(char_id, obj_id, npc, actor_pos=actor_pos)
                    if not deliv:
                        return []
                    if was_carried:
                        return [*self._release_carry_state(char_id), *deliv]
                    return deliv
                it.last_trigger_npc_id = npc_id
                return [struct.pack("<BBI", 4, 0x65, npc_id)]
            it.last_trigger_npc_id = npc_id
            if npc.kind in ("portal", "passage", "jingkou") and npc.pair_id in self.npcs:
                dest = self.npcs[npc.pair_id]
                it.x, it.y, it.z = dest.x, dest.y, dest.z
                return [
                    self.encode_into_secret_passage(f"passage_{npc_id}", 1, 1),
                    struct.pack("<BBIff", 4, 0x23, obj_id, it.x, it.z),
                    self.encode_leave_secret_passage(3, obj_id, 0),
                ]
            return []

        # Movable NPC (objType=2, e.g. kicked princess/bomb) hitting Passage(26)/JingKou(20)/Bunker(7)
        if obj_type == 2:
            moved = self.npcs.get(obj_id)
            if moved is None or moved.last_trigger_npc_id == npc_id:
                return []
            moved.last_trigger_npc_id = npc_id
            if npc.kind in ("portal", "passage", "jingkou") and npc.pair_id in self.npcs:
                dest = self.npcs[npc.pair_id]
                moved.x, moved.y, moved.z = dest.x, dest.y, dest.z
                return [
                    self.encode_into_secret_passage(f"passage_{npc_id}", 1, 1),
                    self.encode_npc_pos(obj_id, moved.x, moved.z),
                    self.encode_leave_secret_passage(2, obj_id, 0),
                ]
            if npc.kind in ("weapon_building", "bunker"):
                return [struct.pack("<BBI", 4, 0x65, npc_id)]
            return []

        # Player (objType=1) trigger fallback
        map_stem = Path(self.osm_file).stem
        if npc.kind == "passage":
            traj = self.geometry.find_nearest_passage(map_stem, npc.x, npc.z) if self.geometry else None
            pline = traj.name if traj is not None else f"passage_{npc_id}"
            dur = max(1, int(round(traj.run_time_sec))) if (traj is not None and traj.run_time_sec > 0.5) else 2
            frames = self.handle_into_tower(char_id, npc_id, positions)
            if not frames and traj is not None:
                positions[char_id] = (float(traj.end[0]), float(traj.end[1]), float(traj.end[2]))
            return [
                self.encode_into_secret_passage(pline, dur, 1),
                *frames,
                self.encode_leave_secret_passage(1, char_id, 0),
            ]
        if npc.kind in ("tower", "portal", "jingkou"):
            return self.handle_into_tower(char_id, npc_id, positions)
        if npc.kind == "spring":
            pos = positions.get(char_id, (npc.x, npc.y, npc.z))
            traj = self.geometry.find_nearest_spring(map_stem, npc.x, npc.z) if self.geometry else None
            if traj is not None:
                line_name = traj.name
                dest_x, dest_y, dest_z = float(traj.end[0]), float(traj.end[1]), float(traj.end[2])
                fly_ms = self.geometry.spring_flight_ms(traj)
                base_h = max(self.geometry.small_spring_jump_height(self.mode_type), abs(traj.apex_y - traj.start[1]))
                jump_h = round(base_h * self.geometry.big_spring_curve_factor(0.5) * 1.45, 3)
                positions[char_id] = (dest_x, dest_y, dest_z)
            else:
                line_name = getattr(npc, "spring_line", "") or f"Tanhuang_{npc_id}"
                dest_x = getattr(npc, "spring_dest_x", pos[0])
                dest_z = getattr(npc, "spring_dest_z", pos[2])
                fly_ms = getattr(npc, "spring_fly_ms", 1200)
                jump_h = self.geometry.small_spring_jump_height(self.mode_type) if self.geometry else 10.0
            # [原版已验证] family_04_scene.cpp:882,885,911 (04/3a compress + 04/3c shoot + 04/28 jump + 04/45 end)
            return [
                self.encode_big_spring_compress(npc_id),
                self.encode_big_spring_start_shoot(npc_id, char_id, 1, fly_ms, dest_x, dest_z, line_name),
                struct.pack("<BBIfff", 4, 0x28, char_id, float(jump_h), float(dest_x), float(dest_z)),
                self.encode_big_spring_end_shoot(1, char_id, line_name),
                *self._apply_portal_suite_3040(char_id),
            ]
        if npc.kind in ("gold", "box"):
            frames, _ = self.handle_npc_hit(char_id, npc_id, 999)
            return frames
        return []

    def can_pass_building_camp_barrier(self, char_id: int, npc_id: int) -> bool:
        """[原版已验证] Building OSM `CollionForCamp` one-way camp collision check."""
        npc = self.npcs.get(npc_id)
        comb = self.combat.combatants.get(char_id)
        if npc is None or comb is None or npc.cur_hp <= 0 or self.geometry is None:
            return True
        return self.geometry.can_pass_camp_barrier(npc.kind, comb.camp, npc.camp)

    def spawn_fly_obj(
        self,
        proxy_user_id: int,
        skill_id: int,
        start_pos: tuple[float, float, float],
        dest_pos: tuple[float, float, float],
        *,
        skill_level: int = 1,
        fly_speed: float = 28.0,
        gravity: float = 18.0,
    ) -> tuple[int, bytes]:
        """[原版已验证] Emit 44B 04/aa S2C_StartFlyObjCommand and register operationID for 04/ab."""
        op_id = self._next_fly_op_id
        self._next_fly_op_id += 1
        self.active_fly_objs[op_id] = FlyObjProxy319(
            operation_id=op_id,
            owner_char_id=proxy_user_id,
            skill_id=skill_id,
            skill_level=max(1, skill_level),
            created_at=time.monotonic(),
            dest_x=dest_pos[0],
            dest_y=dest_pos[1],
            dest_z=dest_pos[2],
        )
        frame = struct.pack(
            "<BBIIHffffffff",
            4, 0xAA,
            proxy_user_id, op_id, skill_id & 0xFFFF,
            float(fly_speed), float(gravity),
            float(start_pos[0]), float(start_pos[1]), float(start_pos[2]),
            float(dest_pos[0]), float(dest_pos[1]), float(dest_pos[2]),
        )
        return op_id, frame

    def handle_end_fly_obj(
        self, char_id: int, op_id: int, cx: float, cy: float, cz: float,
        collide_type: int, collide_id: int, positions: dict[int, tuple[float, float, float]],
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """[原版已验证] Handle C2S 04/ab (23B, SkillManager.cpp:2407-2430, 5959-5965).

        Client zeroes collideSceneObjType & collideSceneObjID on proxy termination, so 04/ab alone does NOT
        blindly imply hit/damage. Only tracked operationIDs are consumed (one-shot), and damage is resolved
        strictly when the tracked skill is an AoE impact skill or carries an explicit non-zero target.
        """
        if not (math.isfinite(cx) and math.isfinite(cy) and math.isfinite(cz)):
            return [], {}
        fly = self.active_fly_objs.pop(op_id, None)
        if fly is None:
            return [], {}
        if fly.owner_char_id != char_id:
            # Re-store if reported by non-owner proxy mismatch
            self.active_fly_objs[op_id] = fly
            return [], {}
        skill_row = self.combat.catalog.skills.get(fly.skill_id)
        radius = float(skill_row.get("attackRadius", 0.0) or 0.0) if skill_row else 0.0
        is_aoe_impact = (fly.skill_id in BOMB_SKILLS) or (radius >= 5.0)
        # [原版已验证] OSM NoBombProject=1 zones suppress bomb projectile impact damage
        if fly.skill_id in BOMB_SKILLS and self.geometry is not None:
            if self.geometry.is_no_bomb_zone(Path(self.osm_file).stem, cx, cz):
                return [], {}
        if collide_type != 0 and collide_id != 0:
            synth = struct.pack("<BBHBfffB", 8, 1, fly.skill_id & 0xFFFF, fly.skill_level, cx, cz, cy, 1) + struct.pack("<IB?", collide_id, collide_type & 0xFF, False)
            return self.combat.handle_skill_cast(char_id, synth, positions)
        if is_aoe_impact:
            synth = struct.pack("<BBHBfffB", 8, 1, fly.skill_id & 0xFFFF, fly.skill_level, cx, cz, cy, 0)
            return self.combat.handle_skill_cast(char_id, synth, positions)
        # Non-AoE proxy fly-object ended with zeroed collide target -> lifecycle cleanup only, no invented damage
        return [], {}

    def handle_start_challenge(self, char_id: int, now_sec: int | None = None) -> list[bytes]:
        """[原版已验证] Handle C2S 04/85 C2S_RequestStartChallengeCommand (ArsenalBattleManager.cpp:364-384).

        Restricted strictly to Arsenal/trial modes (NEVER mutates Expedition `pve_wave` in modes 15/16!).
        """
        if self.mode_type in EXPEDITION_MODES:
            return []
        ts = int(time.time()) if now_sec is None else now_sec
        comb = self.combat.combatants.get(char_id)
        prof_id = comb.prof_id if comb else 1
        prof_lv = comb.prof_level if comb else 1
        nid = self._alloc_npc_id()
        dummy = WorldNpc319(
            npc_id=nid, kind="monster", base_id=19001, camp=2,
            x=6.0, y=10.0, z=0.0, cur_hp=120, max_hp=120,
        )
        self.npcs[nid] = dummy
        cur_lv = max(1, min(3, self.trial_wave))
        self.trial_wave = min(3, self.trial_wave + 1)
        return [
            self.encode_add_npc(dummy, 4),
            self.encode_npc_move(nid, (6.0, 10.0, 0.0), (4.0, 10.0, 0.0), ts * 1000),
            struct.pack(
                "<BBBBIIIIBBI", 4, 0x86,
                prof_id & 0xFF, prof_lv & 0xFF,
                ts, ts + 300, comb.kills if comb else 0, comb.deaths if comb else 0,
                cur_lv, 3, 5,
            ),
            struct.pack("<BBI", 4, 0x87, cur_lv),
            self.encode_guide_kill_npc(nid),
        ]


class SettlementService319:
    """Match settlement, 3.19 CharacterLevel EXP/LevelUp & FightBox reward dispenser."""

    def __init__(self, catalog: TableCatalog319 | None = None):
        cat = catalog or default_catalog319()
        self.levels: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["CharacterLevel"]["rows"]
        }
        self.fight_boxes: list[int] = [
            int(r["ID"]) for r in cat.tables["FightBox"]["rows"]
        ] or [16005]
        self._exp_by_char: dict[int, int] = {}

    def calc_level_up(self, old_level: int, cur_exp: int, gain_exp: int) -> tuple[int, int]:
        lv = max(1, min(199, old_level))
        exp = max(0, cur_exp) + max(0, gain_exp)
        while lv < 199:
            need = int(self.levels.get(lv, {}).get("expNeeded", 99999999))
            if need <= 0 or exp < need:
                break
            exp -= need
            lv += 1
        return lv, exp

    def settle_match(
        self,
        world: BattleWorld319,
        win_camp: int,
        sessions: dict[int, Any],
        level_store: Any,
        wallet_store: Any,
        p2_service: Any | None = None,
        now_sec: int | None = None,
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Broadcast `0e/30`, per-player `0e/3b`, box window `0e/3c + 0e/3d + 04/52 + 0e/3e`, and persist rewards."""
        ts = int(time.time()) if now_sec is None else now_sec
        world.finished = True
        world.win_camp = win_camp
        broadcast: list[bytes] = [struct.pack("<BBB", 14, 0x30, win_camp & 0xFF)]
        private: dict[int, list[bytes]] = {}

        for cid, comb in world.combat.combatants.items():
            sess = sessions.get(cid)
            account = getattr(sess, "authenticated_account", None) if sess else None
            won = (win_camp != 0 and comb.camp == win_camp)
            # [重构版自定] Match EXP & Star reward scaled by win/loss + kills
            base_exp = 120 if won else 60
            extra_exp = comb.kills * 15
            base_star = 80 if won else 40
            extra_star = comb.kills * 10

            old_lv = 1
            next_need = int(self.levels.get(1, {}).get("expNeeded", 99999999))
            total_exp = 0
            if account and level_store is not None and hasattr(level_store, "add_exp_for_account"):
                old_lv, new_lv, new_exp, next_need, total_exp = level_store.add_exp_for_account(
                    account, base_exp + extra_exp, self.levels, max_level=199
                )
                self._exp_by_char[cid] = new_exp
            else:
                old_exp = self._exp_by_char.get(cid, 0)
                if account and level_store is not None:
                    old_lv = level_store.get_for_account(account).level
                new_lv, new_exp = self.calc_level_up(old_lv, old_exp, base_exp + extra_exp)
                self._exp_by_char[cid] = new_exp
                next_need = int(self.levels.get(new_lv, {}).get("expNeeded", 99999999))
                total_exp = sum(
                    int(row.get("expNeeded", 0)) for lv, row in self.levels.items() if 1 <= int(lv) < new_lv
                ) + new_exp
                if account and level_store is not None and new_lv > old_lv:
                    level_store.set_for_account(account, new_lv, max_level=199)
            # [原版已验证] 07/0e S2C_SendExpCommand: (curExp, totalExp/allexp); 07/05 + 07/0f ONLY on level-up!
            private.setdefault(cid, []).append(struct.pack("<BBII", 7, 0x0E, new_exp, total_exp))
            if new_lv > old_lv:
                if sess is not None and getattr(sess.postauth_machine, "character", None) is not None:
                    sess.postauth_machine.character = dataclasses.replace(
                        sess.postauth_machine.character, level=new_lv
                    )
                private.setdefault(cid, []).extend([
                    struct.pack("<BBIH", 7, 5, cid, new_lv & 0xFFFF),
                    struct.pack("<BBII", 7, 0x0F, new_lv, next_need),
                ])
            if account and wallet_store is not None:
                wallet_store.apply_for_account(
                    account,
                    {"cash": base_star + extra_star},
                    operation_id=f"p5_settle_{world.map_id}_{cid}_{ts}",
                    reason="match settlement star award",
                )

            # 68B S2C_NotifyWarAwardCommand (0e/3b)
            award_frame = struct.pack(
                "<BBIIIIIIIBIIIBIHH7?HHBI",
                14, 0x3B,
                cid, base_exp, extra_exp, base_star, extra_star,
                comb.kills, comb.deaths,
                1 if won else 0,
                comb.kills, 0, 0,
                0,
                new_exp, old_lv, new_lv,
                False, False, False, False, False, False, False,
                1000, 1020 if won else 990, 1, 0,
            )
            broadcast.append(award_frame)
            if account and wallet_store is not None:
                bal = wallet_store.get_for_account(account)
                private.setdefault(cid, []).extend([
                    encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind),
                    struct.pack("<BBI", 0x15, 0x02, max(0, int(bal.cash))),
                    struct.pack("<BBB", 0x15, 0x04, 1),
                ])

        # Spawn War-End Box window (0e/3c -> 0e/3d -> 04/52 -> 0e/3e)
        broadcast.append(struct.pack("<BBI", 14, 0x3C, ts + 2))
        broadcast.append(struct.pack("<BBIBB", 14, 0x3D, ts + 2 + WAR_BOX_WINDOW_SECONDS, 1, 0))
        # Grant one FightBox roll immediately on box open (or auto-grant for headless test flow)
        box_id = self.fight_boxes[0]
        world.war_end_box_npcs.add(box_id)
        return broadcast, private

    def open_war_end_box(
        self, world: BattleWorld319, char_id: int, p2_service: Any | None = None
    ) -> list[bytes]:
        """Player opens post-match FightBox -> 04/52 broadcast + reward item into P2 bag."""
        if not world.finished or char_id in world.box_openers:
            return []
        world.box_openers.add(char_id)
        frames = [struct.pack("<BBI", 4, 0x52, char_id)]
        if p2_service is not None:
            # Grant a verified small consumable/material item from 3.19 ItemBase into Main bag
            p2_service.grant_item(char_id, 9401, 1)
        return frames


@dataclass
class _CakeChannel319:
    room_id: int
    members: dict[int, Any] = field(default_factory=dict)
    positions: dict[int, tuple[float, float, float]] = field(default_factory=dict)
    builders: set[int] = field(default_factory=set)
    cake_level: int = 1
    cake_degree: int = 0
    need_degree: int = 100
    completed_creams: int = 0
    last_tick_mono: float = 0.0

    @property
    def exp_rate(self) -> float:
        return {1: 1.0, 2: 1.5, 3: 2.0}.get(self.cake_level, 1.0)


@dataclass
class _CakePlayerStats319:
    cream_left: int = 10
    cream_used: int = 0
    exp_sum: int = 0


class RestRoomService319:
    """Native 3.19 Cake Rest Room (Mode 4, Map ID 301 `rest_cake.osm`, C2S 0e/47, 0e/66, 0e/6d, 04/72, 04/74).

    Verified against `EngineCore.dll` (`0x100c1df0`, `0x100c1fc0`, `0x100c2972`) and `rest_cakeScene_collision.mesh`:
    - Cake NPC `baseID=11021` (`可制作的蛋糕`) MUST be spawned via 34B `04/05` BEFORE `04/77` so
      `SceneObjectManager::FindNpcByBaseID(11021)` finds it, renders the 3D cake model, and enables baking.
    - Initial `04/78` MUST be sent on entry so `CakeManager[+0x78]` (`creamNum`) > 0 (otherwise `0x100c1e0a`
      blocks baking with `SMI[230] 您缺少奶油，不能制作蛋糕`).
    - Spawn points lie on verified flat `rest_cakeScene_collision.mesh` floor (`y=2.68`, actor clearance `+1.5` -> `4.18`),
      avoiding the center lollipop collider `cj_bangbangtang` at `(0, 1.17, 0)`.
    """

    MAP_ID = 301
    CAKE_NPC_ID = 88001
    CAKE_NPC_BASE_ID = 11021  # [原版已验证] NpcBase.tbl32 ID=11021 可制作的蛋糕
    # [原版已验证] Exact cj_dangaozhantai cake stage position in rest_cake.osm (-0.068, 2.900, -39.126)
    CAKE_POS: tuple[float, float, float] = (-0.07, 2.90, -39.13)
    CAKE_MASTERS: tuple[tuple[int, int, float, float], ...] = (
        (88002, 11022, -7.5, -37.0),  # 蛋糕师傅A
        (88003, 11023,  7.5, -37.0),  # 蛋糕师傅B
        (88004, 11024,  0.0, -45.5),  # 蛋糕师傅C
    )
    SPAWN_SLOTS: tuple[tuple[float, float, float], ...] = (
        (0.0, 4.18, -29.0),
        (-4.5, 4.18, -30.0),
        (4.5, 4.18, -30.0),
        (-8.0, 4.18, -27.5),
        (8.0, 4.18, -27.5),
        (-3.0, 4.18, -26.0),
        (3.0, 4.18, -26.0),
        (0.0, 4.18, -32.0),
    )
    CHANNEL_COUNT = 8
    MAX_PLAYERS = 24
    BAKE_BUILD_DIS = 20.0         # [原版已验证] CakeRoomManager.cpp:1375-1399 BuildDis = 20.0 (0x41a00000)
    BAKE_REACH_SQ = 20.0 * 20.0   # Auto-stop threshold aligned with BuildDis = 20.0m

    def __init__(self):
        self.channels: dict[int, _CakeChannel319] = {
            rid: _CakeChannel319(room_id=rid) for rid in range(1, self.CHANNEL_COUNT + 1)
        }
        self._char_channel: dict[int, int] = {}
        self._stats: dict[int, _CakePlayerStats319] = {}
        self._exp_carry: dict[int, int] = {}

    @property
    def members(self) -> dict[int, Any]:
        out: dict[int, Any] = {}
        for ch in self.channels.values():
            out.update(ch.members)
        return out

    def contains(self, char_id: int | None) -> bool:
        return char_id is not None and char_id in self._char_channel

    def channel_of(self, char_id: int | None) -> _CakeChannel319 | None:
        if char_id is None:
            return None
        rid = self._char_channel.get(char_id)
        return self.channels.get(rid) if rid is not None else None

    def _player_stats(self, char_id: int) -> _CakePlayerStats319:
        st = self._stats.get(char_id)
        if st is None:
            st = _CakePlayerStats319()
            self._stats[char_id] = st
        return st

    def cream_left_of(self, char_id: int) -> int:
        return self._player_stats(char_id).cream_left

    def _encode_cream_num(self, char_id: int) -> bytes:
        """[原版已验证] 6B 07/42 S2C_SendCreamNumCommand."""
        return struct.pack("<BBI", 7, 0x42, self._player_stats(char_id).cream_left)

    @staticmethod
    def _encode_cake_npc_spawn() -> bytes:
        """[原版已验证] 34B 04/05 S2C_AddScenePKNpcCommand for NpcBase 11021 (`可制作的蛋糕`)."""
        cx, _cy, cz = RestRoomService319.CAKE_POS
        return struct.pack(
            "<BBBIHBfffIII",
            4, 5,
            1,                                            # createType
            RestRoomService319.CAKE_NPC_ID,               # npcID (uint32)
            RestRoomService319.CAKE_NPC_BASE_ID & 0xFFFF, # baseID = 11021 (uint16)
            0,                                            # campType = neutral
            cx, cz, 0.0,                                  # posX, posZ, moveSpeed
            0, 100, 100,                                  # attackSpeed, curHP, maxHP
        )

    @staticmethod
    def _encode_cake_master_spawns() -> list[bytes]:
        """[原版已验证] 34B 04/05 S2C_AddScenePKNpcCommand for Cake Masters 11022/11023/11024."""
        return [
            struct.pack("<BBBIHBfffIII", 4, 5, 1, nid, bid & 0xFFFF, 0, float(mx), float(mz), 0.0, 0, 100, 100)
            for nid, bid, mx, mz in RestRoomService319.CAKE_MASTERS
        ]

    @staticmethod
    def _encode_cake_data(ch: _CakeChannel319) -> bytes:
        """[原版已验证] 19B 04/77 S2C_SendBuildingCakeDataCommand."""
        return struct.pack(
            "<BBIBIIf",
            4, 0x77,
            RestRoomService319.CAKE_NPC_ID,
            ch.cake_level & 0xFF,
            ch.cake_degree,
            ch.need_degree,
            ch.exp_rate,
        )

    def _encode_player_stats(self, char_id: int) -> bytes:
        """[原版已验证] 14B 04/78 S2C_NotifyConstructBuildingCakeCommand."""
        st = self._player_stats(char_id)
        return struct.pack("<BBIII", 4, 0x78, st.exp_sum, st.cream_used, st.cream_left)

    @staticmethod
    def _encode_rest_user_0e48(session: Any, cid: int, level: int, p3_service: Any | None) -> bytes:
        if p3_service is not None:
            return p3_service.encode_room_rest_user_0e48(cid)
        role = getattr(session.postauth_machine, "character", None)
        cname = (role.char_name if role is not None else f"Hero_{cid}")
        sex = int(role.sex) if role is not None else 1
        rest_user = bytearray(115)
        struct.pack_into(
            "<IBHH32s", rest_user, 0,
            cid, sex & 0xFF, level & 0xFFFF, 0,
            cname.encode("utf-8")[:31],
        )
        return b"\x0e\x48" + bytes(rest_user)

    @staticmethod
    def _encode_actor(cid: int, pos: tuple[float, float, float]) -> bytes:
        return scene319.actor(cid, pos)

    def _pick_channel(self, cid: int, requested_channel: int | None, *, cycle_if_zero: bool = False) -> _CakeChannel319:
        cur_rid = self._char_channel.get(cid)
        if requested_channel is not None and requested_channel in self.channels:
            return self.channels[requested_channel]
        if cycle_if_zero and cur_rid is not None:
            nxt = (cur_rid % self.CHANNEL_COUNT) + 1
            return self.channels[nxt]
        for rid in range(1, self.CHANNEL_COUNT + 1):
            ch = self.channels[rid]
            if len(ch.members) < self.MAX_PLAYERS:
                return ch
        return self.channels[1]

    def enter(
        self,
        session: Any,
        level: int,
        *,
        channel_id: int | None = None,
        cycle_if_zero: bool = False,
        p2_service: Any | None = None,
        p3_service: Any | None = None,
    ) -> list[bytes]:
        cid = session.selected_character_id
        ch = self._pick_channel(cid, channel_id, cycle_if_zero=cycle_if_zero)
        self.leave(cid)

        slot_pos = self.SPAWN_SLOTS[len(ch.members) % len(self.SPAWN_SLOTS)]
        existing_peers = list(ch.members.items())
        ch.members[cid] = session
        ch.positions[cid] = slot_pos
        self._char_channel[cid] = ch.room_id
        self._player_stats(cid)

        now_ms = int(time.time() * 1000)
        self_0e48 = self._encode_rest_user_0e48(session, cid, level, p3_service)
        self_actor = self._encode_actor(cid, slot_pos)
        self_equips = (
            [p2_service.encode_scene_equips(cid, p2_service.store.list_items(cid))]
            if p2_service is not None else []
        )

        # Reset scene_sync_acked so C2S 04/1a (after rest_cake.osm finishes loading!) triggers on_scene_ready
        if getattr(session, "postauth_machine", None) is not None:
            session.postauth_machine.scene_sync_acked = False

        # Native 3.19 Cake Room scene transition bootstrap (04/14 -> self 0e/48 -> self 04/01 -> 04/24 -> 07/0c -> 08/03
        # -> 04/7a -> 04/78 -> 07/42 -> 02/0d). Scene NPCs (04/05 11021 + 11022-11024), 04/77 & peers are emitted ONCE
        # cleanly in on_scene_ready() when the client sends C2S 04/1a after rest_cake.osm finishes loading.
        frames: list[bytes] = [
            struct.pack("<BBHBQB", 4, 0x14, self.MAP_ID, 0, now_ms, 4),
            self_0e48,
            self_actor,
            *self_equips,
            struct.pack("<BBIBB", 7, 0x0C, cid, 1, 1),
            BattleCombat319.encode_skills([2]),
            struct.pack("<BBI", 4, 0x7A, self.MAX_PLAYERS),
            self._encode_player_stats(cid),
            self._encode_cream_num(cid),
        ]

        # Broadcast newcomer ONLY to peers that have already completed 04/1a scene sync (P2-A: un-ACKed peers
        # receive all channel members once cleanly in on_scene_ready without duplicate 0e/48 + 04/01!)
        newcomer_broadcast = [self_0e48, self_actor, *self_equips]
        for _peer_cid, peer_sess in existing_peers:
            pm = getattr(peer_sess, "postauth_machine", None)
            if pm is None or pm.scene_sync_acked:
                peer_sess.pending_frames.extend(newcomer_broadcast)

        frames.append(b"\x02\x0d\x01")
        return frames

    def on_scene_ready(
        self,
        session: Any,
        *,
        p2_service: Any | None = None,
        p3_service: Any | None = None,
    ) -> list[bytes]:
        """Called ONCE on C2S 04/1a after rest_cake.osm finishes loading on the client!
        Emits 04/05 (Cake NPC 11021 + Cake Masters 11022-11024), 04/77, 04/78, 07/42 & existing peers cleanly
        without duplicate spawning between enter() and ACK.
        """
        cid = session.selected_character_id
        ch = self.channel_of(cid)
        if ch is None:
            return []
        frames: list[bytes] = [
            self._encode_cake_npc_spawn(),
            *self._encode_cake_master_spawns(),
            self._encode_cake_data(ch),
            self._encode_player_stats(cid),
            self._encode_cream_num(cid),
        ]
        for peer_cid, peer_sess in list(ch.members.items()):
            if peer_cid == cid:
                continue
            peer_role = getattr(peer_sess.postauth_machine, "character", None)
            peer_lv = peer_role.level if peer_role is not None else 1
            peer_pos = ch.positions.get(peer_cid, self.SPAWN_SLOTS[0])
            frames.append(self._encode_rest_user_0e48(peer_sess, peer_cid, peer_lv, p3_service))
            frames.append(self._encode_actor(peer_cid, peer_pos))
            if p2_service is not None:
                frames.append(p2_service.encode_scene_equips(peer_cid, p2_service.store.list_items(peer_cid)))
            if peer_cid in ch.builders:
                frames.append(struct.pack("<BBI", 4, 0x73, peer_cid))
        return frames

    def leave(self, char_id: int | None) -> None:
        if char_id is None:
            return
        rid = self._char_channel.pop(char_id, None)
        if rid is None or rid not in self.channels:
            return
        ch = self.channels[rid]
        was_building = char_id in ch.builders
        ch.builders.discard(char_id)
        ch.members.pop(char_id, None)
        ch.positions.pop(char_id, None)
        notices: list[bytes] = []
        if was_building:
            notices.append(struct.pack("<BBI", 4, 0x75, char_id))
        notices.append(struct.pack("<BBIb", 4, 2, char_id, 0))
        for peer in ch.members.values():
            peer.pending_frames.extend(notices)

    def handle_move(self, session: Any, payload: bytes) -> list[bytes]:
        cid = session.selected_character_id
        ch = self.channel_of(cid)
        if ch is None:
            return []
        try:
            start, dest, _stamp, relayed = scene319.movement(payload, cid)
        except (ValueError, struct.error):
            return []
        turn = payload[:2] == scene319.TURN
        if not turn:
            pos = dest if dest is not None else start
            ch.positions[cid] = (pos[0], 4.18, pos[2])
        out: list[bytes] = [] if turn else [relayed]
        # Auto-stop baking if player walks far away from the cake NPC
        if not turn and cid in ch.builders:
            px, _py, pz = ch.positions[cid]
            cx, _cy, cz = self.CAKE_POS
            if ((px - cx) ** 2 + (pz - cz) ** 2) > self.BAKE_REACH_SQ:
                stop_frames = self.end_construct_cake(cid)
                out.extend(stop_frames)
        for peer_cid, peer_sess in ch.members.items():
            if peer_cid != cid:
                peer_sess.pending_frames.append(relayed)
        return out

    def start_construct_cake(
        self, char_id: int, cake_npc_id: int = CAKE_NPC_ID, *, scene_ready: bool = True
    ) -> list[bytes]:
        """Handle C2S 04/72 C2S_RequestStartConstructCakeCommand with full target/ACK/20m/cream/idempotency checks."""
        ch = self.channel_of(char_id)
        if ch is None or not scene_ready:
            return []
        if cake_npc_id != self.CAKE_NPC_ID:
            return []
        pos = ch.positions.get(char_id)
        if pos is None:
            return []
        cx, _cy, cz = self.CAKE_POS
        if math.hypot(pos[0] - cx, pos[2] - cz) > self.BAKE_BUILD_DIS:
            return [encode_system_message("距离蛋糕台太远，请靠近后再制作蛋糕")]
        st = self._player_stats(char_id)
        if st.cream_left <= 0:
            return [self._encode_player_stats(char_id), encode_system_message("今日奶油已用完")]
        in_build = struct.pack("<BBI", 4, 0x73, char_id)
        if char_id in ch.builders:
            # Strictly idempotent: repeated 04/72 while already baking never advances cake_degree
            deg_frame = struct.pack("<BBII", 4, 0x76, self.CAKE_NPC_ID, ch.cake_degree)
            return [in_build, deg_frame, self._encode_cake_data(ch), self._encode_player_stats(char_id)]
        ch.builders.add(char_id)
        if ch.last_tick_mono <= 0.0:
            ch.last_tick_mono = time.monotonic()
        # Immediate progress nudge on first transition into baking so progress bar starts smoothly
        ch.cake_degree = min(ch.need_degree - 1, ch.cake_degree + 10)
        deg_frame = struct.pack("<BBII", 4, 0x76, self.CAKE_NPC_ID, ch.cake_degree)
        for peer_cid, peer_sess in ch.members.items():
            if peer_cid != char_id:
                peer_sess.pending_frames.extend([in_build, deg_frame])
        return [
            in_build,
            deg_frame,
            self._encode_cake_data(ch),
            self._encode_player_stats(char_id),
            self._encode_cream_num(char_id),
            encode_system_message(f"开始制作蛋糕！消耗奶油可持续获得经验（剩余奶油：{st.cream_left}）"),
        ]

    def construct_cake(self, char_id: int) -> list[bytes]:
        return self.start_construct_cake(char_id, self.CAKE_NPC_ID)

    def end_construct_cake(self, char_id: int) -> list[bytes]:
        """Handle C2S 04/74 C2S_RequestEndConstructCakeCommand -> broadcast 04/75."""
        ch = self.channel_of(char_id)
        if ch is None or char_id not in ch.builders:
            return []
        ch.builders.discard(char_id)
        end_frame = struct.pack("<BBI", 4, 0x75, char_id)
        for peer_cid, peer_sess in ch.members.items():
            if peer_cid != char_id:
                peer_sess.pending_frames.append(end_frame)
        return [end_frame]

    def tick(self, now: float, *, level_store: Any = None, level_table: dict[int, dict[str, Any]] | None = None) -> None:
        """Advance cooperative cake baking every 1.0s: 04/76 progress, 04/78+04/79+07/0e EXP/cream, 04/77 stage upgrade."""
        for ch in self.channels.values():
            if not ch.builders:
                ch.last_tick_mono = now
                continue
            if now - ch.last_tick_mono < 1.0:
                continue
            ch.last_tick_mono = now
            coop_mult = 1.0 + 0.25 * max(0, len(ch.builders) - 1)
            ch.cake_degree = min(ch.need_degree, ch.cake_degree + max(10, int(round(10 * coop_mult))))
            deg_frame = struct.pack("<BBII", 4, 0x76, self.CAKE_NPC_ID, ch.cake_degree)
            if ch.cake_degree < ch.need_degree:
                for peer_sess in ch.members.values():
                    peer_sess.pending_frames.append(deg_frame)
                continue

            # Cake cycle completed (100/100)! Award EXP + consume 1 cream per active builder, upgrade stage 1->2->3
            ch.completed_creams += 1
            if ch.completed_creams >= 7:
                ch.cake_level = 3
            elif ch.completed_creams >= 3:
                ch.cake_level = 2
            ch.cake_degree = 0
            cake_data_frame = self._encode_cake_data(ch)
            exp_gain = max(25, int(round(80 * ch.exp_rate)))  # [重构版自定]

            for peer_sess in ch.members.values():
                peer_sess.pending_frames.extend([deg_frame, cake_data_frame])

            for bcid in list(ch.builders):
                st = self._player_stats(bcid)
                bsess = ch.members.get(bcid)
                if bsess is None:
                    ch.builders.discard(bcid)
                    continue
                if st.cream_left > 0:
                    st.cream_left -= 1
                    st.cream_used += 1
                    st.exp_sum += exp_gain
                    bsess.pending_frames.append(self._encode_player_stats(bcid))
                    bsess.pending_frames.append(self._encode_cream_num(bcid))
                    bsess.pending_frames.append(struct.pack("<BBI", 4, 0x79, st.exp_sum))
                    bsess.pending_frames.append(
                        encode_system_message(f"蛋糕制作完成！获得 {exp_gain} 点经验（累计 {st.exp_sum}，剩余奶油：{st.cream_left}）")
                    )
                    # [原版已验证] Persist EXP into unified SQLite ledger; emit 07/0e (curExp, totalExp/allexp),
                    # and ONLY emit 07/05 + 07/0f (level, levelUpNeedExp) ONCE when level actually increases!
                    account = getattr(bsess, "authenticated_account", None)
                    if account and level_store is not None and level_table:
                        if hasattr(level_store, "add_exp_for_account"):
                            cur_lv, new_lv, carry, next_need, total_exp = level_store.add_exp_for_account(
                                account, exp_gain, level_table, max_level=199
                            )
                            self._exp_carry[bcid] = carry
                        else:
                            cur_lv = level_store.get_for_account(account).level
                            carry = self._exp_carry.get(bcid, 0) + exp_gain
                            new_lv = cur_lv
                            while new_lv < 199:
                                need = int(level_table.get(new_lv, {}).get("expNeeded", 99999999))
                                if need <= 0 or carry < need:
                                    break
                                carry -= need
                                new_lv += 1
                            self._exp_carry[bcid] = carry
                            next_need = int(level_table.get(new_lv, {}).get("expNeeded", 99999999))
                            total_exp = sum(
                                int(row.get("expNeeded", 0)) for lv, row in level_table.items() if 1 <= int(lv) < new_lv
                            ) + carry
                            if new_lv > cur_lv:
                                level_store.set_for_account(account, new_lv, max_level=199)
                        bsess.pending_frames.append(struct.pack("<BBII", 7, 0x0E, carry, total_exp))
                        if new_lv > cur_lv:
                            if getattr(bsess.postauth_machine, "character", None) is not None:
                                bsess.postauth_machine.character = dataclasses.replace(
                                    bsess.postauth_machine.character, level=new_lv
                                )
                            bsess.pending_frames.extend([
                                struct.pack("<BBIH", 7, 5, bcid, new_lv & 0xFFFF),
                                struct.pack("<BBII", 7, 0x0F, new_lv, next_need),
                            ])
                if st.cream_left <= 0:
                    ch.builders.discard(bcid)
                    end_frame = struct.pack("<BBI", 4, 0x75, bcid)
                    for peer_sess in ch.members.values():
                        peer_sess.pending_frames.append(end_frame)
