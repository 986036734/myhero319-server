"""Wave 15 native battle hazards, zombie skills 102/103, potion transform (347/350), timed bombs (16001..16003), destructible rocks (19001..19004), fire ignite (17016/17017), chests (34/35), coin/exp pickups & floating stones."""

from __future__ import annotations

import dataclasses
import math
import struct
from typing import Any, Final

try:
    from server.myhero_battle_vfx_codec import (
        EFFECT_BUILDING_RECEIVE,
        EFFECT_RESOURCE_SPAWN_B,
        EFFECT_HIT_OR_DEATH,
        encode_coin_pickup_effect,
        encode_object_effect,
    )
    from server.myhero_combat_codec import build_attack_result
    from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
    from server.myhero_scene_npc_codec import NpcHpUpdate, encode_add_scene_npc, encode_remove_scene_npc
except ModuleNotFoundError:
    from myhero_battle_vfx_codec import (
        EFFECT_BUILDING_RECEIVE,
        EFFECT_RESOURCE_SPAWN_B,
        EFFECT_HIT_OR_DEATH,
        encode_coin_pickup_effect,
        encode_object_effect,
    )
    from myhero_combat_codec import build_attack_result
    from myhero_respawn_codec import AddBuffFrame, DelBuffFrame
    from myhero_scene_npc_codec import NpcHpUpdate, encode_add_scene_npc, encode_remove_scene_npc

# Native NpcBase IDs (verified from NpcBase.json)
BOMB_NPC_IDS: Final[frozenset[int]] = frozenset({16001, 16002, 16003, 16010, 16011, 16012, 16013, 16014, 16015})
BIG_BOMB_NPC_IDS: Final[frozenset[int]] = frozenset({16001, 16002})
DESTRUCTIBLE_OBSTACLE_IDS: Final[frozenset[int]] = frozenset({19001, 19002, 19003, 19004})
FIRE_IGNITE_NPC_IDS: Final[frozenset[int]] = frozenset({17016, 17017})
POTION_NPC_IDS: Final[frozenset[int]] = frozenset({16004})
BATTLE_BOX_NPC_IDS: Final[frozenset[int]] = frozenset({16005, 16006, 16007, 16016})
COIN_NPC_ID: Final[int] = 16008
EXP_NPC_ID: Final[int] = 16009
BATTLE_BOX_TRIGGER_RADIUS: Final[float] = 4.0
COIN_EXP_PROXIMITY_RADIUS: Final[float] = 2.5
COIN_EXP_TRIGGER_RADIUS: Final[float] = 4.0
PICKUP_VERTICAL_TOLERANCE: Final[float] = 4.0
LADDER_BUILT_ID: Final[int] = 17002
LADDER_GHOST_ID: Final[int] = 17003
LEFT_GATE_BUILT_ID: Final[int] = 17007
RIGHT_GATE_BUILT_ID: Final[int] = 17008
LEFT_GATE_GHOST_ID: Final[int] = 17009
RIGHT_GATE_GHOST_ID: Final[int] = 17010
GATE_NPC_IDS: Final[frozenset[int]] = frozenset({17007, 17008, 17009, 17010})
WELL_NPC_ID: Final[int] = 17011
WELL_COVER_BUILT_ID: Final[int] = 17012
WELL_COVER_GHOST_ID: Final[int] = 17013
NEUTRAL_PORTAL_ID: Final[int] = 17014
MUSHROOM_SPRING_ID: Final[int] = 17018
PRINCESS_CAGE_ID: Final[int] = 17019
TELESCOPIC_BRIDGE_BUILT_ID: Final[int] = 18000
TELESCOPIC_BRIDGE_GHOST_ID: Final[int] = 18002
TELESCOPIC_BRIDGE_REV_POSX: Final[float] = -14.965662  # config.ini [TelescopicBridge]
FLOATING_STONE_ID: Final[int] = 18003
NEUTRAL_SMALL_SPRING_ID: Final[int] = 18004
TREE_TO_STUMP_MAP: Final[dict[int, int]] = {20000: 20001, 20006: 20007, 20008: 20009}
STUMP_TO_TREE_MAP: Final[dict[int, int]] = {20001: 20000, 20007: 20006, 20009: 20008}
BUFF_BIG_BOMB_WARNING: Final[int] = 12       # StatusBase 12: buff_zhadanyujing (12s)
BUFF_FIRE_BUILDING_FX: Final[int] = 18       # StatusBase 18: buff_huoyanjianzhu (15s)
BUFF_SMALL_BOMB_WARNING: Final[int] = 22     # StatusBase 22: buff_zadantouzhi_fire (10s)

# 7-stage charge little bomb specs (config.ini [littlebomb01..07], NpcBase 16003 & 16010..16015)
LITTLE_BOMB_BASE_IDS: Final[dict[int, int]] = {
    1: 16003,
    2: 16010,
    3: 16011,
    4: 16012,
    5: 16013,
    6: 16014,
    7: 16015,
}
LITTLE_BOMB_CHARGE_SPECS: Final[dict[int, dict[str, float]]] = {
    1: {"throw_power": 30.0, "throw_axaf": 733.0, "damage": 25.0, "radius": 3.5, "est_dist": 7.5},
    2: {"throw_power": 32.0, "throw_axaf": 744.0, "damage": 30.0, "radius": 3.8, "est_dist": 8.8},
    3: {"throw_power": 34.0, "throw_axaf": 755.0, "damage": 35.0, "radius": 4.0, "est_dist": 10.0},
    4: {"throw_power": 36.0, "throw_axaf": 766.0, "damage": 40.0, "radius": 4.3, "est_dist": 11.2},
    5: {"throw_power": 38.0, "throw_axaf": 777.0, "damage": 45.0, "radius": 4.6, "est_dist": 12.5},
    6: {"throw_power": 40.0, "throw_axaf": 788.0, "damage": 52.0, "radius": 5.0, "est_dist": 13.8},
    7: {"throw_power": 42.0, "throw_axaf": 800.0, "damage": 60.0, "radius": 5.5, "est_dist": 15.0},
}

# Native resource throw physics (config.ini [wood] / [coconut] / [mushroom] / [mine])
THROWABLE_RESOURCE_PHYSICS: Final[dict[str, dict[str, float]]] = {
    "wood":     {"throw_power": 15.0, "gravity": 26.0, "putdown_dist": 1.2},
    "coconut":  {"throw_power": 15.0, "gravity": 26.0, "putdown_dist": 1.2},
    "mushroom": {"throw_power": 15.0, "gravity": 26.0, "putdown_dist": 1.2},
    "mine":     {"throw_power": 15.0, "gravity": 26.0, "putdown_dist": 0.8},
    "cake":     {"throw_power": 12.0, "gravity": 26.0, "putdown_dist": 1.4},
}

# Native StatusBase IDs (verified from StatusBase.json)
BUFF_TRANSFORM_CHICKEN: Final[int] = 347   # ChangeToNpc=15000
BUFF_TRANSFORM_DUCK: Final[int] = 350      # ChangeToNpc=15001
BUFF_BURN_IGNITE: Final[int] = 301

# Native SkillBase IDs (verified from SkillBase.json)
SKILL_BIG_BOMB_EXPLODE: Final[int] = 30
SKILL_SMALL_BOMB_EXPLODE: Final[int] = 31
SKILL_POTION_EXPLODE: Final[int] = 32
SKILL_CHICKEN_ATTACK: Final[int] = 33
SKILL_CHEST_EXPLODE: Final[int] = 34
SKILL_GIFTBOX_EXPLODE: Final[int] = 35
SKILL_ZOMBIE_SELF_DESTRUCT: Final[int] = 102  # 天魔解体
SKILL_ZOMBIE_DYING_HEAL: Final[int] = 103     # 临终遗言

# Lava maps (from GameMap.json / .osm verified lava meshes)
LAVA_MAP_IDS: Final[frozenset[int]] = frozenset({8, 101, 506})


@dataclasses.dataclass
class TimedBomb:
    instance_id: int
    base_id: int
    owner_char_id: int
    camp: int
    position: tuple[float, float, float]
    detonate_at_ms: int
    radius: float
    damage: int


@dataclasses.dataclass
class DestructibleObstacle:
    instance_id: int
    base_id: int
    position: tuple[float, float, float]
    hp: int
    max_hp: int


@dataclasses.dataclass
class DestructibleGate:
    """4-stage destructible castle gate (zuodamen/youdamen 0/A/B/C) with CollionForCamp passability."""
    instance_id: int
    base_id: int
    camp: int
    position: tuple[float, float, float]
    hp: int = 300
    max_hp: int = 300

    @property
    def visual_stage(self) -> int:
        """3=intact(A), 2=damaged(B), 1=critical(C), 0=destroyed(0/tm)."""
        if self.hp <= 0:
            return 0
        ratio = self.hp / float(max(1, self.max_hp))
        if ratio > 0.66:
            return 3
        if ratio > 0.33:
            return 2
        return 1

    def can_camp_pass(self, actor_camp: int) -> bool:
        """CollionForCamp: friendly camp passes freely; enemies blocked while gate stands."""
        return self.hp <= 0 or actor_camp == self.camp


@dataclasses.dataclass
class TelescopicBridgeState:
    """Telescopic bridge (NpcBase 18000 built / 18002 ghost, config.ini revposx=-14.965662)."""
    instance_id: int
    camp: int
    position: tuple[float, float, float]
    extended: bool = False
    rev_pos_x: float = TELESCOPIC_BRIDGE_REV_POSX


@dataclasses.dataclass
class FloatingStoneState:
    instance_id: int
    base_pos: tuple[float, float, float]
    amplitude_y: float = 2.5
    period_ms: int = 6000

    def position_at(self, now_ms: int) -> tuple[float, float, float]:
        phase = (now_ms % self.period_ms) / float(self.period_ms) * 2.0 * math.pi
        return (self.base_pos[0], self.base_pos[1] + math.sin(phase) * self.amplitude_y, self.base_pos[2])


class BattleMechanismsRuntime:
    """Manages per-battle hazards (Deathline/Lava), bombs, obstacles, fire-ignite, potion transforms, boxes & pickups."""

    def __init__(
        self,
        map_id: int,
        ground: Any = None,
        world_layout: Any = None,
        *,
        deathline_drop: float = 24.0,
    ) -> None:
        self.map_id = int(map_id)
        self.ground = ground
        # Compute safe deathline Y threshold from the collision mesh's actual floor
        self.deathline_y: float = -30.0
        self.lava_y: float | None = None
        if ground is not None and hasattr(ground, "triangles") and ground.triangles:
            min_y = min(
                min(tri[0][1], tri[1][1], tri[2][1])
                for tri in ground.triangles
                if len(tri) >= 3
            )
            self.deathline_y = min_y - float(deathline_drop)
            if self.map_id in LAVA_MAP_IDS:
                self.lava_y = min_y + 0.6
        self._next_id = 0x58000000
        self.bombs: dict[int, TimedBomb] = {}
        self.obstacles: dict[int, DestructibleObstacle] = {}
        self.fire_sources: dict[int, tuple[float, float, float]] = {}
        self.ladders: dict[int, tuple[int, tuple[float, float, float]]] = {}
        self.floating_stones: dict[int, FloatingStoneState] = {}
        self.coin_npcs: dict[int, tuple[int, tuple[float, float, float], int]] = {}  # id -> (base_id, pos, value)
        self.battle_boxes: dict[int, tuple[int, tuple[float, float, float]]] = {}
        self.consumed_coin_ids: set[int] = set()
        self.consumed_box_ids: set[int] = set()
        self.ignited_until: dict[int, int] = {}       # char_id -> ms
        self.transformed: dict[int, tuple[int, int]] = {}  # char_id -> (buff_id, expires_ms)
        self._last_lava_tick: dict[int, int] = {}
        self.in_tunnel: set[int] = set()              # Pitfall Rule 1: tunnel deathline exemption
        self.gates: dict[int, DestructibleGate] = {}
        self.bridges: dict[int, TelescopicBridgeState] = {}
        # Wave 18 restored scene entities (NpcBase + EngineCore RTTI):
        self.well_covers: dict[int, dict[str, Any]] = {}        # well_id -> {pos, dest, hp, max_hp, sealed}
        self.neutral_portals: dict[int, tuple[tuple[float, float, float], tuple[float, float, float]]] = {}
        self.neutral_springs: dict[int, tuple[tuple[float, float, float], tuple[float, float, float]]] = {}
        self.neutral_towers: dict[int, dict[str, Any]] = {}     # id -> {pos, camp, hp, max_hp, last_fire_ms}
        self.bunkers: dict[int, dict[str, Any]] = {}            # id -> {pos, hp, max_hp, radius}
        self.cover_bushes: dict[int, tuple[float, float, float, float]] = {}  # id -> (x, y, z, radius)
        self.princess_cages: dict[int, dict[str, Any]] = {}     # id -> {pos, camp, hp, max_hp, locked}
        self.tree_stumps: dict[int, dict[str, Any]] = {}        # stump_id -> {stump_base, tree_base, pos, regrow_at_ms}
        self.bomb_hp: dict[int, int] = {}                       # attackable BigBomb/SuperBomb HP
        self.active_timed_buffs: dict[tuple[int, int], int] = {}  # (char_id, buff_id) -> expire_ms
        self.mark_boards: dict[int, tuple[int, float, float, int]] = {}  # char_id -> (mark_id, x, z, expire_ms)

        if world_layout is not None and hasattr(world_layout, "objects"):
            for obj in world_layout.objects:
                bid = int(obj.base_id)
                if bid in DESTRUCTIBLE_OBSTACLE_IDS:
                    hp = int(obj.initial_hp or 100)
                    self.obstacles[obj.instance_id] = DestructibleObstacle(
                        obj.instance_id, bid, obj.position, hp, hp
                    )
                elif bid in GATE_NPC_IDS:
                    hp = int(obj.initial_hp or 300) if bid in (LEFT_GATE_BUILT_ID, RIGHT_GATE_BUILT_ID) else 0
                    self.gates[obj.instance_id] = DestructibleGate(
                        obj.instance_id, bid, int(getattr(obj, "camp", 0)), obj.position, hp, 300
                    )
                elif bid in (TELESCOPIC_BRIDGE_BUILT_ID, TELESCOPIC_BRIDGE_GHOST_ID):
                    self.bridges[obj.instance_id] = TelescopicBridgeState(
                        obj.instance_id, int(getattr(obj, "camp", 0)), obj.position, extended=(bid == TELESCOPIC_BRIDGE_BUILT_ID)
                    )
                elif bid in FIRE_IGNITE_NPC_IDS:
                    self.fire_sources[obj.instance_id] = obj.position
                elif bid in (LADDER_BUILT_ID, LADDER_GHOST_ID):
                    self.ladders[obj.instance_id] = (bid, obj.position)
                elif bid == FLOATING_STONE_ID:
                    self.floating_stones[obj.instance_id] = FloatingStoneState(obj.instance_id, obj.position)
                elif bid in (COIN_NPC_ID, EXP_NPC_ID):
                    self.coin_npcs[obj.instance_id] = (bid, obj.position, 10)
                elif bid in BATTLE_BOX_NPC_IDS:
                    self.battle_boxes[obj.instance_id] = (bid, obj.position)

    def _alloc_id(self) -> int:
        self._next_id += 1
        while (
            self._next_id in self.coin_npcs
            or self._next_id in self.battle_boxes
            or self._next_id in self.bombs
        ):
            self._next_id += 1
        return self._next_id

    # ------------------------------------------------------------------
    # 1. Deathline (Abyss Fall) & Lava Hazard Detection
    # ------------------------------------------------------------------
    def set_in_tunnel(self, char_id: int, active: bool) -> None:
        """Pitfall Rule 1: exempt players inside secret passages from abyss deathline checks."""
        if active:
            self.in_tunnel.add(char_id)
        else:
            self.in_tunnel.discard(char_id)

    def check_hazard(
        self,
        char_id: int,
        position: tuple[float, float, float],
        now_ms: int,
        *,
        immune_terrain: bool = False,
    ) -> tuple[str | None, int]:
        """Return ``('deathline', 9999)`` or ``('lava', 25)`` or ``(None, 0)``."""
        if char_id in self.in_tunnel:
            return None, 0
        y = float(position[1])
        if y <= self.deathline_y:
            return "deathline", 9999
        if not immune_terrain and self.lava_y is not None and y <= self.lava_y:
            last = self._last_lava_tick.get(char_id, -10000)
            if now_ms - last >= 1000:
                self._last_lava_tick[char_id] = now_ms
                return "lava", 25
        return None, 0

    # ------------------------------------------------------------------
    # 1b. Destructible Castle Gates (CollionForCamp), Telescopic Bridges,
    #     7-Stage Little Bomb & Thrown Resource Auto-Delivery (04/64)
    # ------------------------------------------------------------------
    def register_gate(self, instance_id: int, base_id: int, camp: int, position: tuple[float, float, float], hp: int = 300) -> DestructibleGate:
        gate = DestructibleGate(instance_id, base_id, camp, position, hp, max(1, hp))
        self.gates[instance_id] = gate
        return gate

    def can_camp_pass_gate(self, gate_id: int, actor_camp: int) -> bool:
        gate = self.gates.get(gate_id)
        return True if gate is None else gate.can_camp_pass(actor_camp)

    def damage_gate(self, gate_id: int, damage: int) -> tuple[int, list[bytes]]:
        """Damage a 4-stage castle gate; returns ``(new_stage, frames)`` and emits broken notice on stage 0."""
        gate = self.gates.get(gate_id)
        if gate is None or gate.hp <= 0:
            return 0, []
        gate.hp = max(0, gate.hp - max(1, int(damage)))
        frames: list[bytes] = [NpcHpUpdate(gate_id, gate.hp).encode()]
        if gate.hp == 0:
            ghost_id = LEFT_GATE_GHOST_ID if gate.base_id == LEFT_GATE_BUILT_ID else RIGHT_GATE_GHOST_ID
            frames.append(encode_object_effect(2, gate_id, EFFECT_RESOURCE_SPAWN_B))
            frames.append(encode_remove_scene_npc(gate_id))
            frames.append(encode_add_scene_npc(gate_id, ghost_id, gate.camp, gate.position[0], gate.position[2], require_known_base=True))
            try:
                from server.myhero_outer_loop_codec import ChatSystemMessage
            except ModuleNotFoundError:
                from myhero_outer_loop_codec import ChatSystemMessage
            camp_name = "蓝方" if gate.camp == 1 else "红方"
            frames.append(ChatSystemMessage(f"[战局提示] {camp_name}城堡大门已被破坏！").encode())
        return gate.visual_stage, frames

    def set_telescopic_bridge(self, bridge_id: int, extended: bool) -> list[bytes]:
        br = self.bridges.get(bridge_id)
        if br is None or br.extended == extended:
            return []
        br.extended = bool(extended)
        new_base = TELESCOPIC_BRIDGE_BUILT_ID if br.extended else TELESCOPIC_BRIDGE_GHOST_ID
        # Native S2C 04/62 (open @ 0x100b6fa4 -> TelescopicBridge+0x534(0)) /
        # S2C 04/63 (close @ 0x100b6ff2 -> TelescopicBridge+0x534(1))
        anim_frame = struct.pack("<BBI", 0x04, 0x62 if br.extended else 0x63, int(bridge_id) & 0xFFFFFFFF)
        return [
            encode_remove_scene_npc(bridge_id),
            encode_add_scene_npc(bridge_id, new_base, br.camp, br.position[0], br.position[2], require_known_base=True),
            anim_frame,
            encode_object_effect(2, bridge_id, EFFECT_BUILDING_RECEIVE),
        ]

    def place_charged_little_bomb(
        self,
        owner_char_id: int,
        camp: int,
        position: tuple[float, float, float],
        charge_tier: int,
        now_ms: int,
        *,
        fuse_ms: int = 2000,
        emit_spawn_frame: bool = True,
    ) -> tuple[TimedBomb, list[bytes]]:
        """Spawn a 7-stage charged little bomb (config.ini [littlebomb01..07], NpcBase 16003/16010..16015)."""
        tier = max(1, min(7, int(charge_tier)))
        spec = LITTLE_BOMB_CHARGE_SPECS[tier]
        base_id = LITTLE_BOMB_BASE_IDS.get(tier, 16003)
        iid = self._alloc_id()
        bomb = TimedBomb(iid, base_id, owner_char_id, camp, position, now_ms + max(200, int(fuse_ms)), spec["radius"], int(spec["damage"]))
        self.bombs[iid] = bomb
        frames = [encode_add_scene_npc(iid, base_id, camp, position[0], position[2], require_known_base=True)] if emit_spawn_frame else []
        return bomb, frames

    def on_thrown_resource_hit_building(self, actor_id: int, res_obj_id: int, building_npc_id: int) -> list[bytes]:
        """Handle ``C2S 04/64`` (``OnResHitAllyBuilding``): direct thrown-resource delivery VFX."""
        return [
            encode_object_effect(2, building_npc_id, EFFECT_BUILDING_RECEIVE),
            encode_remove_scene_npc(res_obj_id),
        ]

    # ------------------------------------------------------------------
    # 2. Fire Ignite & Coin/Exp Pickup Proximity Checks
    # ------------------------------------------------------------------
    @staticmethod
    def _within_pickup_range(
        position: tuple[float, float, float],
        target_pos: tuple[float, float, float],
        radius: float,
        max_dy: float = PICKUP_VERTICAL_TOLERANCE,
    ) -> bool:
        if not all(
            math.isfinite(float(v))
            for v in (position[0], position[1], position[2], target_pos[0], target_pos[1], target_pos[2])
        ):
            return False
        return (
            math.hypot(float(position[0]) - float(target_pos[0]), float(position[2]) - float(target_pos[2])) <= float(radius)
            and abs(float(position[1]) - float(target_pos[1])) <= float(max_dy)
        )

    def collect_coin_or_exp(
        self,
        char_id: int,
        npc_id: int,
        position: tuple[float, float, float] | None = None,
        *,
        max_dist: float = COIN_EXP_TRIGGER_RADIUS,
        max_dy: float = PICKUP_VERTICAL_TOLERANCE,
    ) -> tuple[int, int, list[bytes]]:
        """Consume one registered 16008 (Coin) or 16009 (Exp) NPC once, emitting 04/66 before 04/06.

        EngineCore.dll @ 0x100b6ee3..0x100b6f3e looks up NPC (kind=2) before playing effect 32
        (UI_chijinbi_chenggong) and accepts both SubType 30 (16008) and SubType 31 (16009).
        """
        nid = int(npc_id)
        entry = self.coin_npcs.get(nid)
        if entry is None:
            return 0, 0, []
        bid, cpos, value = entry
        if position is not None and not self._within_pickup_range(position, cpos, max_dist, max_dy):
            return 0, 0, []
        popped = self.coin_npcs.pop(nid, None)
        if popped is None:
            return 0, 0, []
        self.consumed_coin_ids.add(nid)
        bid, _cpos, value = popped
        frames: list[bytes] = [
            encode_coin_pickup_effect(char_id, nid),
            encode_remove_scene_npc(nid),
        ]
        return int(bid), int(value), frames

    def observe_player_position(
        self,
        char_id: int,
        position: tuple[float, float, float],
        now_ms: int,
    ) -> tuple[list[bytes], dict[str, int]]:
        """Check proximity to fire stones (weapon ignite) and coin/exp NPCs."""
        frames: list[bytes] = []
        rewards: dict[str, int] = {"coins": 0, "exp": 0}
        # Fire ignite check (radius 3.5m)
        for fpos in self.fire_sources.values():
            if math.hypot(position[0] - fpos[0], position[2] - fpos[2]) <= 3.5:
                prev = self.ignited_until.get(char_id, 0)
                self.ignited_until[char_id] = now_ms + 8000
                if now_ms >= prev:
                    frames.append(AddBuffFrame(char_id, BUFF_BURN_IGNITE, char_id).encode())
                break
        # Coin / Exp NPC pickup check (radius 2.5m, vertical <= 4.0m)
        for nid in tuple(self.coin_npcs):
            bid, value, pframes = self.collect_coin_or_exp(
                char_id,
                nid,
                position,
                max_dist=COIN_EXP_PROXIMITY_RADIUS,
                max_dy=PICKUP_VERTICAL_TOLERANCE,
            )
            if not pframes:
                continue
            frames.extend(pframes)
            if bid == COIN_NPC_ID:
                rewards["coins"] += value
            else:
                rewards["exp"] += value
        return frames, rewards

    def has_fire_ignite(self, char_id: int, now_ms: int) -> bool:
        return self.ignited_until.get(char_id, 0) > now_ms

    # ------------------------------------------------------------------
    # 3. Magic Potion Transform (Skill 32 -> Buff 347 Chicken / 350 Duck)
    # ------------------------------------------------------------------
    def apply_potion_transform(
        self,
        caster_id: int,
        target_id: int,
        now_ms: int,
        *,
        buff_id: int = BUFF_TRANSFORM_CHICKEN,
        duration_ms: int = 8000,
    ) -> list[bytes]:
        bid = BUFF_TRANSFORM_DUCK if buff_id == BUFF_TRANSFORM_DUCK else BUFF_TRANSFORM_CHICKEN
        frames: list[bytes] = []
        if target_id in self.transformed:
            old_bid, _ = self.transformed[target_id]
            frames.append(DelBuffFrame(target_id, old_bid).encode())
        self.transformed[target_id] = (bid, now_ms + max(1000, int(duration_ms)))
        frames.append(AddBuffFrame(target_id, bid, caster_id).encode())
        frames.append(encode_object_effect(1, target_id, EFFECT_HIT_OR_DEATH))
        return frames

    def is_transformed(self, char_id: int, now_ms: int) -> bool:
        entry = self.transformed.get(char_id)
        return entry is not None and entry[1] > now_ms

    # ------------------------------------------------------------------
    # 4. Timed Bombs (Npc 16001/16002/16003) & Destructible Obstacles (19001..19004)
    # ------------------------------------------------------------------
    def place_bomb(
        self,
        owner_char_id: int,
        camp: int,
        position: tuple[float, float, float],
        now_ms: int,
        *,
        base_id: int = 16003,
        fuse_ms: int = 2500,
    ) -> tuple[TimedBomb, list[bytes]]:
        bid = base_id if base_id in BOMB_NPC_IDS else 16003
        iid = self._alloc_id()
        radius = 7.5 if bid == 16002 else 6.0 if bid == 16001 else 4.5
        damage = 80 if bid == 16002 else 55 if bid == 16001 else 35
        bomb = TimedBomb(iid, bid, owner_char_id, camp, position, now_ms + max(200, int(fuse_ms)), radius, damage)
        self.bombs[iid] = bomb
        spawn = encode_add_scene_npc(
            iid, bid, camp, position[0], position[2], require_known_base=True
        )
        return bomb, [spawn]

    def spawn_coin_or_exp(
        self,
        base_id: int,
        position: tuple[float, float, float],
        *,
        value: int = 10,
    ) -> tuple[int, bytes]:
        bid = COIN_NPC_ID if base_id == COIN_NPC_ID else EXP_NPC_ID
        iid = self._alloc_id()
        self.coin_npcs[iid] = (bid, position, max(1, int(value)))
        return iid, encode_add_scene_npc(iid, bid, 0, position[0], position[2], require_known_base=True)

    def open_battle_box(
        self,
        char_id: int,
        box_npc_id: int,
        position: tuple[float, float, float] | None = None,
        *,
        max_dist: float = BATTLE_BOX_TRIGGER_RADIUS,
        max_dy: float = PICKUP_VERTICAL_TOLERANCE,
    ) -> tuple[int, list[bytes]]:
        """Trigger native Skill 34/35 explosion on a battle chest/giftbox and drop a coin NPC."""
        nid = int(box_npc_id)
        entry = self.battle_boxes.get(nid)
        if entry is None:
            return 0, []
        bid, pos = entry
        if position is not None and not self._within_pickup_range(position, pos, max_dist, max_dy):
            return 0, []
        popped = self.battle_boxes.pop(nid, None)
        if popped is None:
            return 0, []
        self.consumed_box_ids.add(nid)
        bid, pos = popped
        skill_id = SKILL_GIFTBOX_EXPLODE if bid in (16005, 16006) else SKILL_CHEST_EXPLODE
        frames: list[bytes] = [
            build_attack_result(char_id, skill_id, (), origin=(pos[0], pos[2])).encode(),
            encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_B),
            encode_remove_scene_npc(nid),
        ]
        _cid, coin_frame = self.spawn_coin_or_exp(COIN_NPC_ID, pos, value=20)
        frames.append(coin_frame)
        return 20, frames

    def build_ladder(self, npc_id: int) -> list[bytes]:
        """Upgrade ghost ladder 17003 -> built climbable ladder 17002."""
        entry = self.ladders.get(npc_id)
        if entry is None or entry[0] != LADDER_GHOST_ID:
            return []
        _, pos = entry
        self.ladders[npc_id] = (LADDER_BUILT_ID, pos)
        return [
            encode_remove_scene_npc(npc_id),
            encode_add_scene_npc(npc_id, LADDER_BUILT_ID, 0, pos[0], pos[2], require_known_base=True),
            encode_object_effect(2, npc_id, EFFECT_BUILDING_RECEIVE),
        ]

    def poll(self, now_ms: int) -> tuple[list[bytes], list[TimedBomb]]:
        """Expire transforms/ignites and detonate ready bombs (shattering obstacles in blast radius)."""
        frames: list[bytes] = []
        detonated: list[TimedBomb] = []
        for cid, (bid, exp_ms) in tuple(self.transformed.items()):
            if now_ms >= exp_ms:
                self.transformed.pop(cid, None)
                frames.append(DelBuffFrame(cid, bid).encode())
        for cid, exp_ms in tuple(self.ignited_until.items()):
            if now_ms >= exp_ms:
                self.ignited_until.pop(cid, None)
                frames.append(DelBuffFrame(cid, BUFF_BURN_IGNITE).encode())
        for iid, bomb in tuple(self.bombs.items()):
            if now_ms < bomb.detonate_at_ms:
                continue
            self.bombs.pop(iid, None)
            detonated.append(bomb)
            skill_id = SKILL_BIG_BOMB_EXPLODE if bomb.base_id in (16001, 16002) else SKILL_SMALL_BOMB_EXPLODE
            frames.append(
                build_attack_result(
                    iid, skill_id, (), attacker_kind=2, origin=(bomb.position[0], bomb.position[2])
                ).encode()
            )
            frames.append(encode_object_effect(2, iid, EFFECT_RESOURCE_SPAWN_B))
            frames.append(encode_remove_scene_npc(iid))
            # Damage/shatter destructible obstacles and gates within blast radius
            for oid, obs in tuple(self.obstacles.items()):
                dist = math.hypot(obs.position[0] - bomb.position[0], obs.position[2] - bomb.position[2])
                if dist <= bomb.radius:
                    obs.hp = max(0, obs.hp - bomb.damage)
                    frames.append(NpcHpUpdate(oid, obs.hp).encode())
                    if obs.hp == 0:
                        self.obstacles.pop(oid, None)
                        frames.append(encode_object_effect(2, oid, EFFECT_RESOURCE_SPAWN_B))
                        frames.append(encode_remove_scene_npc(oid))
            for gid, gate in tuple(self.gates.items()):
                if gate.hp > 0 and math.hypot(gate.position[0] - bomb.position[0], gate.position[2] - bomb.position[2]) <= bomb.radius + 1.5:
                    _, gframes = self.damage_gate(gid, bomb.damage)
                    frames.extend(gframes)
            self.bomb_hp.pop(iid, None)
        # Wave 18: expire timed buffs (3042..3046, 1600..1603, 3031, 3081, etc.)
        for (cid, bid), exp_ms in tuple(self.active_timed_buffs.items()):
            if now_ms >= exp_ms:
                self.active_timed_buffs.pop((cid, bid), None)
                frames.append(DelBuffFrame(cid, bid).encode())
        # Wave 18: regrow felled tree stumps back into harvestable trees
        for sid, info in tuple(self.tree_stumps.items()):
            if now_ms >= int(info["regrow_at_ms"]):
                self.tree_stumps.pop(sid, None)
                pos = info["pos"]
                frames.append(encode_remove_scene_npc(sid))
                frames.append(
                    encode_add_scene_npc(sid, int(info["tree_base"]), 0, pos[0], pos[2], require_known_base=True)
                )
        # Wave 18: expire temporary CMarkBoard markers
        for cid, (_mid, _x, _z, exp_ms) in tuple(self.mark_boards.items()):
            if now_ms >= exp_ms:
                self.mark_boards.pop(cid, None)
        return frames, detonated

    # ------------------------------------------------------------------
    # Wave 18 Restored Mechanisms: C2S 04/61 LittleBomb Physics Report,
    # Attackable BigBomb/SuperBomb, WellCover/PassageTunnel, NeutralPortal,
    # NeutralSpring, NeutralTower, Bunker/Cover, PrincessCage, TreeStump,
    # Zombie Chest Buffs (1600..1603), and CMarkBoard
    # ------------------------------------------------------------------

    def handle_little_bomb_report(
        self,
        char_id: int,
        payload: bytes,
        player_pos: tuple[float, float, float],
        now_ms: int,
        *,
        max_valid_dist: float = 45.0,
        require_registered: bool = False,
    ) -> tuple[TimedBomb | None, list[bytes]]:
        """Process client ``C2S 04/61`` (19B) or ``C2S 04/13`` (20B, kind==2) LittleBomb impact."""
        if len(payload) == 20 and payload[:2] == b"\x04\x13" and payload[2] == 2:
            # Live EngineCore capture: <BBBIffIB (04, 13, obj_kind=2, bomb_id, x, z, hit_id, hit_kind)
            _fam, _cmd, _kind, bomb_id, impact_x, impact_z, _hit_id, _hit_kind = struct.unpack(
                "<BBBIffIB", payload
            )
            if not (math.isfinite(impact_x) and math.isfinite(impact_z)):
                raise ValueError("04/13 little bomb coordinates must be finite")
            req_bomb_id = int(bomb_id)
            req_x = float(impact_x)
            req_z = float(impact_z)
        else:
            try:
                from server.myhero_wave18_codec import decode_little_bomb_report
            except ModuleNotFoundError:
                from myhero_wave18_codec import decode_little_bomb_report
            req = decode_little_bomb_report(payload)
            req_bomb_id = int(req.bomb_id)
            req_x = float(req.x)
            req_z = float(req.z)
        if math.hypot(req_x - player_pos[0], req_z - player_pos[2]) > max_valid_dist:
            return None, []
        # Production throws have a server-issued ID in 04/1f + 04/12.
        # Check ownership before removing it. Never consume a newer throw on replay.
        bomb = self.bombs.get(req_bomb_id)
        if bomb is not None and (bomb.owner_char_id != char_id or bomb.base_id not in LITTLE_BOMB_BASE_IDS.values()):
            return None, []
        if require_registered and bomb is None:
            return None, []
        bomb = self.bombs.pop(req_bomb_id, None)
        if bomb is None:
            # Match the oldest active thrown LittleBomb owned by this player when client reports its physics impact.
            owned_little = [
                (bid, b) for bid, b in self.bombs.items()
                if b.owner_char_id == int(char_id) and b.base_id in LITTLE_BOMB_BASE_IDS.values()
            ]
            if owned_little:
                old_id, bomb = min(owned_little, key=lambda kv: kv[1].detonate_at_ms)
                self.bombs.pop(old_id, None)
                bomb.position = (req_x, bomb.position[1], req_z)
                bomb.detonate_at_ms = now_ms
            else:
                bomb = TimedBomb(
                    instance_id=req_bomb_id or self._alloc_id(),
                    base_id=16003,
                    owner_char_id=int(char_id),
                    camp=0,
                    position=(req_x, player_pos[1], req_z),
                    detonate_at_ms=now_ms,
                    radius=4.5,
                    damage=35,
                )
        else:
            bomb.position = (req_x, bomb.position[1], req_z)
            bomb.detonate_at_ms = now_ms
        self.bomb_hp.pop(bomb.instance_id, None)
        remove_id = req_bomb_id if req_bomb_id else bomb.instance_id
        # Emit Skill 31 (小炸弹) with attacker_kind=2 (the LittleBomb NPC itself) BEFORE 04/06 removal
        # so ReleaseEffect (baopozhuanjia_xuanmufeidan_done01..04) + Tussle_boom_xiao play at the blast site!
        frames: list[bytes] = [
            build_attack_result(
                remove_id, SKILL_SMALL_BOMB_EXPLODE, (), attacker_kind=2, origin=(req_x, req_z)
            ).encode(),
            encode_object_effect(2, remove_id, EFFECT_RESOURCE_SPAWN_B),
            encode_remove_scene_npc(remove_id),
        ]
        if bomb.instance_id != remove_id:
            frames.append(encode_remove_scene_npc(bomb.instance_id))
        for oid, obs in tuple(self.obstacles.items()):
            if math.hypot(obs.position[0] - req_x, obs.position[2] - req_z) <= bomb.radius:
                obs.hp = max(0, obs.hp - bomb.damage)
                frames.append(NpcHpUpdate(oid, obs.hp).encode())
                if obs.hp == 0:
                    self.obstacles.pop(oid, None)
                    frames.append(encode_object_effect(2, oid, EFFECT_RESOURCE_SPAWN_B))
                    frames.append(encode_remove_scene_npc(oid))
        for gid, gate in tuple(self.gates.items()):
            if gate.hp > 0 and math.hypot(gate.position[0] - req_x, gate.position[2] - req_z) <= bomb.radius + 1.5:
                _, gframes = self.damage_gate(gid, bomb.damage)
                frames.extend(gframes)
        return bomb, frames

    def register_live_npc(self, obj) -> None:
        """Dynamically register a live-placed WorldNpc (Map Editor Plugin)."""
        bid = int(obj.base_id)
        if bid in DESTRUCTIBLE_OBSTACLE_IDS:
            hp = int(obj.initial_hp or 100)
            self.obstacles[obj.instance_id] = DestructibleObstacle(obj.instance_id, bid, obj.position, hp, hp)
        elif bid in GATE_NPC_IDS:
            hp = int(obj.initial_hp or 300) if bid in (LEFT_GATE_BUILT_ID, RIGHT_GATE_BUILT_ID) else 0
            self.gates[obj.instance_id] = DestructibleGate(
                obj.instance_id, bid, int(getattr(obj, "camp", 0)), obj.position, hp, 300
            )
        elif bid in (TELESCOPIC_BRIDGE_BUILT_ID, TELESCOPIC_BRIDGE_GHOST_ID):
            self.bridges[obj.instance_id] = TelescopicBridgeState(
                obj.instance_id, int(getattr(obj, "camp", 0)), obj.position, extended=(bid == TELESCOPIC_BRIDGE_BUILT_ID)
            )
        elif bid in FIRE_IGNITE_NPC_IDS:
            self.fire_sources[obj.instance_id] = obj.position
        elif bid in (LADDER_BUILT_ID, LADDER_GHOST_ID):
            self.ladders[obj.instance_id] = (bid, obj.position)
        elif bid == FLOATING_STONE_ID:
            self.floating_stones[obj.instance_id] = FloatingStoneState(obj.instance_id, obj.position)
        elif bid in (COIN_NPC_ID, EXP_NPC_ID):
            self.consumed_coin_ids.discard(int(obj.instance_id))
            self.coin_npcs[obj.instance_id] = (bid, obj.position, 10)
        elif bid in BATTLE_BOX_NPC_IDS:
            self.consumed_box_ids.discard(int(obj.instance_id))
            self.battle_boxes[obj.instance_id] = (bid, obj.position)

    def unregister_live_npc(self, instance_id: int) -> None:
        """Remove a live-deleted WorldNpc from mechanism registries."""
        iid = int(instance_id)
        self.obstacles.pop(iid, None)
        self.gates.pop(iid, None)
        self.bridges.pop(iid, None)
        self.fire_sources.pop(iid, None)
        self.ladders.pop(iid, None)
        self.floating_stones.pop(iid, None)
        self.coin_npcs.pop(iid, None)
        self.battle_boxes.pop(iid, None)
        self.well_covers.pop(iid, None)
        self.neutral_portals.pop(iid, None)
        self.neutral_springs.pop(iid, None)
        self.neutral_towers.pop(iid, None)
        self.bunkers.pop(iid, None)
        self.cover_bushes.pop(iid, None)
        self.princess_cages.pop(iid, None)
        self.tree_stumps.pop(iid, None)

    def place_big_bomb(
        self,
        owner_char_id: int,
        position: tuple[float, float, float],
        now_ms: int,
        *,
        camp: int = 0,
        super_bomb: bool = False,
        fuse_ms: int = 12000,
    ) -> tuple[int, list[bytes]]:
        """Spawn attackable ``16001 大炸弹`` or ``16002 超级炸弹`` with 12s warning buff."""
        bid = 16002 if super_bomb else 16001
        bomb, spawn_frames = self.place_bomb(
            owner_char_id, camp, position, now_ms, base_id=bid, fuse_ms=fuse_ms
        )
        self.bomb_hp[bomb.instance_id] = 120 if super_bomb else 80
        frames = list(spawn_frames) + [
            AddBuffFrame(owner_char_id, BUFF_BIG_BOMB_WARNING, owner_char_id).encode()
        ]
        return bomb.instance_id, frames

    def damage_big_bomb(self, bomb_id: int, damage: int, now_ms: int) -> tuple[TimedBomb | None, list[bytes]]:
        """Attack a placed ``16001/16002`` bomb; reaching 0 HP detonates it immediately."""
        if bomb_id not in self.bomb_hp or bomb_id not in self.bombs:
            return None, []
        new_hp = max(0, self.bomb_hp[bomb_id] - max(1, int(damage)))
        self.bomb_hp[bomb_id] = new_hp
        frames: list[bytes] = [NpcHpUpdate(bomb_id, new_hp).encode()]
        if new_hp > 0:
            return None, frames
        self.bombs[bomb_id].detonate_at_ms = now_ms
        det_frames, detonated = self.poll(now_ms)
        frames.extend(det_frames)
        return (detonated[0] if detonated else None), frames

    def register_well_cover(
        self,
        well_id: int,
        pos: tuple[float, float, float],
        dest: tuple[float, float, float],
        *,
        sealed: bool = True,
        hp: int = 150,
    ) -> bytes:
        self.well_covers[well_id] = {"pos": pos, "dest": dest, "hp": hp if sealed else 0, "max_hp": hp, "sealed": sealed}
        bid = WELL_COVER_BUILT_ID if sealed else WELL_COVER_GHOST_ID
        return encode_add_scene_npc(well_id, bid, 0, pos[0], pos[2], require_known_base=True)

    def damage_well_cover(self, well_id: int, damage: int) -> tuple[bool, list[bytes]]:
        info = self.well_covers.get(well_id)
        if not info or not info["sealed"]:
            return False, []
        info["hp"] = max(0, int(info["hp"]) - max(1, int(damage)))
        frames = [NpcHpUpdate(well_id, info["hp"]).encode()]
        if info["hp"] == 0:
            info["sealed"] = False
            pos = info["pos"]
            frames.append(encode_remove_scene_npc(well_id))
            frames.append(encode_add_scene_npc(well_id, WELL_COVER_GHOST_ID, 0, pos[0], pos[2], require_known_base=True))
            return True, frames
        return False, frames

    def use_well_or_portal(
        self,
        char_id: int,
        entity_id: int,
        now_ms: int,
        *,
        has_spring_buff_passive: bool = False,
    ) -> tuple[tuple[float, float, float] | None, list[bytes]]:
        """Teleport via unsealed ``JingKou/PassageTunnel``, ``NeutralPortal``, or ``NeutralSmallSpring``."""
        dest: tuple[float, float, float] | None = None
        if entity_id in self.well_covers:
            info = self.well_covers[entity_id]
            if info["sealed"]:
                return None, []
            dest = info["dest"]
            self.in_tunnel.add(char_id)
        elif entity_id in self.neutral_portals:
            dest = self.neutral_portals[entity_id][1]
        elif entity_id in self.neutral_springs:
            dest = self.neutral_springs[entity_id][1]
        if dest is None:
            return None, []
        frames: list[bytes] = []
        if has_spring_buff_passive:
            try:
                from server.myhero_wave18_systems import EquipStatAndSuiteEngine
            except ModuleNotFoundError:
                from myhero_wave18_systems import EquipStatAndSuiteEngine
            bid, dur_s, _label = EquipStatAndSuiteEngine.roll_spring_random_buff()
            self.active_timed_buffs[(char_id, bid)] = now_ms + dur_s * 1000
            frames.append(AddBuffFrame(char_id, bid, char_id).encode())
        return dest, frames

    def register_neutral_portal(
        self, portal_id: int, src: tuple[float, float, float], dest: tuple[float, float, float]
    ) -> bytes:
        self.neutral_portals[portal_id] = (src, dest)
        return encode_add_scene_npc(portal_id, NEUTRAL_PORTAL_ID, 0, src[0], src[2], require_known_base=True)

    def register_neutral_spring(
        self,
        spring_id: int,
        src: tuple[float, float, float],
        dest: tuple[float, float, float],
        *,
        mushroom: bool = False,
    ) -> bytes:
        self.neutral_springs[spring_id] = (src, dest)
        bid = MUSHROOM_SPRING_ID if mushroom else NEUTRAL_SMALL_SPRING_ID
        return encode_add_scene_npc(spring_id, bid, 0, src[0], src[2], require_known_base=True)

    def register_neutral_tower(
        self, tower_id: int, pos: tuple[float, float, float], *, camp: int = 0, hp: int = 400
    ) -> None:
        self.neutral_towers[tower_id] = {"pos": pos, "camp": camp, "hp": hp, "max_hp": hp, "last_fire_ms": 0}

    def tick_neutral_tower(
        self, tower_id: int, target_char_id: int, target_camp: int, target_pos: tuple[float, float, float], now_ms: int
    ) -> tuple[int, list[bytes]]:
        tw = self.neutral_towers.get(tower_id)
        if not tw or tw["hp"] <= 0 or (tw["camp"] != 0 and tw["camp"] == target_camp):
            return 0, []
        if now_ms - int(tw["last_fire_ms"]) < 1500:
            return 0, []
        if math.hypot(tw["pos"][0] - target_pos[0], tw["pos"][2] - target_pos[2]) > 14.0:
            return 0, []
        tw["last_fire_ms"] = now_ms
        return 18, [build_attack_result(tower_id, 1, (), origin=(tw["pos"][0], tw["pos"][2])).encode()]

    def register_bunker(self, bunker_id: int, pos: tuple[float, float, float], *, hp: int = 250, radius: float = 3.0) -> None:
        self.bunkers[bunker_id] = {"pos": pos, "hp": hp, "max_hp": hp, "radius": radius}

    def register_cover_bush(self, bush_id: int, pos: tuple[float, float, float], *, radius: float = 2.8) -> None:
        self.cover_bushes[bush_id] = (pos[0], pos[1], pos[2], radius)

    def is_hidden_in_cover(self, pos: tuple[float, float, float]) -> bool:
        for bx, _by, bz, rad in self.cover_bushes.values():
            if math.hypot(pos[0] - bx, pos[2] - bz) <= rad:
                return True
        return False

    def register_princess_cage(
        self, cage_id: int, camp: int, pos: tuple[float, float, float], *, hp: int = 200
    ) -> bytes:
        self.princess_cages[cage_id] = {"camp": camp, "pos": pos, "hp": hp, "max_hp": hp, "locked": True}
        return encode_add_scene_npc(cage_id, PRINCESS_CAGE_ID, camp, pos[0], pos[2], require_known_base=True)

    def damage_princess_cage(self, cage_id: int, damage: int) -> tuple[bool, list[bytes]]:
        cage = self.princess_cages.get(cage_id)
        if not cage or not cage["locked"]:
            return False, []
        cage["hp"] = max(0, int(cage["hp"]) - max(1, int(damage)))
        frames = [NpcHpUpdate(cage_id, cage["hp"]).encode()]
        if cage["hp"] == 0:
            cage["locked"] = False
            frames.append(encode_object_effect(2, cage_id, EFFECT_RESOURCE_SPAWN_B))
            frames.append(encode_remove_scene_npc(cage_id))
            return True, frames
        return False, frames

    def fell_tree_to_stump(
        self, tree_id: int, tree_base_id: int, pos: tuple[float, float, float], now_ms: int, *, regrow_ms: int = 30000
    ) -> list[bytes]:
        """Replace a harvested tree (20000/20006/20008) with its matching stump (20001/20007/20009)."""
        stump_base = TREE_TO_STUMP_MAP.get(int(tree_base_id), 20001)
        self.tree_stumps[tree_id] = {
            "stump_base": stump_base,
            "tree_base": int(tree_base_id),
            "pos": pos,
            "regrow_at_ms": now_ms + max(1000, int(regrow_ms)),
        }
        return [
            encode_remove_scene_npc(tree_id),
            encode_add_scene_npc(tree_id, stump_base, 0, pos[0], pos[2], require_known_base=True),
        ]

    def apply_zombie_chest_buff(self, char_id: int, now_ms: int) -> tuple[int, list[bytes]]:
        """Roll and apply one of ``StatusBase 1600..1603`` (加速/加攻/加防/无敌)."""
        try:
            from server.myhero_wave18_systems import EquipStatAndSuiteEngine
        except ModuleNotFoundError:
            from myhero_wave18_systems import EquipStatAndSuiteEngine
        bid, dur_s, _label = EquipStatAndSuiteEngine.roll_zombie_chest_buff()
        self.active_timed_buffs[(char_id, bid)] = now_ms + dur_s * 1000
        return bid, [AddBuffFrame(char_id, bid, char_id).encode()]

    def place_mark_board(self, char_id: int, mark_id: int, x: float, z: float, now_ms: int, *, ttl_ms: int = 8000) -> None:
        """Track active ``CMarkBoard`` quick-mark ping for teammates."""
        self.mark_boards[int(char_id)] = (int(mark_id), float(x), float(z), now_ms + ttl_ms)

    def close(self) -> None:
        self.bombs.clear()
        self.bomb_hp.clear()
        self.transformed.clear()
        self.ignited_until.clear()
        self._last_lava_tick.clear()
        self.active_timed_buffs.clear()
        self.tree_stumps.clear()
        self.mark_boards.clear()
        self.consumed_coin_ids.clear()
        self.consumed_box_ids.clear()
