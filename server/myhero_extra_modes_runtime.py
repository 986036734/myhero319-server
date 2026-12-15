"""Wave 16 standalone battle mode runtimes for the 3 remaining GameMap ModeTypes:
  - ModeType 7 (Map 206, maliao.osm):  CoinGrabRuntime   (抢金币, NpcBase 16008)
  - ModeType 5 (Map 801, xinshou.osm): TutorialBattleRuntime (新手测试, NpcBase 40000/20000/20002)
  - ModeType 9 (Map 802, xiaoji.osm):  ChickenRunRuntime (勇闯鸡阵, NpcBase 40101/40100 + Skills 33/40)

All NPC base IDs, skill IDs, and wire frames are verified against v3 NpcBase.json,
SkillBase.json, and EngineCore.dll. Dynamic mode NPCs spawn on the first active
``poll(now)`` after ``scene_ready()`` so ``map_loaded()`` stays deterministic and
free of unexpected static NPCs when an empty world layout is requested.
"""
from __future__ import annotations

import dataclasses
import math
from typing import Any, Final

try:
    from server.myhero_battle_vfx_codec import (
        EFFECT_HIT_OR_DEATH,
        EFFECT_RESOURCE_SPAWN_A,
        EFFECT_RESOURCE_SPAWN_B,
        encode_battle_player_stats,
        encode_coin_pickup_effect,
        encode_object_effect,
    )
    from server.myhero_battle_world import WorldNpc
    from server.myhero_combat_codec import build_attack_result
    from server.myhero_wave18_codec import (
        encode_gold_rush_refresh_s2c,
        encode_system_message_id_s2c,
    )
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_scene_npc_codec import (
        NpcHpUpdate,
        encode_add_scene_npc,
        encode_remove_scene_npc,
    )
    from server.myhero_world_pickup_codec import encode_add_non_character
    from server.myhero_wave17_codec import (
        FreePkScoreRateUpdateS2C,
        FreePkTimerRateInitS2C,
        GuideCenterNoticeS2C,
        GuideControlModeS2C,
        GuideItemArrowHideS2C,
        GuideItemArrowShowS2C,
        GuideNpcArrowHideS2C,
        GuideNpcArrowShowS2C,
        GuideNpcFocusS2C,
        GuideNpcOutlineHideS2C,
        GuideNpcOutlineShowS2C,
        GuideNpcUnfocusS2C,
        GuidePoint1HideS2C,
        GuidePoint1ShowS2C,
        GuidePopupS2C,
        GuideStepAdvanceS2C,
        ReconnectDropStateTracker,
        RunningSceneUserDataS2C,
    )
except ModuleNotFoundError:
    from myhero_battle_vfx_codec import (
        EFFECT_HIT_OR_DEATH,
        EFFECT_RESOURCE_SPAWN_A,
        EFFECT_RESOURCE_SPAWN_B,
        encode_battle_player_stats,
        encode_coin_pickup_effect,
        encode_object_effect,
    )
    from myhero_battle_world import WorldNpc
    from myhero_combat_codec import build_attack_result
    from myhero_wave18_codec import (
        encode_gold_rush_refresh_s2c,
        encode_system_message_id_s2c,
    )
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_scene_npc_codec import (
        NpcHpUpdate,
        encode_add_scene_npc,
        encode_remove_scene_npc,
    )
    from myhero_world_pickup_codec import encode_add_non_character
    from myhero_wave17_codec import (
        FreePkScoreRateUpdateS2C,
        FreePkTimerRateInitS2C,
        GuideCenterNoticeS2C,
        GuideControlModeS2C,
        GuideItemArrowHideS2C,
        GuideItemArrowShowS2C,
        GuideNpcArrowHideS2C,
        GuideNpcArrowShowS2C,
        GuideNpcFocusS2C,
        GuideNpcOutlineHideS2C,
        GuideNpcOutlineShowS2C,
        GuideNpcUnfocusS2C,
        GuidePoint1HideS2C,
        GuidePoint1ShowS2C,
        GuidePopupS2C,
        GuideStepAdvanceS2C,
        ReconnectDropStateTracker,
        RunningSceneUserDataS2C,
    )

# Verified NpcBase.tbl32 IDs
NPC_COIN: Final[int] = 16008          # 金币NPC (xingxing.jbo)
NPC_WOOD_TREE: Final[int] = 20000     # 树木
NPC_ORE_PILE: Final[int] = 20002      # 矿堆1
NPC_TRAINING_DUMMY: Final[int] = 40000  # 训练假人 (xunlianjiaren.jbo)
NPC_ROBOT_BOSS: Final[int] = 40100      # 萝卜特 BOSS (jianzhuzhihun.jbo)
NPC_CHICKEN_MOB: Final[int] = 40101     # 小鸡怪 (xiaoji.jbo)

# Verified SkillBase.tbl32 IDs
SKILL_CHICKEN_PECK: Final[int] = 33
SKILL_ROBOT_ATTACK: Final[int] = 40


def _sample_walkable_ring(
    ground: Any,
    origin: tuple[float, float, float],
    offsets: tuple[tuple[float, float], ...],
) -> list[tuple[float, float, float]]:
    """Find collision-supported world positions around ``origin``."""
    points: list[tuple[float, float, float]] = []
    ox, oy, oz = origin
    for dx, dz in offsets:
        x, z = ox + dx, oz + dz
        if ground is None:
            points.append((x, oy, z))
            continue
        y = ground.height_at(x, z, oy, vertical_window=12.0)
        if y is not None:
            points.append((x, float(y), z))
    if not points:
        points.append((ox, oy, oz))
    return points


@dataclasses.dataclass
class _CoinEntity:
    npc_id: int
    position: tuple[float, float, float]
    value: int = 1


@dataclasses.dataclass
class _CombatNpc:
    npc_id: int
    base_id: int
    position: tuple[float, float, float]
    hp: int
    max_hp: int
    skill_id: int = SKILL_CHICKEN_PECK
    attack_damage: int = 6
    attack_range: float = 4.5
    attack_interval_ms: int = 2000
    next_attack_ms: int = 0
    role: str = "mob"


# ---------------------------------------------------------------------------
# FreePK & CoinGrab Top3 HUD + Dynamic Score Rate + Disconnect/Reconnect Tracker
# ---------------------------------------------------------------------------
class FreePkHudTracker:
    """Tracks Top3 leaderboard, dynamic score rate (04/36, 04/53), drop/online (Rule 4) & hot-join (04/70)."""

    def __init__(self, duration_sec: int = 300) -> None:
        self.duration_sec = max(30, int(duration_sec))
        self.score_rate: float = 1.0
        self.scores: dict[int, int] = {}
        self.names: dict[int, str] = {}
        self.drop_tracker = ReconnectDropStateTracker()
        self.started_unix_sec: int = 0

    def init_timer_frames(self, now_unix_sec: int) -> list[bytes]:
        self.started_unix_sec = int(now_unix_sec)
        end_sec = self.started_unix_sec + self.duration_sec
        return [FreePkTimerRateInitS2C(self.score_rate, end_sec, self.started_unix_sec).encode()]

    def set_score_rate(self, new_rate: float) -> list[bytes]:
        rate = max(0.5, float(new_rate))
        if abs(rate - self.score_rate) < 1e-6:
            return []
        self.score_rate = rate
        return [FreePkScoreRateUpdateS2C(self.score_rate, 1).encode()]

    def add_score(self, char_id: int, base_points: int, name: str = "") -> int:
        if name:
            self.names[char_id] = name
        delta = int(round(base_points * self.score_rate))
        self.scores[char_id] = max(0, self.scores.get(char_id, 0) + delta)
        return self.scores[char_id]

    def top3(self) -> list[tuple[int, str, int]]:
        ranked = sorted(self.scores.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        return [(cid, self.names.get(cid, f"Player#{cid}"), sc) for cid, sc in ranked]

    def rank_of(self, char_id: int) -> int:
        ranked = sorted(self.scores.items(), key=lambda kv: (-kv[1], kv[0]))
        for idx, (cid, _) in enumerate(ranked, 1):
            if cid == char_id:
                return idx
        return len(ranked) + 1

    def on_player_disconnect(self, char_id: int) -> bool:
        """Pitfall Rule 4: record drop state before any later online notification."""
        return self.drop_tracker.mark_dropped(char_id)

    def on_player_hot_join_or_reconnect(self, char_id: int, now_unix_sec: int) -> tuple[bool, list[bytes]]:
        was_dropped = self.drop_tracker.mark_online(char_id)
        rem = max(1, (self.started_unix_sec + self.duration_sec) - int(now_unix_sec)) if self.started_unix_sec else self.duration_sec
        return was_dropped, [RunningSceneUserDataS2C(rem).encode()]


# ---------------------------------------------------------------------------
# ModeType 7 (Map 206, maliao.osm): Coin Grab (抢金币)
# ---------------------------------------------------------------------------
class CoinGrabRuntime:
    """Spawns 16008 Coin NPCs across the arena, tracks scores, drops coins on death, drives Top3/score rate."""

    def __init__(
        self,
        session: Any,
        *,
        target_coins: int = 50,
        max_active_coins: int = 8,
        spawn_interval_ms: int = 8000,
    ) -> None:
        self.session = session
        self.target_coins = max(5, int(target_coins))
        self.max_active_coins = max(2, int(max_active_coins))
        self.spawn_interval_ms = max(1000, int(spawn_interval_ms))
        self._next_npc_id = 0x62000001
        self._started = False
        self._next_spawn_ms = 0
        self._slot_cursor = 0
        self.coins: dict[int, _CoinEntity] = {}
        self.player_coins: dict[int, int] = {}
        self.camp_coins: dict[int, int] = {1: 0, 2: 0}
        self.hud_tracker = FreePkHudTracker(duration_sec=300)
        self._spawn_points = _sample_walkable_ring(
            session.ground,
            session.main_spawn,
            (
                (4.5, 0.0),
                (-4.5, 0.0),
                (0.0, 4.5),
                (0.0, -4.5),
                (6.5, 3.0),
                (-6.5, -3.0),
                (6.5, -3.0),
                (-6.5, 3.0),
                (9.0, 0.0),
                (-9.0, 0.0),
            ),
        )

    def initial_frames(self) -> list[bytes]:
        # Peer spawns precede these HUD totals. Never replay pickup effects
        # or grant additional points when another player finishes loading.
        return [self._refresh(peer.character.char_id, self.player_coins[peer.character.char_id])
                for peer in self._active_sessions()
                if peer.character.char_id in self.player_coins and not peer.closed]

    def close(self) -> None:
        self.coins.clear()

    def _active_sessions(self) -> list[Any]:
        sw = getattr(self.session, "shared_world", None)
        if sw is not None:
            return list(sw.sessions.values())
        return [self.session]

    def _spawn_coin(self, pos: tuple[float, float, float], value: int = 1) -> list[bytes]:
        nid = self._next_npc_id
        self._next_npc_id += 1
        self.coins[nid] = _CoinEntity(npc_id=nid, position=pos, value=max(1, int(value)))
        return [
            encode_add_scene_npc(nid, NPC_COIN, 0, pos[0], pos[2]),
            encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_A),
        ]

    def on_player_killed(
        self,
        victim_char_id: int,
        victim_camp: int,
        position: tuple[float, float, float],
        now: int,
    ) -> list[bytes]:
        """Drop half of the victim's carried coins onto walkable ground."""
        held = self.player_coins.get(victim_char_id, 0)
        drop_total = held // 2
        if drop_total <= 0:
            return []
        self.player_coins[victim_char_id] = held - drop_total
        if victim_camp in self.camp_coins:
            self.camp_coins[victim_camp] = max(0, self.camp_coins[victim_camp] - drop_total)
        # Emit up to 5 physical coin NPCs carrying the dropped total.
        pieces = min(5, drop_total)
        base_val, rem = divmod(drop_total, pieces)
        drop_pts = _sample_walkable_ring(
            self.session.ground,
            position,
            ((1.5, 0.0), (-1.5, 0.0), (0.0, 1.5), (0.0, -1.5), (1.0, 1.0)),
        )
        frames = [self._refresh(victim_char_id, -drop_total)]
        for idx in range(pieces):
            val = base_val + (1 if idx < rem else 0)
            pt = drop_pts[idx % len(drop_pts)]
            frames.extend(self._spawn_coin(pt, value=val))
        return frames

    def _refresh(self, char_id: int, money_delta: int) -> bytes:
        # 0x101e117e adds the DWORD (including negative deltas modulo 2**32).
        # Only a freshly loaded HUD starts from zero. Score is assigned.
        return encode_gold_rush_refresh_s2c(
            char_id, 0, money_delta, self.hud_tracker.scores.get(char_id, 0)
        )

    def settle_winner(self) -> int:
        b, r = self.camp_coins.get(1, 0), self.camp_coins.get(2, 0)
        return 0 if b == r else (1 if b > r else 2)

    def poll(self, now: int) -> list[bytes]:
        frames: list[bytes] = []
        if not self._started:
            self._started = True
            self._next_spawn_ms = now + self.spawn_interval_ms
            frames.append(ChatSystemMessage(f"[抢金币] 拾取场内金币NPC，先集齐{self.target_coins}枚或倒计时结束金币最多阵营获胜！").encode())
            initial_count = min(4, len(self._spawn_points), self.max_active_coins)
            for _ in range(initial_count):
                pt = self._spawn_points[self._slot_cursor % len(self._spawn_points)]
                self._slot_cursor += 1
                frames.extend(self._spawn_coin(pt, value=1))

        if now >= self._next_spawn_ms and len(self.coins) < self.max_active_coins:
            self._next_spawn_ms = now + self.spawn_interval_ms
            pt = self._spawn_points[self._slot_cursor % len(self._spawn_points)]
            self._slot_cursor += 1
            frames.extend(self._spawn_coin(pt, value=1))

        # Check proximity pickup for all living players.
        for peer in self._active_sessions():
            if not peer.active or peer.main_hp <= 0 or peer.closed:
                continue
            pos = peer.main_position_at(now)
            cid = peer.character.char_id
            camp = peer.camp
            for nid, coin in tuple(self.coins.items()):
                if (math.hypot(pos[0] - coin.position[0], pos[2] - coin.position[2]) <= 2.5
                        and abs(pos[1] - coin.position[1]) <= 3.5):
                    del self.coins[nid]
                    self.player_coins[cid] = self.player_coins.get(cid, 0) + coin.value
                    self.camp_coins[camp] = self.camp_coins.get(camp, 0) + coin.value
                    frames.append(encode_coin_pickup_effect(cid, nid))
                    frames.append(encode_remove_scene_npc(nid, 0))
                    score = self.hud_tracker.add_score(
                        cid,
                        coin.value * 10,
                        getattr(peer.character, "char_name", f"Player#{cid}"),
                    )
                    frames.append(self._refresh(cid, coin.value))
                    rank = self.hud_tracker.rank_of(cid)
                    if self.camp_coins[camp] >= self.target_coins // 2 and self.hud_tracker.score_rate < 2.0:
                        frames.extend(self.hud_tracker.set_score_rate(2.0))
                    frames.append(
                        encode_battle_player_stats(
                            cid,
                            kills=0,
                            deaths=0,
                            assists=0,
                            harvest_or_heal=self.player_coins[cid],
                            score=score,
                            rank_or_streak=rank,
                        )
                    )
                    if self.camp_coins[camp] >= self.target_coins:
                        frames.append(ChatSystemMessage(f"[抢金币] 阵营 {camp} 率先收集满 {self.target_coins} 枚金币，赢得胜利！").encode())
                        # The original host may have disconnected before the winning pickup.
                        frames.extend(peer.finish(camp))
                        return frames
        return frames


# ---------------------------------------------------------------------------
# ModeType 5 (Map 801, xinshou.osm): Newbie Tutorial (新手测试)
#   Native EngineCore.dll / SystemMessageStringInfo 6000..6012 (keyboard) &
#   6020..6032 (mouse+keyboard) + Family 0x18 (0x01..0x0f) director chain:
#     stage 0  (6000/6020): Move to 18/01(x, z, scale) beacon
#     stage 1  (6001/6021): Pick up Worker Axe (item 10) -> Worker (2, 1)
#     stage 2  (6002/6022): Chop Wood Tree (20000) via real HarvestRuntime -> drops Wood (7)
#     stage 3  (6003/6023): Pick up ground Wood (7)
#     stage 4  (6004/6024): Deliver Wood (7) to Worker Building (11000) via ConstructionRuntime
#     stage 5  (6005/6025): Mine Ore Pile (20002) -> pick up Ore (8) -> deliver to Building (11000)
#     stage 6  (6006/6026): Upgrade Worker Building (11000 -> 11001) via Skill 15 + 18/0e(3) banner
#     stage 7  (6007/6027): Pick up Bomber Bomb (15) -> Bomber (2, 2)
#     stage 8  (6008/6028): Q-swap weapon (C2S 08/1c -> switch_previous_weapon)
#     stage 9  (6009/6029): Attack Training Dummy #1 (40000) (melee or C2S 04/61 LittleBomb)
#     stage 10 (6010/6030): Defeat Training Dummy #2 (40000)
#     stage 11 (6011/6031): Switch back to Bomber if still holding the axe
#     stage 12 (6012/6032): Defeat Robot Boss 萝卜特 (40100) -> 18/09 Level-710 animation + victory
#     stage 13:             Completed
# ---------------------------------------------------------------------------
NPC_WORKER_BUILDING: Final[int] = 11000
NPC_WORKER_BUILDING_UPGRADED: Final[int] = 11001
ITEM_AXE_L1: Final[int] = 10
ITEM_BOMB_L2: Final[int] = 15
ITEM_WOOD_RESOURCE: Final[int] = 7
ITEM_ORE_RESOURCE: Final[int] = 8


class TutorialBattleRuntime:
    """Full native 13-stage Map 801 tutorial using real Harvest/Construction/Weapon/LittleBomb hooks."""

    def __init__(self, session: Any) -> None:
        self.session = session
        self._next_npc_id = 0x63000001
        self._started = False
        self.stage = 0  # 0..13 (native SystemMessageStringInfo 6000..6012 / 6020..6032)
        self.step = 1   # coarse phase 1=move/axe, 2=harvest/build, 3=combat/boss, 4=done
        self.control_mode: int = 0  # 0=unset, 1=keyboard (6000+), 2=mouse+keyboard (6020+)
        self.npcs: dict[int, _CombatNpc] = {}
        self.axe_obj_id: int = 0
        self.bomb_obj_id: int = 0
        self.tree_npc_id: int = 0
        self.ore_npc_id: int = 0
        self.building_npc_id: int = 0
        self.wood_obj_id: int = 0
        self.ore_obj_id: int = 0
        self._next_melee_ms = 0
        self._ore_substage: int = 0  # 0=mine, 1=pickup, 2=deliver
        self.jumped: bool = False
        self._pts = _sample_walkable_ring(
            session.ground,
            session.main_spawn,
            ((3.5, 0.0), (-3.5, 0.0), (0.0, 3.5), (3.5, 3.5), (-3.5, 3.5), (0.0, -3.5)),
        )

    def initial_frames(self) -> list[bytes]:
        return []

    def close(self) -> None:
        self.npcs.clear()

    def _pt(self, idx: int) -> tuple[float, float, float]:
        return self._pts[idx % len(self._pts)]

    def _guide_msg_id(self, stage_offset: int) -> int:
        base = 6020 if self.control_mode == 2 else 6000
        return base + max(0, min(12, int(stage_offset)))

    def _guide_msg_frame(self, stage_offset: int) -> bytes:
        return encode_system_message_id_s2c(self._guide_msg_id(stage_offset))

    def select_control_mode(self, mode: int) -> list[bytes]:
        """Handle ``C2S 18/10`` (`SelectGuideModeRequest`): emit valid ``18/0f`` + ``05/09`` + active cue."""
        if mode not in (1, 2) or self.stage >= 13 or self.session.finished:
            return []
        self._started = True
        self.control_mode = mode
        frames: list[bytes] = [
            GuideControlModeS2C(self.control_mode).encode(),
            self._guide_msg_frame(min(self.stage, 12)),
        ]
        if self.stage == 0:
            p = self._pt(0)
            frames.append(GuidePoint1ShowS2C(p[0], p[2], 1.0).encode())
        return frames

    def _spawn_combat_npc(
        self,
        base_id: int,
        pos: tuple[float, float, float],
        hp: int,
        role: str,
    ) -> tuple[int, list[bytes]]:
        nid = self._next_npc_id
        self._next_npc_id += 1
        self.npcs[nid] = _CombatNpc(npc_id=nid, base_id=base_id, position=pos, hp=hp, max_hp=hp, role=role)
        return nid, [
            encode_add_scene_npc(nid, base_id, 2, pos[0], pos[2]),
            NpcHpUpdate(nid, hp).encode(),
            encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_A),
        ]

    def _spawn_ground_weapon(self, obj_id: int, item_id: int, pos: tuple[float, float, float]) -> list[bytes]:
        frame = encode_add_non_character(obj_id, item_id, pos[0], pos[2])
        self.session.ground_weapons[obj_id] = (item_id, pos, frame)
        return [frame, GuideItemArrowShowS2C(obj_id).encode()]

    def _spawn_harvest_node(self, base_id: int, pos: tuple[float, float, float], hp: int = 20) -> tuple[int, list[bytes]]:
        nid = self._next_npc_id
        self._next_npc_id += 1
        npc = WorldNpc(
            instance_id=nid,
            base_id=base_id,
            camp=0,
            position=pos,
            wire_values=(0, 0.0, 0, 0, 0),
            kind="resource_node",
            initial_hp=hp,
        )
        frames = [
            encode_add_scene_npc(nid, base_id, 0, pos[0], pos[2]),
            NpcHpUpdate(nid, hp).encode(),
            encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_A),
        ]
        if self.session.harvest is not None:
            self.session.harvest.register_live_npc(npc)
        return nid, frames

    def _spawn_worker_building(self, pos: tuple[float, float, float]) -> tuple[int, list[bytes]]:
        nid = self._next_npc_id
        self._next_npc_id += 1
        npc = WorldNpc(
            instance_id=nid,
            base_id=NPC_WORKER_BUILDING,
            camp=self.session.camp,
            position=pos,
            wire_values=(0, 0.0, 0, 0, 0),
            kind="profession_building",
            initial_hp=100,
        )
        frames = [
            encode_add_scene_npc(nid, NPC_WORKER_BUILDING, self.session.camp, pos[0], pos[2]),
            NpcHpUpdate(nid, 100).encode(),
            encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_A),
        ]
        if self.session.construction is not None:
            frames.extend(self.session.construction.register_live_npc(npc))
        return nid, frames

    def _enter_stage1_axe(self) -> list[bytes]:
        self.stage = 1
        self.step = 1
        self.axe_obj_id = 0x63010001
        frames = [GuidePoint1HideS2C().encode()]
        frames.extend(self._spawn_ground_weapon(self.axe_obj_id, ITEM_AXE_L1, self._pt(0)))
        frames.append(self._guide_msg_frame(1))
        return frames

    def _enter_stage2_chop_tree(self) -> list[bytes]:
        self.stage = 2
        self.step = 2
        frames: list[bytes] = []
        if self.axe_obj_id:
            frames.append(GuideItemArrowHideS2C(self.axe_obj_id).encode())
        nid, sframes = self._spawn_harvest_node(NPC_WOOD_TREE, self._pt(1), hp=20)
        self.tree_npc_id = nid
        frames.extend(sframes)
        frames.append(GuideNpcArrowShowS2C(nid).encode())
        frames.append(GuideNpcOutlineShowS2C(nid).encode())
        frames.append(self._guide_msg_frame(2))
        return frames

    def _enter_stage3_pickup_wood(self, wood_obj_id: int) -> list[bytes]:
        self.stage = 3
        self.step = 2
        self.wood_obj_id = wood_obj_id
        frames: list[bytes] = []
        if self.tree_npc_id:
            frames.append(GuideNpcArrowHideS2C(self.tree_npc_id).encode())
            frames.append(GuideNpcOutlineHideS2C(self.tree_npc_id).encode())
        if wood_obj_id:
            frames.append(GuideItemArrowShowS2C(wood_obj_id).encode())
        frames.append(self._guide_msg_frame(3))
        return frames

    def _enter_stage4_deliver_wood(self) -> list[bytes]:
        self.stage = 4
        self.step = 2
        frames: list[bytes] = []
        if self.wood_obj_id:
            frames.append(GuideItemArrowHideS2C(self.wood_obj_id).encode())
        if not self.building_npc_id:
            bid, bframes = self._spawn_worker_building(self._pt(2))
            self.building_npc_id = bid
            frames.extend(bframes)
        frames.append(GuideNpcArrowShowS2C(self.building_npc_id).encode())
        frames.append(GuideNpcFocusS2C(self.building_npc_id).encode())
        frames.append(self._guide_msg_frame(4))
        return frames

    def _enter_stage5_ore_cycle(self) -> list[bytes]:
        self.stage = 5
        self.step = 2
        self._ore_substage = 0
        frames: list[bytes] = []
        if self.building_npc_id:
            frames.append(GuideNpcArrowHideS2C(self.building_npc_id).encode())
            frames.append(GuideNpcUnfocusS2C(self.building_npc_id).encode())
        oid, oframes = self._spawn_harvest_node(NPC_ORE_PILE, self._pt(3), hp=20)
        self.ore_npc_id = oid
        frames.extend(oframes)
        frames.append(GuideNpcArrowShowS2C(oid).encode())
        frames.append(GuideNpcOutlineShowS2C(oid).encode())
        frames.append(self._guide_msg_frame(5))
        return frames

    def _enter_stage6_upgrade_building(self) -> list[bytes]:
        self.stage = 6
        self.step = 2
        frames: list[bytes] = []
        if self.building_npc_id:
            frames.append(GuideNpcArrowHideS2C(self.building_npc_id).encode())
            frames.append(GuideNpcOutlineShowS2C(self.building_npc_id).encode())
            frames.append(GuideNpcFocusS2C(self.building_npc_id).encode())
        frames.append(self._guide_msg_frame(6))
        return frames

    def _enter_stage7_pickup_bomb(self, upgraded_building_id: int) -> list[bytes]:
        self.stage = 7
        self.step = 3
        self.bomb_obj_id = 0x63010002
        frames: list[bytes] = []
        if self.building_npc_id:
            frames.append(GuideNpcOutlineHideS2C(self.building_npc_id).encode())
            frames.append(GuideNpcUnfocusS2C(self.building_npc_id).encode())
        self.building_npc_id = upgraded_building_id
        # EngineCore 0x100b8e26 -> 0x10b3 NewbieGuide_CenterNotice (New_img_BuildUpDate, 3s)
        frames.append(GuideCenterNoticeS2C(3).encode())
        frames.extend(self._spawn_ground_weapon(self.bomb_obj_id, ITEM_BOMB_L2, self._pt(2)))
        frames.append(self._guide_msg_frame(7))
        return frames

    def _enter_stage8_q_swap(self) -> list[bytes]:
        self.stage = 8
        self.step = 3
        frames: list[bytes] = []
        if self.bomb_obj_id:
            frames.append(GuideItemArrowHideS2C(self.bomb_obj_id).encode())
        frames.append(self._guide_msg_frame(8))
        return frames

    def _enter_stage9_dummies(self) -> list[bytes]:
        self.stage = 9
        self.step = 3
        frames: list[bytes] = []
        nid1, f1 = self._spawn_combat_npc(NPC_TRAINING_DUMMY, self._pt(0), hp=40, role="dummy")
        nid2, f2 = self._spawn_combat_npc(NPC_TRAINING_DUMMY, self._pt(1), hp=40, role="dummy")
        frames.extend(f1)
        frames.extend(f2)
        frames.append(GuideNpcFocusS2C(nid1).encode())
        frames.append(GuideNpcArrowShowS2C(nid1).encode())
        frames.append(GuideNpcOutlineShowS2C(nid2).encode())
        frames.append(self._guide_msg_frame(9))
        return frames

    def _enter_stage12_robot_boss(self) -> list[bytes]:
        self.stage = 12
        self.step = 3
        frames: list[bytes] = []
        bid, bframes = self._spawn_combat_npc(NPC_ROBOT_BOSS, self._pt(4), hp=80, role="boss")
        frames.extend(bframes)
        frames.append(GuideNpcFocusS2C(bid).encode())
        frames.append(GuideNpcArrowShowS2C(bid).encode())
        frames.append(GuideNpcOutlineShowS2C(bid).encode())
        frames.append(self._guide_msg_frame(12))
        return frames

    def on_jump(self, pos: tuple[float, float, float], now: int) -> list[bytes]:
        self.jumped = True
        return []

    def on_pickup_weapon(self, picked: Any) -> list[bytes]:
        wid = int(getattr(picked, "weapon_item_id", 0))
        if self.stage == 1 and wid == ITEM_AXE_L1:
            return self._enter_stage2_chop_tree()
        if self.stage == 7 and wid == ITEM_BOMB_L2:
            return self._enter_stage8_q_swap()
        return []

    def on_harvest_frames(self, request: Any, harvest_frames: list[bytes]) -> list[bytes]:
        if self.session.harvest is None:
            return []
        if self.stage == 2:
            for obj_id, res in self.session.harvest.ground.items():
                if res.item_id == ITEM_WOOD_RESOURCE:
                    return self._enter_stage3_pickup_wood(obj_id)
        elif self.stage == 5 and self._ore_substage == 0:
            for obj_id, res in self.session.harvest.ground.items():
                if res.item_id == ITEM_ORE_RESOURCE:
                    self._ore_substage = 1
                    self.ore_obj_id = obj_id
                    out: list[bytes] = []
                    if self.ore_npc_id:
                        out.append(GuideNpcArrowHideS2C(self.ore_npc_id).encode())
                        out.append(GuideNpcOutlineHideS2C(self.ore_npc_id).encode())
                    out.append(GuideItemArrowShowS2C(obj_id).encode())
                    return out
        return []

    def on_pickup_resource(self, obj_id: int, carried: Any) -> list[bytes]:
        if carried is None:
            return []
        if self.stage == 3 and carried.item_id == ITEM_WOOD_RESOURCE:
            return self._enter_stage4_deliver_wood()
        if self.stage == 5 and self._ore_substage == 1 and carried.item_id == ITEM_ORE_RESOURCE:
            self._ore_substage = 2
            out: list[bytes] = [GuideItemArrowHideS2C(obj_id).encode()]
            if self.building_npc_id:
                out.append(GuideNpcArrowShowS2C(self.building_npc_id).encode())
                out.append(GuideNpcFocusS2C(self.building_npc_id).encode())
            return out
        return []

    def on_deposit_resource(self, npc_id: int, deposit_frames: list[bytes]) -> list[bytes]:
        if npc_id != self.building_npc_id or not deposit_frames:
            return []
        wood, ore = self.session.construction.resources_for(self.session.camp)
        if self.stage == 4 and wood > 0:
            return self._enter_stage5_ore_cycle()
        if self.stage == 5 and wood > 0 and ore > 0:
            return self._enter_stage6_upgrade_building()
        return []

    def on_construction_frames(self, old_id: int | None, node: Any, build_frames: list[bytes]) -> list[bytes]:
        if (self.stage == 6 and old_id == self.building_npc_id and node is not None
                and node.npc.base_id == NPC_WORKER_BUILDING_UPGRADED):
            return self._enter_stage7_pickup_bomb(node.npc.instance_id)
        return []

    def on_switch_weapon(self, target_loadout: Any) -> list[bytes]:
        if self.stage == 8:
            return self._enter_stage9_dummies()
        if self.stage == 11 and target_loadout.weapon_item_id == ITEM_BOMB_L2:
            return self._enter_stage12_robot_boss()
        return []

    def _apply_combat_damage(
        self,
        matched: list[_CombatNpc],
        damage: int,
        skill_id: int,
        origin: tuple[float, float],
        *,
        include_swing: bool = True,
    ) -> list[bytes]:
        frames: list[bytes] = []
        if include_swing:
            frames.append(
                build_attack_result(
                    self.session.character.char_id,
                    skill_id,
                    defender_ids=(),
                    origin=origin,
                ).encode()
            )
        for npc in matched:
            npc.hp = max(0, npc.hp - damage)
            frames.append(NpcHpUpdate(npc.npc_id, npc.hp).encode())
            frames.append(encode_object_effect(2, npc.npc_id, EFFECT_HIT_OR_DEATH))
            if npc.hp == 0:
                frames.append(GuideNpcArrowHideS2C(npc.npc_id).encode())
                frames.append(GuideNpcOutlineHideS2C(npc.npc_id).encode())
                frames.append(GuideNpcUnfocusS2C(npc.npc_id).encode())
                frames.append(encode_object_effect(2, npc.npc_id, EFFECT_RESOURCE_SPAWN_B))
                frames.append(encode_remove_scene_npc(npc.npc_id, 0))
                self.npcs.pop(npc.npc_id, None)
        remaining_dummies = [n for n in self.npcs.values() if n.role == "dummy"]
        if self.stage == 9 and remaining_dummies:
            self.stage = 10
            frames.append(self._guide_msg_frame(10))
        elif self.stage in (9, 10) and not remaining_dummies:
            # 6011/6031 asks to switch *back* to Bomber. Sending 6012 in
            # the same batch would replace the instruction immediately.
            if self.session.main_loadout.weapon_item_id == ITEM_AXE_L1:
                self.stage = 11
                frames.append(self._guide_msg_frame(11))
            else:
                frames.extend(self._enter_stage12_robot_boss())
        elif self.stage == 12 and not any(n.role == "boss" for n in self.npcs.values()):
            self.stage = 13
            self.step = 4
            # EngineCore 0x100b8d7a -> 0x10b6 (0688.txt Level 710 end animation)
            frames.append(GuidePopupS2C().encode())
            frames.extend(self.session.finish(self.session.camp))
        return frames

    def strike_npc(self, attacker_session: Any, request: Any, now: int) -> list[bytes] | None:
        # Only intercept attacks on active tutorial combat NPCs (40000 dummies / 40100 Robot Boss),
        # NEVER intercepting HarvestRuntime trees/ore (20000/20002) or ConstructionRuntime buildings (11000).
        if not self.npcs:
            return None
        # Bomber 28/29 must create a real projectile in ProfessionCombat.
        # Only worker melee has a direct damage path in the tutorial.
        if request.skill_id not in (13, 14):
            if request.skill_id in (28, 29, 15):
                return None
            return [] if any(t.target_id in self.npcs for t in request.targets) else None
        try:
            from server.myhero_harvest_runtime import SKILL_LEVELS, COOLDOWN_MS
        except ModuleNotFoundError:
            from myhero_harvest_runtime import SKILL_LEVELS, COOLDOWN_MS
        pos = attacker_session.main_position_at(now)
        if request.targets:
            target = request.targets[0]
            npc = self.npcs.get(target.target_id)
            if npc is None:
                return None
            if target.actor_kind != 2 or len(request.targets) != 1:
                return []
        else:
            npc = min(self.npcs.values(), key=lambda obj: math.dist(pos, obj.position))
            if math.dist(pos, npc.position) > 4.5:
                return None
        harvest = attacker_session.harvest
        if (request.skill_id not in attacker_session.main_loadout.skill_ids
                or request.skill_level not in SKILL_LEVELS[request.skill_id]
                or attacker_session.is_controlled(now) or now < self._next_melee_ms
                or (harvest and harvest.carried_for(attacker_session.character.char_id))
                or not math.hypot(request.origin_x - pos[0], request.origin_z - pos[2]) <= 5.0
                or not math.dist(pos, npc.position) <= 4.5):
            return []
        self._next_melee_ms = now + COOLDOWN_MS
        return self._apply_combat_damage([npc], 20, request.skill_id, (pos[0], pos[2]))

    def on_little_bomb_explode(self, attacker_session: Any, bomb: Any, now: int) -> list[bytes]:
        """Damage active Map 801 tutorial dummies (40000) / Robot Boss (40100) via Bomber ``C2S 04/61``."""
        if not self.npcs:
            return []
        bx, _, bz = bomb.position
        matched = [
            npc
            for npc in list(self.npcs.values())
            if math.hypot(npc.position[0] - bx, npc.position[2] - bz) <= bomb.radius
        ]
        if not matched:
            return []
        dmg = max(20, int(attacker_session.equip_profile.scale_attack(bomb.damage)))
        return self._apply_combat_damage(matched, dmg, 31, (bx, bz), include_swing=False)

    def poll(self, now: int) -> list[bytes]:
        frames: list[bytes] = []
        if not self._started:
            self._started = True
            frames.append(GuideControlModeS2C(0).encode())
        if self.stage == 0 and self.control_mode and self.session.main_hp > 0:
            pos = self.session.main_position_at(now)
            x, y, z = self._pt(0)
            # Local tolerance around the same x/z sent in 18/01.
            if math.hypot(pos[0] - x, pos[2] - z) <= 1.5 and abs(pos[1] - y) <= 2.5:
                frames.extend(self._enter_stage1_axe())
        return frames


# ---------------------------------------------------------------------------
# ModeType 9 (Map 802, xiaoji.osm): Chicken Run (勇闯鸡阵)
# ---------------------------------------------------------------------------
class ChickenRunRuntime:
    """3-wave solo PvE gauntlet: Chicken waves (40101) + Robot Boss 萝卜特 (40100)."""

    def __init__(self, session: Any) -> None:
        self.session = session
        self._next_npc_id = 0x64000001
        self._started = False
        self.wave = 0  # 1, 2, 3 (boss)
        self.npcs: dict[int, _CombatNpc] = {}
        self.kills = 0
        self._pts = _sample_walkable_ring(
            session.ground,
            session.main_spawn,
            ((3.0, 0.0), (-3.0, 0.0), (0.0, 3.0), (0.0, -3.0), (4.5, 2.0), (-4.5, -2.0)),
        )

    def initial_frames(self) -> list[bytes]:
        return []

    def close(self) -> None:
        self.npcs.clear()

    def _spawn_wave(self, wave_num: int, now: int) -> list[bytes]:
        self.wave = wave_num
        frames: list[bytes] = []
        if wave_num == 1:
            frames.append(ChatSystemMessage("[勇闯鸡阵 第1波] 3只狂暴小鸡冲过来了，击败它们！").encode())
            specs = [(NPC_CHICKEN_MOB, 30, SKILL_CHICKEN_PECK, 6, 4.5, 2000)] * 3
        elif wave_num == 2:
            frames.append(ChatSystemMessage("[勇闯鸡阵 第2波] 5只精英小鸡来袭！").encode())
            specs = [(NPC_CHICKEN_MOB, 40, SKILL_CHICKEN_PECK, 8, 4.5, 1800)] * 5
        else:
            frames.append(ChatSystemMessage("[勇闯鸡阵 最终BOSS] 萝卜特率领护卫小鸡登场，击败BOSS即可通关！").encode())
            specs = [
                (NPC_ROBOT_BOSS, 120, SKILL_ROBOT_ATTACK, 15, 6.5, 3000),
                (NPC_CHICKEN_MOB, 35, SKILL_CHICKEN_PECK, 8, 4.5, 2000),
                (NPC_CHICKEN_MOB, 35, SKILL_CHICKEN_PECK, 8, 4.5, 2000),
            ]
        for idx, (base_id, hp, skill_id, dmg, rng, cd) in enumerate(specs):
            pt = self._pts[idx % len(self._pts)]
            nid = self._next_npc_id
            self._next_npc_id += 1
            self.npcs[nid] = _CombatNpc(
                npc_id=nid,
                base_id=base_id,
                position=pt,
                hp=hp,
                max_hp=hp,
                skill_id=skill_id,
                attack_damage=dmg,
                attack_range=rng,
                attack_interval_ms=cd,
                next_attack_ms=now + cd,
                role="boss" if base_id == NPC_ROBOT_BOSS else "chicken",
            )
            frames.append(encode_add_scene_npc(nid, base_id, 2, pt[0], pt[2]))
            frames.append(NpcHpUpdate(nid, hp).encode())
            frames.append(encode_object_effect(2, nid, EFFECT_RESOURCE_SPAWN_A))
        return frames

    def strike_npc(self, attacker_session: Any, request: Any, now: int) -> list[bytes] | None:
        if not self.npcs:
            return None
        pos = attacker_session.main_position_at(now)
        target_ids = {t.target_id for t in getattr(request, "targets", ())}
        matched = [npc for nid, npc in self.npcs.items() if nid in target_ids]
        if not matched:
            for npc in self.npcs.values():
                if math.hypot(pos[0] - npc.position[0], pos[2] - npc.position[2]) <= 4.8:
                    matched.append(npc)
                    break
        if not matched:
            return None
        skill_id = int(getattr(request, "skill_id", 3))
        damage = 25 if skill_id == 4 else 18
        frames = [
            build_attack_result(
                attacker_session.character.char_id,
                skill_id,
                defender_ids=(),
                origin=(pos[0], pos[2]),
            ).encode()
        ]
        for npc in matched:
            npc.hp = max(0, npc.hp - damage)
            frames.append(NpcHpUpdate(npc.npc_id, npc.hp).encode())
            frames.append(encode_object_effect(2, npc.npc_id, EFFECT_HIT_OR_DEATH))
            if npc.hp == 0:
                self.kills += 1
                frames.append(encode_object_effect(2, npc.npc_id, EFFECT_RESOURCE_SPAWN_B))
                frames.append(encode_remove_scene_npc(npc.npc_id, 0))
                self.npcs.pop(npc.npc_id, None)
                frames.append(
                    encode_battle_player_stats(
                        attacker_session.character.char_id,
                        kills=self.kills,
                        deaths=0,
                        assists=0,
                        harvest_or_heal=0,
                        score=self.kills * 50,
                        rank_or_streak=self.wave,
                    )
                )
        if not self.npcs:
            if self.wave < 3:
                frames.extend(self._spawn_wave(self.wave + 1, now))
            else:
                frames.append(ChatSystemMessage("[勇闯鸡阵 通关] 恭喜击败萝卜特与全部鸡群，勇闯鸡阵胜利！").encode())
                frames.extend(self.session.finish(self.session.camp))
        return frames

    def on_little_bomb_explode(self, attacker_session: Any, bomb: Any, now: int) -> list[bytes]:
        """Damage active ChickenRun mobs (40101) / Robot Boss (40100) via Bomber ``C2S 04/61``."""
        if not self.npcs:
            return []
        bx, _, bz = bomb.position
        matched = [
            npc
            for npc in list(self.npcs.values())
            if math.hypot(npc.position[0] - bx, npc.position[2] - bz) <= bomb.radius
        ]
        if not matched:
            return []
        dmg = max(20, int(attacker_session.equip_profile.scale_attack(bomb.damage)))
        frames: list[bytes] = []
        for npc in matched:
            npc.hp = max(0, npc.hp - dmg)
            frames.append(NpcHpUpdate(npc.npc_id, npc.hp).encode())
            frames.append(encode_object_effect(2, npc.npc_id, EFFECT_HIT_OR_DEATH))
            if npc.hp == 0:
                self.kills += 1
                frames.append(encode_object_effect(2, npc.npc_id, EFFECT_RESOURCE_SPAWN_B))
                frames.append(encode_remove_scene_npc(npc.npc_id, 0))
                self.npcs.pop(npc.npc_id, None)
                frames.append(
                    encode_battle_player_stats(
                        attacker_session.character.char_id,
                        kills=self.kills,
                        deaths=0,
                        assists=0,
                        harvest_or_heal=0,
                        score=self.kills * 50,
                        rank_or_streak=self.wave,
                    )
                )
        if not self.npcs:
            if self.wave < 3:
                frames.extend(self._spawn_wave(self.wave + 1, now))
            else:
                frames.append(ChatSystemMessage("[勇闯鸡阵 通关] 恭喜击败萝卜特与全部鸡群，勇闯鸡阵胜利！").encode())
                frames.extend(self.session.finish(self.session.camp))
        return frames

    def poll(self, now: int) -> list[bytes]:
        frames: list[bytes] = []
        if not self._started:
            self._started = True
            frames.extend(self._spawn_wave(1, now))
            return frames
        if self.session.main_hp <= 0 or not self.npcs:
            return frames
        pos = self.session.main_position_at(now)
        for npc in tuple(self.npcs.values()):
            if self.session.main_hp <= 0:
                break
            if now < npc.next_attack_ms:
                continue
            if math.hypot(pos[0] - npc.position[0], pos[2] - npc.position[2]) <= npc.attack_range:
                npc.next_attack_ms = now + npc.attack_interval_ms
                self.session.main_hp = max(0, self.session.main_hp - npc.attack_damage)
                hit = self.session._hit_frames(
                    npc.npc_id,
                    self.session.character.char_id,
                    hp=self.session.main_hp,
                    skill_id=npc.skill_id,
                    origin=(npc.position[0], npc.position[2]),
                    now=now,
                    defender_session=self.session,
                )
                frames.extend(hit)
        return frames
