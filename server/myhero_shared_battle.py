"""Shared multi-human battle world state and peer frame classification.

When multiple human players enter the same battle room (``--multiplayer-rooms``),
one ``SharedBattleWorld`` owns the room's authoritative trees/ores (``HarvestRuntime``),
buildings/watchtowers/gates/bridges (``ConstructionRuntime``), ground & factory weapons,
princesses (``PrincessRuntime``), team lives, and match settlement state.

Every human player keeps their own ``LocalBattleSession`` for personal HP, loadout,
movement, respawn, and terrain speed while pointing at the shared world runtimes.
Zero database or socket I/O is performed here.
"""
from __future__ import annotations

import struct
from typing import Iterable

try:
    from server.myhero_scene_npc_codec import NpcHpUpdate, encode_add_scene_npc
    from server.myhero_battle_mechanisms_runtime import BATTLE_BOX_NPC_IDS, COIN_NPC_ID, EXP_NPC_ID
    from server.myhero_world_resource_codec import build_ground_resource_spawn
except ModuleNotFoundError:
    from myhero_scene_npc_codec import NpcHpUpdate, encode_add_scene_npc
    from myhero_battle_mechanisms_runtime import BATTLE_BOX_NPC_IDS, COIN_NPC_ID, EXP_NPC_ID
    from myhero_world_resource_codec import build_ground_resource_spawn


# Verified S2C 2-byte opcodes representing shared world or visible actor state
# that should be broadcast to ALL peers in the same active battle room.
# Explicitly EXCLUDED (local-only):
#   - 08/03 (AddSkill), 08/04 (RemoveSkill): modifies receiving client's own skill bar
#   - 04/2e (CarryGateAck): releases MainPlayer's own E-key latch
#   - 0e/0b, 0e/0c, 0e/0d (Team wood/stone): camp-private (in SAME_CAMP_BROADCAST_PREFIXES)
WORLD_BROADCAST_PREFIXES: frozenset[bytes] = frozenset({
    b"\x04\x05",  # AddSceneNpc (stump, ore stage, upgraded building, toggled gate/bridge, princess)
    b"\x04\x06",  # RemoveSceneNpc (chopped tree, old ore/building, picked-up princess)
    b"\x04\x0c",  # LockTarget
    b"\x04\x0f",  # ClearLockTarget
    b"\x04\x12",  # CarryThrow (wood/ore/princess throw)
    b"\x04\x15",  # Die
    b"\x04\x18",  # AddNonCharacter (ground wood/ore, refreshed weapon, factory weapon)
    b"\x04\x19",  # RemoveNonCharacter (picked-up wood/ore/weapon, deposited ground material)
    b"\x04\x1c",  # Relive position sync
    b"\x04\x1f",  # CarryAttach (actor carries wood/ore or princess)
    b"\x04\x20",  # CarryClear (actor drops/deposits carry)
    b"\x04\x21",  # Relive / FreshUserPos teleport
    b"\x04\x22",  # SetNpcPos (0x1004962c)
    b"\x04\x23",  # SetNonCharPos (0x100495cb, portal-teleported wood/ore)
    b"\x04\x24",  # Visual weapon equip change
    b"\x04\x28",  # Springboard jump with height
    b"\x04\x29",  # Secret passage transition
    b"\x04\x2a",  # Object EffectLoctor trigger
    b"\x04\x2f",  # BuildingProgress
    b"\x04\x30",  # NpcStageAction
    b"\x04\x31",  # AttachBuildingWeapon
    b"\x04\x32",  # WatchtowerCapture
    b"\x04\x33",  # BuildingResourceRequirement
    b"\x04\x34",  # BuildingResourceRequirement (alt)
    b"\x04\x35",  # BattleModeTimerInit (Zombie / mode timer sync)
    b"\x04\x39",  # NpcBuildProgress
    b"\x04\x3a",  # NpcStageIncrement
    b"\x04\x3f",  # CarryPutDown
    b"\x04\x40",  # BuildingHpRepairMode
    b"\x04\x4b",  # FirstBlood banner
    b"\x04\x4c",  # KillStreak banner
    b"\x04\x4d",  # PlayerKill kill-feed banner
    b"\x04\x55",  # ZombieRoleBanner
    b"\x04\x56",  # ZombieResultUI
    b"\x04\x57",  # ZombieRoundSync
    b"\x04\x5b",  # TeamPkResult (team lives HUD)
    b"\x04\x5d",  # NpcMotionSync (princess physics)
    b"\x04\x5e",  # ResourceMotionSync (rolling wood/ore)
    b"\x04\x62",  # TelescopicBridgeOpen (0x100b6fa4 -> TelescopicBridge+0x534(0))
    b"\x04\x63",  # TelescopicBridgeClose (0x100b6ff2 -> TelescopicBridge+0x534(1))
    b"\x04\x65",  # MechanismTriggerAck
    b"\x04\x66",  # CoinPickupEffect
    b"\x04\x67",  # GoldRushRefresh (0x100b6f43)
    b"\x04\x6d",  # SkillRecoil / Knockback Drift movement
    b"\x04\x6f",  # ZombieReadyCountdown
    b"\x04\x73",  # CakeBuildStarted
    b"\x04\x75",  # CakeBuildStopped
    b"\x04\x76",  # CakeBuildProgress
    b"\x04\x77",  # CakeFullStateSync
    b"\x05\x01",  # ChatSystemMessage (watchtower/gate/bridge/passage announcements)
    b"\x07\x02",  # CharacterHpSync
    b"\x07\x08",  # SceneObjectFloatUpdate (water wading / ice slow speed sync)
    b"\x07\x0c",  # ProfessionChange
    b"\x08\x02",  # AttackResult (swing/hit visual)
    b"\x08\x09",  # DelBuff / Relive status clear
    b"\x08\x12",  # AddBuff (dead/rest/control/beam/water)
    b"\x08\x17",  # StartXuliSkill (charge VFX)
    b"\x08\x19",  # StartMissile (fireball/arrow/grenade projectile)
    b"\x08\x22",  # SkillEffectResult (impact/heal VFX)
    b"\x08\x25",  # CancelAttack
    b"\x09\x00",  # NpcHpUpdate (tree/ore/building HP)
    b"\x09\x01",  # NpcU16Attr
    b"\x09\x02",  # NpcFloatAttr
    b"\x09\x04",  # NpcCamp
    b"\x0e\x09",  # PrincessState
    b"\x0e\x0a",  # PlayerBattleScore (watchtower/kill score sync)
    b"\x0e\x30",  # BattleSettlement
    b"\x0e\x3a",  # BattlePlayerLeave
    b"\x0e\x3b",  # BattlePlayerStatsUpdate
    b"\x0e\x40",  # FightLoadingOkCount
    b"\x0e\x56",  # PrincessInitState HUD
    b"\x0e\x59",  # PlayerAction 0
    b"\x0e\x5b",  # PlayerAction 1
    b"\x0e\x5d",  # PlayerAction 2
    b"\x0e\x5f",  # PlayerAction stop 0
    b"\x0e\x61",  # PlayerAction stop 1
    b"\x0e\x63",  # PlayerAction stop 2
})

# Camp-private resource sync frames: must ONLY go to peers on the same camp.
SAME_CAMP_BROADCAST_PREFIXES: frozenset[bytes] = frozenset({
    b"\x0e\x0b",  # TeamBattleResourceInit
    b"\x0e\x0c",  # TeamWoodSync
    b"\x0e\x0d",  # TeamStoneSync
})


def split_broadcast_frames(frames: Iterable[bytes]) -> tuple[list[bytes], list[bytes]]:
    """Classify emitted S2C battle frames into ``(all_peer_frames, same_camp_frames)``."""
    all_peers: list[bytes] = []
    same_camp: list[bytes] = []
    for frame in frames:
        if len(frame) < 2:
            continue
        prefix = frame[:2]
        if prefix in SAME_CAMP_BROADCAST_PREFIXES:
            same_camp.append(frame)
        elif prefix in WORLD_BROADCAST_PREFIXES:
            all_peers.append(frame)
    return all_peers, same_camp


class SharedBattleWorld:
    """Room-scoped authoritative battle world shared by all human players in a room."""

    def __init__(self, room_id: int, owner_session) -> None:
        self.room_id = int(room_id)
        self.map_id = owner_session.map_id
        self.ground = owner_session.ground
        self.world_layout = owner_session.world_layout
        self.harvest = owner_session.harvest
        self.construction = owner_session.construction
        self.ground_weapons = owner_session.ground_weapons
        self._weapon_refresh_at = owner_session._weapon_refresh_at
        self._weapon_spawn_frames = owner_session._weapon_spawn_frames
        self.factories = owner_session.factories
        self.special = owner_session.special
        self.mechanisms = getattr(owner_session, "mechanisms", None)
        self.team_lives = owner_session.team_lives
        self.end_time_sec = owner_session.end_time_sec
        self.started_ms = owner_session.started_ms
        self.finished = False
        self.win_camp: int | None = None
        self.first_blood_done: bool = False
        self.kill_streaks: dict[int, int] = {}
        self.last_killed_by: dict[int, int] = {}
        self.loaded_char_ids: set[int] = set()
        self.player_stats: dict[int, dict[str, int]] = {}
        self.coop_carries: dict[int, set[int]] = {}
        self.zombie_round_wins: dict[str, int] = {"human": 0, "zombie": 0}
        self.sessions: dict[int, object] = {}
        self.register_session(owner_session)

    def ensure_player_stats(self, char_id: int) -> dict[str, int]:
        cid = int(char_id)
        entry = self.player_stats.get(cid)
        if entry is None:
            entry = {
                "kills": 0,
                "deaths": 0,
                "assists": 0,
                "harvest": 0,
                "build": 0,
                "score": 0,
            }
            self.player_stats[cid] = entry
        return entry

    def register_session(self, session) -> None:
        cid = int(session.character.char_id)
        self.sessions[cid] = session
        session.shared_world = self
        if self.special is not None and hasattr(self.special, "register_session"):
            self.special.register_session(session)

    def is_owner(self, char_id: int) -> bool:
        """Return True if ``char_id`` is the current world ticker for this room."""
        first = next(iter(self.sessions), None)
        return first == int(char_id)

    def build_live_world_frames(self, session) -> list[bytes]:
        """Build live world object & ground spawn frames reflecting current shared mutations."""
        frames: list[bytes] = []
        emitted_npc_ids: set[int] = set()
        harvest_orig_ids: set[int] = set()
        construction_ids: set[int] = set()

        if self.harvest is not None:
            for node in self.harvest.nodes.values():
                if node.original_npc is not None:
                    harvest_orig_ids.add(node.original_npc.instance_id)
                emitted_npc_ids.add(node.npc.instance_id)
                if node.hp > 0:
                    frames.append(node.npc.spawn_frame())
                    frames.append(NpcHpUpdate(node.npc.instance_id, node.hp).encode())
                else:
                    try:
                        from server.myhero_harvest_runtime import STUMPS
                    except ModuleNotFoundError:
                        from myhero_harvest_runtime import STUMPS
                    from dataclasses import replace
                    stump = STUMPS.get(node.npc.base_id)
                    if stump is not None:
                        frames.append(replace(node.npc, base_id=stump).spawn_frame())
                    else:
                        frames.append(node.npc.spawn_frame())
            for res in self.harvest.ground.values():
                frames.append(
                    build_ground_resource_spawn(
                        res.obj_id, res.item_id, res.position[0], res.position[2]
                    )
                )

        if self.construction is not None:
            for node in self.construction.nodes.values():
                construction_ids.add(node.npc.instance_id)
                if node.npc.instance_id in emitted_npc_ids:
                    continue
                emitted_npc_ids.add(node.npc.instance_id)
                frames.append(node.npc.spawn_frame())
                if node.npc.initial_hp is not None:
                    frames.append(NpcHpUpdate(node.npc.instance_id, node.npc.initial_hp).encode())
                if node.npc.base_id in (12000, 12001, 12002):
                    if node.capture_state in (1, 2):
                        eff_camp = node.capturing_camp or node.npc.camp
                        frames.append(
                            struct.pack(
                                "<BBIBBff",
                                0x04,
                                0x32,
                                node.npc.instance_id,
                                eff_camp,
                                node.capture_state,
                                float(node.capture_progress),
                                float(node.capture_rate),
                            )
                        )
                    elif node.npc.camp in (1, 2):
                        frames.append(
                            struct.pack(
                                "<BBIBBff", 0x04, 0x32, node.npc.instance_id, node.npc.camp, 3, 1.0, 0.0
                            )
                        )

        # The editor layout stays immutable after a pickup. Supply only the
        # remaining instances, including drops created while a peer was loading.
        loot = dict(self.mechanisms.coin_npcs) if self.mechanisms is not None else {}
        boxes = dict(self.mechanisms.battle_boxes) if self.mechanisms is not None else {}
        if self.world_layout is not None:
            for obj in self.world_layout.objects:
                if (
                    obj.instance_id in emitted_npc_ids
                    or obj.instance_id in harvest_orig_ids
                    or obj.instance_id in construction_ids
                ):
                    continue
                if self.mechanisms is not None:
                    if obj.base_id in BATTLE_BOX_NPC_IDS and obj.instance_id not in boxes:
                        continue
                    if obj.base_id in (COIN_NPC_ID, EXP_NPC_ID) and obj.instance_id not in loot:
                        continue
                emitted_npc_ids.add(obj.instance_id)
                frames.append(obj.spawn_frame())
                if obj.initial_hp is not None:
                    frames.append(NpcHpUpdate(obj.instance_id, obj.initial_hp).encode())

        for iid, (base_id, pos, _) in loot.items():
            if iid not in emitted_npc_ids:
                frames.append(encode_add_scene_npc(iid, base_id, 0, pos[0], pos[2], require_known_base=True))
                emitted_npc_ids.add(iid)

        if session.mode_type == 7 and self.special is not None:
            for iid, coin in tuple(self.special.coins.items()):
                if iid not in emitted_npc_ids:
                    x, _, z = coin.position
                    frames.append(encode_add_scene_npc(iid, COIN_NPC_ID, 0, x, z, require_known_base=True))

        # Ground weapons (non-factory) + current factory weapons
        factory_obj_ids = (
            {stock.obj_id for stock in self.factories.stock.values()}
            if self.factories is not None
            else set()
        )
        for obj_id, (_item_id, _pos, spawn_frame) in self.ground_weapons.items():
            if obj_id not in factory_obj_ids:
                frames.append(spawn_frame)
        if self.factories is not None and hasattr(self.factories, "existing_spawn_frames"):
            frames.extend(self.factories.existing_spawn_frames())
        return frames

    def build_live_carry_frames(self, exclude_char_id: int | None = None) -> list[bytes]:
        """Emit S2C 04/1f CarryAttach frames for peers already carrying wood/ore or princesses."""
        frames: list[bytes] = []
        try:
            from server.myhero_world_resource_codec import CarryAttachCommand, encode_carry_attach
        except ModuleNotFoundError:
            from myhero_world_resource_codec import CarryAttachCommand, encode_carry_attach
        if self.harvest is not None and hasattr(self.harvest, "_carried_by"):
            for cid, res in tuple(self.harvest._carried_by.items()):
                if cid == 0 or cid == exclude_char_id:
                    continue
                frames.append(encode_carry_attach(cid, res.obj_id, res.item_id))
        if self.special is not None and hasattr(self.special, "princesses") and hasattr(self.special, "_carried_by"):
            for cid, pcamp in tuple(self.special._carried_by.items()):
                if cid == 0 or cid == exclude_char_id:
                    continue
                p = self.special.princesses.get(pcamp)
                if p is not None:
                    frames.append(
                        CarryAttachCommand(cid, p.npc.instance_id, 2, p.npc.base_id, p.camp).encode()
                    )
        return frames

    def close_session(self, session) -> list[bytes]:
        """Release one player's carried items and unregister; close shared runtimes on last leave."""
        cid = int(session.character.char_id)
        drop_frames: list[bytes] = []
        if not self.finished:
            if (
                self.special is not None
                and hasattr(self.special, "princesses")
                and hasattr(self.special, "carried_for")
                and self.special.carried_for(cid) is not None
            ):
                drop_frames.extend(self.special.drop(forced=True, actor_session=session))
            if self.harvest is not None and self.harvest.carried_for(cid) is not None:
                drop_frames.extend(
                    self.harvest.put_down(cid, session.main_position_at(session.now_ms()))
                )
        self.sessions.pop(cid, None)
        if self.special is not None and hasattr(self.special, "unregister_session"):
            self.special.unregister_session(cid)
        if not self.sessions:
            if self.special is not None:
                self.special.close()
            self.ground_weapons.clear()
            self._weapon_refresh_at.clear()
            if self.harvest is not None:
                self.harvest.close()
            if self.construction is not None:
                self.construction.close()
            if self.factories is not None:
                self.factories.close()
        return drop_frames

    def mark_finished(self, win_camp: int) -> None:
        self.finished = True
        self.win_camp = win_camp
        for sess in tuple(self.sessions.values()):
            sess.finished = True
            sess.win_camp = win_camp
            sess.active = False
            sess.bot.alive = False
