"""Transient original-client battle initialization and one computer opponent.

All graphics remain original-client assets. Test spawn locations and AI policy
are local compatibility settings. This module never reads or writes accounts.
"""
from __future__ import annotations

import math
import time
import uuid
from dataclasses import replace

try:
    from server import myhero_battle_codec as bc
    from server.myhero_bot_ai import ServerBot, BotPolicy
    from server.myhero_bot_movement import encode_bot_walk
    from server.myhero_movement_codec import decode_movement_response
    from server.myhero_postauth_codec import ScenePlayerPosCommand, SceneSyncFinishCommand
    from server.myhero_prepare_room_codec import PreparePlayer
    from server.myhero_scene_transition_codec import encode_into_scene
    from server.myhero_loadout_codec import VILLAGER_L1_PRESET, WARRIOR_L1_PRESET, build_actor_loadout_frames
    from server.myhero_combat_codec import (
        ACTOR_KIND_CHARACTER, CombatCodecError, build_attack_result,
        build_melee_hit_sequence,
    )
    from server.myhero_respawn_codec import build_dead_status_add, build_respawn_sequence
    from server.myhero_world_pickup_codec import (
        WorldPickupCodecError, OBJECT_KIND_NON_CHARACTER,
        build_weapon_pickup_transition_plan, make_visible_ground_weapon_spawn,
    )
except ModuleNotFoundError:
    import myhero_battle_codec as bc
    from myhero_bot_ai import ServerBot, BotPolicy
    from myhero_bot_movement import encode_bot_walk
    from myhero_movement_codec import decode_movement_response
    from myhero_postauth_codec import ScenePlayerPosCommand, SceneSyncFinishCommand
    from myhero_prepare_room_codec import PreparePlayer
    from myhero_scene_transition_codec import encode_into_scene
    from myhero_loadout_codec import VILLAGER_L1_PRESET, WARRIOR_L1_PRESET, build_actor_loadout_frames
    from myhero_combat_codec import (
        ACTOR_KIND_CHARACTER, CombatCodecError, build_attack_result,
        build_melee_hit_sequence,
    )
    from myhero_respawn_codec import build_dead_status_add, build_respawn_sequence
    from myhero_world_pickup_codec import (
        WorldPickupCodecError, OBJECT_KIND_NON_CHARACTER,
        build_weapon_pickup_transition_plan, make_visible_ground_weapon_spawn,
    )


# Range/CD are from SkillBase.tbl32 (3,1) and (4,1), independently verified in
# gemini_loadout_protocol_20261130.json. Damage and the initial bot grace period
# are explicit local test policy: the official server damage formula is unknown.
WARRIOR_MELEE = {3: (4., 377, 10), 4: (4., 800, 20)}
BOT_ATTACK_GRACE_MS = 3000
RESPAWN_SECONDS = 5
# Local testing policy, not recovered original building production or placement.
PICKUP_DISTANCE = 4.5
FACTORY_PICKUP_DISTANCE = 7.5
GROUND_WEAPON_REFRESH_MS = 15000
# Native weapon pickup animation duration (config.ini carryuptime 500ms + standuptime 500ms = 1.0s).
WEAPON_PICKUP_ANIM_MS = 1000
# Move speed multiplier when carrying heavy ore/mineral (WORLD_RESOURCES subtype == 2).
ORE_CARRY_SPEED_MULTIPLIER = 0.72


class LocalBattleSession:
    def __init__(self, character, *, map_id, ground, move_speed, bot_id=0x70000001, world_layout=None,
                 environment=None, world_pickups=False, harvest=False, gameplay=False,
                 camp=1,duration_seconds=1200,team_life=150,special_assets=None,zombie_rounds=5,
                 enable_bot=True, shared_world=None, equipped_item_ids=(),
                 passive_modifiers=None, active_item_cards=()):
        extra_profile = special_assets.map_profile(map_id) if special_assets is not None else None
        if map_id not in (1, 501) and extra_profile is None:
            raise ValueError('only the reviewed battle maps are enabled')
        map_entry=bc.require_battle_map(map_id)
        self.mode_type=map_entry.mode_type
        self.enable_bot=bool(enable_bot) and self.mode_type not in (4, 5, 9)
        self.shared_world=shared_world
        self.special=None;self.cake=None;self.special_assets=special_assets
        if environment is not None and environment.scene!=map_entry.file_name:
            raise ValueError('environment scene does not match the battle map')
        if bot_id == character.char_id:
            bot_id += 1
        self.character, self.map_id, self.ground = character, map_id, ground
        if camp not in (1,2) or duration_seconds not in (240,300,600,1200) or team_life not in (50,100,150):
            raise ValueError('unsupported local battle camp/time/life configuration')
        self.camp=camp
        self.gameplay=gameplay
        self.finished=False
        self.match_id=uuid.uuid4().hex
        self.win_camp=None
        self.activity_count=0
        self.reward_granted=False
        self.reward_chest=None
        self.chest_claimed=False
        self.reward_box_limit=0
        self.reward_boxes_opened=0
        self.reward_deadline_sec=None
        self.team_lives=shared_world.team_lives if shared_world is not None else {1:team_life,2:team_life}
        self.world_layout = shared_world.world_layout if shared_world is not None else world_layout
        self._world_frames = (world_layout.spawn_frames(map_id=map_id,
            actor_ids=(character.char_id,bot_id)) if (world_layout is not None and shared_world is None) else [])
        self.bot_id = bot_id
        self.base_move_speed = move_speed
        self.move_speed = move_speed
        self.incoming_buffs = {}
        self._ice_slowed = False
        self._pending_terrain_frames = []
        self.zombie_infected = False
        self.main_position = (-40., bc.MIWUSENLIN_GROUND_Y_AT_TEST_POINTS + ground.offset, 0.)
        if extra_profile is not None:
            if shared_world is not None:
                same_camp_idx = sum(1 for s in shared_world.sessions.values() if s.camp == camp)
                z_offsets = (0.0, 2.0, -2.0, 4.0, -4.0)
                base_pt = tuple(extra_profile['main_spawn'] if camp == 1 else extra_profile['bot_spawn'])
                sz = base_pt[2] + z_offsets[same_camp_idx % len(z_offsets)]
                sy = ground.height_at(base_pt[0], sz, base_pt[1], vertical_window=12.0)
                self.main_position = (base_pt[0], sy, sz) if sy is not None else base_pt
            else:
                self.main_position = tuple(extra_profile['main_spawn'])
        elif shared_world is not None and map_id in (1, 501):
            # Mirror symmetric team spawns on miwusenlin.osm: Blue (-40, y, z) vs Red (+40, y, z).
            same_camp_idx = sum(1 for s in shared_world.sessions.values() if s.camp == camp)
            z_offsets = (0.0, 2.0, -2.0, 4.0, -4.0)
            sx = -40.0 if camp == 1 else 40.0
            sz = z_offsets[same_camp_idx % len(z_offsets)]
            sy = ground.height_at(sx, sz, bc.MIWUSENLIN_GROUND_Y_AT_TEST_POINTS + ground.offset, vertical_window=12.0)
            if sy is not None:
                self.main_position = (sx, sy, sz)
        bot_position=tuple(extra_profile['bot_spawn']) if extra_profile is not None else (-34.,self.main_position[1],0.)
        bot_y = ground.height_at(bot_position[0],bot_position[2],bot_position[1])
        if bot_y is None:
            raise ValueError('no supported ground at local opponent spawn')
        self.bot = ServerBot(bot_id, (bot_position[0], bot_y, bot_position[2]),
                             BotPolicy(move_speed*.8, 2.3, 1000, max_vertical_reach=2.5))
        self._terrain = ({actor_id:environment.actor(map_id,actor_id,speed,clearance=ground.offset)
            for actor_id,speed in ((character.char_id,move_speed),(bot_id,self.bot.policy.move_speed))}
            if environment is not None else {})
        self.main_spawn = self.main_position
        self.bot_spawn = self.bot.position
        self._initial_loadout = VILLAGER_L1_PRESET if (gameplay and self.mode_type != 6) else WARRIOR_L1_PRESET
        self.main_loadout = self._initial_loadout
        self.previous_loadout=None
        if shared_world is not None:
            self.ground_weapons = shared_world.ground_weapons
            self._weapon_refresh_at = shared_world._weapon_refresh_at
            self._weapon_spawn_frames = shared_world._weapon_spawn_frames
            self.harvest = shared_world.harvest
            self.construction = shared_world.construction
        else:
            self.ground_weapons = {}
            self._weapon_refresh_at = {}
            self._weapon_spawn_frames = []
            if world_pickups and map_id != 801:
                # Two reviewed weapon types near the test spawn. These are local
                # pickup test points, not a claim about original map/building data.
                used_ids = {character.char_id, bot_id}
                if world_layout is not None:
                    used_ids.update(obj.instance_id for obj in world_layout.objects)
                is_miwusenlin_std = map_id in (1, 401, 501)
                weapon_points = (
                    ((10, -43., 0.), (11, -37., 0.))
                    if is_miwusenlin_std
                    else ((10, self.main_position[0] - 2.0, self.main_position[2]),
                          (11, self.main_position[0] + 2.0, self.main_position[2]))
                )
                for item_id, x, z in weapon_points:
                    obj_id = 0x50000000 + item_id
                    if obj_id in used_ids:
                        raise ValueError('ground weapon object ID conflicts with another actor')
                    y = ground.height_at(x, z, self.main_position[1])
                    if y is None or ground.walk_step(self.main_position, x, z) is None:
                        if is_miwusenlin_std:
                            raise ValueError('no reachable ground at local weapon test point')
                        continue
                    frame = make_visible_ground_weapon_spawn(obj_id, item_id, x, z, camp_type=0)
                    self.ground_weapons[obj_id] = (item_id, (x, y, z), frame)
                    self._weapon_spawn_frames.append(frame)
            self.harvest = None
            if harvest:
                if world_layout is None:
                    raise ValueError('harvest requires an explicit world layout')
                try:
                    from server.myhero_harvest_runtime import HarvestRuntime
                except ModuleNotFoundError:
                    from myhero_harvest_runtime import HarvestRuntime
                self.harvest = HarvestRuntime(world_layout,
                    {character.char_id, bot_id, *self.ground_weapons})
            self.construction=None
            if gameplay:
                if world_layout is None or self.harvest is None:
                    raise ValueError('gameplay requires harvest and an explicit world layout')
                try:
                    from server.myhero_construction_runtime import ConstructionRuntime
                except ModuleNotFoundError:
                    from myhero_construction_runtime import ConstructionRuntime
                self.construction=ConstructionRuntime(world_layout,camp,
                    {character.char_id,bot_id,*self.ground_weapons})
        self._respawn_at = {}
        self.main_hp = self.bot_hp = 100
        self.main_motion = None
        self.main_yaw = math.pi if camp == 2 else 0.0
        self.loaded = False
        self.active = False
        self.closed = False
        self.loadout_initialized = False
        self._last_main_attack = {}
        self._main_global_ready = 0
        self._bot_attack_ready = 0
        self._clock_epoch = int(time.time()*1000)
        self.started_ms=shared_world.started_ms if shared_world is not None else self._clock_epoch
        self._clock_mono = time.monotonic()
        self.end_time_sec = shared_world.end_time_sec if shared_world is not None else (self._clock_epoch//1000 + duration_seconds)
        self._last_main_action_ms = self._clock_epoch
        self._resting = False
        self._next_rest_heal_ms = 0
        self._pending_rest_clear = []
        self._coop_carry_obj_id = None
        self._highlighted_npcs = set()
        self._local_stats = {"kills": 0, "deaths": 0, "assists": 0, "harvest": 0, "build": 0, "score": 0}
        self._last_close_frames: list[bytes] = []
        self._weapon_pick_clear_at = 0
        self._pending_weapon_equip = None
        self._knight_sprint_until_ms = 0
        self._knight_sprint_mult = 1.0
        self._knight_sprint_buff_id = 0
        self._first_blood_done = False
        self._kill_streaks: dict[int, int] = {}
        self._last_killed_by: dict[int, int] = {}
        self.paired_tier1_loadout = None
        self.paired_tier2_loadout = None
        self.factories=None
        self.profession_combat=None
        if gameplay:
            if shared_world is not None:
                self.factories = shared_world.factories
            else:
                try:
                    from server.myhero_factory_runtime import FactoryRuntime
                except ModuleNotFoundError:
                    from myhero_factory_runtime import FactoryRuntime
                self.factories=FactoryRuntime(self)
            try:
                from server.myhero_profession_combat import ProfessionCombat
            except ModuleNotFoundError:
                from myhero_profession_combat import ProfessionCombat
            self.profession_combat=ProfessionCombat(self)
        if shared_world is not None:
            self.special = shared_world.special
            if self.map_id == 401 and self.special is not None:
                self.bot.alive = False
            shared_world.register_session(self)
        elif special_assets is not None and self.mode_type == 1:
            try:
                from server.myhero_princess_runtime import PrincessRuntime
            except ModuleNotFoundError:
                from myhero_princess_runtime import PrincessRuntime
            self.special=PrincessRuntime(self)
        elif special_assets is not None and map_id==401:
            try:
                from server.myhero_zombie_runtime import ZombieRuntime
            except ModuleNotFoundError:
                from myhero_zombie_runtime import ZombieRuntime
            self.special=ZombieRuntime(self,special_assets.zombie_weapon,zombie_rounds)
            self.bot.alive=False
        elif special_assets is not None and self.mode_type in (5, 7, 9):
            try:
                from server.myhero_extra_modes_runtime import (
                    ChickenRunRuntime,
                    CoinGrabRuntime,
                    TutorialBattleRuntime,
                )
            except ModuleNotFoundError:
                from myhero_extra_modes_runtime import (
                    ChickenRunRuntime,
                    CoinGrabRuntime,
                    TutorialBattleRuntime,
                )
            if self.mode_type == 7:
                self.special = CoinGrabRuntime(self)
            elif self.mode_type == 5:
                self.special = TutorialBattleRuntime(self)
            elif self.mode_type == 9:
                self.special = ChickenRunRuntime(self)
        try:
            from server.myhero_battle_mechanisms_runtime import BattleMechanismsRuntime
        except ModuleNotFoundError:
            from myhero_battle_mechanisms_runtime import BattleMechanismsRuntime
        if shared_world is not None:
            if not hasattr(shared_world, 'mechanisms') or shared_world.mechanisms is None:
                shared_world.mechanisms = BattleMechanismsRuntime(map_id, ground=ground, world_layout=world_layout)
            self.mechanisms = shared_world.mechanisms
        else:
            self.mechanisms = BattleMechanismsRuntime(map_id, ground=ground, world_layout=world_layout)
        if self.mode_type==4 or not self.enable_bot:
            self.bot.alive=False
            self.bot_hp=0
        # Wave 18: level-tiered EquipBase combat stats + 12 Suite/Equip passives (3000..3110)
        try:
            from server.myhero_wave18_systems import EquipCombatProfile, get_default_equip_engine
        except ModuleNotFoundError:
            from myhero_wave18_systems import EquipCombatProfile, get_default_equip_engine
        self.equip_profile = EquipCombatProfile()
        self.passive_modifiers = {str(k): float(v) for k, v in (passive_modifiers or {}).items()}
        self.active_item_cards = frozenset(int(c) for c in (active_item_cards or ()))
        self._noble_privilege = 7 in self.active_item_cards
        self._killer_hint_active = 10 in self.active_item_cards
        self._passive_hp_bonus = max(0, int(round(self.passive_modifiers.get("max_hp_flat", 0.0))))
        self._passive_shield_max = max(0, int(round(self.passive_modifiers.get("shield_hp", 0.0))))
        self.main_max_hp = self.profession_base_hp() + self._passive_hp_bonus
        self.main_hp = self.main_max_hp
        self.last_killer_id = 0
        self._gold_rush_exp = 0
        self._gold_rush_money = 0
        self._gold_rush_score = 0
        self._idle_tree_active = False
        self._item_service_ref = None
        self._suite_speed_until_ms = 0
        self._suite_speed_buff_id = 0
        self._suite_invuln_until_ms = 0
        self._suite_invuln_buff_id = 0
        self._suite_flame_until_ms = 0
        self._suite_shield_hp = self._passive_shield_max
        self._suite_shield_buff_id = 1002 if self._passive_shield_max > 0 else 0
        self._water_immune_fx_active = False
        self._minimap_hidden_fx_active = False
        if equipped_item_ids:
            self.apply_equipment_profile(equipped_item_ids)
        else:
            self.move_speed = self.effective_move_speed(0)

    def _profession_stat_tuple(self) -> tuple[int, float, float, float]:
        if not self.gameplay:
            return (100, 1.0, 1.0, 1.0)
        key = (int(self.main_loadout.profession_id), int(self.main_loadout.profession_level))
        return PROFESSION_BASE_STATS.get(key, (100, 1.0, 1.0, 1.0))

    def profession_base_hp(self) -> int:
        return self._profession_stat_tuple()[0]

    def profession_speed_multiplier(self) -> float:
        return self._profession_stat_tuple()[1]

    def profession_attack_multiplier(self) -> float:
        return self._profession_stat_tuple()[2]

    def profession_defense_scale(self) -> float:
        return self._profession_stat_tuple()[3]

    def _sync_profession_stats(self, now: int, frames: list[bytes]) -> None:
        """Update max HP (preserving HP ratio), HP bar (07/02), and move speed (07/08) for the active profession."""
        old_max = self.main_max_hp
        new_max = self.equip_profile.scale_hp(self.profession_base_hp()) + self._passive_hp_bonus
        if new_max != old_max:
            ratio = (self.main_hp / old_max) if old_max > 0 else 1.0
            self.main_max_hp = new_max
            if self.main_hp > 0:
                self.main_hp = max(1, min(new_max, int(round(new_max * ratio))))
            if self.active:
                try:
                    from server.myhero_combat_codec import CharacterHpSyncFrame
                except ModuleNotFoundError:
                    from myhero_combat_codec import CharacterHpSyncFrame
                frames.append(CharacterHpSyncFrame(self.character.char_id, self.main_max_hp, self.main_hp).encode())
        if self.active and self.main_hp > 0:
            self._apply_speed_sync(self.main_position_at(now), now, frames)
        else:
            self.move_speed = self.effective_move_speed(now)

    def apply_equipment_profile(self, equipped_item_ids) -> None:
        """Apply EquipBase level-tiered HP/ATK/DEF/SPD + Suite/Equip passives (3000..3110)."""
        try:
            from server.myhero_wave18_systems import get_default_equip_engine
        except ModuleNotFoundError:
            from myhero_wave18_systems import get_default_equip_engine
        prof = get_default_equip_engine().compute_profile(equipped_item_ids, self.character.level)
        self.equip_profile = prof
        self.main_max_hp = prof.scale_hp(self.profession_base_hp()) + self._passive_hp_bonus
        self.main_hp = self.main_max_hp
        self.move_speed = self.effective_move_speed(0)

    def refresh_equipment_profile(self, equipped_item_ids) -> list[bytes]:
        """Recompute EquipBase + Suite passives live during battle and sync HP/speed/buffs."""
        try:
            from server.myhero_wave18_systems import get_default_equip_engine
            from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
            from server.myhero_combat_codec import CharacterHpSyncFrame
        except ModuleNotFoundError:
            from myhero_wave18_systems import get_default_equip_engine
            from myhero_respawn_codec import AddBuffFrame, DelBuffFrame
            from myhero_combat_codec import CharacterHpSyncFrame
        old_buffs = set(self.equip_profile.active_buff_ids)
        old_max_hp = self.main_max_hp
        prof = get_default_equip_engine().compute_profile(equipped_item_ids, self.character.level)
        self.equip_profile = prof
        new_max_hp = prof.scale_hp(self.profession_base_hp()) + self._passive_hp_bonus
        if new_max_hp != old_max_hp:
            ratio = (self.main_hp / old_max_hp) if old_max_hp > 0 else 1.0
            self.main_max_hp = new_max_hp
            if self.main_hp > 0:
                self.main_hp = max(1, min(new_max_hp, int(round(new_max_hp * ratio))))
        frames: list[bytes] = []
        cid = self.character.char_id
        if new_max_hp != old_max_hp and self.active:
            frames.append(CharacterHpSyncFrame(cid, self.main_max_hp, self.main_hp).encode())
        new_buffs = set(prof.active_buff_ids)
        for bid in sorted(old_buffs - new_buffs):
            frames.append(DelBuffFrame(cid, bid).encode())
        for bid in sorted(new_buffs - old_buffs):
            frames.append(AddBuffFrame(cid, bid, cid).encode())
        if self.active and self.main_hp > 0:
            now = self.now_ms()
            self._apply_speed_sync(self.main_position_at(now), now, frames)
        else:
            self.move_speed = self.effective_move_speed(self.now_ms())
        return frames

    def now_ms(self):
        return self._clock_epoch + int((time.monotonic()-self._clock_mono)*1000)

    def start_frames(self):
        if self.closed:
            return []
        return [bc.encode_battle_start_load()]

    @property
    def main_shield_item_id(self) -> int:
        return int(self.main_loadout.shield_item_id) if self.main_loadout is not None else 0

    def map_loaded(self, map_id):
        if self.closed or self.loaded or map_id != self.map_id:
            return []
        player = PreparePlayer.from_text(self.bot_id, 'LocalBot', encoding='gbk',
                                         sex=1, level=self.character.level, camp=3-self.camp)
        frames = [encode_into_scene(self.map_id)]
        if self.enable_bot:frames.append(bc.encode_add_battle_player(player))
        actors=[(self.character.char_id,self.main_position,self.move_speed)]
        if self.enable_bot:actors.append((self.bot_id,self.bot.position,self.bot.policy.move_speed))
        for actor_id, pos, speed in actors:
            cur_hp = self.main_hp if actor_id == self.character.char_id else self.bot_hp
            max_hp = self.main_max_hp if actor_id == self.character.char_id else 100
            frames.append(ScenePlayerPosCommand(
                char_id=actor_id, pos_x=pos[0], pos_y=bc.wire_y_from_ground_y(pos[1]), pos_z=pos[2],
                f32_at_12=speed, f32_at_1a=3., u32_at_1f=cur_hp, u32_at_23=max_hp).encode())
        # 07/0c and 08/03 are ignored before GamePro_Main. 04/01 clears the
        # equipment block, so profession/weapon/skills follow both spawn frames.
        frames.extend(build_actor_loadout_frames(self.character.char_id,
                                                self._initial_loadout, is_main_player=True,
                                                include_shield=True))
        if self.equip_profile.active_buff_ids:
            try:
                from server.myhero_respawn_codec import AddBuffFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import AddBuffFrame
            for bid in sorted(self.equip_profile.active_buff_ids):
                frames.append(AddBuffFrame(self.character.char_id, bid, self.character.char_id).encode())
        if self.enable_bot:frames.extend(build_actor_loadout_frames(self.bot_id, WARRIOR_L1_PRESET,
                                                                    include_shield=True))
        self.loadout_initialized = True
        if self.shared_world is not None:
            if self.factories is not None and self.shared_world.is_owner(self.character.char_id):
                self.factories.sync(self.now_ms())
            frames.extend(self.shared_world.build_live_world_frames(self))
        else:
            frames.extend(self._world_frames)
            frames.extend(self._weapon_spawn_frames)
            if self.factories is not None:frames.extend(self.factories.sync(self.now_ms()))
        if self.construction is not None:
            frames.extend(self.construction.initial_frames(camp=self.camp))
            if self.map_id==501:
                try:
                    from server.myhero_settlement_codec import TeamPkResultCommand
                except ModuleNotFoundError:
                    from myhero_settlement_codec import TeamPkResultCommand
                frames.append(TeamPkResultCommand(self.team_lives[1],self.team_lives[2]).encode())
        frames.extend(self._sync_terrain(self.character.char_id,self.main_position,self.now_ms()))
        if self.enable_bot:frames.extend(self._sync_terrain(self.bot_id,self.bot.position,self.now_ms()))
        frames.append(SceneSyncFinishCommand(load_data_type=1).encode())
        # Trigger native 5-second CameraTrack map preview flyover (BattleInfoBoard.lua)
        # when ready_end_time_sec is 6s ahead on standard/special gameplay battles.
        now_sec = self.now_ms() // 1000
        ready_end_sec = (
            now_sec + 6
            if (self.gameplay and self.mode_type != 4 and self.map_id != 401)
            else now_sec
        )
        frames.append(bc.encode_battle_time_sync(self.end_time_sec, ready_end_sec))
        if self.special is not None:
            if self.mode_type == 1:
                frames.extend(self.special.initial_frames(actor_camp=self.camp))
            else:
                frames.extend(self.special.initial_frames())
        if self.shared_world is not None and self.mode_type != 7:
            # Peer actors precede these once-only initial balances in the map load.
            try:
                from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
            except ModuleNotFoundError:
                from myhero_wave18_codec import encode_gold_rush_refresh_s2c
            for cid, peer in self.shared_world.sessions.items():
                if peer.closed or not (peer._gold_rush_money or peer._gold_rush_exp):
                    continue
                score = self.shared_world.player_stats.get(cid, {}).get("score", 0)
                frames.append(encode_gold_rush_refresh_s2c(
                    cid, peer._gold_rush_exp, peer._gold_rush_money, score))
        if self.cake is not None:frames.extend(self.cake.initial_frames())
        self.loaded = True
        return frames

    def _touch_main_action(self, now):
        self._last_main_action_ms = now
        if self._resting or self._idle_tree_active:
            try:
                from server.myhero_respawn_codec import DelBuffFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import DelBuffFrame
            if self._resting:
                self._resting = False
                self._pending_rest_clear.append(DelBuffFrame(self.character.char_id, 11).encode())
            if self._idle_tree_active:
                self._idle_tree_active = False
                self._pending_rest_clear.append(DelBuffFrame(self.character.char_id, 3081).encode())

    def drain_rest_clear(self):
        frames = []
        if self._pending_rest_clear:
            frames.extend(self._pending_rest_clear)
            self._pending_rest_clear.clear()
        if self._pending_terrain_frames:
            frames.extend(self._pending_terrain_frames)
            self._pending_terrain_frames.clear()
        return frames

    def is_controlled(self, now):
        """Return True if this player is stunned, frozen, or feared by an active buff."""
        return any(
            b.expires > now and (sid in range(317, 339) or sid in (346, 1010, 1011))
            for sid, b in self.incoming_buffs.items()
        )

    def scale_outgoing_damage(self, raw_damage: int, now: int) -> int:
        """Apply EquipBase ATK, PassiveSkill 1000 (attack_pct), and Suite 3042 flame buff."""
        dmg = int(raw_damage)
        if dmg <= 0:
            return 0
        dmg = self.equip_profile.scale_attack(dmg)
        atk_pct = self.passive_modifiers.get("attack_pct", 0.0)
        if atk_pct > 0.0:
            dmg = max(1, int(round(dmg * (1.0 + atk_pct))))
        if self._suite_flame_until_ms and now < self._suite_flame_until_ms:
            dmg = max(1, int(round(dmg * 1.20)))
        return dmg

    def apply_incoming_damage(
        self,
        raw_damage: int,
        now: int,
        *,
        attacker=None,
        frames: list[bytes] | None = None,
    ) -> tuple[int, int]:
        """Authoritative incoming damage pipeline: invuln -> ATK -> DEF -> magic/passive shield -> HP."""
        if self.main_hp <= 0:
            return 0, 0
        if self._suite_invuln_until_ms and now < self._suite_invuln_until_ms:
            return 0, self.main_hp
        dmg = (
            attacker.scale_outgoing_damage(raw_damage, now)
            if attacker is not None and hasattr(attacker, "scale_outgoing_damage")
            else max(0, int(raw_damage))
        )
        if dmg <= 0:
            return 0, self.main_hp
        dmg = max(1, int(round(dmg * self.profession_defense_scale())))
        dmg = self.equip_profile.mitigate_damage(dmg)
        def_pct = self.passive_modifiers.get("defense_pct", 0.0)
        if def_pct > 0.0:
            dmg = max(1, int(round(dmg * max(0.4, 1.0 - def_pct))))
        if self._suite_shield_hp > 0:
            absorbed = min(self._suite_shield_hp, dmg)
            self._suite_shield_hp -= absorbed
            dmg -= absorbed
            if self._suite_shield_hp == 0 and self._suite_shield_buff_id:
                broken_bid = self._suite_shield_buff_id
                self._suite_shield_buff_id = 0
                if frames is not None:
                    try:
                        from server.myhero_respawn_codec import DelBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import DelBuffFrame
                    frames.append(DelBuffFrame(self.character.char_id, broken_bid).encode())
        if dmg > 0:
            self.main_hp = max(0, self.main_hp - dmg)
        return dmg, self.main_hp

    def effective_move_speed(self, now: int | None = None):
        """Combine EquipBase speed, passive talents, water wading (respecting Suite 3060 immunity),
        ice/cripple slow, ore carry slowdown, princess weight slowdown, and Suite speed buffs."""
        ts = self.now_ms() if now is None else int(now)
        state = self._terrain.get(self.character.char_id)
        in_water = False
        if state is not None and not self.equip_profile.immune_terrain_hazard:
            base = state.speed
            in_water = state.speed < self.base_move_speed - 1e-6
        else:
            base = self.base_move_speed
        speed = self.equip_profile.scale_move_speed(base) * self.profession_speed_multiplier()
        spd_pct = self.passive_modifiers.get("move_speed_pct", 0.0)
        if spd_pct > 0.0:
            speed *= (1.0 + spd_pct)
        if in_water:
            swim_pct = self.passive_modifiers.get("swim_speed_pct", 0.0)
            if swim_pct > 0.0:
                speed *= (1.0 + swim_pct)
        if self._ice_slowed:
            speed *= 0.6
        if self._suite_speed_until_ms and ts < self._suite_speed_until_ms:
            speed *= 1.25
        if self._knight_sprint_until_ms and ts < self._knight_sprint_until_ms:
            speed *= max(1.0, float(self._knight_sprint_mult))
        # Carrying ore/mineral (WORLD_RESOURCES subtype == 2) slows movement.
        carrying_heavy = False
        if self.harvest is not None:
            carried = self.harvest.carried_for(self.character.char_id)
            if carried is not None:
                try:
                    from server.myhero_world_resource_codec import WORLD_RESOURCES
                except ModuleNotFoundError:
                    from myhero_world_resource_codec import WORLD_RESOURCES
                spec = WORLD_RESOURCES.get(carried.item_id)
                if spec is not None and spec.item_subtype == 2:
                    speed *= ORE_CARRY_SPEED_MULTIPLIER
                    carrying_heavy = True
        # Carrying a princess slows movement by weight stage 1..4 (0.80..0.50).
        if (self.special is not None and self.mode_type == 1
                and hasattr(self.special, 'carry_speed_scale_for')):
            pscale = self.special.carry_speed_scale_for(self.character.char_id)
            if pscale < 1.0:
                carrying_heavy = True
            speed *= pscale
        if carrying_heavy:
            carry_pct = self.passive_modifiers.get("carry_speed_pct", 0.0)
            if carry_pct > 0.0:
                speed *= (1.0 + carry_pct)
        return max(0.5, speed)

    def _apply_speed_sync(self, position, now, frames):
        eff = self.effective_move_speed(now)
        if abs(eff - self.move_speed) > 1e-4:
            if self.main_motion is not None:
                self.main_motion = (position, self.main_motion[1], now)
            self.move_speed = eff
            try:
                from server.myhero_terrain_codec import encode_sod_float_update
            except ModuleNotFoundError:
                from myhero_terrain_codec import encode_sod_float_update
            frames.append(encode_sod_float_update(self.character.char_id, eff))

    def is_ally(self, other):
        if other is self:
            return True
        if self.map_id == 401 or self.mode_type == 6:
            return bool(other.zombie_infected) == bool(self.zombie_infected)
        return self.mode_type != 2 and self.camp > 0 and self.camp == other.camp

    @staticmethod
    def _strip_leading_swing(frames: list[bytes]) -> list[bytes]:
        """Drop only a leading redundant S2C 08/02 swing frame; preserve non-swing frames (e.g. 07/0c)."""
        if frames and frames[0][:2] == b'\x08\x02':
            return frames[1:]
        return list(frames)

    def _stop_beams_for_target(self, target_id: int) -> list[bytes]:
        """Stop every active heal/drain beam targeting ``target_id`` across the shared battle world."""
        out: list[bytes] = []
        sessions = (
            tuple(self.shared_world.sessions.values())
            if self.shared_world is not None
            else (self,)
        )
        for peer in sessions:
            pc = getattr(peer, 'profession_combat', None)
            if pc is not None and pc.active_beam is not None and pc.active_beam[1] == target_id:
                out.extend(pc._stop_beam())
        return out

    def enemy_targets(self, now):
        """Return live enemy target tuples ``(actor_id, position, hp, session_or_none)``."""
        targets = []
        if self.shared_world is not None:
            for cid, sess in tuple(self.shared_world.sessions.items()):
                if cid == self.character.char_id or not sess.active or sess.closed or sess.main_hp <= 0:
                    continue
                if self.is_ally(sess):
                    continue
                targets.append((cid, sess.main_position_at(now), sess.main_hp, sess))
        if self.enable_bot and self.bot_hp > 0:
            targets.append((self.bot_id, self.bot.position, self.bot_hp, None))
        return targets

    def ally_targets(self, now):
        """Return live allied target tuples ``(actor_id, position, hp, session)`` including self."""
        targets = []
        if self.main_hp > 0:
            targets.append((self.character.char_id, self.main_position_at(now), self.main_hp, self))
        if self.shared_world is not None:
            for cid, sess in tuple(self.shared_world.sessions.items()):
                if cid == self.character.char_id or not sess.active or sess.closed or sess.main_hp <= 0:
                    continue
                if self.is_ally(sess):
                    targets.append((cid, sess.main_position_at(now), sess.main_hp, sess))
        return targets

    def scene_ready(self):
        if self.closed or not self.loaded or self.active:
            return
        self.active = True
        now = self.now_ms()
        self._last_main_action_ms = now
        intro_grace = 6500 if (self.gameplay and self.mode_type != 4 and self.map_id != 401) else BOT_ATTACK_GRACE_MS
        self._bot_attack_ready = now + intro_grace
        if self.enable_bot:
            self.bot.step(now, target_id=self.character.char_id,
                          target_position=self.main_position, target_alive=True,
                          walk_step=self.ground.walk_step)

    def scene_ready_frames(self) -> list[bytes]:
        """Emit post-scene-ready Suite/Equip buffs (after client SkillManager is live).

        Re-sends passive ``AddBuffFrame`` entries for ``equip_profile.active_buff_ids``,
        activates the opening spawn burst for Suite ``3030 复仇心切`` (美国队长/狮子王),
        and posts a concise chat confirmation in gameplay matches.
        """
        if self.closed or not self.active or self.cake is not None:
            return []
        prof = self.equip_profile
        if not prof.active_buff_ids and not prof.completed_suite_ids and self._passive_shield_max <= 0:
            return []
        try:
            from server.myhero_respawn_codec import AddBuffFrame
            from server.myhero_outer_loop_codec import ChatSystemMessage
        except ModuleNotFoundError:
            from myhero_respawn_codec import AddBuffFrame
            from myhero_outer_loop_codec import ChatSystemMessage
        now = self.now_ms()
        cid = self.character.char_id
        frames: list[bytes] = []
        for bid in sorted(prof.active_buff_ids):
            frames.append(AddBuffFrame(cid, bid, cid).encode())
        if self._passive_shield_max > 0:
            self._suite_shield_hp = max(self._suite_shield_hp, self._passive_shield_max)
            self._suite_shield_buff_id = 1002
            frames.append(AddBuffFrame(cid, 1002, cid).encode())
        # Suite 3030 (复仇心切 — 美国队长套装/狮子王套装):
        # Also trigger opening spawn burst (3s invuln 8 + 5s speed boost 3031 character_jiasu)
        # so the visual/speed effect is immediately visible on battle entry as well as respawn.
        if prof.has_revenge_respawn:
            self._suite_speed_until_ms = max(self._suite_speed_until_ms, now + 5000)
            self._suite_speed_buff_id = 3031
            self._suite_invuln_until_ms = max(self._suite_invuln_until_ms, now + 3000)
            self._suite_invuln_buff_id = 8
            frames.append(AddBuffFrame(cid, 8, cid).encode())
            frames.append(AddBuffFrame(cid, 3031, cid).encode())
            self._apply_speed_sync(self.main_position_at(now), now, frames)
        # Equip passive 3100 (节约手指): push enemy HP bars immediately on battle entry.
        if prof.sees_enemy_hp_bars:
            try:
                from server.myhero_combat_codec import CharacterHpSyncFrame
            except ModuleNotFoundError:
                from myhero_combat_codec import CharacterHpSyncFrame
            for tid, _tpos, thp, tsess in self.enemy_targets(now):
                tmax = tsess.main_max_hp if tsess is not None else 100
                frames.append(CharacterHpSyncFrame(tid, tmax, thp).encode())
        if self.gameplay:
            buff_labels = {
                3000: "白富美(+15%经验)",
                3010: "高帅富(+15%星星)",
                3020: "我要打十个(杀敌加分)",
                3030: "复仇心切(开局/复活无敌+加速)",
                3040: "活蹦乱跳(跳板/传送随机Buff)",
                3050: "春哥(复活时间-2秒)",
                3060: "你抓不到我(免疫水域/熔岩)",
                3070: "哇！吃货！(快速回血)",
                3080: "看灰机(站立变大树)",
                3090: "嘲讽脸",
                3100: "节约手指",
                3110: "猜猜我在哪？(小地图隐身)",
            }
            names = [buff_labels.get(b, f"Buff#{b}") for b in sorted(prof.active_buff_ids)]
            if names:
                frames.append(ChatSystemMessage(f"套装技能已激活：{'、'.join(names)}").encode())
        return frames

    def jump(self, x, y, z):
        if self.active and not self.closed and self.main_hp > 0:
            now = self.now_ms()
            if self.is_controlled(now):
                return
            self._touch_main_action(now)
            self.main_position = (float(x), float(y), float(z))
            self.main_motion = None
            tframes = self._sync_terrain(self.character.char_id, self.main_position, now)
            if tframes:
                self._pending_terrain_frames.extend(tframes)
            if self.special is not None and hasattr(self.special, 'on_jump'):
                jframes = self.special.on_jump(self.main_position, now)
                if jframes:
                    self._pending_terrain_frames.extend(jframes)

    def movement(self, request):
        if self.active and not self.closed and self.main_hp > 0:
            now = self.now_ms()
            if self.is_controlled(now):
                return
            self._touch_main_action(now)
            stamp = request.timestamp_ms
            # Use the synchronized native action clock when available. A stale
            # diagnostic fixture or uninitialized clock must not predict days
            # of movement. This is interpolation, not authoritative physics.
            if abs(now-stamp) > 5000:
                stamp = now
            self.main_position = request.start_position
            self.main_motion = (request.start_position, request.target_position, stamp)
            if hasattr(request, 'yaw_radians'):
                self.main_yaw = float(request.yaw_radians)
            else:
                dx = request.target_position[0] - request.start_position[0]
                dz = request.target_position[2] - request.start_position[2]
                if math.hypot(dx, dz) > 1e-4:
                    self.main_yaw = math.atan2(dx, dz)
            tframes = self._sync_terrain(self.character.char_id, self.main_position, now)
            if tframes:
                self._pending_terrain_frames.extend(tframes)

    def set_facing_u8(self, yaw_u8: int) -> None:
        """Update cached facing angle from native ``C2S 04/47`` (3B turn-in-place yaw byte)."""
        if 0 <= int(yaw_u8) <= 0xFF:
            try:
                from server.myhero_movement_codec import decode_yaw_radians
            except ModuleNotFoundError:
                from myhero_movement_codec import decode_yaw_radians
            self.main_yaw = decode_yaw_radians(int(yaw_u8))

    def main_facing_xz(self) -> tuple[float, float]:
        """Return unit horizontal facing vector ``(sin(yaw), cos(yaw))`` matching native EngineCore yaw."""
        return (math.sin(self.main_yaw), math.cos(self.main_yaw))

    def main_position_at(self, now):
        if self.main_motion is None:
            return self.main_position
        start, target, stamp = self.main_motion
        distance = ((target[0]-start[0])**2 + (target[2]-start[2])**2)**.5
        fraction = (1. if distance < 1e-8 else
                    min(1., max(0, now-stamp)*self.move_speed/(1000*distance)))
        return tuple(a+(b-a)*fraction for a,b in zip(start,target))

    def _sync_terrain(self, actor_id, position, now):
        state=self._terrain.get(actor_id)
        if state is None:return ()
        frames=list(state.observe(position))
        if frames:
            if actor_id==self.character.char_id:
                if self.equip_profile.immune_terrain_hazard:
                    # Native Suite 3060 (你抓不到我): immune to water slowdown & terrain hazards.
                    try:
                        from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import AddBuffFrame, DelBuffFrame
                    frames = [f for f in frames if f[:2] != b'\x07\x08']
                    if state.inside and not self._water_immune_fx_active:
                        self._water_immune_fx_active = True
                        frames.append(AddBuffFrame(actor_id, 3061, actor_id).encode())
                    elif not state.inside and self._water_immune_fx_active:
                        self._water_immune_fx_active = False
                        frames.append(DelBuffFrame(actor_id, 3061).encode())
                eff = self.effective_move_speed(now)
                if self.main_motion is not None:
                    self.main_motion=(position,self.main_motion[1],now)
                self.move_speed=eff
                try:
                    from server.myhero_terrain_codec import encode_sod_float_update
                except ModuleNotFoundError:
                    from myhero_terrain_codec import encode_sod_float_update
                frames = [
                    encode_sod_float_update(actor_id, eff) if f[:2] == b'\x07\x08' else f
                    for f in frames
                ]
            else:
                self.bot.policy=replace(self.bot.policy,move_speed=state.speed)
        return frames

    def _in_melee_range(self, start, target, radius):
        if math.hypot(target[0]-start[0], target[2]-start[2]) > radius:
            return False
        dy = abs(target[1]-start[1])
        if dy > max(5.5, self.bot.policy.max_vertical_reach):
            return False
        if dy <= 0.5:
            return self.ground.walk_step(start, target[0], target[2]) is not None
        return True

    def pickup(self, request):
        """Accept one owned, living player's ground weapon; no account writes."""
        if not self.active or self.closed or not self.loadout_initialized or self.main_hp <= 0:
            raise WorldPickupCodecError('pickup actor is not alive and ready')
        if self.mode_type==4 or self.map_id==401 and self.special is not None and (
                self.zombie_infected or (self.shared_world is None and self.special.infected)):
            raise WorldPickupCodecError('weapon pickup is locked by the current mode')
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'princesses'):
            frames=self.special.pickup(request, actor_session=self)
            if frames is not None:
                self._weapon_pick_clear_at = 0
                self._pending_weapon_equip = None
                if self.gameplay:
                    try:
                        from server.myhero_battle_vfx_codec import EFFECT_PRINCESS_CRY, encode_object_effect
                    except ModuleNotFoundError:
                        from myhero_battle_vfx_codec import EFFECT_PRINCESS_CRY, encode_object_effect
                    frames = list(frames) + [encode_object_effect(2, request.obj_id, EFFECT_PRINCESS_CRY)]
                return frames
            if self.special.carried_for(self.character.char_id) is not None:raise WorldPickupCodecError('princess must be put down first')
        if (request.obj_kind == 2 and self.gameplay and not self.finished
                and self.mechanisms is not None):
            if request.obj_id in self.mechanisms.battle_boxes:
                if self.reward_chest is not None and request.obj_id == self.reward_chest.instance_id:
                    raise WorldPickupCodecError('post-battle reward chest cannot be opened via 04/10')
                frames = self.open_battle_box(request.obj_id)
                if not frames:
                    raise WorldPickupCodecError('battle box is outside the local pickup range')
                try:
                    from server.myhero_world_pickup_codec import encode_pickup_carry_release
                except ModuleNotFoundError:
                    from myhero_world_pickup_codec import encode_pickup_carry_release
                # EngineCore 0x102991ce clears MainPlayer+0x5f4 before sending 04/10.
                # Emit local-only 04/2e after 04/06 removal so E-key stays unlocked.
                frames.append(encode_pickup_carry_release(request.obj_id, 2))
                return frames
            if request.obj_id in self.mechanisms.consumed_box_ids:
                raise WorldPickupCodecError('battle box was already opened')
        if request.obj_kind != OBJECT_KIND_NON_CHARACTER:
            raise WorldPickupCodecError('only ground weapon kind 3 is supported')
        if self.harvest is not None:
            now_pick = self.now_ms()
            current = self.main_position_at(now_pick)
            my_carried = self.harvest.carried_for(self.character.char_id)
            if request.obj_id in self.harvest.ground or (
                    my_carried is not None and my_carried.obj_id == request.obj_id):
                self._weapon_pick_clear_at = 0
                self._pending_weapon_equip = None
                frames = list(self.harvest.pickup(self.character.char_id, request.obj_id,
                                                  current, self._in_melee_range))
                self._apply_speed_sync(current, now_pick, frames)
                if self.special is not None and hasattr(self.special, 'on_pickup_resource'):
                    frames.extend(self.special.on_pickup_resource(
                        request.obj_id, self.harvest.carried_for(self.character.char_id)
                    ))
                return frames
            if my_carried is not None:
                raise WorldPickupCodecError('put down the carried material before changing weapons')
        if request.obj_id not in self.ground_weapons:
            raise WorldPickupCodecError('unknown or already consumed ground weapon')
        item_id, position, _ = self.ground_weapons[request.obj_id]
        if self.factories is not None:self.factories.validate_pickup(request.obj_id, actor_camp=self.camp)
        now = self.now_ms()
        current = self.main_position_at(now)
        is_factory = self.factories is not None and self.factories.is_factory_weapon(request.obj_id)
        if is_factory:
            in_reach = (
                math.hypot(position[0] - current[0], position[2] - current[2]) <= FACTORY_PICKUP_DISTANCE
                and abs(position[1] - current[1]) <= 3.5
            )
        else:
            in_reach = self._in_melee_range(current, position, PICKUP_DISTANCE)
        if not in_reach:
            raise WorldPickupCodecError('ground weapon is outside the local pickup range')
        # Build every frame before changing state. 04/01 would cancel motion;
        # use 04/1f (CarryAttach -> EvCarry/pick animation + clean E-key unlock).
        # In live gameplay, wait for the pickup animation (WEAPON_PICKUP_ANIM_MS)
        # to finish before emitting 04/20 + 07/0c + 04/24 + 08/03 and updating
        # profession HP/speed/stats in _flush_weapon_pick_carry().
        plan = build_weapon_pickup_transition_plan(
            self.character.char_id,
            request.obj_id,
            item_id,
            prev_skill_ids=self.main_loadout.skill_ids,
            include_shield=True,
            use_carry_attach=True,
            camp=self.camp,
        )
        old = self.ground_weapons.pop(request.obj_id)
        factory_weapon = self.factories is not None and self.factories.picked_up(request.obj_id, now)
        if not factory_weapon and self.map_id != 801:
            self._weapon_refresh_at[request.obj_id] = (now + GROUND_WEAPON_REFRESH_MS, old)
        picked = plan.spec.loadout_preset
        self._touch_main_action(now)
        if self.gameplay:
            anim_frames = [f for f in plan.frames if f[:2] in (b'\x04\x19', b'\x04\x1f')]
            equip_frames = [f for f in plan.frames if f[:2] not in (b'\x04\x19', b'\x04\x1f')]
            self._pending_weapon_equip = (picked, equip_frames)
            self._weapon_pick_clear_at = now + WEAPON_PICKUP_ANIM_MS
            if self.profession_combat is not None:
                anim_frames.extend(self.profession_combat._stop_beam())
                self.profession_combat._stop_knight_sprint(now, anim_frames)
                self.profession_combat.clear_cast()
            return anim_frames
        frames = list(plan.frames)
        self._weapon_pick_clear_at = now + WEAPON_PICKUP_ANIM_MS
        self._pending_weapon_equip = None
        self._commit_picked_loadout(picked, now, frames)
        return frames

    def _commit_picked_loadout(self, picked, now: int, frames: list[bytes]) -> None:
        if picked.profession_level == 2:
            # Tier-2 weapon Q-swap pairs strictly with its own Tier-1 profession weapon.
            try:
                from server.myhero_profession_weapons import WEAPON_TRANSITIONS
            except ModuleNotFoundError:
                from myhero_profession_weapons import WEAPON_TRANSITIONS
            tier1 = next(
                (
                    sp.loadout_preset
                    for sp in WEAPON_TRANSITIONS.values()
                    if sp.profession_id == picked.profession_id and sp.profession_level == 1
                ),
                None,
            )
            self.paired_tier2_loadout = picked
            self.paired_tier1_loadout = tier1
            self.previous_loadout = tier1
        else:
            self.paired_tier2_loadout = None
            self.paired_tier1_loadout = None
            self.previous_loadout = None
        self.main_loadout = picked
        if self.profession_combat is not None:
            frames.extend(self.profession_combat._stop_beam())
            self.profession_combat._stop_knight_sprint(now, frames)
            self.profession_combat.clear_cast()
        self._last_main_attack.clear()
        self._main_global_ready = 0
        self._sync_profession_stats(now, frames)
        if self.special is not None and hasattr(self.special, 'on_pickup_weapon'):
            frames.extend(self.special.on_pickup_weapon(picked))

    def _flush_weapon_pick_carry(self) -> list[bytes]:
        if not self._weapon_pick_clear_at:
            return []
        self._weapon_pick_clear_at = 0
        pending = self._pending_weapon_equip
        self._pending_weapon_equip = None
        import struct
        frames: list[bytes] = [struct.pack("<BBI", 0x04, 0x20, self.character.char_id)]
        if pending is not None and self.active and not self.closed and self.main_hp > 0:
            picked, equip_frames = pending
            frames.extend(equip_frames)
            self._commit_picked_loadout(picked, self.now_ms(), frames)
        return frames

    def put_down_resource(self, direction):
        if not self.active or self.closed or self.main_hp<=0:return []
        now = self.now_ms()
        self._touch_main_action(now)
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'carried_for') and self.special.carried_for(self.character.char_id) is not None:
            return self.special.drop(direction, actor_session=self)
        if not self.active or self.closed or self.main_hp <= 0 or self.harvest is None:
            return []
        pos = self.main_position_at(now)
        frames = list(self.harvest.put_down(self.character.char_id, pos, direction=direction))
        self._apply_speed_sync(pos, now, frames)
        return frames

    def switch_previous_weapon(self):
        if self.mode_type==4 or self.map_id==401 and self.special is not None and (
                self.zombie_infected or (self.shared_world is None and self.special.infected)
                or not self.special.combat_ready):return []
        if (not self.active or self.closed or self.main_hp<=0
                or self.paired_tier2_loadout is None or self.paired_tier1_loadout is None
                or (self.harvest is not None and self.harvest.carried_for(self.character.char_id) is not None)):
            return []
        try:
            from server.myhero_loadout_codec import encode_skill_remove
        except ModuleNotFoundError:
            from myhero_loadout_codec import encode_skill_remove
        target = (
            self.paired_tier1_loadout
            if self.main_loadout.weapon_item_id == self.paired_tier2_loadout.weapon_item_id
            else self.paired_tier2_loadout
        )
        frames=build_actor_loadout_frames(self.character.char_id,target,is_main_player=True,include_shield=True)
        frames[2:2]=[encode_skill_remove(sid) for sid in self.main_loadout.skill_ids if sid not in target.skill_ids]
        self.main_loadout=target
        self.previous_loadout=(
            self.paired_tier2_loadout if target.weapon_item_id == self.paired_tier1_loadout.weapon_item_id
            else self.paired_tier1_loadout
        )
        now = self.now_ms()
        self._touch_main_action(now)
        if self.profession_combat is not None:
            frames.extend(self.profession_combat._stop_beam())
            self.profession_combat._stop_knight_sprint(now, frames)
            self.profession_combat.clear_cast()
        self._sync_profession_stats(now, frames)
        if self.special is not None and hasattr(self.special, 'on_switch_weapon'):
            frames.extend(self.special.on_switch_weapon(target))
        return frames

    def _apply_suite_spring_buff(self, now: int, frames: list[bytes]) -> None:
        """Native Suite 3040 (活蹦乱跳): springboard / portal triggers random buff 3042..3046 with real effect."""
        if not self.equip_profile.has_spring_random_buff:
            return
        try:
            from server.myhero_respawn_codec import AddBuffFrame
            from server.myhero_combat_codec import CharacterHpSyncFrame
        except ModuleNotFoundError:
            from myhero_respawn_codec import AddBuffFrame
            from myhero_combat_codec import CharacterHpSyncFrame
        import random
        cid = self.character.char_id
        bid = random.choice((3042, 3043, 3044, 3045, 3046))
        frames.append(AddBuffFrame(cid, bid, cid).encode())
        if bid == 3042:
            self._suite_flame_until_ms = max(self._suite_flame_until_ms, now + 15000)
        elif bid == 3043:
            self._suite_invuln_until_ms = max(self._suite_invuln_until_ms, now + 3000)
            self._suite_invuln_buff_id = 3043
        elif bid == 3044 and self.main_hp < self.main_max_hp:
            self.main_hp = min(self.main_max_hp, self.main_hp + 25)
            frames.append(CharacterHpSyncFrame(cid, self.main_max_hp, self.main_hp).encode())
        elif bid == 3045:
            self._suite_speed_until_ms = max(self._suite_speed_until_ms, now + 10000)
            self._suite_speed_buff_id = 3045
            self._apply_speed_sync(self.main_position_at(now), now, frames)
        elif bid == 3046:
            self._suite_shield_hp = max(self._suite_shield_hp, 35)
            self._suite_shield_buff_id = 3046

    def interact_npc(self, npc_id, *, trigger_cmd: int = 0x1d):
        if not self.active or self.closed or self.main_hp <= 0 or self.construction is None:
            return []
        now = self.now_ms()
        self._touch_main_action(now)
        pos = self.main_position_at(now)
        node = self.construction.nodes.get(npc_id)
        frames = list(self.construction.capture_watchtower(
            npc_id, self.character.char_id, pos, actor_camp=self.camp,
            now_ms=now, map_id=self.map_id, gameplay=self.gameplay,
            session=self, trigger_cmd=trigger_cmd,
        ))
        if node is not None and node.npc.instance_id != npc_id:
            self._replace_construction_object(npc_id, node.npc)
        return frames

    def trigger_spring(self, npc_id):
        if not self.active or self.closed or self.main_hp <= 0:
            return []
        try:
            from server.myhero_map_mechanisms import encode_spring_jump, resolve_spring_trajectory
        except ModuleNotFoundError:
            from myhero_map_mechanisms import encode_spring_jump, resolve_spring_trajectory
        now = self.now_ms()
        self._touch_main_action(now)
        pos = self.main_position_at(now)
        spring_npc = None
        if self.construction is not None and npc_id in self.construction.nodes:
            spring_npc = self.construction.nodes[npc_id].npc
        elif self.world_layout is not None:
            spring_npc = next((o for o in self.world_layout.objects if o.instance_id == npc_id), None)
        height, landing = resolve_spring_trajectory(pos, spring_npc, self.ground)
        self.main_position = landing
        self.main_motion = None
        # S2C 04/28 (S2C_NotifyUserJumpWithHeightCommand, 18B at 0x100492dc..0x10049431):
        # [04, 28, u32 char_id, f32 height, f32 target_x, f32 target_z]
        frames = [encode_spring_jump(self.character.char_id, height, landing[0], landing[2])]
        self._apply_suite_spring_buff(now, frames)
        return frames

    def trigger_secret_passage(self, shape_name: str | None, dir_flag: int = 0, exit_pos=None):
        """Emit native S2C ``04/29`` secret-passage transition and optionally snap server position."""
        if not self.active or self.closed or self.main_hp <= 0:
            return []
        try:
            from server.myhero_map_mechanisms import encode_secret_passage
        except ModuleNotFoundError:
            from myhero_map_mechanisms import encode_secret_passage
        now = self.now_ms()
        self._touch_main_action(now)
        if self.mechanisms is not None and hasattr(self.mechanisms, 'set_in_tunnel'):
            # Pitfall Rule 1: tunnel entry (dir_flag==0) exempts actor from Y-deathline kill.
            self.mechanisms.set_in_tunnel(self.character.char_id, exit_pos is None and int(dir_flag) == 0)
        if exit_pos is not None:
            self.main_position = (float(exit_pos[0]), float(exit_pos[1]), float(exit_pos[2]))
            self.main_motion = None
        # Unshaped maps use only the native position update for a custom pair.
        frames = [encode_secret_passage(self.character.char_id, shape_name, dir_flag=dir_flag)] if shape_name else []
        if exit_pos is not None:
            try:
                from server.myhero_respawn_codec import FreshUserPosFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import FreshUserPosFrame
            frames.append(FreshUserPosFrame(self.character.char_id, exit_pos[0], exit_pos[2]).encode())
        if self.gameplay:
            try:
                from server.myhero_battle_vfx_codec import (
                    EFFECT_TUNNEL_LAND,
                    EFFECT_TUNNEL_WATER,
                    encode_object_effect,
                )
            except ModuleNotFoundError:
                from myhero_battle_vfx_codec import (
                    EFFECT_TUNNEL_LAND,
                    EFFECT_TUNNEL_WATER,
                    encode_object_effect,
                )
            eff = EFFECT_TUNNEL_WATER if int(dir_flag) == 0 else EFFECT_TUNNEL_LAND
            frames.append(encode_object_effect(1, self.character.char_id, eff))
        self._apply_suite_spring_buff(now, frames)
        return frames

    def coop_carry_start(self, obj_id: int) -> list[bytes]:
        """Handle C2S 04/42 (6B) cooperative carry assist -> emit 04/2a effect 13."""
        if not self.active or self.closed or self.main_hp <= 0 or not self.gameplay:
            return []
        self._touch_main_action(self.now_ms())
        self._coop_carry_obj_id = int(obj_id)
        if self.shared_world is not None:
            self.shared_world.coop_carries.setdefault(int(obj_id), set()).add(self.character.char_id)
        try:
            from server.myhero_battle_vfx_codec import EFFECT_COOP_CARRY_DOING, encode_object_effect
        except ModuleNotFoundError:
            from myhero_battle_vfx_codec import EFFECT_COOP_CARRY_DOING, encode_object_effect
        return [encode_object_effect(1, self.character.char_id, EFFECT_COOP_CARRY_DOING)]

    def coop_carry_cancel(self) -> list[bytes]:
        """Handle C2S 04/43 (2B) cooperative carry cancel -> emit 04/2a effect 14 if active."""
        if not self.active or self.closed or not self.gameplay or self._coop_carry_obj_id is None:
            return []
        old_id = self._coop_carry_obj_id
        self._coop_carry_obj_id = None
        if self.shared_world is not None:
            helpers = self.shared_world.coop_carries.get(old_id)
            if helpers is not None:
                helpers.discard(self.character.char_id)
                if not helpers:
                    self.shared_world.coop_carries.pop(old_id, None)
        try:
            from server.myhero_battle_vfx_codec import EFFECT_COOP_CARRY_MISS, encode_object_effect
        except ModuleNotFoundError:
            from myhero_battle_vfx_codec import EFFECT_COOP_CARRY_MISS, encode_object_effect
        return [encode_object_effect(1, self.character.char_id, EFFECT_COOP_CARRY_MISS)]

    def scene_special_interact(self, obj_id: int, cmd: int) -> list[bytes]:
        """Handle C2S 04/25 & 04/81 (6B) scene special object interaction."""
        if not self.active or self.closed or self.main_hp <= 0 or not self.gameplay:
            return []
        self._touch_main_action(self.now_ms())
        oid = int(obj_id)
        try:
            from server.myhero_battle_vfx_codec import encode_npc_highlight, encode_npc_stage_action
        except ModuleNotFoundError:
            from myhero_battle_vfx_codec import encode_npc_highlight, encode_npc_stage_action
        if cmd == 0x81:
            if oid in self._highlighted_npcs:
                self._highlighted_npcs.discard(oid)
                return [encode_npc_highlight(oid, False)]
            self._highlighted_npcs.add(oid)
            return [encode_npc_highlight(oid, True)]
        return [encode_npc_stage_action(oid)]

    def _apply_mechanism_pickup_rewards(self, *, coins: int = 0, exp: int = 0) -> list[bytes]:
        """Consume match-local coin/exp mechanism pickups without persistent account writes."""
        coin_delta = max(0, int(coins))
        exp_delta = max(0, int(exp))
        if coin_delta <= 0 and exp_delta <= 0:
            return []
        try:
            from server.myhero_battle_vfx_codec import encode_battle_player_stats
            from server.myhero_settlement_codec import PlayerBattleScoreCommand
            from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
        except ModuleNotFoundError:
            from myhero_battle_vfx_codec import encode_battle_player_stats
            from myhero_settlement_codec import PlayerBattleScoreCommand
            from myhero_wave18_codec import encode_gold_rush_refresh_s2c
        cid = self.character.char_id
        score_delta = (coin_delta + exp_delta) * 2
        self._gold_rush_money += coin_delta
        self._gold_rush_exp += exp_delta
        self._gold_rush_score += score_delta
        stats = (
            self.shared_world.ensure_player_stats(cid)
            if self.shared_world is not None
            else self._local_stats
        )
        stats["score"] = int(stats.get("score", 0)) + score_delta
        total_score = int(stats["score"])
        # EngineCore 0x100b6f43 -> 0x101e1140 adds [ebx+6] (exp) and [ebx+0xa] (money)
        # to the local HUD counters and sets [ebx+0xe] as current match score.
        return [
            encode_gold_rush_refresh_s2c(cid, exp_delta, coin_delta, total_score),
            PlayerBattleScoreCommand(cid, total_score).encode(),
            encode_battle_player_stats(
                cid,
                kills=int(stats.get("kills", 0)),
                deaths=int(stats.get("deaths", 0)),
                assists=int(stats.get("assists", 0)),
                harvest_or_heal=int(stats.get("harvest", 0)),
                score=total_score,
            ),
        ]

    def open_battle_box(self, box_npc_id: int) -> list[bytes]:
        """Open one registered in-battle box (16005/16006/16007/16016) if actor is alive and in reach."""
        if (not self.active or self.closed or self.finished or not self.gameplay
                or self.main_hp <= 0 or self.mode_type == 4 or self.mechanisms is None):
            return []
        nid = int(box_npc_id)
        if self.reward_chest is not None and nid == self.reward_chest.instance_id:
            return []
        if nid not in self.mechanisms.battle_boxes:
            return []
        now = self.now_ms()
        pos = self.main_position_at(now)
        _val, frames = self.mechanisms.open_battle_box(self.character.char_id, nid, pos)
        if not frames:
            return []
        self._touch_main_action(now)
        return frames

    def collect_coin(
        self,
        npc_id: int,
        *,
        require_registered: bool = False,
        check_distance: bool = True,
    ) -> list[bytes]:
        """Collect a registered in-battle coin (16008) or exp (16009) NPC.

        Unregistered IDs never mutate match money/exp/score; direct calls with an
        unregistered, unconsumed ID keep legacy 04/66 animation-only compatibility.
        """
        if not self.active or self.closed or self.finished or self.main_hp <= 0 or self.mode_type == 4:
            return []
        try:
            from server.myhero_battle_vfx_codec import encode_coin_pickup_effect
        except ModuleNotFoundError:
            from myhero_battle_vfx_codec import encode_coin_pickup_effect
        nid = int(npc_id)
        if self.mechanisms is not None and nid in self.mechanisms.coin_npcs:
            now = self.now_ms()
            pos = self.main_position_at(now) if check_distance else None
            bid, val, frames = self.mechanisms.collect_coin_or_exp(self.character.char_id, nid, pos)
            if not frames:
                return []
            self._touch_main_action(now)
            frames.extend(
                self._apply_mechanism_pickup_rewards(
                    coins=val if bid == 16008 else 0,
                    exp=val if bid == 16009 else 0,
                )
            )
            return frames
        if require_registered:
            return []
        if self.mechanisms is not None and nid in self.mechanisms.consumed_coin_ids:
            return []
        if (self.mode_type == 7 and self.special is not None
                and nid in getattr(self.special, 'coins', {})):
            return []
        return [encode_coin_pickup_effect(self.character.char_id, nid)]

    def _resolve_harvest_target(self, pos: tuple[float, float, float]) -> int | None:
        """Resolve a nearby choppable tree/ore NPC when C2S 08/01 Skill 13/14 arrives with empty targets."""
        if self.harvest is None or not self.harvest.nodes:
            return None
        locked = (
            getattr(self.profession_combat, 'locked_target', None)
            if self.profession_combat is not None else None
        )
        if isinstance(locked, tuple) and len(locked) == 2 and locked[0] == 2:
            lnode = self.harvest.nodes.get(int(locked[1]))
            if (
                lnode is not None
                and lnode.hp > 0
                and math.hypot(pos[0] - lnode.npc.position[0], pos[2] - lnode.npc.position[2]) <= 5.0
                and abs(pos[1] - lnode.npc.position[1]) <= 5.0
            ):
                return int(lnode.npc.instance_id)
        fx, fz = self.main_facing_xz()
        best_id: int | None = None
        best_score = float('inf')
        for nid, node in self.harvest.nodes.items():
            if node.hp <= 0:
                continue
            dx = node.npc.position[0] - pos[0]
            dz = node.npc.position[2] - pos[2]
            dist = math.hypot(dx, dz)
            if dist > 4.8 or abs(pos[1] - node.npc.position[1]) > 5.0:
                continue
            dot = (dx * fx + dz * fz) / dist if dist > 1e-4 else 1.0
            score = dist - 0.8 * max(0.0, dot)
            if score < best_score:
                best_score = score
                best_id = int(nid)
        return best_id

    def _replace_construction_object(self, old_id, npc):
        """Retire the old gate/bridge/upgrade identity in all room views."""
        if self.world_layout is not None:
            self._publish_world_objects(tuple(
                npc if obj.instance_id == old_id else obj for obj in self.world_layout.objects
            ))
        if self.mechanisms is not None:
            self.mechanisms.unregister_live_npc(old_id)
            self.mechanisms.register_live_npc(npc)

    def _publish_world_objects(self, objects):
        # Layouts are immutable. Keep the room snapshot and every player's
        # editor/save view aligned, including clients loading the map later.
        layout = replace(self.world_layout, objects=objects)
        self.world_layout = layout
        if self.shared_world is not None:
            self.shared_world.world_layout = layout
            for peer in tuple(self.shared_world.sessions.values()):
                peer.world_layout = layout

    def add_live_world_npc(self, npc) -> list[bytes]:
        """Hot-spawn a WorldNpc into the running battle and all active sub-runtimes (Map Editor Plugin)."""
        try:
            from server.myhero_scene_npc_codec import NpcHpUpdate
        except ModuleNotFoundError:
            from myhero_scene_npc_codec import NpcHpUpdate
        frames: list[bytes] = [npc.spawn_frame()]
        if npc.initial_hp is not None and npc.initial_hp > 0:
            frames.append(NpcHpUpdate(npc.instance_id, npc.initial_hp).encode())
        if self.world_layout is not None:
            existing = tuple(o for o in self.world_layout.objects if o.instance_id != npc.instance_id)
            self._publish_world_objects(existing + (npc,))
        if self.harvest is not None and hasattr(self.harvest, 'register_live_npc'):
            self.harvest.register_live_npc(npc)
        if self.construction is not None and hasattr(self.construction, 'register_live_npc'):
            frames.extend(self.construction.register_live_npc(npc))
        if self.mechanisms is not None and hasattr(self.mechanisms, 'register_live_npc'):
            self.mechanisms.register_live_npc(npc)
        if self.factories is not None:
            frames.extend(self.factories.sync(self.now_ms()))
        return frames

    def remove_live_world_npc(self, instance_id: int) -> list[bytes]:
        """Hot-remove a WorldNpc from the running battle and all active sub-runtimes (Map Editor Plugin)."""
        try:
            from server.myhero_scene_npc_codec import encode_remove_scene_npc
            from server.myhero_world_pickup_codec import encode_remove_non_character
        except ModuleNotFoundError:
            from myhero_scene_npc_codec import encode_remove_scene_npc
            from myhero_world_pickup_codec import encode_remove_non_character
        iid = int(instance_id)
        frames: list[bytes] = [encode_remove_scene_npc(iid)]
        if self.world_layout is not None:
            self._publish_world_objects(tuple(o for o in self.world_layout.objects if o.instance_id != iid))
        if self.harvest is not None and hasattr(self.harvest, 'unregister_live_npc'):
            self.harvest.unregister_live_npc(iid)
        if self.construction is not None and hasattr(self.construction, 'unregister_live_npc'):
            self.construction.unregister_live_npc(iid)
        if self.mechanisms is not None and hasattr(self.mechanisms, 'unregister_live_npc'):
            self.mechanisms.unregister_live_npc(iid)
        if self.factories is not None:
            stock = self.factories.stock.pop(iid, None)
            self.factories.due.pop(iid, None)
            if stock is not None:
                self.ground_weapons.pop(stock.obj_id, None)
                frames.append(encode_remove_non_character(stock.obj_id))
        return frames

    def handle_little_bomb_report(self, payload: bytes) -> list[bytes]:
        """Handle client ``C2S 04/61`` LittleBomb physics landing/impact report."""
        if not self.active or self.closed:
            return []
        now = self.now_ms()
        pos = self.main_position_at(now)
        bomb, frames = self.mechanisms.handle_little_bomb_report(
            self.character.char_id, payload, pos, now, require_registered=self.gameplay
        )
        if bomb is None:
            return []
        if self.enable_bot and self.bot.alive and self.bot_hp > 0:
            if math.hypot(self.bot.position[0] - bomb.position[0], self.bot.position[2] - bomb.position[2]) <= bomb.radius:
                dmg = self.equip_profile.scale_attack(bomb.damage)
                self.bot_hp = max(0, self.bot_hp - dmg)
                frames.extend(
                    self._hit_frames(
                        self.character.char_id,
                        self.bot_id,
                        hp=self.bot_hp,
                        skill_id=31,
                        origin=(bomb.position[0], bomb.position[2]),
                        now=now,
                    )
                )
        if self.shared_world is not None:
            for peer in tuple(self.shared_world.sessions.values()):
                if peer is self or not peer.active or peer.closed or peer.main_hp <= 0 or self.is_ally(peer):
                    continue
                ppos = peer.main_position_at(now)
                if math.hypot(ppos[0] - bomb.position[0], ppos[2] - bomb.position[2]) <= bomb.radius:
                    applied, new_hp = peer.apply_incoming_damage(bomb.damage, now, attacker=self, frames=frames)
                    if applied > 0:
                        frames.extend(
                            self._strip_leading_swing(
                                self._hit_frames(
                                    self.character.char_id,
                                    peer.character.char_id,
                                    hp=new_hp,
                                    skill_id=31,
                                    origin=(bomb.position[0], bomb.position[2]),
                                    now=now,
                                    defender_session=peer,
                                )
                            )
                        )
        if self.special is not None and hasattr(self.special, 'on_little_bomb_explode'):
            frames.extend(self.special.on_little_bomb_explode(self, bomb, now))
        return frames

    def build_wave18_hud_start_frames(
        self,
        *,
        exp_pct: int = 0,
        star_pct: int = 0,
        score_pct: int = 0,
        score_rate: float = 1.0,
    ) -> list[bytes]:
        """Build native battle HUD init packets: ``04/68`` timers, ``04/53`` score rate, ``04/71`` bonuses, ``08/13`` skill sync."""
        try:
            from server.myhero_wave18_codec import (
                encode_battle_addition_pct_s2c,
                encode_battle_skill_state_s2c,
                encode_game_time_sync_s2c,
                encode_main_role_score_rate_s2c,
            )
        except ModuleNotFoundError:
            from myhero_wave18_codec import (
                encode_battle_addition_pct_s2c,
                encode_battle_skill_state_s2c,
                encode_game_time_sync_s2c,
                encode_main_role_score_rate_s2c,
            )
        now_sec = self.now_ms() // 1000
        ready_end = now_sec + 5
        game_end = getattr(self, "end_time_sec", now_sec + 300)
        total_exp_pct = int(exp_pct) + int(round(self.equip_profile.bonus_exp_rate * 100))
        total_star_pct = int(star_pct) + int(round(self.equip_profile.bonus_star_rate * 100))
        return [
            encode_game_time_sync_s2c(now_sec, ready_end, game_end, subcmd=0x68),
            encode_main_role_score_rate_s2c(score_rate, flag=1),
            encode_battle_addition_pct_s2c(total_exp_pct, total_star_pct, score_pct),
            encode_battle_skill_state_s2c(1, level=1, state=1),
        ]

    def build_post_match_wave18_frames(self, *, deadline_sec: int, box_limit: int) -> list[bytes]:
        """Open FightReward. Lua 4211 shows type 0 and supports at most three slots."""
        try:
            from server.myhero_wave18_codec import encode_grab_chest_prepare_s2c, encode_start_compete_box_s2c
        except ModuleNotFoundError:
            from myhero_wave18_codec import encode_grab_chest_prepare_s2c, encode_start_compete_box_s2c
        if not 1 <= box_limit <= 3:
            raise ValueError("invalid reward box limit")
        # The native handlers call 0x1007c660 to subtract synchronized epoch
        # seconds. BoxData is sent separately, once per actual wallet grant.
        return [
            encode_grab_chest_prepare_s2c(deadline_sec),
            encode_start_compete_box_s2c(deadline_sec, box_limit=box_limit, box_type=0),
        ]

    def finish_reward_window(self):
        if self.reward_deadline_sec is None or self.now_ms() // 1000 < self.reward_deadline_sec:
            return []
        try:
            from server.myhero_scene_npc_codec import encode_remove_scene_npc
            from server.myhero_wave18_codec import encode_switch_as_window_s2c
        except ModuleNotFoundError:
            from myhero_scene_npc_codec import encode_remove_scene_npc
            from myhero_wave18_codec import encode_switch_as_window_s2c
        frames = []
        if self.reward_chest is not None:
            frames.append(encode_remove_scene_npc(self.reward_chest.instance_id))
        frames.append(encode_switch_as_window_s2c(10))
        self.reward_deadline_sec = None
        self.reward_chest = None
        return frames

    def compute_death_score_penalty(self, base_penalty: int, elapsed_multiplier: float = 1.0, *, noble_active: bool = False) -> int:
        """Apply ``ItemBuff (2,3) 贵族特权`` (SystemMessage 227): ignore time-multiplier penalty."""
        if noble_active:
            return max(0, int(base_penalty))
        return max(0, int(round(base_penalty * max(1.0, float(elapsed_multiplier)))))

    def check_idle_tree_disguise(self, now_ms: int, *, idle_threshold_ms: int = 3000) -> list[bytes]:
        """Suite/Equip ``3080 看灰机``: standing still transforms player into a tree (buff 3081)."""
        if not self.equip_profile.has_idle_tree_disguise or self._idle_tree_active:
            return []
        if now_ms - getattr(self, "_last_main_action_ms", now_ms) >= idle_threshold_ms:
            self._idle_tree_active = True
            try:
                from server.myhero_respawn_codec import AddBuffFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import AddBuffFrame
            return [AddBuffFrame(self.character.char_id, 3081, self.character.char_id).encode()]
        return []

    def is_hidden_on_minimap(self) -> bool:
        """True if ``3110 猜猜我在哪？`` equipped OR player is hiding inside a ``Cover`` bush."""
        if self.equip_profile.hidden_on_minimap:
            return True
        return self.mechanisms.is_hidden_in_cover(self.main_position)

    def handle_object_hit_npc(self, obj_id: int, obj_type: int, npc_id: int) -> list[bytes]:
        """Handle C2S 04/64 (11B <BBIBI): cake feeding princess or thrown resource hitting building."""
        if not self.active or self.closed or self.main_hp <= 0:
            return []
        now = self.now_ms()
        self._touch_main_action(now)
        # 1) Princess mode: cake thrown onto princess triggers 4-stage fat-princess feeding.
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'feed_cake'):
            princesses = getattr(self.special, 'princesses', {})
            if any(p.npc.instance_id == int(npc_id) for p in princesses.values()):
                frames = list(self.special.feed_cake(self.character.char_id, int(obj_id), int(npc_id), now))
                if frames:
                    return frames
        # 2) Thrown/rolled non-character object hitting a portal/passage (SubType 20/26) -> teleport to exit via S2C 04/23
        if (int(obj_type) == 3 and self.construction is not None and self.harvest is not None
                and int(npc_id) in self.construction.nodes
                and self.construction.nodes[int(npc_id)].npc.base_id in (17011, 17012, 17013, 17014)
                and int(obj_id) in self.harvest.ground):
            import struct as _struct
            from dataclasses import replace as _replace
            portal_node = self.construction.nodes[int(npc_id)]
            route = self.construction._resolve_portal_transition(portal_node, self.map_id, self.ground)
            if route is None:
                return []
            exit_pos = route[2]
            res = self.harvest.ground[int(obj_id)]
            self.harvest.ground[int(obj_id)] = _replace(res, position=exit_pos)
            self.harvest._motion_origins[int(obj_id)] = exit_pos
            return [_struct.pack("<BBIff", 0x04, 0x23, int(obj_id) & 0xFFFFFFFF, float(exit_pos[0]), float(exit_pos[2]))]
        # 3) Thrown resource (wood/stone/cake/coconut) hitting an allied building/bunker/NPC.
        if self.mechanisms is not None and hasattr(self.mechanisms, 'on_thrown_resource_hit_building'):
            frames = list(self.mechanisms.on_thrown_resource_hit_building(
                self.character.char_id, int(obj_id), int(npc_id)
            ))
            if (self.construction is not None and self.harvest is not None
                    and int(npc_id) in self.construction.nodes):
                try:
                    dep_frames = self.deposit_resource(int(npc_id), int(obj_id))
                    frames.extend(dep_frames)
                except ValueError:
                    pass
            return frames
        return []

    def hot_join_sync_frames(self) -> list[bytes]:
        """Build S2C 04/70 + 04/6f (and FreePK Top3/rate) for a player joining a running match."""
        if not self.active or self.closed:
            return []
        try:
            from server.myhero_wave17_codec import BattleTimeSync046fS2C, RunningSceneUserDataS2C
        except ModuleNotFoundError:
            from myhero_wave17_codec import BattleTimeSync046fS2C, RunningSceneUserDataS2C
        remaining = max(0, int(self.end_time_sec - self.now_ms() // 1000))
        frames = [
            RunningSceneUserDataS2C(self.character.char_id).encode(),
            BattleTimeSync046fS2C(remaining).encode(),
        ]
        if self.special is not None and hasattr(self.special, 'hot_join_frames'):
            frames.extend(self.special.hot_join_frames(self.character.char_id, remaining))
        return frames

    def npc_motion(self, payload):
        import struct
        if not self.active or self.closed or self.main_hp <= 0:
            return []
        if len(payload) != 54 or payload[:2] != b'\x04\x50':
            raise ValueError('04/50 NPC motion requires exactly 54 bytes')
        npc_id = int.from_bytes(payload[2:6], 'little')
        floats = struct.unpack_from('<12f', payload, 6)
        if any(not math.isfinite(v) for v in floats):
            raise ValueError('04/50 NPC motion floats must be finite')
        # Sync princess position if this NPC belongs to the active princess mode.
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'princesses'):
            for camp, p in tuple(self.special.princesses.items()):
                if p.npc.instance_id != npc_id:
                    continue
                if self.special.carrier_of(camp) is not None:
                    return []
                # 0x10290429..0x10290432 copies position.x and position.z.
                # The third float belongs to the remaining physics payload.
                x, z = floats[:2]
                y = self.ground.height_at(x, z, p.npc.position[1], vertical_window=20.0)
                if y is None:
                    return []
                self.special.princesses[camp] = replace(p, npc=replace(p.npc, position=(x, y, z)))
                break
        # S2C 04/5d (ActionManager 0x1004968d, 58B exact):
        # [04, 5d, u32 npc_id, u32 reporter_char_id, 48B physics body verbatim]
        return [b'\x04\x5d' + payload[2:6] + struct.pack('<I', self.character.char_id) + payload[6:]]

    def resource_motion(self, request):
        if not self.active or self.closed or self.main_hp <= 0:
            return []
        # Encode before mutation. The reporter must receive the native cache
        # confirmation too, although its own physics replay is skipped.
        confirmation = request.confirmation(self.character.char_id)
        if self.harvest is not None:
            position = self.harvest.observe_motion(request, self.ground)
            if position is not None:
                return [confirmation]
        # Ground & factory weapons (WuQi::Tick) also send C2S 04/51 when dropped or rolled.
        # Sync server ground_weapons position & echo S2C 04/5e so WuQi::Tick does not snap back
        # and subsequent E-key pickup uses the real rolled position.
        weapon_entry = self.ground_weapons.get(request.obj_id)
        if weapon_entry is not None:
            item_id, old_pos, spawn_frame = weapon_entry
            if math.hypot(request.x - old_pos[0], request.z - old_pos[2]) <= 24.0:
                new_y = old_pos[1]
                if self.ground is not None:
                    gy = self.ground.height_at(request.x, request.z, old_pos[1], vertical_window=15.0)
                    if gy is not None:
                        new_y = float(gy)
                self.ground_weapons[request.obj_id] = (item_id, (float(request.x), new_y, float(request.z)), spawn_frame)
                return [confirmation]
        return []

    def throw_resource(self, request, direction):
        if not self.active or self.closed or self.main_hp<=0:return []
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'carried_for') and self.special.carried_for(self.character.char_id) is not None:
            return self.special.drop(direction,throw=request,actor_session=self)
        if not self.active or self.closed or self.main_hp<=0 or self.harvest is None:
            return []
        now = self.now_ms()
        current=self.main_position_at(now)
        origin=(request.origin_x,request.origin_y,request.origin_z)
        if math.dist(current,origin)>4:
            raise ValueError('material throw origin does not match the actor')
        frames = list(self.harvest.put_down(self.character.char_id,current,direction=direction,throw_origin=origin))
        self._apply_speed_sync(current, now, frames)
        return frames

    def deposit_resource(self,npc_id,resource_id=None):
        if (not self.active or self.closed or self.main_hp<=0 or self.construction is None
                or self.harvest is None):raise ValueError('resource deposit actor is not ready')
        now = self.now_ms()
        pos = self.main_position_at(now)
        frames = list(self.construction.deposit(npc_id,self.harvest,self.character.char_id,
            pos,self._in_melee_range,resource_id,actor_camp=self.camp))
        self._apply_speed_sync(pos, now, frames)
        if frames and self.gameplay:
            try:
                from server.myhero_battle_vfx_codec import (
                    EFFECT_BUILD_UPGRADE_DONE,
                    EFFECT_BUILDING_PLUS_ONE,
                    EFFECT_BUILDING_RECEIVE,
                    encode_npc_stage_increment,
                    encode_object_effect,
                )
            except ModuleNotFoundError:
                from myhero_battle_vfx_codec import (
                    EFFECT_BUILD_UPGRADE_DONE,
                    EFFECT_BUILDING_PLUS_ONE,
                    EFFECT_BUILDING_RECEIVE,
                    encode_npc_stage_increment,
                    encode_object_effect,
                )
            frames.append(encode_object_effect(2, npc_id, EFFECT_BUILDING_RECEIVE))
            frames.append(encode_object_effect(2, npc_id, EFFECT_BUILDING_PLUS_ONE))
            if any(f[:2] == b'\x04\x05' for f in frames):
                frames.append(encode_object_effect(2, npc_id, EFFECT_BUILD_UPGRADE_DONE))
                frames.append(encode_npc_stage_increment(npc_id))
            stats = (
                self.shared_world.ensure_player_stats(self.character.char_id)
                if self.shared_world is not None
                else self._local_stats
            )
            stats["build"] += 1
            stats["score"] += 10
        if frames and self.special is not None and hasattr(self.special, 'on_deposit_resource'):
            frames.extend(self.special.on_deposit_resource(npc_id, frames))
        return frames

    def finish(self,win_camp):
        if self.finished or self.closed:return []
        try:
            from server.myhero_settlement_codec import BattleSettlementCommand
        except ModuleNotFoundError:
            from myhero_settlement_codec import BattleSettlementCommand
        frames=[BattleSettlementCommand(win_camp).encode()]
        if self.special is not None and self.mode_type == 1 and hasattr(self.special, 'carried_for') and self.special.carried_for(self.character.char_id) is not None:
            frames=self.special.drop(forced=True,actor_session=self)+frames
        if self.harvest is not None:
            frames=self.harvest.put_down(self.character.char_id,self.main_position_at(self.now_ms()))+frames
        self.finished=True
        self.win_camp=win_camp
        self.active=False
        self.bot.alive=False
        if self.shared_world is not None:
            self.shared_world.mark_finished(win_camp)
        return frames

    def _hit_frames(self, attacker_id, defender_id, *, hp, skill_id, origin, now, defender_session=None):
        if self.map_id==401 and self.special is not None:
            if attacker_id==self.bot_id and defender_id==self.character.char_id:
                out = list(self.special.infect(now))
                if self.zombie_infected:
                    if self.profession_combat is not None:
                        out.extend(self.profession_combat._stop_beam())
                    out.extend(self._stop_beams_for_target(self.character.char_id))
                return out
            if defender_session is not None and self.zombie_infected and not defender_session.zombie_infected:
                out = list(self.special.infect_session(defender_session, now))
                if defender_session.zombie_infected:
                    if defender_session.profession_combat is not None:
                        out.extend(defender_session.profession_combat._stop_beam())
                    out.extend(self._stop_beams_for_target(defender_session.character.char_id))
                return out
        target_sess = defender_session if defender_session is not None else (
            self if defender_id == self.character.char_id else None
        )
        relive_sec = RESPAWN_SECONDS
        if target_sess is not None:
            respawn_mult = max(0.5, 1.0 - target_sess.passive_modifiers.get("respawn_speed_pct", 0.0))
            relive_sec = max(
                1,
                int(round((RESPAWN_SECONDS - target_sess.equip_profile.respawn_time_reduction_sec) * respawn_mult)),
            )
        max_hp_wire = target_sess.main_max_hp if target_sess is not None else 100
        frames = list(build_melee_hit_sequence(attacker_id, defender_id,
            new_hp=hp, max_hp=max_hp_wire, skill_id=skill_id, origin=origin,
            relive_time_sec=relive_sec))
        if hp == 0:
            if target_sess is not None:
                if self.mode_type == 1 and self.special is not None and hasattr(self.special, 'drop'):
                    frames = self.special.drop(forced=True, actor_session=target_sess) + frames
                if self.mode_type == 7 and self.special is not None and hasattr(self.special, 'on_player_killed'):
                    frames.extend(
                        self.special.on_player_killed(
                            defender_id, target_sess.camp, target_sess.main_position_at(now), now
                        )
                    )
                if self.harvest is not None:
                    frames = self.harvest.put_down(defender_id, target_sess.main_position_at(now)) + frames
                target_sess.main_motion = None
                if target_sess.incoming_buffs:
                    try:
                        from server.myhero_respawn_codec import DelBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import DelBuffFrame
                    for sid in tuple(target_sess.incoming_buffs):
                        frames.append(DelBuffFrame(defender_id, sid).encode())
                    target_sess.incoming_buffs.clear()
                target_sess._ice_slowed = False
                target_sess._suite_speed_until_ms = 0
                target_sess._suite_invuln_until_ms = 0
                target_sess._suite_flame_until_ms = 0
                target_sess._suite_shield_hp = 0
                target_sess._suite_shield_buff_id = 0
                target_sess._weapon_pick_clear_at = 0
                target_sess._pending_weapon_equip = None
                if target_sess._knight_sprint_buff_id:
                    try:
                        from server.myhero_respawn_codec import DelBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import DelBuffFrame
                    frames.append(DelBuffFrame(defender_id, target_sess._knight_sprint_buff_id).encode())
                target_sess._knight_sprint_until_ms = 0
                target_sess._knight_sprint_mult = 1.0
                target_sess._knight_sprint_buff_id = 0
                if attacker_id != defender_id:
                    target_sess.last_killer_id = attacker_id
                    if target_sess._killer_hint_active:
                        killer_name = str(attacker_id)
                        if self.shared_world is not None and attacker_id in self.shared_world.sessions:
                            killer_name = self.shared_world.sessions[attacker_id].character.char_name
                        try:
                            from server.myhero_outer_loop_codec import ChatSystemMessage
                        except ModuleNotFoundError:
                            from myhero_outer_loop_codec import ChatSystemMessage
                        frames.append(
                            ChatSystemMessage(f"【凶手提示】击杀你的最后一名敌人：{killer_name}").encode()
                        )
                target_sess._apply_speed_sync(target_sess.main_position_at(now), now, frames)
                if target_sess.profession_combat is not None:
                    frames.extend(target_sess.profession_combat._stop_beam())
                    target_sess.profession_combat.clear_cast()
            frames.extend(self._stop_beams_for_target(defender_id))
            # 04/15 alone never stores status 2. Adding it after Die is needed
            # so 08/09 later invokes Character/MainPlayer::Relive, not just an
            # HP/position update on an actor still in the dead state machine.
            frames.append(build_dead_status_add(defender_id, caster_id=attacker_id).encode())
            if self.gameplay and attacker_id != defender_id:
                try:
                    from server.myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        encode_battle_player_stats,
                        encode_first_blood,
                        encode_kill_streak,
                        encode_object_effect,
                        encode_player_kill,
                        encode_vengeance,
                    )
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        encode_battle_player_stats,
                        encode_first_blood,
                        encode_kill_streak,
                        encode_object_effect,
                        encode_player_kill,
                        encode_vengeance,
                    )
                frames.append(encode_object_effect(1, defender_id, EFFECT_HIT_OR_DEATH))
                frames.append(encode_player_kill(attacker_id, defender_id, 0))
                sw = self.shared_world
                if sw is not None:
                    first_done = sw.first_blood_done
                    streaks = sw.kill_streaks
                    last_by = sw.last_killed_by
                else:
                    first_done = self._first_blood_done
                    streaks = self._kill_streaks
                    last_by = self._last_killed_by
                if not first_done:
                    if sw is not None:
                        sw.first_blood_done = True
                    else:
                        self._first_blood_done = True
                    frames.append(encode_first_blood(attacker_id))
                streaks[attacker_id] = streaks.get(attacker_id, 0) + 1
                streaks[defender_id] = 0
                if streaks[attacker_id] >= 2:
                    frames.append(encode_kill_streak(streaks[attacker_id]))
                if last_by.get(attacker_id) == defender_id:
                    last_by.pop(attacker_id, None)
                    frames.append(encode_vengeance())
                last_by[defender_id] = attacker_id
                if sw is not None:
                    atk_st = sw.ensure_player_stats(attacker_id)
                    def_st = sw.ensure_player_stats(defender_id)
                else:
                    atk_st = self._local_stats
                    def_st = {"kills": 0, "deaths": 1, "assists": 0, "harvest": 0, "build": 0, "score": 0}
                atk_st["kills"] += 1
                bonus_score = self.equip_profile.kill_bonus_score if attacker_id == self.character.char_id else 0
                atk_st["score"] += 100 + bonus_score
                if sw is not None:
                    def_st["deaths"] += 1
                    if target_sess is not None:
                        pen = target_sess.compute_death_score_penalty(
                            10, 1.0, noble_active=bool(getattr(target_sess, "_noble_privilege", False))
                        )
                        def_st["score"] = max(0, def_st["score"] - pen)
                frames.append(
                    encode_battle_player_stats(
                        attacker_id,
                        kills=atk_st["kills"],
                        deaths=atk_st["deaths"],
                        assists=atk_st["assists"],
                        harvest_or_heal=atk_st["harvest"],
                        score=atk_st["score"],
                        rank_or_streak=streaks[attacker_id],
                    )
                )
                frames.append(
                    encode_battle_player_stats(
                        defender_id,
                        kills=def_st["kills"],
                        deaths=def_st["deaths"],
                        assists=def_st["assists"],
                        harvest_or_heal=def_st["harvest"],
                        score=def_st["score"],
                        rank_or_streak=0,
                    )
                )
            if target_sess is not None:
                target_sess._respawn_at[defender_id] = target_sess.now_ms() + relive_sec * 1000
            else:
                self._respawn_at[defender_id] = now + RESPAWN_SECONDS * 1000
            if self.map_id==401 and self.special is not None and defender_id==self.bot_id:
                frames.extend(self.special.end_round(1,now,bot_dead=True))
            if self.gameplay and self.mode_type==8:
                try:
                    from server.myhero_settlement_codec import TeamPkResultCommand
                except ModuleNotFoundError:
                    from myhero_settlement_codec import TeamPkResultCommand
                camp = (
                    target_sess.camp if target_sess is not None
                    else (self.camp if defender_id==self.character.char_id else 3-self.camp)
                )
                self.team_lives[camp]=max(0,self.team_lives[camp]-1)
                frames.append(TeamPkResultCommand(self.team_lives[1],self.team_lives[2]).encode())
                if self.team_lives[camp]==0:frames.extend(self.finish(3-camp))
        return frames

    def _respawn_due(self, now):
        frames = []
        for actor_id, deadline in tuple(self._respawn_at.items()):
            if now < deadline:
                continue
            if actor_id != self.character.char_id and not self.enable_bot:
                del self._respawn_at[actor_id]
                continue
            position = self.main_spawn if actor_id == self.character.char_id else self.bot_spawn
            state=self._terrain.get(actor_id)
            if state is not None:
                frames.extend(state.reset())
                if actor_id==self.character.char_id:self.move_speed=self.effective_move_speed(now)
                else:self.bot.policy=replace(self.bot.policy,move_speed=state.speed)
            frames.extend(build_respawn_sequence(actor_id, max_hp=self.main_max_hp if actor_id == self.character.char_id else 100,
                                                pos_x=position[0], pos_z=position[2]))
            if actor_id == self.character.char_id:
                self.main_hp = self.main_max_hp
                self.main_position = self.main_spawn
                self.main_motion = None
                self.incoming_buffs.clear()
                self._ice_slowed = False
                self._idle_tree_active = False
                self._suite_invuln_until_ms = 0
                self._suite_flame_until_ms = 0
                self._suite_shield_hp = self._passive_shield_max
                self._suite_shield_buff_id = 1002 if self._passive_shield_max > 0 else 0
                # Wave 18 Suite 3030 (复仇心切): extra respawn invulnerability + 5s speed buff 3031
                if self.equip_profile.has_revenge_respawn:
                    self._suite_speed_until_ms = now + 5000
                    self._suite_speed_buff_id = 3031
                    self._suite_invuln_until_ms = now + 6000
                    self._suite_invuln_buff_id = 8
                else:
                    self._suite_speed_until_ms = 0
                    self._suite_speed_buff_id = 0
                    self._suite_invuln_buff_id = 0
                self.move_speed = self.effective_move_speed(now)
                self._last_main_attack.clear()
                self._main_global_ready = 0
                if self._passive_shield_max > 0:
                    try:
                        from server.myhero_respawn_codec import AddBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import AddBuffFrame
                    frames.append(AddBuffFrame(actor_id, 1002, actor_id).encode())
                if self.equip_profile.has_revenge_respawn:
                    try:
                        from server.myhero_respawn_codec import AddBuffFrame
                        from server.myhero_terrain_codec import encode_sod_float_update
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import AddBuffFrame
                        from myhero_terrain_codec import encode_sod_float_update
                    frames.append(AddBuffFrame(actor_id, 8, actor_id).encode())
                    frames.append(AddBuffFrame(actor_id, 3031, actor_id).encode())
                    frames.append(encode_sod_float_update(actor_id, self.move_speed))
            elif actor_id == self.bot_id and self.enable_bot:
                self.bot_hp = 100
                self.bot = ServerBot(self.bot_id, self.bot_spawn, self.bot.policy)
            del self._respawn_at[actor_id]
            self._bot_attack_ready = now + BOT_ATTACK_GRACE_MS
        return frames

    def attack(self, request):
        """Resolve an owned MainPlayer skill request against this session's bot.

        Packet targets select an enemy; HP, damage, reach, cooldown and caster ID
        come from the server. Unknown skills/levels and stale/dead actors never
        mutate health. An accepted miss still receives the native swing result.
        """
        if (not self.active or self.closed or not self.loadout_initialized or self.main_hp <= 0 or self.mode_type==4
                or self.map_id==401 and self.special is not None and not self.special.combat_ready
                or self.mode_type==1 and self.special is not None and hasattr(self.special, 'carried_for') and self.special.carried_for(self.character.char_id) is not None):
            return []
        now_atk = self.now_ms()
        self._touch_main_action(now_atk)
        # Wave 15 native special skills: Zombie 102 (Self-Destruct) & 103 (Dying Breath Heal),
        # Potion 32 (Chicken/Duck Transform) & Chicken 33 (Peck).
        if request.skill_id in (102, 103) and self.map_id == 401 and self.zombie_infected:
            if self.is_controlled(now_atk):
                return []
            pos_atk = self.main_position_at(now_atk)
            frames = [build_attack_result(self.character.char_id, request.skill_id, (), origin=(pos_atk[0], pos_atk[2])).encode()]
            peers = list(self.shared_world.sessions.values()) if self.shared_world is not None else [self]
            if request.skill_id == 102:
                try:
                    from server.myhero_battle_vfx_codec import EFFECT_RESOURCE_SPAWN_B, encode_object_effect
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import EFFECT_RESOURCE_SPAWN_B, encode_object_effect
                frames.append(encode_object_effect(1, self.character.char_id, EFFECT_RESOURCE_SPAWN_B))
                victims = []
                for peer in peers:
                    if peer is self or not peer.active or peer.closed or peer.zombie_infected or peer.main_hp <= 0:
                        continue
                    ppos = peer.main_position_at(now_atk)
                    horiz = math.hypot(ppos[0] - pos_atk[0], ppos[2] - pos_atk[2])
                    if horiz <= 6.5 and abs(ppos[1] - pos_atk[1]) <= 6.5:
                        victims.append((horiz, peer))
                victims.sort(key=lambda item: item[0])
                for _, peer in victims[:7]:
                    applied_sd, new_hp = peer.apply_incoming_damage(
                        55, now_atk, attacker=self, frames=frames
                    )
                    if applied_sd > 0:
                        frames.extend(
                            self._strip_leading_swing(
                                self._hit_frames(
                                    self.character.char_id, peer.character.char_id,
                                    hp=new_hp, skill_id=102, origin=(pos_atk[0], pos_atk[2]),
                                    now=now_atk, defender_session=peer,
                                )
                            )
                        )
                self.main_hp = 0
                frames.extend(
                    self._strip_leading_swing(
                        self._hit_frames(
                            self.character.char_id, self.character.char_id,
                            hp=0, skill_id=102, origin=(pos_atk[0], pos_atk[2]),
                            now=now_atk, defender_session=self,
                        )
                    )
                )
            else:
                try:
                    from server.myhero_combat_codec import CharacterHpSyncFrame
                except ModuleNotFoundError:
                    from myhero_combat_codec import CharacterHpSyncFrame
                allies = []
                for peer in peers:
                    if not peer.active or peer.closed or not peer.zombie_infected or peer.main_hp <= 0:
                        continue
                    ppos = peer.main_position_at(now_atk)
                    horiz = math.hypot(ppos[0] - pos_atk[0], ppos[2] - pos_atk[2])
                    if horiz <= 8.0 and abs(ppos[1] - pos_atk[1]) <= 6.5:
                        allies.append((peer is not self, horiz, peer))
                allies.sort(key=lambda item: (item[0], item[1]))
                for _, _, peer in allies[:7]:
                    pmax = max(1, int(getattr(peer, 'main_max_hp', 100)))
                    peer.main_hp = min(pmax, peer.main_hp + 40)
                    frames.append(CharacterHpSyncFrame(peer.character.char_id, pmax, peer.main_hp).encode())
            return frames
        if request.skill_id == 32 and self.mechanisms is not None:
            pos_atk = self.main_position_at(now_atk)
            frames = [build_attack_result(self.character.char_id, 32, (), origin=(request.origin_x, request.origin_z)).encode()]
            seen_tids = set()
            for t in request.targets:
                if t.actor_kind == 1 and t.target_id not in seen_tids:
                    seen_tids.add(t.target_id)
                    frames.extend(self.mechanisms.apply_potion_transform(self.character.char_id, t.target_id, now_atk))
            return frames
        if request.skill_id == 33 and self.mechanisms is not None and self.mechanisms.is_transformed(self.character.char_id, now_atk):
            pos_atk = self.main_position_at(now_atk)
            frames = [build_attack_result(self.character.char_id, 33, (), origin=(pos_atk[0], pos_atk[2])).encode()]
            for t in request.targets:
                if t.actor_kind == 1 and t.target_id == self.bot_id and self.bot.alive and self.bot_hp > 0:
                    if self._in_melee_range(pos_atk, self.bot.position, 3.0):
                        self.bot_hp = max(0, self.bot_hp - 12)
                        frames.extend(self._strip_leading_swing(self._hit_frames(self.character.char_id, self.bot_id, hp=self.bot_hp, skill_id=33, origin=(pos_atk[0], pos_atk[2]), now=now_atk)))
                        break
            return frames
        if self.special is not None and hasattr(self.special, 'strike_npc'):
            npc_frames = self.special.strike_npc(self, request, now_atk)
            if npc_frames is not None:
                return npc_frames
        if self.construction is not None and request.skill_id==15:
            old_id = request.targets[0].target_id if request.targets else None
            node = self.construction.nodes.get(old_id)
            frames=list(self.construction.strike(self.character.char_id,self.main_loadout,request,
                self.main_position_at(self.now_ms()),self.now_ms(),self._in_melee_range,
                carrying=self.harvest.carried_for(self.character.char_id) is not None,actor_camp=self.camp))
            if node is not None and old_id != node.npc.instance_id:
                self._replace_construction_object(old_id, node.npc)
            if self.gameplay and frames and any(f[:2] == b'\x09\x00' for f in frames):
                try:
                    from server.myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        EFFECT_RESOURCE_SPAWN_B,
                        encode_npc_build_progress,
                        encode_object_effect,
                    )
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        EFFECT_RESOURCE_SPAWN_B,
                        encode_npc_build_progress,
                        encode_object_effect,
                    )
                for f in list(frames):
                    if f[:2] == b'\x09\x00' and len(f) >= 10:
                        tid = int.from_bytes(f[2:6], 'little')
                        thp = int.from_bytes(f[6:10], 'little')
                        frames.append(encode_object_effect(2, tid, EFFECT_HIT_OR_DEATH))
                        frames.append(encode_npc_build_progress(tid, thp))
                        if thp == 0:
                            frames.append(encode_object_effect(2, tid, EFFECT_RESOURCE_SPAWN_B))
            if frames and self.special is not None and hasattr(self.special, 'on_construction_frames'):
                frames.extend(self.special.on_construction_frames(old_id, node, frames))
            return frames
        if (self.harvest is not None and request.skill_id in (13,14)
                and not any(t.actor_kind==1 for t in request.targets)):
            now = self.now_ms()
            self.main_position = self.main_position_at(now)
            effective_request = request
            if self.gameplay and not request.targets and self.harvest.carried_for(self.character.char_id) is None:
                resolved_id = self._resolve_harvest_target(self.main_position)
                if resolved_id is not None:
                    try:
                        from server.myhero_combat_codec import SkillReleaseTarget
                    except ModuleNotFoundError:
                        from myhero_combat_codec import SkillReleaseTarget
                    effective_request = replace(
                        request,
                        targets=(SkillReleaseTarget(target_id=resolved_id, actor_kind=2),),
                    )
            frames=list(self.harvest.strike(self.character.char_id, self.main_loadout,
                effective_request, self.main_position, now, self._in_melee_range))
            if frames and self.profession_combat is not None:self.profession_combat.clear_cast()
            if self.gameplay and frames and any(f[:2] == b'\x09\x00' for f in frames):
                try:
                    from server.myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        EFFECT_RESOURCE_SPAWN_A,
                        encode_object_effect,
                    )
                except ModuleNotFoundError:
                    from myhero_battle_vfx_codec import (
                        EFFECT_HIT_OR_DEATH,
                        EFFECT_RESOURCE_SPAWN_A,
                        encode_object_effect,
                    )
                stage_swapped = any(x[:2] == b'\x04\x06' for x in frames)
                # Emit native EffectLoctor.json effect 1 (NPC_ziyuan_caikuang) on every harvest hit,
                # plus effect 11 (NPC_ziyuan_chusheng / NPC_kuangdui_xiaoshi) on ore stage break / tree fell.
                for f in list(frames):
                    if f[:2] == b'\x09\x00' and len(f) >= 10:
                        tid = int.from_bytes(f[2:6], 'little')
                        frames.append(encode_object_effect(2, tid, EFFECT_HIT_OR_DEATH))
                        if stage_swapped:
                            frames.append(encode_object_effect(2, tid, EFFECT_RESOURCE_SPAWN_A))
                stats = (
                    self.shared_world.ensure_player_stats(self.character.char_id)
                    if self.shared_world is not None
                    else self._local_stats
                )
                stats["harvest"] += 1
            if frames and self.special is not None and hasattr(self.special, 'on_harvest_frames'):
                frames.extend(self.special.on_harvest_frames(effective_request, frames))
            return frames
        if self.profession_combat is not None:
            return self.profession_combat.immediate(request)
        if (request.skill_id not in self.main_loadout.skill_ids
                or request.skill_id not in WARRIOR_MELEE or request.skill_level != 1):
            raise CombatCodecError('skill is not implemented for the current profession')
        if not all(math.isfinite(n) for n in (request.origin_x, request.origin_z)):
            raise CombatCodecError('skill origin must be finite')
        now = self.now_ms()
        self.main_position = self.main_position_at(now)
        if math.hypot(request.origin_x-self.main_position[0],
                      request.origin_z-self.main_position[2]) > 5.0:
            raise CombatCodecError('skill origin does not match current actor position')
        radius, cooldown, damage = WARRIOR_MELEE[request.skill_id]
        if (now < self._main_global_ready or
                now-self._last_main_attack.get(request.skill_id, -cooldown) < cooldown):
            return []
        self._last_main_attack[request.skill_id] = now
        self._main_global_ready = now + cooldown
        origin = (self.main_position[0], self.main_position[2])
        target_selected = any(t.target_id == self.bot_id and t.actor_kind == ACTOR_KIND_CHARACTER
                              for t in request.targets)
        if (self.bot_hp > 0 and target_selected and
                self._in_melee_range(self.main_position, self.bot.position, radius)):
            self.bot_hp = max(0, self.bot_hp-damage)
            frames = self._hit_frames(self.character.char_id, self.bot_id,
                hp=self.bot_hp, skill_id=request.skill_id, origin=origin, now=now)
            if self.bot_hp == 0:
                self.bot.alive = False
            return frames
        return [build_attack_result(self.character.char_id, request.skill_id,
                                    defender_ids=(), origin=origin).encode()]

    def poll(self):
        if not self.active or self.closed:
            return []
        now = self.now_ms()
        if self.cake is not None:return self.cake.poll(now)
        is_world_owner = (self.shared_world is None) or self.shared_world.is_owner(self.character.char_id)
        frames=[]
        if self._pending_rest_clear:
            frames.extend(self._pending_rest_clear)
            self._pending_rest_clear.clear()
        if self._pending_terrain_frames:
            frames.extend(self._pending_terrain_frames)
            self._pending_terrain_frames.clear()
        # Tick incoming PvP debuffs (burn DOT, stun/freeze expiry, ice slow speed sync) on this player.
        if self.incoming_buffs and self.main_hp > 0:
            try:
                from server.myhero_respawn_codec import DelBuffFrame
                from server.myhero_profession_skill_codec import SkillEffectResultFrame, SkillEffectTargetEntry
            except ModuleNotFoundError:
                from myhero_respawn_codec import DelBuffFrame
                from myhero_profession_skill_codec import SkillEffectResultFrame, SkillEffectTargetEntry
            pos_now = self.main_position_at(now)
            for sid, buff in tuple(self.incoming_buffs.items()):
                if self.main_hp <= 0:
                    self.incoming_buffs.pop(sid, None)
                    continue
                if now >= buff.expires:
                    frames.append(DelBuffFrame(self.character.char_id, sid).encode())
                    self.incoming_buffs.pop(sid, None)
                elif buff.burn and now >= buff.next_tick:
                    burn_dmg = max(5, 5 + int(buff.level))
                    applied_burn, new_hp = self.apply_incoming_damage(burn_dmg, now, frames=frames)
                    if applied_burn > 0:
                        caster_id = getattr(buff, 'caster_id', self.character.char_id)
                        frames.append(
                            SkillEffectResultFrame(
                                caster_id, 1, buff.skill_id, buff.level,
                                (SkillEffectTargetEntry(self.character.char_id, 1),),
                            ).encode()
                        )
                        hit = self._hit_frames(
                            caster_id, self.character.char_id,
                            hp=new_hp, skill_id=buff.skill_id,
                            origin=(pos_now[0], pos_now[2]), now=now,
                            defender_session=self,
                        )
                        frames.extend(self._strip_leading_swing(hit))
                    if sid in self.incoming_buffs and self.main_hp > 0:
                        self.incoming_buffs[sid] = replace(buff, next_tick=now + 1000)
            slowed_now = any(sid in range(339, 344) or sid in (1503, 1013) for sid in self.incoming_buffs)
            if slowed_now != self._ice_slowed:
                self._ice_slowed = slowed_now
                self._apply_speed_sync(pos_now, now, frames)
        if self.special is not None and is_world_owner:
            frames.extend(self.special.poll(now))
            if not self.active:return frames
            if self.map_id==401 and not self.special.combat_ready:return frames
        if self.gameplay and self.map_id!=401 and is_world_owner and now//1000>=self.end_time_sec:
            if self.mode_type == 7 and self.special is not None and hasattr(self.special, 'settle_winner'):
                return self.finish(self.special.settle_winner())
            blue,red=self.team_lives[1],self.team_lives[2]
            return self.finish(0 if blue==red else 1 if blue>red else 2)
        frames.extend(self._respawn_due(now))
        # Idle self-heal (native status 11 = 待机回血 / State_Base_Rest) after 5s stillness (3s with Suite 3070).
        rest_threshold_ms = 3000 if self.equip_profile.fast_idle_regen_multiplier > 1.0 else 5000
        if (self.gameplay and self.mode_type != 4 and 0 < self.main_hp < self.main_max_hp
                and (self.harvest is None or self.harvest.carried_for(self.character.char_id) is None)):
            if not self._resting and now - self._last_main_action_ms >= rest_threshold_ms:
                try:
                    from server.myhero_respawn_codec import AddBuffFrame
                except ModuleNotFoundError:
                    from myhero_respawn_codec import AddBuffFrame
                self._resting = True
                self._next_rest_heal_ms = now + 1000
                frames.append(AddBuffFrame(self.character.char_id, 11, self.character.char_id).encode())
                if self.equip_profile.fast_idle_regen_multiplier > 1.0:
                    frames.append(AddBuffFrame(self.character.char_id, 3071, self.character.char_id).encode())
            elif self._resting and now >= self._next_rest_heal_ms:
                try:
                    from server.myhero_combat_codec import CharacterHpSyncFrame
                    from server.myhero_respawn_codec import DelBuffFrame
                except ModuleNotFoundError:
                    from myhero_combat_codec import CharacterHpSyncFrame
                    from myhero_respawn_codec import DelBuffFrame
                heal_tick = max(5, int(round(5 * self.equip_profile.fast_idle_regen_multiplier)))
                self.main_hp = min(self.main_max_hp, self.main_hp + heal_tick)
                frames.append(CharacterHpSyncFrame(self.character.char_id, self.main_max_hp, self.main_hp).encode())
                if self.main_hp >= self.main_max_hp:
                    self._resting = False
                    frames.append(DelBuffFrame(self.character.char_id, 11).encode())
                else:
                    self._next_rest_heal_ms = now + 1000
        elif self._resting and (self.main_hp <= 0 or self.main_hp >= self.main_max_hp):
            try:
                from server.myhero_respawn_codec import DelBuffFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import DelBuffFrame
            self._resting = False
            frames.append(DelBuffFrame(self.character.char_id, 11).encode())
        # Native Suite 3080 (看灰机 -> 3081 tree disguise while standing still) + 3110 Cover stealth sync
        if self.gameplay and self.mode_type != 4 and self.main_hp > 0:
            frames.extend(self.check_idle_tree_disguise(now))
            hidden_now = self.is_hidden_on_minimap()
            if hidden_now and not self._minimap_hidden_fx_active:
                self._minimap_hidden_fx_active = True
                if 3110 not in self.equip_profile.active_buff_ids:
                    try:
                        from server.myhero_respawn_codec import AddBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import AddBuffFrame
                    frames.append(AddBuffFrame(self.character.char_id, 3110, self.character.char_id).encode())
            elif not hidden_now and self._minimap_hidden_fx_active:
                self._minimap_hidden_fx_active = False
                if 3110 not in self.equip_profile.active_buff_ids:
                    try:
                        from server.myhero_respawn_codec import DelBuffFrame
                    except ModuleNotFoundError:
                        from myhero_respawn_codec import DelBuffFrame
                    frames.append(DelBuffFrame(self.character.char_id, 3110).encode())
        if self._weapon_pick_clear_at and now >= self._weapon_pick_clear_at:
            frames.extend(self._flush_weapon_pick_carry())
        # Wave 15 + Suite 3060: Deathline/Lava hazards (with terrain immunity), fire-ignite, coin/exp proximity & timed bomb detonations.
        if self.mechanisms is not None and self.gameplay and self.mode_type != 4:
            if self.main_hp > 0:
                pos_mech = self.main_position_at(now)
                hazard, hdmg = self.mechanisms.check_hazard(
                    self.character.char_id,
                    pos_mech,
                    now,
                    immune_terrain=self.equip_profile.immune_terrain_hazard,
                )
                if hazard is not None and hdmg > 0:
                    self.main_hp = max(0, self.main_hp - hdmg)
                    hit = self._hit_frames(
                        self.character.char_id, self.character.char_id,
                        hp=self.main_hp, skill_id=37,
                        origin=(pos_mech[0], pos_mech[2]), now=now,
                        defender_session=self,
                    )
                    frames.extend(hit[1:])
                if self.main_hp > 0:
                    prox_frames, prox_rewards = self.mechanisms.observe_player_position(
                        self.character.char_id, pos_mech, now
                    )
                    frames.extend(prox_frames)
                    if prox_rewards.get("coins", 0) > 0 or prox_rewards.get("exp", 0) > 0:
                        frames.extend(
                            self._apply_mechanism_pickup_rewards(
                                coins=int(prox_rewards.get("coins", 0)),
                                exp=int(prox_rewards.get("exp", 0)),
                            )
                        )
            if is_world_owner:
                mech_frames, detonated = self.mechanisms.poll(now)
                frames.extend(mech_frames)
                for bomb in detonated:
                    explode_skill = 31 if bomb.base_id in (16003, 16010, 16011, 16012, 16013, 16014, 16015) else 30
                    targets = list(self.shared_world.sessions.values()) if self.shared_world is not None else [self]
                    owner = (
                        self.shared_world.sessions.get(bomb.owner_char_id)
                        if self.shared_world is not None
                        else (self if bomb.owner_char_id == self.character.char_id else None)
                    )
                    for peer in targets:
                        if not peer.active or peer.closed or peer.main_hp <= 0:
                            continue
                        if peer.character.char_id != bomb.owner_char_id:
                            if owner is not None:
                                if owner.is_ally(peer):
                                    continue
                            elif self.mode_type != 2 and peer.camp == bomb.camp:
                                continue
                        ppos = peer.main_position_at(now)
                        if math.hypot(ppos[0] - bomb.position[0], ppos[2] - bomb.position[2]) <= bomb.radius:
                            applied_b, new_hp = peer.apply_incoming_damage(bomb.damage, now, frames=frames)
                            if applied_b > 0:
                                hit = self._hit_frames(
                                    bomb.owner_char_id, peer.character.char_id,
                                    hp=new_hp, skill_id=explode_skill,
                                    origin=(bomb.position[0], bomb.position[2]), now=now,
                                    defender_session=peer,
                                )
                                frames.extend(self._strip_leading_swing(hit))
                    if self.enable_bot and self.bot.alive and self.bot_hp > 0:
                        if math.hypot(self.bot.position[0] - bomb.position[0], self.bot.position[2] - bomb.position[2]) <= bomb.radius:
                            self.bot_hp = max(0, self.bot_hp - bomb.damage)
                            hit = self._hit_frames(
                                bomb.owner_char_id, self.bot_id,
                                hp=self.bot_hp, skill_id=explode_skill,
                                origin=(bomb.position[0], bomb.position[2]), now=now,
                            )
                            frames.extend(self._strip_leading_swing(hit))
                    if (owner is not None and explode_skill == 31
                            and hasattr(self.special, 'on_little_bomb_explode')):
                        frames.extend(self.special.on_little_bomb_explode(owner, bomb, now))
        # Expire temporary Suite speed boost (3031/3045) and invuln (8/3043) cleanly.
        if self._suite_speed_until_ms and now >= self._suite_speed_until_ms:
            self._suite_speed_until_ms = 0
            expired_spd_bid = self._suite_speed_buff_id
            self._suite_speed_buff_id = 0
            if expired_spd_bid:
                try:
                    from server.myhero_respawn_codec import DelBuffFrame
                except ModuleNotFoundError:
                    from myhero_respawn_codec import DelBuffFrame
                frames.append(DelBuffFrame(self.character.char_id, expired_spd_bid).encode())
            if self.main_hp > 0:
                self._apply_speed_sync(self.main_position_at(now), now, frames)
        if self._suite_invuln_until_ms and now >= self._suite_invuln_until_ms:
            self._suite_invuln_until_ms = 0
            expired_inv_bid = self._suite_invuln_buff_id
            self._suite_invuln_buff_id = 0
            if expired_inv_bid:
                try:
                    from server.myhero_respawn_codec import DelBuffFrame
                except ModuleNotFoundError:
                    from myhero_respawn_codec import DelBuffFrame
                frames.append(DelBuffFrame(self.character.char_id, expired_inv_bid).encode())
        if self._suite_flame_until_ms and now >= self._suite_flame_until_ms:
            self._suite_flame_until_ms = 0
            try:
                from server.myhero_respawn_codec import DelBuffFrame
            except ModuleNotFoundError:
                from myhero_respawn_codec import DelBuffFrame
            frames.append(DelBuffFrame(self.character.char_id, 3042).encode())
        # Timed watchtower capture (3s hold), friendly watchtower HP healing (+10 HP/s), and portal teleports.
        if self.construction is not None and is_world_owner and self.gameplay and self.mode_type != 4:
            all_sessions = (
                list(self.shared_world.sessions.values())
                if self.shared_world is not None
                else [self]
            )
            frames.extend(
                self.construction.poll_watchtowers(
                    all_sessions, now, gameplay=self.gameplay, map_id=self.map_id
                )
            )
        if self.factories is not None and is_world_owner:frames.extend(self.factories.sync(now))
        if self.profession_combat is not None:
            frames.extend(self.profession_combat.poll(now))
            if not self.active:return frames
        if self.harvest is not None and is_world_owner:
            frames.extend(self.harvest.poll(now))
        if is_world_owner:
            for obj_id, (deadline, weapon) in tuple(self._weapon_refresh_at.items()):
                if now >= deadline:
                    self.ground_weapons[obj_id] = weapon
                    frames.append(weapon[2])
                    try:
                        from server.myhero_battle_vfx_codec import encode_object_effect, EFFECT_RESOURCE_SPAWN_A
                    except ModuleNotFoundError:
                        from myhero_battle_vfx_codec import encode_object_effect, EFFECT_RESOURCE_SPAWN_A
                    frames.append(encode_object_effect(OBJECT_KIND_NON_CHARACTER, obj_id, EFFECT_RESOURCE_SPAWN_A))
                    del self._weapon_refresh_at[obj_id]
        self.main_position = self.main_position_at(now)
        if self.main_hp>0:
            frames.extend(self._sync_terrain(self.character.char_id,self.main_position,now))
        if not self.enable_bot:
            return frames
        if self.bot_hp>0:
            frames.extend(self._sync_terrain(self.bot_id,self.bot.position,now))
        controlled=self.profession_combat is not None and self.profession_combat.bot_controlled(now)
        if controlled:
            self.bot._last_tick=now
            return frames
        for action in self.bot.step(now, target_id=self.character.char_id,
                                    target_position=self.main_position,
                                    target_alive=self.main_hp>0, walk_step=self.ground.walk_step):
            if action.kind in ('move','stop'):
                raw = encode_bot_walk(actor_id=self.bot_id,start=action.start,target=action.target,
                                      yaw=action.yaw,timestamp_ms=action.timestamp_ms)
                # Keep the simulation on coordinates the native reader can represent.
                self.bot.position = decode_movement_response(raw).target_position
                frames.append(raw)
            elif action.kind == 'attack':
                if (not self.loadout_initialized or now < self._bot_attack_ready
                        or self.main_hp <= 0 or self.bot_hp <= 0):
                    continue
                if not self._in_melee_range(self.bot.position, self.main_position, 4.):
                    continue
                if self.map_id == 401 and self.special is not None:
                    frames.extend(self._hit_frames(self.bot_id, self.character.char_id,
                        hp=self.main_hp, skill_id=36, now=now,
                        origin=(self.bot.position[0], self.bot.position[2])))
                    continue
                applied_bot, new_hp = self.apply_incoming_damage(WARRIOR_MELEE[3][2], now, frames=frames)
                if applied_bot <= 0:
                    continue
                self._touch_main_action(now)
                if self._pending_rest_clear:
                    frames.extend(self._pending_rest_clear)
                    self._pending_rest_clear.clear()
                frames.extend(self._hit_frames(self.bot_id, self.character.char_id,
                    hp=new_hp, skill_id=3, now=now,
                    origin=(self.bot.position[0], self.bot.position[2])))
                if self.main_hp == 0:
                    self.main_motion = None
        return frames

    def close(self):
        if self.cake is not None:self.cake.close()
        self.closed = True
        self.active = False
        self._respawn_at.clear()
        self._weapon_pick_clear_at = 0
        self._pending_weapon_equip = None
        self._knight_sprint_until_ms = 0
        self._knight_sprint_mult = 1.0
        self._knight_sprint_buff_id = 0
        if self.profession_combat is not None:self.profession_combat.close()
        if self.shared_world is not None:
            self._last_close_frames = self.shared_world.close_session(self)
            return
        if self.special is not None:self.special.close()
        self.ground_weapons.clear()
        self._weapon_refresh_at.clear()
        if self.harvest is not None:
            self.harvest.close()
        if self.construction is not None:self.construction.close()
        if self.factories is not None:self.factories.close()


# Per-profession combat profile: (profession_id, profession_level) -> (base_hp, speed_mult, atk_mult, def_dmg_scale)
# Villager (1, 1) keeps the native 100 HP (3-heart) baseline plus the +20% villager weapon speed boost;
# Warrior/Knight gain high HP & armor mitigation; ranged/mage classes vary HP, speed, and damage.
PROFESSION_BASE_STATS: dict[tuple[int, int], tuple[int, float, float, float]] = {
    (1, 1): (100, 1.20, 1.00, 1.00),  # 村民 (农民武器加速 +20%)
    (2, 1): (115, 1.00, 1.00, 0.95),  # 工人
    (2, 2): (110, 1.02, 1.15, 0.95),  # 投弹手
    (3, 1): (160, 0.96, 1.10, 0.85),  # 战士
    (3, 2): (185, 1.00, 1.20, 0.80),  # 骑士
    (4, 1): (105, 1.06, 1.05, 1.00),  # 弓箭手
    (4, 2): (110, 1.04, 1.20, 0.95),  # 火枪手
    (5, 1): (95,  1.02, 1.25, 1.05),  # 火法
    (5, 2): (100, 1.02, 1.15, 1.00),  # 冰法
    (6, 1): (110, 1.02, 0.95, 0.95),  # 牧师
    (6, 2): (115, 1.02, 1.10, 0.95),  # 祭祀
}
