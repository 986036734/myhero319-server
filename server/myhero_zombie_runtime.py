"""A bounded solo zombie match: bot mother, hit infection, original 240s rounds.

Mother selection, damage, inter-round delay and round wins are local policy.
Original ProfessionLevel 51/1, weapon22 and skill36 drive the native model.
"""
from dataclasses import replace
import time
try:
    from server import myhero_special_modes_codec as wire
    from server.myhero_battle_vfx_codec import encode_zombie_result_ui, encode_zombie_role_banner
    from server.myhero_loadout_codec import LoadoutPreset,WARRIOR_L1_PRESET,build_actor_loadout_frames,SkillRemoveCommand
    from server.myhero_combat_codec import CharacterHpSyncFrame
    from server.myhero_respawn_codec import build_respawn_sequence,FreshUserPosFrame
except ModuleNotFoundError:
    import myhero_special_modes_codec as wire
    from myhero_battle_vfx_codec import encode_zombie_result_ui, encode_zombie_role_banner
    from myhero_loadout_codec import LoadoutPreset,WARRIOR_L1_PRESET,build_actor_loadout_frames,SkillRemoveCommand
    from myhero_combat_codec import CharacterHpSyncFrame
    from myhero_respawn_codec import build_respawn_sequence,FreshUserPosFrame

# 5 verified Zombie evolution forms (Zombierole_01..05.jbo) & 4 exclusive zombie weapons
ZOMBIE_EVOLUTION_STAGES: tuple[dict[str, object], ...] = (
    {"stage": 1, "name": "local_zombie_1", "role_jbo": "Zombierole_01.jbo", "weapon_id": 22, "weapon_jbo": "", "max_hp": 100, "skills": (36,)},
    {"stage": 2, "name": "local_zombie_2", "role_jbo": "Zombierole_02.jbo", "weapon_id": 23, "weapon_jbo": "weapon_zombierole4_wood.jbo", "max_hp": 140, "skills": (36, 101)},
    {"stage": 3, "name": "local_zombie_3", "role_jbo": "Zombierole_03.jbo", "weapon_id": 24, "weapon_jbo": "weapon_zombierole3_sword.jbo", "max_hp": 180, "skills": (36, 101, 102)},
    {"stage": 4, "name": "local_zombie_4", "role_jbo": "Zombierole_04.jbo", "weapon_id": 25, "weapon_jbo": "weapon_zombierole4_sword.jbo", "max_hp": 220, "skills": (36, 101, 102, 103)},
    {"stage": 5, "name": "local_zombie_5", "role_jbo": "Zombierole_05.jbo", "weapon_id": 26, "weapon_jbo": "weapon_zombierole5_dagger.jbo", "max_hp": 260, "skills": (36, 101, 102, 103)},
)


class ZombieRuntime:
    def __init__(self,session,weapon,rounds):
        if rounds not in (5,8,13):raise ValueError('zombie round count is outside GameMap')
        self.s=session;self.total_rounds=rounds;self.round=1;self.wins={1:0,2:0};self.wait_until=0
        self.ready_at=session.now_ms()+10000;self.end_at=self.ready_at+240000
        self.infected=False;self.bot_infected=False
        self.dead_bot=False
        self._default_weapon_jbo = weapon['jbo']
        self.zombie=LoadoutPreset('local_zombie_1',51,1,22,weapon['jbo'],0,'',(36,))
        self.evolution_stage: dict[int, int] = {}

    def preset_for_stage(self, stage: int) -> tuple[LoadoutPreset, int]:
        idx = max(1, min(len(ZOMBIE_EVOLUTION_STAGES), int(stage))) - 1
        spec = ZOMBIE_EVOLUTION_STAGES[idx]
        wjbo = str(spec["weapon_jbo"]) or self._default_weapon_jbo
        preset = LoadoutPreset(
            str(spec["name"]), 51, idx + 1, int(spec["weapon_id"]), wjbo, 0, "", tuple(spec["skills"])
        )
        return preset, int(spec["max_hp"])

    def evolve_zombie(self, target_sess, stage: int) -> list[bytes]:
        """Promote a zombie actor through native stages 1..5 (Zombierole_01..05 + 4 zombie weapons)."""
        cid = target_sess.character.char_id
        preset, max_hp = self.preset_for_stage(stage)
        prev = target_sess.main_loadout.skill_ids if target_sess.main_loadout else ()
        frames = self._apply_session_loadout(target_sess, preset, previous=prev)
        frames.append(CharacterHpSyncFrame(cid, max_hp, max_hp).encode())
        target_sess.main_loadout = preset
        target_sess.main_max_hp = max_hp
        target_sess.main_hp = max_hp
        self.evolution_stage[cid] = max(1, min(5, int(stage)))
        return frames

    @property
    def combat_ready(self):return self.bot_infected and not self.wait_until

    def _wire_ts(self, target_ms: int, now_ms: int | None = None) -> int:
        """Convert monotonic session deadline ms to server Unix epoch seconds (EngineCore 0x1007c660)."""
        cur = self.s.now_ms() if now_ms is None else int(now_ms)
        rem_sec = max(0, (int(target_ms) - cur + 999) // 1000)
        return int(time.time()) + rem_sec

    def initial_frames(self):
        end_ts = self._wire_ts(self.end_at)
        ready_ts = self._wire_ts(self.ready_at)
        return [wire.BattleModeTimerInitS2C(end_ts, ready_ts, self.round, 0).encode(),
                wire.ZombieReadyCountdownS2C(ready_ts).encode()]

    def hot_join_frames(self, char_id: int, remaining_sec: int) -> list[bytes]:
        _ = (char_id, remaining_sec)
        end_ts = self._wire_ts(self.end_at)
        ready_ts = self._wire_ts(self.ready_at)
        # Note: S2C 04/57 (0x100b663d) has reversed order vs 04/35: (ready_end_time_sec, end_time_sec, flag)
        return [
            wire.BattleModeTimerInitS2C(end_ts, ready_ts, self.round, 0).encode(),
            wire.ZombieRoundSyncS2C(ready_ts, end_ts, 1 if self.combat_ready else 0).encode(),
        ]

    def loadout(self,actor,preset,*,main=False,previous=()):
        frames=build_actor_loadout_frames(actor,preset,is_main_player=main,include_shield=True)
        if main:
            remove=[SkillRemoveCommand(sid).encode() for sid in previous if sid not in preset.skill_ids]
            frames=frames[:-1]+remove+frames[-1:]
        return frames

    def end_round(self,winner,now,*,bot_dead=False):
        if self.wait_until:return []
        frames=[]
        scores=dict(self.wins);scores[winner]+=1
        result_ui = encode_zombie_result_ui(winner, scores[1], scores[2])
        if self.round>=self.total_rounds:
            outcome=0 if scores[1]==scores[2] else max(scores,key=scores.get)
            frames=[result_ui, *self.s.finish(outcome)]
        else:
            next_ts = self._wire_ts(now + 3000, now)
            frames=[result_ui, wire.ZombieRoundSyncS2C(next_ts, next_ts, 0).encode()]
        self.wins=scores;self.wait_until=now+3000;self.s._respawn_at.clear();self.dead_bot=bot_dead
        if self.s.shared_world is not None:
            self.s.shared_world.zombie_round_wins = {"human": scores[1], "zombie": scores[2]}
        self.s.bot.alive=False
        return frames

    def infect(self,now):
        if self.infected or not self.combat_ready:return []
        frames=self.loadout(self.s.character.char_id,self.zombie,main=True,previous=self.s.main_loadout.skill_ids)
        frames.append(CharacterHpSyncFrame(self.s.character.char_id,100,100).encode())
        frames.append(encode_zombie_role_banner(self.s.character.char_id, 2))
        self.s.main_loadout=self.zombie;self.s.main_hp=100;self.infected=True;self.s.zombie_infected=True
        self.s.profession_combat.clear_cast()
        return [*frames,*self.end_round(2,now)]

    def _apply_session_loadout(self, target_sess, preset, previous=()):
        """Return world-safe loadout frames (07/0c + 04/24), routing 08/03 & 08/04 only to target_sess."""
        cid = target_sess.character.char_id
        full = self.loadout(cid, preset, main=True, previous=previous)
        if target_sess is self.s:
            return full
        public = [f for f in full if f[:2] not in (b"\x08\x03", b"\x08\x04")]
        personal = [f for f in full if f[:2] in (b"\x08\x03", b"\x08\x04")]
        if personal:
            target_sess._pending_terrain_frames.extend(personal)
        return public

    def infect_session(self, target_sess, now):
        """Infect a human survivor in multiplayer Zombie mode."""
        if target_sess.zombie_infected or not self.combat_ready:
            return []
        frames = self._apply_session_loadout(target_sess, self.zombie, previous=target_sess.main_loadout.skill_ids)
        frames.append(CharacterHpSyncFrame(target_sess.character.char_id, 100, 100).encode())
        frames.append(encode_zombie_role_banner(target_sess.character.char_id, 2))
        target_sess.main_loadout = self.zombie
        target_sess.main_hp = 100
        target_sess.zombie_infected = True
        if target_sess is self.s:
            self.infected = True
        if target_sess.profession_combat is not None:
            target_sess.profession_combat.clear_cast()
        # End round for Zombies if zero uninfected humans remain.
        if self.s.shared_world is not None:
            survivors = [
                sess for sess in self.s.shared_world.sessions.values()
                if sess.active and not sess.closed and not sess.zombie_infected
            ]
            if not survivors:
                frames.extend(self.end_round(2, now))
        return frames

    def poll(self,now):
        if self.wait_until:
            if now<self.wait_until:return []
            self.round+=1;self.wait_until=0;self.infected=False;self.bot_infected=False
            self.ready_at=now+10000;self.end_at=self.ready_at+240000
            frames=[]
            sessions = (
                list(self.s.shared_world.sessions.values())
                if self.s.shared_world is not None
                else [self.s]
            )
            for sess in sessions:
                sess.zombie_infected = False
                cid = sess.character.char_id
                pos = sess.main_spawn
                if sess.main_hp <= 0:
                    frames.extend(build_respawn_sequence(cid, max_hp=100, pos_x=pos[0], pos_z=pos[2]))
                else:
                    frames.extend([CharacterHpSyncFrame(cid, 100, 100).encode(), FreshUserPosFrame(cid, pos[0], pos[2]).encode()])
                frames.extend(self._apply_session_loadout(sess, WARRIOR_L1_PRESET, previous=sess.main_loadout.skill_ids))
                sess.main_loadout = WARRIOR_L1_PRESET
                sess.main_hp = 100
                sess.main_position = sess.main_spawn
                sess.main_motion = None
                if sess.profession_combat is not None:
                    sess.profession_combat.ready_at = 0
                    sess.profession_combat.close()
            if self.s.enable_bot:
                pos = self.s.bot_spawn
                if self.dead_bot:
                    frames.extend(build_respawn_sequence(self.s.bot_id, max_hp=100, pos_x=pos[0], pos_z=pos[2]))
                else:
                    frames.extend([CharacterHpSyncFrame(self.s.bot_id, 100, 100).encode(), FreshUserPosFrame(self.s.bot_id, pos[0], pos[2]).encode()])
                frames.extend(self.loadout(self.s.bot_id, WARRIOR_L1_PRESET, main=False, previous=(36,)))
                self.s.bot_hp = 100
                self.s.bot.position = self.s.bot_spawn
                self.s.bot.alive = False
            return [*frames,*self.initial_frames()]
        if not self.bot_infected and now>=self.ready_at:
            frames = []
            if self.s.enable_bot:
                frames.extend(build_actor_loadout_frames(self.s.bot_id,self.zombie))
                self.s.bot.alive=True;self.s.bot._last_tick=now
            elif self.s.shared_world is not None and len(self.s.shared_world.sessions) >= 2:
                # Multiplayer --no-battle-bot: promote the last human in room to Mother Zombie!
                mother = list(self.s.shared_world.sessions.values())[-1]
                frames.extend(
                    self._apply_session_loadout(mother, self.zombie, previous=mother.main_loadout.skill_ids)
                )
                frames.append(encode_zombie_role_banner(mother.character.char_id, 2))
                mother.main_loadout = self.zombie
                mother.zombie_infected = True
            frames.append(wire.ZombieRoundSyncS2C(self._wire_ts(self.ready_at, now), self._wire_ts(self.end_at, now), 1).encode())
            self.bot_infected=True
            return frames
        if self.s.shared_world is None and self.s.main_hp<=0:return self.end_round(2,now)
        if now>=self.end_at:return self.end_round(1,now)
        return []

    def close(self):self.wait_until=0
