"""Wave 32 multiplayer skill targeting, beam lifecycle, Brawl & Zombie mode tests.

Covers deterministic skill targeting & combat invariants across SharedBattleWorld:
1. Priest Heal Beam (38) & Healing Ring (10): lock, switch, cancel, unlock, out-of-range
   (horizontal & vertical), stun interruption, target death cleanup, never healing enemies.
2. Dark Priest Life Drain (39) & melee skills: lock, switch, retargeting without wrong-target
   damage, cancel, unlock, out-of-range, multi-caster 345 sharing, sustained >10s refresh,
   invulnerable target handling, no silent drain fallback when lock is invalid.
3. Mid-beam faction/camp changes (both Heal 38 and Drain 39).
4. Brawl / FFA mode (mode_type == 2): shared camp never causes ally healing; drain & bombs hit.
5. Zombie mode (map_id == 401): cross-camp human healing, infection stops heal beams & preserves
   S2C 07/0c ProfessionSync on Skill 102, per-session zombie weapon lock, Zombie 103 healing rules.
6. Duplicate settlement guards (repeated poll same tick, follow-up 08/01 after 08/18 missile,
   duplicate target entries in Skill 33 and Warrior 4).
"""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import (
    ACTOR_KIND_CHARACTER,
    SkillReleaseRequest,
    SkillReleaseTarget,
)
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_profession_combat import Buff, SkillCastError
from server.myhero_profession_skill_codec import ReleaseMissileRequest
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_world_pickup_codec import (
    CarryPickupRequestCommand,
    OBJECT_KIND_NON_CHARACTER,
    WorldPickupCodecError,
)


ROOT = Path(__file__).resolve().parent.parent
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_world(
    specs: list[tuple[int, str, int]],
    *,
    map_id: int = 501,
    mode_type: int | None = None,
    enable_bot: bool = False,
):
    """Create a multi-session SharedBattleWorld on a controlled clock."""
    special = SpecialModeAssets(SPECIAL_PROFILES)
    ground = special.grounds.get(map_id) or BattleGround.load(
        COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
    )
    layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
    if layout.map_id != map_id:
        layout = BattleWorldLayout(map_id, layout.objects, layout.policy, layout.source_sha256)
    clock = [50_000]
    sessions: list[LocalBattleSession] = []
    sw = None
    for idx, (cid, name, camp) in enumerate(specs):
        s = LocalBattleSession(
            CharacterRecord(char_id=cid, char_name=name, sex=1, level=20),
            map_id=map_id,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=camp,
            special_assets=special,
            enable_bot=enable_bot if idx == 0 else False,
            shared_world=sw,
        )
        if mode_type is not None:
            s.mode_type = mode_type
        s.now_ms = lambda: clock[0]
        if sw is None:
            sw = SharedBattleWorld(100, s)
        s.map_loaded(map_id)
        s.scene_ready()
        s.loadout_initialized = True
        sessions.append(s)
    return sessions, clock, sw


def _place(sess: LocalBattleSession, x: float, z: float, y_offset: float = 0.0) -> None:
    base_y = sess.main_position[1]
    sess.main_position = (float(x), float(base_y + y_offset), float(z))
    sess.main_motion = None


class Wave32SkillTargetingMultiplayerTests(unittest.TestCase):
    def test_01_heal_beam_lock_switch_cancel_range_stun_death_and_no_enemy_heal(self) -> None:
        (priest, ally_a, ally_b, enemy), clock, _sw = _make_world(
            [(8001, "Priest", 1), (8002, "AllyA", 1), (8003, "AllyB", 1), (8004, "Enemy", 2)],
            map_id=501,
        )
        self.addCleanup(lambda: [s.close() for s in (priest, ally_a, ally_b, enemy)])
        priest.main_loadout = WEAPON_TRANSITIONS[14].loadout_preset  # Priest (8, 38, 10)
        enemy.main_loadout = WEAPON_TRANSITIONS[11].loadout_preset   # Warrior (3, 4)

        _place(priest, -40.0, 0.0)
        _place(ally_a, -38.0, 0.0)
        _place(ally_b, -36.0, 0.0)
        _place(enemy, -37.0, 0.0)
        ally_a.main_hp = 40
        ally_b.main_hp = 40
        enemy.main_hp = 40

        # 1. Locking an enemy and casting Skill 38 must NEVER heal the enemy.
        priest.profession_combat.set_lock_target(1, enemy.character.char_id)
        with self.assertRaises(SkillCastError) as ctx:
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(ctx.exception.code, 8)
        self.assertEqual(enemy.main_hp, 40)
        self.assertIsNone(priest.profession_combat.active_beam)

        # Explicit enemy target on Skill 38 must also fail cleanly.
        with self.assertRaises(SkillCastError) as ctx:
            priest.attack(
                SkillReleaseRequest(38, 1, -40.0, 0.0, (SkillReleaseTarget(enemy.character.char_id, 1),))
            )
        self.assertEqual(ctx.exception.code, 8)
        self.assertEqual(enemy.main_hp, 40)

        # 2. Lock AllyA -> heal + beam 344 + periodic tick (and no duplicate tick on same timestamp).
        priest.profession_combat.set_lock_target(1, ally_a.character.char_id)
        f_cast = priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(ally_a.main_hp, 50)
        self.assertIn(AddBuffFrame(8001, 344, 8002).encode(), f_cast)
        self.assertEqual(priest.profession_combat.active_beam[:2], (38, 8002))

        clock[0] += 1000
        priest.poll()
        self.assertEqual(ally_a.main_hp, 60)
        # Immediate second poll at exact same clock must NOT double-heal.
        priest.poll()
        self.assertEqual(ally_a.main_hp, 60)

        # 3. Switch lock from AllyA to AllyB -> stops AllyA beam immediately; poll heals neither before recast.
        f_sw = priest.profession_combat.set_lock_target(1, ally_b.character.char_id)
        self.assertIn(DelBuffFrame(8001, 344).encode(), f_sw)
        self.assertIsNone(priest.profession_combat.active_beam)
        clock[0] += 1500
        priest.poll()
        self.assertEqual((ally_a.main_hp, ally_b.main_hp), (60, 40))

        # Cast Skill 38 -> heals & beams AllyB.
        f_b = priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(ally_b.main_hp, 50)
        self.assertIn(AddBuffFrame(8001, 344, 8003).encode(), f_b)
        self.assertEqual(priest.profession_combat.active_beam[:2], (38, 8003))

        # 4. Cancel attack stops beam immediately.
        f_cancel = priest.profession_combat.cancel_attack()
        self.assertIn(DelBuffFrame(8001, 344).encode(), f_cancel)
        self.assertIsNone(priest.profession_combat.active_beam)
        clock[0] += 1500
        priest.poll()
        self.assertEqual(ally_b.main_hp, 50)

        # 5. Out-of-range (horizontal > 22m & vertical > 6.5m) rejects cast and breaks active beam on poll.
        priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(ally_b.main_hp, 60)
        _place(ally_b, -10.0, 0.0)  # 30m away
        clock[0] += 1000
        f_oor = priest.poll()
        self.assertIn(DelBuffFrame(8001, 344).encode(), f_oor)
        self.assertIsNone(priest.profession_combat.active_beam)
        self.assertEqual(ally_b.main_hp, 60)
        with self.assertRaises(SkillCastError):
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))

        # Vertical out-of-range (> 6.5m) also rejects cast.
        _place(ally_b, -38.0, 0.0, y_offset=8.0)
        with self.assertRaises(SkillCastError):
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))

        # 6. Stun (controlled) breaks active heal beam cleanly.
        ally_b.main_position = (-38.0, priest.main_position[1], 0.0)
        priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertIsNotNone(priest.profession_combat.active_beam)
        hp_before_stun = ally_b.main_hp
        priest.incoming_buffs[1010] = Buff(clock[0] + 3000, clock[0] + 1000, 3, 1, False, 8004)
        clock[0] += 1100
        f_stun = priest.poll()
        self.assertIn(DelBuffFrame(8001, 344).encode(), f_stun)
        self.assertIsNone(priest.profession_combat.active_beam)
        self.assertEqual(ally_b.main_hp, hp_before_stun)
        priest.incoming_buffs.clear()

        # 7. Target killed mid-beam immediately stops Priest's beam in _hit_frames.
        priest.profession_combat.set_lock_target(1, ally_a.character.char_id)
        priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(priest.profession_combat.active_beam[:2], (38, 8002))
        ally_a.main_hp = 5
        kill_frames = enemy.attack(
            SkillReleaseRequest(3, 1, -37.0, 0.0, (SkillReleaseTarget(ally_a.character.char_id, 1),))
        )
        self.assertEqual(ally_a.main_hp, 0)
        self.assertIsNone(priest.profession_combat.active_beam)
        self.assertIn(DelBuffFrame(8001, 344).encode(), kill_frames)

        # 8. AoE Healing Ring (10) heals allies & self, NEVER enemies.
        clock[0] += 1000
        priest.main_hp = 50
        ally_b.main_hp = 50
        enemy.main_hp = 50
        priest.attack(SkillReleaseRequest(10, 1, -40.0, 0.0, ()))
        self.assertEqual(priest.main_hp, 60)
        self.assertEqual(ally_b.main_hp, 60)
        self.assertEqual(enemy.main_hp, 50)

    def test_02_life_drain_and_melee_retargeting_never_hits_wrong_target_plus_multi_caster(self) -> None:
        (dp1, dp2, ally, e1, e2), clock, _sw = _make_world(
            [
                (8101, "DarkPriest1", 1),
                (8102, "DarkPriest2", 1),
                (8103, "Ally", 1),
                (8104, "Enemy1", 2),
                (8105, "Enemy2", 2),
            ],
            map_id=501,
        )
        self.addCleanup(lambda: [s.close() for s in (dp1, dp2, ally, e1, e2)])
        dp1.main_loadout = WEAPON_TRANSITIONS[19].loadout_preset  # Dark Priest (23, 39, 25)
        dp2.main_loadout = WEAPON_TRANSITIONS[19].loadout_preset

        _place(dp1, -40.0, 0.0)
        _place(dp2, -40.0, 1.0)
        _place(ally, -39.0, 0.0)
        _place(e1, -39.0, 0.0)   # 1.0m from dp1
        _place(e2, -37.5, 0.0)   # 2.5m from dp1
        dp1.main_hp = 50
        dp2.main_hp = 50

        # 1. Lock Enemy1 (1m), cast explicit melee Skill 23 targeting Enemy2 (2.5m):
        #    MUST hit ONLY Enemy2, NEVER stale locked Enemy1!
        dp1.profession_combat.set_lock_target(1, e1.character.char_id)
        e1_hp0, e2_hp0 = e1.main_hp, e2.main_hp
        dp1.attack(
            SkillReleaseRequest(23, 1, -40.0, 0.0, (SkillReleaseTarget(e2.character.char_id, 1),))
        )
        self.assertEqual(e1.main_hp, e1_hp0, "Explicit target cast must never leak damage to stale locked enemy")
        self.assertLess(e2.main_hp, e2_hp0)

        # 2. Lock Ally while Enemy1 is 1m away -> Skill 39 with empty targets must NOT drain Enemy1 or Ally!
        clock[0] += 1000
        dp1.profession_combat.set_lock_target(1, ally.character.char_id)
        ally_hp0 = ally.main_hp
        dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        self.assertEqual((e1.main_hp, ally.main_hp, dp1.main_hp), (e1_hp0, ally_hp0, 50))
        self.assertIsNone(dp1.profession_combat.active_beam)

        # 3. Lock out-of-range Enemy2 while Enemy1 is 1m away -> Skill 39 must NOT silently drain Enemy1!
        clock[0] += 1000
        _place(e2, -10.0, 0.0)  # 30m away
        dp1.profession_combat.set_lock_target(1, e2.character.char_id)
        dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        self.assertEqual((e1.main_hp, dp1.main_hp), (e1_hp0, 50))
        self.assertIsNone(dp1.profession_combat.active_beam)
        _place(e2, -37.5, 0.0)

        # 4. Lock Enemy1 -> drain starts, tick hits Enemy1, switch lock to Enemy2 stops Enemy1 beam!
        clock[0] += 1000
        dp1.profession_combat.set_lock_target(1, e1.character.char_id)
        f_d1 = dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        self.assertLess(e1.main_hp, e1_hp0)
        self.assertEqual(dp1.main_hp, 55)
        self.assertIn(345, e1.incoming_buffs)
        self.assertIn(AddBuffFrame(8101, 345, 8104).encode(), f_d1)

        # Switch lock to Enemy2 -> immediately stops drain on Enemy1.
        f_sw = dp1.profession_combat.set_lock_target(1, e2.character.char_id)
        self.assertIn(DelBuffFrame(8101, 345).encode(), f_sw)
        self.assertIn(DelBuffFrame(8104, 345).encode(), f_sw)
        self.assertNotIn(345, e1.incoming_buffs)
        self.assertIsNone(dp1.profession_combat.active_beam)
        e1_after_sw, e2_before_poll = e1.main_hp, e2.main_hp
        clock[0] += 1200
        dp1.poll()
        self.assertEqual((e1.main_hp, e2.main_hp), (e1_after_sw, e2_before_poll))

        # 5. Two Dark Priests draining the SAME enemy share target buff 345 safely.
        e1.main_hp = 100
        dp1.profession_combat.set_lock_target(1, e1.character.char_id)
        dp2.profession_combat.set_lock_target(1, e1.character.char_id)
        f1 = dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        f2 = dp2.attack(SkillReleaseRequest(39, 1, -40.0, 1.0, ()))
        self.assertIn(AddBuffFrame(8101, 345, 8104).encode(), f1)
        self.assertIn(AddBuffFrame(8102, 345, 8104).encode(), f2)
        self.assertIn(345, e1.incoming_buffs)

        # dp1 cancels -> dp1 gets DelBuff 345, but Enemy1 KEEPS 345 while dp2 still beams!
        fc1 = dp1.profession_combat.cancel_attack()
        self.assertIn(DelBuffFrame(8101, 345).encode(), fc1)
        self.assertNotIn(DelBuffFrame(8104, 345).encode(), fc1)
        self.assertIn(345, e1.incoming_buffs)

        # dp2 unlocks -> NOW Enemy1 gets DelBuff 345!
        fc2 = dp2.profession_combat.clear_lock_target()
        self.assertIn(DelBuffFrame(8102, 345).encode(), fc2)
        self.assertIn(DelBuffFrame(8104, 345).encode(), fc2)
        self.assertNotIn(345, e1.incoming_buffs)

        # 6. Invulnerable enemy takes 0 damage and grants 0 drain heal.
        clock[0] += 1000
        e2.main_hp = 80
        e2._suite_invuln_until_ms = clock[0] + 5000
        dp1.main_hp = 50
        dp1.profession_combat.set_lock_target(1, e2.character.char_id)
        dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        self.assertEqual(e2.main_hp, 80)
        self.assertEqual(dp1.main_hp, 50)
        clock[0] += 1100
        dp1.poll()
        self.assertEqual((e2.main_hp, dp1.main_hp), (80, 50))
        dp1.profession_combat.cancel_attack()

        # A shield absorbing the entire hit must not grant a drain heal either.
        clock[0] += 1200
        e2._suite_invuln_until_ms = 0
        e2._suite_shield_hp = 100
        dp1.profession_combat.set_lock_target(1, e2.character.char_id)
        dp1.attack(SkillReleaseRequest(39, 1, -40.0, 0.0, ()))
        self.assertLess(e2._suite_shield_hp, 100)
        self.assertEqual((e2.main_hp, dp1.main_hp), (80, 50))
        clock[0] += 1100
        dp1.poll()
        self.assertEqual((e2.main_hp, dp1.main_hp), (80, 50))
        e2._suite_shield_hp = 0
        clock[0] += 1100
        dp1.poll()
        self.assertLess(e2.main_hp, 80)
        self.assertEqual(dp1.main_hp, 55)

    def test_03_faction_change_stops_active_heal_and_drain_beams(self) -> None:
        (priest, dp, target), clock, _sw = _make_world(
            [(8201, "Priest", 1), (8202, "DarkPriest", 1), (8203, "Target", 1)],
            map_id=501,
        )
        self.addCleanup(lambda: [s.close() for s in (priest, dp, target)])
        priest.main_loadout = WEAPON_TRANSITIONS[14].loadout_preset
        dp.main_loadout = WEAPON_TRANSITIONS[19].loadout_preset

        _place(priest, -40.0, 0.0)
        _place(dp, -40.0, 1.0)
        _place(target, -38.0, 0.0)
        target.main_hp = 50

        # Priest starts healing Target (camp 1 -> ally).
        priest.profession_combat.set_lock_target(1, target.character.char_id)
        priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(target.main_hp, 60)
        self.assertIsNotNone(priest.profession_combat.active_beam)

        # Target flips to camp 2 (now enemy!) -> poll stops heal beam without healing!
        target.camp = 2
        clock[0] += 1100
        f_p = priest.poll()
        self.assertIn(DelBuffFrame(8201, 344).encode(), f_p)
        self.assertIsNone(priest.profession_combat.active_beam)
        self.assertEqual(target.main_hp, 60)

        # Now DarkPriest drains Target (camp 2 -> enemy).
        dp.profession_combat.set_lock_target(1, target.character.char_id)
        dp.attack(SkillReleaseRequest(39, 1, -40.0, 1.0, ()))
        hp_after_drain = target.main_hp
        self.assertLess(hp_after_drain, 60)
        self.assertIsNotNone(dp.profession_combat.active_beam)

        # Target flips back to camp 1 (now ally!) -> poll stops drain beam without damaging!
        target.camp = 1
        clock[0] += 1100
        f_d = dp.poll()
        self.assertIn(DelBuffFrame(8202, 345).encode(), f_d)
        self.assertIn(DelBuffFrame(8203, 345).encode(), f_d)
        self.assertIsNone(dp.profession_combat.active_beam)
        self.assertEqual(target.main_hp, hp_after_drain)

    def test_04_brawl_ffa_mode_never_heals_same_camp_opponent_and_allows_drain_and_bombs(self) -> None:
        (priest, dp, opponent), clock, _sw = _make_world(
            [(8301, "BrawlPriest", 1), (8302, "BrawlDP", 1), (8303, "BrawlOpp", 1)],
            map_id=501,
            mode_type=2,  # Brawl / FFA
        )
        self.addCleanup(lambda: [s.close() for s in (priest, dp, opponent)])
        priest.main_loadout = WEAPON_TRANSITIONS[14].loadout_preset
        dp.main_loadout = WEAPON_TRANSITIONS[19].loadout_preset

        _place(priest, -40.0, 0.0)
        _place(dp, -40.0, 1.0)
        _place(opponent, -38.0, 0.0)
        priest.main_hp = 50
        opponent.main_hp = 50

        self.assertFalse(priest.is_ally(opponent))
        self.assertFalse(dp.is_ally(opponent))

        # Skill 38 must reject same-camp opponent in Brawl.
        priest.profession_combat.set_lock_target(1, opponent.character.char_id)
        with self.assertRaises(SkillCastError):
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(opponent.main_hp, 50)

        # Skill 10 heals ONLY self in Brawl, never same-camp opponent.
        priest.attack(SkillReleaseRequest(10, 1, -40.0, 0.0, ()))
        self.assertEqual(priest.main_hp, 60)
        self.assertEqual(opponent.main_hp, 50)

        # Dark Priest Skill 39 drains same-camp opponent cleanly in Brawl.
        dp.main_hp = 50
        dp.profession_combat.set_lock_target(1, opponent.character.char_id)
        dp.attack(SkillReleaseRequest(39, 1, -40.0, 1.0, ()))
        self.assertLess(opponent.main_hp, 50)
        self.assertEqual(dp.main_hp, 55)

        # LittleBomb detonation in Brawl damages same-camp opponent (via is_ally).
        hp_pre_bomb = opponent.main_hp
        bomb, _ = priest.mechanisms.place_charged_little_bomb(
            priest.character.char_id,
            priest.camp,
            opponent.main_position,
            charge_tier=2,
            now_ms=clock[0],
            fuse_ms=1000,
        )
        clock[0] += 1200
        priest.poll()
        self.assertLess(opponent.main_hp, hp_pre_bomb)

    def test_05_zombie_mode_cross_camp_heal_infection_beam_stop_and_skill_102_103(self) -> None:
        (priest, human_h, zombie_z), clock, _sw = _make_world(
            [(8401, "HumanPriest", 1), (8402, "HumanCamp2", 2), (8403, "ZombieCamp1", 1)],
            map_id=401,
        )
        self.addCleanup(lambda: [s.close() for s in (priest, human_h, zombie_z)])
        priest.special.bot_infected = True
        priest.special.wait_until = 0
        priest.zombie_infected = False
        human_h.zombie_infected = False
        zombie_z.zombie_infected = True

        priest.main_loadout = WEAPON_TRANSITIONS[14].loadout_preset
        zombie_z.main_loadout, zombie_z.main_max_hp = priest.special.preset_for_stage(4)
        zombie_z.main_hp = zombie_z.main_max_hp

        _place(priest, -40.0, 0.0)
        _place(human_h, -38.0, 0.0)
        _place(zombie_z, -37.0, 0.0)
        human_h.main_hp = 50
        zombie_z.main_hp = 100

        # 1. Human Priest (camp 1) heals HumanCamp2 (camp 2), NEVER ZombieCamp1 (camp 1)!
        self.assertTrue(priest.is_ally(human_h))
        self.assertFalse(priest.is_ally(zombie_z))
        priest.profession_combat.set_lock_target(1, zombie_z.character.char_id)
        with self.assertRaises(SkillCastError):
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(zombie_z.main_hp, 100)

        priest.profession_combat.set_lock_target(1, human_h.character.char_id)
        priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))
        self.assertEqual(human_h.main_hp, 60)
        self.assertEqual(priest.profession_combat.active_beam[:2], (38, 8402))

        # 2. Zombie Skill 102 infects HumanCamp2 -> MUST preserve S2C 07/0c ProfessionSync
        #    AND immediately stop Priest's heal beam 38 on HumanCamp2!
        #    Keep priest out of 102 blast radius (6.5m) so round continues.
        _place(priest, -50.0, 0.0)
        boom_frames = zombie_z.attack(SkillReleaseRequest(102, 1, -37.0, 0.0, ()))
        self.assertTrue(human_h.zombie_infected)
        self.assertIsNone(priest.profession_combat.active_beam)
        self.assertIn(DelBuffFrame(8401, 344).encode(), boom_frames)
        self.assertTrue(
            any(
                f[:2] == b"\x07\x0c" and struct.unpack_from("<I", f, 2)[0] == human_h.character.char_id
                for f in boom_frames
            ),
            "Skill 102 infection must NOT slice off S2C 07/0c ProfessionSyncCommand",
        )

        # 3. Newly infected peer cannot pick up weapons (even though host priest is uninfected).
        with self.assertRaises(WorldPickupCodecError):
            human_h.pickup(CarryPickupRequestCommand(999999, OBJECT_KIND_NON_CHARACTER))

        # 4. Priest can no longer heal newly infected HumanCamp2.
        _place(priest, -40.0, 0.0)
        clock[0] += 1000
        with self.assertRaises(SkillCastError):
            priest.attack(SkillReleaseRequest(38, 1, -40.0, 0.0, ()))

        # 5. Zombie Skill 103 heals only live in-range zombies (not humans, not vertically OOR, not when stunned).
        zombie_z.main_hp = 120
        human_h.main_hp = 40
        priest.main_hp = 40
        _place(zombie_z, -38.0, 0.0)
        _place(human_h, -38.0, 1.0)
        _place(priest, -38.0, 2.0)

        # Stunned zombie cannot cast 103.
        zombie_z.incoming_buffs[1010] = Buff(clock[0] + 3000, clock[0] + 1000, 3, 1, False, 8401)
        self.assertEqual(zombie_z.attack(SkillReleaseRequest(103, 1, -38.0, 0.0, ())), [])
        self.assertEqual(human_h.main_hp, 40)
        zombie_z.incoming_buffs.clear()

        # Unstunned zombie heals zombie_z & human_h (both infected), NEVER human priest.
        zombie_z.attack(SkillReleaseRequest(103, 1, -38.0, 0.0, ()))
        self.assertEqual(human_h.main_hp, 80)
        self.assertEqual(priest.main_hp, 40)

    def test_06_no_duplicate_settlement_for_missile_followup_and_duplicate_targets(self) -> None:
        (mage, enemy), clock, _sw = _make_world(
            [(8501, "Mage", 1), (8502, "Enemy", 2)],
            map_id=501,
        )
        self.addCleanup(lambda: [s.close() for s in (mage, enemy)])
        mage.main_loadout = WEAPON_TRANSITIONS[13].loadout_preset  # Fire Mage (5, 7, 6)
        _place(mage, -40.0, 0.0)
        _place(enemy, -35.0, 0.0)

        # Fireball via C2S 08/18 -> follow-up 08/01 confirmation must NOT double-damage!
        mreq = ReleaseMissileRequest(
            skill_id=5,
            skill_level=1,
            has_locked_target=True,
            origin_x=-40.0,
            origin_y=mage.main_position[1],
            origin_z=0.0,
            target_positions=(enemy.main_position,),
        )
        mage.profession_combat.missile(mreq)
        hp_before = enemy.main_hp
        # Follow-up 08/01 confirmation arrives before impact: acks cleanly, 0 damage.
        confirm = mage.attack(
            SkillReleaseRequest(5, 1, -35.0, 0.0, (SkillReleaseTarget(enemy.character.char_id, 1),))
        )
        self.assertTrue(confirm and confirm[0][:2] == b"\x08\x02")
        self.assertEqual(enemy.main_hp, hp_before)

        # Missile lands on poll -> damages ONCE.
        clock[0] += 2000
        mage.poll()
        hp_after_one_hit = enemy.main_hp
        self.assertLess(hp_after_one_hit, hp_before)
        # Second poll -> no duplicate hit.
        clock[0] += 500
        mage.poll()
        self.assertEqual(enemy.main_hp, hp_after_one_hit)

        # Duplicate target entries in Warrior 4 (max_target_num=3) must only hit Enemy ONCE!
        mage.main_loadout = WEAPON_TRANSITIONS[11].loadout_preset  # Warrior (3, 4)
        _place(enemy, -38.0, 0.0)
        hp_pre_w4 = enemy.main_hp
        mage.attack(
            SkillReleaseRequest(
                4,
                1,
                -40.0,
                0.0,
                (
                    SkillReleaseTarget(enemy.character.char_id, 1),
                    SkillReleaseTarget(enemy.character.char_id, 1),
                    SkillReleaseTarget(enemy.character.char_id, 1),
                ),
            )
        )
        # Warrior L1 base 20 * 1.10 atk = 22 dmg -> single hit (not 3x 22 = 66!).
        self.assertEqual(hp_pre_w4 - enemy.main_hp, 22)


if __name__ == "__main__":
    unittest.main()
