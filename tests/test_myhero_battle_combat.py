"""Health/state checks for the transient one-on-one compatibility battle."""
from types import SimpleNamespace
import unittest

from server.myhero_battle_service import LocalBattleSession, BOT_ATTACK_GRACE_MS, RESPAWN_SECONDS
from server.myhero_combat_codec import (
    CombatCodecError, SkillReleaseRequest, SkillReleaseTarget,
    CharacterHpSyncFrame, CharacterDieFrame, SkillAttackResultFrame,
)
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame, STATUS_ID_DEAD


class Floor:
    blocked = False
    offset = 0

    def height_at(self, x, z, near_y):
        return near_y

    def walk_step(self, start, x, z):
        return None if self.blocked else start[1]


class BattleCombatTests(unittest.TestCase):
    def setUp(self):
        self.ground = Floor()
        self.battle = LocalBattleSession(CharacterRecord(1, 'Hero', 1, 60),
                                        map_id=501, ground=self.ground, move_speed=9)
        self.now = 10000
        self.battle.now_ms = lambda: self.now
        self.battle.map_loaded(501)
        self.battle.scene_ready()
        self.battle.bot.position = (-38, self.battle.main_position[1], 0)

    def request(self, skill=3, level=1, targets=None, x=-40):
        if targets is None:
            targets = (SkillReleaseTarget(self.battle.bot_id),)
        return SkillReleaseRequest(skill, level, origin_x=x, origin_z=0, targets=targets)

    def test_hit_updates_hp_without_spawning_or_moving(self):
        before = self.battle.bot.position
        frames = self.battle.attack(self.request())
        self.assertEqual([f[:2] for f in frames], [b'\x08\x02', b'\x07\x02'])
        self.assertEqual(CharacterHpSyncFrame.decode(frames[1]).current_hp, 90)
        self.assertEqual(SkillAttackResultFrame.decode(frames[0]).attacker_id, 1)
        self.assertEqual(self.battle.bot.position, before)

    def test_duplicate_target_and_cd_do_not_multiply_damage(self):
        target = SkillReleaseTarget(self.battle.bot_id)
        self.battle.attack(self.request(targets=(target, target)))
        self.assertEqual(self.battle.bot_hp, 90)
        self.assertEqual(self.battle.attack(self.request()), [])
        self.now += 376
        self.assertEqual(self.battle.attack(self.request()), [])
        self.now += 1
        self.battle.attack(self.request())
        self.assertEqual(self.battle.bot_hp, 80)

    def test_unlearned_skill_level_and_forged_origin_rejected(self):
        for request in (self.request(skill=13), self.request(level=60),
                        self.request(x=100), self.request(x=float('nan'))):
            with self.assertRaises(CombatCodecError):
                self.battle.attack(request)
        self.assertEqual(self.battle.bot_hp, 100)

    def test_range_height_wall_and_wrong_actor_kind_are_misses(self):
        invalid = [(-30, self.battle.main_position[1], 0),
                   (-38, self.battle.main_position[1]+8, 0)]
        for position in invalid:
            self.battle.bot.position = position
            self.assertEqual(len(self.battle.attack(self.request())), 1)
            self.now += 1000
        self.battle.bot.position = (-38, self.battle.main_position[1], 0)
        self.ground.blocked = True
        self.assertEqual(len(self.battle.attack(self.request())), 1)
        self.now += 1000
        self.ground.blocked = False
        self.assertEqual(len(self.battle.attack(self.request(
            targets=(SkillReleaseTarget(self.battle.bot_id, 2),)))), 1)
        self.assertEqual(self.battle.bot_hp, 100)

    def test_other_character_ids_and_empty_targets_cannot_damage(self):
        for targets in ((SkillReleaseTarget(1),), (SkillReleaseTarget(100),), ()):
            frames = self.battle.attack(self.request(targets=targets))
            self.assertEqual(SkillAttackResultFrame.decode(frames[0]).targets, ())
            self.now += 1000
        self.assertEqual(self.battle.bot_hp, 100)

    def test_player_can_kill_bot_and_dead_bot_cannot_attack_until_respawn(self):
        for _ in range(10):
            frames = self.battle.attack(self.request())
            self.now += 400
        self.assertEqual(self.battle.bot_hp, 0)
        self.assertFalse(self.battle.bot.alive)
        self.assertEqual([f[:2] for f in frames],
                         [b'\x08\x02', b'\x07\x02', b'\x04\x15', b'\x08\x12'])
        self.assertEqual(CharacterDieFrame.decode(frames[2]).char_id, self.battle.bot_id)
        self.assertEqual(AddBuffFrame.decode(frames[3]).status_id, STATUS_ID_DEAD)
        self.assertEqual(self.battle.poll(), [])
        self.assertEqual(len(self.battle.attack(self.request())), 1)  # miss, no second death

    def test_bot_grace_then_hits_and_kills_human_once(self):
        self.now += BOT_ATTACK_GRACE_MS-1
        self.assertEqual(self.battle.poll(), [])
        self.assertEqual(self.battle.main_hp, 100)
        for _ in range(10):
            self.now += 1000
            frames = self.battle.poll()
        self.assertEqual(self.battle.main_hp, 0)
        self.assertEqual(frames[-2][:2], b'\x04\x15')
        self.now += 1000
        self.assertEqual(self.battle.poll(), [])
        self.assertEqual(self.battle.attack(self.request()), [])
        self.battle.movement(SimpleNamespace(timestamp_ms=self.now,
            start_position=(1, 1, 1), target_position=(3, 1, 1)))
        self.assertIsNone(self.battle.main_motion)

    def test_bot_timed_respawn_removes_dead_status_without_resetting_loadout(self):
        for _ in range(10):
            self.battle.attack(self.request())
            self.now += 400
        deadline = self.battle._respawn_at[self.battle.bot_id]
        self.now = deadline-1
        self.assertEqual(self.battle.poll(), [])
        self.now += 1
        frames = self.battle.poll()
        self.assertEqual([f[:2] for f in frames],
                         [b'\x07\x02', b'\x04\x1c', b'\x04\x21', b'\x08\x09'])
        self.assertEqual(DelBuffFrame.decode(frames[3]).status_id, STATUS_ID_DEAD)
        self.assertTrue(self.battle.bot.alive)
        self.assertEqual(self.battle.bot_hp, 100)
        self.assertEqual(self.battle.bot.position, self.battle.bot_spawn)
        self.assertEqual(self.battle._respawn_at, {})
        self.assertEqual(self.battle.poll(), [])  # no duplicate revival

    def test_human_timed_respawn_restores_position_and_accepts_new_attack(self):
        self.now += BOT_ATTACK_GRACE_MS
        for _ in range(10):
            self.now += 1000
            self.battle.poll()
        self.assertEqual(self.battle.main_hp, 0)
        self.now += RESPAWN_SECONDS*1000
        frames = self.battle.poll()
        self.assertEqual([f[:2] for f in frames][:4],
                         [b'\x07\x02', b'\x04\x1c', b'\x04\x21', b'\x08\x09'])
        self.assertEqual(self.battle.main_hp, 100)
        self.assertEqual(self.battle.main_position, self.battle.main_spawn)
        self.assertIsNone(self.battle.main_motion)
        self.assertEqual(self.battle.attack(self.request())[-1][:2], b'\x07\x02')
        self.assertEqual(self.battle.bot_hp, 90)

    def test_close_cancels_pending_respawn(self):
        for _ in range(10):
            self.battle.attack(self.request())
            self.now += 400
        self.battle.close()
        self.now += RESPAWN_SECONDS*1000
        self.assertEqual(self.battle.poll(), [])
        self.assertEqual(self.battle._respawn_at, {})
        self.assertEqual(self.battle.bot_hp, 0)

    def test_closed_or_uninitialized_battle_cannot_attack(self):
        self.battle.loadout_initialized = False
        self.assertEqual(self.battle.attack(self.request()), [])
        self.battle.loadout_initialized = True
        self.battle.close()
        self.assertEqual(self.battle.attack(self.request()), [])
        self.assertEqual(self.battle.poll(), [])


if __name__ == '__main__':
    unittest.main()
