"""Wave 15 tests: All 8 Princess maps unlock, Deathline/Lava hazards, Zombie skills 102/103, Potion transform (347/350), Timed Bombs & Obstacles, Fire Ignite, Chests, Coins, Ladders & Floating Stones."""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

from server.myhero_battle_mechanisms_runtime import (
    BUFF_BURN_IGNITE,
    BUFF_TRANSFORM_CHICKEN,
    BUFF_TRANSFORM_DUCK,
    BattleMechanismsRuntime,
    COIN_NPC_ID,
    DestructibleObstacle,
    EXP_NPC_ID,
    FloatingStoneState,
    LADDER_BUILT_ID,
    LADDER_GHOST_ID,
)
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_princess_runtime import PrincessRuntime
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_special_mode_assets import SpecialModeAssets

RUNTIME_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "runtime"


class Wave15BattleMechanismsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.special_assets = SpecialModeAssets(RUNTIME_DIR / "myhero_special_modes_v1" / "profiles.json")
        cls.map1_ground = BattleGround.load(
            RUNTIME_DIR / "myhero_battle_map1_collision.json",
            map_id=1,
            actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE,
        )

    def _make_session(self, map_id: int, char_id: int = 1001, camp: int = 1, shared_world=None, enable_bot: bool = True):
        profile = self.special_assets.map_profile(map_id)
        ground = self.special_assets.ground_for_map(map_id) if map_id != 1 else self.map1_ground
        ch = CharacterRecord(char_id=char_id, char_name=f"Hero{char_id}", sex=1, level=5)
        layout = BattleWorldLayout(
            map_id=map_id, objects=(), policy="EMPTY_LOCAL_TEST", source_sha256="0" * 64
        )
        sess = LocalBattleSession(
            ch,
            ground=ground,
            map_id=map_id,
            move_speed=9.0,
            camp=camp,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            special_assets=self.special_assets,
            shared_world=shared_world,
            enable_bot=enable_bot,
        )
        sess.active = True
        sess.loadout_initialized = True
        return sess

    def test_1_all_8_princess_maps_unlock_princess_runtime_and_shared_world(self) -> None:
        for mid in (1, 2, 3, 4, 5, 6, 7, 8):
            sess = self._make_session(mid, char_id=1000 + mid, camp=1)
            self.assertIsInstance(sess.special, PrincessRuntime, msg=f"Map {mid} failed to init PrincessRuntime")
            self.assertEqual(len(sess.special.princesses), 2)
            init_frames = sess.special.initial_frames()
            self.assertTrue(any(f[:2] == b"\x0e\x56" for f in init_frames), msg=f"Map {mid} missing 0e/56 HUD")

        # Verify multiplayer SharedBattleWorld works seamlessly on extra Princess map 2 (jixiedao)
        s1 = self._make_session(2, char_id=2001, camp=1, enable_bot=False)
        sw = SharedBattleWorld(99, s1)
        s2 = self._make_session(2, char_id=2002, camp=2, shared_world=sw, enable_bot=False)
        self.assertIs(s1.special, s2.special)
        self.assertIs(s1.mechanisms, s2.mechanisms)
        self.assertNotEqual(s1.main_position, s2.main_position)

    def test_2_deathline_abyss_fall_and_lava_hazard(self) -> None:
        # Lava arena (Map 101 jingjichang.osm)
        sess = self._make_session(101, char_id=3001, camp=1, enable_bot=False)
        self.assertIsNotNone(sess.mechanisms.lava_y)
        now = sess.now_ms()
        # Standing in lava deals 25 dmg/s
        sess.main_position = (sess.main_position[0], sess.mechanisms.lava_y - 0.1, sess.main_position[2])
        frames = sess.poll()
        self.assertEqual(sess.main_hp, 75)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in frames))

        # Falling below deathline instantly kills (HP=0) and emits 04/15 death + status 2!
        sess.main_position = (sess.main_position[0], sess.mechanisms.deathline_y - 1.0, sess.main_position[2])
        frames2 = sess.poll()
        self.assertEqual(sess.main_hp, 0)
        self.assertTrue(any(f[:2] == b"\x04\x15" for f in frames2))
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in frames2))

    def test_3_zombie_skills_102_self_destruct_and_103_dying_breath_heal(self) -> None:
        z1 = self._make_session(401, char_id=4001, camp=1, enable_bot=False)
        sw = SharedBattleWorld(401, z1)
        z2 = self._make_session(401, char_id=4002, camp=1, shared_world=sw, enable_bot=False)
        h1 = self._make_session(401, char_id=4003, camp=1, shared_world=sw, enable_bot=False)
        z1.special.bot_infected = True
        z1.special.wait_until = 0
        z1.zombie_infected = True
        z2.zombie_infected = True
        h1.zombie_infected = False
        pos = z1.main_position
        z2.main_position = (pos[0] + 2.0, pos[1], pos[2])
        h1.main_position = (pos[0] + 3.0, pos[1], pos[2])

        # Skill 103 (临终遗言): heals wounded allied zombie z2 (+40 HP)
        z2.main_hp = 50
        heal_frames = z1.attack(SkillReleaseRequest(103, 1, pos[0], pos[2], ()))
        self.assertEqual(z2.main_hp, 90)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in heal_frames))

        # Skill 102 (天魔解体): blasts nearby human h1 (infecting them in Zombie mode!) & kills casting zombie z1 (HP=0)
        boom_frames = z1.attack(SkillReleaseRequest(102, 1, pos[0], pos[2], ()))
        self.assertTrue(h1.zombie_infected)
        self.assertEqual(z1.main_hp, 0)
        self.assertTrue(any(f[:2] == b"\x04\x2a" for f in boom_frames))
        self.assertTrue(any(f[:2] == b"\x04\x15" for f in boom_frames))

    def test_4_potion_transform_32_chicken_attack_33_and_expiry(self) -> None:
        sess = self._make_session(1, char_id=5001, camp=1, enable_bot=True)
        now = sess.now_ms()
        # Skill 32 transforms target (self or bot) into Chicken (Buff 347)
        t_frames = sess.attack(
            SkillReleaseRequest(32, 1, sess.main_position[0], sess.main_position[2], (SkillReleaseTarget(5001, 1),))
        )
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in t_frames))
        self.assertTrue(sess.mechanisms.is_transformed(5001, now))

        # While transformed, Skill 33 (Chicken Peck) deals 12 dmg to bot in melee range
        sess.bot.position = (sess.main_position[0] + 1.5, sess.main_position[1], sess.main_position[2])
        hp_before = sess.bot_hp
        peck = sess.attack(
            SkillReleaseRequest(33, 1, sess.main_position[0], sess.main_position[2], (SkillReleaseTarget(sess.bot_id, 1),))
        )
        self.assertEqual(sess.bot_hp, hp_before - 12)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in peck))

        # After 8s transform expires via DelBuffFrame (08/0b)
        exp_frames, _ = sess.mechanisms.poll(now + 9000)
        self.assertTrue(any(f[:2] == b"\x08\x09" for f in exp_frames))
        self.assertFalse(sess.mechanisms.is_transformed(5001, now + 9000))

    def test_5_timed_bombs_obstacles_fire_ignite_chests_coins_ladders_and_floating_stones(self) -> None:
        mech = BattleMechanismsRuntime(map_id=7)
        # Seed obstacle (19002 big rock), fire source (17016), ladder ghost (17003), chest (16007), coin (16008), floating stone (18003)
        mech.obstacles[0x6001] = DestructibleObstacle(0x6001, 19002, (10.0, 5.0, 0.0), 50, 50)
        mech.fire_sources[0x6002] = (0.0, 5.0, 0.0)
        mech.ladders[0x6003] = (LADDER_GHOST_ID, (5.0, 5.0, 0.0))
        mech.battle_boxes[0x6004] = (16007, (15.0, 5.0, 0.0))
        mech.floating_stones[0x6005] = FloatingStoneState(0x6005, (20.0, 5.0, 0.0))
        _cid, coin_spawn = mech.spawn_coin_or_exp(COIN_NPC_ID, (1.0, 5.0, 0.0), value=15)
        self.assertEqual(coin_spawn[:2], b"\x04\x05")

        # Proximity at (0.5, 5.0, 0.0) ignites weapon & picks up coin (04/66)
        pf, rewards = mech.observe_player_position(101, (0.5, 5.0, 0.0), 1000)
        self.assertTrue(mech.has_fire_ignite(101, 2000))
        self.assertEqual(rewards["coins"], 15)
        self.assertTrue(any(f[:2] == b"\x04\x66" for f in pf))
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in pf))

        # Place Big Bomb (16001, dmg=55, radius=6.0) next to 50-HP rock -> detonates and shatters rock!
        bomb, spawn_f = mech.place_bomb(101, 1, (11.0, 5.0, 0.0), 1000, base_id=16001, fuse_ms=2000)
        self.assertEqual(spawn_f[0][:2], b"\x04\x05")
        det_frames, detonated = mech.poll(3500)
        self.assertEqual(len(detonated), 1)
        self.assertNotIn(0x6001, mech.obstacles)
        self.assertTrue(any(f[:2] == b"\x04\x2a" for f in det_frames))
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in det_frames))

        # Open battle chest -> Skill 34 + drops coin NPC
        val, box_frames = mech.open_battle_box(101, 0x6004)
        self.assertEqual(val, 20)
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in box_frames))

        # Build ghost ladder 17003 -> 17002
        lad_frames = mech.build_ladder(0x6003)
        self.assertEqual(mech.ladders[0x6003][0], LADDER_BUILT_ID)
        self.assertEqual(len(lad_frames), 3)

        # Floating stone oscillates smoothly in Y
        p0 = mech.floating_stones[0x6005].position_at(0)
        p1 = mech.floating_stones[0x6005].position_at(1500)
        self.assertGreater(p1[1], p0[1])

        # Dual-entry import hygiene check
        root = Path(__file__).resolve().parents[1] / "server"
        for name in (
            "myhero_battle_mechanisms_runtime.py",
            "myhero_princess_runtime.py",
            "myhero_battle_service.py",
            "myhero_shared_battle.py",
            "myhero_profession_combat.py",
        ):
            tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server."):
                    self.fail(f"Bare top-level 'from {node.module}' in {name}")


if __name__ == "__main__":
    unittest.main()
