"""Wave 16 tests: remaining 3 playable maps (206/801/802), all 11 water-bearing
scene environments (including yingzhigu/maliao/xinshou/xiaoji), and the 3
standalone mode runtimes (CoinGrab Mode 7, Tutorial Mode 5, ChickenRun Mode 9).
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_extra_modes_runtime import (
    ChickenRunRuntime,
    CoinGrabRuntime,
    NPC_CHICKEN_MOB,
    NPC_COIN,
    NPC_ROBOT_BOSS,
    TutorialBattleRuntime,
)
from server.myhero_special_mode_assets import SpecialModeAssets

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_session(assets: SpecialModeAssets, map_id: int, *, char_id: int = 1001, camp: int = 1, duration: int = 300, shared_world=None) -> LocalBattleSession:
    profile = assets.map_profile(map_id)
    assert profile is not None
    ground = assets.ground_for_map(map_id)
    env = assets.environment_for_map(map_id)
    layout = BattleWorldLayout(map_id, (), "WAVE16_TEST", profile["collision_sha256"])
    sess = LocalBattleSession(
        SimpleNamespace(char_id=char_id, char_name=f"Hero{char_id}", sex=1, level=30),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        environment=env,
        world_pickups=False,
        harvest=True,
        gameplay=True,
        camp=camp,
        duration_seconds=duration,
        special_assets=assets,
        shared_world=shared_world,
        enable_bot=False,
    )
    sess.map_loaded(map_id)
    sess.scene_ready()
    return sess


class Wave16MapsAndModesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets = SpecialModeAssets(PROFILES)

    def test_1_all_21_extra_maps_and_all_11_water_scenes_loaded(self) -> None:
        for mid in (206, 801, 802):
            self.assertIn(mid, self.assets.extra_maps)
            self.assertIsNotNone(self.assets.ground_for_map(mid))
        # Every water-bearing map across all 11 water scenes must expose a verified MapEnvironment.
        water_maps = (1, 3, 4, 5, 6, 7, 103, 206, 401, 501, 503, 504, 505, 508, 509, 800, 801, 802)
        for mid in water_maps:
            env = self.assets.environment_for_map(mid)
            self.assertIsNotNone(env, f"missing MapEnvironment for water map {mid}")
            self.assertGreaterEqual(len(env.surfaces), 1, f"empty water surfaces on map {mid}")

    def test_coin_grab_can_finish_after_host_disconnect(self) -> None:
        from server.myhero_shared_battle import SharedBattleWorld
        from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
        host = _make_session(self.assets, 206, char_id=2001, camp=1)
        world = SharedBattleWorld(41, host)
        peer = _make_session(self.assets, 206, char_id=2002, camp=2, shared_world=world)
        rt = host.special
        self.assertIs(rt, peer.special)
        peer.active = False
        host.poll()
        self.assertNotIn(2002, rt.player_coins)
        host.close()
        peer.scene_ready()
        self.assertTrue(world.is_owner(2002))
        rt.coins.clear()
        rt.target_coins = 5
        rt._spawn_coin(peer.main_position, value=5)
        frames = peer.poll()
        self.assertTrue(world.finished)
        self.assertEqual((peer.finished, peer.win_camp), (True, 2))
        self.assertEqual(rt.player_coins, {2002: 5})
        self.assertIn(encode_gold_rush_refresh_s2c(2002, 0, 5, 50), frames)
        self.assertEqual(peer.poll(), [])
        peer.close()

    def test_2_coin_grab_mode7_spawn_pickup_kill_drop_and_settle(self) -> None:
        sess = _make_session(self.assets, 206, char_id=2001, camp=1, duration=240)
        self.assertIsInstance(sess.special, CoinGrabRuntime)
        rt: CoinGrabRuntime = sess.special

        t0 = sess.now_ms()
        sess.now_ms = lambda: t0
        init = sess.poll()
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in init))
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in init))
        self.assertGreaterEqual(len(rt.coins), 1)

        # Walk onto the first coin to pick it up (emits 04/66 + 04/06 + 04/5a).
        first_nid, first_coin = next(iter(rt.coins.items()))
        sess.main_position = first_coin.position
        sess.main_motion = None
        pick = sess.poll()
        self.assertTrue(any(f[:2] == b"\x04\x66" for f in pick))
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in pick))
        from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
        self.assertIn(encode_gold_rush_refresh_s2c(2001, 0, 1, 10), pick)
        self.assertNotIn(first_nid, rt.coins)
        self.assertEqual(rt.player_coins[2001], 1)
        self.assertEqual(rt.camp_coins[1], 1)

        # Simulate holding 6 coins and getting killed -> drops 3 coins back to ground.
        rt.player_coins[2001] = 6
        rt.camp_coins[1] = 6
        before_coins = len(rt.coins)
        kill_frames = sess._hit_frames(
            9999, 2001, hp=0, skill_id=3,
            origin=(sess.main_position[0], sess.main_position[2]),
            now=t0 + 1000, defender_session=sess,
        )
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in kill_frames))
        self.assertIn(encode_gold_rush_refresh_s2c(2001, 0, -3, 10), kill_frames)
        self.assertEqual(rt.player_coins[2001], 3)
        self.assertEqual(rt.camp_coins[1], 3)
        self.assertGreater(len(rt.coins), before_coins)

        # Timer expiry settles winner by camp coins (Blue=3 > Red=0 -> win_camp=1).
        sess.now_ms = lambda: (sess.end_time_sec + 1) * 1000
        end_frames = sess.poll()
        self.assertTrue(sess.finished)
        self.assertEqual(sess.win_camp, 1)
        self.assertTrue(any(f[:2] == b"\x0e\x30" for f in end_frames))
        sess.close()

    def test_3_tutorial_early_selection_beacon_and_timed_hits(self) -> None:
        import struct
        from server.myhero_world_pickup_codec import CarryPickupRequestCommand
        sess = _make_session(self.assets, 801, char_id=3001)
        self.addCleanup(sess.close)
        rt = sess.special
        self.assertIsInstance(rt, TutorialBattleRuntime)
        now = [sess.now_ms()]
        sess.now_ms = lambda: now[0]
        frames = rt.select_control_mode(1)
        self.assertIn(b"\x18\x0f\x01", frames)
        self.assertIn(b"6000\x00", [f[4:] for f in frames if f[:2] == b"\x05\x09"])
        beacon = next(f for f in frames if f[:2] == b"\x18\x01")
        x, z, scale = struct.unpack_from("<fff", beacon, 2)
        self.assertEqual(scale, 1)
        sx, sy, sz = sess.main_spawn
        for pos in ((2*sx-x, sy, 2*sz-z), (x, sy+8, z)):
            sess.main_position = pos
            self.assertNotIn(b"\x18\x0f\x00", sess.poll())
            self.assertEqual(rt.stage, 0)
        sess.main_position = (x, sy, z)
        self.assertIn(b"\x18\x02", sess.poll())
        sess.pickup(CarryPickupRequestCommand(rt.axe_obj_id, 3))
        self.assertEqual(rt.stage, 1)
        now[0] += 1000
        sess.poll()
        self.assertEqual(rt.stage, 2)
        self.assertNotIn(rt.axe_obj_id, sess._weapon_refresh_at)
        self.assertEqual(rt.select_control_mode(2)[1][4:], b"6022\x00")
        self.assertNotIn(b"\x18\x01", [f[:2] for f in rt.select_control_mode(1)])
        # Isolate the timer path when the client never reports a landing.
        rt._enter_stage9_dummies()
        dummy = next(iter(rt.npcs.values()))
        sess.main_position = rt._pt(1)
        bomb, _ = sess.mechanisms.place_charged_little_bomb(
            3001, sess.camp, dummy.position, 1, now[0])
        now[0] += 2100
        sess.poll()
        self.assertLess(dummy.hp, dummy.max_hp)
        hp = dummy.hp
        late = struct.pack("<BBIffBI", 4, 0x61, bomb.instance_id, x, z, 2, dummy.npc_id)
        self.assertEqual(sess.handle_little_bomb_report(late), [])
        self.assertEqual(dummy.hp, hp)

    def test_4_chicken_run_mode9_3_waves_plus_robot_boss_victory(self) -> None:
        sess = _make_session(self.assets, 802, char_id=4001, camp=1, duration=300)
        self.assertIsInstance(sess.special, ChickenRunRuntime)
        rt: ChickenRunRuntime = sess.special
        t = [sess.now_ms()]
        sess.now_ms = lambda: t[0]

        # Wave 1 spawns 3 chickens (NpcBase 40101).
        w1 = sess.poll()
        self.assertEqual(rt.wave, 1)
        self.assertEqual(len(rt.npcs), 3)
        self.assertTrue(all(n.base_id == NPC_CHICKEN_MOB for n in rt.npcs.values()))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in w1))

        # Chicken AI damages player when in range after cooldown.
        first_chicken = next(iter(rt.npcs.values()))
        sess.main_position = first_chicken.position
        t[0] += 2500
        ai_frames = sess.poll()
        self.assertLess(sess.main_hp, 100)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in ai_frames))

        # Clear Wave 1 -> Wave 2 (5 chickens) -> Wave 3 (Robot Boss 40100 + 2 chickens) -> Victory!
        for expected_wave in (1, 2, 3):
            self.assertEqual(rt.wave, expected_wave)
            if expected_wave == 3:
                self.assertTrue(any(n.base_id == NPC_ROBOT_BOSS for n in rt.npcs.values()))
            for nid in list(rt.npcs):
                while nid in rt.npcs:
                    npc = rt.npcs[nid]
                    req = SkillReleaseRequest(
                        skill_id=4, skill_level=1,
                        origin_x=npc.position[0], origin_z=npc.position[2],
                        targets=(SkillReleaseTarget(target_id=nid, actor_kind=2),),
                    )
                    sess.attack(req)
        self.assertTrue(sess.finished)
        self.assertEqual(sess.win_camp, 1)
        self.assertEqual(rt.kills, 11)  # 3 + 5 + 3
        sess.close()

    def test_5_dual_entry_import_hygiene(self) -> None:
        cmd = [
            sys.executable, "-B", "-c",
            "import myhero_extra_modes_runtime as m; assert m.NPC_COIN == 16008 and m.NPC_ROBOT_BOSS == 40100",
        ]
        res = subprocess.run(cmd, cwd=str(ROOT / "server"), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
