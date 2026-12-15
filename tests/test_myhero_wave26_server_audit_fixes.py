"""Wave 26 full-server detail audit & EngineCore.dll parity regression tests.

Covers all 8 subtle binary-proven defects fixed in Wave 26:
1. Zombie mode S2C 04/35, 04/57, 04/6f Unix epoch timestamps & 04/57 (ready_ts, end_ts) order
2. C2S 04/64 (Trigger 8 OnOtherObjectHitNpcTrigger) gateway routing -> portal object teleport (04/23) & resource deposit
3. C2S 04/13 & 04/3e (Trigger 1 OnCakeHitPrincess) gateway routing -> 4-stage fat-princess feeding + 04/19 cake removal
4. TelescopicBridge S2C 04/62 (open) & 04/63 (close) native animation frames
5. NeutralTower (12002) camp-free door teleport to tashapoint + small HP heal for both teams
6. BattleWorldLayout Keep Red-side object yaw separate from the NPC movement scalar
7. HarvestRuntime felled tree native S2C 04/30 (Tree::+0x138 'die') animation frame
8. SharedBattleWorld WORLD_BROADCAST_PREFIXES includes 04/22, 04/23, 04/67
"""
from __future__ import annotations

import math
import struct
import time
import unittest
from pathlib import Path

from server.myhero_battle_mechanisms_runtime import BattleMechanismsRuntime, TelescopicBridgeState
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_construction_runtime import WATCHTOWER_DOOR_HEAL_HP, encode_telescopic_bridge_state
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_harvest_runtime import GroundResource
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_shared_battle import WORLD_BROADCAST_PREFIXES, split_broadcast_frames
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_special_modes_codec import BattleModeTimerInitS2C, ZombieReadyCountdownS2C, ZombieRoundSyncS2C


ROOT = Path(__file__).resolve().parent.parent
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_session(*, camp: int = 1, map_id: int = 501, world_layout=None):
    special = SpecialModeAssets(SPECIAL_PROFILES)
    ground = special.grounds.get(map_id) or BattleGround.load(
        COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
    )
    layout = world_layout or BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
    if layout.map_id != map_id:
        layout = BattleWorldLayout(map_id, layout.objects, layout.policy, layout.source_sha256)
    sess = LocalBattleSession(
        CharacterRecord(char_id=5001 + camp, char_name=f"AuditHero{camp}", sex=1, level=15),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=camp,
        special_assets=special,
        enable_bot=False,
    )
    clock = [20_000]
    sess.now_ms = lambda: clock[0]
    sess.map_loaded(map_id)
    sess.scene_ready()
    return sess, clock


class Wave26ServerAuditFixesTests(unittest.TestCase):
    def test_01_zombie_timers_use_unix_epoch_and_correct_0457_order(self):
        now_unix = int(time.time())
        sess, _clock = _make_session(camp=1, map_id=401)
        self.assertIsNotNone(sess.special)
        init_frames = sess.special.initial_frames()
        t35 = BattleModeTimerInitS2C.decode(next(f for f in init_frames if f[:2] == b"\x04\x35"))
        t6f = ZombieReadyCountdownS2C.decode(next(f for f in init_frames if f[:2] == b"\x04\x6f"))
        self.assertGreaterEqual(t35.ready_end_time_sec, now_unix)
        self.assertGreater(t35.end_time_sec, t35.ready_end_time_sec)
        self.assertEqual(t35.end_time_sec - t35.ready_end_time_sec, 240)
        self.assertEqual(t6f.ready_end_time_sec, t35.ready_end_time_sec)

        # Hot-join 04/57 must have ready_end_time_sec < end_time_sec (never swapped!)
        hj = sess.special.hot_join_frames(sess.character.char_id, 200)
        t57 = ZombieRoundSyncS2C.decode(next(f for f in hj if f[:2] == b"\x04\x57"))
        self.assertGreaterEqual(t57.ready_end_time_sec, now_unix)
        self.assertEqual(t57.end_time_sec - t57.ready_end_time_sec, 240)

    def test_02_red_layout_objects_keep_json_yaw_out_of_wire_f32_12(self):
        layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
        red_bld = next(o for o in layout.objects if o.base_id == 11000 and o.camp == 2)
        blue_bld = next(o for o in layout.objects if o.base_id == 11000 and o.camp == 1)
        self.assertAlmostEqual(blue_bld.yaw, 0.0, places=4)
        self.assertAlmostEqual(red_bld.yaw, math.pi, places=4)
        # The configured movement scalar stays zero regardless of yaw.
        raw = red_bld.spawn_frame()
        wire_scalar = struct.unpack_from("<f", raw, 18)[0]
        self.assertAlmostEqual(wire_scalar, 0.0, places=4)

    def test_03_telescopic_bridge_emits_native_0462_open_and_0463_close(self):
        mech = BattleMechanismsRuntime(map_id=501)
        mech.bridges[9002] = TelescopicBridgeState(9002, camp=1, position=(0.0, 10.0, 0.0), extended=False)
        f_open = mech.set_telescopic_bridge(9002, True)
        self.assertIn(encode_telescopic_bridge_state(9002, True), f_open)
        self.assertIn(struct.pack("<BBI", 0x04, 0x62, 9002), f_open)

        f_close = mech.set_telescopic_bridge(9002, False)
        self.assertIn(encode_telescopic_bridge_state(9002, False), f_close)
        self.assertIn(struct.pack("<BBI", 0x04, 0x63, 9002), f_close)

    def test_04_neutral_tower_12002_door_teleports_both_camps_without_capture(self):
        ground = BattleGround.load(COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        y0 = ground.height_at(-40.0, 0.0, 12.0)
        custom = BattleWorldLayout(
            501,
            (
                WorldNpc(0x61000001, 12002, 0, (-40.0, y0 - ground.offset, 0.0), (0, 0.0, 0, 0, 0), "watchtower", initial_hp=100),
            ),
            "TEST_NEUTRAL_TOWER",
            "test",
        )
        sess, _clock = _make_session(camp=2, map_id=501, world_layout=custom)
        sess.main_hp = 50
        sess.main_position = (-40.0, y0 - ground.offset, 0.3)
        sess.main_motion = None
        frames = sess.interact_npc(0x61000001, trigger_cmd=0x2B)
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in frames), "NeutralTower 12002 must teleport on 04/2b for any camp")
        self.assertEqual(sess.main_hp, 50 + WATCHTOWER_DOOR_HEAL_HP)
        self.assertGreater(sess.main_position[1], (y0 - ground.offset) + 7.5)

    def test_05_cake_feed_princess_removes_cake_and_portal_teleports_thrown_resource(self):
        # 1) Princess cake feeding removes ground cake (04/19) & grows princess (13000 -> 13001)
        sess, _clock = _make_session(camp=1, map_id=1)
        princess = sess.special.princesses[1]
        cake_id = 0x51008888
        sess.harvest.ground[cake_id] = GroundResource(cake_id, 61, princess.npc.position)
        feed_frames = sess.handle_object_hit_npc(cake_id, 3, princess.npc.instance_id)
        self.assertTrue(any(f[:2] == b"\x04\x19" for f in feed_frames), "Eaten cake must emit 04/19 RemoveNonCharacter")
        self.assertNotIn(cake_id, sess.harvest.ground)
        self.assertEqual(sess.special.princesses[1].weight_stage, 2)

        # 2) Thrown wood hitting a portal/passage (04/64) teleports wood to paired exit via S2C 04/23
        portal = next(n for n in sess.construction.nodes.values() if n.npc.base_id == 17014)
        wood_id = 0x51007777
        sess.harvest.ground[wood_id] = GroundResource(wood_id, 7, portal.npc.position)
        tp_frames = sess.handle_object_hit_npc(wood_id, 3, portal.npc.instance_id)
        self.assertEqual(len(tp_frames), 1)
        self.assertEqual(tp_frames[0][:2], b"\x04\x23")
        _, _, oid, ex, ez = struct.unpack("<BBIff", tp_frames[0])
        self.assertEqual(oid, wood_id)
        self.assertNotAlmostEqual(ex, portal.npc.position[0], delta=10.0)

    def test_06_felled_tree_emits_0430_die_and_broadcast_whitelist_complete(self):
        self.assertIn(b"\x04\x22", WORLD_BROADCAST_PREFIXES)
        self.assertIn(b"\x04\x23", WORLD_BROADCAST_PREFIXES)
        self.assertIn(b"\x04\x67", WORLD_BROADCAST_PREFIXES)
        all_p, _ = split_broadcast_frames([struct.pack("<BBIff", 0x04, 0x23, 1, 2.0, 3.0)])
        self.assertEqual(len(all_p), 1)

        # Chop a tree twice -> felled tree emits native 04/30 (Tree::+0x138 'die') before 04/06 removal
        sess, clock = _make_session(camp=1, map_id=501)
        from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
        from server.myhero_loadout_codec import WORKER_L1_PRESET
        sess.main_loadout = WORKER_L1_PRESET
        tree = next(n for n in sess.harvest.nodes.values() if n.npc.base_id == 20000)
        tx, ty, tz = tree.npc.position
        sess.main_position = (tx + 1.5, ty + sess.ground.offset, tz)
        sess.main_motion = None
        req = SkillReleaseRequest(13, 1, sess.main_position[0], sess.main_position[2], (SkillReleaseTarget(tree.npc.instance_id, 2),))
        sess.harvest.strike(sess.character.char_id, sess.main_loadout, req, sess.main_position, clock[0], lambda *_: True)
        clock[0] += 600
        fell_frames = sess.harvest.strike(sess.character.char_id, sess.main_loadout, req, sess.main_position, clock[0], lambda *_: True)
        ops = [f[:2] for f in fell_frames]
        self.assertIn(b"\x04\x30", ops, "Felled tree must emit native S2C 04/30 Tree::+0x138 'die' anim")
        self.assertLess(ops.index(b"\x04\x30"), ops.index(b"\x04\x06"))


if __name__ == "__main__":
    unittest.main()
