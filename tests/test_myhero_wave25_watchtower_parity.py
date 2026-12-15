"""Wave 25 tests: authentic EngineCore.dll watchtower capture, score, color fill,
and friendly watchtower door-to-top teleport + small HP heal.

Native EngineCore.dll proofs verified:
- S2C 04/32 (16B <BBIBBff, SODM+0xdc @ 0x101e8580 -> Tower::vtable+0x17c @ 0x102596f0
  & Tower::Tick @ 0x1025a200):
  * stage=0: neutral reset (BuildMat=0, OccupyMesh=0.0, capture=0.0)
  * stage=1: gradual color fill on OccupyMesh (+progress Blue / -progress Red),
    normalized progress in [0.0, 1.0], rate = d(progress)/dt per sec
  * stage=2: BuildMat switches to team material + "capture" rising animation
    (progress 0.0 -> 1.0) + Red/Blue capture VFX
  * stage=3: fully captured team watchtower (09/04 opens CollionForCamp door)
- cj_use_tashao.osm (0350.txt):
  * cj_use_tashao_CollionForCamp blocks enemies, opens for friendly camp
  * cj_use_tashao_function Trigger ID="1" at (0.0406, 0.9717, 0.8307) -> C2S 04/2b
  * tashapoint PointType="Place" at (0.0459, 7.9246, -0.1094) -> S2C 04/21
    FreshUserPosFrame triggers PhysX top-down raycast from Y=+100 (0x10751610)
    landing directly on top of the watchtower roof + small HP heal.
"""
from __future__ import annotations

import json
import struct
import unittest
from dataclasses import replace
from pathlib import Path

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_construction_runtime import (
    WATCHTOWER_BUILD_RISE_RATE,
    WATCHTOWER_CAPTURE_BONUS_SCORE,
    WATCHTOWER_CAPTURE_TICK_SCORE,
    WATCHTOWER_COLOR_FILL_RATE,
    WATCHTOWER_DECAY_RATE,
    WATCHTOWER_DOOR_HEAL_HP,
    watchtower_door_position,
    watchtower_top_position,
)
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_shared_battle import SharedBattleWorld, split_broadcast_frames


ROOT = Path(__file__).resolve().parent.parent
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"


def _make_shared_sessions():
    clock = [10_000]
    ground = BattleGround.load(COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    world_layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)

    blue = LocalBattleSession(
        CharacterRecord(char_id=1001, char_name="BlueHero", sex=1, level=15),
        map_id=501,
        ground=ground,
        move_speed=9.0,
        world_layout=world_layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=1,
        enable_bot=False,
    )
    blue.now_ms = lambda: clock[0]
    shared = SharedBattleWorld(room_id=77, owner_session=blue)
    blue.shared_world = shared
    blue.map_loaded(501)
    blue.scene_ready()

    red = LocalBattleSession(
        CharacterRecord(char_id=2002, char_name="RedHero", sex=1, level=15),
        map_id=501,
        ground=ground,
        move_speed=9.0,
        world_layout=world_layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=2,
        enable_bot=False,
        shared_world=shared,
    )
    red.now_ms = lambda: clock[0]
    shared.register_session(red)
    red.map_loaded(501)
    red.scene_ready()

    # Park Red far away by default
    red.main_position = (90.0, 11.0, 90.0)
    red.main_motion = None
    return blue, red, shared, clock


class Wave25WatchtowerParityTests(unittest.TestCase):
    def test_01_live_layout_watchtowers_start_neutral_and_capture_in_two_stages_with_score(self):
        raw = json.loads(WORLD_PATH.read_text(encoding="utf-8"))
        wt_rows = [o for o in raw["objects"] if o.get("base_npc_id") == 12000]
        self.assertEqual(len(wt_rows), 4)
        self.assertTrue(all(o["camp"] == 0 for o in wt_rows), "Live miwusenlin watchtowers must start neutral (camp=0)")

        blue, _red, shared, clock = _make_shared_sessions()
        tower = next(n for n in blue.construction.nodes.values() if n.npc.base_id == 12000)
        self.assertEqual(tower.npc.camp, 0)
        self.assertEqual(tower.capture_state, 0)

        # Stand beside the neutral watchtower (outside door trigger, within 9m capture radius)
        tx, ty, tz = tower.npc.position
        blue.main_position = (tx + 4.0, ty, tz)
        blue.main_motion = None

        # Tick 0: enters Stage 1 (OccupyMesh gradual color fill) with normalized progress=0.0 and rate=+1/3.0
        f0 = blue.poll()
        p0 = next(f for f in f0 if f[:2] == b"\x04\x32")
        _, _, tid, camp, stage, prog, rate = struct.unpack("<BBIBBff", p0)
        self.assertEqual((tid, camp, stage), (tower.npc.instance_id, 1, 1))
        self.assertAlmostEqual(prog, 0.0, places=4)
        self.assertAlmostEqual(rate, WATCHTOWER_COLOR_FILL_RATE, places=3)
        self.assertEqual(tower.npc.camp, 0)

        # Hold for 12 seconds (12 ticks of 1000ms): gradual color fill 0.0 -> 1.0, periodic +1 score, then Stage 1 -> Stage 2!
        stage1_progs = []
        stage2_seen = False
        score_frames = []
        for _ in range(12):
            clock[0] += 1000
            frames = blue.poll()
            for f in frames:
                if f[:2] == b"\x04\x32":
                    _, _, _id, c, st, pr, rt = struct.unpack("<BBIBBff", f)
                    self.assertGreaterEqual(pr, 0.0)
                    self.assertLessEqual(pr, 1.0)
                    if st == 1:
                        stage1_progs.append(pr)
                        self.assertGreater(rt, 0.0)
                    elif st == 2:
                        stage2_seen = True
                        self.assertEqual(c, 1)
                        self.assertAlmostEqual(rt, WATCHTOWER_BUILD_RISE_RATE, places=3)
                elif f[:2] == b"\x0e\x0a":
                    score_frames.append(struct.unpack("<BBII", f))
        self.assertTrue(len(stage1_progs) >= 2 and stage1_progs[-1] > stage1_progs[0])
        self.assertTrue(stage2_seen, "Must transition Stage 1 -> Stage 2 (BuildMat + capture rise anim)")
        self.assertGreaterEqual(len(score_frames), 10, "Must emit periodic S2C 0e/0a capture score while standing near tower")
        self.assertEqual(tower.npc.camp, 0, "Camp must not flip until Stage 2 rise completes")

        # +3000ms (3 ticks of 1000ms -> 15s total): Stage 2 finishes -> Stage 3 captured + 09/04 camp flip!
        done = []
        for _ in range(3):
            clock[0] += 1000
            done.extend(blue.poll())
        self.assertEqual(tower.npc.camp, 1)
        self.assertEqual(tower.capture_state, 3)
        p3 = next(f for f in done if f[:2] == b"\x04\x32" and f[7] == 3)
        _, _, _, c3, st3, pr3, rt3 = struct.unpack("<BBIBBff", p3)
        self.assertEqual((c3, st3), (1, 3))
        self.assertAlmostEqual(pr3, 1.0, places=4)
        self.assertAlmostEqual(rt3, 0.0, places=4)
        self.assertIn(struct.pack("<BBIB", 0x09, 0x04, tower.npc.instance_id, 1), done)
        total_score = shared.ensure_player_stats(blue.character.char_id)["score"]
        self.assertGreaterEqual(total_score, 15 * WATCHTOWER_CAPTURE_TICK_SCORE + WATCHTOWER_CAPTURE_BONUS_SCORE)

    def test_02_contested_holds_rate_zero_without_stage2_and_abandon_drains_to_neutral(self):
        blue, red, _shared, clock = _make_shared_sessions()
        tower = next(n for n in blue.construction.nodes.values() if n.npc.base_id == 12000)
        tx, ty, tz = tower.npc.position
        blue.main_position = (tx + 4.0, ty, tz)
        blue.main_motion = None

        # Start fill & advance 4s (4x 1s ticks -> ~33% of 12s color fill)
        blue.poll()
        for _ in range(4):
            clock[0] += 1000
            blue.poll()
        self.assertEqual(tower.capture_state, 1)
        prog_before = tower.capture_progress
        self.assertGreater(prog_before, 0.25)

        # Red steps inside capture radius -> contested! Must keep stage=1 and set rate=0.0!
        red.main_position = (tx - 4.0, ty, tz)
        red.main_motion = None
        clock[0] += 500
        contested = blue.poll()
        p_con = next(f for f in contested if f[:2] == b"\x04\x32")
        _, _, _, c_c, st_c, pr_c, rt_c = struct.unpack("<BBIBBff", p_con)
        self.assertEqual(st_c, 1, "Contested must NOT set stage=2 (stage=2 triggers BuildMat flip!)")
        self.assertEqual(c_c, 1)
        self.assertAlmostEqual(rt_c, 0.0, places=4)
        self.assertAlmostEqual(pr_c, prog_before, places=4)

        # Both players leave -> drains back toward neutral with negative rate and resets to stage=0
        blue.main_position = (-90.0, ty, -90.0)
        red.main_position = (90.0, ty, 90.0)
        saw_drain = False
        saw_reset = False
        for _ in range(6):
            clock[0] += 600
            for f in blue.poll():
                if f[:2] == b"\x04\x32":
                    _, _, _, c_d, st_d, pr_d, rt_d = struct.unpack("<BBIBBff", f)
                    if st_d == 1 and rt_d < 0.0:
                        saw_drain = True
                        self.assertAlmostEqual(rt_d, -WATCHTOWER_DECAY_RATE, places=3)
                    elif st_d == 0:
                        saw_reset = True
                        self.assertEqual(c_d, 0)
                        self.assertAlmostEqual(pr_d, 0.0, places=4)
        self.assertTrue(saw_drain, "Abandoned partial capture must emit negative drain rate")
        self.assertTrue(saw_reset, "Drained capture must reset cleanly to stage=0")
        self.assertEqual(tower.capture_state, 0)

    def test_03_enemy_teardown_neutralizes_then_recaptures_in_enemy_color(self):
        blue, red, shared, clock = _make_shared_sessions()
        tower = next(n for n in blue.construction.nodes.values() if n.npc.base_id == 12000)
        # Pre-set tower as captured by Blue (stage=3, camp=1)
        tower.npc = replace(tower.npc, camp=1)
        tower.capture_state = 3
        tower.capture_progress = 1.0
        tx, ty, tz = tower.npc.position
        blue.main_position = (-90.0, ty, -90.0)
        red.main_position = (tx + 4.0, ty, tz)
        red.main_motion = None

        saw_teardown = False
        saw_neutral_0904 = False
        saw_red_fill = False
        saw_red_rise = False
        saw_red_done = False

        # Tick 1s steps until Red neutralizes (~7.5s) and recaptures (15s) -> 24 ticks
        for _ in range(25):
            frames = blue.poll()
            for f in frames:
                if f[:2] == b"\x04\x32":
                    _, _, _, c, st, pr, rt = struct.unpack("<BBIBBff", f)
                    if c == 1 and st == 2 and rt < 0.0:
                        saw_teardown = True
                    elif c == 2 and st == 1 and rt > 0.0:
                        saw_red_fill = True
                    elif c == 2 and st == 2 and rt > 0.0:
                        saw_red_rise = True
                    elif c == 2 and st == 3:
                        saw_red_done = True
                elif f == struct.pack("<BBIB", 0x09, 0x04, tower.npc.instance_id, 0):
                    saw_neutral_0904 = True
            clock[0] += 1000

        self.assertTrue(saw_teardown, "Must tear down Blue stage=2 with negative rate first")
        self.assertTrue(saw_neutral_0904, "Must emit S2C 09/04 camp=0 when neutralizing enemy tower")
        self.assertTrue(saw_red_fill, "Must fill Red OccupyMesh in stage=1 after neutralizing")
        self.assertTrue(saw_red_rise, "Must rise Red watchtower in stage=2")
        self.assertTrue(saw_red_done, "Must finish Red capture in stage=3")
        self.assertEqual(tower.npc.camp, 2)
        self.assertGreaterEqual(shared.ensure_player_stats(red.character.char_id)["score"], 15)

    def test_04_friendly_watchtower_door_teleports_to_top_and_heals_small_hp(self):
        blue, red, _shared, clock = _make_shared_sessions()
        tower = next(n for n in blue.construction.nodes.values() if n.npc.base_id == 12000)
        # Mark tower captured by Blue
        tower.npc = replace(tower.npc, camp=1)
        tower.capture_state = 3
        tower.capture_progress = 1.0

        door_pos = watchtower_door_position(tower)
        top_pos = watchtower_top_position(tower)
        self.assertIsNotNone(top_pos)
        self.assertAlmostEqual(top_pos[1] - tower.npc.position[1], 7.9245605 + 1.44, places=3)

        # Injured Blue player enters watchtower door via native C2S 04/2b trigger
        blue.main_hp = 55
        blue.main_position = door_pos
        blue.main_motion = None
        frames = blue.interact_npc(tower.npc.instance_id)

        # Verify S2C 04/21 FreshUserPosFrame at tashapoint XZ + server position snapped to tower roof
        p21 = next((f for f in frames if f[:2] == b"\x04\x21"), None)
        self.assertIsNotNone(p21, "Friendly watchtower door must emit S2C 04/21 FreshUserPosFrame")
        _, _, cid, fx, fz = struct.unpack("<BBIff", p21)
        self.assertEqual(cid, blue.character.char_id)
        self.assertAlmostEqual(fx, top_pos[0], places=3)
        self.assertAlmostEqual(fz, top_pos[2], places=3)
        self.assertAlmostEqual(blue.main_position[1], top_pos[1], places=3)

        # Verify small HP heal (+20 HP: 55 -> 75) + 07/02 + AddBuff 3071 + 04/65
        self.assertEqual(blue.main_hp, 55 + WATCHTOWER_DOOR_HEAL_HP)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in frames), "Must emit HP sync 07/02 on door heal")
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in frames), "Must emit heal VFX AddBuff 3071")
        self.assertTrue(any(f[:2] == b"\x04\x65" for f in frames), "Must emit 04/65 trigger ack")

        # Duplicate 04/2b during 2.5s cooldown must NOT double-heal or double-teleport
        clock[0] += 500
        dup = blue.interact_npc(tower.npc.instance_id)
        self.assertFalse(any(f[:2] == b"\x04\x21" for f in dup))
        self.assertEqual(blue.main_hp, 55 + WATCHTOWER_DOOR_HEAL_HP)

        # Standing up on the roof after cooldown expires must NOT re-trigger ground door proximity
        clock[0] += 3000
        roof_poll = blue.poll()
        self.assertFalse(any(f[:2] == b"\x04\x21" for f in roof_poll))

        # Walking back down into the ground door proximity triggers teleport via poll() too
        blue.main_position = door_pos
        blue.main_hp = 60
        clock[0] += 3000
        prox = blue.poll()
        self.assertTrue(any(f[:2] == b"\x04\x21" for f in prox), "Ground door proximity in poll() must teleport ally to top")
        self.assertAlmostEqual(blue.main_position[1], top_pos[1], places=3)
        self.assertGreaterEqual(blue.main_hp, 60 + WATCHTOWER_DOOR_HEAL_HP)

        # Enemy Red player at Blue's watchtower door must NOT teleport or heal
        red.main_hp = 50
        red.main_position = door_pos
        red.main_motion = None
        red_frames = red.interact_npc(tower.npc.instance_id)
        self.assertFalse(any(f[:2] == b"\x04\x21" for f in red_frames), "Enemy must never teleport via opposing watchtower door")
        self.assertEqual(red.main_hp, 50, "Enemy must never heal at opposing watchtower")

    def test_05_broadcast_classification_and_late_join_watchtower_sync(self):
        blue, _red, shared, clock = _make_shared_sessions()
        tower = next(n for n in blue.construction.nodes.values() if n.npc.base_id == 12000)
        tx, ty, tz = tower.npc.position
        blue.main_position = (tx + 4.0, ty, tz)
        blue.main_motion = None

        blue.poll()
        clock[0] += 1000
        frames = blue.poll()
        all_peers, _same_camp = split_broadcast_frames(frames)
        self.assertTrue(any(f[:2] == b"\x04\x32" for f in all_peers), "04/32 must broadcast to all peers")
        self.assertTrue(any(f[:2] == b"\x0e\x0a" for f in all_peers), "0e/0a battle score must broadcast to all peers")

        # Late-joiner snapshot includes live in-progress stage=1 watchtower state
        snap = shared.build_live_world_frames(blue)
        wt_snap = [f for f in snap if f[:2] == b"\x04\x32" and struct.unpack_from("<I", f, 2)[0] == tower.npc.instance_id]
        self.assertEqual(len(wt_snap), 1)
        _, _, _, c, st, pr, rt = struct.unpack("<BBIBBff", wt_snap[0])
        self.assertEqual((c, st), (1, 1))
        self.assertGreater(pr, 0.0)
        self.assertGreater(rt, 0.0)


if __name__ == "__main__":
    unittest.main()
