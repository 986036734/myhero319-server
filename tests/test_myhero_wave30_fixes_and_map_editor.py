"""Wave 30 regression suite:
1. Princess pickup root-cause fix: S2C 0e/0b preserves player real camp (1/2, never 0).
2. Bomb landing explosion: 20B C2S 04/13 (obj_kind=2) routes to handle_little_bomb_report,
   emits S2C 08/02 Skill 31 with attacker_kind=2 at impact point, applies AoE damage & removes bomb.
3. Worker ore/tree chopping with empty C2S 08/01 targets=() resolves locked_target or nearest node.
4. Standalone Minecraft-style Map Editor Plugin: clear defaults, live /p, /mirror, /rot, /undo,
   /del, /tp, /prison, /throne, /save + atomic reload + standalone Web Control Panel API.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import math
from pathlib import Path
import struct
import tempfile
import unittest
from urllib.request import Request, urlopen

from server.myhero_battle_mechanisms_runtime import LITTLE_BOMB_BASE_IDS
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import (
    SkillAttackResultFrame,
    SkillReleaseRequest,
)
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_loadout_codec import WORKER_L1_PRESET
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_map_editor_plugin import CustomMapLayoutStore, MapEditorPlugin
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_special_modes_codec import TeamResourceSnapshotS2C
from server.myhero_world_pickup_codec import CarryPickupRequestCommand


ROOT = Path(__file__).resolve().parents[1]
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_session(
    *,
    char_id: int = 1,
    camp: int = 1,
    map_id: int = 1,
    world_layout: BattleWorldLayout | None = None,
    enable_bot: bool = True,
    now_ref: list[int] | None = None,
) -> LocalBattleSession:
    ground = BattleGround.load(
        COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
    )
    if world_layout is not None:
        layout = world_layout
    else:
        raw_layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
        layout = replace(raw_layout, map_id=map_id) if raw_layout.map_id != map_id else raw_layout
    assets = SpecialModeAssets(SPECIAL_PROFILES)
    clock = now_ref if now_ref is not None else [500_000]
    sess = LocalBattleSession(
        CharacterRecord(char_id, f"Hero{char_id}", 1, 60),
        map_id=layout.map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        special_assets=assets,
        enable_bot=enable_bot,
        camp=camp,
    )
    sess.now_ms = lambda: clock[0]
    sess.map_loaded(layout.map_id)
    sess.scene_ready()
    return sess


class Wave30FixesAndMapEditorTests(unittest.TestCase):
    def test_bug1_princess_0e0b_preserves_player_camp_and_enables_pickup(self) -> None:
        ground = BattleGround.load(
            COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
        )
        raw_layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
        layout = replace(raw_layout, map_id=1)
        assets = SpecialModeAssets(SPECIAL_PROFILES)
        for expected_camp in (1, 2):
            clock = [500_000]
            sess = LocalBattleSession(
                CharacterRecord(expected_camp, f"Camp{expected_camp}", 1, 60),
                map_id=1,
                ground=ground,
                move_speed=9.0,
                world_layout=layout,
                world_pickups=True,
                harvest=True,
                gameplay=True,
                special_assets=assets,
                enable_bot=False,
                camp=expected_camp,
            )
            sess.now_ms = lambda c=clock: c[0]
            loaded_frames = sess.map_loaded(1)
            snap_frames = [f for f in loaded_frames if f[:2] == b"\x0e\x0b"]
            self.assertEqual(len(snap_frames), 1)
            snap = TeamResourceSnapshotS2C.decode(snap_frames[0])
            # EngineCore 0x100b8207 -> SODM+0xe8 calls MainPlayer::SetCamp(flag_or_camp)!
            self.assertEqual(snap.flag_or_camp, expected_camp)

            # Hot-join must also preserve real camp (never 0)
            hj = sess.special.hot_join_frames(expected_camp, 600)
            hj_snaps = [TeamResourceSnapshotS2C.decode(f) for f in hj if f[:2] == b"\x0e\x0b"]
            self.assertEqual(len(hj_snaps), 1)
            self.assertEqual(hj_snaps[0].flag_or_camp, expected_camp)

        # Verify Blue player can pick up Blue princess at Red's prison
        clock = [500_000]
        blue = _make_session(char_id=1, camp=1, map_id=1, enable_bot=False, now_ref=clock)
        blue_princess = blue.special.princesses[1]
        ppos = blue_princess.npc.position
        blue.main_position = (ppos[0] - 1.2, ppos[1], ppos[2])
        frames = blue.pickup(CarryPickupRequestCommand(blue_princess.npc.instance_id, 2))
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in frames))
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in frames))
        self.assertTrue(any(f[:2] == b"\x0e\x09" for f in frames))
        self.assertEqual(blue.special.carried_for(1), 1)

    def test_bug2_little_bomb_c2s_0413_kind2_explodes_with_skill31_and_aoe(self) -> None:
        clock = [600_000]
        sess = _make_session(char_id=1, camp=1, map_id=1, enable_bot=True, now_ref=clock)
        sess.main_loadout = WEAPON_TRANSITIONS[15].loadout_preset  # Bomber (投弹手, weapon 15, Skill 29)
        sess.main_position = (-40.0, 12.2, 0.0)
        sess.set_facing_u8(64)  # facing +X
        sess.profession_combat.start_charge(29)
        clock[0] += 3000
        req = SkillReleaseRequest(
            skill_id=29, skill_level=4, origin_x=-40.0, origin_z=0.0, targets=()
        )
        throw_frames = sess.attack(req)
        self.assertTrue(any(f[:2] == b"\x04\x12" for f in throw_frames))
        self.assertEqual(len(sess.mechanisms.bombs), 1)
        bomb_id = next(iter(sess.mechanisms.bombs))
        self.assertEqual(sess.mechanisms.bombs[bomb_id].base_id, LITTLE_BOMB_BASE_IDS[4])

        # Move bot directly to impact site (-28.0, 11.0, 2.0) and send exact 20B live C2S 04/13 (kind=2)
        sess.bot.position = (-28.0, 11.0, 2.0)
        sess.bot_hp = 100
        wire_0413 = struct.pack("<BBBIffIB", 0x04, 0x13, 2, bomb_id, -28.0, 2.0, 0, 0)
        self.assertEqual(len(wire_0413), 20)
        det_frames = sess.handle_little_bomb_report(wire_0413)

        # Verify S2C 08/02 Skill 31 fires with attacker_kind=2, attacker_id=bomb_id BEFORE 04/06 removal
        idx_0802 = next(i for i, f in enumerate(det_frames) if f[:2] == b"\x08\x02")
        idx_0406 = next(i for i, f in enumerate(det_frames) if f[:2] == b"\x04\x06")
        self.assertLess(idx_0802, idx_0406)
        atk = SkillAttackResultFrame.decode(det_frames[idx_0802])
        self.assertIsInstance(atk, SkillAttackResultFrame)
        self.assertEqual(atk.skill_id, 31)
        self.assertEqual(atk.attacker_kind, 2)
        self.assertEqual(atk.attacker_id, bomb_id)
        self.assertAlmostEqual(atk.origin_x, -28.0, places=2)
        self.assertAlmostEqual(atk.origin_z, 2.0, places=2)
        self.assertLess(sess.bot_hp, 100)
        self.assertNotIn(bomb_id, sess.mechanisms.bombs)

    def test_bug3_worker_axe_empty_targets_resolves_locked_and_nearby_ore(self) -> None:
        clock = [700_000]
        sess = _make_session(char_id=1, camp=1, enable_bot=False, now_ref=clock)
        sess.main_loadout = WORKER_L1_PRESET  # Worker Axe (Skill 13/14)
        ore_node = next(n for n in sess.harvest.nodes.values() if n.npc.base_id == 20002)
        ore_id = ore_node.npc.instance_id
        ox, oy, oz = ore_node.npc.position

        # Case A: Client sends 04/0d lock then Skill 13 with empty targets=()
        sess.main_position = (ox - 2.0, oy, oz)
        sess.profession_combat.locked_target = (2, ore_id)
        req_empty = SkillReleaseRequest(
            skill_id=13, skill_level=1, origin_x=ox - 2.0, origin_z=oz, targets=()
        )
        frames_a = sess.attack(req_empty)
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in frames_a))
        self.assertLess(sess.harvest.nodes[ore_id].hp, 100)

        # Case B: No lock, standing 2.0m away -> still auto-resolves nearest ore node and yields ground ore!
        # Progress thresholds: normal=2, lv4 charge=5, yield=10 -> 2 + 5 + 5 = 12 >= 10
        clock[0] += 1000
        sess.profession_combat.locked_target = None
        req_charge = SkillReleaseRequest(
            skill_id=14, skill_level=4, origin_x=ox - 2.0, origin_z=oz, targets=()
        )
        frames_b1 = sess.attack(req_charge)
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in frames_b1))
        clock[0] += 1000
        frames_b2 = sess.attack(req_charge)
        self.assertTrue(any(f[:2] == b"\x04\x18" for f in frames_b2))  # Ore dropped on ground!

        # Case C: Far away from any node -> empty targets=() still cleanly misses (only 08/02)
        clock[0] += 1000
        sess.main_position = (0.0, 11.0, 0.0)
        req_far = SkillReleaseRequest(
            skill_id=13, skill_level=1, origin_x=0.0, origin_z=0.0, targets=()
        )
        frames_c = sess.attack(req_far)
        self.assertEqual([f[:2] for f in frames_c], [b"\x08\x02"])

    def test_feature4_map_editor_clear_place_mirror_rotate_undo_save_reload_and_web_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store_path = Path(tmpdir) / "custom_layouts.json"
            store = CustomMapLayoutStore(store_path, clear_all_defaults=True)
            coll_sha = hashlib.sha256(COLLISION_PATH.read_bytes()).hexdigest()

            # 1. Default empty layout clears all wrong buildings
            empty = store.load_layout_for_map(1, coll_sha)
            self.assertIsNotNone(empty)
            self.assertEqual(len(empty.objects), 0)
            self.assertEqual(empty.policy, "EMPTY_CUSTOM_MAP_LAYOUT")

            # 2. Boot live battle session on empty layout & attach MapEditorPlugin
            clock = [800_000]
            sess = _make_session(char_id=1, camp=1, world_layout=empty, enable_bot=False, now_ref=clock)
            self.assertEqual(len(sess.world_layout.objects), 0)
            self.assertEqual(len(sess.harvest.nodes), 0)
            self.assertEqual(len(sess.construction.nodes), 0)

            class _FakeConn:
                def __init__(self) -> None:
                    self.pending_frames: list[bytes] = []

            conn = _FakeConn()
            plugin = MapEditorPlugin(
                store,
                web_port=None,
                active_battle_provider=lambda: [(conn, sess)],
                broadcast_callback=lambda c, fs: c.pending_frames.extend(fs),
            )

            # 3. Chat commands: /edit, /list, /p 战士 1 90
            res_edit = plugin.handle_chat_command(sess, "/edit")
            self.assertIsNotNone(res_edit)
            self.assertEqual(res_edit[0], [])
            self.assertGreaterEqual(len(res_edit[1]), 2)

            sess.main_position = (-40.0, 12.2, -5.0)
            res_place = plugin.handle_chat_command(sess, "/p 战士 1 90")
            self.assertIsNotNone(res_place)
            world_f, sys_f = res_place
            self.assertTrue(any(f[:2] == b"\x04\x05" for f in world_f))
            self.assertTrue(any(f[:2] == b"\x09\x00" for f in world_f))
            self.assertEqual(len(sess.world_layout.objects), 1)
            warrior_obj = sess.world_layout.objects[0]
            self.assertEqual(warrior_obj.base_id, 11008)
            self.assertEqual(warrior_obj.camp, 1)
            self.assertIn(warrior_obj.instance_id, sess.construction.nodes)

            # 4. Mirror mode + watchtower placement -> creates both Blue and mirrored Red tower!
            plugin.handle_chat_command(sess, "/mirror on")
            sess.main_position = (-50.0, 12.2, 20.0)
            w_mirror, _ = plugin.handle_chat_command(sess, "/p 哨塔 1 0")
            self.assertEqual(len(sess.world_layout.objects), 3)
            blue_t = sess.world_layout.objects[1]
            red_t = sess.world_layout.objects[2]
            self.assertEqual((blue_t.camp, red_t.camp), (1, 2))
            self.assertAlmostEqual(blue_t.position[0], -red_t.position[0], places=1)
            self.assertAlmostEqual(red_t.yaw, 0.0, places=2)  # X reflection preserves +Z

            # 5. Undo removes BOTH mirrored towers live
            w_undo, _ = plugin.handle_chat_command(sess, "/undo")
            self.assertEqual(sum(1 for f in w_undo if f[:2] == b"\x04\x06"), 2)
            self.assertEqual(len(sess.world_layout.objects), 1)

            # 6. Place ore -> always neutral (camp=0) and immediately registered in harvest.nodes
            plugin.handle_chat_command(sess, "/mirror off")
            sess.main_position = (-30.0, 12.2, 10.0)
            plugin.handle_chat_command(sess, "/p 矿")
            self.assertEqual(len(sess.world_layout.objects), 2)
            ore_obj = sess.world_layout.objects[1]
            self.assertEqual((ore_obj.base_id, ore_obj.camp), (20002, 0))
            self.assertIn(ore_obj.instance_id, sess.harvest.nodes)

            # 7. Rotate last placed building + relocate prison anchor + save + reload into fresh battle!
            w_rot, _ = plugin.handle_chat_command(sess, "/rot 180")
            self.assertTrue(any(f[:2] == b"\x04\x06" for f in w_rot))
            self.assertTrue(any(f[:2] == b"\x04\x05" for f in w_rot))

            sess.main_position = (-95.0, 12.2, 15.0)
            plugin.handle_chat_command(sess, "/prison 1")
            plugin.handle_chat_command(sess, "/save")

            store2 = CustomMapLayoutStore(store_path, clear_all_defaults=True)
            reloaded = store2.load_layout_for_map(1, coll_sha)
            self.assertEqual(len(reloaded.objects), 2)
            self.assertEqual({o.base_id for o in reloaded.objects}, {11008, 20002})
            anchors = store2.get_anchors(1)
            self.assertIn(1, anchors["prisons"])
            self.assertAlmostEqual(anchors["prisons"][1][0], -95.0, places=1)

            # 8. Standalone Web Control Panel HTTP endpoints (/ , /api/palette , /api/state , /api/action)
            web_plugin = MapEditorPlugin(
                store2,
                web_port=0,  # wait: pass explicit free port via socket bind
                active_battle_provider=lambda: [(conn, sess)],
                broadcast_callback=lambda c, fs: c.pending_frames.extend(fs),
            )
            import socket as _sock
            with _sock.socket() as s:
                s.bind(("127.0.0.1", 0))
                free_port = s.getsockname()[1]
            web_plugin.web_port = free_port
            bound = web_plugin.start_web_server()
            try:
                self.assertEqual(bound, free_port)
                html = urlopen(f"http://127.0.0.1:{free_port}/").read().decode("utf-8")
                self.assertIn("实时地图建造台", html)
                pal = json.loads(urlopen(f"http://127.0.0.1:{free_port}/api/palette").read().decode("utf-8"))
                self.assertGreaterEqual(len(pal["palette"]), 30)
                st = json.loads(urlopen(f"http://127.0.0.1:{free_port}/api/state").read().decode("utf-8"))
                self.assertTrue(st["connected"])
                self.assertEqual(st["map_id"], 1)

                req_act = Request(
                    f"http://127.0.0.1:{free_port}/api/action",
                    data=json.dumps({"action": "place", "token": "树", "camp": 0}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                act_res = json.loads(urlopen(req_act).read().decode("utf-8"))
                self.assertTrue(act_res["ok"])
                self.assertEqual(len(sess.world_layout.objects), 3)
                self.assertTrue(any(f[:2] == b"\x04\x05" for f in conn.pending_frames))
            finally:
                web_plugin.stop_web_server()


if __name__ == "__main__":
    unittest.main()
