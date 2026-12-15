"""Captured knight inputs, instance-scoped world editing and native field boundaries."""
from pathlib import Path
import math
import struct
import tempfile
import unittest

from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import SkillReleaseTarget
from server.myhero_map_editor_plugin import CustomMapLayoutStore, MapEditorPlugin
from server.myhero_profession_combat import SkillCastError
from server.myhero_shared_battle import SharedBattleWorld
from tests.test_myhero_wave30_fixes_and_map_editor import (
    SkillReleaseRequest, WEAPON_TRANSITIONS, _make_session,
)


class NativeParity(unittest.TestCase):
    def setUp(self):
        self.now = [500000]
        self.b = _make_session(now_ref=self.now, world_layout=BattleWorldLayout(1, (), "test", "test"))
        self.b.main_loadout = WEAPON_TRANSITIONS[16].loadout_preset
        self.addCleanup(self.b.close)

    def test_captured_dash_slash_one_shot(self):
        dash = SkillReleaseRequest.decode(bytes.fromhex("0801110001dea424c2c044273f010100000001"))
        slash = SkillReleaseRequest.decode(bytes.fromhex("080113000197b433c20ec5c94000"))
        self.b.profession_combat.start_charge(17)
        self.b.attack(dash)
        self.now[0] += 547
        frames = self.b.attack(slash)
        self.assertEqual(frames[0][:2], b"\x08\x02")
        self.assertEqual(frames[0][7:9], b"\x13\x00")
        self.assertAlmostEqual(self.b.main_position[0], slash.origin_x)
        with self.assertRaises(SkillCastError):
            self.b.attack(slash)
        self.now[0] += 214
        self.assertTrue(self.b.profession_combat.start_charge(17))

    def test_slash_range_and_state(self):
        slash = SkillReleaseRequest(19, 1, -34., 0., ())
        with self.assertRaises(SkillCastError):
            self.b.attack(slash)
        self.b.attack(SkillReleaseRequest(17, 1, -40., 0., ()))
        self.now[0] += 550
        with self.assertRaises(SkillCastError):
            self.b.attack(SkillReleaseRequest(19, 1, -10., 0., ()))
        self.b.profession_combat.cancel_attack()
        with self.assertRaises(SkillCastError):
            self.b.attack(slash)
        self.b.attack(SkillReleaseRequest(17, 1, -40., 0., ()))
        self.now[0] += 1501
        with self.assertRaises(SkillCastError):
            self.b.attack(slash)

    def test_target_damage_only_at_landing(self):
        targets = (SkillReleaseTarget(self.b.bot_id, 1),)
        self.b.attack(SkillReleaseRequest(17, 1, -40., 0., targets))
        self.assertEqual(self.b.bot_hp, 100)
        self.now[0] += 550
        self.b.attack(SkillReleaseRequest(19, 1, -34., 0., targets))
        self.assertLess(self.b.bot_hp, 100)

    def test_multiplayer_editor_snapshot_mirror_save_delete(self):
        room = SharedBattleWorld(99, self.b)
        peer = _make_session(char_id=7, world_layout=self.b.world_layout, enable_bot=False)
        room.register_session(peer)
        self.addCleanup(peer.close)
        with tempfile.TemporaryDirectory() as tmp:
            store = CustomMapLayoutStore(Path(tmp) / "layouts.json")
            plugin = MapEditorPlugin(store)
            placed, frames, _ = plugin.place_building(self.b, "19001", mirror=True, yaw_deg=30)
            self.assertIs(peer.world_layout, room.world_layout)
            self.assertEqual(tuple(placed), peer.world_layout.objects)
            self.assertAlmostEqual(placed[1].yaw, -math.pi/6)
            self.assertEqual([struct.unpack_from("<f", f, 18)[0] for f in frames
                              if f[:2] == b"\x04\x05"], [0., 0.])
            store.save_map_state(1, peer.world_layout.objects)
            reloaded = CustomMapLayoutStore(store.path).load_layout_for_map(1)
            self.assertAlmostEqual(reloaded.objects[0].yaw, math.pi/6, places=4)
            self.assertEqual(len([f for f in room.build_live_world_frames(peer)
                                  if f[:2] == b"\x04\x05"]), 2)
            plugin.undo(self.b)
            self.assertEqual(peer.world_layout.objects, ())
            self.assertFalse(any(f[:2] == b"\x04\x05" for f in room.build_live_world_frames(peer)))

    def test_factory_locator_rotates_and_nonfinite_yaw_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin = MapEditorPlugin(CustomMapLayoutStore(Path(tmp) / "layout.json"))
            with self.assertRaises(ValueError):
                plugin.place_building(self.b, "11008", yaw_deg=math.inf)
            objs, _, _ = plugin.place_building(self.b, "11008", yaw_deg=90)
            stock = self.b.factories.stock[objs[0].instance_id]
            _, pos, _ = self.b.ground_weapons[stock.obj_id]
            self.assertAlmostEqual(pos[0] - objs[0].position[0], 5.661, places=3)
            self.assertAlmostEqual(pos[2] - objs[0].position[2], -0.001, places=3)

    def test_native_routes_include_exact_names_and_grounded_endpoints(self):
        from server.myhero_portal_paths import PORTAL_PATHS
        from server.myhero_special_mode_assets import SpecialModeAssets
        from tests.test_myhero_wave30_fixes_and_map_editor import SPECIAL_PROFILES
        from server.myhero_battle_world import WorldNpc
        assets = SpecialModeAssets(SPECIAL_PROFILES)
        self.assertEqual(len(PORTAL_PATHS), 11)
        self.assertEqual(PORTAL_PATHS[502][0][0], 'chuansong_line1')
        self.assertEqual(PORTAL_PATHS[508][1][0], 'chuansong_line2')
        for mid, paths in PORTAL_PATHS.items():
            ground = self.b.ground if mid in (1, 501, 800) else assets.ground_for_map(mid)
            for name, start, end in paths:
                with self.subTest(mid=mid, name=name):
                    self.b.add_live_world_npc(WorldNpc(987, 17011, 0, start, (0, 0., 0, 0, 0), 'well'))
                    node = self.b.construction.nodes[987]
                    route = self.b.construction._resolve_portal_transition(node, mid, ground)
                    self.assertEqual(route[0], name)
                    self.assertEqual(route[2][::2], end[::2])
                    self.assertTrue(math.isfinite(route[2][1]))
                    self.b.remove_live_world_npc(987)

    def test_portals_without_shapes_and_sealed_wells(self):
        from server.myhero_battle_world import WorldNpc
        self.b.map_id = 4
        pos = self.b.main_position
        for iid, bid, z in ((50, 17012, 0.), (51, 17014, 0.), (52, 17014, 12.)):
            self.b.add_live_world_npc(WorldNpc(iid, bid, 0, (pos[0], pos[1], z), (0, 0., 0, 0, 0), 'npc'))
        self.assertEqual(self.b.interact_npc(50), [])
        frames = self.b.interact_npc(51)
        self.assertIn(b"\x04\x21", [f[:2] for f in frames])
        self.assertNotIn(b"\x04\x29", [f[:2] for f in frames])
        self.assertAlmostEqual(self.b.main_position[2], 8.2)
        self.assertEqual(self.b.interact_npc(52), [])
        self.now[0] += 5000
        self.b.main_position = pos
        frames = self.b.construction.poll_watchtowers([self.b], self.now[0], map_id=4)
        self.assertIn(b"\x04\x21", [f[:2] for f in frames])
        self.assertNotIn(self.b.character.char_id, self.b.mechanisms.in_tunnel)

    def test_gate_replacement_does_not_restore_stale_id_for_late_join(self):
        from server.myhero_battle_world import WorldNpc
        room = SharedBattleWorld(99, self.b)
        gate = WorldNpc(999, 17007, 1, self.b.main_position, (0, 0., 0, 0, 0), 'gate', 300)
        self.b.add_live_world_npc(gate)
        self.b.interact_npc(999)
        self.assertNotIn(999, self.b.mechanisms.gates)
        self.assertEqual(room.world_layout.objects[0].base_id, 17009)
        self.assertIn(room.world_layout.objects[0].instance_id, self.b.mechanisms.gates)
        spawns = [f for f in room.build_live_world_frames(self.b) if f[:2] == b"\x04\x05"]
        self.assertEqual(spawns, [room.world_layout.objects[0].spawn_frame()])
