"""Delayed map load must receive live items, never the immutable placement list alone."""
from types import SimpleNamespace
import unittest

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import WorldNpc
from server.myhero_scene_npc_codec import decode_add_scene_npc
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
from tests.test_myhero_wave16_maps_and_modes import _make_session, PROFILES, SpecialModeAssets
from tests.test_myhero_wave32_skill_targeting_multiplayer import _make_world


def visible(frames):
    return [decode_add_scene_npc(frame) for frame in frames if frame[:2] == b'\x04\x05']


class SharedSnapshot(unittest.TestCase):
    def late_frames(self, host, world):
        peer = LocalBattleSession(
            SimpleNamespace(char_id=43003, char_name="Late", sex=1, level=1),
            map_id=host.map_id, ground=host.ground, move_speed=9.0,
            world_layout=world.world_layout, shared_world=world, world_pickups=True,
            gameplay=True, harvest=True, enable_bot=False, camp=2,
            special_assets=SpecialModeAssets(PROFILES) if host.map_id == 206 else None)
        self.addCleanup(peer.close)
        return peer.map_loaded(host.map_id)

    def test_loot_removal_and_dynamic_drop_survive_late_load(self):
        (host,), clock, world = _make_world([(43001, "Early", 1)])
        self.addCleanup(host.close)
        pos = host.main_position
        far = (pos[0] + 15, pos[1], pos[2])
        def place(i, base, position):
            obj = WorldNpc(i, base, 0, position, (0, 0., 0, 0, 0), "pickup")
            host.add_live_world_npc(obj)
            return obj

        old = place(0x64000001, 16007, pos)
        untouched = place(0x64000002, 16016, far)
        coin = place(0x64000003, 16008, pos)
        exp = place(0x64000004, 16009, far)
        mech = world.mechanisms
        host.collect_coin(coin.instance_id, require_registered=True)
        self.assertGreater(host._gold_rush_money, 0)
        self.assertNotIn(coin.instance_id, mech.coin_npcs)
        _, opened = mech.open_battle_box(43001, old.instance_id)
        drop, = visible(opened)
        self.assertIn(drop.npc_id, mech.coin_npcs)
        snapshot = self.late_frames(host, world)
        expected = encode_gold_rush_refresh_s2c(
            43001, 0, host._gold_rush_money, world.player_stats[43001]["score"])
        self.assertEqual(snapshot.count(expected), 1)
        ids = [p.npc_id for p in visible(snapshot)]
        self.assertNotIn(old.instance_id, ids)
        self.assertNotIn(coin.instance_id, ids)
        self.assertEqual(ids.count(drop.npc_id), 1)
        self.assertEqual(ids.count(untouched.instance_id), 1)
        self.assertEqual(ids.count(exp.instance_id), 1)
        self.assertIn(exp.spawn_frame(), snapshot)
        self.assertFalse(any(p[:2] in (b'\x04\x66', b'\x07\x1e') for p in snapshot))
        self.assertIn(drop.npc_id, mech.coin_npcs)
        mech.observe_player_position(43001, pos, clock[0]+100)
        self.assertNotIn(drop.npc_id, [p.npc_id for p in visible(world.build_live_world_frames(host))])

    def test_mode7_money_is_additive_even_after_death(self):
        host = _make_session(SpecialModeAssets(PROFILES), 206, char_id=43001)
        self.addCleanup(host.close)
        rt = host.special
        host.poll()
        rt.coins.clear()
        x, y, z = host.main_position
        rt._spawn_coin((x, y+10, z), value=5)
        self.assertFalse(any(p[:2] == b"\x04\x67" for p in host.poll()))
        hud = 0
        for amount in (2, 4):
            rt._spawn_coin(host.main_position, value=amount)
            update, = [p for p in host.poll() if p[:2] == b"\x04\x67"]
            hud += int.from_bytes(update[10:14], "little", signed=True)
            self.assertEqual(hud, rt.player_coins[43001])
        frames = host._hit_frames(9999, 43001, hp=0, skill_id=3, origin=(x,z),
                                  now=host.now_ms()+1000, defender_session=host)
        update, = [p for p in frames if p[:2] == b"\x04\x67"]
        hud += int.from_bytes(update[10:14], "little", signed=True)
        self.assertEqual(hud, 3)
        self.assertEqual(hud, rt.player_coins[43001])

    def test_mode7_current_coins_and_totals_without_replaying_pickup(self):
        host = _make_session(SpecialModeAssets(PROFILES), 206, char_id=43001)
        self.addCleanup(host.close)
        world = SharedBattleWorld(33, host)
        host.poll()
        rt = host.special
        collected, first = next(iter(rt.coins.items()))
        host.main_position = first.position
        host.poll()
        self.assertNotIn(collected, rt.coins)
        self.assertGreater(len(rt.coins), 0)
        held = rt.player_coins[43001]
        score = rt.hud_tracker.scores[43001]
        frames = self.late_frames(host, world)
        self.assertCountEqual([p.npc_id for p in visible(frames) if p.base_id==16008], list(rt.coins))
        self.assertIn(encode_gold_rush_refresh_s2c(43001, 0, held, score), frames)
        self.assertFalse(any(p[:2]==b'\x04\x66' for p in frames))
        self.assertEqual(rt.player_coins, {43001: held})
