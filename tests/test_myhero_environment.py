"""Check water transitions, actor clocks, respawn and map-specific input gates."""
from dataclasses import replace
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

from server.myhero_environment import MapEnvironment
from server.myhero_battle_service import LocalBattleSession
from server.myhero_terrain_codec import SceneObjectFloatUpdate
from server.myhero_terrain_codec import plan_wading_transition
from server.myhero_gateway import GameHandshakeSession
from server.myhero_respawn_codec import build_respawn_sequence

ROOT=Path(__file__).resolve().parents[1]


def profile():
    return dict(schema_version=1,enabled=True,map_ids=[501],scene='miwusenlin.osm',
        speed_policy=dict(kind='local_compatibility',speed_multiplier=.6),
        water_surfaces=[dict(world_triangles=[
            [[-1,5,-1],[1,5,-1],[1,5,1]],
            [[-1,5,-1],[1,5,1],[-1,5,1]]])])


class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'environment.json'
        self.data=profile()

    def load(self):
        self.path.write_text(json.dumps(self.data),encoding='utf-8')
        return MapEnvironment.load(self.path)

    def actor(self):return self.load().actor(501,1,9.,clearance=1.44)

    def test_enter_stay_exit_updates_state_and_restores_base_speed(self):
        actor=self.actor()
        self.assertEqual(actor.observe((2,5,0)),())
        enter=actor.observe((0,5,0))
        self.assertEqual([f[:2] for f in enter],[b'\x08\x12',b'\x07\x08'])
        self.assertAlmostEqual(SceneObjectFloatUpdate.decode(enter[1]).value,5.4,places=5)
        self.assertEqual(actor.observe((.5,5,0)),())
        leave=actor.observe((2,5,0))
        self.assertEqual([f[:2] for f in leave],[b'\x08\x09',b'\x07\x08'])
        self.assertEqual(actor.speed,9.)

    def test_bridge_over_the_water_does_not_count_as_wading(self):
        actor=self.actor()
        self.assertEqual(actor.observe((0,8,0)),())
        self.assertFalse(actor.inside)

    def test_overlapping_surfaces_do_not_remove_each_others_state(self):
        self.data['water_surfaces']*=2
        actor=self.actor()
        self.assertEqual(len(actor.observe((0,5,0))),2)
        self.assertEqual(actor.observe((.8,5,0)),())
        self.assertEqual(len(actor.observe((2,5,0))),2)

    def test_reset_removes_water_and_can_enter_again_after_respawn(self):
        actor=self.actor();actor.observe((0,5,0))
        reset=actor.reset()
        self.assertEqual(reset[0][:2],b'\x08\x09')
        self.assertFalse(actor.inside)
        self.assertEqual(actor.reset(),())
        self.assertEqual(len(actor.observe((0,5,0))),2)

    def test_wrong_map_is_refused(self):
        with self.assertRaisesRegex(ValueError,'does not match'):
            self.load().actor(502,1,9.,clearance=1.44)

    def test_disabled_and_malformed_profiles_are_refused(self):
        for change in [dict(enabled=False),dict(map_ids=[True]),dict(map_ids=[501,501]),
                       dict(map_ids=[[501]]),dict(water_surfaces=[]),dict(speed_policy={})]:
            self.data={**profile(),**change}
            with self.assertRaises(ValueError):self.load()

    def test_source_catalog_covers_every_table_scene_without_claiming_playability(self):
        catalog=ROOT/'artifacts/runtime/myhero_map_environment_candidates_v1/catalog.json'
        if not catalog.exists():self.skipTest('catalog artifact not staged')
        data=json.loads(catalog.read_text(encoding='utf-8-sig'))
        self.assertEqual((data['map_rows'],data['distinct_scenes']),(29,19))
        missing=next(p for p in data['profiles'] if 904 in p['map_ids'])
        self.assertFalse(missing['enabled'])
        self.assertIn('scene document absent',missing['issues'])
        self.assertEqual([p['scene'] for p in data['profiles'] if p['enabled']],['miwusenlin.osm'])

    def battle(self):
        ground=SimpleNamespace(offset=1.44,height_at=lambda x,z,y:y,walk_step=lambda start,x,z:start[1])
        role=SimpleNamespace(char_id=1,char_name='WaterHero',sex=1,level=60)
        battle=LocalBattleSession(role,map_id=501,ground=ground,move_speed=9.,environment=self.load())
        battle.loaded=battle.active=True
        battle.now_ms=lambda:200
        return battle

    def test_speed_change_rebases_prediction_without_rewinding_distance(self):
        battle=self.battle()
        battle.main_motion=((-2.,5.,0.),(10.,5.,0.),0)
        position=battle.main_position_at(200)
        self.assertAlmostEqual(position[0],-.2)
        frames=battle._sync_terrain(1,position,200)
        self.assertEqual(len(frames),2)
        self.assertAlmostEqual(battle.main_position_at(400)[0],.88)
        self.assertFalse(any(f[:2]==b'\x04\x01' for f in frames))

    def test_human_and_bot_speeds_and_water_state_are_independent(self):
        battle=self.battle()
        battle._sync_terrain(1,(0,5,0),100)
        self.assertAlmostEqual(battle.move_speed,5.4)
        self.assertAlmostEqual(battle.bot.policy.move_speed,7.2)
        frames=battle._sync_terrain(battle.bot_id,(0,5,0),100)
        self.assertEqual(struct.unpack_from('<I',frames[1],2)[0],battle.bot_id)
        self.assertAlmostEqual(battle.bot.policy.move_speed,4.32)
        battle._sync_terrain(1,(2,5,0),200)
        self.assertAlmostEqual(battle.move_speed,9.)
        self.assertAlmostEqual(battle.bot.policy.move_speed,4.32)

    def test_respawn_resets_water_speed_before_native_relive(self):
        battle=self.battle()
        battle._sync_terrain(1,(0,5,0),100)
        battle.main_hp=0
        battle._respawn_at[1]=1000
        frames=battle._respawn_due(1000)
        self.assertEqual([f[:2] for f in frames],
            [b'\x08\x09',b'\x07\x08',b'\x07\x02',b'\x04\x1c',b'\x04\x21',b'\x08\x09'])
        self.assertAlmostEqual(battle.move_speed,9.)
        self.assertEqual(battle.main_hp,100)
        self.assertFalse(battle._terrain[1].inside)

    def test_water_exit_is_not_logged_as_a_respawn(self):
        events=[]
        logger=SimpleNamespace(_log=lambda level,event,**fields:events.append((event,fields)))
        frames=[*plan_wading_transition(1,entering=True,base_speed=9.),
                *plan_wading_transition(1,entering=False,base_speed=9.)]
        GameHandshakeSession._log_battle_health(logger,frames)
        self.assertNotIn('battle_actor_respawned',[e for e,_ in events])
        self.assertEqual([f['inside'] for e,f in events if e=='battle_water_changed'],[True,False])
        self.assertEqual(len([e for e,_ in events if e=='battle_speed_changed']),2)
        GameHandshakeSession._log_battle_health(logger,list(build_respawn_sequence(1,max_hp=100,pos_x=-40,pos_z=0)))
        self.assertEqual([e for e,_ in events].count('battle_actor_respawned'),1)


if __name__=='__main__':unittest.main()
