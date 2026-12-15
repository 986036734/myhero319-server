"""Validate opt-in batch world creation without launching any native game code."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from server.myhero_battle_world import BattleWorldLayout
from server.myhero_scene_npc_codec import decode_add_scene_npc, NpcHpUpdate, SceneNpcCodecError
from server.myhero_battle_service import LocalBattleSession
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_postauth_codec import CharacterRecord

ROOT=Path(__file__).resolve().parents[1]
COLLISION=ROOT/'artifacts/runtime/myhero_battle_map1_collision.json'


def synthetic_world_layout():
    data=json.loads((ROOT/'artifacts/runtime/myhero_battle_world_layout.candidate.json').read_text())
    data.update(enabled=True,requires_npc_protocol_verification=False,
        policy='SYNTHETIC_CODEC_TEST_NOT_FOR_NATIVE_DEPLOYMENT',
        spawn_wire_fields=dict(unknown_byte_02=0,unknown_f32_12=.5,unknown_u32_16=13,
                               unknown_u32_1a=100,unknown_u32_1e=100))
    return data


class BattleWorldTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'world.json'
        self.data=synthetic_world_layout()

    def load(self,data=None):
        self.path.write_text(json.dumps(self.data if data is None else data))
        return BattleWorldLayout.load(self.path,COLLISION)

    def test_batch_contains_each_owned_layout_npc_once(self):
        world=self.load()
        frames=world.spawn_frames(map_id=501,actor_ids=(1,0x70000001))
        parsed=[decode_add_scene_npc(f) for f in frames]
        self.assertEqual(len(parsed),40)
        self.assertEqual({p.npc_id for p in parsed},{o['instance_id'] for o in self.data['objects']})
        self.assertEqual({p.base_id for p in parsed},set(range(11000,11010))|{12000,20000,20002})
        self.assertTrue(all(p.unknown_u32_1a==100 and p.unknown_u32_16==13 for p in parsed))

    def test_draft_and_unreviewed_profile_are_not_loaded(self):
        for key in ('enabled','requires_npc_protocol_verification'):
            data=deepcopy(self.data)
            data[key]=False if key=='enabled' else True
            with self.assertRaises(ValueError):self.load(data)
        data=deepcopy(self.data);del data['spawn_wire_fields']
        with self.assertRaises(ValueError):self.load(data)

    def test_bad_collision_ids_base_camp_and_coordinates_rejected(self):
        cases=[]
        data=deepcopy(self.data);data['collision_sha256']='0'*64;cases.append(data)
        data=deepcopy(self.data);data['objects'][1]['instance_id']=data['objects'][0]['instance_id'];cases.append(data)
        for key,value in (('base_npc_id',65535),('camp',7),('position',[float('nan'),0,0])):
            data=deepcopy(self.data);data['objects'][0][key]=value;cases.append(data)
        for data in cases:
            with self.assertRaises(ValueError):self.load(data)

    def test_wrong_map_or_player_id_collision_rejected_before_send(self):
        world=self.load()
        with self.assertRaises(ValueError):world.spawn_frames(map_id=1,actor_ids=(1,2))
        with self.assertRaises(ValueError):world.spawn_frames(map_id=501,actor_ids=(world.objects[0].instance_id,2))

    def test_scene_load_sends_world_after_actors_before_sync_and_not_twice(self):
        world=self.load()
        ground=BattleGround.load(COLLISION,map_id=1,actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        battle=LocalBattleSession(CharacterRecord(1,'Hero',1,60),map_id=501,
                                  ground=ground,move_speed=9,world_layout=world)
        self.assertEqual(battle.poll(),[])
        frames=battle.map_loaded(501)
        self.assertEqual(len(frames),51)
        self.assertEqual([f[:2] for f in frames[9:-2]],[b'\x04\x05']*40)
        self.assertEqual(frames[-2][:2],b'\x02\x0d')
        self.assertEqual(battle.map_loaded(501),[])
        battle.close()
        self.assertEqual(battle.map_loaded(501),[])

    def test_explicit_initial_hp_follows_its_own_spawn_in_family09(self):
        for item in self.data['objects']:item['initial_hp']=100
        world=self.load()
        frames=world.spawn_frames(map_id=501,actor_ids=(1,0x70000001))
        self.assertEqual(len(frames),80)
        for spawn,update in zip(frames[::2],frames[1::2]):
            npc=decode_add_scene_npc(spawn);hp=NpcHpUpdate.decode(update)
            self.assertEqual((hp.npc_id,hp.hp),(npc.npc_id,100))

    def test_zero_bool_and_out_of_range_initial_hp_are_refused(self):
        for hp in (0,-1,True,1.0,0x100000000):
            data=deepcopy(self.data);data['objects'][0]['initial_hp']=hp
            with self.assertRaises(ValueError):self.load(data)

    def test_npc_hp_strict_width_and_family_differ_from_character_hp(self):
        frame=NpcHpUpdate(0x6000ff01,100).encode()
        self.assertEqual(frame.hex(),'090001ff006064000000')
        self.assertEqual(NpcHpUpdate.decode(frame).hp,100)
        self.assertEqual(NpcHpUpdate.decode(NpcHpUpdate(1,0).encode()).hp,0)
        for bad in (frame[:-1],frame+b'\0',b'\x07\x02'+frame[2:]):
            with self.assertRaises(SceneNpcCodecError):NpcHpUpdate.decode(bad)
        for id,hp in ((0,100),(True,100),(1,True),(1,-1)):
            with self.assertRaises(SceneNpcCodecError):NpcHpUpdate(id,hp).encode()


if __name__=='__main__':unittest.main()
