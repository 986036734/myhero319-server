"""Transient harvesting and carry over TCP, independent of account inventory."""
import contextlib
from dataclasses import replace
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from server.myhero_gateway import MyHeroGateway
from server.myhero_harvest_runtime import GroundResource, HarvestRuntime
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_loadout_codec import WORKER_L1_PRESET
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget, SkillAttackResultFrame
from server.myhero_world_pickup_codec import CarryPickupRequestCommand, AddNonCharacterCommand
from server.myhero_world_resource_codec import CarryAttachCommand, GroundResourceMotion, MaterialThrowRequest
from server.myhero_ground import BattleGround
from tests import test_myhero_world_pickup_flow as pickup_fixture
from tests import test_myhero_signin_gateway_flow as signin_fixture

ROOT = Path(__file__).resolve().parents[1]


def snapshot(path):
    with contextlib.closing(sqlite3.connect(path)) as db:
        names = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {n: tuple(db.execute('SELECT * FROM "'+n.replace('"','""')+'" ORDER BY rowid')) for n in names}


class HarvestFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown = pickup_fixture.WorldPickupFlowTests.asyncTearDown
    receive = pickup_fixture.WorldPickupFlowTests.receive
    send = pickup_fixture.WorldPickupFlowTests.send
    connect = pickup_fixture.WorldPickupFlowTests.connect
    assert_ignored = pickup_fixture.WorldPickupFlowTests.assert_ignored
    enter = pickup_fixture.WorldPickupFlowTests.enter
    load = pickup_fixture.WorldPickupFlowTests.load
    collect = signin_fixture.SignInGatewayTests.collect

    async def asyncSetUp(self):
        await pickup_fixture.WorldPickupFlowTests.asyncSetUp(self)
        config = replace(self.gateway.config, experimental_harvest=True)
        await self.gateway.stop()
        self.gateway = MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()

    async def worker(self):
        client = await self.enter()
        battle, weapons = await self.load(client)
        await self.send(client, CarryPickupRequestCommand(weapons[10]).encode(), 7)
        self.clock[0] += 1300
        clear = await self.collect(client, b'\x00\x01drain')
        self.assertIn(b'\x04\x20', [p[:2] for p in clear])
        return client, battle

    def at_node(self, battle):
        node = next(n for n in battle.harvest.nodes.values() if n.npc.base_id == 20002)
        x, _, z = node.npc.position
        y = battle.ground.height_at(x, z, node.npc.position[1] + battle.ground.offset)
        self.assertIsNotNone(y)
        battle.main_motion = None
        battle.main_position = (x, y, z)
        return node

    def request(self, battle, node, skill=13, level=1):
        return SkillReleaseRequest(skill, level, battle.main_position[0], battle.main_position[2],
            (SkillReleaseTarget(node.npc.instance_id, 2),)).encode()

    async def test_mine_drop_repeated_carry_and_death_keep_account_data_unchanged(self):
        client, battle = await self.worker()
        node = self.at_node(battle)
        saved = snapshot(self.gateway.config.account_db)
        attack = self.request(battle, node)
        first = await self.collect(client, attack)
        self.assertEqual([p[:2] for p in first], [b'\x08\x02', b'\x09\x00'])
        self.assertEqual(int.from_bytes(first[-1][6:10], 'little'), 80)
        result = SkillAttackResultFrame.decode(first[0])
        self.assertEqual(result.targets, ())
        self.assertEqual(await self.collect(client, attack), [])  # No second hit within cooldown.
        for remaining in (60,40,20):
            self.clock[0] += 600
            partial = await self.collect(client, attack)
            self.assertEqual([p[:2] for p in partial], [b'\x08\x02',b'\x09\x00'])
            self.assertEqual(int.from_bytes(partial[-1][6:10],'little'),remaining)
            self.assertEqual(node.npc.base_id,20002)
        self.clock[0] += 600
        second = await self.collect(client, attack)
        self.assertEqual([p[:2] for p in second], [b'\x08\x02',b'\x04\x06',b'\x04\x05',b'\x09\x00',b'\x04\x18'])
        self.assertEqual(struct.unpack_from('<H',second[2],7)[0],20003)
        self.assertEqual((node.npc.base_id,node.hp),(20003,100))
        resource = AddNonCharacterCommand.decode(second[-1])
        self.assertEqual(resource.item_base_id, 8)
        picked = await self.collect(client, CarryPickupRequestCommand(resource.obj_id).encode())
        self.assertEqual([p[:2] for p in picked], [b'\x04\x19', b'\x04\x1f', b'\x07\x08'])
        self.assertFalse(any(p[:2] == b'\x04\x2e' for p in picked))
        carried = CarryAttachCommand.decode(picked[1])
        self.assertEqual(
            picked[1],
            b'\x04\x1f\x01\x00\x00\x00' + resource.obj_id.to_bytes(4, 'little')
            + b'\x03\x08\x00\x00',
        )
        self.assertEqual(
            (carried.base_id, carried.carried_object_id, carried.carry_variant),
            (8, resource.obj_id, 0),
        )
        # Actual native second-E frame captured at 15:23:45. 0443 belongs to
        # cooperative carrying; injecting it hid the missing 043d dispatch.
        native_putdown = bytes.fromhex('043d2ebdbb33000080bf')
        drop = await self.collect(client, native_putdown)
        self.assertEqual([p[:2] for p in drop], [b'\x04\x3f', b'\x04\x18', b'\x07\x08'])
        self.assertEqual(drop[0], b'\x04\x3f\x01\x00\x00\x00' + native_putdown[2:])
        self.assertEqual(AddNonCharacterCommand.decode(drop[1]).obj_id, resource.obj_id)
        self.assertEqual(await self.collect(client, native_putdown), [])
        for raw in ('043df304353ff404353f', '043d000080bf2ebd3bb3'):
            await self.collect(client, CarryPickupRequestCommand(resource.obj_id).encode())
            repeated = await self.collect(client, bytes.fromhex(raw))
            self.assertEqual([p[:2] for p in repeated], [b'\x04\x3f', b'\x04\x18', b'\x07\x08'])
            self.assertEqual(struct.unpack_from('<I', repeated[0], 2)[0], 1)
            self.assertAlmostEqual(sum(v*v for v in struct.unpack_from('<ff', repeated[0], 6)), 1., delta=1e-6)
        await self.collect(client, CarryPickupRequestCommand(resource.obj_id).encode())
        death = battle._hit_frames(battle.bot_id, battle.character.char_id, hp=0,
            skill_id=3, origin=(0., 0.), now=self.clock[0])
        self.assertEqual([p[:2] for p in death[:2]], [b'\x04\x20', b'\x04\x18'])
        self.assertIsNone(battle.harvest.carried)
        self.assertEqual(snapshot(self.gateway.config.account_db), saved)
        self.clock[0] += 45000
        refreshed = battle.harvest.poll(self.clock[0])
        self.assertEqual(refreshed, [])  # A yielding ore stage remains alive.
        self.assertEqual(node.hp, 100)

    async def test_full_charge_yields_per_stage_until_empty_model_then_refreshes(self):
        client,battle = await self.worker()
        node = self.at_node(battle)
        saved = snapshot(self.gateway.config.account_db)
        obj_id = node.npc.instance_id
        resource_ids = []
        for next_base in (20003,20004,20005):
            first = await self.collect(client,self.request(battle,node,14,4))
            self.assertEqual([p[:2] for p in first],[b'\x08\x02',b'\x09\x00'])
            self.assertEqual(int.from_bytes(first[1][6:10],'little'),50)
            self.clock[0] += 600
            second = await self.collect(client,self.request(battle,node,14,4))
            self.assertEqual([p[:2] for p in second],[b'\x08\x02',b'\x04\x06',b'\x04\x05',b'\x09\x00',b'\x04\x18'])
            replacement_id = struct.unpack_from('<I',second[2],3)[0]
            self.assertNotEqual(replacement_id,obj_id)
            self.assertNotIn(obj_id,battle.harvest.nodes)
            self.assertIs(battle.harvest.nodes[replacement_id],node)
            obj_id = replacement_id
            self.assertEqual(struct.unpack_from('<H',second[2],7)[0],next_base)
            self.assertEqual(struct.unpack_from('<I',second[3],6)[0],100)
            self.assertEqual(node.npc.base_id,next_base)
            resource_ids.append(AddNonCharacterCommand.decode(second[-1]).obj_id)
            self.clock[0] += 600
        self.assertEqual(len(set(resource_ids)),3)
        self.assertEqual(node.hp,0)
        after_empty = await self.collect(client,self.request(battle,node))
        self.assertEqual([p[:2] for p in after_empty],[b'\x08\x02'])
        self.assertEqual(len(battle.harvest.ground),3)
        self.clock[0] += 45000
        refreshed = battle.harvest.poll(self.clock[0])
        self.assertEqual([p[:2] for p in refreshed],[b'\x04\x06',b'\x04\x05',b'\x09\x00'])
        self.assertEqual(struct.unpack_from('<H',refreshed[1],7)[0],20002)
        self.assertEqual((node.npc.base_id,node.hp,node.progress),(20002,100,0))
        self.assertEqual(snapshot(self.gateway.config.account_db),saved)

    async def test_native_attack_while_carrying_throws_then_e_putdown_still_works(self):
        client,battle = await self.worker()
        self.at_node(battle)
        saved = snapshot(self.gateway.config.account_db)
        resource=GroundResource(0x51000000,8,battle.main_position)
        battle.harvest.ground[resource.obj_id]=resource
        await self.collect(client,CarryPickupRequestCommand(resource.obj_id).encode())
        # Actual native request which set MainPlayer+5f5 and locked out E.
        raw=bytes.fromhex('0411000080bf2ebd3bb3fcc3804217f14141b178e241')
        request=MaterialThrowRequest.decode(raw)
        battle.main_position=(request.origin_x,request.origin_y,request.origin_z)
        battle.main_motion=None
        for invalid in (raw[:-1],raw+b'\x00',raw[:2]+struct.pack('<f',float('nan'))+raw[6:],
                        raw[:10]+struct.pack('<f',2000.)+raw[14:]):
            self.assertEqual(await self.collect(client,invalid),[])
            self.assertEqual(battle.harvest.carried,resource)
        thrown=await self.collect(client,raw)
        self.assertEqual([p[:2] for p in thrown],[b'\x04\x12',b'\x04\x18',b'\x07\x08'])
        self.assertEqual(thrown[0],b'\x04\x12'+(1).to_bytes(4,'little')+raw[2:]+bytes(5))
        self.assertEqual(len(thrown[0]),31)
        self.assertIsNone(battle.harvest.carried)
        # The throw response and ordinary E response must each clear the same
        # native pending latch, so exercise both paths in one TCP session.
        self.at_node(battle)
        battle.harvest.ground[resource.obj_id]=replace(resource,position=battle.main_position)
        await self.collect(client,CarryPickupRequestCommand(resource.obj_id).encode())
        dropped=await self.collect(client,bytes.fromhex('043d0000803f00000000'))
        self.assertEqual([p[:2] for p in dropped],[b'\x04\x3f',b'\x04\x18',b'\x07\x08'])
        self.assertEqual(snapshot(self.gateway.config.account_db),saved)

    async def test_native_putdown_rejects_wrong_state_and_invalid_directions(self):
        client, battle = await self.worker()
        self.at_node(battle)
        resource = GroundResource(0x51000000, 8, battle.main_position)
        battle.harvest.ground[resource.obj_id] = resource
        await self.collect(client, CarryPickupRequestCommand(resource.obj_id).encode())
        saved = snapshot(self.gateway.config.account_db)
        raw = bytes.fromhex('043d0000803f00000000')
        invalid = [raw[:-1], raw+b'\x00', b'\x04\x43', b'\x04\x42\x01\x00\x00\x00']
        invalid += [b'\x04\x3d'+struct.pack('<ff', x, z)
                    for x, z in ((float('nan'), 1.), (1., float('inf')), (0., 0.), (2000., 2000.))]
        for frame in invalid:
            self.assertEqual(await self.collect(client, frame), [])
            self.assertEqual(battle.harvest.carried, resource)
            self.assertEqual(battle.harvest.ground, {})
        battle.main_hp = 0
        self.assertEqual(await self.collect(client, raw), [])
        battle.main_hp = 100
        session = self.gateway.last_game_session
        session.selected_character_id += 1
        self.assertEqual(await self.collect(client, raw), [])
        session.selected_character_id -= 1
        session.postauth_machine.scene_sync_acked = False
        self.assertEqual(await self.collect(client, raw), [])
        session.postauth_machine.scene_sync_acked = True
        self.assertEqual(battle.harvest.carried, resource)
        dropped = await self.collect(client, raw)
        self.assertEqual(dropped[0], bytes.fromhex('043f010000000000803f00000000'))
        self.assertEqual(snapshot(self.gateway.config.account_db), saved)

    async def test_real_rolled_ore_position_becomes_pickable_and_stale_reports_are_ignored(self):
        client, battle = await self.worker()
        self.at_node(battle)
        saved = snapshot(self.gateway.config.account_db)
        obj_id = 0x51000000
        resource = GroundResource(obj_id, 8, (38.266876220703125, 12.17578125, 17.203125))
        battle.harvest.ground[obj_id] = resource
        battle.harvest._motion_origins[obj_id] = resource.position
        # Original post-drop native 0451 at 16:16:20.933. X/Z moved ~14m
        # from server drop; all remaining floats are NOT a world position.
        raw = bytes.fromhex('045100000051a2fbc14182de7941000000000000000000000000c653f53a8078cc3b4b9c9e3a6f792e3cd2860b3f98e48c3ca592563f')
        motion = GroundResourceMotion.decode(raw)
        actor_before = battle.main_position
        session = self.gateway.last_game_session
        session.selected_character_id += 1
        self.assertEqual(await self.collect(client, raw), [])
        session.selected_character_id -= 1
        session.postauth_machine.scene_sync_acked = False
        self.assertEqual(await self.collect(client, raw), [])
        session.postauth_machine.scene_sync_acked = True
        self.assertEqual(battle.harvest.ground[obj_id], resource)
        reply = await self.collect(client, raw)
        self.assertEqual(reply, [b'\x04\x5e'+raw[2:6]+(1).to_bytes(4,'little')+raw[6:]])
        self.assertEqual(len(reply[0]),58)
        moved = battle.harvest.ground[obj_id]
        self.assertEqual((moved.position[0], moved.position[2]), (motion.x, motion.z))
        self.assertEqual(battle.main_position, actor_before)
        self.assertGreater(moved.position[1], 5.)  # map-derived Y, never raw physics[0].
        with patch.object(GroundResourceMotion, 'confirmation', side_effect=ValueError('test encode failure')):
            self.assertEqual(await self.collect(client, raw), [])
        self.assertEqual(battle.harvest.ground[obj_id], moved)
        for frame in (raw[:-1], raw+b'\x00', raw[:6]+struct.pack('<f',float('nan'))+raw[10:],
                      raw[:6]+struct.pack('<f',2000.)+raw[10:]):
            self.assertEqual(await self.collect(client, frame), [])
            self.assertEqual(battle.harvest.ground[obj_id], moved)
        # A report for an actor, weapon or unregistered resource does nothing.
        self.assertEqual(await self.collect(client, raw[:2]+(1).to_bytes(4,'little')+raw[6:]), [])
        battle.main_position = moved.position
        picked = await self.collect(client, CarryPickupRequestCommand(obj_id).encode())
        self.assertEqual([p[:2] for p in picked], [b'\x04\x19', b'\x04\x1f', b'\x07\x08'])
        held = battle.harvest.carried
        self.assertEqual(await self.collect(client, raw), [])
        self.assertEqual(battle.harvest.carried, held)
        self.assertNotIn(obj_id, battle.harvest.ground)
        self.assertEqual(snapshot(self.gateway.config.account_db), saved)

    async def test_misses_tampered_skills_and_origin_do_not_damage_nodes(self):
        client, battle = await self.worker()
        node = self.at_node(battle)
        empty = SkillReleaseRequest(13, 1, *battle.main_position[::2], ()).encode()
        miss = await self.collect(client, empty)
        self.assertEqual(len(miss), 1)
        self.assertEqual(SkillAttackResultFrame.decode(miss[0]).targets, ())
        self.clock[0] += 600
        await self.assert_ignored(client, self.request(battle, node, 14, 255))
        forged = SkillReleaseRequest(13, 1, 2000., 2000.,
            (SkillReleaseTarget(node.npc.instance_id, 2),)).encode()
        await self.assert_ignored(client, forged)
        await self.assert_ignored(client, self.request(battle, node)[:-1])
        self.assertEqual(node.hp, 100)
        self.assertEqual(battle.harvest.ground, {})
        self.assertEqual(await self.collect(client, b'\x04\x43\x01'), [])
        self.assertEqual(await self.collect(client, b'\x04\x43'), [])


class HarvestEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = BattleWorldLayout.load(ROOT/'artifacts/runtime/myhero_battle_world_layout.v1.json',
                                           ROOT/'artifacts/runtime/myhero_battle_map1_collision.json')

    def test_failed_encoding_rolls_back_hp_and_resource_allocation(self):
        runtime = HarvestRuntime(self.layout, {1})
        node = next(n for n in runtime.nodes.values() if n.npc.base_id == 20000)
        pos = node.npc.position
        request = SkillReleaseRequest(13, 1, pos[0], pos[2], (SkillReleaseTarget(node.npc.instance_id, 2),))
        runtime.strike(1, WORKER_L1_PRESET, request, pos, 1000, lambda *a: True)
        with patch('server.myhero_harvest_runtime.build_ground_resource_spawn', side_effect=ValueError('test')):
            with self.assertRaises(ValueError):
                runtime.strike(1, WORKER_L1_PRESET, request, pos, 2000, lambda *a: True)
        self.assertEqual(node.hp, 50)
        self.assertEqual(runtime.ground, {})
        frames = runtime.strike(1, WORKER_L1_PRESET, request, pos, 2000, lambda *a: True)
        self.assertEqual([p[:2] for p in frames], [b'\x08\x02', b'\x09\x00', b'\x04\x30', b'\x04\x06', b'\x04\x05', b'\x04\x18'])
        self.assertTrue(all(p[0] not in (6, 0x15) for p in frames))
        self.assertFalse(any(n.npc.base_id in (20001, 20005, 20007, 20009) for n in runtime.nodes.values()))
        runtime.close()
        self.assertFalse(runtime.ground or runtime.nodes or runtime.carried)

    def test_failed_ore_yield_keeps_stage_progress_and_allocation_for_retry(self):
        runtime = HarvestRuntime(self.layout,{1})
        node = next(n for n in runtime.nodes.values() if n.npc.base_id==20002)
        original = node.npc
        pos = node.npc.position
        request = SkillReleaseRequest(13,1,pos[0],pos[2],(SkillReleaseTarget(node.npc.instance_id,2),))
        for i in range(4):
            runtime.strike(1,WORKER_L1_PRESET,request,pos,1000+i*600,lambda *a:True)
        next_id = runtime._next_id
        with patch('server.myhero_harvest_runtime.build_ground_resource_spawn',side_effect=ValueError('test')):
            with self.assertRaises(ValueError):
                runtime.strike(1,WORKER_L1_PRESET,request,pos,3400,lambda *a:True)
        self.assertIs(node.npc,original)
        self.assertEqual((node.hp,node.progress),(20,8))
        self.assertEqual(runtime.ground,{})
        self.assertEqual(runtime._next_id,next_id)
        self.assertEqual(runtime._next_node_id,0x52000000)
        runtime.strike(1,WORKER_L1_PRESET,request,pos,3400,lambda *a:True)
        self.assertEqual((node.npc.base_id,node.hp,node.progress),(20003,100,0))
        self.assertEqual(list(runtime.ground),[next_id])
        self.assertNotIn(original.instance_id,runtime.nodes)

    def test_absolute_script_import_does_not_require_workspace_cwd(self):
        with tempfile.TemporaryDirectory() as directory:
            code = ('import sys;sys.path.insert(0,'+repr(str(ROOT/'server'))+');'
                    'from myhero_harvest_runtime import HarvestRuntime;print("ok")')
            result = subprocess.run([sys.executable, '-B', '-c', code], cwd=directory,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_failed_putdown_encoding_preserves_carried_object(self):
        runtime = HarvestRuntime(self.layout, {1})
        runtime.carried = GroundResource(0x51000000, 8, (0., 0., 0.))
        resource = runtime.carried
        with patch('server.myhero_harvest_runtime.build_ground_resource_spawn', side_effect=ValueError('test')):
            with self.assertRaises(ValueError):
                runtime.put_down(1, (1., 2., 3.), direction=(1., 0.))
        self.assertEqual(runtime.carried, resource)
        self.assertEqual(runtime.ground, {})

    def test_resource_floor_projection_does_not_change_walking_limits(self):
        ground = BattleGround([((0.,0.,0.),(0.,0.,10.),(10.,0.,0.))], actor_height_offset=1.44)
        self.assertIsNone(ground.height_at(2., 2., 9.))
        self.assertEqual(ground.height_at(2., 2., 9., vertical_window=16.), 1.44)
        self.assertIsNone(ground.height_at(20., 20., 9., vertical_window=16.))


if __name__ == '__main__':
    unittest.main()
