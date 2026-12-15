"""Real TCP regression for the integrated session-only construction/config flow."""
import unittest
import struct
from dataclasses import replace
from unittest.mock import patch

from server.myhero_gateway import MyHeroGateway
from server.myhero_battle_codec import BattleMapLoadedAck
from server.myhero_combat_codec import SkillReleaseRequest,SkillReleaseTarget
from server.myhero_world_pickup_codec import CarryPickupRequestCommand,AddNonCharacterCommand
from server import myhero_prepare_room_config_codec as pc
from server.myhero_harvest_runtime import GroundResource
from server.myhero_postauth_codec import PostAuthPhase
from tests import test_myhero_harvest_runtime as harvest_fixture
from tests import test_myhero_world_pickup_flow as pickup_fixture
snapshot=harvest_fixture.snapshot


class GameplayFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown=pickup_fixture.WorldPickupFlowTests.asyncTearDown
    receive=pickup_fixture.WorldPickupFlowTests.receive
    send=pickup_fixture.WorldPickupFlowTests.send
    connect=pickup_fixture.WorldPickupFlowTests.connect
    enter=pickup_fixture.WorldPickupFlowTests.enter
    assert_ignored=pickup_fixture.WorldPickupFlowTests.assert_ignored

    async def asyncSetUp(self):
        await harvest_fixture.HarvestFlowTests.asyncSetUp(self)
        config=replace(self.gateway.config,experimental_gameplay=True)
        await self.gateway.stop()
        self.gateway=MyHeroGateway(config,self.gateway.logger)
        await self.gateway.start()

    async def enter(self):
        from tests.test_myhero_room_flow import FRAME_CONN6
        client=await self.connect()
        frames=await self.collect(client,FRAME_CONN6)
        self.assertTrue(any(p[:2]==b'\x0e\x12' for p in frames))
        await self.send(client,b'\x04\x1a',0)
        return client

    async def collect(self,client,payload):
        from server.myhero_gateway import encode_frame
        marker=b'\x00\x01gameplay marker'
        client[1].write(encode_frame(payload)+encode_frame(marker))
        await client[1].drain()
        out=[]
        for _ in range(512):
            raw=await self.receive(client[0])
            if raw==marker:return out
            out.append(raw)
        self.fail('TCP response exceeded bound')

    async def load(self,client,map_id=501):
        self.assertEqual(await self.send(client,b'\x0e\x17'),[b'\x0e\x31'])
        frames=await self.collect(client,BattleMapLoadedAck(map_id).encode())
        battle=self.gateway.last_game_session.battle
        self.assertIsNotNone(battle.construction)
        self.assertEqual(len([p for p in frames if p[:2]==b'\x04\x33']),len(battle.construction.nodes))
        self.clock=[battle.now_ms()]
        battle.now_ms=lambda:self.clock[0]
        battle.bot.alive=False
        await self.send(client,b'\x04\x1a',0)
        return battle

    def position_at(self,battle,npc):
        x,_,z=npc.position
        y=battle.ground.height_at(x,z,npc.position[1]+battle.ground.offset)
        self.assertIsNotNone(y)
        battle.main_motion=None
        battle.main_position=(x,y,z)

    def swing(self,battle,npc,skill=13):
        return SkillReleaseRequest(skill,1,battle.main_position[0],battle.main_position[2],
            (SkillReleaseTarget(npc.instance_id,2),)).encode()

    async def worker(self,client,battle):
        axe=next(i for i,(item,_,_) in battle.ground_weapons.items() if item==10)
        await self.collect(client,CarryPickupRequestCommand(axe).encode())
        # Wave 29: wait for two-phase weapon pickup animation to commit 07/0c + 04/24 + 08/03.
        self.clock[0]+=1100
        battle.poll()

    async def harvest_one(self,client,battle,base_id,hits):
        node=next(n for n in battle.harvest.nodes.values() if n.npc.base_id==base_id)
        self.position_at(battle,node.npc)
        for _ in range(hits):
            frames=await self.collect(client,self.swing(battle,node.npc))
            self.clock[0]+=600
        spawn=next(p for p in frames if p[:2]==b'\x04\x18')
        material=AddNonCharacterCommand.decode(spawn)
        picked=await self.collect(client,CarryPickupRequestCommand(material.obj_id).encode())
        expected_pick = [b'\x04\x19',b'\x04\x1f',b'\x07\x08'] if base_id==20002 else [b'\x04\x19',b'\x04\x1f']
        self.assertEqual([p[:2] for p in picked],expected_pick)
        return material.obj_id

    async def test_harvest_deposit_build_upgrade_once_and_preserve_all_accounts(self):
        client=await self.enter();battle=await self.load(client)
        saved=snapshot(self.gateway.config.account_db)
        await self.worker(client,battle)
        node=next(n for n in battle.construction.nodes.values() if n.npc.base_id==12000)
        if node.npc.camp!=1:
            node.npc=replace(node.npc,camp=1)
            node.capture_state=3
            node.capture_progress=1.0
        original=node.npc
        self.position_at(battle,original)
        battle.main_position=(battle.main_position[0]+3.0,battle.main_position[1],battle.main_position[2])
        self.assertEqual(await self.collect(client,self.swing(battle,original,15)),[])
        for base,hits in ((20000,2),(20002,5)):
            await self.harvest_one(client,battle,base,hits)
            self.position_at(battle,original)
            battle.main_position=(battle.main_position[0]+3.0,battle.main_position[1],battle.main_position[2])
            request=b'\x04\x41'+original.instance_id.to_bytes(4,'little')
            deposited=await self.collect(client,request)
            expected_dep = (
                [b'\x04\x20',b'\x0e\x0c',b'\x0e\x0d',b'\x07\x08',b'\x04\x2a',b'\x04\x2a']
                if base==20002
                else [b'\x04\x20',b'\x0e\x0c',b'\x0e\x0d',b'\x04\x2a',b'\x04\x2a']
            )
            self.assertEqual([p[:2] for p in deposited],expected_dep)
            self.assertIsNone(battle.harvest.carried)
            self.assertEqual(await self.collect(client,request),[])
        self.assertEqual((battle.construction.wood,battle.construction.stone),(1,1))
        for i in range(3):
            self.clock[0]+=400
            frames=await self.collect(client,self.swing(battle,original,15))
            self.assertEqual(struct.unpack_from('<HH',frames[4],6),(i+1,3))
        replacement=next(p for p in frames if p[:2]==b'\x04\x05')
        self.assertEqual(struct.unpack_from('<H',replacement,7)[0],12001)
        self.assertEqual((node.npc.position,node.npc.camp),(original.position,original.camp))
        self.assertNotEqual(node.npc.instance_id,original.instance_id)
        self.assertEqual((battle.construction.wood,battle.construction.stone),(0,0))
        self.assertEqual(await self.collect(client,self.swing(battle,original,15)),[])
        self.assertEqual(await self.collect(client,self.swing(battle,node.npc,15)),[])
        self.assertEqual(snapshot(self.gateway.config.account_db),saved)

    async def test_permissions_replay_and_encoding_failures_do_not_consume_resources(self):
        client=await self.enter();battle=await self.load(client)
        await self.worker(client,battle)
        node=next(n for n in battle.construction.nodes.values() if n.target_base and n.npc.camp==1)
        enemy=next(n for n in battle.construction.nodes.values() if n.npc.camp==2)
        self.position_at(battle,node.npc)
        # This fixture isolates mutation failure; the other test obtains real
        # materials through native harvest/pickup requests.
        material=GroundResource(0x51009999,8,battle.main_position)
        battle.harvest.carried=material
        with patch('server.myhero_build_codec.TeamStoneSyncCommand.encode',side_effect=ValueError('encode fail')):
            self.assertEqual(await self.collect(client,b'\x04\x41'+node.npc.instance_id.to_bytes(4,'little')),[])
        self.assertIs(battle.harvest.carried,material)
        self.assertEqual(battle.construction.stone,0)
        self.assertEqual(await self.collect(client,b'\x04\x41'+enemy.npc.instance_id.to_bytes(4,'little')),[])
        self.assertIs(battle.harvest.carried,material)
        battle.harvest.carried=None
        battle.construction.wood=battle.construction.stone=1
        with patch('server.myhero_build_codec.BuildingProgressCommand.encode',side_effect=ValueError('encode fail')):
            self.assertEqual(await self.collect(client,self.swing(battle,node.npc,15)),[])
        self.assertEqual((node.progress,node.resources_reserved),(0,False))
        self.assertEqual((battle.construction.wood,battle.construction.stone),(1,1))
        other=await self.connect()
        self.assertEqual(await self.collect(other,self.swing(battle,node.npc,15)),[])

    async def test_room_config_camp_loading_end_and_return_are_connected(self):
        client=await self.enter()
        for request in (pc.SetTimeLimitRequest(600),pc.SetTeamLifeRequest(50),pc.SetRoomSizeRequest(20)):
            response,=await self.collect(client,request.encode())
            self.assertEqual(response[:2],b'\x0e\x12')
        response,=await self.collect(client,pc.ChangeCampRequest(2).encode())
        self.assertEqual(response,b'\x0e\x28'+self.alice.char_id.to_bytes(4,'little')+b'\x02')
        before=self.gateway.room_service.room_config(self.gateway.last_game_session.conn_id)
        invalid=pc.MapConfigPayload(999,600,20,8,0,50)
        self.assertEqual(await self.collect(client,invalid.encode_c2s_0e11()),[])
        self.assertEqual(self.gateway.room_service.room_config(self.gateway.last_game_session.conn_id),before)
        battle=await self.load(client)
        self.assertEqual((battle.camp,battle.team_lives),(2,{1:50,2:50}))
        self.assertLessEqual(battle.end_time_sec-self.clock[0]//1000,600)
        self.assertEqual(await self.collect(client,pc.SetTeamLifeRequest(100).encode()),[])
        battle.team_lives[2]=49
        self.clock[0]=battle.end_time_sec*1000
        frames=await self.collect(client,b'\x00\x01tick')
        self.assertEqual(frames[-1],b'\x0e\x30\x01')
        self.assertTrue(battle.finished)
        self.assertEqual(battle.poll(),[])
        self.assertEqual(await self.collect(client,b'\x04\x74'),[])
        self.assertIs(self.gateway.last_game_session.battle,battle)
        returned=await self.collect(client,b'\x02\x06')
        self.assertEqual([p[:2] for p in returned],[b'\x02\x07',b'\x07\x54',b'\x0e\x06',b'\x0e\x06',b'\x02\x0d'])
        session=self.gateway.last_game_session
        self.assertEqual(session.postauth_machine.phase,PostAuthPhase.HALL)
        self.assertIsNone(session.battle)
        self.assertEqual(self.gateway.room_service.registry.list_rooms(),())
        self.assertEqual(await self.collect(client,b'\x04\x74'),[])
        from tests.test_myhero_room_flow import FRAME_CONN6
        await self.collect(client,FRAME_CONN6)
        await self.send(client,b'\x04\x1a',0)
        self.assertEqual((await self.collect(client,pc.SetTeamLifeRequest(100).encode()))[0][:2],b'\x0e\x12')

    async def test_reviewed_mode_switch_reuses_same_world_and_native_quit_releases_room(self):
        client=await self.enter()
        config=pc.MapConfigPayload(1,600,6,1,0,0)
        self.assertEqual(await self.collect(client,config.encode_c2s_0e11()),[config.encode_s2c_0e12()])
        battle=await self.load(client,1)
        self.assertEqual((battle.map_id,battle.world_layout.map_id),(1,1))
        self.assertEqual(await self.collect(client,b'\x04\x74'),[])
        self.assertTrue(battle.active)
        returned=await self.collect(client,b'\x02\x06')
        self.assertTrue(any(p[:2]==b'\x02\x07' for p in returned))
        self.assertIsNone(self.gateway.last_game_session.battle)
        self.assertEqual(self.gateway.room_service.registry.list_rooms(),())
        self.assertFalse(self.gateway.room_service._configs)

    async def test_native_material_collision_0413_043e_is_consumed_once(self):
        from server.myhero_build_codec import ResourceHitAllyBuildingRequest,ResourceHitAllyBuildingAltRequest
        client=await self.enter();battle=await self.load(client)
        node=next(n for n in battle.construction.nodes.values() if n.npc.camp==1)
        self.position_at(battle,node.npc)
        for i,cls in enumerate((ResourceHitAllyBuildingRequest,ResourceHitAllyBuildingAltRequest)):
            material=GroundResource(0x51008000+i,8,battle.main_position)
            battle.harvest.ground[material.obj_id]=material
            args=dict(resource_kind=3,resource_obj_id=material.obj_id,
                pos_x=material.position[0],pos_z=material.position[2],building_npc_id=node.npc.instance_id)
            if cls is ResourceHitAllyBuildingRequest:args['building_kind']=2
            raw=cls(**args).encode()
            frames=await self.collect(client,raw)
            self.assertEqual([p[:2] for p in frames],[b'\x04\x19',b'\x0e\x0c',b'\x0e\x0d',b'\x04\x2a',b'\x04\x2a'])
            self.assertEqual(battle.construction.stone,i+1)
            self.assertEqual(await self.collect(client,raw),[])

    async def test_final_team_life_emits_one_settlement_and_stops_respawn(self):
        client=await self.enter();battle=await self.load(client)
        battle.team_lives[2]=1
        frames=battle._hit_frames(battle.character.char_id,battle.bot_id,hp=0,skill_id=3,
            origin=(-40,0),now=self.clock[0])
        self.assertEqual(frames[-2:],[b'\x04\x5b\x96\x00\x00\x00',b'\x0e\x30\x01'])
        self.assertTrue(battle.finished)
        self.clock[0]+=6000
        self.assertEqual(battle.poll(),[])
        self.assertEqual(battle.finish(1),[])


if __name__=='__main__':unittest.main()
