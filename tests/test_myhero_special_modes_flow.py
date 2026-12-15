"""Native packets drive solo rescue, zombie rounds and persistent cake rewards."""
from dataclasses import replace
from pathlib import Path
import struct,unittest
from unittest.mock import patch
from server.myhero_gateway import MyHeroGateway
from server.myhero_prepare_room_config_codec import MapConfigPayload
from server.myhero_world_pickup_codec import CarryPickupRequestCommand
from server.myhero_world_resource_codec import CarryAttachCommand
from server.myhero_special_modes_codec import ChangeCakeRoomC2S,StartBuildCakeC2S
from tests import test_myhero_battle_rewards as fixture
from tests import test_myhero_gameplay_flow as gameplay_fixture

ROOT=Path(__file__).resolve().parents[1]

class SpecialModesFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown=fixture.BattleRewardTests.asyncTearDown
    receive=fixture.BattleRewardTests.receive
    send=fixture.BattleRewardTests.send
    collect=fixture.BattleRewardTests.collect
    connect=fixture.BattleRewardTests.connect
    enter=fixture.BattleRewardTests.enter
    load=fixture.BattleRewardTests.load

    async def asyncSetUp(self):
        await fixture.BattleRewardTests.asyncSetUp(self)
        config=replace(self.gateway.config,special_modes_file=ROOT/'artifacts/runtime/myhero_special_modes_v1/profiles.json')
        await self.gateway.stop();self.gateway=MyHeroGateway(config,self.gateway.logger);await self.gateway.start()

    async def mode(self,map_id):
        client=await self.enter()
        config=MapConfigPayload(map_id,5 if map_id==401 else 600,6,6 if map_id==401 else 1,0,0)
        self.assertTrue(await self.collect(client,config.encode_c2s_0e11()))
        battle=await self.load(client,map_id)
        await self.collect(client,b'\x00\x01scene ack barrier')
        return client,battle

    async def cake(self):
        client=await self.connect()
        frames=await self.collect(client,ChangeCakeRoomC2S(0).encode())
        self.assertEqual([p[:2] for p in frames],[b'\x0e\x03',b'\x0e\x2a',b'\x0e\x33'])
        frames=await self.collect(client,b'\x0e\x37\x2d\x01')
        self.assertTrue(any(p[:2]==b'\x04\x77' for p in frames))
        battle=self.gateway.last_game_session.battle
        self.assertEqual(battle.map_id,301)
        self.clock=[battle.now_ms()];battle.now_ms=lambda:self.clock[0]
        await self.collect(client,b'\x04\x1a')
        battle.main_position=battle.cake.npc.position;battle.main_motion=None
        return client,battle

    async def test_cake_waits_for_real_scene_ack_and_stays_out_of_battle_room_list(self):
        from server.myhero_room_list_codec import RoomListResponse
        client=await self.connect()
        frames=await self.collect(client,ChangeCakeRoomC2S(0).encode())
        # Golden native 0e/33 bytes: map 301, 1 participant, capacity 24,
        # neutral field08/flag0a. IntoScene alone cannot load rest_cake.osm.
        self.assertEqual(frames[-1],bytes.fromhex('0e332d0101001800000000'))
        session=self.gateway.last_game_session;battle=session.battle
        self.assertFalse(battle.loaded)
        self.assertFalse(battle.active)
        self.assertEqual(RoomListResponse.decode(session._hall_list_payload()).entries,())
        self.assertEqual(await self.collect(client,b'\x04\x1a'),[])
        self.assertEqual(await self.collect(client,b'\x04\x72'+battle.cake.npc.instance_id.to_bytes(4,'little')),[])
        self.assertEqual(await self.collect(client,b'\x0e\x37\x01\x00'),[])
        loaded=await self.collect(client,b'\x0e\x37\x2d\x01')
        self.assertEqual(loaded[0][:2],b'\x04\x14')
        self.assertTrue(battle.loaded)
        await self.collect(client,b'\x04\x1a')
        self.assertTrue(battle.active)

    async def test_princess_real_kind2_carry_putdown_rescue_and_hold_win(self):
        client,battle=await self.mode(1);mode=battle.special
        self.assertEqual(len(mode.princesses),2)
        queen=mode.princesses[battle.camp];battle.main_position=queen.npc.position
        carried=await self.collect(client,CarryPickupRequestCommand(queen.npc.instance_id,2).encode())
        frame=CarryAttachCommand.decode(next(p for p in carried if p[:2]==b'\x04\x1f'))
        self.assertEqual((frame.carried_kind,frame.base_id,frame.carry_variant),(2,13000,battle.camp))
        self.assertFalse(any(p[:2]==b'\x04\x2e' for p in carried))
        dropped=await self.collect(client,b'\x04\x3d'+struct.pack('<ff',1,0))
        self.assertTrue(any(p[:2]==b'\x04\x3f' for p in dropped))
        replacement=mode.princesses[battle.camp]
        self.assertNotEqual(replacement.npc.instance_id,queen.npc.instance_id)
        self.assertEqual(replacement.state,5)
        await self.collect(client,CarryPickupRequestCommand(replacement.npc.instance_id,2).encode())
        battle.main_position=mode.thrones[battle.camp];self.clock[0]+=1000
        throne=await self.collect(client,b'\x00\x01rescue throne')
        self.assertTrue(any(p[:2]==b'\x04\x20' for p in throne))
        self.assertEqual(mode.princesses[battle.camp].state,4)
        self.clock[0]+=15000
        win=await self.collect(client,b'\x00\x01hold throne')
        self.assertEqual([p for p in win if p[:2]==b'\x0e\x30'],[b'\x0e\x30'+bytes([battle.camp])])
        self.assertTrue(battle.finished)

    async def test_princess_death_drop_and_timeout_reset_do_not_change_account(self):
        client,battle=await self.mode(1);mode=battle.special
        before=gameplay_fixture.snapshot(self.gateway.config.account_db)
        queen=mode.princesses[1];battle.main_position=queen.npc.position
        await self.collect(client,CarryPickupRequestCommand(queen.npc.instance_id,2).encode())
        frames=battle._hit_frames(battle.bot_id,battle.character.char_id,hp=0,skill_id=3,origin=(0,0),now=self.clock[0])
        self.assertTrue(any(p[:2]==b'\x04\x20' for p in frames))
        self.assertIsNone(mode.carried)
        self.clock[0]+=30001
        await self.collect(client,b'\x00\x01princess reset')
        self.assertEqual(mode.princesses[1].state,1)
        self.assertEqual(gameplay_fixture.snapshot(self.gateway.config.account_db),before)

    async def test_zombie_infection_round_reset_and_five_round_settlement(self):
        client,battle=await self.mode(401);mode=battle.special
        for current in range(1,6):
            self.clock[0]=mode.ready_at+1
            started=await self.collect(client,b'\x00\x01zombie ready')
            self.assertTrue(any(p[:2]==b'\x07\x0c' and p[6]==51 for p in started))
            battle.bot.position=battle.main_position;battle.bot._last_tick=self.clock[0]-1000
            self.clock[0]+=1500
            infected=await self.collect(client,b'\x00\x01zombie contact')
            self.assertTrue(mode.infected,dict(round=current,clock=self.clock[0],ready=battle._bot_attack_ready,
                bot_alive=battle.bot.alive,bot_hp=battle.bot_hp,main_hp=battle.main_hp,
                ground=battle.ground.walk_step(battle.main_position,*battle.main_position[::2]),frames=[p[:2].hex() for p in infected]))
            self.assertEqual(battle.main_loadout.profession_id,51)
            self.assertTrue(any(p[:2]==b'\x07\x0c' and int.from_bytes(p[2:6],'little')==battle.character.char_id for p in infected))
            if current<5:
                self.clock[0]=mode.wait_until+1
                await self.collect(client,b'\x00\x01next round')
                self.assertEqual((mode.round,battle.main_loadout.profession_id),(current+1,3))
            else:
                self.assertEqual([p for p in infected if p[:2]==b'\x0e\x30'],[b'\x0e\x30\x02'])
                self.assertTrue(battle.finished)

    async def test_cake_start_stop_complete_and_relogin_keep_cream_and_exp(self):
        client,battle=await self.cake();cake=battle.cake
        wallet=self.gateway.wallet_store.get_for_account('room_alice')
        request=StartBuildCakeC2S(cake.npc.instance_id).encode()
        self.assertTrue(any(p[:2]==b'\x04\x73' for p in await self.collect(client,request)))
        self.clock[0]+=5000
        halfway=await self.collect(client,b'\x00\x01half cake')
        self.assertTrue(any(p[:2]==b'\x04\x76' and int.from_bytes(p[6:10],'little')==50 for p in halfway))
        stopped=await self.collect(client,b'\x04\x74')
        self.assertTrue(any(p[:2]==b'\x04\x75' for p in stopped))
        self.assertIs(self.gateway.last_game_session.battle,battle)
        self.assertEqual(cake.state.cream,10)
        await self.collect(client,request);self.clock[0]+=10000
        done=await self.collect(client,b'\x00\x01complete cake')
        self.assertTrue(any(p[:2]==b'\x04\x79' for p in done))
        self.assertEqual((cake.state.cream,cake.state.exp_got),(9,20))
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,20)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice'),wallet)
        _,receipt=self.gateway.cake_store.award('room_alice',self.alice.char_id,0,lambda *args:())
        self.assertFalse(receipt.applied)
        self.assertEqual(self.gateway.cake_store.snapshot('room_alice',self.alice.char_id).cream,9)
        await self.gateway.stop();self.gateway=MyHeroGateway(self.gateway.config,self.gateway.logger);await self.gateway.start()
        reopened,again=await self.cake()
        self.assertEqual((again.cake.state.cream,again.cake.state.exp_got),(9,20))

    async def test_cake_encoding_failure_rolls_back_and_retries_without_free_cream(self):
        client,battle=await self.cake();cake=battle.cake
        request=StartBuildCakeC2S(cake.npc.instance_id).encode()
        await self.collect(client,request);self.clock[0]+=10000
        before=gameplay_fixture.snapshot(self.gateway.config.account_db)
        with patch('server.myhero_special_modes_codec.CakeRoomExpGotUpdateS2C.encode',side_effect=ValueError('encode fail')):
            await self.collect(client,b'\x00\x01failed cake')
        self.assertEqual(gameplay_fixture.snapshot(self.gateway.config.account_db),before)
        self.assertTrue(battle.active)
        for _ in range(10):
            await self.collect(client,b'\x00\x01cake credit');self.clock[0]+=10000
        self.assertEqual((cake.state.cream,cake.state.exp_got),(0,200))
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,200)
        self.assertIsNone(cake.started)
        self.assertFalse(any(p[:2]==b'\x04\x73' for p in await self.collect(client,request)))
        self.assertEqual(self.gateway.cake_store.snapshot('room_alice',self.alice.char_id).cream,0)

if __name__=='__main__':unittest.main()
