"""Real TCP checks of battle loading, owned actors and autonomous bot writes."""
import struct
from dataclasses import replace
from pathlib import Path
import unittest

from server.myhero_gateway import MyHeroGateway, encode_frame
from server.myhero_postauth_codec import PostAuthPhase, ScenePlayerPosCommand
from server.myhero_battle_codec import BattleMapLoadedAck, decode_add_battle_player
from server.myhero_scene_transition_codec import decode_into_scene
from server.myhero_movement_codec import decode_movement_response
from server.myhero_loadout_codec import ProfessionSyncCommand, ActorEquipSyncCommand, SkillListSyncCommand
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget, CharacterHpSyncFrame
from tests import test_myhero_room_flow as fixture

ROOT=Path(__file__).resolve().parents[1]


class BattleFlowTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown=fixture.RoomGatewayTests.asyncTearDown
    receive=fixture.RoomGatewayTests.receive
    send=fixture.RoomGatewayTests.send
    connect=fixture.RoomGatewayTests.connect
    assert_ignored=fixture.RoomGatewayTests.assert_ignored

    async def asyncSetUp(self):
        await fixture.RoomGatewayTests.asyncSetUp(self)
        config=replace(self.gateway.config,experimental_battles=True,
                       battle_collision_file=ROOT/'artifacts/runtime/myhero_battle_map1_collision.json')
        await self.gateway.stop()
        self.gateway=MyHeroGateway(config,self.gateway.logger)
        await self.gateway.start()

    async def enter(self):
        client=await self.connect()
        await self.send(client,fixture.FRAME_CONN6,5)
        await self.send(client,b'\x04\x1a',0)
        return client

    async def load(self, client):
        self.assertEqual(await self.send(client,b'\x0e\x17'),[b'\x0e\x31'])
        frames=await self.send(client,BattleMapLoadedAck(501).encode(),11)
        self.assertEqual([p[:2] for p in frames],
                         [b'\x04\x14',b'\x0e\x29',b'\x04\x01',b'\x04\x01',
                          b'\x07\x0c',b'\x04\x24',b'\x08\x03',b'\x07\x0c',b'\x04\x24',
                          b'\x02\x0d',b'\x04\x35'])
        return frames

    async def test_load_ack_precedes_spawn_and_bot_is_transient(self):
        client=await self.enter()
        frames=await self.load(client)
        self.assertEqual(decode_into_scene(frames[0]).map_id,501)
        bot=decode_add_battle_player(frames[1]).player
        self.assertEqual(bot.camp,2)
        self.assertNotEqual(bot.player_id,self.alice.char_id)
        own,enemy=map(ScenePlayerPosCommand.decode,frames[2:4])
        self.assertEqual((own.char_id,enemy.char_id),(self.alice.char_id,bot.player_id))
        self.assertLess(abs(own.pos_x-enemy.pos_x),44)
        self.assertAlmostEqual(own.pos_y+1.5,12.2265625,delta=.01)
        self.assertEqual(ProfessionSyncCommand.decode(frames[4]).profession_id,3)
        self.assertEqual(ActorEquipSyncCommand.decode(frames[5]).items[0].item_base_id,11)
        self.assertEqual([s.skill_id for s in SkillListSyncCommand.decode(frames[6]).skills],[3,4])
        session=self.gateway.last_game_session
        self.assertEqual(session.postauth_machine.phase,PostAuthPhase.BATTLE)
        self.assertFalse(session.postauth_machine.scene_sync_acked)
        self.assertFalse(session.battle.active)
        self.assertIsNotNone(self.gateway.room_service.registry.room_for_character(self.alice.char_id))
        self.assertEqual(self.characters.get_for_account('room_alice').char_id,self.alice.char_id)
        await self.send(client,b'\x04\x1a',0)
        movement=decode_movement_response(await self.receive(client[0]))
        self.assertEqual(movement.char_id,bot.player_id)
        self.assertLess(movement.target_position[0],movement.start_position[0])

    async def test_forged_or_duplicate_start_and_map_ack_do_not_reset_scene(self):
        client=await self.connect()
        await self.assert_ignored(client,b'\x0e\x17')
        await self.send(client,fixture.FRAME_CONN6,5)
        await self.assert_ignored(client,b'\x0e\x17')
        await self.send(client,b'\x04\x1a',0)
        self.assertEqual(await self.send(client,b'\x0e\x17'),[b'\x0e\x31'])
        await self.assert_ignored(client,b'\x0e\x17')
        await self.assert_ignored(client,BattleMapLoadedAck(1).encode())
        self.assertEqual(self.gateway.last_game_session.postauth_machine.phase,PostAuthPhase.BATTLE_LOADING)
        await self.send(client,BattleMapLoadedAck(501).encode(),11)
        await self.assert_ignored(client,BattleMapLoadedAck(501).encode())

    async def test_bot_updates_continue_across_partial_tcp_header(self):
        client=await self.enter()
        await self.load(client)
        await self.send(client,b'\x04\x1a',0)
        ping=b'\x00\x01partial header remains intact'
        framed=encode_frame(ping)
        client[1].write(framed[:1])
        await client[1].drain()
        first=await self.receive(client[0])
        self.assertEqual(first[:2],b'\x04\x04')
        client[1].write(framed[1:])
        await client[1].drain()
        found=False
        for _ in range(10):
            if await self.receive(client[0])==ping:
                found=True;break
        self.assertTrue(found)

    async def test_human_movement_preserved_and_disconnect_cleans_battle(self):
        client=await self.enter()
        await self.load(client)
        session=self.gateway.last_game_session
        battle=session.battle
        await self.send(client,b'\x04\x1a',0)
        await self.send(client,fixture.MOVE_REQUEST,0)
        for _ in range(10):
            raw=await self.receive(client[0])
            if raw[:2]==b'\x04\x04' and struct.unpack_from('<I',raw,2)[0]==self.alice.char_id:
                self.assertEqual(raw[6:],fixture.MOVE_REQUEST[2:]);break
        else:self.fail('missing human movement acknowledgement')
        await self.gateway.stop()
        self.assertTrue(battle.closed)
        self.assertIsNone(session.battle)
        self.assertEqual(self.gateway.room_service.registry.list_rooms(),())

    async def test_attack_is_owned_ack_gated_and_live_hp_uses_no_respawn(self):
        client=await self.enter()
        await self.load(client)
        battle=self.gateway.last_game_session.battle
        packet=SkillReleaseRequest(3,1,origin_x=-40,origin_z=0,
                    targets=(SkillReleaseTarget(battle.bot_id),)).encode()
        await self.assert_ignored(client,packet)
        self.assertEqual(battle.bot_hp,100)
        battle.now_ms=lambda:10000
        battle.bot.position=(-38,battle.main_position[1],0)
        await self.send(client,b'\x04\x1a',0)
        frames=await self.send(client,packet,2)
        self.assertEqual([p[:2] for p in frames],[b'\x08\x02',b'\x07\x02'])
        hp=CharacterHpSyncFrame.decode(frames[1])
        self.assertEqual((hp.char_id,hp.current_hp),(battle.bot_id,90))
        await self.assert_ignored(client,packet)  # duplicate during server CD
        self.assertEqual(battle.bot_hp,90)
        await self.assert_ignored(client,b'\x08\x01truncated')

    async def test_kill_then_server_timer_revives_bot_on_same_connection(self):
        client=await self.enter()
        await self.load(client)
        battle=self.gateway.last_game_session.battle
        clock=[10000]
        battle.now_ms=lambda:clock[0]
        battle.bot.position=(-38,battle.main_position[1],0)
        await self.send(client,b'\x04\x1a',0)
        battle._bot_attack_ready=100000
        packet=SkillReleaseRequest(3,1,origin_x=-40,origin_z=0,
                    targets=(SkillReleaseTarget(battle.bot_id),)).encode()
        for n in range(10):
            frames=await self.send(client,packet,4 if n==9 else 2)
            clock[0]+=400
        self.assertEqual([p[:2] for p in frames],
                         [b'\x08\x02',b'\x07\x02',b'\x04\x15',b'\x08\x12'])
        self.assertEqual(battle.bot_hp,0)
        clock[0]=battle._respawn_at[battle.bot_id]
        ping=b'\x00\x01server timer check'
        frames=await self.send(client,ping,5)
        self.assertEqual(frames[0],ping)
        self.assertEqual([p[:2] for p in frames[1:]],
                         [b'\x07\x02',b'\x04\x1c',b'\x04\x21',b'\x08\x09'])
        self.assertEqual(battle.bot_hp,100)
        self.assertTrue(battle.bot.alive)


if __name__=='__main__':unittest.main()
