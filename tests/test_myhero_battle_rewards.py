"""Reward transactions must survive retry, restart, ownership and encode failure."""
import asyncio
from dataclasses import replace
import sqlite3
import unittest
from unittest.mock import patch
from server.myhero_gateway import MyHeroGateway
from server.myhero_postauth_codec import SelectCharRequest,MainUserDataCommand
from server.myhero_battle_rewards import BattleRewardStore
from tests import test_myhero_gameplay_flow as fixture
from tests.test_myhero_room_flow import FRAME_CONN6


class BattleRewardTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown=fixture.GameplayFlowTests.asyncTearDown
    receive=fixture.GameplayFlowTests.receive
    send=fixture.GameplayFlowTests.send
    collect=fixture.GameplayFlowTests.collect
    load=fixture.GameplayFlowTests.load

    async def asyncSetUp(self):
        await fixture.GameplayFlowTests.asyncSetUp(self)
        config=replace(self.gateway.config,persistent_player_data=True,experimental_rewards=True)
        await self.gateway.stop()
        self.gateway=MyHeroGateway(config,self.gateway.logger)
        await self.gateway.start()

    async def connect(self):
        client=await fixture.GameplayFlowTests.connect(self,selected=False)
        selected=await self.collect(client,SelectCharRequest(self.alice.char_id).encode())
        self.assertTrue(any(p[:2]==b'\x07\x01' for p in selected))
        return client

    async def enter(self):
        client=await self.connect()
        await self.collect(client,FRAME_CONN6)
        await self.collect(client,b'\x04\x1a')
        return client

    async def test_owned_reward_is_atomic_idempotent_and_survives_store_restart(self):
        await self.connect()
        store=self.gateway.reward_store
        saved=fixture.snapshot(self.gateway.config.account_db)
        with self.assertRaises(ValueError):
            store.grant('room_alice',self.alice.char_id,'battle:encode-fail',cash=50,exp=100,
                prepare_delivery=lambda *args:(_ for _ in ()).throw(ValueError('encode failed')))
        self.assertEqual(fixture.snapshot(self.gateway.config.account_db),saved)
        with self.assertRaises(ValueError):
            store.grant('room_alice',self.alice.char_id+1,'battle:bad-owner',cash=50,exp=100,prepare_delivery=lambda *args:())
        first=store.grant('room_alice',self.alice.char_id,'battle:test-once',cash=50,exp=1605,prepare_delivery=lambda *args:())
        self.assertTrue(first.applied)
        self.assertEqual((first.progress.level,first.progress.exp),(2,5))
        replay=BattleRewardStore(store.path).grant('room_alice',self.alice.char_id,'battle:test-once',cash=50,exp=1605,
            prepare_delivery=lambda *args:())
        self.assertFalse(replay.applied)
        self.assertEqual((replay.wallet.cash,replay.progress),(first.wallet.cash,first.progress))
        with self.assertRaises(ValueError):store.grant('room_alice',self.alice.char_id,'battle:test-once',cash=51,exp=1605,
            prepare_delivery=lambda *args:())

    async def test_server_settlement_chest_and_relogin_keep_real_rewards_once(self):
        client=await self.enter();battle=await self.load(client)
        before=self.gateway.wallet_store.get_for_account('room_alice')
        battle.activity_count=1
        self.clock[0]=battle.end_time_sec*1000
        frames=await self.collect(client,b'\x00\x01end match')
        self.assertTrue(any(p[:2]==b'\x0e\x30' for p in frames))
        self.assertFalse(any(p[:2]==b'\x07\x1e' for p in frames))
        self.assertTrue(any(p[:2]==b'\x07\x0e' for p in frames))
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+25)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,50)
        await self.collect(client,b'\x00\x01retry tick')
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+25)
        chest=battle.reward_chest
        self.assertIsNotNone(chest)
        claimed=await self.collect(client,b'\x04\x2b'+chest.instance_id.to_bytes(4,'little'))
        self.assertTrue(any(p[:2]==b'\x04\x06' for p in claimed))
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+35)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,75)
        self.assertEqual(await self.collect(client,b'\x04\x2b'+chest.instance_id.to_bytes(4,'little')),[])
        await self.collect(client,b'\x02\x06')
        await self.collect(client,b'\x02\x08')
        await self.gateway.stop();self.gateway=MyHeroGateway(self.gateway.config,self.gateway.logger);await self.gateway.start()
        reopened=await self.connect()
        await self.collect(reopened,b'\x04\x1a')
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+35)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,75)

    async def test_no_reward_for_cancel_idle_or_early_finish_and_failed_encoding_retries(self):
        client=await self.enter();battle=await self.load(client)
        before=self.gateway.wallet_store.get_for_account('room_alice')
        battle.activity_count=1
        self.clock[0]=battle.end_time_sec*1000
        with patch('server.myhero_wave18_codec.encode_score_exp_sync_s2c',side_effect=ValueError('encode fail')):
            await self.collect(client,b'\x00\x01finish with failed reward')
            self.assertFalse(battle.reward_granted)
            self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice'),before)
        await self.collect(client,b'\x00\x01retry reward')
        self.assertTrue(battle.reward_granted)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+25)
        await self.collect(client,b'\x02\x06');await self.collect(client,FRAME_CONN6);await self.collect(client,b'\x04\x1a')
        second=await self.load(client)
        second.finish(1)
        await self.collect(client,b'\x00\x01early finish')
        self.assertIsNone(second.reward_chest)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+25)

    async def test_chest_encoding_rollback_retry_and_level_sync(self):
        import struct
        client = await self.enter()
        battle = await self.load(client)
        with self.gateway.wallet_store._connection() as db, db:
            db.execute("INSERT OR REPLACE INTO character_exp VALUES(?,1530)", (self.alice.char_id,))
        battle.activity_count = 1
        self.clock[0] = battle.end_time_sec * 1000
        frames = await self.collect(client, b'\x00\x01draw')
        self.assertIn(struct.pack('<BBII', 7, 14, 1580, 1580), frames)
        request = struct.pack('<BBI', 4, 43, battle.reward_chest.instance_id)
        before = self.gateway.wallet_store.get_for_account('room_alice')
        with patch('server.myhero_battle_interact_codec.FightRewardBoxDataResponse.encode',
                   side_effect=ValueError('fail box encoding')):
            await self.collect(client, request)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice'), before)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp, 1580)
        self.assertEqual(battle.reward_boxes_opened, 0)
        frames = await self.collect(client, request)
        self.assertEqual(sum(p[:2] == b'\x07\x1e' for p in frames), 1)
        self.assertEqual(frames.count(struct.pack('<BBII', 7, 14, 1605, 1605)), 1)
        self.assertEqual(frames.count(struct.pack('<BBI', 7, 15, 2)), 1)
        self.assertEqual(await self.collect(client, request), [])
        progress = self.gateway.reward_store.progress('room_alice')
        self.assertEqual((progress.level, progress.exp), (2, 5))
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash, before.cash + 10)

    async def test_shared_result_survives_peer_close_before_next_poll(self):
        from tests.test_myhero_outer_runtime import OuterRuntimeTests
        from server.myhero_room_list_codec import EnterRoomRequest
        from server.myhero_battle_codec import BattleMapLoadedAck
        await self.gateway.stop()
        config = replace(self.gateway.config, enable_multiplayer_rooms=True, disable_battle_bot=True)
        self.gateway = MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()
        await asyncio.to_thread(self.gateway.account_store.register, 'room_bob', 'TestRoom_B1!')
        self.bob = self.characters.create_for_account('room_bob', 1, 'PeerBob')
        client = await self.enter()
        host = self.gateway.last_game_session
        peer_client = await OuterRuntimeTests.connect(self, 'room_bob')
        peer = self.gateway.last_game_session
        await self.collect(peer_client, b'\x02\x06')
        room = self.gateway.room_service.registry.room_for_character(self.alice.char_id)
        await self.collect(peer_client, EnterRoomRequest(room.room_id).encode())
        await self.collect(peer_client, b'\x04\x1a')
        await self.collect(client, b'\x0e\x17')
        self.assertIsNotNone(peer.battle)
        self.assertEqual(host.battle.match_id, peer.battle.match_id)
        self.assertNotEqual(host.battle.camp, peer.battle.camp)
        for c in (client, peer_client):
            await self.collect(c, BattleMapLoadedAck(501).encode())
            await self.collect(c, b'\x04\x1a')
        for b in (host.battle, peer.battle):
            b.now_ms = lambda b=b: b.started_ms + 31000
            b.activity_count = 1
        # Model EOF between the shared result and the other socket's poll.
        host.battle.finish(host.battle.camp)
        self.assertTrue(peer.battle.finished)
        peer.close()
        host.poll()
        host.poll()
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp, 100)
        self.assertEqual(self.gateway.reward_store.progress('room_bob').exp, 25)
        with self.gateway.wallet_store._connection() as db:
            rows = db.execute("SELECT char_id,operation_id FROM battle_reward_grants").fetchall()
        self.assertCountEqual([tuple(r) for r in rows], [
            (cid, 'battle:' + host.battle.match_id) for cid in (self.alice.char_id, self.bob.char_id)])

    def seed_match_state(self, *, vip=0, cards=(), fine=0):
        import time
        actor = self.alice.char_id
        with self.gateway.wallet_store._connection() as db, db:
            if vip:
                db.execute("INSERT INTO character_vip(char_id, vip_type, vip_level, expire_at) VALUES(?,1,?,?)",
                           (actor, vip, int(time.time()) + 3600))
            for kind in cards:
                db.execute("INSERT INTO character_item_effects(char_id,effect_key,remaining_count,updated_at) "
                           "VALUES(?,?,1,'test')", (actor, f'count:{kind}'))
        if fine:
            self.gateway.last_game_session.item_service.wave18_store.record_flee(actor,star_penalty=fine)

    def read_result(self):
        from server.myhero_social_service import LocalSocialService
        cid = self.alice.char_id
        service = LocalSocialService(self.gateway.config.account_db)
        with self.gateway.wallet_store._connection() as db:
            record, = service._load_character_records(db, [cid])
            remaining = dict(db.execute("SELECT effect_key,remaining_count FROM character_item_effects WHERE char_id=?",(cid,)))
            row = db.execute("SELECT pending_star_penalty FROM wave18_flee_penalties WHERE char_id=?",(cid,)).fetchone()
            return (record.wins, record.draws, record.losses), remaining, row[0] if row else 0

    async def test_vip_draw_rewards_three_real_chests_and_one_end_window(self):
        import struct
        client = await self.enter()
        battle = await self.load(client)
        self.seed_match_state(vip=7)
        battle.activity_count = 1
        self.clock[0] = battle.end_time_sec * 1000
        frames = await self.collect(client, b'\x00\x01vip draw')
        deadline = battle.end_time_sec + 15
        self.assertIn(struct.pack('<BBI',14,60,deadline), frames)
        self.assertIn(struct.pack('<BBIBB',14,61,deadline,3,0), frames)
        self.assertFalse(any(f[:2] in (b'\x07\x1e', b'\x07\x1f', b'\x07\x55', b'\x0e\x3e') for f in frames))
        self.assertEqual(self.read_result()[0], (0,1,0))
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,100)
        before = self.gateway.wallet_store.get_for_account('room_alice')
        for i in range(3):
            packet = struct.pack('<BBI',4,43,0x55000001+i)
            rewards = await self.collect(client, packet)
            self.assertEqual(sum(f[:2] == b'\x07\x1e' for f in rewards), 1)
            self.assertEqual(await self.collect(client,packet), [])
        self.assertTrue(battle.chest_claimed)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,175)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before.cash+30)
        self.clock[0] = deadline*1000
        end = await self.collect(client,b'\x00\x01expire')
        self.assertEqual(end.count(struct.pack('<BBI',14,62,10)),1)
        self.assertEqual(await self.collect(client,b'\x00\x01again'), [b'\x00\x01again'])

    async def test_cards_fine_protection_and_daily_stat_roll_back_together(self):
        client = await self.enter()
        battle = await self.load(client)
        session = self.gateway.last_game_session
        self.seed_match_state(cards=(1,2,6), fine=25)
        battle.activity_count = 1
        self.clock[0] += 31000
        battle.finish(3-battle.camp)
        before = self.read_result()
        with patch.object(session.wave13_service,'record_daily_stat_in_transaction',
                          side_effect=sqlite3.IntegrityError('simulated failure writing daily progress')):
            with self.assertRaises(sqlite3.IntegrityError):
                session._collect_battle_reward()
        self.assertEqual(self.read_result(), before)
        self.assertFalse(battle.reward_granted)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,0)
        reward_frames = session._collect_battle_reward()
        self.assertEqual([f for f in reward_frames if f[:2] == b'\x07\x2f'],
                         [b'\x07\x2f\x01', b'\x07\x2f\x02', b'\x07\x2f\x06'])
        self.assertEqual(self.read_result(),((0,0,0),{'count:1':0,'count:2':0,'count:6':0},5))
        daily = session.wave13_service.get_daily_data(self.alice.char_id)
        self.assertEqual((daily.exp,daily.star,daily.complete_war_times),(50,0,1))
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,50)
        battle.reward_granted=False
        self.assertEqual(session._collect_battle_reward(),[])
        self.assertEqual(session.wave13_service.get_daily_data(self.alice.char_id), daily)
        self.clock[0] += 16000
        self.assertTrue(any(f[:2]==b'\x04\x06' for f in session._claim_battle_chest(0x55000001)))
        self.assertIsNone(battle.reward_chest)
        self.assertEqual(self.gateway.reward_store.progress('room_alice').exp,50)

    async def test_unprotected_doubled_loss_remains_a_loss(self):
        client = await self.enter()
        battle = await self.load(client)
        self.seed_match_state(cards=(1,2))
        battle.activity_count = 1
        self.clock[0] += 31000
        battle.finish(3-battle.camp)
        self.gateway.last_game_session._collect_battle_reward()
        self.assertEqual(self.read_result()[0], (0,0,1))
        self.assertEqual(battle.reward_box_limit, 1)


if __name__=='__main__':unittest.main()
