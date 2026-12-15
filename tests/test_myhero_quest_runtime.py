"""A real settlement unlocks one owned, atomic, replay-safe local quest."""
import unittest
from server.myhero_outer_loop_codec import QuestActionRequest,QuestListProtobufResponse
from server.myhero_proto_codec import AllQuestDataProto,QuestBaseDataProto
from server.myhero_quest_service import LocalQuestService,QUEST_ID
from tests import test_myhero_battle_rewards as rewards_fixture
from tests import test_myhero_gameplay_flow as fixture


class QuestRuntimeTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp=rewards_fixture.BattleRewardTests.asyncSetUp
    asyncTearDown=rewards_fixture.BattleRewardTests.asyncTearDown
    receive=rewards_fixture.BattleRewardTests.receive
    send=rewards_fixture.BattleRewardTests.send
    collect=rewards_fixture.BattleRewardTests.collect
    connect=rewards_fixture.BattleRewardTests.connect
    enter=rewards_fixture.BattleRewardTests.enter
    load=rewards_fixture.BattleRewardTests.load

    @staticmethod
    def quest(frames):
        raw=next(p for p in frames if p[:2]==b'\x16\x03')
        return AllQuestDataProto.decode(QuestListProtobufResponse.decode(raw).protobuf_payload).quest_data[0]

    async def test_only_completed_participating_settlement_unlocks_and_grants_once(self):
        client=await self.enter();battle=await self.load(client)
        before=self.gateway.wallet_store.get_for_account('room_alice').cash
        state=self.quest(await self.collect(client,b'\x16\x0c'))
        self.assertEqual((state.quest_id,state.state),(QUEST_ID,1))
        base=QuestBaseDataProto.decode(state.quest_base_data)
        self.assertEqual((base.type,base.reward_data[0].money_type,base.reward_data[0].money_num),(1,3,25))
        claim=QuestActionRequest(QUEST_ID,0).encode()
        self.assertEqual(await self.collect(client,claim),[])
        battle.activity_count=1;self.clock[0]=battle.end_time_sec*1000
        await self.collect(client,b'\x00\x01finish participating match')
        self.assertEqual(self.quest(await self.collect(client,b'\x16\x0c')).state,2)
        result=await self.collect(client,claim)
        self.assertEqual(self.quest(result).state,3)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before+25+25)
        await self.collect(client,claim)
        self.assertEqual(self.gateway.wallet_store.get_for_account('room_alice').cash,before+50)
        self.assertEqual(await self.collect(client,QuestActionRequest(QUEST_ID,1).encode()),[])

    async def test_claim_encode_failure_rolls_back_wallet_and_claim_marker(self):
        await self.connect()
        store=self.gateway.reward_store
        store.grant('room_alice',self.alice.char_id,'battle:server-eligibility',cash=25,exp=50,prepare_delivery=lambda *args:())
        saved=fixture.snapshot(self.gateway.config.account_db)
        quest=LocalQuestService(store)
        with self.assertRaises(ValueError):
            quest.handle('room_alice',self.alice.char_id,QuestActionRequest(QUEST_ID,0).encode(),
                lambda _:(_ for _ in ()).throw(ValueError('encode failed')))
        self.assertEqual(fixture.snapshot(self.gateway.config.account_db),saved)
        with self.assertRaises(ValueError):quest.snapshot('room_alice',self.alice.char_id+1)


if __name__=='__main__':unittest.main()
