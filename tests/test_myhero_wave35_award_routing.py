"""Native UserReward routing and transactional delivery on disposable databases."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import unittest

from server.myhero_outer_growth_service import (
    LocalOuterGrowthService, encode_online_award_ready, encode_online_award_countdown,
)
from tests import test_myhero_wave12_outer_growth_chains as fixture
from tests import test_myhero_outer_runtime as tcp


class UserRewardTests(unittest.TestCase):
    setUp = fixture.Wave12OuterGrowthTests.setUp
    tearDown = fixture.Wave12OuterGrowthTests.tearDown

    def inventory(self):
        with self.service._conn() as db:
            return db.execute(
                "SELECT item_id,quantity,bound,expires_at FROM character_inventory "
                "WHERE char_id=? AND bag_id=1 ORDER BY slot", (self.alice.char_id,)
            ).fetchall()

    def test_type_two_survives_restart_and_grants_the_matching_six_stages(self):
        cid = self.alice.char_id
        self.assertEqual(self.service.get_online_award_frame(cid, now_sec=100, award_type=2),
                         encode_online_award_ready(1, 160))
        now = 100
        for stage, delay in enumerate((60, 180, 300, 600, 900, 1200), 1):
            now += delay
            svc = LocalOuterGrowthService(self.db_path, self.wallets)
            self.assertIn(encode_online_award_ready(stage, now), svc.login_sync_frames(cid))
            frames = svc.claim_online_award('alice', cid, 2, now_sec=now)
            self.assertIn(b'\x07\x52\x02', frames)
            if stage < 6:
                self.assertEqual(frames[-1][:3], bytes((7, 0x16, stage+1)))
        self.assertEqual(self.inventory(), [(i, 1, 1, 0) for i in (2071, 2072, 2073, 2016, 2006, 2036)]
                         + [(10005, 1, 1, now+86400)])
        wallet = self.wallets.get_for_account('alice')
        self.assertEqual((wallet.cash, wallet.unbind, wallet.bind), (8900, 400, 100))
        self.assertEqual(svc.handle('alice', cid, b'\x07\x51\x02'), [])
        self.assertFalse(any(f[:2] in (b'\x07\x15', b'\x07\x16', b'\x07\x52')
                             for f in svc.login_sync_frames(cid)))

    def test_wire_cannot_switch_issued_type_or_use_stage_numbers(self):
        cid = self.alice.char_id
        self.service.get_online_award_frame(cid, now_sec=100)
        for suffix in (b'', b'\x00', b'\x02', b'\x03', b'\x01\x00'):
            self.assertEqual(self.service.handle('alice', cid, b'\x07\x51'+suffix), [])
        self.assertEqual(self.inventory(), [])
        self.assertEqual(self.wallets.get_for_account('alice').cash, 500)
        self.assertIn(b'\x07\x52\x01', self.service.handle('alice', cid, b'\x07\x51\x01'))
        self.assertEqual(self.service.handle('alice', cid, b'\x07\x51\x01'), [])

    def test_concurrent_initialize_and_claim(self):
        cid = self.alice.char_id
        with ThreadPoolExecutor(max_workers=5) as pool:
            frames = list(pool.map(lambda _: self.service.get_online_award_frame(cid, now_sec=100), range(5)))
            self.assertEqual(frames, [encode_online_award_countdown(1, 160)]*5)
            results = list(pool.map(lambda _: self.service.claim_online_award('alice', cid, 1, now_sec=160), range(5)))
        self.assertEqual(sum(b'\x07\x52\x01' in r for r in results), 1)
        self.assertEqual(self.inventory(), [(2071, 1, 1, 0)])
        self.assertEqual(self.wallets.get_for_account('alice').cash, 1900)

    def test_old_receipt_prevents_regrant_when_progress_is_stale(self):
        cid = self.alice.char_id
        self.service.get_online_award_frame(cid, now_sec=100)
        self.service.claim_online_award('alice', cid, 1, now_sec=160)
        with self.service._conn() as db:
            db.execute("UPDATE character_online_awards SET current_step=1,next_ready_sec=160 WHERE char_id=?", (cid,))
        self.assertEqual(self.service.claim_online_award('alice', cid, 1, now_sec=160), [])
        self.assertEqual(self.inventory(), [(2071, 1, 1, 0)])

    def test_last_item_failure_rolls_back_currency_and_first_item(self):
        cid = self.alice.char_id
        self.service.get_online_award_frame(cid, now_sec=100)
        for t in (160, 340, 640, 1240, 2140):
            self.service.claim_online_award('alice', cid, 1, now_sec=t)
        with self.service._conn() as db:
            db.executemany(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES (?,1,?,1003,20,1,0,'test')", [(cid, slot) for slot in range(5, 14)])
        before = self.inventory()
        balance = self.wallets.get_for_account('alice')
        self.assertNotIn(b'\x07\x52\x01', self.service.claim_online_award('alice', cid, 1, now_sec=3340))
        self.assertEqual(self.wallets.get_for_account('alice'), balance)
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.service.get_online_award_frame(cid), encode_online_award_countdown(6, 3340))
        with self.service._conn() as db:
            db.execute("DELETE FROM character_inventory WHERE char_id=? AND slot=13", (cid,))
        self.assertIn(b'\x07\x52\x01', self.service.claim_online_award('alice', cid, 1, now_sec=3350))
        self.assertEqual(self.inventory()[-2:], [(2036, 1, 1, 0), (10006, 1, 1, 89750)])
        self.assertEqual(self.wallets.get_for_account('alice').cash, 8900)

    def test_owner_and_unissued_requests_cannot_start_a_timer(self):
        cid = self.alice.char_id
        with self.assertRaises(ValueError):
            self.service.claim_online_award('bob', cid, 1, now_sec=100)
        self.assertEqual(self.service.handle('alice', cid, b'\x07\x51\x02'), [])
        with self.service._conn() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM character_online_awards").fetchone()[0], 0)

    def test_stale_ledger_reconciles_once_on_reconnect(self):
        cid = self.alice.char_id
        self.service.get_online_award_frame(cid, now_sec=100)
        self.service.claim_online_award('alice', cid, 1, now_sec=160)
        with self.service._conn() as db:
            db.execute("UPDATE character_online_awards SET current_step=1,next_ready_sec=160 WHERE char_id=?", (cid,))
        for now in (200, 300):
            self.assertEqual(self.service.get_online_award_frame(cid, now_sec=now),
                             encode_online_award_countdown(2, 380))
        self.assertEqual(self.inventory(), [(2071, 1, 1, 0)])

    def test_upgrade_five_column_progress_from_first_receipt_and_legacy_completion(self):
        cid, bid = self.alice.char_id, self.bob.char_id
        with self.service._conn() as db:
            db.execute("ALTER TABLE character_online_awards DROP COLUMN award_type")
            db.executemany("INSERT INTO character_online_awards VALUES (?,?,?,?,?)",
                           [(cid, 3, 640, 0, 340), (bid, 6, 2140, 1, 2140)])
            for owner, char, suffix in [('alice', cid, 'type2_step1'), ('alice', cid, 'type1_step2'),
                                        ('bob', bid, 'step5')]:
                self.wallets.apply_in_transaction(db, owner, {'cash': 1}, reason='legacy fixture',
                                                  operation_id=f'online_award_{char}_{suffix}')
        for _ in range(2):
            svc = LocalOuterGrowthService(self.db_path, self.wallets)
            self.assertEqual(svc.get_online_award_frame(cid, now_sec=500), encode_online_award_ready(3, 640))
            self.assertEqual(svc.get_online_award_frame(bid, now_sec=500), encode_online_award_countdown(6, 3340))
        self.assertIn(b'\x07\x52\x01', svc.claim_online_award('bob', bid, 1, now_sec=3340))
        self.assertEqual(svc.claim_online_award('bob', bid, 1, now_sec=4000), [])

    def test_existing_completed_award_is_never_reopened_without_proof(self):
        cid, bid = self.alice.char_id, self.bob.char_id
        with self.service._conn() as db:
            db.execute("ALTER TABLE character_online_awards DROP COLUMN award_type")
            db.executemany("INSERT INTO character_online_awards VALUES (?,?,?,?,?)",
                           [(cid, 6, 2140, 1, 2140), (bid, 6, 2140, 1, 2140)])
            for suffix in ('step5', 'type1_step6'):
                self.wallets.apply_in_transaction(db, 'bob', {'cash': 1}, reason='legacy fixture',
                                                  operation_id=f'online_award_{bid}_{suffix}')
        svc = LocalOuterGrowthService(self.db_path, self.wallets, initial_award_type=2)
        for char in (cid, bid):
            self.assertEqual(svc.get_online_award_frame(char, now_sec=10000), b'\x07\x52\x01')


class UserRewardTcpTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = tcp.OuterRuntimeTests.asyncSetUp
    asyncTearDown = tcp.OuterRuntimeTests.asyncTearDown
    send = tcp.OuterRuntimeTests.send
    collect = tcp.OuterRuntimeTests.collect
    receive = tcp.OuterRuntimeTests.receive
    connect = tcp.OuterRuntimeTests.connect

    async def test_square_offer_claim_and_reconnect_at_second_stage(self):
        config = replace(self.gateway.config, postauth_landing='square', online_award_type=2)
        await self.gateway.stop()
        self.gateway = tcp.MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()
        client = await self.connect()
        intro = await self.collect(client, b'\x04\x1a')
        self.assertTrue(any(p[:3] == b'\x07\x16\x01' for p in intro))
        with self.gateway.outer_growth_service._conn() as db:
            db.execute("UPDATE character_online_awards SET next_ready_sec=1 WHERE char_id=?", (self.alice.char_id,))
        for invalid in (b'\x07\x51\x01', b'\x07\x51\x02\x00'):
            self.assertEqual(await self.collect(client, invalid), [])
        first = await self.collect(client, b'\x07\x51\x02')
        self.assertEqual(first[-2], b'\x07\x52\x02')
        self.assertEqual(first[-1][:3], b'\x07\x16\x02')
        self.assertEqual(await self.collect(client, b'\x07\x51\x02'), [])
        client[1].close()
        await client[1].wait_closed()
        await self.gateway.stop()
        self.gateway = tcp.MyHeroGateway(replace(config, online_award_type=1), self.gateway.logger)
        await self.gateway.start()
        client = await self.connect()
        self.assertIn(first[-1], await self.collect(client, b'\x04\x1a'))
        with self.gateway.outer_growth_service._conn() as db:
            db.execute("UPDATE character_online_awards SET next_ready_sec=1 WHERE char_id=?", (self.alice.char_id,))
        second = await self.collect(client, b'\x07\x51\x02')
        self.assertEqual(second[-2], b'\x07\x52\x02')
        self.assertEqual(second[-1][:3], b'\x07\x16\x03')
