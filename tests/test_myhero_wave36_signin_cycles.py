"""Sign-in across local midnight, delayed week claims and interrupted deliveries."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import sqlite3
import unittest

from server.myhero_signin_service import SignInService, SignInNotEligibleError
from tests import test_myhero_signin_flow as base
from tests import test_myhero_signin_gateway_flow as tcp

ACCOUNT = 'alice_sign'


def day(n):
    return base._ts(2026, 12, n)


class CycleTests(unittest.TestCase):
    setUp = base.SignInServiceFlowTests.setUp
    tearDown = base.SignInServiceFlowTests.tearDown

    @classmethod
    def setUpClass(cls):
        cls.catalog = base.load_signin_catalog_from_archive(
            base.V3_DIR / 'Resource.data', base.V3_DIR / 'Data.index.txt')

    def sign(self, start, end):
        for n in range(start, end + 1):
            self.assertTrue(self.service.claim_daily(ACCOUNT, now=day(n)).applied)

    def claim(self, n, **kwargs):
        return self.service.claim_week_reward(ACCOUNT, now=day(n), **kwargs)

    def gifts(self):
        with self.service.wallets._connection() as db:
            return db.execute("SELECT COUNT(*) FROM character_inventory WHERE char_id=? AND item_id=9994",
                              (self.alice_char.char_id,)).fetchone()[0]

    def test_claim_previous_before_today_sign_then_claim_new_same_date(self):
        self.sign(1, 13)
        first = self.claim(14)
        self.assertEqual(first.frames[0], b'\x07\x62\x07\x00\x00')
        self.sign(14, 14)
        second = self.claim(14)
        self.assertEqual(second.frames[0], b'\x07\x62\x07\x01\x00')
        self.assertNotEqual(first.operation_id, second.operation_id)
        self.assertTrue(self.claim(14).idempotent)
        self.assertEqual(self.gifts(), 2)
        with self.service.wallets._connection() as db:
            rows = db.execute("SELECT claim_date FROM character_signin_claims WHERE claim_kind='week'").fetchall()
            self.assertEqual(rows, [('2026-12-14',)] * 2)

    def test_missed_claim_survives_restart_and_only_one_grant_per_full_cycle(self):
        self.sign(1, 14)
        first = self.claim(14)
        self.assertEqual(first.frames[0], b'\x07\x62\x07\x01\x01')
        self.assertEqual(self.gifts(), 1)
        self.service = SignInService(self.db_path, self.catalog)
        self.assertEqual(self.service.snapshot_for_relogin(ACCOUNT, now=day(15)).signin_frame,
                         b'\x07\x62\x01\x00\x01')
        second = self.claim(15)
        self.assertEqual(second.frames[0], b'\x07\x62\x01\x00\x00')
        self.assertEqual(self.gifts(), 2)
        self.assertTrue(self.claim(15).idempotent)
        with self.assertRaises(SignInNotEligibleError):
            self.claim(16)

    def test_concurrent_week_claims_never_exceed_completed_cycles(self):
        self.sign(1, 14)
        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(lambda _: self.claim(14), range(8)))
        self.assertEqual(sum(r.applied for r in results), 2)
        self.assertEqual(self.gifts(), 2)
        self.assertEqual(len({r.operation_id for r in results if r.applied}), 2)
        self.assertFalse(self.service.query_state('bob_sign', now=day(14)).state.week_reward_can_get)

    def test_gap_is_not_a_completed_cycle_and_failed_encoding_rolls_back(self):
        self.sign(1, 5)
        self.sign(7, 8)
        with self.assertRaises(SignInNotEligibleError):
            self.claim(8)
        self.sign(9, 13)

        def reject(_):
            raise ValueError('encode failure')

        with self.assertRaisesRegex(ValueError, 'encode failure'):
            self.claim(13, prepare_delivery=reject)
        self.assertEqual(self.gifts(), 0)
        self.assertTrue(self.claim(15).applied)
        self.assertTrue(self.claim(15).idempotent)
        self.assertEqual(self.gifts(), 1)

    def test_legacy_pending_flag_without_history_is_carried_forward_once(self):
        with self.service.wallets._connection() as db, db:
            db.execute("INSERT INTO character_signin_state VALUES (?,7,'2026-11-30',1,7,'legacy')",
                       (self.alice_char.char_id,))
        self.sign(1, 7)
        self.assertTrue(self.claim(7).state.week_reward_can_get)
        self.service = SignInService(self.db_path, self.catalog)
        self.assertFalse(self.claim(7).state.week_reward_can_get)
        self.assertTrue(self.claim(7).idempotent)
        self.assertEqual(self.gifts(), 2)

    def test_legacy_receipts_recover_merged_cycles_but_not_redeemed_gifts(self):
        self.sign(1, 14)
        self.claim(14)
        cid = self.alice_char.char_id
        with self.service.wallets._connection() as db, db:
            # Original journal had one weekly receipt per calendar day and no cycle identifier.
            db.execute("UPDATE character_signin_state SET week_reward_pending=0 WHERE char_id=?", (cid,))
            db.execute("UPDATE character_signin_claims SET operation_id='signin:week:2026-12-14:total14' "
                       "WHERE claim_kind='week'")
            # Recreate the old inline UNIQUE constraint (SQLite autoindex).
            db.execute("ALTER TABLE character_signin_claims RENAME TO prior")
            db.execute("CREATE TABLE character_signin_claims (claim_id INTEGER PRIMARY KEY AUTOINCREMENT,"
                       "char_id INTEGER NOT NULL REFERENCES characters(char_id) ON DELETE CASCADE,"
                       "claim_kind TEXT NOT NULL,claim_date TEXT NOT NULL,reward_id INTEGER NOT NULL,"
                       "operation_id TEXT NOT NULL,reward_json TEXT NOT NULL,created_at TEXT NOT NULL,"
                       "UNIQUE(char_id,claim_date,claim_kind),UNIQUE(char_id,operation_id))")
            db.execute("INSERT INTO character_signin_claims SELECT * FROM prior")
            db.execute("DROP TABLE prior")
            before = db.execute("SELECT * FROM character_signin_claims ORDER BY claim_id").fetchall()
        self.service = SignInService(self.db_path, self.catalog)
        with self.service.wallets._connection() as db:
            self.assertEqual(db.execute("SELECT * FROM character_signin_claims ORDER BY claim_id").fetchall(),
                             before)
        self.assertTrue(self.service.query_state(ACCOUNT, now=day(14)).state.week_reward_can_get)
        self.assertTrue(self.claim(14).applied)
        self.service = SignInService(self.db_path, self.catalog)
        self.assertTrue(self.claim(14).idempotent)
        self.assertEqual(self.gifts(), 2)
        with self.service.wallets._connection() as db:
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO character_signin_claims(char_id,claim_kind,claim_date,reward_id,"
                           "operation_id,reward_json,created_at) SELECT char_id,claim_kind,claim_date,"
                           "reward_id,'duplicate',reward_json,created_at FROM character_signin_claims "
                           "WHERE claim_kind='daily' LIMIT 1")


class SignInWireTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = tcp.SignInGatewayTests.asyncSetUp
    asyncTearDown = tcp.SignInGatewayTests.asyncTearDown
    start_gateway = tcp.SignInGatewayTests.start_gateway
    send = tcp.SignInGatewayTests.send
    receive = tcp.SignInGatewayTests.receive
    connect = tcp.SignInGatewayTests.connect
    collect = tcp.SignInGatewayTests.collect
    close_clients = tcp.SignInGatewayTests.close_clients
    ready = tcp.SignInGatewayTests.ready

    async def test_week_before_daily_then_week_again(self):
        client, _ = await self.connect()
        await self.ready(client)
        for n in range(1, 14):
            self.now = day(n)
            self.assertEqual((await self.collect(client, b'\x07\x64'))[0][3], 1)
        self.now = day(14)
        first = await self.collect(client, b'\x07\x65')
        self.assertEqual(first[0], b'\x07\x62\x07\x00\x00')
        self.assertEqual((await self.collect(client, b'\x07\x64'))[0], b'\x07\x62\x07\x01\x01')
        second = await self.collect(client, b'\x07\x65')
        self.assertEqual(second[0], b'\x07\x62\x07\x01\x00')
        for frames in (first, second):
            self.assertEqual(frames.count(b'\x06\x2f\x03\x0a\x27'), 1)
        retry = await self.collect(client, b'\x07\x65')
        self.assertNotIn(b'\x06\x2f\x03\x0a\x27', retry)
        gifts = [i for p in retry if p[:2] == b'\x06\x02'
                 for i in tcp.decode_all_items_snapshot(p) if i.item_base_id == 9994]
        self.assertEqual(len({i.instance_id for i in gifts}), 2)

    async def test_idle_client_gets_one_refresh_at_local_midnight(self):
        self.now = base._ts(2026, 12, 1, 23, 59, 59)
        client, _ = await self.connect()
        await self.ready(client)
        self.assertEqual((await self.collect(client, b'\x07\x64'))[0], b'\x07\x62\x01\x01\x00')
        self.now += 1
        self.assertEqual(await asyncio.wait_for(self.receive(client[0]), 2), b'\x07\x62\x02\x00\x00')
        self.assertEqual(await self.collect(client, b'\x00\x01ping'), [b'\x00\x01ping'])
        self.assertEqual(self.gateway.wallet_store.get_for_account('buyer_alice').cash, 517)

    async def test_signin_only_gateway_restores_main_bag_on_replay_and_login(self):
        config = replace(self.gateway.config, shop_catalog=None, equipment_catalog=None)
        await self.gateway.stop()
        self.gateway = tcp.MyHeroGateway(config)
        self.gateway.signin_service._clock = lambda: self.now
        await self.gateway.start()

        async def enter():
            client, _ = await self.connect(selected=False)
            frames = await self.collect(client, tcp.shop_fixture.SelectCharRequest(
                self.roles['buyer_alice'].char_id).encode())
            await self.ready(client)
            return client, frames

        client, _ = await enter()
        for n in range(1, 4):
            self.now = day(n)
            claim = await self.collect(client, b'\x07\x64')
        retry = await self.collect(client, b'\x07\x64')
        await self.close_clients()
        _, login = await enter()
        ids = []
        for frames in (claim, retry, login):
            items = [i for p in frames if p[:2] == b'\x06\x02' for i in tcp.decode_all_items_snapshot(p)]
            self.assertEqual([(i.item_base_id, i.attribute.num) for i in items], [(1003, 3)])
            ids.append(items[0].instance_id)
        self.assertEqual(len(set(ids)), 1)
        self.assertFalse(any(f[:2] == b'\x06\x2f' for f in retry + login))
