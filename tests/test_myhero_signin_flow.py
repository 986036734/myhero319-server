"""Unit and transactional persistence tests for MyHero G3 Phase 1 daily sign-in.

All database tests use temporary SQLite files inside ``tempfile.TemporaryDirectory``
and never open or mutate the live runtime database, client files, or gateway.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_inventory import InventoryFullError, InventoryStore
from server.myhero_inventory_codec import decode_all_items_snapshot
from server.myhero_money_codec import decode_money_snapshot
from server.myhero_postauth_codec import DailySignStateResponse, QueryDailySignRequest
from server.myhero_signin_codec import (
    DailySignRequest,
    ExpRewardEffectNotice,
    GetWeekSignRewardRequest,
    ItemRewardEffectNotice,
    MoneyRewardEffectNotice,
    SignInCatalog,
    SignInCodecError,
    SignRewardEntry,
    SignRewardItemSpec,
    decode_c2s_signin_packet,
)
from server.myhero_signin_service import (
    DEFAULT_SIGNIN_TZ,
    SignInClockError,
    SignInNotEligibleError,
    SignInOwnershipError,
    SignInService,
    SignInUnsupportedRewardError,
    SignInValidationError,
    load_signin_catalog_from_archive,
)
from server.myhero_wallets import WalletStore


V3_DIR = Path("artifacts") / "myhero_original_baseline_v3"


def _ts(year: int, month: int, day: int, hour: int = 12, minute: int = 0, second: int = 0) -> int:
    return int(
        datetime(year, month, day, hour, minute, second, tzinfo=DEFAULT_SIGNIN_TZ).timestamp()
    )


class SignInCodecAndCatalogTests(unittest.TestCase):
    def test_packet_roundtrips_and_tamper_rejection(self) -> None:
        self.assertEqual(DailySignRequest().encode(), b"\x07\x64")
        self.assertEqual(GetWeekSignRewardRequest().encode(), b"\x07\x65")
        self.assertEqual(decode_c2s_signin_packet(b"\x07\x60"), QueryDailySignRequest())
        self.assertEqual(decode_c2s_signin_packet(b"\x07\x64"), DailySignRequest())
        self.assertEqual(decode_c2s_signin_packet(b"\x07\x65"), GetWeekSignRewardRequest())

        # Reject client-supplied extra payload / fake reward amount bytes
        for bad in (
            b"\x07",
            b"\x07\x64\x01",
            b"\x07\x64\xe8\x03\x00\x00",
            b"\x07\x65\x00\x01",
            b"\x07\x60\x01",
            b"\x07\x63",
            b"\x06\x64",
        ):
            with self.assertRaises(SignInCodecError):
                decode_c2s_signin_packet(bad)

        item_fx = ItemRewardEffectNotice(item_base_id=9994, notice_type=3)
        self.assertEqual(item_fx.encode(), b"\x06\x2f\x03\x0a\x27")
        self.assertEqual(ItemRewardEffectNotice.decode(item_fx.encode()), item_fx)

        exp_fx = ExpRewardEffectNotice(notice_type=3)
        self.assertEqual(exp_fx.encode(), b"\x07\x5e\x03")
        self.assertEqual(ExpRewardEffectNotice.decode(exp_fx.encode()), exp_fx)

        for cur, cmd in (("cash", 0x04), ("bind", 0x05), ("unbind", 0x06)):
            pkt = MoneyRewardEffectNotice(currency=cur, notice_type=3)
            self.assertEqual(pkt.encode(), bytes((0x15, cmd, 3)))
            self.assertEqual(MoneyRewardEffectNotice.decode(pkt.encode()), pkt)

    def test_real_v3_table_catalog_values(self) -> None:
        catalog = load_signin_catalog_from_archive(
            V3_DIR / "Resource.data",
            V3_DIR / "Data.index.txt",
        )
        # Week bag (ID=0)
        week = catalog.week_reward()
        self.assertEqual((week.reward_id, week.exp, week.diamond, week.star, week.blue_stone), (0, 0, 0, 0, 0))
        self.assertEqual(len(week.items), 1)
        self.assertEqual((week.items[0].item_id, week.items[0].quantity, week.items[0].bound, week.items[0].duration_seconds), (9994, 1, True, 0))

        # Days 1..7 from LoginSignReward.tbl32
        expected_currencies = {
            1: (0, 500),
            2: (10, 800),
            3: (40, 1100),
            4: (70, 1400),
            5: (100, 1700),
            6: (130, 2000),
            7: (160, 2500),
        }
        for day, (exp_diamond, exp_star) in expected_currencies.items():
            row = catalog.day_reward(day)
            self.assertEqual((row.diamond, row.star, row.exp, row.blue_stone), (exp_diamond, exp_star, 0, 0))
        self.assertEqual(catalog.day_reward(3).items[0].item_id, 1003)
        self.assertEqual(catalog.day_reward(3).items[0].quantity, 3)
        self.assertEqual(catalog.day_reward(4).items[0].duration_seconds, 86400)
        self.assertEqual(catalog.day_reward(5).items[0].duration_seconds, 86400)
        self.assertEqual([(it.item_id, it.quantity) for it in catalog.day_reward(7).items], [(2071, 2), (2072, 2)])


class SignInServiceFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = load_signin_catalog_from_archive(
            V3_DIR / "Resource.data",
            V3_DIR / "Data.index.txt",
        )

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "signin_test.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.characters = CharacterStore(self.db_path)
        self.accounts.register("alice_sign", "PassWord_123")
        self.accounts.register("bob_sign", "PassWord_123")
        self.alice_char = self.characters.create_for_account("alice_sign", 1)
        self.bob_char = self.characters.create_for_account("bob_sign", 2)
        self.service = SignInService(self.db_path, self.catalog)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_full_7_day_cycle_week_bag_and_relogin_recovery(self) -> None:
        # Initial state before first sign-in: Day 1 must be 1 (not 0) so UI Day 1 button is enabled
        t1 = _ts(2026, 12, 1, 10, 0, 0)
        q0 = self.service.handle_c2s_payload(
            "alice_sign", b"\x07\x60", now=t1, expected_char_id=self.alice_char.char_id
        )
        self.assertEqual(DailySignStateResponse.decode(q0.frames[0]), DailySignStateResponse(1, 0, 0))
        self.assertTrue(q0.state.can_sign_today)

        # Claim Days 1..7 on consecutive Beijing-time days
        expected_total_cash = 0
        expected_total_unbind = 0
        for day in range(1, 8):
            ts_day = _ts(2026, 12, day, 12, 0, 0)
            res = self.service.handle_c2s_payload(
                "alice_sign", b"\x07\x64", now=ts_day, expected_char_id=self.alice_char.char_id
            )
            self.assertTrue(res.applied)
            self.assertFalse(res.idempotent)
            self.assertEqual(res.state.sign_days, day)
            self.assertTrue(res.state.signed_today)
            self.assertEqual(res.state.week_reward_can_get, day == 7)

            row = self.catalog.day_reward(day)
            expected_total_cash += row.star
            expected_total_unbind += row.diamond
            self.assertEqual(res.balance.cash, expected_total_cash)
            self.assertEqual(res.balance.unbind, expected_total_unbind)
            self.assertEqual(res.balance.bind, 0)

            state_pkt = DailySignStateResponse.decode(res.frames[0])
            self.assertEqual(
                state_pkt,
                DailySignStateResponse(day, 1, 1 if day == 7 else 0),
            )
            money_frame = [f for f in res.frames if f[:2] == b"\x15\x03"][0]
            money = decode_money_snapshot(money_frame)
            self.assertEqual((money.cash, money.unbind), (expected_total_cash, expected_total_unbind))

            if row.items:
                item_frames = [f for f in res.frames if f[:2] == b"\x06\x02"]
                self.assertEqual(len(item_frames), 1)
                wire_items = decode_all_items_snapshot(item_frames[0])
                self.assertEqual(
                    [(w.item_base_id, w.attribute.num) for w in wire_items],
                    [(it.item_id, it.quantity) for it in row.items],
                )
                for w, spec in zip(wire_items, row.items):
                    if spec.duration_seconds:
                        self.assertEqual(w.attribute.overdue_time_in_sec, ts_day + spec.duration_seconds)
                    else:
                        self.assertIsNone(w.attribute.overdue_time_in_sec)

        # Claim 7-day bonus gift pack (C2S 07/65 -> ID=0 -> item 9994)
        t7 = _ts(2026, 12, 7, 18, 0, 0)
        wres = self.service.handle_c2s_payload(
            "alice_sign", b"\x07\x65", now=t7, expected_char_id=self.alice_char.char_id
        )
        self.assertTrue(wres.applied)
        self.assertFalse(wres.state.week_reward_can_get)
        self.assertEqual([it.item_id for it in wres.granted_items], [9994])
        self.assertEqual(DailySignStateResponse.decode(wres.frames[0]), DailySignStateResponse(7, 1, 0))
        self.assertIn(b"\x06\x2f\x03\x0a\x27", wres.frames)

        # Re-open fresh SignInService instance (simulating relogin / server restart)
        reopened = SignInService(self.db_path, self.catalog)
        snap = reopened.snapshot_for_relogin("ALICE_SIGN", now=t7)
        self.assertEqual(snap.state.char_id, self.alice_char.char_id)
        self.assertEqual(DailySignStateResponse.decode(snap.signin_frame), DailySignStateResponse(7, 1, 0))
        self.assertEqual((snap.balance.cash, snap.balance.unbind), (10000, 510))
        self.assertEqual(
            [(it.item_id, it.quantity) for it in snap.items],
            [(1003, 3), (19901, 1), (50005, 1), (2071, 2), (2071, 2), (2072, 2), (9994, 1)],
        )

        # Day 8 starts a fresh cycle at Day 1
        t8 = _ts(2026, 12, 8, 9, 0, 0)
        q8 = reopened.query_state("alice_sign", now=t8)
        self.assertEqual(DailySignStateResponse.decode(q8.frames[0]), DailySignStateResponse(1, 0, 0))

    def test_cross_account_isolation_and_expected_char_id_binding(self) -> None:
        t1 = _ts(2026, 12, 1, 10, 0, 0)
        self.service.claim_daily("alice_sign", now=t1, expected_char_id=self.alice_char.char_id)

        with self.assertRaises(SignInOwnershipError):
            self.service.claim_daily("alice_sign", now=t1, expected_char_id=self.bob_char.char_id)
        with self.assertRaises(SignInOwnershipError):
            self.service.query_state("bob_sign", now=t1, expected_char_id=self.alice_char.char_id)

        bob_state = self.service.query_state("bob_sign", now=t1, expected_char_id=self.bob_char.char_id)
        self.assertEqual(bob_state.state.sign_days, 1)
        self.assertFalse(bob_state.state.signed_today)
        self.assertEqual(self.service.wallets.get_for_account("bob_sign").cash, 0)
        self.assertEqual(self.service.inventory.list_for_account("bob_sign"), ())

    def test_same_day_idempotency_and_concurrent_claims_never_double_grant(self) -> None:
        t1 = _ts(2026, 12, 1, 10, 0, 0)
        first = self.service.claim_daily("alice_sign", now=t1)
        dup = self.service.claim_daily("alice_sign", now=t1 + 60)
        self.assertTrue(first.applied)
        self.assertFalse(dup.applied)
        self.assertTrue(dup.idempotent)
        self.assertEqual(dup.granted_items, ())
        self.assertEqual(dup.balance.cash, 500)
        self.assertEqual(DailySignStateResponse.decode(dup.frames[0]), DailySignStateResponse(1, 1, 0))

        # Concurrent multi-thread burst on Day 2 (no item) and Day 3 (with item 1003)
        for day, expected_cash, expected_unbind in ((2, 1300, 10), (3, 2400, 50)):
            ts = _ts(2026, 12, day, 12, 0, 0)
            workers = 8
            barrier = threading.Barrier(workers)

            def _worker(_idx: int) -> bool:
                svc = SignInService(self.db_path, self.catalog)
                barrier.wait(timeout=5)
                res = svc.claim_daily("alice_sign", now=ts)
                return res.applied

            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = list(pool.map(_worker, range(workers)))
            self.assertEqual(sum(1 for ok in outcomes if ok), 1)
            bal = self.service.wallets.get_for_account("alice_sign")
            self.assertEqual((bal.cash, bal.unbind), (expected_cash, expected_unbind))

        self.assertEqual(
            [(it.item_id, it.quantity) for it in self.service.inventory.list_for_account("alice_sign")],
            [(1003, 3)],
        )

        # Premature week reward claim must be rejected
        with self.assertRaises(SignInNotEligibleError):
            self.service.claim_week_reward("alice_sign", now=_ts(2026, 12, 3, 13, 0, 0))

        # Complete Days 4..7, then race 8 concurrent week-reward claims
        for day in range(4, 8):
            self.service.claim_daily("alice_sign", now=_ts(2026, 12, day, 12, 0, 0))
        t7 = _ts(2026, 12, 7, 20, 0, 0)
        barrier = threading.Barrier(8)

        def _week_worker(_idx: int) -> bool:
            svc = SignInService(self.db_path, self.catalog)
            barrier.wait(timeout=5)
            return svc.claim_week_reward("alice_sign", now=t7).applied

        with ThreadPoolExecutor(max_workers=8) as pool:
            week_outcomes = list(pool.map(_week_worker, range(8)))
        self.assertEqual(sum(1 for ok in week_outcomes if ok), 1)
        items_9994 = [
            it for it in self.service.inventory.list_for_account("alice_sign") if it.item_id == 9994
        ]
        self.assertEqual(len(items_9994), 1)

    def test_date_boundary_timezone_gap_reset_and_clock_rollback(self) -> None:
        # 23:59:59+08:00 and 00:00:01+08:00 share the same UTC date (15:59 & 16:00 UTC)
        before_midnight = _ts(2026, 12, 1, 23, 59, 59)
        after_midnight = _ts(2026, 12, 2, 0, 0, 1)
        self.assertEqual(
            datetime.fromtimestamp(before_midnight, tz=timezone.utc).date(),
            datetime.fromtimestamp(after_midnight, tz=timezone.utc).date(),
        )

        r1 = self.service.claim_daily("alice_sign", now=before_midnight)
        r2 = self.service.claim_daily("alice_sign", now=after_midnight)
        self.assertEqual(r1.state.sign_days, 1)
        self.assertEqual(r2.state.sign_days, 2)

        # Clock rollback before last_sign_date must be rejected without granting
        with self.assertRaises(SignInClockError):
            self.service.claim_daily("alice_sign", now=before_midnight)

        # Skipping Dec 3 and returning on Dec 4 resets consecutive streak to Day 1
        dec4 = _ts(2026, 12, 4, 8, 0, 0)
        q_gap = self.service.query_state("alice_sign", now=dec4)
        self.assertEqual(q_gap.state.sign_days, 1)
        self.assertTrue(q_gap.state.can_sign_today)

        # Cumulative policy advances to Day 3 instead of resetting
        cum_svc = SignInService(self.db_path, self.catalog, streak_mode="cumulative")
        self.assertEqual(cum_svc.query_state("alice_sign", now=dec4).state.sign_days, 3)

    def test_transaction_rollback_on_full_bag_delivery_failure_and_unclosed_exp(self) -> None:
        # Days 1 & 2 succeed (currencies only)
        self.service.claim_daily("alice_sign", now=_ts(2026, 12, 1, 10, 0, 0))
        self.service.claim_daily("alice_sign", now=_ts(2026, 12, 2, 10, 0, 0))
        before_bal = self.service.wallets.get_for_account("alice_sign")
        self.assertEqual((before_bal.cash, before_bal.unbind), (1300, 10))

        # Fill all 15 Main bag slots directly on character_inventory
        with self.service.wallets._connection() as db, db:
            for slot in range(15):
                db.execute(
                    "INSERT INTO character_inventory "
                    "(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES (?, 1, ?, 1003, 1, 1, 0, '2026-12-03T00:00:00+00:00')",
                    (self.alice_char.char_id, slot),
                )

        # Day 3 awards currency AND item 1003; full bag must roll back BOTH wallet & signin state
        t3 = _ts(2026, 12, 3, 10, 0, 0)
        with self.assertRaises(InventoryFullError):
            self.service.claim_daily("alice_sign", now=t3)

        after_fail_bal = self.service.wallets.get_for_account("alice_sign")
        self.assertEqual((after_fail_bal.cash, after_fail_bal.unbind), (1300, 10))
        st_after_fail = self.service.query_state("alice_sign", now=t3)
        self.assertEqual((st_after_fail.state.sign_days, st_after_fail.state.signed_today), (3, False))

        # Delivery callback failure also rolls back everything atomically
        with self.service.wallets._connection() as db, db:
            db.execute(
                "DELETE FROM character_inventory WHERE char_id = ? AND slot = 14",
                (self.alice_char.char_id,),
            )

        def _boom(_res: object) -> None:
            raise RuntimeError("simulated wire serialization error")

        with self.assertRaises(RuntimeError):
            self.service.claim_daily("alice_sign", now=t3, prepare_delivery=_boom)

        self.assertEqual(self.service.wallets.get_for_account("alice_sign").cash, 1300)
        self.assertEqual(len(self.service.inventory.list_for_account("alice_sign")), 14)
        self.assertFalse(self.service.query_state("alice_sign", now=t3).state.signed_today)

        # Caller-composed single-tx rollback using apply_daily_claim_in_tx
        with self.service.wallets._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            res = self.service.apply_daily_claim_in_tx(db, "alice_sign", now=t3)
            self.assertTrue(res.applied)
            db.rollback()
        self.assertEqual(self.service.wallets.get_for_account("alice_sign").cash, 1300)
        self.assertFalse(self.service.query_state("alice_sign", now=t3).state.signed_today)

        # Retry cleanly commits all rewards together
        ok = self.service.claim_daily("alice_sign", now=t3)
        self.assertTrue(ok.applied)
        self.assertEqual((ok.balance.cash, ok.balance.unbind), (2400, 50))
        self.assertEqual(ok.granted_items[0].slot, 14)

        # Unpersisted exp > 0 without grant_exp callback refuses fake success and rolls back
        exp_entries = [
            SignRewardEntry(0, 0, 0, 0, 0, (SignRewardItemSpec(9994, 1, True, 0),)),
            SignRewardEntry(1, 250, 0, 500, 0, ()),
            *(self.catalog.day_reward(d) for d in range(2, 8)),
        ]
        exp_svc = SignInService(self.db_path, SignInCatalog(exp_entries))
        with self.assertRaises(SignInUnsupportedRewardError):
            exp_svc.claim_daily("bob_sign", now=t3)
        self.assertEqual(exp_svc.wallets.get_for_account("bob_sign").cash, 0)
        self.assertFalse(exp_svc.query_state("bob_sign", now=t3).state.signed_today)

    def test_client_supplied_amount_rejected_at_gateway_dispatch(self) -> None:
        with self.assertRaises(SignInValidationError):
            self.service.handle_c2s_payload(
                "alice_sign",
                b"\x07\x64\x0f\x27\x00\x00",  # tampered trailing amount
                now=_ts(2026, 12, 1, 10, 0, 0),
            )
        self.assertEqual(self.service.wallets.get_for_account("alice_sign").cash, 0)


if __name__ == "__main__":
    unittest.main()
