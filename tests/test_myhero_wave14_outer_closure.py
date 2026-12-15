"""Wave 14 tests: RecommendFriend 0d/27->0d/28 & 0d/29, BuyVipOther 0d/22, EquipAddFee 06/31->06/1d, near-expiry notices & live HeroNews daily stat hooks."""

from __future__ import annotations

import ast
import contextlib
import logging
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_vfx_codec import (
    encode_first_blood,
    encode_kill_streak,
    encode_player_kill,
    encode_vengeance,
)
from server.myhero_characters import CharacterStore
from server.myhero_chat_service import LocalChatHub
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_mail_service import LocalMailbox
from server.myhero_outer_growth_service import LocalOuterGrowthService
from server.myhero_outer_loop_codec import ChatSystemMessage
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_social_service import LocalSocialService
from server.myhero_vip_bag_service import LocalVipBagService
from server.myhero_wallets import WalletStore
from server.myhero_wave13_service import LocalWave13Service, encode_item_overdue_update


class Wave14OuterClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave14.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.chars = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.accounts.register("alice", "pass1234")
        self.accounts.register("bob", "pass1234")
        self.accounts.register("carol", "pass1234")
        self.alice = self.chars.create_for_account("alice", 1, "AliceHero")
        self.bob = self.chars.create_for_account("bob", 2, "BobHero")
        self.carol = self.chars.create_for_account("carol", 1, "CarolHero")
        self.wallets.apply_for_account(
            "alice", {"cash": 1000, "bind": 100, "unbind": 5000}, operation_id="seed_a", reason="seed"
        )
        self.wallets.apply_for_account(
            "bob", {"cash": 500, "bind": 100, "unbind": 100}, operation_id="seed_b", reason="seed"
        )
        self.social = LocalSocialService(self.db_path)
        self.vip_bag = LocalVipBagService(self.db_path)
        self.mailbox = LocalMailbox(self.db_path)
        self.growth = LocalOuterGrowthService(self.db_path, wallet_store=self.wallets)
        self.w13 = LocalWave13Service(
            self.db_path,
            character_store=self.chars,
            wallet_store=self.wallets,
            mailbox=self.mailbox,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_recommend_friends_0d27_0d28_and_batch_add_0d29(self) -> None:
        # C2S 0d/27 -> S2C 0d/28 listing Bob and Carol (both non-friends)
        rec_frames = self.social.handle("alice", self.alice.char_id, b"\x0d\x27", lambda _f: None)
        self.assertEqual(len(rec_frames), 1)
        pkt = rec_frames[0]
        self.assertEqual(pkt[:2], b"\x0d\x28")
        count = pkt[2]
        self.assertEqual(count, 2)
        self.assertEqual(len(pkt), 3 + 64 * 2)

        # Batch add Bob & Carol via C2S 0d/29 (<BBBII)
        add_c2s = struct.pack("<BBBII", 0x0D, 0x29, 2, self.bob.char_id, self.carol.char_id)
        add_frames = self.social.handle("alice", self.alice.char_id, add_c2s, lambda _f: None)
        self.assertEqual(len(add_frames), 2)
        self.assertTrue(all(f[:2] == b"\x0d\x03" for f in add_frames))
        self.assertTrue(self.social.is_friend(self.alice.char_id, self.bob.char_id))
        self.assertTrue(self.social.is_friend(self.alice.char_id, self.carol.char_id))

        # Requesting recommend again now returns 0 candidates
        rec_after = self.social.handle("alice", self.alice.char_id, b"\x0d\x27", lambda _f: None)
        self.assertEqual(rec_after, [b"\x0d\x28\x00"])

    def test_2_send_buy_vip_other_0d22_debits_sender_and_activates_target(self) -> None:
        chat_hub = LocalChatHub()
        rt_dir = Path(__file__).resolve().parents[1] / "artifacts" / "runtime"
        cfg = GatewayConfig(
            account_db=self.db_path,
            persistent_player_data=True,
            experimental_rooms=True,
            experimental_battles=True,
            battle_collision_file=rt_dir / "myhero_battle_map1_collision.json",
            battle_world_file=rt_dir / "myhero_battle_world_layout.empty.v1.json",
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
        )
        sess_a = GameHandshakeSession(
            1,
            ("127.0.0.1", 21001),
            cfg,
            logger=logging.getLogger("wave14"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
            vip_bag_service=self.vip_bag,
            social_service=self.social,
            outer_growth_service=self.growth,
            wave13_service=self.w13,
        )
        sess_b = GameHandshakeSession(
            2,
            ("127.0.0.1", 21002),
            cfg,
            logger=logging.getLogger("wave14"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
            vip_bag_service=self.vip_bag,
            social_service=self.social,
            outer_growth_service=self.growth,
            wave13_service=self.w13,
        )
        for sess, acc, rec in ((sess_a, "alice", self.alice), (sess_b, "bob", self.bob)):
            sess.authenticated_account = acc
            sess.selected_character_id = rec.char_id
            m = PostAuthSessionMachine()
            m.phase = PostAuthPhase.SQUARE
            m.scene_sync_acked = True
            m.character = CharacterRecord(char_id=rec.char_id, char_name=rec.char_name, sex=rec.sex, level=5)
            sess.postauth_machine = m

        # Alice gifts 30-day VIP to Bob via 40B C2S 0d/22
        payload = struct.pack("<BBHI", 0x0D, 0x22, 30, 0) + b"BobHero".ljust(32, b"\x00")
        self.assertEqual(len(payload), 40)
        sender_out = sess_a._handle_gameplay(payload)
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in sender_out))
        self.assertLess(self.wallets.get_for_account("alice").unbind, 5000)
        # Bob receives live VIP sync frames (07/49 full, 07/4d type, 06/23 bag cap) + gift notice
        self.assertTrue(any(f[:2] == b"\x07\x49" for f in sess_b.pending_frames))
        self.assertTrue(any(f[:2] == b"\x07\x4d" for f in sess_b.pending_frames))
        self.assertTrue(any(f[:2] == b"\x06\x23" for f in sess_b.pending_frames))
        # Persisted VIP badge for Bob is now active!
        vip_type, vip_level = self.vip_bag.get_vip_badge(self.bob.char_id)
        self.assertGreaterEqual(vip_type, 1)
        self.assertGreaterEqual(vip_level, 1)

    def test_3_equip_add_fee_0631_and_near_expiry_notices_061d(self) -> None:
        now = int(time.time())
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS character_inventory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    char_id INTEGER NOT NULL,
                    bag_id INTEGER NOT NULL,
                    slot INTEGER NOT NULL,
                    item_id INTEGER NOT NULL,
                    quantity INTEGER NOT NULL,
                    bound INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )"""
            )
            cur = conn.execute(
                "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                "VALUES (?, 1, 0, 10001, 1, 0, ?, '2026-12-04T00:00:00Z')",
                (self.alice.char_id, now + 3600),
            )
            inst_id = int(cur.lastrowid)
            conn.commit()

        # Near-expiry notice fires S2C 06/1d (flag=1) for item expiring in 1 hour
        notices = self.w13.near_expiry_notices(self.alice.char_id, now_sec=now)
        self.assertEqual(notices, [encode_item_overdue_update(inst_id, now + 3600, 1)])

        # Renew item via 10B C2S 06/31 (duration=604800 seconds)
        fee_c2s = struct.pack("<BBII", 0x06, 0x31, inst_id, 604800)
        out = self.w13.handle_equip_add_fee("alice", self.alice.char_id, fee_c2s, now_sec=now)
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in out))
        self.assertIn(encode_item_overdue_update(inst_id, now + 3600 + 7 * 86400, 0), out)
        # After renewing +7 days, near-expiry 24h notice is now empty!
        self.assertEqual(self.w13.near_expiry_notices(self.alice.char_id, now_sec=now), [])

    def test_4_live_battle_kill_daily_stats_and_dual_entry_imports(self) -> None:
        cfg = GatewayConfig(account_db=self.db_path, persistent_player_data=True)
        sess = GameHandshakeSession(
            1,
            ("127.0.0.1", 21005),
            cfg,
            logger=logging.getLogger("wave14"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            wave13_service=self.w13,
        )
        sess.authenticated_account = "alice"
        sess.selected_character_id = self.alice.char_id
        # Simulate live battle kill, first blood, 3-kill streak & revenge flowing through _log_battle_health
        frames = [
            encode_player_kill(self.alice.char_id, self.bob.char_id, 0),
            encode_first_blood(self.alice.char_id),
            encode_kill_streak(3),
            encode_vengeance(),
        ]
        sess._log_battle_health(frames)
        daily = self.w13.get_daily_data(self.alice.char_id)
        self.assertEqual(daily.kill_num, 1)
        self.assertEqual(daily.first_blood_times, 1)
        self.assertEqual(daily.max_serial_kill_num, 3)
        self.assertEqual(daily.revenge_times, 1)

        # Dual-entry import hygiene check
        root = Path(__file__).resolve().parents[1] / "server"
        for name in (
            "myhero_social_service.py",
            "myhero_vip_bag_service.py",
            "myhero_wave13_service.py",
            "myhero_gateway.py",
        ):
            tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server."):
                    self.fail(f"Bare top-level 'from {node.module}' in {name}")


if __name__ == "__main__":
    unittest.main()
