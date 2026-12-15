"""Wave 13 tests: AlterName, ShopPresentOneItem, ShopNotice 06/2f, TempBag/Expiry, HeroNews 07/61, Suggestion 12/0d, ClientSysInfo, Friend 0d/24->0d/25, misc C2S & HTTP /ServerList.txt + /upload.php."""

from __future__ import annotations

import ast
import contextlib
import json
import logging
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_chat_service import LocalChatHub
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_inventory_codec import PackageID
from server.myhero_mail_service import LocalMailbox
from server.myhero_outer_growth_service import LocalOuterGrowthService, encode_giftbox_key_count
from server.myhero_outer_loop_codec import ChatSystemMessage
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_proto_codec import (
    ClientSysInfoProto,
    SuggestionProto,
    UserDailyDataProto,
)
from server.myhero_shop_notice_codec import decode_shop_notice, encode_shop_notice
from server.myhero_social_service import LocalSocialService
from server.myhero_social_vip_suite_codec import SocialAddFriendRequest
from server.myhero_wallets import WalletStore
from server.myhero_inventory import InventoryStore
from server.myhero_shop_catalog import ShopCatalog
from server.myhero_wave13_service import (
    LocalWave13Service,
    RENAME_DUPLICATE,
    RENAME_INVALID,
    RENAME_OK,
    build_room_base_user_data,
    encode_friend_online_state,
    encode_item_expired_batch_delete,
    encode_item_overdue_update,
    encode_item_valid_times_update,
    encode_rename_response,
    encode_temp_bag_notice,
    encode_user_daily_data,
    is_native_shop_present_payload,
)
from tools.myhero_original_probe import SERVER_LIST, make_http_server


def _build_change_name_c2s(mode: int, item_inst_id: int, new_name: str) -> bytes:
    name_bytes = new_name.encode("utf-8")[:31].ljust(32, b"\x00")
    return struct.pack("<BBBI", 0x07, 0x22, mode, item_inst_id) + name_bytes


def _build_shop_present_c2s(
    recipient: str,
    coords: tuple[int, int, int],
    quantity: int,
    duration: int,
    currency: int,
    message: str,
    *,
    shop: int = 1,
) -> bytes:
    rec = recipient.encode("utf-8")[:31].ljust(32, b"\x00")
    msg = message.encode("utf-8") + b"\x00"
    return (
        struct.pack("<BB", 0x06, 0x2D)
        + rec
        + struct.pack("<BBBBHIBH", shop, *coords, quantity, duration, currency, len(msg))
        + msg
    )


class Wave13ShopSocialNewsHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root_tmp = Path(self._tmp.name)
        self.db_path = self.root_tmp / "wave13.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.chars = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.accounts.register("alice", "pass1234")
        self.accounts.register("bob", "pass1234")
        self.alice = self.chars.create_for_account("alice", 1, "AliceHero")
        self.bob = self.chars.create_for_account("bob", 2, "BobHero")
        self.wallets.apply_for_account(
            "alice", {"cash": 1000, "bind": 100, "unbind": 100}, operation_id="seed_a", reason="seed"
        )
        self.wallets.apply_for_account(
            "bob", {"cash": 500, "bind": 50, "unbind": 50}, operation_id="seed_b", reason="seed"
        )
        self.mailbox = LocalMailbox(self.db_path)
        self.social = LocalSocialService(self.db_path)
        self.growth = LocalOuterGrowthService(self.db_path, wallet_store=self.wallets)
        self.w13 = LocalWave13Service(
            self.db_path,
            character_store=self.chars,
            wallet_store=self.wallets,
            mailbox=self.mailbox,
            shop_catalog=ShopCatalog.from_file(
                Path(__file__).resolve().parents[1] / "artifacts/runtime/myhero_shop_catalog.v2.json"
            ),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_alter_name_0722_success_duplicate_and_invalid(self) -> None:
        # Duplicate name -> S2C 07/23 mode=2 result=2
        dup_name, dup_frames = self.w13.handle_change_name(
            "alice", self.alice.char_id, _build_change_name_c2s(2, 0, "BobHero")
        )
        self.assertIsNone(dup_name)
        self.assertEqual(dup_frames, [encode_rename_response(2, RENAME_DUPLICATE)])

        # Invalid empty name -> result=3
        inv_name, inv_frames = self.w13.handle_change_name(
            "alice", self.alice.char_id, _build_change_name_c2s(2, 0, "")
        )
        self.assertIsNone(inv_name)
        self.assertEqual(inv_frames, [encode_rename_response(2, RENAME_INVALID)])

        # Valid rename -> result=1 + persisted in CharacterStore
        ok_name, ok_frames = self.w13.handle_change_name(
            "alice", self.alice.char_id, _build_change_name_c2s(2, 0, "AliceLegend")
        )
        self.assertEqual(ok_name, "AliceLegend")
        self.assertEqual(ok_frames[0], encode_rename_response(2, RENAME_OK))
        self.assertIn("AliceLegend", ChatSystemMessage.decode(ok_frames[1]).message)
        self.assertEqual(self.chars.get_for_account("alice").char_name, "AliceLegend")

    def test_2_shop_present_one_item_062d_and_shop_notice_062f(self) -> None:
        # Legacy 60B CDKey stub must NOT be mistaken for ShopPresentOneItem
        legacy_cdkey = b"\x06\x2d" + b"123" + b"\x00" * 55
        self.assertFalse(is_native_shop_present_payload(legacy_cdkey))

        # ShopItem 1/4/3/9 grants 2071 at 300 diamonds each.
        self.wallets.apply_for_account("alice", {"unbind": 600}, operation_id="gift", reason="seed")
        present = _build_shop_present_c2s("BobHero", (4, 3, 9), 2, 0, 2, "Happy Birthday!")
        self.assertTrue(is_native_shop_present_payload(present))
        frames = self.w13.handle_shop_present("alice", self.alice.char_id, "AliceHero", present)
        balance = self.wallets.get_for_account("alice")
        self.assertEqual((balance.cash, balance.bind, balance.unbind), (1000, 100, 100))
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in frames))
        self.assertIn(b"\x06\x2e", frames)
        notice_frames = [f for f in frames if f[:2] == b"\x06\x2f"]
        self.assertEqual(len(notice_frames), 1)
        decoded = decode_shop_notice(notice_frames[0])
        self.assertEqual((decoded.channel, decoded.item_base_id), (1, 2071))

        # Recipient Bob received the gift attachment mail!
        bob_mail = self.mailbox.handle("bob", self.bob.char_id, b"\x12\x09", lambda _f: None)
        self.assertTrue(any(f[:2] == b"\x12\x06" for f in bob_mail))
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute(
                "SELECT title, body FROM character_mail WHERE char_id=? ORDER BY mail_id DESC LIMIT 1",
                (self.bob.char_id,),
            ).fetchone()
            self.assertIn("AliceHero", row[0])
            self.assertEqual(row[1], "Happy Birthday!")

            data = conn.execute("SELECT items_json FROM character_mail_attachments").fetchone()
            self.assertEqual(json.loads(data[0]), [[2071, 2, True, 0]])

    def test_present_timed_outfits_claim_once(self):
        inventory = InventoryStore(self.db_path)
        self.wallets.apply_for_account("alice", {"unbind": 1000}, operation_id="gift", reason="seed")
        packet = _build_shop_present_c2s("BobHero", (0, 1, 1), 2, 604800, 2, "")
        frames = self.w13.handle_shop_present("alice", self.alice.char_id, "AliceHero", packet)
        self.assertTrue(any(f.startswith(b"\x06\x2f") for f in frames))
        self.assertEqual(self.wallets.get_for_account("alice").unbind, 100)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            mid = conn.execute("SELECT mail_id FROM character_mail WHERE char_id=?", (self.bob.char_id,)).fetchone()[0]
        before = int(time.time())
        for _ in range(2):
            self.mailbox.handle("bob", self.bob.char_id, struct.pack("<BBI", 18, 4, mid), lambda _: None)
        items = inventory.list_for_account("bob")
        self.assertEqual(len(items), 2)
        for item in items:
            self.assertEqual((item.item_id, item.quantity, item.bound), (10054, 1, True))
            self.assertTrue(before + 604800 <= item.expires_at <= int(time.time()) + 604800)

    def test_present_rejects_bad_offers_and_rolls_back_delivery_failure(self):
        def send(*args, **kwargs):
            packet = _build_shop_present_c2s("BobHero", *args, "", **kwargs)
            return self.w13.handle_shop_present("alice", self.alice.char_id, "AliceHero", packet)
        key = (4, 3, 9)
        self.assertFalse(any(f.startswith(b"\x06\x2f") for f in send(key, 1, 0, 2)))
        self.wallets.apply_for_account("alice", {"unbind": 5000}, operation_id="gift", reason="seed")
        before = self.wallets.get_for_account("alice")
        for coords, count, duration, currency, shop in (
            (key, 1, 0, 2, 2), ((4, 3, 250), 1, 0, 2, 1), (key, 1, 2, 2, 1),
            (key, 1, 0, 1, 1), (key, 0, 0, 2, 1), (key, 10, 0, 2, 1),
        ):
            frames = send(coords, count, duration, currency, shop=shop)
            self.assertFalse(any(f.startswith(b"\x06\x2f") for f in frames))
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("CREATE TRIGGER reject_delivery BEFORE INSERT ON character_mail_attachments "
                         "BEGIN SELECT RAISE(ABORT, 'test delivery failure'); END")
            with self.assertRaises(sqlite3.IntegrityError):
                send(key, 1, 0, 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM character_mail").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM wallet_operations WHERE operation_id LIKE 'gift:%'").fetchone()[0], 0)
        self.assertEqual(self.wallets.get_for_account("alice"), before)

    def test_3_temp_bag_claim_0624_and_expiry_codecs_061d_062a_0632(self) -> None:
        # Seed character_inventory with 1 temp-bag item and 1 expired main-bag item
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
            conn.execute(
                "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                "VALUES (?, ?, 0, 2071, 3, 0, 0, '2026-12-04T00:00:00Z')",
                (self.alice.char_id, int(PackageID.TEMP)),
            )
            cur = conn.execute(
                "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                "VALUES (?, 1, 2, 2072, 1, 1, ?, '2026-12-04T00:00:00Z')",
                (self.alice.char_id, now - 10),
            )
            expired_id = int(cur.lastrowid)
            conn.commit()

        # Claim temp bag -> emits 06/01 (AddItem) + 06/1a + chat notice
        claimed = self.w13.claim_temporary_bag(self.alice.char_id, main_capacity=15)
        self.assertTrue(any(f[:2] == b"\x06\x01" for f in claimed))
        self.assertIn(encode_temp_bag_notice(), claimed)

        # Sweep expired -> emits S2C 06/2a containing expired_id
        swept = self.w13.sweep_expired_items(self.alice.char_id, now_sec=now)
        self.assertEqual(swept, [encode_item_expired_batch_delete([expired_id])])

        # Verify 06/1d overdue & 06/32 valid-times wire layouts
        self.assertEqual(encode_item_overdue_update(77, now + 3600, 1), struct.pack("<BBIIB", 0x06, 0x1D, 77, now + 3600, 1))
        self.assertEqual(encode_item_valid_times_update(77, 5), struct.pack("<BBII", 0x06, 0x32, 77, 5))

    def test_4_hero_news_0761_suggestion_120d_client_sys_info_and_room_base_user(self) -> None:
        # UserDailyData accumulation & S2C 07/61 protobuf round-trip
        self.w13.record_daily_stat(
            self.alice.char_id,
            init_level=5,
            kill_num=4,
            first_blood_times=1,
            serial_kill=3,
            revenge_times=1,
            complete_war_times=2,
            handover_day_quest_num=1,
            fresh_lottery_times=2,
            use_cream_num=10,
        )
        self.w13.record_daily_stat(self.alice.char_id, kill_num=2, serial_kill=5)
        daily = self.w13.get_daily_data(self.alice.char_id, default_level=5)
        self.assertEqual(daily.kill_num, 6)
        self.assertEqual(daily.max_serial_kill_num, 5)
        self.assertEqual(daily.first_blood_times, 1)
        self.assertEqual(daily.complete_war_times, 2)
        self.assertEqual(daily.use_cream_num, 10)
        pkt = encode_user_daily_data(daily)
        self.assertEqual(pkt[:2], b"\x07\x61")
        pb_len = struct.unpack_from("<H", pkt, 2)[0]
        self.assertEqual(len(pkt), 4 + pb_len)
        self.assertEqual(UserDailyDataProto.decode(pkt[4:]), daily)

        # Mail.Suggestion C2S 12/0d
        sug_pb = SuggestionProto(type=1, title="Balance Feedback", content="Great local server!").encode()
        sug_c2s = struct.pack("<BBH", 0x12, 0x0D, len(sug_pb)) + sug_pb
        sug_resp = self.w13.submit_suggestion("alice", self.alice.char_id, sug_c2s)
        self.assertIn("已收到并保存", ChatSystemMessage.decode(sug_resp[0]).message)
        rows = self.w13.list_suggestions(self.alice.char_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Balance Feedback")
        self.assertEqual(rows[0]["content"], "Great local server!")

        # ClientSysInfo C2S 07/6a
        csi_pb = ClientSysInfoProto(cpu_type="Intel i7", gpu_type="RTX", ping=18, frame=60).encode()
        self.w13.ingest_client_sys_info(self.alice.char_id, struct.pack("<BBH", 0x07, 0x6A, len(csi_pb)) + csi_pb)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            r = conn.execute(
                "SELECT cpu_type, gpu_type, ping, frame_rate FROM client_sys_info_logs WHERE char_id=?",
                (self.alice.char_id,),
            ).fetchone()
            self.assertEqual(r, ("Intel i7", "RTX", 18, 60))

        # RoomBaseUserDataProto round-trip
        rbu = build_room_base_user_data("AliceHero", level=10, label=2, vip_level=3, vip_type=1, state=1)
        self.assertEqual(rbu.name, "AliceHero")
        self.assertEqual(rbu.label, 2)
        self.assertGreater(len(rbu.encode()), 0)

    def test_5_friend_presence_0d24_0d25_giftbox_0758_and_misc_c2s(self) -> None:
        # Bob adds Alice as friend
        self.social.handle(
            "bob",
            self.bob.char_id,
            SocialAddFriendRequest(self.alice.char_id, "AliceHero").encode(),
            lambda _f: None,
        )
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
            ("127.0.0.1", 20001),
            cfg,
            logger=logging.getLogger("wave13"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
            social_service=self.social,
            outer_growth_service=self.growth,
            wave13_service=self.w13,
        )
        sess_b = GameHandshakeSession(
            2,
            ("127.0.0.1", 20002),
            cfg,
            logger=logging.getLogger("wave13"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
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

        # Bob queries Alice online status via C2S 0d/24 -> S2C 0d/25 (online=True)
        q_resp = sess_b._handle_gameplay(struct.pack("<BBI", 0x0D, 0x24, self.alice.char_id))
        self.assertEqual(q_resp, [encode_friend_online_state(self.alice.char_id, True)])

        # Alice notifies friends online -> Bob receives S2C 0d/25 online=1
        sess_a._notify_friends_presence(self.alice.char_id, True)
        self.assertEqual(sess_b.pending_frames, [encode_friend_online_state(self.alice.char_id, True)])

        # C2S 07/58 -> S2C 07/56 giftbox key count
        self.assertEqual(sess_a._handle_gameplay(b"\x07\x58"), [encode_giftbox_key_count(0)])
        # C2S 0e/10 & 02/17, 02/1b -> clean []; postauth 03/0a, 02/08, 02/0e pass through (None)
        for pkt in (b"\x0e\x10", b"\x02\x17", b"\x02\x1b"):
            self.assertEqual(sess_a._handle_gameplay(pkt), [])
        for pkt in (b"\x03\x0a", b"\x02\x08", b"\x02\x0e"):
            self.assertIsNone(sess_a._handle_gameplay(pkt))

    def test_6_http_serverlist_alias_upload_php_and_dual_entry_imports(self) -> None:
        client_dir = self.root_tmp / "client"
        client_dir.mkdir(parents=True, exist_ok=True)
        (client_dir / "ServerList.txt").write_bytes(SERVER_LIST)
        srv = make_http_server(client_dir, 0, self.accounts)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/ServerList.txt", timeout=3.0) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read(), SERVER_LIST)
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/upload.php",
                data=b"MDMP_TEST_CRASH_PAYLOAD",
                method="POST",
                headers={"Content-Type": "application/octet-stream"},
            )
            with urllib.request.urlopen(req, timeout=3.0) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read(), b"OK\n")
            dumps = list((self.root_tmp / "logs" / "crash_uploads").glob("crash_*.bin"))
            self.assertEqual(len(dumps), 1)
            self.assertEqual(dumps[0].read_bytes(), b"MDMP_TEST_CRASH_PAYLOAD")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

        # Verify zero bare top-level server imports in Wave 13 modules
        root = Path(__file__).resolve().parents[1] / "server"
        for name in ("myhero_wave13_service.py", "myhero_gateway.py"):
            tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server."):
                    self.fail(f"Bare top-level 'from {node.module}' in {name}")


if __name__ == "__main__":
    unittest.main()
