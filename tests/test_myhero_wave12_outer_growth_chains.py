"""Wave 12 tests: SystemConfig + privacy enforcement, NamePlates, OnlineAward, Arsenal, Guide, PassiveSkills & GiftBox keys."""

from __future__ import annotations

import ast
import logging
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_chat_service import LocalChatHub
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_mail_service import LocalMailbox
from server.myhero_outer_growth_service import (
    DAILY_ARSENAL_CHALLENGE_LIMIT,
    LocalOuterGrowthService,
    NATIVE_GUIDE_REWARDS,
    NATIVE_NAMEPLATES,
    NATIVE_ONLINE_AWARDS,
    encode_arsenal_challenge_success,
    encode_arsenal_remaining_times,
    encode_arsenal_snapshot,
    encode_giftbox_key_count,
    encode_guide_completed_steps,
    encode_guide_finished,
    encode_nameplate_active,
    encode_nameplate_bought,
    encode_nameplate_list,
    encode_online_award_countdown,
    encode_online_award_hide,
    encode_online_award_ready,
    encode_recommend_friend_ids,
    encode_system_config_s2c,
)
from server.myhero_outer_loop_codec import ChatPrivateSendRequest, ChatSystemMessage
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_proto_codec import (
    PassiveSkillBinaryProto,
    PassiveSkillPlanProto,
    PassiveSkillSeriaDataProto,
    SystemConfigAudioProto,
    SystemConfigFunctionProto,
    SystemConfigProto,
    SystemConfigVideoProto,
)
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_social_service import LocalSocialService
from server.myhero_social_vip_suite_codec import SocialAddFriendRequest
from server.myhero_wallets import WalletStore


def _make_send_mail_payload(recipient: str, title: str, body: str) -> bytes:
    r = recipient.encode("utf-8")[:31].ljust(32, b"\x00")
    t = title.encode("utf-8")[:31].ljust(32, b"\x00")
    b = body.encode("utf-8") + b"\x00"
    return struct.pack("<BB", 0x12, 0x01) + r + t + struct.pack("<H", len(b)) + b


class Wave12OuterGrowthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave12.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.chars = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.accounts.register("alice", "pass1234")
        self.accounts.register("bob", "pass1234")
        self.alice = self.chars.create_for_account("alice", 1, "AliceHero")
        self.bob = self.chars.create_for_account("bob", 2, "BobHero")
        self.wallets.apply_for_account(
            "alice", {"cash": 500, "bind": 100, "unbind": 100}, operation_id="init_alice", reason="seed"
        )
        self.wallets.apply_for_account(
            "bob", {"cash": 500, "bind": 100, "unbind": 100}, operation_id="init_bob", reason="seed"
        )
        self.service = LocalOuterGrowthService(self.db_path, wallet_store=self.wallets)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_1_system_config_persist_and_privacy_enforcement(self) -> None:
        # Save custom SystemConfig via C2S 07/0a with all privacy toggles enabled.
        cfg = SystemConfigProto(
            audio=SystemConfigAudioProto(bgm_on=False, bgm_volume=0.25, game_sound_on=True, game_sound_volume=0.6),
            video=SystemConfigVideoProto(full_screen=True, shadow_type=2, anti_aliasing=1, particle_effects=3),
            func=SystemConfigFunctionProto(
                name_always_show=False,
                shield_building_tips=True,
                decline_battle=True,
                decline_stranger_mail=True,
                decline_faction_invite=True,
                shield_stranger_pri_chat=True,
            ),
        )
        c2s = encode_system_config_s2c(cfg)
        out = self.service.handle("bob", self.bob.char_id, c2s)
        # C2S 07/0a persists quietly without echoing S2C 07/0a (echoing triggers a
        # ~350ms D3D9 RenderSystem reset loop inside EngineCore).
        self.assertEqual(out, [])
        login_frames = self.service.login_sync_frames(self.bob.char_id)
        cfg_frame = next(f for f in login_frames if f[:2] == b"\x07\x0a")
        decoded = SystemConfigProto.decode(cfg_frame[4:])
        self.assertFalse(decoded.audio.bgm_on)
        self.assertTrue(decoded.video.full_screen)
        self.assertTrue(decoded.func.decline_battle)
        self.assertTrue(decoded.func.decline_stranger_mail)
        self.assertTrue(decoded.func.shield_stranger_pri_chat)

        flags = self.service.get_privacy_flags(self.bob.char_id)
        self.assertEqual(
            flags,
            {
                "decline_battle": True,
                "decline_stranger_mail": True,
                "decline_faction_invite": True,
                "shield_stranger_pri_chat": True,
            },
        )

        # 1a. Stranger mail from Alice -> Bob must be blocked (0x12/0x0a).
        mailbox = LocalMailbox(self.db_path, privacy_checker=self.service.get_privacy_flags)
        social = LocalSocialService(self.db_path)
        mail_payload = _make_send_mail_payload("BobHero", "Hello", "Are you there?")
        blocked_mail = mailbox.handle("alice", self.alice.char_id, mail_payload, lambda _f: None)
        self.assertEqual(blocked_mail, [b"\x12\x0a"])

        # 1b. Stranger private chat from Alice -> Bob must be blocked with system notice.
        chat_hub = LocalChatHub()
        cfg_gw = GatewayConfig(account_db=self.db_path, persistent_player_data=True)
        sess_a = GameHandshakeSession(
            1,
            ("127.0.0.1", 10001),
            cfg_gw,
            logger=logging.getLogger("wave12"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
            social_service=social,
            outer_growth_service=self.service,
        )
        sess_b = GameHandshakeSession(
            2,
            ("127.0.0.1", 10002),
            cfg_gw,
            logger=logging.getLogger("wave12"),
            account_store=self.accounts,
            character_store=self.chars,
            wallet_store=self.wallets,
            chat_hub=chat_hub,
            social_service=social,
            outer_growth_service=self.service,
        )
        for sess, acc, rec in ((sess_a, "alice", self.alice), (sess_b, "bob", self.bob)):
            sess.authenticated_account = acc
            sess.selected_character_id = rec.char_id
            m = PostAuthSessionMachine()
            m.phase = PostAuthPhase.SQUARE
            m.scene_sync_acked = True
            m.character = CharacterRecord(char_id=rec.char_id, char_name=rec.char_name, sex=rec.sex, level=5)
            sess.postauth_machine = m
        pri_req = ChatPrivateSendRequest("BobHero", "hi stranger").encode()
        blocked_chat = chat_hub.send_private(sess_a, pri_req)
        self.assertEqual(len(blocked_chat), 1)
        self.assertIn("屏蔽陌生人私聊", ChatSystemMessage.decode(blocked_chat[0]).message)
        self.assertEqual(sess_b.pending_frames, [])

        # 1c. Room invite from Alice -> Bob must be blocked by decline_battle.
        room_svc = LocalRoomEntryService()
        sess_a.room_service = room_svc
        sess_b.room_service = room_svc
        from server.myhero_room_service import RoomParticipant

        room_svc.registry.create_room(
            RoomParticipant(
                char_id=self.alice.char_id,
                char_name=self.alice.char_name,
                sex=self.alice.sex,
                slot=1,
                ready=True,
            ),
            "Wave12Room",
            game_mode=1,
            map_id=1,
            capacity=8,
        )
        sess_a.postauth_machine.phase = PostAuthPhase.PREPARE_ROOM
        sess_a.postauth_machine.scene_sync_acked = True
        invite_c2s = struct.pack("<BBHI", 0x0E, 0x25, 1, self.bob.char_id)
        invite_resp = sess_a._handle_room_invite(invite_c2s)
        self.assertEqual(len(invite_resp), 1)
        self.assertIn("拒绝战斗邀请", ChatSystemMessage.decode(invite_resp[0]).message)
        self.assertEqual(sess_b.pending_frames, [])

        # 1d. Once Bob adds Alice as friend, BOTH mail and private chat succeed!
        add_friend = SocialAddFriendRequest(self.alice.char_id, "AliceHero").encode()
        social.handle("bob", self.bob.char_id, add_friend, lambda _f: None)
        self.assertTrue(social.is_friend(self.bob.char_id, self.alice.char_id))

        ok_mail = mailbox.handle("alice", self.alice.char_id, mail_payload, lambda _f: None)
        self.assertTrue(any(f[:2] == b"\x12\x06" for f in ok_mail))

        chat_hub.last_sent.clear()
        ok_chat = chat_hub.send_private(sess_a, pri_req)
        self.assertEqual(ok_chat[0][:2], b"\x05\x0b")
        self.assertEqual(len(sess_b.pending_frames), 1)
        self.assertEqual(sess_b.pending_frames[0][:2], b"\x05\x06")

    def test_2_nameplates_buy_select_and_login_snapshot(self) -> None:
        # Buy nameplate 2 (costs 10 cash) via C2S 07/10
        buy_c2s = struct.pack("<BBH", 0x07, 0x10, 2)
        buy_out = self.service.handle("alice", self.alice.char_id, buy_c2s, char_level=5)
        self.assertIsNotNone(buy_out)
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in buy_out))  # wallet snapshot (S2C 15/03)
        self.assertIn(encode_nameplate_bought(2), buy_out)
        self.assertEqual(self.wallets.get_for_account("alice").cash, 490)

        # Label 9 requires level 15 and PriceType 1 (NamePlates.lua:409).
        packet = struct.pack("<BBH", 0x07, 0x10, 9)
        self.assertEqual(self.service.handle("alice", self.alice.char_id, packet, char_level=14), [])
        buy_9 = self.service.handle("alice", self.alice.char_id, packet, char_level=15)
        self.assertIn(encode_nameplate_bought(9), buy_9)
        self.service.handle("alice", self.alice.char_id, packet, char_level=15)
        self.assertEqual(self.wallets.get_for_account("alice").bind, 90)
        self.assertEqual(self.wallets.get_for_account("alice").unbind, 100)

        # Select unowned nameplate 14 -> empty
        self.assertEqual(self.service.handle("alice", self.alice.char_id, struct.pack("<BBH", 0x07, 0x11, 14)), [])

        # Select owned nameplate 2 -> S2C 07/12
        sel_out = self.service.handle("alice", self.alice.char_id, struct.pack("<BBH", 0x07, 0x11, 2))
        self.assertEqual(sel_out, [encode_nameplate_active(2)])

        # Login sync includes S2C 07/13 with active=2, owned=[2, 9]
        sync = self.service.login_sync_frames(self.alice.char_id, level=5)
        self.assertIn(encode_nameplate_list(2, [2, 9]), sync)

    def test_3_online_award_countdown_claim_and_hide(self) -> None:
        t0 = 1700000000
        # First query starts step 1 countdown (60s)
        f1 = self.service.get_online_award_frame(self.alice.char_id, now_sec=t0)
        self.assertEqual(f1, encode_online_award_countdown(1, t0 + NATIVE_ONLINE_AWARDS[1][0]))

        # Claim too early -> returns countdown, no reward
        early = self.service.claim_online_award("alice", self.alice.char_id, 1, now_sec=t0 + 10)
        self.assertEqual(early, [encode_online_award_countdown(1, t0 + 60)])
        self.assertEqual(self.wallets.get_for_account("alice").cash, 500)

        # At t0 + 60 -> still AwardType 1 (07/15 FreshmanReward) with ready_at <= now (client opens box)
        ready = self.service.get_online_award_frame(self.alice.char_id, now_sec=t0 + 60)
        self.assertEqual(ready, encode_online_award_countdown(1, t0 + 60))

        # Claim all 6 UserReward.tbl32 stages sequentially (1400 stars + 50 diamonds + items each)
        cur = t0 + 60
        expected_cash = 500
        expected_unbind = self.wallets.get_for_account("alice").unbind
        for step in range(1, 7):
            out = self.service.claim_online_award("alice", self.alice.char_id, 1, now_sec=cur)
            expected_cash += NATIVE_ONLINE_AWARDS[step][1]
            expected_unbind += NATIVE_ONLINE_AWARDS[step][2]
            self.assertEqual(self.wallets.get_for_account("alice").cash, expected_cash)
            self.assertEqual(self.wallets.get_for_account("alice").unbind, expected_unbind)
            self.assertIn(encode_online_award_hide(1), out)
            if step < 6:
                self.assertEqual(out[-1][:2], b"\x07\x15")
                cur += NATIVE_ONLINE_AWARDS[step + 1][0]
            else:
                self.assertEqual(out[-1], encode_online_award_hide(1))

        # After step 6 completed -> login frame stays hide (07/52)
        self.assertEqual(self.service.get_online_award_frame(self.alice.char_id, now_sec=cur + 10), encode_online_award_hide(1))

    def test_4_arsenal_challenge_snapshot_and_daily_limit(self) -> None:
        rem, unlocked = self.service.get_arsenal_state(self.alice.char_id)
        self.assertEqual(rem, DAILY_ARSENAL_CHALLENGE_LIMIT)
        self.assertEqual(unlocked, [])

        for idx, prof in enumerate((1, 2, 3, 4, 5), start=1):
            out = self.service.handle("alice", self.alice.char_id, struct.pack("<BBBB", 0x07, 0x3F, prof, 0))
            self.assertEqual(
                out,
                [
                    encode_arsenal_challenge_success(prof),
                    encode_arsenal_remaining_times(DAILY_ARSENAL_CHALLENGE_LIMIT - idx),
                ],
            )
        # 6th challenge today -> only remaining=0 frame
        exhausted = self.service.handle("alice", self.alice.char_id, struct.pack("<BBBB", 0x07, 0x3F, 6, 0))
        self.assertEqual(exhausted, [encode_arsenal_remaining_times(0)])

        sync = self.service.login_sync_frames(self.alice.char_id)
        self.assertIn(encode_arsenal_snapshot(0, [1, 2, 3, 4, 5]), sync)

    def test_5_guide_steps_idempotent_reward_and_finish(self) -> None:
        out1 = self.service.handle("alice", self.alice.char_id, struct.pack("<BBB", 0x07, 0x67, 1))
        self.assertIn(encode_guide_completed_steps([1]), out1)
        self.assertNotIn(encode_guide_finished(), out1)
        cash_after_1 = self.wallets.get_for_account("alice").cash
        self.assertEqual(cash_after_1, 500 + NATIVE_GUIDE_REWARDS[1][0])

        # Replaying step 1 must NOT grant duplicate reward
        out1_dup = self.service.handle("alice", self.alice.char_id, struct.pack("<BBB", 0x07, 0x67, 1))
        self.assertEqual(out1_dup, [encode_guide_completed_steps([1])])
        self.assertEqual(self.wallets.get_for_account("alice").cash, cash_after_1)

        from server.myhero_inventory_codec import decode_add_item
        from server.myhero_inventory import InventoryStore
        import time
        start = int(time.time())
        for sid, item_id in ((2, 1003), (5, 18306)):
            packet = bytes((7, 0x67, sid))
            out = self.service.handle("alice", self.alice.char_id, packet)
            self.assertNotIn(encode_guide_finished(), out)
            added = decode_add_item(next(f for f in out if f[:2] == b"\x06\x01"))
            self.assertEqual(added.item_base_id, item_id)
            duplicate = self.service.handle("alice", self.alice.char_id, packet)
            self.assertFalse(any(f[0] in (6, 0x15) for f in duplicate))
        self.assertEqual(self.wallets.get_for_account("alice").cash, 700)
        items = InventoryStore(self.db_path).list_for_account("alice")
        self.assertEqual(len(items), 2)
        glove = next(it for it in items if it.item_id == 18306)
        self.assertTrue(glove.bound)
        self.assertTrue(start + 86400 <= glove.expires_at <= int(time.time()) + 86400)
        self.assertEqual(self.service.complete_guide_step("alice", self.alice.char_id, 255), [])
        self.assertNotIn(encode_guide_finished(), self.service.complete_guide_step("alice", self.alice.char_id, 101))
        out6 = self.service.complete_guide_step("alice", self.alice.char_id, 6)
        self.assertIn(encode_guide_completed_steps([1, 2, 5, 6, 101]), out6)
        self.assertIn(encode_guide_finished(), out6)

    def test_full_inventory_rolls_back_guide_then_allows_retry(self):
        import sqlite3
        with self.service._conn() as db:
            db.executemany(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES (?,1,?,1003,20,1,0,'test')", [(self.alice.char_id, slot) for slot in range(15)])
        self.service.complete_guide_step("alice", self.alice.char_id, 2)
        self.assertEqual(self.service.get_guide_state(self.alice.char_id), ([], False))
        self.assertEqual(self.wallets.get_for_account("alice").cash, 500)
        with self.service._conn() as db:
            db.execute("UPDATE character_inventory SET quantity=19 WHERE char_id=? AND slot=0", (self.alice.char_id,))
        self.service.complete_guide_step("alice", self.alice.char_id, 2)
        self.assertEqual(self.wallets.get_for_account("alice").cash, 600)
        with self.service._conn() as db:
            self.assertEqual(db.execute("SELECT SUM(quantity) FROM character_inventory").fetchone()[0], 300)
            db.execute("CREATE TRIGGER abort_buy BEFORE INSERT ON character_nameplates "
                       "BEGIN SELECT RAISE(ABORT,'test failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.service.buy_nameplate("alice", self.alice.char_id, 1)
        self.assertEqual(self.wallets.get_for_account("alice").cash, 600)

    def test_selected_label_reaches_social_and_online_award_requires_timer(self):
        cid = self.alice.char_id
        self.service.buy_nameplate("alice", cid, 8, char_level=10)
        self.service.select_nameplate(cid, 8)
        self.assertEqual(self.wallets.get_for_account("alice").unbind, 90)
        social = LocalSocialService(self.db_path)
        with self.service._conn() as db:
            self.assertEqual(social._load_character_records(db, [cid])[0].label, 8)
        self.assertEqual(self.service.claim_online_award("alice", cid, 1, now_sec=100),
                         [encode_online_award_countdown(1, 160)])
        self.assertEqual(self.wallets.get_for_account("alice").cash, 500)
        with self.assertRaises(ValueError):
            self.service.claim_online_award("bob", cid, 1, now_sec=160)
        self.assertEqual(self.service.get_online_award_frame(cid, now_sec=161), encode_online_award_countdown(1, 160))

    def test_6_passive_skills_giftbox_keys_and_dual_entry_imports(self) -> None:
        # PassiveSkillBinary round-trip persistence
        ps = PassiveSkillBinaryProto(
            level_add_talent_point_num=9,
            vip_add_talent_point_num=2,
            bought_talent_point_num=1,
            select_plan_index=1,
            passive_skill_plan=(
                PassiveSkillPlanProto(passive_skill_data=(PassiveSkillSeriaDataProto(skill_id=1, talent_point=3),)),
                PassiveSkillPlanProto(passive_skill_data=(PassiveSkillSeriaDataProto(skill_id=2, talent_point=5),)),
            ),
        )
        self.service.save_passive_skills(self.alice.char_id, ps)
        loaded = self.service.get_passive_skills(self.alice.char_id)
        self.assertEqual(loaded, ps)

        # GiftBox / Key count (07/56) & RecommendFriend (07/5a) wire encoders
        self.assertEqual(encode_giftbox_key_count(7), struct.pack("<BBI", 0x07, 0x56, 7))
        self.assertEqual(encode_recommend_friend_ids([1, 2, 3]), b"\x07\x5a\x03\x01\x02\x03")

        # Verify zero bare top-level server imports in new/modified Wave 12 modules
        root = Path(__file__).resolve().parents[1] / "server"
        for name in (
            "myhero_outer_growth_service.py",
            "myhero_gateway.py",
            "myhero_mail_service.py",
            "myhero_chat_service.py",
            "myhero_social_service.py",
        ):
            tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("server."):
                    self.fail(f"Bare top-level 'from {node.module}' in {name}")


if __name__ == "__main__":
    unittest.main()
