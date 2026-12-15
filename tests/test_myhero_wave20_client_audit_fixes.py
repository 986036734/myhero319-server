"""Wave 20 tests: Round 10 deep client reverse-engineering fixes (R10-1 ~ R10-7)."""
from __future__ import annotations

import logging
import os
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_characters import CharacterStore
from server.myhero_chat_service import LocalChatHub
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_item_service import LocalItemService
from server.myhero_levels import LevelStore
from server.myhero_magicbox_service import LocalMagicBoxService
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_prepare_room_config_codec import MapConfigPayload
from server.myhero_room_list_codec import EnterRoomRequest, RoomListResponse
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_social_service import LocalSocialService, recommend_friend_bonus_for_level
from server.myhero_vip_bag_service import LocalVipBagService, PackageID
from server.myhero_wallets import WalletStore
from server.myhero_wave13_service import LocalWave13Service
from server.myhero_wave18_codec import (
    encode_level_up_s2c,
    encode_recommend_friend_popup_s2c,
    encode_room_channels_s2c,
    encode_score_exp_sync_s2c,
)


def _make_create_room_payload(name: str, password: str = "", game_mode: int = 0) -> bytes:
    name_raw = name.encode("utf-8")[:31].ljust(32, b"\x00")
    pw_raw = password.encode("utf-8")[:31].ljust(32, b"\x00")
    return bytes((0x0E, 0x00, game_mode & 0xFF)) + name_raw + pw_raw + (b"\x00" * 14)


class Wave20ClientAuditFixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave20.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.characters = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.levels = LevelStore(self.db_path)
        self.rewards = BattleRewardStore(self.db_path)
        self.vip_bag = LocalVipBagService(self.db_path)
        self.items = LocalItemService(self.db_path)
        self.social = LocalSocialService(self.db_path)
        self.wave13 = LocalWave13Service(self.db_path, wallet_store=self.wallets)
        self.magicbox = LocalMagicBoxService(self.wallets)
        self.room_service = LocalRoomEntryService()
        self.chat_hub = LocalChatHub()
        self.sessions: dict[int, GameHandshakeSession] = {}

        self.accounts.register("alice", "pass1234")
        self.accounts.register("bob", "pass5678")
        self.alice = self.characters.create_for_account("alice", 2, "AliceHero")
        self.bob = self.characters.create_for_account("bob", 1, "BobHero")

        rt_dir = Path(__file__).resolve().parents[1] / "artifacts" / "runtime"
        self.cfg = GatewayConfig(
            account_db=self.db_path,
            persistent_player_data=True,
            experimental_rooms=True,
            experimental_battles=True,
            enable_multiplayer_rooms=True,
            battle_collision_file=rt_dir / "myhero_battle_map1_collision.json",
            battle_world_file=rt_dir / "myhero_battle_world_layout.empty.v1.json",
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
            experimental_rewards=True,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_session(self, conn_id: int, account: str, char_id: int) -> GameHandshakeSession:
        sess = GameHandshakeSession(
            conn_id,
            ("127.0.0.1", 10000 + conn_id),
            self.cfg,
            logging.getLogger("wave20_test"),
            account_store=self.accounts,
            character_store=self.characters,
            wallet_store=self.wallets,
            reward_store=self.rewards,
            room_service=self.room_service,
            chat_hub=self.chat_hub,
            sessions_registry=self.sessions,
            vip_bag_service=self.vip_bag,
            item_service=self.items,
            social_service=self.social,
            wave13_service=self.wave13,
            magicbox_service=self.magicbox,
        )
        sess.authenticated_account = account
        sess.selected_character_id = char_id
        rec = self.alice if char_id == self.alice.char_id else self.bob
        m = PostAuthSessionMachine()
        m.phase = PostAuthPhase.SQUARE
        m.scene_sync_acked = True
        m.character = CharacterRecord(char_id=rec.char_id, char_name=rec.char_name, sex=rec.sex, level=5)
        sess.postauth_machine = m
        self.sessions[conn_id] = sess
        return sess

    def test_r10_1_and_r10_2_create_room_channels_modes_and_initial_0e12(self) -> None:
        alice = self._make_session(1, "alice", self.alice.char_id)
        # Channel 1 (SYS) must remain rejected
        bad = alice._handle_room_entry(_make_create_room_payload("SysRoom", game_mode=1))
        self.assertEqual(bad, [])

        # Channel 2 (NEWER 新手频道) succeeds AND emits S2C 0e/12 with valid mode_type in {1,2,6,8}
        frames = alice._handle_room_entry(_make_create_room_payload("NewerRoom", game_mode=2))
        self.assertTrue(any(f[:2] == b"\x0e\x03" for f in frames))
        cfg_frames = [f for f in frames if f[:2] == b"\x0e\x12"]
        self.assertEqual(len(cfg_frames), 1)
        cfg = MapConfigPayload.decode_s2c_0e12(cfg_frames[0])
        self.assertIn(cfg.mode_type, (1, 2, 6, 8))
        rid = self.room_service.registry.room_for_character(self.alice.char_id).room_id
        self.assertEqual(self.room_service.room_channel(rid), 2)

        # Leave and create on channel 3 (PRIMER) and mode 8 (团队乱斗)
        alice._release_room()
        alice.postauth_machine.phase = PostAuthPhase.HALL
        frames_p = alice._handle_room_entry(_make_create_room_payload("PrimerRoom", game_mode=3))
        rid_p = self.room_service.registry.room_for_character(self.alice.char_id).room_id
        self.assertEqual(self.room_service.room_channel(rid_p), 3)
        self.assertTrue(any(f[:2] == b"\x0e\x12" for f in frames_p))

        alice._release_room()
        alice.postauth_machine.phase = PostAuthPhase.HALL
        frames_8 = alice._handle_room_entry(_make_create_room_payload("TeamDeathmatch", game_mode=8))
        cfg8 = MapConfigPayload.decode_s2c_0e12(next(f for f in frames_8 if f[:2] == b"\x0e\x12"))
        self.assertEqual((cfg8.map_id, cfg8.mode_type, cfg8.team_life), (501, 8, 150))

    def test_r10_3_cross_scene_invite_confirm_from_square_and_password_bypass(self) -> None:
        alice = self._make_session(1, "alice", self.alice.char_id)
        bob = self._make_session(2, "bob", self.bob.char_id)
        self.assertEqual(bob.postauth_machine.phase, PostAuthPhase.SQUARE)

        # Alice creates a password-protected room
        alice._handle_room_entry(_make_create_room_payload("LockedInviteRoom", password="secret", game_mode=2))
        alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice.char_id)
        self.assertIsNotNone(room)

        # Uninvited Bob in SQUARE sending 0e/02 is rejected
        join_c2s = EnterRoomRequest(room_id=room.room_id, password=b"").encode()
        self.assertEqual(bob._handle_postauth(join_c2s), [])
        self.assertEqual(bob.postauth_machine.phase, PostAuthPhase.SQUARE)

        # Alice invites Bob via C2S 0e/25
        invite_c2s = struct.pack("<BBHI", 0x0E, 0x25, 1, self.bob.char_id)
        alice._handle_postauth(invite_c2s)
        self.assertTrue(any(f[:2] == b"\x0e\x4e" for f in bob.pending_frames))
        self.assertTrue(self.room_service.has_invite(room.room_id, self.bob.char_id))

        # Bob clicks Confirm in SQUARE -> sends 7B 0e/02 with empty password -> succeeds & emits 0e/12!
        bob_frames = bob._handle_postauth(join_c2s)
        self.assertEqual(bob.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
        self.assertTrue(any(f[:2] == b"\x0e\x03" for f in bob_frames))
        self.assertTrue(any(f[:2] == b"\x0e\x12" for f in bob_frames))
        self.assertEqual(len(self.room_service.registry.get_room(room.room_id).players), 2)

    def test_r10_4_hall_room_channels_0754_and_multi_channel_lists(self) -> None:
        alice = self._make_session(1, "alice", self.alice.char_id)
        bob = self._make_session(2, "bob", self.bob.char_id)

        # Alice creates room in channel 3 (PRIMER)
        alice._handle_room_entry(_make_create_room_payload("PrimerOnly", game_mode=3))

        # Bob enters Hall (02/06) -> receives S2C 07/54 (channels 2 & 3) + 0e/06 for ch3 & ch2
        hall_frames = bob._handle_postauth(b"\x02\x06")
        self.assertIn(encode_room_channels_s2c((2, 3)), hall_frames)
        rlists = [RoomListResponse.decode(f) for f in hall_frames if f[:2] == b"\x0e\x06"]
        by_ch = {rl.channel_type: rl.entries for rl in rlists}
        self.assertIn(2, by_ch)
        self.assertIn(3, by_ch)
        self.assertEqual(len(by_ch[3]), 1)
        self.assertEqual(by_ch[3][0].room_name, "PrimerOnly")
        self.assertEqual(len(by_ch[2]), 0)

    def test_r10_5_s2c_070f_6b_level_up_and_070e_authoritative_totals(self) -> None:
        p0f = encode_level_up_s2c(5)
        self.assertEqual(len(p0f), 6)
        self.assertEqual(struct.unpack("<BBI", p0f), (0x07, 0x0F, 5))
        self.assertEqual(encode_recommend_friend_popup_s2c(True), struct.pack("<BBI", 0x07, 0x0F, 3))

        p0e = encode_score_exp_sync_s2c(1234, 5678)
        self.assertEqual(len(p0e), 10)
        self.assertEqual(struct.unpack("<BBII", p0e), (0x07, 0x0E, 1234, 5678))

    def test_r10_6_recommend_friend_0d29_awards_table_bonus_once_per_level(self) -> None:
        self.assertEqual(recommend_friend_bonus_for_level(10), (100, 100))
        self.assertEqual(recommend_friend_bonus_for_level(30), (300, 300))

        alice = self._make_session(1, "alice", self.alice.char_id)
        bal_before = self.wallets.get_for_account("alice").cash

        add_c2s = struct.pack("<BBBI", 0x0D, 0x29, 1, self.bob.char_id)
        frames = alice._handle_postauth(add_c2s)
        self.assertTrue(any(f[:2] == b"\x0d\x03" for f in frames))
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in frames))
        self.assertTrue(any(f[:2] == b"\x07\x0e" for f in frames))
        bal_after = self.wallets.get_for_account("alice").cash
        self.assertGreater(bal_after, bal_before)

        # Idempotent for same level (level=5): claiming again returns awarded=False
        awarded2, _, frames2 = self.social.claim_recommend_friend_bonus(
            "alice", self.alice.char_id, 5, reward_store=self.rewards
        )
        self.assertFalse(awarded2)
        self.assertEqual(frames2, [])

    def test_r10_7_wave18_s2c_live_wiring_074a_072e_075f_0e55_0470(self) -> None:
        # 1. S2C 07/4a in VIP login_sync_frames
        now = int(time.time())
        with self.wallets._connection() as db, db:
            db.execute(
                "INSERT INTO character_vip(char_id, vip_type, vip_level, grow_value, expire_at, updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (self.alice.char_id, 2, 3, 900, now + 86400 * 30, now),
            )
        vip_frames = self.vip_bag.login_sync_frames("alice", self.alice.char_id, now=now)
        # Login snapshot must sync VIP silently via 07/49 + 07/4d and NEVER spam
        # the VIP level-up celebration frame 07/4a (which only fires on real level-up).
        self.assertTrue(any(f[:2] == b"\x07\x49" for f in vip_frames))
        self.assertTrue(any(f[:2] == b"\x07\x4d" for f in vip_frames))
        self.assertEqual([f for f in vip_frames if f[:2] == b"\x07\x4a"], [])

        # 2. S2C 07/2e on count buff decrement
        with self.wallets._connection() as db, db:
            db.execute(
                "INSERT INTO character_item_effects(char_id, effect_key, expire_at, remaining_count, param_value, updated_at) "
                "VALUES(?, 'count:1', 0, 3, 0, '2026-12-06T00:00:00Z')",
                (self.alice.char_id,),
            )
        ok, upd_frames = self.items._consume_count_effect(self.alice.char_id, 1, consume=True)
        self.assertTrue(ok)
        self.assertTrue(any(f[:2] == b"\x07\x2e" and len(f) == 8 for f in upd_frames))

        # 3. S2C 04/70 + S2C 0e/55 on login when flee cooldown & temp bag items exist
        self.items.wave18_store.record_flee(self.alice.char_id, star_penalty=100, cooldown_sec=300)
        with self.wallets._connection() as db, db:
            cols = {r[1] for r in db.execute("PRAGMA table_info(character_inventory)").fetchall()}
            if "created_at" in cols:
                db.execute(
                    "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES(?, ?, 0, 2001, 1, 0, 0, '2026-12-06T00:00:00Z')",
                    (self.alice.char_id, int(PackageID.TEMP)),
                )
            else:
                db.execute(
                    "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at) "
                    "VALUES(?, ?, 0, 2001, 1, 0, 0)",
                    (self.alice.char_id, int(PackageID.TEMP)),
                )
        alice = self._make_session(1, "alice", self.alice.char_id)
        login_w18 = alice.build_wave18_login_frames(self.alice.char_id)
        self.assertTrue(any(f[:2] == b"\x07\x54" for f in login_w18))
        self.assertTrue(any(f[:2] == b"\x04\x70" and len(f) == 6 for f in login_w18))
        self.assertIn(b"\x0e\x55", login_w18)

        # 4. S2C 07/5f 46B broadcast on MagicBox top-tier star prize
        bob = self._make_session(2, "bob", self.bob.char_id)
        alice.postauth_machine.character = alice.postauth_machine.character.__class__(
            char_id=self.alice.char_id, char_name="AliceHero", sex=2, level=10
        )
        # Force deterministic jackpot prize in magicbox rng
        class _JackpotRng:
            def choice(self, seq):
                return max(seq)
        self.magicbox._rng = _JackpotRng()
        mb_frames = alice._handle_magicbox_window(bytes((0x07, 0x26, 0)))
        j_self = [f for f in mb_frames if f[:2] == b"\x07\x5f"]
        j_bob = [f for f in bob.pending_frames if f[:2] == b"\x07\x5f"]
        self.assertEqual(len(j_self), 1)
        self.assertEqual(len(j_self[0]), 46)
        self.assertEqual(len(j_bob), 1)


if __name__ == "__main__":
    unittest.main()
