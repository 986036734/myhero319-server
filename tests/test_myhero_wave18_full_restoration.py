"""Comprehensive end-to-end verification for Wave 18 (all 24 restored server features)."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_battle_mechanisms_runtime import (
    BattleMechanismsRuntime,
    BUFF_BIG_BOMB_WARNING,
    WELL_COVER_GHOST_ID,
)
from server.myhero_battle_service import LocalBattleSession
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_chat_service import LocalChatHub
from server.myhero_inventory import InventoryStore
from server.myhero_item_service import LocalItemService
from server.myhero_outer_loop_codec import QuestActionRequest, QuestListProtobufResponse
from server.myhero_proto_codec import AllQuestDataProto, QuestBaseDataProto
from server.myhero_quest_service import (
    LocalQuestService,
    QUEST_DAILY_CHALLENGE_ID,
    QUEST_GROWTH_VETERAN_ID,
    QUEST_ID,
    QUEST_WEEKLY_CHALLENGE_ID,
)
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_room_service import LocalRoomEntryService, RoomParticipant
from server.myhero_wallets import WalletStore
from server.myhero_wave18_codec import (
    ItemBuffWireEntry,
    decode_little_bomb_report,
    decode_private_whisper_request,
    decode_sell_item_request,
    decode_share_submit_request,
    encode_battle_addition_pct_s2c,
    encode_battle_result_addition_s2c,
    encode_battle_skill_state_s2c,
    encode_game_time_sync_s2c,
    encode_giftbox_open_result_s2c,
    encode_giftbox_state_s2c,
    encode_gold_rush_refresh_s2c,
    encode_grab_chest_prepare_s2c,
    encode_item_buff_add_s2c,
    encode_item_buff_init_s2c,
    encode_item_buff_remove_s2c,
    encode_item_buff_update_s2c,
    encode_magicbox_jackpot_s2c,
    encode_main_role_score_rate_s2c,
    encode_money_notice_s2c,
    encode_open_temp_backpack_s2c,
    encode_private_whisper_s2c,
    encode_quest_complete_ack_s2c,
    encode_recommend_friend_popup_s2c,
    encode_room_career_permission_s2c,
    encode_room_item_permission_s2c,
    encode_room_set_time_s2c,
    encode_runoff_cooldown_s2c,
    encode_score_exp_delta_s2c,
    encode_share_init_flags_s2c,
    encode_share_reward_popup_s2c,
    encode_share_update_flag_s2c,
    encode_speaker_channel_s2c,
    encode_start_compete_box_s2c,
    encode_switch_as_window_s2c,
    encode_system_marquee_s2c,
    encode_vip_expiry_notice_s2c,
    encode_vip_extra_4a_s2c,
)
from server.myhero_wave18_systems import (
    EquipStatAndSuiteEngine,
    KeyCharacterFilter,
    Wave18PersistenceStore,
)


class _DummyGround:
    offset = 0.0
    triangles = (((-50.0, 0.0, -50.0), (50.0, 0.0, -50.0), (0.0, 0.0, 50.0)),)

    def height_at(self, x: float, z: float, default: float = 0.0) -> float:
        return 0.0

    def walk_step(self, pos, target, step):
        return target


class Wave18FullRestorationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave18_test.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.accounts.register("alice", "pass1234")
        self.accounts.register("bob", "pass1234")
        self.chars = CharacterStore(self.db_path)
        alice_ch = self.chars.create_for_account("alice", 1, "AliceHero")
        bob_ch = self.chars.create_for_account("bob", 2, "BobHero")
        self.alice_id = int(alice_ch.char_id)
        self.bob_id = int(bob_ch.char_id)
        self.wallets = WalletStore(self.db_path)
        from server.myhero_levels import LevelStore
        self.levels = LevelStore(self.db_path)
        self.inventory = InventoryStore(self.db_path)
        self.rewards = BattleRewardStore(self.db_path)
        self.item_service = LocalItemService(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_binary_codec_wire_lengths_and_roundtrips(self) -> None:
        # C2S 05/02 private whisper
        msg = b"hello bob\x00"
        raw_0502 = struct.pack("<BBB", 0x05, 0x02, 2) + b"BobHero".ljust(32, b"\x00") + struct.pack("<H", len(msg)) + msg
        w = decode_private_whisper_request(raw_0502)
        self.assertEqual((w.channel, w.target_name, w.message), (2, "BobHero", "hello bob"))

        # C2S 06/21 sell item (0x10038eb0, 8B CursorFunc_ItemSell)
        sreq = decode_sell_item_request(struct.pack("<BBIH", 0x06, 0x21, 42, 3))
        self.assertEqual((sreq.instance_id, sreq.count), (42, 3))

        # C2S 07/5c SNS share (5B) & C2S 04/61 LittleBomb report (19B)
        sh = decode_share_submit_request(struct.pack("<BBBH", 0x07, 0x5C, 1, 7))
        self.assertEqual((sh.plat_type, sh.share_node_id), (1, 7))
        lb = decode_little_bomb_report(struct.pack("<BBIffBI", 0x04, 0x61, 99, 12.5, -4.25, 1, 77))
        self.assertEqual((lb.bomb_id, lb.hit_flag, lb.target_id), (99, 1, 77))
        self.assertAlmostEqual(lb.x, 12.5)

        # Native S2C exact wire lengths verified from EngineCore.dll disassembly
        self.assertEqual(len(encode_grab_chest_prepare_s2c(15000)), 6)
        self.assertEqual(len(encode_start_compete_box_s2c(15000, 3, 1)), 8)
        self.assertEqual(len(encode_switch_as_window_s2c(10000)), 6)
        self.assertEqual(len(encode_battle_result_addition_s2c(1, 100, 50)), 12)
        self.assertEqual(len(encode_gold_rush_refresh_s2c(1, 10, 20, 30)), 18)
        self.assertEqual(len(encode_main_role_score_rate_s2c(1.5)), 7)
        self.assertEqual(len(encode_runoff_cooldown_s2c(123456)), 6)
        self.assertEqual(len(encode_battle_addition_pct_s2c(100, 100, 50)), 8)
        self.assertEqual(len(encode_game_time_sync_s2c(100, 105, 400, subcmd=0x68)), 10)
        self.assertEqual(len(encode_game_time_sync_s2c(100, 105, 400, subcmd=0x36)), 14)
        self.assertEqual(len(encode_item_buff_add_s2c(ItemBuffWireEntry(1, 2, 3600))), 8)
        self.assertEqual(len(encode_item_buff_update_s2c(ItemBuffWireEntry(1, 2, 1800))), 8)
        self.assertEqual(encode_item_buff_remove_s2c(2, mode=1), b"\x07\x2d\x02")
        self.assertEqual(encode_item_buff_remove_s2c(2, mode=2), b"\x07\x2f\x02")
        self.assertEqual(len(encode_item_buff_init_s2c([ItemBuffWireEntry(1, 1, 60), ItemBuffWireEntry(2, 4, 5)])), 16)
        self.assertEqual(encode_share_init_flags_s2c([1, 3, 5]), b"\x07\x5a\x03\x01\x03\x05")
        self.assertEqual(encode_share_update_flag_s2c(1, 5), b"\x07\x5d\x05")
        popup_5b = encode_share_reward_popup_s2c(1, 5, "ok")
        self.assertEqual(popup_5b[:5], struct.pack("<BBBH", 0x07, 0x5B, 5, 1))
        self.assertEqual(encode_giftbox_open_result_s2c(1), b"\x07\x5e\x01")
        self.assertEqual(encode_giftbox_state_s2c(0, subcmd=0x57), b"\x07\x57")
        self.assertEqual(len(encode_magicbox_jackpot_s2c(10053, "AliceHero", 9001)), 46)
        self.assertEqual(len(encode_vip_extra_4a_s2c(3, 1200, 5)), 8)
        self.assertEqual(len(encode_quest_complete_ack_s2c(60001)), 4)
        self.assertEqual(encode_open_temp_backpack_s2c(), b"\x0e\x55")
        self.assertEqual(len(encode_room_career_permission_s2c(0xFF)), 6)
        self.assertEqual(len(encode_room_item_permission_s2c(True)), 3)
        self.assertEqual(len(encode_room_set_time_s2c(10)), 3)
        vip_4c = encode_vip_expiry_notice_s2c(2, 3, expired=False)
        self.assertEqual((len(vip_4c), vip_4c[2]), (5, 2))  # byte[2] = days_left!
        self.assertEqual(len(encode_recommend_friend_popup_s2c(True)), 6)  # 6B <BBI level sync @ 0x100813fb
        self.assertEqual(len(encode_score_exp_delta_s2c(50, 80)), 10)
        self.assertEqual(len(encode_money_notice_s2c(3, 100)), 7)
        self.assertEqual(len(encode_battle_skill_state_s2c(101, 2, 1)), 6)
        self.assertTrue(encode_private_whisper_s2c(1, "Alice", "hi").startswith(b"\x05\x05"))
        self.assertTrue(encode_speaker_channel_s2c(1, "Alice", "hi", color_speaker=False).startswith(b"\x05\x06"))
        self.assertTrue(encode_speaker_channel_s2c(1, "Alice", "hi", color_speaker=True).startswith(b"\x05\x0b"))
        self.assertTrue(encode_system_marquee_s2c("hello").startswith(b"\x05\x09"))

    def test_02_equip_level_tiered_stats_and_all_12_suite_passives(self) -> None:
        engine = EquipStatAndSuiteEngine()
        self.assertGreaterEqual(engine.equip_count(), 140)
        self.assertEqual(engine.suite_count(), 15)

        # Iron Man set (10005..10008) scales by level tier + unlocks suite buff 3040 (活蹦乱跳)
        lv5 = engine.compute_profile([10005, 10006, 10007, 10008], char_level=5)
        lv12 = engine.compute_profile([10005, 10006, 10007, 10008], char_level=12)
        lv25 = engine.compute_profile([10005, 10006, 10007, 10008], char_level=25)
        self.assertEqual((lv5.hp_pct_bp, lv12.hp_pct_bp, lv25.hp_pct_bp), (1000, 2000, 3000))
        self.assertEqual((lv5.scale_hp(100), lv12.scale_hp(100), lv25.scale_hp(100)), (110, 120, 130))
        self.assertAlmostEqual(lv5.move_speed_add, 0.3)
        self.assertAlmostEqual(lv25.move_speed_add, 0.8)
        self.assertTrue(lv25.has_spring_random_buff)
        self.assertIn(2, lv25.completed_suite_ids)

        # Single-equip passives: 18501 (3000 白富美), 18504 (3010 高帅富), 18503 (3020), 19004 (3110), 19501 (3090), 19503 (3100)
        mix = engine.compute_profile([18501, 18504, 18503, 19004, 19501, 19503], char_level=20)
        self.assertGreater(mix.bonus_exp_rate, 0)
        self.assertGreater(mix.bonus_star_rate, 0)
        self.assertGreater(mix.kill_bonus_score, 0)
        self.assertTrue(mix.hidden_on_minimap)
        self.assertTrue(mix.has_taunt_on_lock)
        self.assertTrue(mix.sees_enemy_hp_bars)

        # Mummy set (10017..10020) -> 3060 terrain hazard immunity; Captain America (10053..10056) -> 3030 revenge
        mummy = engine.compute_profile([10017, 10018, 10019, 10020], char_level=20)
        self.assertTrue(mummy.immune_terrain_hazard)
        cap = engine.compute_profile([10053, 10054, 10055, 10056], char_level=20)
        self.assertTrue(cap.has_revenge_respawn)

    def test_03_full_multi_type_quest_service_and_160b_ack(self) -> None:
        qs = LocalQuestService(self.rewards)
        snap = qs.snapshot("alice", self.alice_id)
        all_q = AllQuestDataProto.decode(QuestListProtobufResponse.decode(snap[0]).protobuf_payload)
        self.assertEqual(all_q.quest_data[0].quest_id, QUEST_ID)
        qids = {q.quest_id for q in all_q.quest_data}
        self.assertIn(QUEST_GROWTH_VETERAN_ID, qids)
        self.assertIn(QUEST_DAILY_CHALLENGE_ID, qids)
        self.assertIn(QUEST_WEEKLY_CHALLENGE_ID, qids)
        self.assertGreater(all_q.fresh_day_quest_time_in_sec or 0, 0)
        self.assertGreater(all_q.fresh_week_challenge_quest_time_in_sec or 0, 0)

        # Rotate daily quests via refresh_daily_quests
        times, active = LocalQuestService.refresh_daily_quests(self.alice_id)
        self.assertEqual(times, 1)
        self.assertEqual(active, (61003, 61004))

        # Complete 3 matches -> unlock 60001 & 60002 (optional item choice index 1!)
        for i in range(3):
            self.rewards.grant("alice", self.alice_id, f"battle:m{i}", cash=10, exp=20, prepare_delivery=lambda *a: ())
        frames = qs.handle("alice", self.alice_id, QuestActionRequest(QUEST_GROWTH_VETERAN_ID, 1).encode(), lambda _: None)
        self.assertTrue(any(f[:2] == b"\x16\x0b" for f in frames))
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in frames))

    def test_04_item_sell_cooldown_flee_and_privilege_hooks(self) -> None:
        # Insert stackable item 1003 x5 and rename scroll 1005 x2 and privilege cards
        with self.wallets._connection() as db, db:
            def _ins(slot: int, item_id: int, qty: int) -> int:
                db.execute(
                    "INSERT INTO character_inventory(char_id, bag_id, slot, item_id, quantity, bound, expires_at, created_at) "
                    "VALUES(?, 1, ?, ?, ?, 1, 0, '2026-12-06T00:00:00Z')",
                    (self.alice_id, slot, item_id, qty),
                )
                return int(db.execute("SELECT last_insert_rowid()").fetchone()[0])
            iid_horn = _ins(0, 1003, 5)
            iid_rename = _ins(1, 1005, 2)
            iid_clear = _ins(2, 1006, 1)
            iid_cert = _ins(3, 2036, 1)

        # Sell 2 horns via native C2S 06/21 (0x10038eb0, CursorFunc_ItemSell)
        sell_frames = self.item_service.sell_item("alice", self.alice_id, struct.pack("<BBIH", 0x06, 0x21, iid_horn, 2))
        self.assertEqual(sell_frames[0][:2], b"\x06\x0a")
        self.assertTrue(any(f[:2] == b"\x15\x06" for f in sell_frames))

        # Rename scroll 1005 sets 24h cooldown (second use immediately blocked!)
        use_1005 = struct.pack("<BBIIHB", 0x06, 0x08, iid_rename, 1, 0, 0)
        f1 = self.item_service.use_item("alice", self.alice_id, 20, use_1005, now=100000)
        self.assertTrue(any(b"24" in f for f in f1))
        f2 = self.item_service.use_item("alice", self.alice_id, 20, use_1005, now=100100)
        self.assertTrue(any("冷却中".encode("utf-8") in f for f in f2))

        # Record flee penalty, then clear via 1006 逃兵路引
        store = Wave18PersistenceStore(self.db_path)
        st = store.record_flee(self.alice_id, star_penalty=50, cooldown_sec=180, now=200000)
        self.assertEqual(st["flee_count"], 1)
        self.item_service.use_item("alice", self.alice_id, 20, struct.pack("<BBIIHB", 0x06, 0x08, iid_clear, 1, 0, 0), now=200010)
        self.assertEqual(store.get_flee_state(self.alice_id, now=200020)["flee_count"], 0)

        # Career certificate 2036 -> emits S2C 07/2c add + check_keep_profession consumes match
        f_cert = self.item_service.use_item("alice", self.alice_id, 20, struct.pack("<BBIIHB", 0x06, 0x08, iid_cert, 1, 0, 0), now=200050)
        self.assertTrue(any(f[:2] == b"\x07\x2c" for f in f_cert))
        login_buf = self.item_service.encode_login_item_buffs(self.alice_id, now=200050)
        self.assertEqual(login_buf[:2], b"\x07\x2a")
        kept, upd = self.item_service.check_keep_profession(self.alice_id, consume=True)
        self.assertTrue(kept)
        self.assertTrue(any(f[:2] == b"\x07\x2e" for f in upd))

    def test_05_key_character_filter_and_battle_mechanisms_and_postmatch(self) -> None:
        kf = KeyCharacterFilter(extra_words=("badword",))
        self.assertGreaterEqual(kf.word_count, 2)
        self.assertEqual(kf.sanitize("hello badword world"), "hello ******* world")

        # Mechanisms: BigBomb premature detonate, WellCover + Portal + 3040 random buff, TreeStump regrow, C2S 04/61
        mech = BattleMechanismsRuntime(8, ground=_DummyGround())
        bid, bframes = mech.place_big_bomb(self.alice_id, (5.0, 0.0, 5.0), now_ms=1000, super_bomb=True)
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in bframes))  # AddBuffFrame warning 12
        det, dframes = mech.damage_big_bomb(bid, 200, now_ms=2000)
        self.assertIsNotNone(det)
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in dframes))

        mech.register_well_cover(7001, (0.0, 0.0, 0.0), (20.0, 0.0, 20.0), sealed=True, hp=100)
        dest_sealed, _ = mech.use_well_or_portal(self.alice_id, 7001, now_ms=3000)
        self.assertIsNone(dest_sealed)
        opened, _ = mech.damage_well_cover(7001, 150)
        self.assertTrue(opened)
        dest_open, pframes = mech.use_well_or_portal(self.alice_id, 7001, now_ms=3500, has_spring_buff_passive=True)
        self.assertEqual(dest_open, (20.0, 0.0, 20.0))
        self.assertEqual(len(pframes), 1)  # 3040 random buff emitted!

        # TreeStump regrow
        mech.fell_tree_to_stump(8001, 20000, (3.0, 0.0, 3.0), now_ms=4000, regrow_ms=5000)
        rframes, _ = mech.poll(10000)
        self.assertTrue(len(rframes) >= 2)

        # Zombie chest buff 1600..1603 & PrincessCage & Cover bush
        zbid, zframes = mech.apply_zombie_chest_buff(self.alice_id, now_ms=11000)
        self.assertIn(zbid, (1600, 1601, 1602, 1603))
        self.assertEqual(len(zframes), 1)
        mech.register_cover_bush(9001, (10.0, 0.0, 10.0), radius=3.0)
        self.assertTrue(mech.is_hidden_in_cover((11.0, 0.0, 10.5)))

        # Battle session HUD + C2S 04/61 LittleBomb + Post-match CompeteBox + ASWindow + Equip stats
        char = CharacterRecord(self.alice_id, "AliceHero", 1, 25)
        battle = LocalBattleSession(
            char,
            map_id=1,
            ground=_DummyGround(),
            move_speed=9.0,
            equipped_item_ids=(10005, 10006, 10007, 10008, 19004),
        )
        self.assertEqual(battle.main_max_hp, 130)
        self.assertTrue(battle.is_hidden_on_minimap())
        battle.loaded = True
        battle.scene_ready()
        hud = battle.build_wave18_hud_start_frames(exp_pct=100, star_pct=50)
        self.assertEqual([f[:2] for f in hud], [b"\x04\x68", b"\x04\x53", b"\x04\x71", b"\x08\x13"])
        lb_frames = battle.handle_little_bomb_report(struct.pack("<BBIffBI", 0x04, 0x61, 55, 2.0, 2.0, 1, battle.bot_id))
        self.assertTrue(any(f[:2] == b"\x08\x02" for f in lb_frames))
        deadline = battle.now_ms() // 1000 + 15
        pm = battle.build_post_match_wave18_frames(deadline_sec=deadline, box_limit=2)
        self.assertEqual(pm, [struct.pack("<BBI", 14, 60, deadline), struct.pack("<BBIBB", 14, 61, deadline, 2, 0)])
        with self.assertRaises(ValueError):
            battle.build_post_match_wave18_frames(deadline_sec=deadline, box_limit=4)

        # Solo challenge maps (801/802/206) & PrepareRoom permissions (0e/22, 0e/24, 0e/50)
        rs = LocalRoomEntryService(special_modes=True)
        room802, cfg802 = rs.enter_solo_challenge(101, char, 802)
        self.assertEqual((room802.map_id, cfg802.mode_type, cfg802.max_players), (802, 9, 1))
        self.assertEqual(rs.set_career_permission(101, self.alice_id, 0x1F)[0][:2], b"\x0e\x22")
        self.assertEqual(rs.set_item_permission(101, self.alice_id, False)[0], b"\x0e\x24\x00")
        self.assertEqual(rs.set_room_time_limit(101, self.alice_id, 10)[0], b"\x0e\x50\x0a")

    def test_06_wave19_conflict_resolution_vip_formulas_and_quest_persistence(self) -> None:
        # 1. VipLevel.noRunOffPunish (VIP2+) exempts flee without consuming cards
        exempt_v2, _ = self.item_service.check_flee_exempt(self.alice_id, vip_level=2)
        self.assertTrue(exempt_v2)
        exempt_v0, _ = self.item_service.check_flee_exempt(self.alice_id, vip_level=0)
        self.assertFalse(exempt_v0)

        # 2. VipLevel.superRoom pins VIP hosts to the top of room list
        rs = LocalRoomEntryService(special_modes=True)
        char_a = CharacterRecord(self.alice_id, "AliceHero", 1, 20)
        char_b = CharacterRecord(self.bob_id, "BobHero", 2, 20)
        rs.enter_solo_challenge(1, char_a, 801)
        rs.enter_solo_challenge(2, char_b, 802)

        class _StubVip:
            def get_vip_badge(self, cid):
                return (3, 1) if cid == char_b.char_id else (0, 0)

        ordered = rs.list_rooms_prioritized(item_service=self.item_service, vip_bag_service=_StubVip())
        self.assertEqual(ordered[0].host_char_id, self.bob_id)

        # 3. CakeStore native CharacterLevel.restBaseExp + VipLevel.addRestExpPercent scaling
        from server.myhero_cake_runtime import CakeStore
        cs = CakeStore(self.rewards)
        cs.snapshot("alice", self.alice_id)
        _, rec_vip = cs.award("alice", self.alice_id, 0, lambda st, pr: [], char_level=20, vip_level=7)
        self.assertTrue(rec_vip.applied)
        self.assertGreater(rec_vip.progress.exp, 100)  # Lv20 restBaseExp (~66) * VIP7 (+100%) = ~132 > 100

        # 4. Quest claim persists into wave18_quest_states in SQLite
        qs = LocalQuestService(self.rewards)
        self.rewards.grant("alice", self.alice_id, "battle:qpersist1", cash=10, exp=20, prepare_delivery=lambda *a: ())
        qs.handle("alice", self.alice_id, QuestActionRequest(QUEST_ID, 0).encode(), lambda _: None)
        with self.wallets._connection() as db:
            row = db.execute(
                "SELECT state FROM wave18_quest_states WHERE char_id=? AND quest_id=?",
                (self.alice_id, QUEST_ID),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(int(row[0]), 3)


if __name__ == "__main__":
    unittest.main()
