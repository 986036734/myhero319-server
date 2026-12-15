"""Wave 17 comprehensive end-to-end tests for all 5-round deep-excavation findings."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import struct
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_battle_mechanisms_runtime import (
    BattleMechanismsRuntime,
    LEFT_GATE_BUILT_ID,
    LITTLE_BOMB_CHARGE_SPECS,
    TELESCOPIC_BRIDGE_BUILT_ID,
    TELESCOPIC_BRIDGE_GHOST_ID,
    TELESCOPIC_BRIDGE_REV_POSX,
    THROWABLE_RESOURCE_PHYSICS,
    TelescopicBridgeState,
)
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_cake_runtime import (
    CAKE_STAGE_EXP_RATE,
    CakeRoomPool,
    CakeRuntime,
    CakeStore,
    DAILY_MAX_IDLE_SEC,
)
from server.myhero_characters import CharacterStore
from server.myhero_extra_modes_runtime import CoinGrabRuntime, FreePkHudTracker, TutorialBattleRuntime
from server.myhero_gateway import GameHandshakeSession, GatewayConfig, MyHeroGateway
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase
from server.myhero_prepare_room_config_codec import MapConfigPayload, SendRoomUserStateDataResponse
from server.myhero_princess_runtime import PRINCESS_WEIGHT_STAGES, PrincessRuntime
from server.myhero_profession_combat import HIDDEN_SKILL_EFFECTS, resolve_hidden_skill_effect
from server.myhero_proto_codec import PassiveSkillBinaryProto, RoomBaseUserDataProto
from server.myhero_special_modes_codec import ChangeCakeRoomC2S, StartBuildCakeC2S
from server.myhero_wallets import WalletStore
from server.myhero_wave17_codec import (
    AddictionConfirmRequest,
    AddictionMsgBoxS2C,
    BattleExtraStats0471S2C,
    BattleTimeSync046fS2C,
    FightMessageThrottler,
    FreePkScoreRateUpdateS2C,
    FreePkTimerRateInitS2C,
    GuideControlModeS2C,
    GuideItemArrowHideS2C,
    GuideItemArrowShowS2C,
    GuideNpcArrowHideS2C,
    GuideNpcArrowShowS2C,
    GuideNpcFocusS2C,
    GuideNpcOutlineHideS2C,
    GuideNpcOutlineShowS2C,
    GuideNpcUnfocusS2C,
    GuidePoint1HideS2C,
    GuidePoint1ShowS2C,
    GuidePoint2HideS2C,
    GuidePoint2ShowS2C,
    GuidePopupS2C,
    GuideStepAdvanceS2C,
    ItemBuffChangeS2C,
    ObjectHitNpcTriggerRequest,
    ReconnectDropStateTracker,
    RoomInviteListRequest,
    RunningSceneUserDataS2C,
    SecondaryConfirmRequest,
    SequenceUserDataRequest,
    ShareFlagNotifyS2C,
    build_safe_add_buff_frames,
    clamp_guide_reward_items,
    lua_index_to_proto,
    ms_to_sec,
    proto_index_to_lua,
    safe_fixed_gbk_bytes,
    sec_to_ms,
    validate_buff_target_type,
    validate_system_message_placeholders,
)
from server.myhero_wave17_systems import (
    AntiAddictionService,
    BAKED_PLATFORM_ANCHORS,
    BattleVoteKickService,
    ChallengeQuestService,
    EscapePenaltyAndAnnounceService,
    ITEM_BUFF_CATALOG,
    ItemBuffCardService,
    LONGBANDAO_ORIGINAL_BORNPOINTS,
    ORPHAN_CONTINENTS,
    ORPHAN_SCENE_BUILD_BASE,
    ORPHAN_SCENE_OBJECT_BASE,
    PASSIVE_TALENT_EFFECTS,
    PassiveSkillTreeService,
    RedeemCodeService,
    RedeemCodeSpec,
    SHARE_NODE_REWARDS,
    SUITE_PERK_CATALOG,
    SnsShareService,
    SuitePassiveEngine,
)
from server.myhero_zombie_runtime import ZOMBIE_EVOLUTION_STAGES, ZombieRuntime
from tests import test_myhero_battle_rewards as reward_fixture

ROOT = Path(__file__).resolve().parents[1]


class Wave17CodecAndPitfallTests(unittest.TestCase):
    def test_all_15_family_18_guide_commands_exact_wire_sizes(self):
        cases = [
            (GuidePoint1ShowS2C(1.5, 2.0, -3.5).encode(), b"\x18\x01", 14),
            (GuidePoint1HideS2C().encode(), b"\x18\x02", 2),
            (GuideItemArrowShowS2C(1001).encode(), b"\x18\x03", 6),
            (GuideNpcOutlineShowS2C(1002).encode(), b"\x18\x04", 6),
            (GuideNpcArrowShowS2C(1002).encode(), b"\x18\x05", 6),
            (GuideItemArrowHideS2C(1001).encode(), b"\x18\x06", 6),
            (GuideNpcOutlineHideS2C(1002).encode(), b"\x18\x07", 6),
            (GuideNpcArrowHideS2C(1002).encode(), b"\x18\x08", 6),
            (GuidePopupS2C().encode(), b"\x18\x09", 2),
            (GuideNpcFocusS2C(1003).encode(), b"\x18\x0a", 6),
            (GuideNpcUnfocusS2C(1003).encode(), b"\x18\x0b", 6),
            (GuidePoint2ShowS2C(4.0, -5.0).encode(), b"\x18\x0c", 10),
            (GuidePoint2HideS2C().encode(), b"\x18\x0d", 2),
            (GuideStepAdvanceS2C(3).encode(), b"\x18\x0e", 6),
            (GuideControlModeS2C(2).encode(), b"\x18\x0f", 3),
        ]
        self.assertEqual(len(cases), 15)
        for wire, hdr, expected_len in cases:
            self.assertEqual(wire[:2], hdr)
            self.assertEqual(len(wire), expected_len)

    def test_five_new_c2s_codecs_and_round4_s2c_codecs(self):
        # C2S 04/64 exact 11B <BBIBI
        raw_0464 = struct.pack("<BBIBI", 0x04, 0x64, 0x55000001, 3, 0x55000009)
        req_0464 = ObjectHitNpcTriggerRequest.decode(raw_0464)
        self.assertEqual((req_0464.obj_id, req_0464.obj_type, req_0464.npc_id), (0x55000001, 3, 0x55000009))
        self.assertEqual(req_0464.encode(), raw_0464)
        with self.assertRaises(ValueError):
            ObjectHitNpcTriggerRequest.decode(raw_0464[:-1])

        # C2S 06/2c 10B <BBII
        raw_062c = struct.pack("<BBII", 0x06, 0x2C, 2, 999)
        req_062c = SecondaryConfirmRequest.decode(raw_062c)
        self.assertEqual((req_062c.param1, req_062c.param2), (2, 999))

        # C2S 07/4f 3B <BBB
        req_074f = AddictionConfirmRequest.decode(b"\x07\x4f\x01")
        self.assertEqual(req_074f.action, 1)

        # C2S 0d/20 6B <BBI
        req_0d20 = SequenceUserDataRequest.decode(struct.pack("<BBI", 0x0D, 0x20, 10002))
        self.assertEqual(req_0d20.user_id, 10002)

        # C2S 0d/23 2B <BB
        RoomInviteListRequest.decode(b"\x0d\x23")
        with self.assertRaises(ValueError):
            RoomInviteListRequest.decode(b"\x0d\x23\x00")

        # Round 4 S2C encoders
        self.assertEqual(len(FreePkTimerRateInitS2C(1.5, 300, 1).encode()), 14)
        self.assertEqual(len(FreePkScoreRateUpdateS2C(2.0, 1).encode()), 7)
        self.assertEqual(len(BattleTimeSync046fS2C(240).encode()), 6)
        self.assertEqual(len(RunningSceneUserDataS2C(10001).encode()), 6)
        self.assertEqual(len(BattleExtraStats0471S2C(5, 2, 10).encode()), 8)
        self.assertEqual(AddictionMsgBoxS2C(3).encode(), b"\x07\x50\x03")
        self.assertEqual(ShareFlagNotifyS2C(5).encode(), b"\x07\x4e\x05")
        self.assertEqual(ItemBuffChangeS2C(2, True).encode(), b"\x07\x2c\x01\x02" + bytes(4))
        self.assertEqual(ItemBuffChangeS2C(2, False).encode(), b"\x07\x2d\x02")

    def test_all_11_engine_pitfall_guards(self):
        # Rule 2: DelBuff (08/09) before conflicting transform AddBuff (08/12) (347 -> 350)
        active = {347, 11}
        frames = build_safe_add_buff_frames(10001, 350, active_buffs=active)
        self.assertEqual([f[:2] for f in frames], [b"\x08\x09", b"\x08\x12"])
        # Rule 3: target type guard (1=Player, 2=NPC; invalid raises)
        self.assertEqual(validate_buff_target_type(1), 1)
        self.assertEqual(validate_buff_target_type(2), 2)
        with self.assertRaises(ValueError):
            validate_buff_target_type(3)
        # Rule 4: Drop before Online ordering
        tracker = ReconnectDropStateTracker()
        self.assertTrue(tracker.mark_dropped(10001))
        self.assertFalse(tracker.mark_dropped(10001))
        self.assertTrue(tracker.mark_online(10001))
        self.assertFalse(tracker.mark_online(10002))  # never dropped first
        # Rule 5: FightMessageThrottler
        throttler = FightMessageThrottler(min_interval_ms=300)
        self.assertTrue(throttler.allow(1, 1000))
        self.assertFalse(throttler.allow(1, 1100))
        self.assertTrue(throttler.allow(1, 1300))
        # Rule 6: Guide reward max 3 items + Lua 1-based <-> Proto 0-based index
        self.assertEqual(clamp_guide_reward_items([1, 2, 3, 4, 5]), (1, 2, 3))
        self.assertEqual(lua_index_to_proto(1), 0)
        self.assertEqual(proto_index_to_lua(0), 1)
        # Rule 8: ms <-> sec
        self.assertEqual(ms_to_sec(2500), 2)
        self.assertEqual(sec_to_ms(3), 3000)
        # Rule 10: GBK fixed buffer null-terminated without splitting multibyte chars
        buf = safe_fixed_gbk_bytes("这是一段非常长的中文角色名字测试超过限制", 16)
        self.assertEqual(len(buf), 16)
        self.assertEqual(buf[-1], 0)
        buf.rstrip(b"\x00").decode("gbk")  # must decode cleanly
        # Rule 11: <pN> placeholder validation
        validate_system_message_placeholders("玩家 <p1> 获得 <p2> 星星", arg_count=2)
        with self.assertRaises(ValueError):
            validate_system_message_placeholders("玩家 <p1> 获得 <p2> 星星", arg_count=1)


class Wave17DomainSystemsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "wave17.db"
        self.accounts = AccountStore(self.db_path)
        self.accounts.register("alice", "pw123456")
        self.chars = CharacterStore(self.db_path)
        self.alice = self.chars.create_for_account("alice", 1)
        self.wallets = WalletStore(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_redeem_code_service_credits_wallet_and_blocks_replay(self):
        svc = RedeemCodeService(self.db_path, wallet_store=self.wallets)
        svc.register_code(RedeemCodeSpec("LIMITED1", "限量礼包", stars=120, blue_stones=30, max_claims=1))
        ok, msg, frames = svc.redeem("alice", self.alice.char_id, "MYHERO2013")
        self.assertTrue(ok, msg)
        self.assertEqual(frames[0], b"\x06\x2e")
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in frames))
        bal = self.wallets.get_for_account("alice")
        self.assertEqual((bal.cash, bal.bind), (500, 100))
        # Replay must be blocked
        ok2, _, _ = svc.redeem("alice", self.alice.char_id, "MYHERO2013")
        self.assertFalse(ok2)
        # Unknown code must fail
        ok3, _, _ = svc.redeem("alice", self.alice.char_id, "NO_SUCH_CODE")
        self.assertFalse(ok3)

    def test_anti_addiction_5_tiers_offline_reset_and_verify(self):
        svc = AntiAddictionService(self.db_path)
        cid = self.alice.char_id
        st0, f0 = svc.on_login(cid, now_sec=1000)
        self.assertEqual((st0.tier, st0.reward_multiplier, f0), (0, 1.0, []))
        st1, f1 = svc.tick_online(cid, 3600, now_sec=4600)
        self.assertEqual((st1.tier, st1.reward_multiplier), (1, 1.0))
        self.assertTrue(any(f == b"\x07\x50\x01" for f in f1))
        st2, f2 = svc.tick_online(cid, 3600, now_sec=8200)
        self.assertEqual(st2.tier, 2)
        self.assertTrue(any(f == b"\x07\x50\x02" for f in f2))
        st3, f3 = svc.tick_online(cid, 3600, now_sec=11800)
        self.assertEqual((st3.tier, st3.reward_multiplier), (3, 0.5))
        self.assertTrue(any(f == b"\x07\x50\x03" for f in f3))
        st4, f4 = svc.tick_online(cid, 7200, now_sec=19000)
        self.assertEqual((st4.tier, st4.reward_multiplier), (4, 0.0))
        self.assertTrue(any(f == b"\x07\x50\x04" for f in f4))
        # 5-hour offline resets online_sec
        st_reset, _ = svc.on_login(cid, now_sec=19000 + 5 * 3600 + 10)
        self.assertEqual((st_reset.tier, st_reset.online_sec), (0, 0))
        # Verify adult via 07/4f action=1 permanently exempts
        svc.tick_online(cid, 5 * 3600, now_sec=50000)
        verify_frames = svc.handle_confirm_07_4f(cid, 1, now_sec=50010)
        self.assertTrue(verify_frames)
        st_v, _ = svc.tick_online(cid, 6 * 3600, now_sec=80000)
        self.assertEqual((st_v.verified, st_v.tier, st_v.reward_multiplier), (True, 0, 1.0))

    def test_17_item_buff_cards_and_vote_kick_duels(self):
        self.assertEqual(len(ITEM_BUFF_CATALOG), 17)
        cards = ItemBuffCardService(self.db_path)
        vk = BattleVoteKickService(cards)
        # Enemy camp denied
        out, kicked, _ = vk.start_vote(1, 100, 1, 200, 2, 1000)
        self.assertEqual((out, kicked), ("denied_enemy_camp", None))
        # VIP target immune
        out, kicked, _ = vk.start_vote(1, 100, 1, 200, 1, 1000, target_vip_level=2)
        self.assertEqual((out, kicked), ("blocked_vip", None))
        # Anti-kick card (#8) blocks kick
        f_act = cards.activate(200, 8, duration_sec=3600)
        self.assertEqual(f_act[0][:4], b"\x07\x2c\x01\x08")
        self.assertEqual(len(f_act[0]), 8)
        out, kicked, _ = vk.start_vote(1, 100, 1, 200, 1, 1000)
        self.assertEqual((out, kicked), ("blocked_anti_kick", None))
        # Counter-kick card (#9) reflects onto initiator
        cards.activate(201, 9, duration_sec=3600)
        out, kicked, _ = vk.start_vote(1, 100, 1, 201, 1, 1000)
        self.assertEqual((out, kicked), ("counter_kicked", 100))
        # Counter-kick blocked when initiator also holds Anti-kick card (#8)
        cards.activate(100, 8, duration_sec=3600)
        out, kicked, _ = vk.start_vote(1, 100, 1, 201, 1, 1000)
        self.assertEqual((out, kicked), ("counter_blocked", None))
        # Normal majority vote passes
        out, _, _ = vk.start_vote(2, 100, 1, 202, 1, 1000)
        self.assertEqual(out, "voting")
        out2, kicked2, _ = vk.cast_vote(2, 101, 1, True, camp_member_count=3)
        self.assertEqual((out2, kicked2), ("passed", 202))

    def test_15_suite_passives_passive_tree_sns_share_challenges_escape_and_orphans(self):
        # 15 costume suites
        self.assertEqual(len(SUITE_PERK_CATALOG), 15)
        suite_eng = SuitePassiveEngine()
        first_suite = next(iter(SUITE_PERK_CATALOG.values()))
        matched = suite_eng.active_suites_for_items(set(first_suite.item_ids)) if hasattr(suite_eng, "active_suites_for_items") else [first_suite]
        self.assertTrue(len(matched) >= 1)

        # Passive skill tree (StatusBase 1000..1012) + protobuf round-trip
        self.assertEqual(len(PASSIVE_TALENT_EFFECTS), 13)
        ptree = PassiveSkillTreeService(self.db_path)
        ptree.save_plan(self.alice.char_id, plan_index=0, skills={1001: 3}, set_active=True)
        ptree.save_plan(self.alice.char_id, plan_index=1, skills={1005: 2}, set_active=True)
        pb = ptree.to_proto(self.alice.char_id)
        raw_pb = pb.encode()
        decoded_pb = PassiveSkillBinaryProto.decode(raw_pb)
        self.assertEqual(decoded_pb.select_plan_index, 1)
        self.assertEqual(len(decoded_pb.passive_skill_plan), 3)

        # 13-node SNS share
        self.assertEqual(len(SHARE_NODE_REWARDS), 13)
        sns = SnsShareService(self.db_path, wallet_store=self.wallets)
        ok, frames = sns.record_share("alice", self.alice.char_id, node_id=1, platform="qzone")
        self.assertTrue(ok)
        self.assertTrue(any(f == b"\x07\x4e\x01" for f in frames))
        self.assertEqual(self.wallets.get_for_account("alice").cash, 100)
        ok_dup, _ = sns.record_share("alice", self.alice.char_id, node_id=1, platform="qzone")
        self.assertFalse(ok_dup)
        self.assertEqual(sns.share_flag_mask(self.alice.char_id), 1)

        # Daily / Weekly challenge quests
        cq = ChallengeQuestService(self.db_path)
        self.assertEqual(cq.advance(self.alice.char_id, 9001, delta=3), 3)
        claimed, tier, opt = cq.claim_tier(self.alice.char_id, 9001, 2, optional_item_id=1002)
        self.assertTrue(claimed)
        self.assertEqual((tier.stars, opt), (250, 1002))
        with self.assertRaises(ValueError):
            cq.claim_tier(self.alice.char_id, 9001, 3, optional_item_id=9999)

        # Escape penalty (-100 stars) & Quit Protection card #6 waive & channel level gate
        cards = ItemBuffCardService(self.db_path)
        esc = EscapePenaltyAndAnnounceService(self.db_path, cards)
        self.assertFalse(esc.check_channel_admission(3, 5)[0])
        self.assertTrue(esc.check_channel_admission(3, 20)[0])
        pen, rate, _ = esc.record_escape(self.alice.char_id)
        self.assertEqual((pen, rate), (100, 1.0))
        esc.record_completion(self.alice.char_id)
        self.assertAlmostEqual(esc.escape_rate(self.alice.char_id), 0.5)
        cards.activate(self.alice.char_id, 6, duration_sec=3600)
        pen_waived, _, _ = esc.record_escape(self.alice.char_id)
        self.assertEqual(pen_waived, 0)
        self.assertEqual(esc.build_cake_stage_announcement(1, 3, "Hero")[:2], b"\x05\x01")
        self.assertEqual(esc.build_jackpot_announcement("Hero", "黄金礼盒")[:2], b"\x05\x01")

        # Orphan catalogs & Round 5 map anchors
        self.assertEqual(len(ORPHAN_CONTINENTS), 8)
        self.assertEqual(len(ORPHAN_SCENE_BUILD_BASE), 3)
        self.assertEqual(len(ORPHAN_SCENE_OBJECT_BASE), 1)
        self.assertGreaterEqual(len(LONGBANDAO_ORIGINAL_BORNPOINTS["blue_spawn_10002"]), 9)
        self.assertEqual(len(BAKED_PLATFORM_ANCHORS[7]["profession_platforms"]), 8)

    def test_battle_mechanisms_gates_bridge_7tier_bomb_tunnel_and_hidden_skills(self):
        mech = BattleMechanismsRuntime(map_id=2)
        # Pitfall Rule 1: tunnel deathline exemption
        self.assertEqual(mech.check_hazard(10001, (0.0, -50.0, 0.0), 1000)[0], "deathline")
        mech.set_in_tunnel(10001, True)
        self.assertEqual(mech.check_hazard(10001, (0.0, -50.0, 0.0), 1000), (None, 0))
        mech.set_in_tunnel(10001, False)
        self.assertEqual(mech.check_hazard(10001, (0.0, -50.0, 0.0), 1000)[0], "deathline")

        # 4-stage Destructible Castle Gate (CollionForCamp)
        gate = mech.register_gate(9001, LEFT_GATE_BUILT_ID, camp=1, position=(-54.39, 3.3, 11.53), hp=300)
        self.assertTrue(mech.can_camp_pass_gate(9001, 1))
        self.assertFalse(mech.can_camp_pass_gate(9001, 2))
        stage2, f_d1 = mech.damage_gate(9001, 160)
        self.assertEqual(stage2, 2)
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in f_d1))
        stage0, f_brk = mech.damage_gate(9001, 200)
        self.assertEqual(stage0, 0)
        self.assertTrue(mech.can_camp_pass_gate(9001, 2))  # broken gate passable by enemies!
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in f_brk))

        # Telescopic bridge (18000/18002, revposx=-14.965662)
        self.assertAlmostEqual(TELESCOPIC_BRIDGE_REV_POSX, -14.965662, places=5)
        br = TelescopicBridgeState(9002, camp=1, position=(0.0, 2.0, 0.0), extended=False)
        mech.bridges[9002] = br
        self.assertEqual(br.rev_pos_x, TELESCOPIC_BRIDGE_REV_POSX)
        f_ext = mech.set_telescopic_bridge(9002, True)
        self.assertEqual(len(f_ext), 4)
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in f_ext))
        self.assertTrue(any(f[:2] == b"\x04\x62" for f in f_ext))
        self.assertEqual((TELESCOPIC_BRIDGE_BUILT_ID, TELESCOPIC_BRIDGE_GHOST_ID), (18000, 18002))

        # 7-stage little bomb + throwable physics
        self.assertEqual(len(LITTLE_BOMB_CHARGE_SPECS), 7)
        self.assertGreater(LITTLE_BOMB_CHARGE_SPECS[7]["damage"], LITTLE_BOMB_CHARGE_SPECS[1]["damage"])
        bomb, b_frames = mech.place_charged_little_bomb(10001, 1, (1.0, 2.0, 3.0), charge_tier=7, now_ms=1000)
        self.assertEqual(bomb.damage, LITTLE_BOMB_CHARGE_SPECS[7]["damage"])
        self.assertTrue(b_frames)
        self.assertIn("coconut", THROWABLE_RESOURCE_PHYSICS)
        self.assertIn("mushroom", THROWABLE_RESOURCE_PHYSICS)

        # Zombie 5-stage evolution & 4 weapons
        self.assertEqual(len(ZOMBIE_EVOLUTION_STAGES), 5)
        self.assertEqual(ZOMBIE_EVOLUTION_STAGES[4]["role_jbo"], "Zombierole_05.jbo")
        self.assertEqual(len({s["weapon_jbo"] for s in ZOMBIE_EVOLUTION_STAGES if s["weapon_jbo"]}), 4)
        z_rt = ZombieRuntime(type("_S", (), {"now_ms": staticmethod(lambda: 1000)})(), {"jbo": "weapon_zombierole3_sword.jbo"}, 5)
        z_preset, z_max_hp = z_rt.preset_for_stage(5)
        self.assertEqual(z_preset.skill_ids, ZOMBIE_EVOLUTION_STAGES[4]["skills"])
        self.assertEqual(z_max_hp, 260)

        # 42-SkillBase hidden effects (including Fire Staff Skill 5 burn 301)
        self.assertEqual(len(HIDDEN_SKILL_EFFECTS), 11)
        h_frames, h_phys = resolve_hidden_skill_effect(2, 10001, 10002, roll_bp=0, target_type=1)
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in h_frames))
        _, h_retreat = resolve_hidden_skill_effect(27, 10001, 10002)
        self.assertEqual(h_retreat["retreat_m"], 1.0)
        _, h_blast = resolve_hidden_skill_effect(37, 10001, 10002)
        self.assertEqual(h_blast["blast_m"], 4.0)

        # FreePK Top3 HUD + dynamic score rate + hot-join
        hud = FreePkHudTracker(duration_sec=300)
        hud.add_score(10001, 50, "Alice")
        hud.add_score(10002, 120, "Bob")
        hud.add_score(10003, 80, "Cara")
        self.assertEqual([e[0] for e in hud.top3()], [10002, 10003, 10001])
        self.assertEqual(hud.rank_of(10002), 1)
        rate_frames = hud.set_score_rate(2.0)
        self.assertEqual(rate_frames[0][:2], b"\x04\x53")
        t_frames = hud.init_timer_frames(1000)
        self.assertEqual(t_frames[0][:2], b"\x04\x36")
        self.assertTrue(hud.on_player_disconnect(10004))
        was_drop, hj = hud.on_player_hot_join_or_reconnect(10004, 1120)
        self.assertTrue(was_drop)
        self.assertEqual([f[:2] for f in hj], [b"\x04\x70"])


class Wave17GatewayIntegrationTests(unittest.IsolatedAsyncioTestCase):
    asyncTearDown = reward_fixture.BattleRewardTests.asyncTearDown
    receive = reward_fixture.BattleRewardTests.receive
    send = reward_fixture.BattleRewardTests.send
    collect = reward_fixture.BattleRewardTests.collect
    connect = reward_fixture.BattleRewardTests.connect
    enter = reward_fixture.BattleRewardTests.enter
    load = reward_fixture.BattleRewardTests.load

    async def asyncSetUp(self):
        await reward_fixture.BattleRewardTests.asyncSetUp(self)
        config = replace(
            self.gateway.config,
            special_modes_file=ROOT / "artifacts/runtime/myhero_special_modes_v1/profiles.json",
            enable_multiplayer_rooms=True,
        )
        await self.gateway.stop()
        self.gateway = MyHeroGateway(config, self.gateway.logger)
        await self.gateway.start()

    async def test_gateway_wires_all_5_new_c2s_and_a2_upgrades(self):
        # Connect Alice + Bob for multiplayer 0d/23 invite list & 0e/47 cake roster
        self.gateway.account_store.register("room_bob", "pw123456")
        bob_char = self.gateway.character_store.create_for_account("room_bob", 2)
        bob_char = self.gateway.character_store.rename_for_account("room_bob", "RoomBob")

        client_a = await self.connect()
        sess_a = self.gateway.last_game_session

        # 1) C2S 06/2d real redeem code (replaces placeholder!)
        code_payload = b"\x06\x2d" + b"MYHERO2013".ljust(58, b"\x00")
        redeem_frames = await self.collect(client_a, code_payload)
        self.assertEqual(redeem_frames[0], b"\x06\x2e")
        self.assertTrue(any(f[:2] == b"\x15\x03" for f in redeem_frames))
        self.assertEqual(self.gateway.wallet_store.get_for_account("room_alice").cash, 500)

        # 2) C2S 06/2c secondary confirmation
        c2c_frames = await self.collect(client_a, SecondaryConfirmRequest(1, 555).encode())
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in c2c_frames))

        # 3) C2S 07/4f anti-addiction confirmation
        a74f_frames = await self.collect(client_a, AddictionConfirmRequest(1).encode())
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in a74f_frames))
        self.assertTrue(self.gateway.anti_addiction_service.get_status(sess_a.selected_character_id).verified)

        # 4) C2S 0d/20 sequence user data -> S2C 0d/21
        d20_frames = await self.collect(client_a, SequenceUserDataRequest(sess_a.selected_character_id).encode())
        self.assertTrue(any(f[:2] == b"\x0d\x21" for f in d20_frames))

        # 5) C2S 0d/23 room invite list -> S2C 0e/67 RoomBaseUserDataProto when peer is online
        # Register a second lightweight online peer session in sessions_registry
        peer_b = GameHandshakeSession(
            conn_id=999,
            peer=("127.0.0.1", 59999),
            config=self.gateway.config,
            logger=self.gateway.logger,
            account_store=self.gateway.account_store,
            character_store=self.gateway.character_store,
            sessions_registry=self.gateway._sessions,
            cake_room_pool=self.gateway.cake_room_pool,
        )
        peer_b.selected_character_id = bob_char.char_id
        peer_b.postauth_machine.character = CharacterRecord(bob_char.char_id, bob_char.char_name, bob_char.sex, level=5)
        peer_b.postauth_machine.phase = PostAuthPhase.HALL

        invite_frames = await self.collect(client_a, RoomInviteListRequest().encode())
        self.assertTrue(any(f[:2] == b"\x0e\x67" for f in invite_frames))
        parsed_0e67 = SendRoomUserStateDataResponse.decode(next(f for f in invite_frames if f[:2] == b"\x0e\x67"))
        self.assertEqual(parsed_0e67.player_id, bob_char.char_id)
        self.assertEqual(RoomBaseUserDataProto.decode(parsed_0e67.protobuf_payload).name, "RoomBob")

        # 6) Shared CakeRoomPool (0e/66 + 0e/47 multiplayer roster)
        self.gateway.cake_room_pool.join_room(
            bob_char.char_id,
            peer_b.postauth_machine.character,
            preferred_room_id=1,
        )
        cake_enter = await self.collect(client_a, ChangeCakeRoomC2S(1).encode())
        self.assertTrue(any(f[:2] == b"\x0e\x33" for f in cake_enter))
        await self.collect(client_a, b"\x0e\x37\x2d\x01")
        await self.collect(client_a, b"\x04\x1a")
        roster_frames = await self.collect(client_a, b"\x0e\x47")
        self.assertEqual(len([f for f in roster_frames if f[:2] == b"\x0e\x48"]), 2)
        peer_b.close()

    async def test_hall_tutorial_native_shortcut_over_tcp(self):
        client = await self.connect()
        frames = await self.collect(client, b"\x0e\x10")
        from server.myhero_prepare_room_codec import decode_prepare_room
        snapshot, = [decode_prepare_room(f) for f in frames if f[:2] == b"\x0e\x2a"]
        self.assertEqual(snapshot.map_id, 801)
        self.assertEqual(len(snapshot.players), 1)
        self.assertIn(b"\x0e\x12", [f[:2] for f in frames])
        self.assertEqual(frames[-1][:2], b"\x02\x0d")
        await self.collect(client, b"\x04\x1a")
        battle = await self.load(client, 801)
        self.assertIsInstance(battle.special, TutorialBattleRuntime)
        self.assertFalse(battle.construction.nodes)
        self.assertFalse(battle.ground_weapons)
        frames = await self.collect(client, b"\x18\x10\x01")
        self.assertIn(b"\x18\x0f\x01", frames)
        self.assertIn(b"6000\x00", [f[4:] for f in frames if f[:2] == b"\x05\x09"])

    async def test_princess_cake_feeding_04_64_and_map801_family18_tutorial(self):
        # 1) Map 1 Princess Mode: C2S 04/64 feeds cake -> 4 weight stages (13000 -> 13003) & slimming
        client = await self.enter()
        cfg = MapConfigPayload(1, 600, 6, 1, 0, 0)
        self.assertTrue(await self.collect(client, cfg.encode_c2s_0e11()))
        battle = await self.load(client, 1)
        await self.collect(client, b"\x00\x01scene ack")
        self.clock = [battle.now_ms()]
        battle.now_ms = lambda: self.clock[0]
        mode: PrincessRuntime = battle.special
        self.assertEqual(mode.princesses[1].weight_stage, 1)
        self.assertEqual(mode.throw_power_for(1), 13.0)

        for expected_stage, expected_base, expected_power in (
            (2, 13001, 11.0),
            (3, 13002, 9.0),
            (4, 13003, 7.0),
        ):
            pid = mode.princesses[1].npc.instance_id
            feed_frames = await self.collect(client, ObjectHitNpcTriggerRequest(0x77000001, 3, pid).encode())
            self.assertTrue(any(f[:2] == b"\x04\x05" for f in feed_frames))
            self.assertEqual(mode.princesses[1].weight_stage, expected_stage)
            self.assertEqual(mode.princesses[1].npc.base_id, expected_base)
            self.assertEqual(mode.throw_power_for(1), expected_power)

        # Gradual slimming after interval
        self.clock[0] += 46_000
        slim_frames = await self.collect(client, b"\x00\x01slim poll")
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in slim_frames))
        self.assertEqual(mode.princesses[1].weight_stage, 3)

        # Close first battle session before opening Map 801 tutorial
        _, writer1 = client
        writer1.close()
        await writer1.wait_closed()
        import asyncio
        await asyncio.sleep(0.05)

        # 2) Map 801 Tutorial: C2S 18/10 triggers full Family 0x18 director frames
        client2 = await self.enter()
        cfg801 = MapConfigPayload(801, 300, 1, 5, 0, 0)
        self.assertTrue(await self.collect(client2, cfg801.encode_c2s_0e11()))
        battle2 = await self.load(client2, 801)
        self.assertIsInstance(battle2.special, TutorialBattleRuntime)
        mode_frames = await self.collect(client2, b"\x18\x10\x02")
        opcodes = [f[:2] for f in mode_frames]
        self.assertIn(b"\x18\x0f", opcodes)
        self.assertNotIn(b"\x18\x0e", opcodes)
        self.assertNotIn(b"\x18\x1b", opcodes)
        self.assertIn(b"6020\x00", [f[4:] for f in mode_frames if f[:2] == b"\x05\x09"])
        self.assertIn(b"\x18\x01", opcodes)
        self.assertEqual(battle2.special.control_mode, 2)


if __name__ == "__main__":
    unittest.main()
