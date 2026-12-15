"""Wave 34 parity & bugfix regression suite.

Verifies every EngineCore.dll / client-table verified fix:
1. C2S 04/50 Princess npc_motion X/Z parsing + ground Y + carrier guard (motion.diff)
2. S2C 05/09 exact 4B <BBH header + SystemMessageStringInfo ID payload (0x1005399e)
3. S2C 04/68 & 04/36 field order and f32 score_rate (0x100b67a0 / 0x100b6588)
4. S2C 07/2c ADD vs 07/2d/07/2f REMOVE in ItemBuffChangeS2C & ItemBuffCardService + LocalItemService merge
5. UserReward.tbl32 6-stage Freshman/Online award rewards (1400 stars, 50 diamonds, items) & C2S 07/51 AwardType
6. VIP chat flags (bit0 colorfulChat VIP4+, bit1 showVipInChat VIP1+), VIP invite list sorting (userListPosFront),
   ChallengeQuest VIP bonus time (addChallengeQuestTimePercent), and KeyCharacterFilter on character names
7. Map 801 Tutorial full 13-stage end-to-end chain (C2S 0e/10, C2S 18/10, 05/09 6000..6012 / 6020..6032,
   18/01 (x,z,scale), real HarvestRuntime + ConstructionRuntime + 18/0e(3) upgrade banner + Bomber LittleBomb 04/61
   + Robot Boss 40100 + 18/09 end animation + settlement) & ChickenRun LittleBomb damage
"""
from __future__ import annotations

import asyncio
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from server.myhero_accounts import AccountStore
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_characters import CharacterStore
from server.myhero_chat_service import LocalChatHub
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_extra_modes_runtime import (
    ChickenRunRuntime,
    NPC_ROBOT_BOSS,
    NPC_TRAINING_DUMMY,
    TutorialBattleRuntime,
)
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_inventory import InventoryStore
from server.myhero_outer_growth_service import (
    NATIVE_ONLINE_AWARDS,
    LocalOuterGrowthService,
    encode_online_award_countdown,
    encode_online_award_hide,
)
from server.myhero_outer_loop_codec import ChatChannelBroadcast, ChatPrivateMessage, SelectGuideModeRequest
from server.myhero_postauth_codec import PostAuthPhase, PostAuthSessionMachine
from server.myhero_progression_economy_catalog import USER_REWARD_CATALOG
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wallets import WalletStore
from server.myhero_wave17_codec import (
    GuideCenterNoticeS2C,
    GuideControlModeS2C,
    GuidePoint1ShowS2C,
    ItemBuffChangeS2C,
)
from server.myhero_wave17_systems import ChallengeQuestService, ItemBuffCardService
from server.myhero_wave18_codec import (
    encode_game_time_sync_s2c,
    encode_system_marquee_s2c,
    encode_system_message_id_s2c,
)
from server.myhero_world_pickup_codec import CarryPickupRequestCommand as PickupRequest

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_battle_session(
    assets: SpecialModeAssets,
    map_id: int,
    *,
    char_id: int = 8001,
    camp: int = 1,
    gameplay: bool = True,
    harvest: bool = True,
    mode_type: int | None = None,
) -> LocalBattleSession:
    profile = assets.map_profile(map_id)
    assert profile is not None
    ground = assets.ground_for_map(map_id)
    env = assets.environment_for_map(map_id)
    layout = BattleWorldLayout(map_id, (), "WAVE34_TEST", profile["collision_sha256"])
    extra = {"mode_type": mode_type} if mode_type is not None else {}
    sess = LocalBattleSession(
        SimpleNamespace(char_id=char_id, char_name=f"Hero{char_id}", sex=1, level=10),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        environment=env,
        world_pickups=False,
        harvest=harvest,
        gameplay=gameplay,
        camp=camp,
        duration_seconds=300,
        special_assets=assets,
        enable_bot=False,
        **extra,
    )
    sess.map_loaded(map_id)
    sess.scene_ready()
    return sess


class Wave34CodecAndSystemParityTests(unittest.TestCase):
    def test_0509_marquee_and_system_message_id_wire_offset(self) -> None:
        raw = encode_system_message_id_s2c(6000)
        self.assertEqual(raw[:4], struct.pack("<BBH", 0x05, 0x09, 1))
        self.assertEqual(raw[4:], b"6000\x00")
        raw_params = encode_system_message_id_s2c(230, "Alice", 2)
        self.assertEqual(raw_params[4:], b"230|Alice|2\x00")
        raw_gbk = encode_system_marquee_s2c("你好", msg_type=2)
        self.assertEqual(raw_gbk[:4], struct.pack("<BBH", 0x05, 0x09, 2))
        self.assertEqual(raw_gbk[4:], "你好".encode("gbk") + b"\x00")

    def test_0468_and_0436_game_time_sync_field_order(self) -> None:
        # 0x100b67a0: [2:6]=game_end_ts, [6:10]=ready_end_ts
        f68 = encode_game_time_sync_s2c(1000, 1005, 1300, subcmd=0x68)
        self.assertEqual(len(f68), 10)
        fam, sub, end_ts, ready_ts = struct.unpack("<BBII", f68)
        self.assertEqual((fam, sub, end_ts, ready_ts), (0x04, 0x68, 1300, 1005))
        self.assertGreater(end_ts - ready_ts, 0)

        # 0x100b6588: <BBfII (score_rate, game_end_ts, ready_end_ts)
        f36 = encode_game_time_sync_s2c(1000, 1005, 1300, subcmd=0x36, score_rate=1.5)
        self.assertEqual(len(f36), 14)
        fam, sub, rate, end_ts, ready_ts = struct.unpack("<BBfII", f36)
        self.assertEqual((fam, sub, end_ts, ready_ts), (0x04, 0x36, 1300, 1005))
        self.assertAlmostEqual(rate, 1.5, places=5)

    def test_1801_guide_point_xz_scale_and_072c_item_buff_add(self) -> None:
        p = GuidePoint1ShowS2C(12.5, -7.25, 1.5).encode()
        self.assertEqual(len(p), 14)
        fam, sub, x, z, scale = struct.unpack("<BBfff", p)
        self.assertEqual((fam, sub), (0x18, 0x01))
        self.assertAlmostEqual(x, 12.5, places=5)
        self.assertAlmostEqual(z, -7.25, places=5)
        self.assertAlmostEqual(scale, 1.5, places=5)

        add_wire = ItemBuffChangeS2C(7, active=True, over_time_type=1, value=999999).encode()
        self.assertEqual(len(add_wire), 8)
        self.assertEqual(struct.unpack("<BBBBI", add_wire), (0x07, 0x2C, 1, 7, 999999))
        rem_time = ItemBuffChangeS2C(7, active=False, over_time_type=1).encode()
        self.assertEqual(rem_time, b"\x07\x2d\x07")
        rem_match = ItemBuffChangeS2C(2, active=False, over_time_type=2).encode()
        self.assertEqual(rem_match, b"\x07\x2f\x02")

        with tempfile.TemporaryDirectory() as tmp:
            svc = ItemBuffCardService(Path(tmp) / "buffs.sqlite3")
            act = svc.activate(1001, 7, duration_sec=3600, now_sec=1000)
            self.assertEqual(act[0][:2], b"\x07\x2c")
            self.assertEqual(len(act[0]), 8)
            deact = svc.deactivate(1001, 7)
            self.assertEqual(deact[0], b"\x07\x2d\x07")

    def test_user_reward_6_stages_real_catalog_and_c2s_0751_award_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "reward.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            wallets = WalletStore(db)
            inv = InventoryStore(db)
            accounts.register("alice", "pw123456")
            alice = chars.create_for_account("alice", 1, "Alice")
            bal0 = wallets.get_for_account("alice")
            svc = LocalOuterGrowthService(db, wallet_store=wallets)

            self.assertEqual(sorted(NATIVE_ONLINE_AWARDS.keys()), [1, 2, 3, 4, 5, 6])
            t0 = 1700000000
            f0 = svc.get_online_award_frame(alice.char_id, now_sec=t0)
            self.assertEqual(f0, encode_online_award_countdown(1, t0 + 60))

            cur = t0 + 60
            for stage in range(1, 7):
                # Native CheckAwardButton(1) sends payload[2]=1 for ALL stages 1..6!
                out = svc.claim_online_award("alice", alice.char_id, 1, now_sec=cur)
                self.assertTrue(any(f == encode_online_award_hide(1) for f in out), f"missing 07/52 on stage {stage}")
                if stage < 6:
                    self.assertEqual(out[-1][:2], b"\x07\x15")
                    cur += NATIVE_ONLINE_AWARDS[stage + 1][0]
                else:
                    self.assertEqual(out[-1], encode_online_award_hide(1))

            bal = wallets.get_for_account("alice")
            self.assertEqual(bal.cash, bal0.cash + 6 * 1400)
            self.assertEqual(bal.unbind, bal0.unbind + 6 * 50)
            items = inv.list_for_account("alice")
            owned_ids = {it.item_id for it in items}
            for expected_id in (2071, 2072, 2073, 2016, 2006, 2036, 10006):
                self.assertIn(expected_id, owned_ids)

    def test_vip_chat_flags_character_name_filter_and_challenge_time(self) -> None:
        # 1. VIP chat flags (0x100538b2: bit0=colorfulChat VIP4+, bit1=showVipInChat VIP1+)
        class _FakeVip:
            def __init__(self, lvl: int):
                self.lvl = lvl
            def get_vip_badge(self, cid: int):
                return (self.lvl, 1 if self.lvl > 0 else 0)

        class _FakeItem:
            def __init__(self, color: bool = False):
                self.color = color
            def has_color_chat(self, cid: int) -> bool:
                return self.color

        hub = LocalChatHub()
        s_none = SimpleNamespace(selected_character_id=1, item_service=_FakeItem(False), vip_bag_service=_FakeVip(0))
        s_vip2 = SimpleNamespace(selected_character_id=2, item_service=_FakeItem(False), vip_bag_service=_FakeVip(2))
        s_vip5 = SimpleNamespace(selected_character_id=3, item_service=_FakeItem(False), vip_bag_service=_FakeVip(5))
        s_item = SimpleNamespace(selected_character_id=4, item_service=_FakeItem(True), vip_bag_service=_FakeVip(0))
        self.assertEqual(hub._speaker_extra_flag(s_none), 0x00)
        self.assertEqual(hub._speaker_extra_flag(s_vip2), 0x02)
        self.assertEqual(hub._speaker_extra_flag(s_vip5), 0x03)
        self.assertEqual(hub._speaker_extra_flag(s_item), 0x01)

        # 2. Private chat also carries sender flags_u8
        class _DummySess:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        s_sender = _DummySess(
            conn_id=1, authenticated_account="a", selected_character_id=10,
            postauth_machine=SimpleNamespace(character=SimpleNamespace(char_id=10, char_name="VipSender"), phase=PostAuthPhase.HALL),
            item_service=_FakeItem(False), vip_bag_service=_FakeVip(5),
            room_service=None, battle=None, pending_frames=[],
        )
        s_target = _DummySess(
            conn_id=2, authenticated_account="b", selected_character_id=20,
            postauth_machine=SimpleNamespace(character=SimpleNamespace(char_id=20, char_name="Receiver"), phase=PostAuthPhase.HALL),
            item_service=_FakeItem(False), vip_bag_service=_FakeVip(0),
            room_service=None, battle=None, pending_frames=[],
        )
        hub.register(s_sender)
        hub.register(s_target)
        from server.myhero_outer_loop_codec import ChatPrivateSendRequest
        sent_frames = hub.send_private(s_sender, ChatPrivateSendRequest("Receiver", "hi vip").encode())
        self.assertEqual(ChatPrivateMessage.decode(sent_frames[0]).flags_u8, 0x03)
        self.assertEqual(ChatPrivateMessage.decode(s_target.pending_frames[0]).flags_u8, 0x03)

        # 3. CharacterStore rejects 1335_KeyCharacter.csv forbidden word
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "chars.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            accounts.register("tester", "pw123456")
            with self.assertRaises(ValueError):
                chars.create_for_account("tester", 1, "测试共产党")

        # 4. ChallengeQuestService VIP bonus time (3395_VipLevel.csv)
        self.assertEqual(ChallengeQuestService.effective_time_limit_sec(1000, vip_level=0), 1000)
        self.assertEqual(ChallengeQuestService.effective_time_limit_sec(1000, vip_level=1), 1030)
        self.assertEqual(ChallengeQuestService.effective_time_limit_sec(1000, vip_level=4), 1100)
        self.assertEqual(ChallengeQuestService.effective_time_limit_sec(1000, vip_level=7), 1250)


class Wave34BattleAndTutorialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets = SpecialModeAssets(PROFILES)

    def test_princess_npc_motion_0450_uses_xz_ground_y_and_carrier_guard(self) -> None:
        # Map 1 is Princess mode (mode_type == 1)
        from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
        ground = BattleGround.load(
            ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json",
            map_id=1,
            actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE,
        )
        layout = BattleWorldLayout(1, (), "WAVE34_TEST", getattr(ground, "sha256", "test"))
        sess = LocalBattleSession(
            SimpleNamespace(char_id=8101, char_name="Hero8101", sex=1, level=10),
            map_id=1,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=False,
            harvest=True,
            gameplay=True,
            camp=1,
            duration_seconds=300,
            special_assets=self.assets,
            enable_bot=False,
        )
        sess.map_loaded(1)
        sess.scene_ready()
        self.assertEqual(sess.mode_type, 1)
        princess = sess.special.princesses[1]
        px, py, pz = princess.npc.position
        # Send C2S 04/50 with floats=(x, z, junk_float_999.0, ...)
        req = struct.pack("<BBI12f", 0x04, 0x50, princess.npc.instance_id, px + 0.5, pz + 0.5, 999.0, *([0.0] * 9))
        out = sess.npc_motion(req)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0][:2], b"\x04\x5d")
        updated = sess.special.princesses[1].npc.position
        self.assertAlmostEqual(updated[0], px + 0.5, places=4)
        self.assertAlmostEqual(updated[2], pz + 0.5, places=4)
        self.assertNotAlmostEqual(updated[1], pz + 0.5, places=2)  # Y must come from ground, NOT floats[1]
        self.assertLess(abs(updated[1] - py), 5.0)

        # Out-of-bounds (x, z) -> rejected cleanly with []
        oob = struct.pack("<BBI12f", 0x04, 0x50, princess.npc.instance_id, 9999.0, 9999.0, 0.0, *([0.0] * 9))
        self.assertEqual(sess.npc_motion(oob), [])
        sess.close()

    def test_map801_tutorial_full_13_stage_end_to_end_chain(self) -> None:
        sess = _make_battle_session(self.assets, 801, char_id=8201, camp=1, gameplay=True, harvest=True)
        self.assertIsInstance(sess.special, TutorialBattleRuntime)
        rt: TutorialBattleRuntime = sess.special
        t = [sess.now_ms()]
        sess.now_ms = lambda: t[0]

        # Wait for mode selection before showing either control scheme.
        f0 = sess.poll()
        self.assertIn(GuideControlModeS2C(0).encode(), f0)
        self.assertFalse(any(f[:2] in (b"\x05\x09", b"\x18\x01") for f in f0))
        m_frames = rt.select_control_mode(2)
        p1_frame = next(f for f in m_frames if f[:2] == b"\x18\x01")
        _, _, gx, gz, gscale = struct.unpack("<BBfff", p1_frame)
        self.assertAlmostEqual(gscale, 1.0, places=5)

        # C2S 18/10 mouse+keyboard mode (2) -> 18/0f(2) + 05/09 "6020", NO phantom 18/1b or premature 18/0e
        self.assertIn(GuideControlModeS2C(2).encode(), m_frames)
        self.assertIn(encode_system_message_id_s2c(6020), m_frames)
        self.assertFalse(any(f[:2] == b"\x18\x1b" for f in m_frames))
        self.assertFalse(any(f[:2] == b"\x18\x0e" for f in m_frames))

        # Move >= 3m -> Stage 1 (6021, spawns Axe 10 + 18/03 arrow)
        sx, sy, sz = sess.main_spawn
        sess.main_position = (gx, sy, gz)
        f1 = sess.poll()
        self.assertEqual(rt.stage, 1)
        self.assertIn(encode_system_message_id_s2c(6021), f1)
        self.assertIn(rt.axe_obj_id, sess.ground_weapons)

        # Pick up Axe 10 (wait pickup animation) -> Worker (2,1) -> Stage 2 (6022, Tree 20000 in HarvestRuntime)
        _, axe_pos, _ = sess.ground_weapons[rt.axe_obj_id]
        sess.main_position = axe_pos
        sess.pickup(PickupRequest(rt.axe_obj_id, 3))
        t[0] += 1000
        f2 = sess.poll()
        self.assertEqual(rt.stage, 2)
        self.assertEqual(sess.main_loadout.weapon_item_id, 10)
        self.assertIn(rt.tree_npc_id, sess.harvest.nodes)
        self.assertIn(encode_system_message_id_s2c(6022), f2)

        # Chop Tree 20000 via real HarvestRuntime (Skill 13) -> drops Wood 7 -> Stage 3 (6023)
        tree_pos = sess.harvest.nodes[rt.tree_npc_id].npc.position
        sess.main_position = tree_pos
        chop_frames = []
        for _ in range(5):
            t[0] += 1500
            chop_frames.extend(
                sess.attack(
                    SkillReleaseRequest(
                        skill_id=13, skill_level=1,
                        origin_x=tree_pos[0], origin_z=tree_pos[2],
                        targets=(SkillReleaseTarget(target_id=rt.tree_npc_id, actor_kind=2),),
                    )
                )
            )
            if rt.stage == 3:
                break
        self.assertEqual(rt.stage, 3)
        self.assertIn(encode_system_message_id_s2c(6023), chop_frames)
        self.assertIn(rt.wood_obj_id, sess.harvest.ground)

        # Pick up Wood 7 -> Stage 4 (6024, Worker Building 11000 in ConstructionRuntime)
        wood_pos = sess.harvest.ground[rt.wood_obj_id].position
        sess.main_position = wood_pos
        f4 = sess.pickup(PickupRequest(rt.wood_obj_id, 3))
        self.assertEqual(rt.stage, 4)
        self.assertIn(encode_system_message_id_s2c(6024), f4)
        self.assertIn(rt.building_npc_id, sess.construction.nodes)

        # Deliver Wood 7 to Building 11000 -> Stage 5 (6025, Ore Pile 20002)
        bld_pos = sess.construction.nodes[rt.building_npc_id].npc.position
        sess.main_position = bld_pos
        f5 = sess.deposit_resource(rt.building_npc_id, rt.wood_obj_id)
        self.assertEqual(rt.stage, 5)
        self.assertIn(encode_system_message_id_s2c(6025), f5)
        self.assertIn(rt.ore_npc_id, sess.harvest.nodes)

        # Mine Ore 20002 -> pick up Ore 8 -> deliver to Building 11000 -> Stage 6 (6026)
        ore_pos = sess.harvest.nodes[rt.ore_npc_id].npc.position
        sess.main_position = ore_pos
        for _ in range(6):
            t[0] += 1500
            sess.attack(
                SkillReleaseRequest(
                    skill_id=13, skill_level=1,
                    origin_x=ore_pos[0], origin_z=ore_pos[2],
                    targets=(SkillReleaseTarget(target_id=rt.ore_npc_id, actor_kind=2),),
                )
            )
            if rt.ore_obj_id:
                break
        self.assertTrue(rt.ore_obj_id in sess.harvest.ground)
        sess.main_position = sess.harvest.ground[rt.ore_obj_id].position
        sess.pickup(PickupRequest(rt.ore_obj_id, 3))
        sess.main_position = bld_pos
        f6 = sess.deposit_resource(rt.building_npc_id, rt.ore_obj_id)
        self.assertEqual(rt.stage, 6)
        self.assertIn(encode_system_message_id_s2c(6026), f6)

        # Upgrade Building 11000 -> 11001 via Worker Skill 15 -> emits 18/0e(3) + spawns Bomb 15 -> Stage 7 (6027)
        upgrade_frames = []
        for _ in range(10):
            t[0] += 1500
            upgrade_frames.extend(
                sess.attack(
                    SkillReleaseRequest(
                        skill_id=15, skill_level=1,
                        origin_x=bld_pos[0], origin_z=bld_pos[2],
                        targets=(SkillReleaseTarget(target_id=rt.building_npc_id, actor_kind=2),),
                    )
                )
            )
            if rt.stage == 7:
                break
        self.assertEqual(rt.stage, 7)
        self.assertIn(GuideCenterNoticeS2C(3).encode(), upgrade_frames)
        self.assertIn(encode_system_message_id_s2c(6027), upgrade_frames)
        self.assertIn(rt.bomb_obj_id, sess.ground_weapons)

        # Pick up Bomb 15 -> Bomber (2,2) -> Stage 8 (6028)
        _, bomb_pos, _ = sess.ground_weapons[rt.bomb_obj_id]
        sess.main_position = bomb_pos
        sess.pickup(PickupRequest(rt.bomb_obj_id, 3))
        t[0] += 1000
        f8 = sess.poll()
        self.assertEqual(rt.stage, 8)
        self.assertEqual(sess.main_loadout.weapon_item_id, 15)
        self.assertIn(encode_system_message_id_s2c(6028), f8)

        # Q-swap (switch_previous_weapon) -> spawns 2 Training Dummies 40000 -> Stage 9 (6029)
        f9 = sess.switch_previous_weapon()
        self.assertEqual(rt.stage, 9)
        self.assertIn(encode_system_message_id_s2c(6029), f9)
        self.assertEqual(len(rt.npcs), 2)
        self.assertTrue(all(n.base_id == NPC_TRAINING_DUMMY for n in rt.npcs.values()))

        # Switch back to Bomber and defeat Dummy #1 using real C2S 04/61 LittleBomb!
        sess.switch_previous_weapon()
        d1_id, d2_id = list(rt.npcs.keys())
        d1 = rt.npcs[d1_id]
        def throw_at_dummy():
            t[0] += 1500
            x, _, z = sess.main_position
            before = d1.hp
            cast = sess.attack(SkillReleaseRequest(28, 1, x, z, (SkillReleaseTarget(d1_id, 2),)))
            throw, = [f for f in cast if f[:2] == b"\x04\x12"]
            self.assertEqual(struct.unpack_from("<BI", throw, 26), (2, d1_id))
            self.assertEqual(d1.hp, before)
            bomb_id, = sess.mechanisms.bombs
            pkt = struct.pack("<BBIffBI", 4, 0x61, bomb_id, d1.position[0], d1.position[2], 2, d1_id)
            out = sess.handle_little_bomb_report(pkt)
            self.assertLess(d1.hp, before)
            self.assertEqual(sess.handle_little_bomb_report(pkt), [])
            return out

        b_frames = throw_at_dummy()
        self.assertEqual(rt.stage, 10)
        b_frames2 = throw_at_dummy()
        self.assertEqual(rt.stage, 10)
        self.assertIn(encode_system_message_id_s2c(6030), b_frames)
        self.assertNotIn(encode_system_message_id_s2c(6030), b_frames2)

        # Defeat Dummy #2 -> spawns Robot Boss 40100 -> Stage 12 (6031 + 6032)
        sess.switch_previous_weapon()
        d2 = rt.npcs[d2_id]
        # A stale skill, wrong target kind or far-away swing cannot hit the dummy.
        for skill, kind, pos in ((3, 2, d2.position), (13, 1, d2.position), (13, 2, d1.position)):
            sess.main_position = pos
            self.assertEqual(sess.attack(SkillReleaseRequest(
                skill, 1, pos[0], pos[2], (SkillReleaseTarget(d2_id, kind),))), [])
            self.assertEqual(d2.hp, d2.max_hp)
        sess.main_position = d2.position
        boss_spawn_frames = []
        for _ in range(3):
            t[0] += 1000
            boss_spawn_frames.extend(
                sess.attack(
                    SkillReleaseRequest(
                        skill_id=13, skill_level=1,
                        origin_x=d2.position[0], origin_z=d2.position[2],
                        targets=(SkillReleaseTarget(target_id=d2_id, actor_kind=2),),
                    )
                )
            )
            if rt.stage == 11:
                break
        self.assertEqual(rt.stage, 11)
        self.assertIn(encode_system_message_id_s2c(6031), boss_spawn_frames)
        self.assertNotIn(encode_system_message_id_s2c(6032), boss_spawn_frames)
        self.assertFalse(rt.npcs)
        boss_frames = sess.switch_previous_weapon()
        self.assertEqual(rt.stage, 12)
        self.assertIn(encode_system_message_id_s2c(6032), boss_frames)
        self.assertEqual(len(rt.npcs), 1)
        boss_id, boss = next(iter(rt.npcs.items()))
        self.assertEqual(boss.base_id, NPC_ROBOT_BOSS)

        # Defeat Robot Boss 40100 -> emits 18/09 GuidePopupS2C + finishes match!
        sess.switch_previous_weapon()
        sess.main_position = boss.position
        end_frames = []
        for _ in range(5):
            t[0] += 1000
            end_frames.extend(
                sess.attack(
                    SkillReleaseRequest(
                        skill_id=14, skill_level=1,
                        origin_x=boss.position[0], origin_z=boss.position[2],
                        targets=(SkillReleaseTarget(target_id=boss_id, actor_kind=2),),
                    )
                )
            )
            if sess.finished:
                break
        self.assertEqual(rt.stage, 13)
        self.assertEqual(rt.step, 4)
        self.assertTrue(sess.finished)
        self.assertEqual(sess.win_camp, 1)
        self.assertIn(b"\x18\x09", end_frames)
        sess.close()

    def test_chicken_run_little_bomb_damages_chickens(self) -> None:
        sess = _make_battle_session(self.assets, 802, char_id=8301, camp=1)
        self.assertIsInstance(sess.special, ChickenRunRuntime)
        rt: ChickenRunRuntime = sess.special
        sess.poll()
        self.assertEqual(len(rt.npcs), 3)
        target = next(iter(rt.npcs.values()))
        hp_before = target.hp
        bomb, _ = sess.mechanisms.place_charged_little_bomb(
            sess.character.char_id, sess.camp, target.position, 1, sess.now_ms())
        bomb_pkt = struct.pack("<BBIffBI", 0x04, 0x61, bomb.instance_id, target.position[0], target.position[2], 1, target.npc_id)
        out = sess.handle_little_bomb_report(bomb_pkt)
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in out))
        self.assertTrue(target.npc_id not in rt.npcs or rt.npcs[target.npc_id].hp < hp_before)
        sess.close()

    def test_c2s_0e10_enters_map801_and_0d23_sorts_vip_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gw.sqlite3"
            accounts = AccountStore(db)
            chars = CharacterStore(db)
            accounts.register("host", "pw123456")
            accounts.register("nonvip", "pw123456")
            accounts.register("vipguy", "pw123456")
            c_host = chars.create_for_account("host", 1, "Host")
            c_nonvip = chars.create_for_account("nonvip", 1, "NormalP")
            c_vip = chars.create_for_account("vipguy", 1, "VipKing")
            import logging
            room_svc = LocalRoomEntryService(special_modes=True)

            class _FakeVipSvc:
                def get_vip_badge(self, cid: int):
                    return (5, 1) if cid == c_vip.char_id else (0, 0)

            from tests.test_myhero_wave8_room_shared_audit import COLLISION_FILE, EMPTY_WORLD_FILE
            cfg = GatewayConfig(
                experimental_gameplay=True, experimental_rooms=True, experimental_battles=True,
                experimental_world_pickups=True, experimental_harvest=True,
                battle_collision_file=COLLISION_FILE, battle_world_file=EMPTY_WORLD_FILE,
            )
            sess_host = GameHandshakeSession(
                conn_id=1, peer=("127.0.0.1", 1001), config=cfg,
                logger=logging.getLogger("test_wave34"),
                account_store=accounts, character_store=chars,
                room_service=room_svc, special_assets=self.assets,
                vip_bag_service=_FakeVipSvc(),
            )
            sess_host.authenticated_account = "host"
            sess_host.selected_character_id = c_host.char_id
            sess_host.postauth_machine = SimpleNamespace(
                character=SimpleNamespace(
                    char_id=c_host.char_id, char_name=c_host.char_name, sex=c_host.sex, level=1
                ),
                phase=PostAuthPhase.HALL,
                scene_sync_acked=False,
            )

            # 1) C2S 0e/10 enters Map 801 tutorial PrepareRoom!
            out = sess_host._handle_gameplay(b"\x0e\x10")
            self.assertEqual(sess_host.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
            self.assertTrue(any(f[:2] == b"\x0e\x2a" for f in out))
            room = room_svc.registry.room_for_character(c_host.char_id)
            self.assertIsNotNone(room)
            self.assertEqual(room.map_id, 801)

            # 2) C2S 18/10 outside battle emits native 18/0f (NOT dropped 18/1b)
            g_out = sess_host._handle_gameplay(SelectGuideModeRequest(2).encode())
            self.assertEqual(g_out, [GuideControlModeS2C(2).encode()])

            # 3) C2S 0d/23 RoomInviteList sorts VIP first (userListPosFront)
            p_norm = SimpleNamespace(
                selected_character_id=c_nonvip.char_id,
                postauth_machine=SimpleNamespace(
                    character=SimpleNamespace(char_id=c_nonvip.char_id, char_name="NormalP", level=5),
                    phase=PostAuthPhase.HALL,
                ),
            )
            p_vip = SimpleNamespace(
                selected_character_id=c_vip.char_id,
                postauth_machine=SimpleNamespace(
                    character=SimpleNamespace(char_id=c_vip.char_id, char_name="VipKing", level=5),
                    phase=PostAuthPhase.HALL,
                ),
            )
            sess_host._active_session_pool = lambda: [sess_host, p_norm, p_vip]
            invite_frames = sess_host._handle_gameplay(b"\x0d\x23")
            self.assertEqual(len(invite_frames), 2)
            first_cid = struct.unpack_from("<I", invite_frames[0], 2)[0]
            second_cid = struct.unpack_from("<I", invite_frames[1], 2)[0]
            self.assertEqual((first_cid, second_cid), (c_vip.char_id, c_nonvip.char_id))


if __name__ == "__main__":
    unittest.main()
