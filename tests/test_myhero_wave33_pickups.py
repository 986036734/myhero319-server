"""Wave 33 targeted tests for in-battle boxes (16005/6/7/16) and normal coin/exp pickups (16008/16009).

Covers:
1. Runtime entrypoints for in-battle boxes (C2S 04/2b trigger + C2S 04/10 kind=2 E-key pickup)
   and normal coin/exp pickups (C2S 04/2b trigger + poll() proximity pickup).
2. EngineCore-verified frame ordering (04/66 before 04/06 for both 16008 and 16009;
   Skill 34/35 + 04/2a effect 12 before 04/06 + 04/05 coin drop for boxes).
3. Actual consumption of in-battle gains (_prox_rewards & collect_coin) into match-local
   counters/stats/HUD (04/67, 0e/0a, 0e/3b) without touching persistent wallet/exp DB.
4. Legacy collect_coin(555) animation compatibility without mutating stats for unregistered IDs.
5. Guards: dead actor, horizontal/vertical out-of-range, replay/duplicate packets,
   shared-world consume-once across multiple sessions, and isolation across separate rooms.
6. Separation from post-battle FightReward chests (0x55000001+, S2C 07/1e) and Mode 7 CoinGrabRuntime.
"""
from __future__ import annotations

import logging
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from server.myhero_accounts import AccountStore
from server.myhero_battle_mechanisms_runtime import (
    COIN_NPC_ID,
    EXP_NPC_ID,
    SKILL_CHEST_EXPLODE,
    SKILL_GIFTBOX_EXPLODE,
)
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_vfx_codec import EFFECT_RESOURCE_SPAWN_B, encode_coin_pickup_effect
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_characters import CharacterStore
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_ground import BattleGround
from server.myhero_levels import LevelStore
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_room_codec import CreateRoomRequest
from server.myhero_room_service import LocalRoomEntryProfile, LocalRoomEntryService
from server.myhero_scene_npc_codec import decode_add_scene_npc, encode_remove_scene_npc
from server.myhero_settlement_codec import PlayerBattleScoreCommand
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wave18_codec import encode_gold_rush_refresh_s2c
from server.myhero_world_pickup_codec import (
    CarryPickupRequestCommand,
    OBJECT_KIND_NPC,
    encode_pickup_carry_release,
)

ROOT = Path(__file__).resolve().parents[1]
COLLISION_FILE = ROOT / "artifacts/runtime/myhero_battle_map1_collision.json"
WORLD_FILE = ROOT / "artifacts/runtime/myhero_battle_world_layout.v1.json"
PROFILES_FILE = ROOT / "artifacts/runtime/myhero_special_modes_v1/profiles.json"


def _pkt_042b(npc_id: int) -> bytes:
    return struct.pack("<BBI", 0x04, 0x2B, npc_id)


def _pkt_0410(obj_id: int, obj_kind: int = OBJECT_KIND_NPC) -> bytes:
    return CarryPickupRequestCommand(obj_id=obj_id, obj_kind=obj_kind).encode()


def _make_gateway_room(
    td: Path,
    players: list[tuple[int, int, str, int]],
    *,
    map_id: int = 501,
    reward_store: BattleRewardStore | None = None,
    clock: list[int] | None = None,
):
    """Create one or more GameHandshakeSessions wired into a single SharedBattleWorld."""
    ground = BattleGround.load(COLLISION_FILE, map_id=1, actor_height_offset=1.44)
    layout = BattleWorldLayout.load(WORLD_FILE, COLLISION_FILE)
    room_service = LocalRoomEntryService(profile=LocalRoomEntryProfile(match_map_id=map_id, capacity=10))
    sessions: dict[int, GameHandshakeSession] = {}
    cfg = GatewayConfig(
        account_db=td / "acc.sqlite3",
        battle_collision_file=COLLISION_FILE,
        battle_world_file=WORLD_FILE,
        experimental_rooms=True,
        experimental_battles=True,
        experimental_world_pickups=True,
        experimental_harvest=True,
        experimental_gameplay=True,
        disable_battle_bot=True,
        enable_multiplayer_rooms=True,
    )
    now_ref = clock if clock is not None else [10_000]
    gw_sessions: list[GameHandshakeSession] = []
    shared_world: SharedBattleWorld | None = None
    room_id: int | None = None

    for idx, (conn_id, char_id, name, camp) in enumerate(players):
        ch = CharacterRecord(char_id=char_id, char_name=name, sex=1, level=10)
        machine = PostAuthSessionMachine(character=ch)
        machine.phase = PostAuthPhase.BATTLE
        machine.scene_sync_acked = True
        gw = GameHandshakeSession(
            conn_id=conn_id,
            peer=("127.0.0.1", 51000 + conn_id),
            config=cfg,
            logger=logging.getLogger("test_wave33_pickups"),
            room_service=room_service,
            sessions_registry=sessions,
            reward_store=reward_store,
        )
        gw.authenticated_account = f"acct_{name.lower()}"
        gw.postauth_machine = machine
        gw.selected_character_id = char_id
        sessions[conn_id] = gw

        if idx == 0:
            room_service.enter(
                conn_id,
                ch,
                CreateRoomRequest(game_mode=0, room_name="W33", text_field_b_raw=b"", tail_raw=b"", raw=b""),
            )
            room_id = room_service.registry.room_for_character(char_id).room_id
        else:
            room_service.join(conn_id, ch, room_id)

        battle = LocalBattleSession(
            ch,
            map_id=map_id,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            shared_world=shared_world,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            enable_bot=False,
            camp=camp,
        )
        battle.now_ms = lambda: now_ref[0]
        battle.started_ms = now_ref[0]
        battle.end_time_sec = now_ref[0] // 1000 + 1200
        if shared_world is None:
            shared_world = SharedBattleWorld(room_id, battle)
        battle.loaded = True
        battle.active = True
        battle.loadout_initialized = True
        gw.battle = battle
        gw_sessions.append(gw)

    return gw_sessions, shared_world, now_ref


def _place_npc(battle: LocalBattleSession, instance_id: int, base_id: int, pos: tuple[float, float, float]) -> WorldNpc:
    npc = WorldNpc(instance_id, base_id, 0, pos, (0, 0.0, 0, 0, 0), "wave33_pickup")
    battle.add_live_world_npc(npc)
    return npc


class Wave33BattleBoxAndPickupTests(unittest.TestCase):
    def test_1_all_four_battle_box_ids_open_via_042b_and_0410_and_drop_coin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (s1, s2), world, _ = _make_gateway_room(
                Path(td),
                [(1, 3301, "Alice", 1), (2, 3302, "Bob", 2)],
            )
            b1, b2 = s1.battle, s2.battle
            self.addCleanup(b1.close)
            self.addCleanup(b2.close)
            pos = b1.main_position
            b2.main_position = pos

            expected_skills = {
                16005: SKILL_GIFTBOX_EXPLODE,
                16006: SKILL_GIFTBOX_EXPLODE,
                16007: SKILL_CHEST_EXPLODE,
                16016: SKILL_CHEST_EXPLODE,
            }

            # 16005 & 16007 opened via C2S 04/2b; 16006 & 16016 opened via C2S 04/10 (kind=2 E-key)
            for idx, (base_id, use_0410) in enumerate(
                ((16005, False), (16006, True), (16007, False), (16016, True)),
                start=1,
            ):
                box_id = 0x65000000 + idx
                _place_npc(b1, box_id, base_id, pos)
                s2.pending_frames.clear()

                if use_0410:
                    frames = s1._handle_world_pickup(_pkt_0410(box_id, OBJECT_KIND_NPC))
                else:
                    frames = s1._handle_gameplay(_pkt_042b(box_id))

                self.assertNotIn(box_id, world.mechanisms.battle_boxes)
                self.assertIn(box_id, world.mechanisms.consumed_box_ids)

                # Verify exact skill ID in S2C 08/02 AttackResult
                atk_frames = [f for f in frames if f[:2] == b"\x08\x02"]
                self.assertEqual(len(atk_frames), 1)
                skill_id = struct.unpack_from("<H", atk_frames[0], 7)[0]
                self.assertEqual(skill_id, expected_skills[base_id])

                # Verify 04/2a effect 12 arrives BEFORE 04/06 removal, followed by 04/05 coin drop
                vfx_idx = next(
                    i for i, f in enumerate(frames)
                    if f == struct.pack("<BBBIH", 0x04, 0x2A, 2, box_id, EFFECT_RESOURCE_SPAWN_B)
                )
                rem_idx = frames.index(encode_remove_scene_npc(box_id))
                self.assertLess(vfx_idx, rem_idx)

                spawns = [decode_add_scene_npc(f) for f in frames if f[:2] == b"\x04\x05"]
                self.assertEqual(len(spawns), 1)
                drop = spawns[0]
                self.assertEqual(drop.base_id, COIN_NPC_ID)
                self.assertIn(drop.npc_id, world.mechanisms.coin_npcs)

                # Peer receives shared explosion/VFX/remove/drop, NEVER local-only 04/2e
                self.assertIn(encode_remove_scene_npc(box_id), s2.pending_frames)
                self.assertTrue(any(f[:2] == b"\x04\x05" for f in s2.pending_frames))
                self.assertFalse(any(f[:2] == b"\x04\x2e" for f in s2.pending_frames))

                if use_0410:
                    # Requesting client receives local-only 04/2e after 04/06 so MainPlayer+0x5f4 unlocks
                    rel = encode_pickup_carry_release(box_id, OBJECT_KIND_NPC)
                    self.assertIn(rel, frames)
                    self.assertGreater(frames.index(rel), rem_idx)
                else:
                    self.assertFalse(any(f[:2] == b"\x04\x2e" for f in frames))

                # Clean up dropped coin so each iteration is isolated
                world.mechanisms.coin_npcs.pop(drop.npc_id, None)

    def test_2_proximity_poll_and_042b_consume_coin_and_exp_with_correct_vfx_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (s1, s2), world, clock = _make_gateway_room(
                Path(td),
                [(1, 3301, "Alice", 1), (2, 3302, "Bob", 2)],
            )
            b1, b2 = s1.battle, s2.battle
            self.addCleanup(b1.close)
            self.addCleanup(b2.close)
            pos = b1.main_position
            b2.main_position = (pos[0] + 20.0, pos[1], pos[2])

            # 1) Proximity pickup via poll() for 16008 (coin) & 16009 (exp) — _prox_rewards is consumed!
            coin_prox = _place_npc(b1, 0x65001001, COIN_NPC_ID, pos)
            exp_prox = _place_npc(b1, 0x65001002, EXP_NPC_ID, pos)
            s2.pending_frames.clear()
            poll_frames = s1.poll()

            self.assertNotIn(coin_prox.instance_id, world.mechanisms.coin_npcs)
            self.assertNotIn(exp_prox.instance_id, world.mechanisms.coin_npcs)
            self.assertEqual(b1._gold_rush_money, 10)
            self.assertEqual(b1._gold_rush_exp, 10)
            self.assertEqual(b1._gold_rush_score, 40)
            self.assertEqual(world.ensure_player_stats(3301)["score"], 40)

            # EngineCore 0x100b6ee3 requires 04/66 BEFORE 04/06 for BOTH 16008 and 16009!
            for nid in (coin_prox.instance_id, exp_prox.instance_id):
                fx_idx = poll_frames.index(encode_coin_pickup_effect(3301, nid))
                rm_idx = poll_frames.index(encode_remove_scene_npc(nid))
                self.assertLess(fx_idx, rm_idx)

            # Delta exp/money + total score in 04/67, plus 0e/0a and 0e/3b
            self.assertIn(encode_gold_rush_refresh_s2c(3301, 10, 10, 40), poll_frames)
            self.assertIn(PlayerBattleScoreCommand(3301, 40).encode(), poll_frames)
            self.assertTrue(any(f[:2] == b"\x0e\x3b" for f in poll_frames))
            self.assertIn(encode_gold_rush_refresh_s2c(3301, 10, 10, 40), s2.pending_frames)

            # 2) Explicit C2S 04/2b trigger (EngineCore 0x100a0258) for 16008 and 16009
            coin_trig = _place_npc(b1, 0x65001003, COIN_NPC_ID, (pos[0] + 1.5, pos[1], pos[2]))
            exp_trig = _place_npc(b1, 0x65001004, EXP_NPC_ID, (pos[0] + 2.0, pos[1], pos[2]))
            s2.pending_frames.clear()

            f_coin = s1._handle_gameplay(_pkt_042b(coin_trig.instance_id))
            self.assertLess(
                f_coin.index(encode_coin_pickup_effect(3301, coin_trig.instance_id)),
                f_coin.index(encode_remove_scene_npc(coin_trig.instance_id)),
            )
            self.assertIn(encode_gold_rush_refresh_s2c(3301, 0, 10, 60), f_coin)
            self.assertIn(PlayerBattleScoreCommand(3301, 60).encode(), f_coin)
            self.assertEqual(b1._gold_rush_money, 20)
            self.assertEqual(world.ensure_player_stats(3301)["score"], 60)

            f_exp = s1._handle_gameplay(_pkt_042b(exp_trig.instance_id))
            self.assertLess(
                f_exp.index(encode_coin_pickup_effect(3301, exp_trig.instance_id)),
                f_exp.index(encode_remove_scene_npc(exp_trig.instance_id)),
            )
            self.assertIn(encode_gold_rush_refresh_s2c(3301, 10, 0, 80), f_exp)
            self.assertEqual(b1._gold_rush_exp, 20)
            self.assertEqual(world.ensure_player_stats(3301)["score"], 80)

            # Next poll() must not re-award already collected items
            clock[0] += 100
            self.assertFalse(any(f[:2] in (b"\x04\x66", b"\x04\x67") for f in s1.poll()))
            self.assertEqual((b1._gold_rush_money, b1._gold_rush_exp, b1._gold_rush_score), (20, 20, 80))

    def test_3_unregistered_id_never_grants_stats_while_preserving_collect_coin_555_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (s1,), world, _ = _make_gateway_room(Path(td), [(1, 3301, "Alice", 1)])
            b1 = s1.battle
            self.addCleanup(b1.close)

            # Direct Python call collect_coin(555) keeps legacy 04/66 animation-only return, ZERO stat change
            self.assertEqual(b1.collect_coin(555), [struct.pack("<BBII", 0x04, 0x66, 3301, 555)])
            self.assertEqual((b1._gold_rush_money, b1._gold_rush_exp, b1._gold_rush_score), (0, 0, 0))
            self.assertEqual(world.ensure_player_stats(3301)["score"], 0)

            # Wire C2S 04/2b for unregistered ID 555 returns [] and mutates nothing
            self.assertEqual(s1._handle_gameplay(_pkt_042b(555)), [])
            self.assertEqual((b1._gold_rush_money, b1._gold_rush_exp, b1._gold_rush_score), (0, 0, 0))
            self.assertEqual(world.ensure_player_stats(3301)["score"], 0)

    def test_4_dead_actor_and_out_of_range_cannot_consume_box_or_pickups(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (s1,), world, _ = _make_gateway_room(Path(td), [(1, 3301, "Alice", 1)])
            b1 = s1.battle
            self.addCleanup(b1.close)
            pos = b1.main_position

            far_box = _place_npc(b1, 0x65002001, 16007, (pos[0] + 12.0, pos[1], pos[2]))
            high_box = _place_npc(b1, 0x65002002, 16005, (pos[0], pos[1] + 9.0, pos[2]))
            far_coin = _place_npc(b1, 0x65002003, COIN_NPC_ID, (pos[0] + 12.0, pos[1], pos[2]))
            high_exp = _place_npc(b1, 0x65002004, EXP_NPC_ID, (pos[0], pos[1] + 9.0, pos[2]))

            # Horizontal & vertical out-of-range rejected, items stay intact in registries!
            self.assertEqual(s1._handle_gameplay(_pkt_042b(far_box.instance_id)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(high_box.instance_id)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(far_coin.instance_id)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(high_exp.instance_id)), [])
            # Out-of-range 04/10 on known box unlocks MainPlayer+0x5f4 (04/2e) without consuming box
            self.assertEqual(
                s1._handle_world_pickup(_pkt_0410(far_box.instance_id, OBJECT_KIND_NPC)),
                [encode_pickup_carry_release(far_box.instance_id, OBJECT_KIND_NPC)],
            )
            self.assertIn(far_box.instance_id, world.mechanisms.battle_boxes)
            self.assertIn(high_box.instance_id, world.mechanisms.battle_boxes)
            self.assertIn(far_coin.instance_id, world.mechanisms.coin_npcs)
            self.assertIn(high_exp.instance_id, world.mechanisms.coin_npcs)

            # Dead player standing right on top of box/coin/exp cannot consume via 04/2b, 04/10, or poll()
            near_box = _place_npc(b1, 0x65002005, 16007, pos)
            near_coin = _place_npc(b1, 0x65002006, COIN_NPC_ID, pos)
            near_exp = _place_npc(b1, 0x65002007, EXP_NPC_ID, pos)
            b1.main_hp = 0

            self.assertEqual(s1._handle_gameplay(_pkt_042b(near_box.instance_id)), [])
            self.assertEqual(s1._handle_world_pickup(_pkt_0410(near_box.instance_id, OBJECT_KIND_NPC)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(near_coin.instance_id)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(near_exp.instance_id)), [])
            self.assertFalse(any(f[:2] in (b"\x04\x66", b"\x04\x67", b"\x04\x06") for f in s1.poll()))
            self.assertIn(near_box.instance_id, world.mechanisms.battle_boxes)
            self.assertIn(near_coin.instance_id, world.mechanisms.coin_npcs)
            self.assertIn(near_exp.instance_id, world.mechanisms.coin_npcs)
            self.assertEqual((b1._gold_rush_money, b1._gold_rush_exp, b1._gold_rush_score), (0, 0, 0))

    def test_5_shared_world_consume_once_replay_dedupe_and_cross_room_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Room 1: Alice & Bob share the same SharedBattleWorld and mechanisms
            (s1, s2), world1, _ = _make_gateway_room(
                Path(td) / "r1",
                [(1, 3301, "Alice", 1), (2, 3302, "Bob", 2)],
            )
            # Room 2: Charlie in a completely separate room with the same NPC instance IDs
            (s3,), world2, _ = _make_gateway_room(
                Path(td) / "r2",
                [(3, 3303, "Charlie", 1)],
            )
            b1, b2, b3 = s1.battle, s2.battle, s3.battle
            self.addCleanup(b1.close)
            self.addCleanup(b2.close)
            self.addCleanup(b3.close)

            pos = b1.main_position
            b2.main_position = pos
            b3.main_position = pos

            shared_box = _place_npc(b1, 0x65003001, 16007, pos)
            other_room_box = _place_npc(b3, 0x65003001, 16007, pos)

            # Alice opens shared_box once; replay from Alice and competing open from Bob both fail
            first = s1._handle_gameplay(_pkt_042b(shared_box.instance_id))
            drops = [decode_add_scene_npc(f) for f in first if f[:2] == b"\x04\x05"]
            self.assertEqual(len(drops), 1)
            dropped_coin_id = drops[0].npc_id

            # Duplicate 04/2b from Alice and Bob -> []
            self.assertEqual(s1._handle_gameplay(_pkt_042b(shared_box.instance_id)), [])
            self.assertEqual(s2._handle_gameplay(_pkt_042b(shared_box.instance_id)), [])
            # Duplicate 04/10 from Bob -> local-only 04/2e unlock, NO second explosion/drop
            bob_0410 = s2._handle_world_pickup(_pkt_0410(shared_box.instance_id, OBJECT_KIND_NPC))
            self.assertEqual(bob_0410, [encode_pickup_carry_release(shared_box.instance_id, OBJECT_KIND_NPC)])
            self.assertEqual(len(world1.mechanisms.coin_npcs), 1)

            # Bob collects the dropped coin (value=20 -> score +40) once; Alice receives broadcast then her replay & poll get nothing
            s1.pending_frames.clear()
            bob_pick = s2._handle_gameplay(_pkt_042b(dropped_coin_id))
            self.assertIn(encode_coin_pickup_effect(3302, dropped_coin_id), bob_pick)
            self.assertIn(encode_gold_rush_refresh_s2c(3302, 0, 20, 40), bob_pick)
            self.assertIn(encode_coin_pickup_effect(3302, dropped_coin_id), s1.pending_frames)
            self.assertIn(encode_gold_rush_refresh_s2c(3302, 0, 20, 40), s1.pending_frames)
            s1.pending_frames.clear()
            self.assertEqual(b2._gold_rush_money, 20)
            self.assertEqual(world1.ensure_player_stats(3302)["score"], 40)

            self.assertEqual(s2._handle_gameplay(_pkt_042b(dropped_coin_id)), [])
            self.assertEqual(s1._handle_gameplay(_pkt_042b(dropped_coin_id)), [])
            self.assertEqual(b1.collect_coin(dropped_coin_id), [])
            self.assertFalse(any(f[:2] in (b"\x04\x66", b"\x04\x67") for f in s1.poll()))
            self.assertEqual((b1._gold_rush_money, b1._gold_rush_score), (0, 0))
            self.assertEqual((b2._gold_rush_money, b2._gold_rush_score), (20, 40))

            # Room 2's box with the same instance ID is completely unaffected by Room 1
            self.assertIn(other_room_box.instance_id, world2.mechanisms.battle_boxes)
            c_open = s3._handle_gameplay(_pkt_042b(other_room_box.instance_id))
            self.assertEqual(len([f for f in c_open if f[:2] == b"\x04\x05"]), 1)

    def test_6_no_conflict_with_post_battle_reward_chest_and_no_persistent_wallet_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "acc.sqlite3"
            accounts = AccountStore(db_path)
            accounts.register("acct_alice", "pw123456")
            chars = CharacterStore(db_path)
            ch = chars.create_for_account("acct_alice", 1, "Alice")
            LevelStore(db_path)
            reward_store = BattleRewardStore(db_path)

            clock = [100_000]
            (s1,), world, _ = _make_gateway_room(
                Path(td),
                [(1, ch.char_id, "Alice", 1)],
                reward_store=reward_store,
                clock=clock,
            )
            b1 = s1.battle
            self.addCleanup(b1.close)
            pos = b1.main_position

            wallet_before = reward_store.wallets.get_for_account("acct_alice")
            prog_before = reward_store.progress("acct_alice")

            # Open an in-battle box (16007) and collect its dropped coin + an exp NPC
            mid_box = _place_npc(b1, 0x65004001, 16007, pos)
            leftover_box = _place_npc(b1, 0x65004002, 16007, pos)
            exp_npc = _place_npc(b1, 0x65004003, EXP_NPC_ID, pos)

            opened = s1._handle_gameplay(_pkt_042b(mid_box.instance_id))
            drop = next(decode_add_scene_npc(f) for f in opened if f[:2] == b"\x04\x05")
            s1._handle_gameplay(_pkt_042b(drop.npc_id))
            s1._handle_gameplay(_pkt_042b(exp_npc.instance_id))

            self.assertEqual(b1._gold_rush_money, 20)
            self.assertEqual(b1._gold_rush_exp, 10)
            # In-battle pickups MUST NOT touch persistent account wallet or persistent XP!
            self.assertEqual(reward_store.wallets.get_for_account("acct_alice").cash, wallet_before.cash)
            self.assertEqual(reward_store.progress("acct_alice").exp, prog_before.exp)

            # Finish the match and spawn the post-battle FightReward chest (0x55000001, base 16007)
            b1.activity_count = 1
            clock[0] += 35_000
            b1.finish(1)
            reward_frames = s1._collect_battle_reward()
            self.assertTrue(b1.reward_granted)
            self.assertIsNotNone(b1.reward_chest)
            post_chest_id = b1.reward_chest.instance_id
            self.assertEqual(post_chest_id, 0x55000001)
            self.assertTrue(any(f[:2] == b"\x04\x05" for f in reward_frames))

            # Uncollected in-battle box cannot be opened after match finish
            self.assertEqual(s1._handle_gameplay(_pkt_042b(leftover_box.instance_id)), [])
            # 04/10 cannot hijack the post-battle reward chest
            self.assertEqual(s1._handle_world_pickup(_pkt_0410(post_chest_id, OBJECT_KIND_NPC)), [])

            # Claiming post-battle reward chest via 04/2b works cleanly and emits S2C 07/1e
            cash_after_match = reward_store.wallets.get_for_account("acct_alice").cash
            exp_after_match = reward_store.progress("acct_alice").exp
            claim = s1._handle_gameplay(_pkt_042b(post_chest_id))
            self.assertEqual(sum(f[:2] == b"\x07\x1e" for f in claim), 1)
            self.assertIn(encode_remove_scene_npc(post_chest_id), claim)
            self.assertEqual(reward_store.wallets.get_for_account("acct_alice").cash, cash_after_match + 10)
            self.assertEqual(reward_store.progress("acct_alice").exp, exp_after_match + 25)
            # Replay on post-battle chest returns []
            self.assertEqual(s1._handle_gameplay(_pkt_042b(post_chest_id)), [])

    def test_7_mode7_coin_grab_runtime_isolated_from_mechanisms_collect_coin(self) -> None:
        assets = SpecialModeAssets(PROFILES_FILE)
        profile = assets.map_profile(206)
        self.assertIsNotNone(profile)
        ground = assets.ground_for_map(206)
        layout = BattleWorldLayout(206, (), "WAVE33_TEST", profile["collision_sha256"])
        ch = CharacterRecord(char_id=3307, char_name="GoldRunner", sex=1, level=10)
        clock = [50_000]
        sess = LocalBattleSession(
            ch,
            map_id=206,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            enable_bot=False,
            camp=1,
            special_assets=assets,
        )
        sess.now_ms = lambda: clock[0]
        sess.started_ms = clock[0]
        sess.end_time_sec = clock[0] // 1000 + 300
        self.addCleanup(sess.close)
        sess.loaded = True
        sess.active = True
        sess.loadout_initialized = True
        sess.poll()

        rt = sess.special
        self.assertIsNotNone(rt)
        self.assertGreater(len(rt.coins), 0)
        mode7_coin_id, mode7_coin = next(iter(rt.coins.items()))

        # collect_coin() must NOT hijack or double-score a Mode 7 CoinGrabRuntime coin
        self.assertEqual(sess.collect_coin(mode7_coin_id), [])
        self.assertEqual(sess.collect_coin(mode7_coin_id, require_registered=True), [])
        self.assertIn(mode7_coin_id, rt.coins)
        self.assertEqual(rt.player_coins.get(3307, 0), 0)
        self.assertEqual((sess._gold_rush_money, sess._gold_rush_score), (0, 0))

        # CoinGrabRuntime itself still collects its coin cleanly on poll()
        sess.main_position = mode7_coin.position
        sess.main_motion = None
        pick = sess.poll()
        self.assertNotIn(mode7_coin_id, rt.coins)
        self.assertEqual(rt.player_coins[3307], 1)
        self.assertIn(encode_gold_rush_refresh_s2c(3307, 0, 1, 10), pick)


if __name__ == "__main__":
    unittest.main()
