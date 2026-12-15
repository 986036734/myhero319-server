"""End-to-end tests for Wave 11 battle completeness: VFX, HUD, actions, coop carry, Zombie UI."""
from __future__ import annotations

import logging
import struct
import tempfile
import unittest
from pathlib import Path

from server.myhero_battle_vfx_codec import (
    C2S_TO_S2C_PLAYER_ACTION,
    EFFECT_BLUE_TOWER_DONE,
    EFFECT_BUILDING_PLUS_ONE,
    EFFECT_BUILDING_RECEIVE,
    EFFECT_COOP_CARRY_DOING,
    EFFECT_COOP_CARRY_MISS,
    EFFECT_HIT_OR_DEATH,
    EFFECT_RED_TOWER_DONE,
    EFFECT_TOWER_CAPTURE,
    EFFECT_TUNNEL_LAND,
    EFFECT_TUNNEL_WATER,
    encode_battle_player_leave,
    encode_battle_player_stats,
    encode_cake_cream_count,
    encode_fight_loading_ok_count,
    encode_npc_build_progress,
    encode_npc_highlight,
    encode_npc_stage_action,
    encode_npc_stage_increment,
    encode_player_action_broadcast,
    encode_sysmsg_notice_0757,
    encode_zombie_result_ui,
    encode_zombie_role_banner,
)
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_ground import BattleGround
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, PostAuthSessionMachine
from server.myhero_room_codec import CreateRoomRequest
from server.myhero_room_service import LocalRoomEntryProfile, LocalRoomEntryService
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_zombie_runtime import ZombieRuntime

ROOT = Path(__file__).resolve().parents[1]
COLLISION_FILE = ROOT / "artifacts/runtime/myhero_battle_map1_collision.json"
WORLD_FILE = ROOT / "artifacts/runtime/myhero_battle_world_layout.v1.json"
PROFILES_FILE = ROOT / "artifacts/runtime/myhero_special_modes_v1/profiles.json"


class TestWave11BattleCompleteChains(unittest.TestCase):
    def test_wave11_codec_exact_wire_shapes(self) -> None:
        self.assertEqual(encode_fight_loading_ok_count(3), b"\x0e\x40\x03\x00")
        self.assertEqual(encode_battle_player_leave(77), struct.pack("<BBI", 0x0E, 0x3A, 77))
        stats = encode_battle_player_stats(77, kills=5, deaths=2, assists=1, harvest_or_heal=3, score=520, rank_or_streak=3)
        self.assertEqual(len(stats), 52)
        self.assertEqual(stats[:2], b"\x0e\x3b")
        self.assertEqual(struct.unpack_from("<I", stats, 2)[0], 77)
        self.assertEqual(struct.unpack_from("<I", stats, 6)[0], 5)
        self.assertEqual(struct.unpack_from("<I", stats, 0x16)[0], 520)
        for c2s, s2c in C2S_TO_S2C_PLAYER_ACTION.items():
            pkt = encode_player_action_broadcast(c2s, 99)
            self.assertEqual(pkt, struct.pack("<BBI", 0x0E, s2c, 99))
        self.assertEqual(encode_zombie_role_banner(11, 2), struct.pack("<BBIB", 0x04, 0x55, 11, 2))
        self.assertEqual(encode_zombie_result_ui(2, 1, 3), struct.pack("<BBBHH", 0x04, 0x56, 2, 1, 3))
        self.assertEqual(encode_npc_stage_action(500), struct.pack("<BBI", 0x04, 0x30, 500))
        self.assertEqual(encode_npc_build_progress(500, 75), struct.pack("<BBIH", 0x04, 0x39, 500, 75))
        self.assertEqual(encode_npc_stage_increment(500), struct.pack("<BBI", 0x04, 0x3A, 500))
        self.assertEqual(encode_npc_highlight(500, True), struct.pack("<BBI", 0x04, 0x62, 500))
        self.assertEqual(encode_npc_highlight(500, False), struct.pack("<BBI", 0x04, 0x63, 500))
        self.assertEqual(encode_cake_cream_count(42), struct.pack("<BBI", 0x07, 0x42, 42))
        self.assertEqual(encode_sysmsg_notice_0757(), b"\x07\x57")

    def test_multiplayer_actions_loading_coop_carry_stats_and_cancel(self) -> None:
        ground = BattleGround.load(COLLISION_FILE, map_id=1, actor_height_offset=1.44)
        layout = BattleWorldLayout.load(WORLD_FILE, COLLISION_FILE)
        room_service = LocalRoomEntryService(profile=LocalRoomEntryProfile(match_map_id=501, capacity=10))
        sessions: dict[int, GameHandshakeSession] = {}

        with tempfile.TemporaryDirectory() as td:
            cfg = GatewayConfig(
                account_db=Path(td) / "acc.sqlite3",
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

            def make_sess(conn_id: int, char_id: int, name: str, camp: int) -> GameHandshakeSession:
                ch = CharacterRecord(char_id=char_id, char_name=name, sex=1, level=10)
                machine = PostAuthSessionMachine(character=ch)
                machine.phase = PostAuthPhase.BATTLE
                machine.scene_sync_acked = False
                s = GameHandshakeSession(
                    conn_id=conn_id,
                    peer=("127.0.0.1", 50000 + conn_id),
                    config=cfg,
                    logger=logging.getLogger("test_wave11"),
                    room_service=room_service,
                    sessions_registry=sessions,
                )
                s.postauth_machine = machine
                s.selected_character_id = char_id
                sessions[conn_id] = s
                return s

            s1 = make_sess(1, 101, "Alpha", 1)
            s2 = make_sess(2, 202, "Bravo", 2)
            # Register room ownership for both characters
            room_service.enter(
                1,
                s1.postauth_machine.character,
                CreateRoomRequest(game_mode=0, room_name="W11", text_field_b_raw=b"", tail_raw=b"", raw=b""),
            )
            room = room_service.registry.room_for_character(101)
            room_service.join(2, s2.postauth_machine.character, room.room_id)

            b1 = LocalBattleSession(
                s1.postauth_machine.character, map_id=501, ground=ground, move_speed=9.0,
                world_layout=layout, world_pickups=True, harvest=True, gameplay=True,
                enable_bot=False, camp=1,
            )
            sw = SharedBattleWorld(room.room_id, b1)
            b2 = LocalBattleSession(
                s2.postauth_machine.character, map_id=501, ground=ground, move_speed=9.0,
                world_layout=layout, world_pickups=True, harvest=True, gameplay=True,
                enable_bot=False, camp=2, shared_world=sw,
            )
            s1.battle = b1
            s2.battle = b2
            b1.loaded = b2.loaded = True
            b1.active = b2.active = True

            # 1. SceneSyncAck (04/1a) broadcasts 0e/40 FightLoadingOkCount (1 then 2)
            r1 = s1._handle_battle_control(b"\x04\x1a")
            self.assertEqual(r1, [b"\x0e\x40\x01\x00"])
            self.assertIn(b"\x0e\x40\x01\x00", s2.pending_frames)
            s2.pending_frames.clear()
            r2 = s2._handle_battle_control(b"\x04\x1a")
            self.assertEqual(r2, [b"\x0e\x40\x02\x00"])
            self.assertIn(b"\x0e\x40\x02\x00", s1.pending_frames)
            s1.pending_frames.clear()

            # 2. Player action emotes (C2S 0e/58..62 -> S2C 0e/59..63 broadcast)
            for c2s, s2c in C2S_TO_S2C_PLAYER_ACTION.items():
                out = s1._handle_gameplay(bytes((0x0E, c2s)))
                expected = struct.pack("<BBI", 0x0E, s2c, 101)
                self.assertEqual(out, [expected])
                self.assertIn(expected, s2.pending_frames)
            s2.pending_frames.clear()

            # 3. Coop carry 04/42 -> effect 13, 04/43 -> effect 14
            start_cc = s1._handle_gameplay(struct.pack("<BBI", 0x04, 0x42, 8888))
            self.assertEqual(start_cc, [struct.pack("<BBBIH", 0x04, 0x2A, 1, 101, EFFECT_COOP_CARRY_DOING)])
            self.assertEqual(s2.pending_frames[-1], start_cc[0])
            end_cc = s1._handle_gameplay(b"\x04\x43")
            self.assertEqual(end_cc, [struct.pack("<BBBIH", 0x04, 0x2A, 1, 101, EFFECT_COOP_CARRY_MISS)])

            # 4. Special scene interact 04/25 -> 04/30, 04/81 -> toggle 04/62 & 04/63
            self.assertEqual(s1._handle_gameplay(struct.pack("<BBI", 0x04, 0x25, 777)), [struct.pack("<BBI", 0x04, 0x30, 777)])
            self.assertEqual(s1._handle_gameplay(struct.pack("<BBI", 0x04, 0x81, 777)), [struct.pack("<BBI", 0x04, 0x62, 777)])
            self.assertEqual(s1._handle_gameplay(struct.pack("<BBI", 0x04, 0x81, 777)), [struct.pack("<BBI", 0x04, 0x63, 777)])

            # 5. Coin pickup 04/66 & Secret passage tunnel VFX 22/23
            self.assertEqual(b1.collect_coin(555), [struct.pack("<BBII", 0x04, 0x66, 101, 555)])
            t_in = b1.trigger_secret_passage("tunnel_a", dir_flag=0)
            self.assertIn(struct.pack("<BBBIH", 0x04, 0x2A, 1, 101, EFFECT_TUNNEL_WATER), t_in)
            t_out = b1.trigger_secret_passage("tunnel_a", dir_flag=1)
            self.assertIn(struct.pack("<BBBIH", 0x04, 0x2A, 1, 101, EFFECT_TUNNEL_LAND), t_out)

            # 6. PvP lethal kill emits death VFX (effect 1) + 52B 0e/3b stats update
            kill_frames = b1._hit_frames(101, 202, hp=0, skill_id=3, origin=(0.0, 0.0), now=b1.now_ms(), defender_session=b2)
            self.assertIn(struct.pack("<BBBIH", 0x04, 0x2A, 1, 202, EFFECT_HIT_OR_DEATH), kill_frames)
            stat_frames = [f for f in kill_frames if f[:2] == b"\x0e\x3b"]
            self.assertEqual(len(stat_frames), 2)
            self.assertEqual(len(stat_frames[0]), 52)
            self.assertEqual(struct.unpack_from("<II", stat_frames[0], 2), (101, 1))

            # 7. CancelFightLoading (0e/3f) cleanly exits and notifies peer with 0e/3a
            s1.pending_frames.clear()
            s2._handle_battle_control(b"\x0e\x3f")
            self.assertEqual(s2.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
            self.assertIsNone(s2.battle)
            self.assertIn(struct.pack("<BBI", 0x0E, 0x3A, 202), s1.pending_frames)

    def test_zombie_role_banner_0455_and_result_ui_0456(self) -> None:
        assets = SpecialModeAssets(PROFILES_FILE)
        ground = assets.ground_for_map(401)
        ch = CharacterRecord(char_id=301, char_name="ZHero", sex=1, level=10)
        b = LocalBattleSession(
            ch, map_id=401, ground=ground, move_speed=9.0,
            world_layout=BattleWorldLayout(401, (), "LOCAL_SOLO_ZOMBIE", assets.map_profile(401)["collision_sha256"]),
            world_pickups=True, harvest=True, gameplay=True,
            special_assets=assets, enable_bot=True,
        )
        z = b.special
        self.assertIsInstance(z, ZombieRuntime)
        z.bot_infected = True
        inf_frames = z.infect(b.now_ms() + 15000)
        self.assertTrue(any(f == struct.pack("<BBIB", 0x04, 0x55, 301, 2) for f in inf_frames))
        self.assertTrue(any(f == struct.pack("<BBBHH", 0x04, 0x56, 2, 0, 1) for f in inf_frames))


if __name__ == "__main__":
    unittest.main()
