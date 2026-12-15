"""Wave 8 comprehensive verification:
- Phase A1: Room Management (password, quick join 0e/0e & 0e/0f, kick 0e/26,
  auto/manual host transfer 0e/2f, room invite 0e/25 -> 0e/4e, owner data 0e/64 -> 0e/65,
  unified emotes 0e/58..62).
- Phase A2: Shared Multi-Human Battle World State (shared trees/ores, ground weapons,
  watchtowers, camp-private wood/stone, princesses, disconnect drop + owner failover).
- Phase B: All 7 audited local data-chain bug fixes (expanded bag slots 15..24 across
  shop/equip/signin, 237-item ItemBase allowlist union, bags 4/6 encoding, ISO-8601
  updated_at + wallet_operations ledger in VIP/Bag/Mail, per-call shop capacity isolation,
  VIP badge propagation in SocialService & PreparePlayer).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path

from server.myhero_accounts import AccountStore
from server.myhero_battle_codec import (
    BattleMapLoadedAck,
    MIWUSENLIN_GROUND_Y_AT_TEST_POINTS,
    StartBattleRequest,
)
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_characters import CharacterStore
from server.myhero_combat_codec import (
    ACTOR_KIND_NPC,
    SkillReleaseRequest,
    SkillReleaseTarget,
)
from server.myhero_equipment_service import build_local_equipment_service
from server.myhero_gateway import GatewayConfig, GameHandshakeSession, MyHeroGateway
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_inventory import InventoryItem, InventoryStore
from server.myhero_mail_service import LocalMailbox
from server.myhero_outer_loop_codec import PackageOpenCellRequest
from server.myhero_postauth_codec import (
    CharacterRecord,
    PostAuthPhase,
    SceneSyncAckRequest,
)
from server.myhero_prepare_room_codec import decode_prepare_room, PreparePlayer
from server.myhero_room_codec import CreateRoomRequest
from server.myhero_room_list_codec import EnterRoomErrorResponse, EnterRoomRequest, RoomListResponse
from server.myhero_room_service import (
    LocalRoomEntryService,
    decode_fast_enter_room,
    decode_invite_player_request,
    decode_kick_player_request,
    encode_room_invite_popup,
    encode_room_owner_data,
)
from server.myhero_rooms import RoomRegistry
from server.myhero_shared_battle import SharedBattleWorld, split_broadcast_frames
from server.myhero_shop_codec import CartLine, encode_cart_purchase
from server.myhero_shop_service import build_local_shop_service
from server.myhero_signin_service import build_local_signin_service
from server.myhero_social_service import LocalSocialService
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_vip_bag_service import LocalVipBagService
from server.myhero_wallets import WalletStore
from server.myhero_world_pickup_codec import (
    CarryPickupRequestCommand,
    OBJECT_KIND_NON_CHARACTER,
    OBJECT_KIND_NPC,
)

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "artifacts" / "runtime"
SHOP_CATALOG = RUNTIME / "myhero_shop_catalog.v2.json"
EQUIP_CATALOG = RUNTIME / "myhero_equipment_catalog.v1.json"
SIGNIN_CATALOG = RUNTIME / "myhero_signin_catalog.v1.json"
COLLISION_FILE = RUNTIME / "myhero_battle_map1_collision.json"
EMPTY_WORLD_FILE = RUNTIME / "myhero_battle_world_layout.empty.v1.json"
SPECIAL_PROFILES = RUNTIME / "myhero_special_modes_v1" / "profiles.json"


def _make_create_room_payload(
    name: str = "TestRoom",
    password: str = "",
    game_mode: int = 0,
) -> bytes:
    """Build valid 81-byte C2S 0e/00 CreateRoomRequest with optional password."""
    name_raw = name.encode("gbk")[:31].ljust(32, b"\x00")
    pw_raw = password.encode("gbk")[:31].ljust(32, b"\x00")
    # 0e 00 + byte[2] mode + 32B room_name + 32B password + 14B trailing
    return bytes((0x0E, 0x00, game_mode & 0xFF)) + name_raw + pw_raw + (b"\x00" * 14)


def _create_account_and_char(db_path: Path, account: str, char_name: str, *, unbind: int = 50000, cash: int = 50000, bind: int = 50000):
    acc = AccountStore(db_path)
    acc.register(account, "pass123456")
    chars = CharacterStore(db_path)
    prof = chars.create_for_account(account, 1, char_name)
    wallets = WalletStore(db_path)
    wallets.apply_for_account(
        account,
        {"cash": cash, "bind": bind, "unbind": unbind},
        operation_id=f"seed:{account}",
        reason="test seed",
    )
    return prof


def _make_game_session(
    conn_id: int,
    account: str,
    char_prof,
    *,
    config: GatewayConfig,
    room_service: LocalRoomEntryService,
    sessions_registry: dict,
    account_store: AccountStore,
    character_store: CharacterStore,
    wallet_store: WalletStore,
    shop_service=None,
    equipment_service=None,
    signin_service=None,
    vip_bag_service=None,
    battle_ground=None,
    battle_world=None,
    special_assets=None,
    phase: PostAuthPhase = PostAuthPhase.HALL,
) -> GameHandshakeSession:
    sess = GameHandshakeSession(
        conn_id=conn_id,
        peer=("127.0.0.1", 50000 + conn_id),
        config=config,
        logger=logging.getLogger("test_wave8"),
        account_store=account_store,
        character_store=character_store,
        wallet_store=wallet_store,
        shop_service=shop_service,
        equipment_service=equipment_service,
        signin_service=signin_service,
        vip_bag_service=vip_bag_service,
        room_service=room_service,
        sessions_registry=sessions_registry,
        battle_ground=battle_ground,
        battle_world=battle_world,
        special_assets=special_assets,
    )
    sess.authenticated_account = account
    sess.selected_character_id = char_prof.char_id
    sess.postauth_machine.character = CharacterRecord(
        char_id=char_prof.char_id,
        char_name=char_prof.char_name,
        sex=char_prof.sex,
        level=10,
    )
    sess.postauth_machine.phase = phase
    sess.postauth_machine.scene_sync_acked = True
    return sess


class TestWave8RoomManagement(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave8_rooms.sqlite3"
        self.alice_prof = _create_account_and_char(self.db_path, "alice", "Alice")
        self.bob_prof = _create_account_and_char(self.db_path, "bob", "Bob")
        self.carol_prof = _create_account_and_char(self.db_path, "carol", "Carol")
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.vip_bag = LocalVipBagService(self.db_path)
        self.room_service = LocalRoomEntryService(
            special_modes=True,
            vip_provider=self.vip_bag.get_vip_badge,
        )
        self.sessions: dict[int, GameHandshakeSession] = {}
        self.cfg = GatewayConfig(
            accept_gateway_auth=True,
            experimental_rooms=True,
            experimental_battles=True,
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
            battle_collision_file=COLLISION_FILE,
            battle_world_file=EMPTY_WORLD_FILE,
            enable_multiplayer_rooms=True,
            disable_battle_bot=True,
        )
        self.alice = _make_game_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            vip_bag_service=self.vip_bag,
        )
        self.bob = _make_game_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            vip_bag_service=self.vip_bag,
        )
        self.carol = _make_game_session(
            3, "carol", self.carol_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            vip_bag_service=self.vip_bag,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self.carol.close()
        self._tmp.cleanup()

    def test_room_password_create_list_reject_and_join(self):
        create_pw = _make_create_room_payload("LockedRoom", password="pw123", game_mode=0)
        out = self.alice._handle_postauth(create_pw)
        self.assertTrue(any(f[:2] == b"\x0e\x2a" for f in out))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)
        self.assertIsNotNone(room)
        self.assertTrue(self.room_service.has_password(room.room_id))

        # RoomList 0e/06 reports has_password=True
        rl = RoomListResponse.decode(self.bob._hall_list_payload())
        self.assertEqual(len(rl.entries), 1)
        self.assertTrue(rl.entries[0].has_password)

        # Bob joins without password -> 0e/04 code 3
        err_req = self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.assertEqual(len(err_req), 1)
        self.assertEqual(EnterRoomErrorResponse.decode(err_req[0]).error_code, 3)

        # Bob joins with wrong password -> 0e/04 code 4
        err_wrong = self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"nope").encode())
        self.assertEqual(EnterRoomErrorResponse.decode(err_wrong[0]).error_code, 4)

        # Bob joins with correct password -> enters PREPARE_ROOM, Alice gets 0e/29
        ok = self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"pw123").encode())
        self.assertEqual(self.bob.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
        self.assertTrue(any(f[:2] == b"\x0e\x2a" for f in ok))
        self.assertTrue(any(f[:2] == b"\x0e\x29" for f in self.alice.pending_frames))

    def test_quick_join_0e0e_and_0e0f_skips_locked_rooms(self):
        # Alice creates a password-locked room
        self.alice._handle_postauth(_make_create_room_payload("Locked", password="abc"))
        self.alice.postauth_machine.scene_sync_acked = True

        # Bob quick-joins with 0e/0e -> no unlocked room -> 0e/04 code 6
        res0 = self.bob._handle_postauth(b"\x0e\x0e")
        self.assertEqual(EnterRoomErrorResponse.decode(res0[0]).error_code, 6)

        # Carol creates an unlocked room
        self.carol._handle_postauth(_make_create_room_payload("OpenRoom", password=""))
        self.carol.postauth_machine.scene_sync_acked = True
        carol_room = self.room_service.registry.room_for_character(self.carol_prof.char_id)

        # Bob quick-joins with filtered 0e/0f for wrong map_id=999 -> code 6
        res_miss = self.bob._handle_postauth(struct.pack("<BBBHB", 0x0E, 0x0F, 0, 999, 0))
        self.assertEqual(EnterRoomErrorResponse.decode(res_miss[0]).error_code, 6)

        # Bob quick-joins with 0e/0e -> enters Carol's unlocked room!
        res_ok = self.bob._handle_postauth(b"\x0e\x0e")
        self.assertEqual(self.bob.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)
        self.assertEqual(
            self.room_service.registry.room_for_character(self.bob_prof.char_id).room_id,
            carol_room.room_id,
        )
        self.assertTrue(any(f[:2] == b"\x0e\x2a" for f in res_ok))

    def test_kick_player_host_only_and_returns_guest_to_hall(self):
        self.alice._handle_postauth(_make_create_room_payload("KickRoom"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)

        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.alice.pending_frames.clear()

        # Non-host Bob cannot kick host Alice
        non_host_kick = self.bob._handle_postauth(
            struct.pack("<BBI", 0x0E, 0x26, self.alice_prof.char_id)
        )
        self.assertEqual(non_host_kick, [])
        self.assertEqual(len(self.room_service.registry.get_room(room.room_id).players), 2)

        # Host Alice kicks Bob
        kick_res = self.alice._handle_postauth(
            struct.pack("<BBI", 0x0E, 0x26, self.bob_prof.char_id)
        )
        self.assertEqual(kick_res, [struct.pack("<BBI", 0x0E, 0x2E, self.bob_prof.char_id)])
        self.assertEqual(self.bob.postauth_machine.phase, PostAuthPhase.HALL)
        self.assertIsNone(self.room_service.registry.room_for_character(self.bob_prof.char_id))
        # Bob receives EnterHall (02/07), RoomList (0e/06), SceneSyncFinish (02/0d), and notice (05/01)
        bob_opcodes = [f[:2] for f in self.bob.pending_frames]
        self.assertIn(b"\x02\x07", bob_opcodes)
        self.assertIn(b"\x0e\x06", bob_opcodes)
        self.assertIn(b"\x02\x0d", bob_opcodes)
        self.assertIn(b"\x05\x01", bob_opcodes)

    def test_auto_host_migration_on_host_leave_and_manual_transfer(self):
        self.alice._handle_postauth(_make_create_room_payload("HostMigRoom"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)

        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.carol._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.carol.postauth_machine.scene_sync_acked = True
        self.bob.pending_frames.clear()
        self.carol.pending_frames.clear()

        # Host Alice disconnects -> Bob becomes host automatically!
        self.alice.close()
        updated_room = self.room_service.registry.get_room(room.room_id)
        self.assertEqual(updated_room.host_char_id, self.bob_prof.char_id)
        self.assertTrue(self.room_service.is_host(self.bob.conn_id, self.bob_prof.char_id))
        # Both Bob and Carol received 0e/2e (Alice left) AND 0e/2f (Bob is new host)
        for peer in (self.bob, self.carol):
            self.assertIn(struct.pack("<BBI", 0x0E, 0x2E, self.alice_prof.char_id), peer.pending_frames)
            self.assertIn(struct.pack("<BBI", 0x0E, 0x2F, self.bob_prof.char_id), peer.pending_frames)

        # Manual host transfer from Bob to Carol
        tx_frames = self.room_service.transfer_host(
            self.bob.conn_id, self.bob_prof.char_id, self.carol_prof.char_id
        )
        self.assertEqual(tx_frames, [struct.pack("<BBI", 0x0E, 0x2F, self.carol_prof.char_id)])
        self.assertTrue(self.room_service.is_host(self.carol.conn_id, self.carol_prof.char_id))

    def test_room_invite_0e25_owner_data_0e64_and_unified_emotes(self):
        self.alice._handle_postauth(_make_create_room_payload("InviteRoom"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)

        # Alice invites Bob (in Hall)
        inv_payload = struct.pack("<BBHI", 0x0E, 0x25, 1, self.bob_prof.char_id)
        inv_ack = self.alice._handle_postauth(inv_payload)
        self.assertTrue(any(f[:2] == b"\x05\x01" for f in inv_ack))
        self.assertEqual(len(self.bob.pending_frames), 1)
        popup = self.bob.pending_frames[0]
        self.assertEqual(len(popup), 39)
        self.assertEqual(popup[:2], b"\x0e\x4e")
        _fam, _cmd, _mode, rid, raw_name = struct.unpack("<BBBI32s", popup)
        self.assertEqual(rid, room.room_id)
        self.assertEqual(raw_name.split(b"\x00", 1)[0].decode("utf-8"), "Alice")

        # 0e/64 RequestRoomOwnerData -> 70B 0e/65
        od = self.bob._handle_postauth(struct.pack("<BBI", 0x0E, 0x64, self.alice_prof.char_id))
        self.assertEqual(len(od), 1)
        self.assertEqual(len(od[0]), 70)
        self.assertEqual(od[0][:2], b"\x0e\x65")
        self.assertEqual(int.from_bytes(od[0][2:6], "little"), self.alice_prof.char_id)
        self.assertEqual(od[0][6:].split(b"\x00", 1)[0].decode("utf-8"), "Alice")

        # Unified emote 0e/58 works in HALL AND in PREPARE_ROOM (BUG #7)
        hall_emote = self.bob._handle_postauth(b"\x0e\x58")
        self.assertEqual(hall_emote, [struct.pack("<BBI", 0x0E, 0x59, self.bob_prof.char_id)])
        prep_emote = self.alice._handle_postauth(b"\x0e\x5a")
        self.assertEqual(prep_emote, [struct.pack("<BBI", 0x0E, 0x5B, self.alice_prof.char_id)])


class TestWave8SharedBattleWorld(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave8_battle.sqlite3"
        self.alice_prof = _create_account_and_char(self.db_path, "alice", "Alice")
        self.bob_prof = _create_account_and_char(self.db_path, "bob", "Bob")
        self.carol_prof = _create_account_and_char(self.db_path, "carol", "Carol")
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.ground = BattleGround.load(
            COLLISION_FILE, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
        )
        self.special_assets = SpecialModeAssets(SPECIAL_PROFILES)
        # Deterministic small layout near spawn (-40, y, 0) with:
        # - 1 Tree (base_id=20000) at (-42, y, 1)
        # - 1 Neutral Watchtower (base_id=12002) at (-39, y, 2)
        # - 1 Blue Profession Building (base_id=11000) at (-41, y, -2)
        y0 = self.ground.height_at(-40.0, 0.0, MIWUSENLIN_GROUND_Y_AT_TEST_POINTS + self.ground.offset)
        self.assertIsNotNone(y0)
        self.layout = BattleWorldLayout(
            1,
            (
                WorldNpc(0x40000001, 20000, 0, (-42.0, y0 - self.ground.offset, 1.0), (0, 0.0, 0, 0, 0), "tree", initial_hp=100),
                WorldNpc(0x40000002, 12002, 0, (-39.0, y0 - self.ground.offset, 2.0), (0, 0.0, 0, 0, 0), "watchtower", initial_hp=100),
                WorldNpc(0x40000003, 11000, 1, (-41.0, y0 - self.ground.offset, -2.0), (0, 0.0, 0, 0, 0), "profession_building", initial_hp=100),
            ),
            "TEST_SHARED_WORLD",
            "test",
        )
        self.room_service = LocalRoomEntryService(special_modes=True)
        self.sessions: dict[int, GameHandshakeSession] = {}
        self.cfg = GatewayConfig(
            accept_gateway_auth=True,
            experimental_rooms=True,
            experimental_battles=True,
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
            battle_collision_file=COLLISION_FILE,
            battle_world_file=EMPTY_WORLD_FILE,
            enable_multiplayer_rooms=True,
            disable_battle_bot=True,
        )
        self.alice = _make_game_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            battle_ground=self.ground, battle_world=self.layout, special_assets=self.special_assets,
        )
        self.bob = _make_game_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            battle_ground=self.ground, battle_world=self.layout, special_assets=self.special_assets,
        )
        self.carol = _make_game_session(
            3, "carol", self.carol_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            battle_ground=self.ground, battle_world=self.layout, special_assets=self.special_assets,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self.carol.close()
        self._tmp.cleanup()

    def _start_shared_battle(self, *, check_peer_hp=False):
        self.alice._handle_postauth(_make_create_room_payload("SharedWorld", game_mode=0))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)
        # Bob joins (auto camp 2 = Red), Carol joins (auto camp 1 = Blue teammate of Alice)
        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.carol._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.carol.postauth_machine.scene_sync_acked = True
        # Ensure StartBattleRequest uses our deterministic in-memory test layout instead of re-reading EMPTY_WORLD_FILE
        object.__setattr__(self.cfg, "battle_world_file", None)

        # Host starts battle -> all 3 enter BATTLE_LOADING sharing ONE SharedBattleWorld
        start_frames = self.alice._handle_postauth(StartBattleRequest().encode())
        self.assertTrue(any(f[:2] == b"\x0e\x31" for f in start_frames))
        self.assertIsNotNone(self.alice.battle.shared_world)
        self.assertIs(self.bob.battle.shared_world, self.alice.battle.shared_world)
        self.assertIs(self.carol.battle.shared_world, self.alice.battle.shared_world)
        self.assertIs(self.bob.battle.harvest, self.alice.battle.harvest)
        self.assertIs(self.bob.battle.construction, self.alice.battle.construction)
        self.assertIs(self.bob.battle.ground_weapons, self.alice.battle.ground_weapons)
        self.assertIs(self.bob.battle.special, self.alice.battle.special)

        # Complete BattleMapLoadedAck + SceneSyncAck for all 3
        for s in (self.alice, self.bob, self.carol):
            s.pending_frames.clear()
            if check_peer_hp and s is self.bob:
                self.alice.battle.main_hp = 137
                self.alice.battle.main_max_hp = 185
            loaded = s._handle_postauth(BattleMapLoadedAck(1).encode())
            if check_peer_hp and s is self.bob:
                from server.myhero_postauth_codec import ScenePlayerPosCommand
                peers = [ScenePlayerPosCommand.decode(f) for f in loaded if f[:2] == b"\x04\x01"]
                alice = next(p for p in peers if p.char_id == self.alice_prof.char_id)
                self.assertEqual((alice.u32_at_1f, alice.u32_at_23), (137, 185))
            self.assertTrue(any(f[:2] == b"\x04\x14" for f in loaded))
            s._handle_postauth(SceneSyncAckRequest().encode())
            self.assertEqual(s.postauth_machine.phase, PostAuthPhase.BATTLE)
            self.assertTrue(s.battle.active)
        for s in (self.alice, self.bob, self.carol):
            s.pending_frames.clear()

    def test_gateway_peer_hp_is_live_on_map_load(self):
        self._start_shared_battle(check_peer_hp=True)

    def test_shared_weapons_trees_wood_deposit_watchtower_princess_and_failover(self):
        self._start_shared_battle()
        self.assertEqual(self.alice.battle.camp, 1)
        self.assertEqual(self.bob.battle.camp, 2)
        self.assertEqual(self.carol.battle.camp, 1)

        # 1. Shared Ground Weapon: Alice picks up worker axe (0x5000000a)
        axe_id = 0x50000000 + 10
        self.assertIn(axe_id, self.alice.battle.ground_weapons)
        pickup_axe = CarryPickupRequestCommand(axe_id, OBJECT_KIND_NON_CHARACTER).encode()
        a_pick = self.alice._handle_postauth(pickup_axe)
        self.assertTrue(any(f[:2] == b"\x04\x19" for f in a_pick))
        self.assertNotIn(axe_id, self.bob.battle.ground_weapons)
        # Wave 29 two-phase weapon pickup: Phase 1 sends 04/19 + 04/1f; Phase 2 (after 1000ms anim) commits 04/20 + 07/0c + 04/24!
        clock_after = self.alice.battle.now_ms() + 1100
        self.alice.battle.now_ms = lambda: clock_after
        self.alice.poll()
        # Bob received 04/19 + 04/1f + 04/20 + 07/0c + 04/24, and NEVER 08/03 (local skill bar!)
        bob_ops = [f[:2] for f in self.bob.pending_frames]
        self.assertIn(b"\x04\x19", bob_ops)
        self.assertIn(b"\x07\x0c", bob_ops)
        self.assertIn(b"\x04\x24", bob_ops)
        self.assertNotIn(b"\x08\x03", bob_ops)

        # Bob CANNOT pick up the same already-consumed axe
        b_pick = self.bob._handle_postauth(pickup_axe)
        self.assertEqual([f[:2] for f in b_pick], [b"\x04\x2e"])  # carry gate release only

        # 2. Shared Tree Harvest: Alice chops tree 0x40000001 twice (100 -> 50 -> 0)
        self.bob.pending_frames.clear()
        self.carol.pending_frames.clear()
        pos = self.alice.battle.main_position
        chop_pkt = SkillReleaseRequest(
            skill_id=13,
            skill_level=1,
            origin_x=pos[0],
            origin_z=pos[2],
            targets=(SkillReleaseTarget(target_id=0x40000001, actor_kind=ACTOR_KIND_NPC),),
        ).encode()
        c1 = self.alice._handle_postauth(chop_pkt)
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in c1))
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in self.bob.pending_frames))
        # Advance cooldown and chop again to fell tree
        self.alice.battle.harvest._ready_at_by.clear()
        self.bob.pending_frames.clear()
        c2 = self.alice._handle_postauth(chop_pkt)
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in c2))
        self.assertTrue(any(f[:2] == b"\x04\x18" for f in c2))
        bob_ops2 = [f[:2] for f in self.bob.pending_frames]
        self.assertIn(b"\x04\x06", bob_ops2)
        self.assertIn(b"\x04\x05", bob_ops2)  # stump
        self.assertIn(b"\x04\x18", bob_ops2)  # wood on ground
        self.assertEqual(len(self.bob.battle.harvest.ground), 1)
        wood_id = next(iter(self.bob.battle.harvest.ground))

        # 3. Shared Ground Wood Carry + Deposit (camp-private 0e/0c!)
        self.bob.pending_frames.clear()
        self.carol.pending_frames.clear()
        pick_wood = CarryPickupRequestCommand(wood_id, OBJECT_KIND_NON_CHARACTER).encode()
        self.alice._handle_postauth(pick_wood)
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in self.bob.pending_frames))
        # Bob cannot steal wood already carried by Alice
        self.assertEqual([f[:2] for f in self.bob._handle_postauth(pick_wood)], [b"\x04\x2e"])

        # Alice deposits wood into Blue building 0x40000003
        self.bob.pending_frames.clear()
        self.carol.pending_frames.clear()
        dep = self.alice._handle_postauth(struct.pack("<BBI", 0x04, 0x41, 0x40000003))
        self.assertTrue(any(f[:2] == b"\x0e\x0c" for f in dep))
        self.assertEqual(self.alice.battle.construction.resources_for(1), (1, 0))
        self.assertEqual(self.alice.battle.construction.resources_for(2), (0, 0))
        # Blue teammate Carol receives 0e/0c TeamWoodSync; Red opponent Bob does NOT!
        self.assertIn(b"\x0e\x0c", [f[:2] for f in self.carol.pending_frames])
        self.assertNotIn(b"\x0e\x0c", [f[:2] for f in self.bob.pending_frames])
        # Both peers see 04/20 CarryClear
        self.assertIn(b"\x04\x20", [f[:2] for f in self.bob.pending_frames])

        # 4. Shared Watchtower Timed Capture (Wave 29: 15s hold -> camp flips to 1)
        self.bob.pending_frames.clear()
        wt_t = [self.alice.battle.now_ms() + 1000]
        orig_now = self.alice.battle.now_ms
        self.alice.battle.now_ms = lambda: wt_t[0]
        try:
            cap = self.alice._handle_postauth(struct.pack("<BBI", 0x04, 0x1D, 0x40000002))
            self.assertTrue(any(f[:2] == b"\x04\x32" for f in cap))
            self.assertIn(b"\x04\x32", [f[:2] for f in self.bob.pending_frames])
            for _ in range(15):
                wt_t[0] += 1000
                self.alice._handle_postauth(struct.pack("<BBI", 0x04, 0x1D, 0x40000002))
            self.assertEqual(self.bob.battle.construction.nodes[0x40000002].npc.camp, 1)
        finally:
            self.alice.battle.now_ms = orig_now

        # 5. Shared Princess Carry + No Duplicate Carry + Disconnect Drop & Owner Failover
        blue_princess = self.alice.battle.special.princesses[1]
        p_pos = blue_princess.npc.position
        self.alice.battle.main_position = (p_pos[0], p_pos[1] + self.ground.offset, p_pos[2])
        self.alice.battle.main_motion = None
        self.bob.battle.main_position = self.alice.battle.main_position
        self.bob.battle.main_motion = None
        self.bob.pending_frames.clear()
        p_pick = CarryPickupRequestCommand(blue_princess.npc.instance_id, OBJECT_KIND_NPC).encode()
        ap = self.alice._handle_postauth(p_pick)
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in ap))
        self.assertIn(b"\x04\x1f", [f[:2] for f in self.bob.pending_frames])
        self.assertIn(b"\x0e\x09", [f[:2] for f in self.bob.pending_frames])
        # Bob CANNOT pick up the already-carried princess
        self.assertEqual(self.bob._handle_postauth(p_pick), [])

        # Alice disconnects mid-battle -> princess drops back to world, Bob sees 04/20 + 04/05,
        # and Bob becomes the new SharedBattleWorld owner!
        self.bob.pending_frames.clear()
        shared = self.alice.battle.shared_world
        self.alice.close()
        self.assertIn(b"\x04\x20", [f[:2] for f in self.bob.pending_frames])
        self.assertIn(b"\x04\x05", [f[:2] for f in self.bob.pending_frames])
        self.assertIsNone(shared.special.carrier_of(1))
        self.assertTrue(shared.is_owner(self.bob_prof.char_id))


class TestWave8DataChainAuditFixes(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave8_audit.sqlite3"
        self.alice_prof = _create_account_and_char(self.db_path, "alice", "Alice", unbind=100000, cash=100000, bind=100000)
        self.bob_prof = _create_account_and_char(self.db_path, "bob", "Bob", unbind=100000, cash=100000, bind=100000)
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.shop_service = build_local_shop_service(self.db_path, SHOP_CATALOG)
        self.equip_service = build_local_equipment_service(self.db_path, report_path=EQUIP_CATALOG)
        self.signin_service = build_local_signin_service(self.db_path, SIGNIN_CATALOG)
        self.vip_bag = LocalVipBagService(self.db_path)
        self.mailbox = LocalMailbox(self.db_path)
        self.social_service = LocalSocialService(self.db_path)
        self.room_service = LocalRoomEntryService(
            special_modes=True,
            vip_provider=self.vip_bag.get_vip_badge,
        )
        self.sessions: dict[int, GameHandshakeSession] = {}
        self.cfg = GatewayConfig(
            accept_gateway_auth=True,
            account_db=self.db_path,
            persistent_player_data=True,
            experimental_rooms=True,
            experimental_battles=True,
            experimental_world_pickups=True,
            experimental_harvest=True,
            experimental_gameplay=True,
            battle_collision_file=COLLISION_FILE,
            battle_world_file=EMPTY_WORLD_FILE,
        )
        self.alice = _make_game_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            shop_service=self.shop_service, equipment_service=self.equip_service,
            signin_service=self.signin_service, vip_bag_service=self.vip_bag,
            phase=PostAuthPhase.SQUARE,
        )
        self.bob = _make_game_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions_registry=self.sessions, account_store=self.acc_store,
            character_store=self.char_store, wallet_store=self.wallet_store,
            shop_service=self.shop_service, equipment_service=self.equip_service,
            signin_service=self.signin_service, vip_bag_service=self.vip_bag,
            phase=PostAuthPhase.SQUARE,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self._tmp.cleanup()

    def test_bug1_and_bug5_expanded_bag_no_crash_and_no_cross_account_leak(self):
        # Expand Alice's Main bag to 20 slots (stage 5)
        exp_payload = PackageOpenCellRequest(bag_type=1, target_cell=5).encode()
        exp_frames = self.vip_bag.expand_bag("alice", self.alice_prof.char_id, 10, exp_payload)
        self.assertTrue(any(f == bytes((0x06, 0x23, 1, 20)) for f in exp_frames))

        # Fill Alice's slots 0..14 (15 slots) + Bob's slots 0..14 (15 slots)
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            with db:
                for slot in range(15):
                    db.execute(
                        "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                        "VALUES(?,1,?,2001,1,0,0,'2026-12-03T00:00:00Z')",
                        (self.alice_prof.char_id, slot),
                    )
                    db.execute(
                        "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                        "VALUES(?,1,?,2001,1,0,0,'2026-12-03T00:00:00Z')",
                        (self.bob_prof.char_id, slot),
                    )

        # Pick a valid shop entry from catalog
        first_row = self.shop_service.catalog.table.rows[0]
        first_price = first_row.prices[0]
        buy_pkt = encode_cart_purchase(
            (CartLine(
                first_page_id=first_row.first_page_id,
                second_page_id=first_row.second_page_id,
                pos=first_row.pos,
                count=1,
                duration_seconds=first_price.duration_seconds,
                currency=first_price.currency,
            ),)
        )

        # Alice buys 16th item -> lands in slot 15!
        alice_buy = self.alice._handle_shop_purchase(buy_pkt)
        self.assertTrue(any(f[:2] in (b"\x06\x01", b"\x06\x02") for f in alice_buy))
        self.assertEqual(self.shop_service.capacity, 15)  # NEVER mutated globally!
        alice_items = self.shop_service.inventory.list_for_account("alice")
        self.assertIn(15, {it.slot for it in alice_items if it.bag_id == 1})

        # Bob (15-slot bag) tries to buy 16th item -> MUST be rejected (no leak from Alice!)
        bob_buy = self.bob._handle_shop_purchase(buy_pkt)
        self.assertEqual(bob_buy, [])

        # Alice relogin snapshot with item in slot 15 succeeds with ZERO InventoryCodecError!
        snap = self.shop_service.snapshot(
            "alice", expected_char_id=self.alice_prof.char_id, capacity=self.alice._effective_main_capacity()
        )
        self.assertTrue(any(f[:2] == b"\x06\x02" for f in snap))
        eq_snap = self.equip_service.snapshot("alice")
        self.assertEqual(eq_snap.main_capacity, 20)

        # SignIn service also sees Alice's expanded 20-slot bag when slots 0..15 are full!
        # Simulate Day 7 completed -> week_reward_pending=1 -> claim item 9994 into slot 16
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            with db:
                db.execute(
                    "INSERT INTO character_signin_state(char_id,cycle_day,last_sign_date,week_reward_pending,total_signs,updated_at) "
                    "VALUES(?,7,'2026-12-03',1,7,'2026-12-03T00:00:00Z')",
                    (self.alice_prof.char_id,),
                )
        wk = self.signin_service.claim_week_reward("alice", now=int(time.time()))
        self.assertTrue(wk.applied)
        self.assertEqual(len(wk.granted_items), 1)
        self.assertEqual(wk.granted_items[0].item_id, 9994)
        self.assertEqual(wk.granted_items[0].slot, 16)

        # BUG #2: Relogin snapshot AFTER claiming SignIn item 9994 (not in 140 shop items!) MUST succeed!
        snap_after_signin = self.shop_service.snapshot(
            "alice", expected_char_id=self.alice_prof.char_id, capacity=self.alice._effective_main_capacity()
        )
        self.assertTrue(any(f[:2] == b"\x06\x02" for f in snap_after_signin))

    def test_bug3_equipment_encoder_accepts_vip_and_main2_bags(self):
        items = (
            InventoryItem(1, self.alice_prof.char_id, 1, 0, 2001, 1, False, 0),
            InventoryItem(2, self.alice_prof.char_id, 4, 0, 2001, 1, False, 0),
            InventoryItem(3, self.alice_prof.char_id, 6, 0, 2001, 1, False, 0),
        )
        frames = self.equip_service.encode_inventory_items(items, main_capacity=20)
        self.assertTrue(any(f[:2] == b"\x06\x02" for f in frames))
        # Invalid bag_id=2 still raises!
        with self.assertRaises(Exception):
            self.equip_service.encode_inventory_items(
                (InventoryItem(9, self.alice_prof.char_id, 2, 0, 2001, 1, False, 0),),
            )

    def test_bug4_and_bug6_vip_bag_mail_audit_ledger_and_vip_crown_propagation(self):
        # Buy 30-day VIP
        vip_frames = self.vip_bag.buy_vip(
            "alice", self.alice_prof.char_id, struct.pack("<BBH", 0x07, 0x48, 30)
        )
        self.assertTrue(any(f[:2] == b"\x07\x49" for f in vip_frames))
        # Expand bag stage 1
        self.vip_bag.expand_bag(
            "alice", self.alice_prof.char_id, 10, PackageOpenCellRequest(bag_type=1, target_cell=1).encode()
        )
        # Claim mail attachment with stars
        self.mailbox.add_system_mail(
            "alice", "mail_test_gift_1", "Gift", "Enjoy!", stars=250
        )
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            mid = int(
                db.execute(
                    "SELECT mail_id FROM character_mail WHERE char_id=? ORDER BY mail_id DESC LIMIT 1",
                    (self.alice_prof.char_id,),
                ).fetchone()[0]
            )
        self.mailbox.handle(
            "alice", self.alice_prof.char_id, struct.pack("<BBI", 0x12, 0x04, mid), lambda b: b
        )

        # Verify ISO-8601 updated_at & wallet_operations audit rows
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            updated_at = db.execute(
                "SELECT updated_at FROM character_wallets WHERE char_id=?",
                (self.alice_prof.char_id,),
            ).fetchone()[0]
            self.assertIn("T", updated_at)
            ops = [
                r[0]
                for r in db.execute(
                    "SELECT operation_id FROM wallet_operations WHERE char_id=?",
                    (self.alice_prof.char_id,),
                ).fetchall()
            ]
            self.assertTrue(any(op.startswith("vip:") for op in ops))
            self.assertTrue(any(op.startswith("bag_expand:") for op in ops))
            self.assertIn(f"mail_claim:{mid}", ops)

        # BUG #6: SocialService & PreparePlayer both expose active VIP badge!
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            recs = self.social_service._load_character_records(db, [self.alice_prof.char_id])
        self.assertEqual(len(recs), 1)
        self.assertGreaterEqual(recs[0].vip_level, 1)
        self.assertGreaterEqual(recs[0].vip_type, 1)

        # PreparePlayer (0e/2a) carries field_43=vip_level, field_44=vip_type
        self.alice.postauth_machine.phase = PostAuthPhase.HALL
        out = self.alice._handle_postauth(_make_create_room_payload("VipRoom"))
        hdr_frame = next(f for f in out if f[:2] == b"\x0e\x2a")
        hdr = decode_prepare_room(hdr_frame)
        self.assertEqual(len(hdr.players), 1)
        self.assertGreaterEqual(hdr.players[0].field_43, 1)
        self.assertGreaterEqual(hdr.players[0].field_44, 1)


if __name__ == "__main__":
    unittest.main()
