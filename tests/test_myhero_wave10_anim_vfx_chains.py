"""Wave 10 end-to-end verification: native battle animations, VFX, recoil drift, kill-feed & chest effects."""
from __future__ import annotations

import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_battle_codec import BattleMapLoadedAck, SceneSyncAck, StartBattleRequest
from server.myhero_battle_vfx_codec import (
    encode_box_reward_effect,
    encode_coin_pickup_effect,
    encode_drift_movement_response,
    encode_first_blood,
    encode_kill_streak,
    encode_object_effect,
    encode_player_kill,
    encode_vengeance,
)
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_characters import CharacterStore
from server.myhero_combat_codec import (
    ACTOR_KIND_CHARACTER,
    SkillReleaseRequest,
    SkillReleaseTarget,
)
from server.myhero_environment import MapEnvironment
from server.myhero_equipment_service import build_local_equipment_service
from server.myhero_gateway import GameHandshakeSession, GatewayConfig
from server.myhero_ground import BattleGround
from server.myhero_movement_codec import encode_fixed24_client, encode_yaw_u8_client
from server.myhero_postauth_codec import PostAuthPhase
from server.myhero_room_list_codec import EnterRoomRequest
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wallets import WalletStore
from server.myhero_world_pickup_codec import CarryPickupRequestCommand, OBJECT_KIND_NON_CHARACTER

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "artifacts" / "runtime"
COLLISION_FILE = RUNTIME / "myhero_battle_map1_collision.json"
EMPTY_WORLD_FILE = RUNTIME / "myhero_battle_world_layout.empty.v1.json"
MIWUSENLIN_ENV = RUNTIME / "myhero_map_environment_candidates_v1" / "miwusenlin.json"
SPECIAL_PROFILES = RUNTIME / "myhero_special_modes_v1" / "profiles.json"
EQUIP_CATALOG = RUNTIME / "myhero_equipment_catalog.v1.json"


def _make_create_room_payload(name: str = "Wave10Room") -> bytes:
    return bytes((0x0E, 0x00, 0)) + name.encode("gbk")[:31].ljust(32, b"\x00") + (b"\x00" * 46)


def _seed(db_path: Path, account: str, name: str):
    AccountStore(db_path).register(account, "pass123456")
    prof = CharacterStore(db_path).create_for_account(account, 1, name)
    WalletStore(db_path).apply_for_account(
        account, {"cash": 5000, "bind": 5000, "unbind": 5000}, operation_id=f"seed:{account}", reason="seed"
    )
    return prof


def _make_session(
    conn_id: int,
    account: str,
    prof,
    *,
    config: GatewayConfig,
    room_service: LocalRoomEntryService,
    sessions: dict[int, GameHandshakeSession],
    acc_store: AccountStore,
    char_store: CharacterStore,
    wallet_store: WalletStore,
    equip_service,
    ground: BattleGround,
    layout: BattleWorldLayout,
    env: MapEnvironment,
    special_assets: SpecialModeAssets,
) -> GameHandshakeSession:
    sess = GameHandshakeSession(
        config=config,
        logger=logging.getLogger("test_wave10"),
        peer=("127.0.0.1", 52000 + conn_id),
        conn_id=conn_id,
        account_store=acc_store,
        character_store=char_store,
        room_service=room_service,
        wallet_store=wallet_store,
        equipment_service=equip_service,
        battle_ground=ground,
        battle_world=layout,
        battle_environment=env,
        special_assets=special_assets,
        sessions_registry=sessions,
    )
    sess.authenticated_account = account
    sess.selected_character_id = prof.char_id
    sess.postauth_machine.phase = PostAuthPhase.HALL
    sess.postauth_machine.character = prof
    sess.postauth_machine.scene_sync_acked = True
    sessions[conn_id] = sess
    return sess


class TestWave10BattleAnimationsAndVfx(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave10.sqlite3"
        self.alice_prof = _seed(self.db_path, "alice", "Alice")
        self.bob_prof = _seed(self.db_path, "bob", "Bob")
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.equip_service = build_local_equipment_service(self.db_path, report_path=EQUIP_CATALOG)
        self.ground = BattleGround.load(COLLISION_FILE, map_id=1, actor_height_offset=1.44)
        self.layout = BattleWorldLayout.load(EMPTY_WORLD_FILE, COLLISION_FILE)
        self.env = MapEnvironment.load(MIWUSENLIN_ENV, allow_candidate=True)
        self.special_assets = SpecialModeAssets(SPECIAL_PROFILES)
        self.room_service = LocalRoomEntryService(special_modes=True)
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
            battle_environment_file=MIWUSENLIN_ENV,
            battle_world_file=EMPTY_WORLD_FILE,
            enable_multiplayer_rooms=True,
            disable_battle_bot=True,
        )
        self.alice = _make_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, equip_service=self.equip_service,
            ground=self.ground, layout=self.layout, env=self.env, special_assets=self.special_assets,
        )
        self.bob = _make_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, equip_service=self.equip_service,
            ground=self.ground, layout=self.layout, env=self.env, special_assets=self.special_assets,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self._tmp.cleanup()

    def _enter_battle(self):
        self.alice._handle_postauth(_make_create_room_payload("Wave10Battle"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)
        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.alice._handle_postauth(StartBattleRequest().encode())
        for s in (self.alice, self.bob):
            s.pending_frames.clear()
            s._handle_postauth(BattleMapLoadedAck(1).encode())
            s._handle_postauth(SceneSyncAck().encode())
        self.alice.pending_frames.clear()
        self.bob.pending_frames.clear()

    def test_vfx_codec_exact_wire_shapes(self):
        self.assertEqual(len(encode_object_effect(3, 100, 11)), 9)
        self.assertEqual(encode_object_effect(3, 100, 11)[:2], b"\x04\x2a")
        self.assertEqual(encode_first_blood(7), struct.pack("<BBI", 0x04, 0x4B, 7))
        self.assertEqual(encode_kill_streak(3), struct.pack("<BBH", 0x04, 0x4C, 3))
        self.assertEqual(encode_player_kill(7, 8, 0), struct.pack("<BBIIB", 0x04, 0x4D, 7, 8, 0))
        self.assertEqual(encode_vengeance(), b"\x04\x4e")
        self.assertEqual(encode_coin_pickup_effect(7, 99), struct.pack("<BBII", 0x04, 0x66, 7, 99))
        box = encode_box_reward_effect(star=10, exp=25, level=5)
        self.assertEqual(box[:2], b"\x07\x1e")
        self.assertEqual(struct.unpack_from("<H", box, 2)[0], len(box) - 4)
        base_0404 = b"\x04\x04" + b"\x11" * 31
        drift = encode_drift_movement_response(base_0404)
        self.assertEqual(len(drift), 33)
        self.assertEqual(drift[:2], b"\x04\x6d")
        self.assertEqual(drift[2:], base_0404[2:])

    def test_weapon_pickup_plays_041f_and_never_042e_then_clears_and_drifts_046d(self):
        self._enter_battle()
        clock = [50000]
        self.alice.battle.now_ms = lambda: clock[0]
        # Move Alice onto ground axe (item 10)
        axe_id = next(oid for oid, (iid, _, _) in self.alice.battle.ground_weapons.items() if iid == 10)
        _, axe_pos, _ = self.alice.battle.ground_weapons[axe_id]
        self.alice.battle.main_position = axe_pos
        self.alice.battle.main_motion = None

        out = self.alice._handle_postauth(CarryPickupRequestCommand(axe_id, OBJECT_KIND_NON_CHARACTER).encode())
        prefixes = [f[:2] for f in out]
        self.assertIn(b"\x04\x19", prefixes)
        self.assertIn(b"\x04\x1f", prefixes)       # Native CarryAttach -> pick animation + clean E unlock!
        self.assertNotIn(b"\x04\x2e", prefixes)    # NEVER emit fail VFX 04/2e on success!
        # Wave 29 two-phase pickup: Phase 1 plays 04/19 + 04/1f; Bob sees 04/1f immediately
        bob_prefixes = [f[:2] for f in self.bob.pending_frames]
        self.assertIn(b"\x04\x1f", bob_prefixes)

        # After 1000ms weapon pickup animation -> poll emits 04/20 CarryClear + 07/0c + 04/24 equip commit!
        self.bob.pending_frames.clear()
        clock[0] = 51300
        clear_out = self.alice.poll()
        clear_prefixes = [f[:2] for f in clear_out]
        self.assertIn(b"\x04\x20", clear_prefixes)
        self.assertIn(b"\x07\x0c", clear_prefixes)
        self.assertIn(b"\x04\x24", clear_prefixes)
        bob_phase2 = [f[:2] for f in self.bob.pending_frames]
        self.assertIn(b"\x04\x20", bob_phase2)
        self.assertIn(b"\x07\x0c", bob_phase2)

        # C2S 04/6c (skill recoil / knockback displacement) replies with native 33B S2C 04/6d (EvDrift)!
        self.bob.pending_frames.clear()
        dst_pos = (axe_pos[0] + 1.0, axe_pos[1], axe_pos[2])
        raw_046c = (
            b"\x04\x6c"
            + b"".join(encode_fixed24_client(v) for v in axe_pos)
            + b"".join(encode_fixed24_client(v) for v in dst_pos)
            + bytes((encode_yaw_u8_client(0.0),))
            + struct.pack("<Q", 50500)
        )
        drift_out = self.alice._handle_postauth(raw_046c)
        self.assertEqual(drift_out[0][:2], b"\x04\x6d")
        self.assertEqual(len(drift_out[0]), 33)
        self.assertIn(b"\x04\x6d", [f[:2] for f in self.bob.pending_frames])

    def test_pvp_first_blood_kill_feed_streak_and_revenge(self):
        self._enter_battle()
        # Native gameplay matches start as Villager L1 (skill 2) until picking up a profession weapon.
        apos = self.alice.battle.main_position
        self.bob.battle.main_position = (apos[0] + 1.0, apos[1], apos[2])
        self.bob.battle.main_motion = None
        self.bob.battle.main_hp = 5

        # Kill 1: Alice kills Bob -> 04/4d (PlayerKill) + 04/4b (FirstBlood), NOT 04/4c yet
        k1 = self.alice._handle_postauth(
            SkillReleaseRequest(
                skill_id=2, skill_level=1, origin_x=apos[0], origin_z=apos[2],
                targets=(SkillReleaseTarget(self.bob_prof.char_id, ACTOR_KIND_CHARACTER),),
            ).encode()
        )
        p1 = [f[:2] for f in k1]
        self.assertIn(b"\x04\x4d", p1)
        self.assertIn(b"\x04\x4b", p1)
        self.assertNotIn(b"\x04\x4c", p1)

        # Kill 2: Bob respawns, Alice kills Bob again -> 04/4d + 04/4c (streak=2), NO second 04/4b!
        self.bob.battle.main_hp = 5
        self.bob.battle.main_position = (apos[0] + 1.0, apos[1], apos[2])
        self.alice.battle.profession_combat.ready_at = 0
        k2 = self.alice._handle_postauth(
            SkillReleaseRequest(
                skill_id=2, skill_level=1, origin_x=apos[0], origin_z=apos[2],
                targets=(SkillReleaseTarget(self.bob_prof.char_id, ACTOR_KIND_CHARACTER),),
            ).encode()
        )
        p2 = [f[:2] for f in k2]
        self.assertIn(b"\x04\x4d", p2)
        self.assertNotIn(b"\x04\x4b", p2)
        self.assertIn(b"\x04\x4c", p2)
        streak_frame = next(f for f in k2 if f[:2] == b"\x04\x4c")
        self.assertEqual(struct.unpack_from("<H", streak_frame, 2)[0], 2)

        # Kill 3: Bob kills Alice -> Bob gets 04/4e (Vengeance/Revenge)!
        self.bob.battle.main_hp = 100
        self.alice.battle.main_hp = 5
        self.bob.battle.profession_combat.ready_at = 0
        k3 = self.bob._handle_postauth(
            SkillReleaseRequest(
                skill_id=2, skill_level=1, origin_x=apos[0] + 1.0, origin_z=apos[2],
                targets=(SkillReleaseTarget(self.alice_prof.char_id, ACTOR_KIND_CHARACTER),),
            ).encode()
        )
        p3 = [f[:2] for f in k3]
        self.assertIn(b"\x04\x4d", p3)
        self.assertIn(b"\x04\x4e", p3)  # Revenge!


if __name__ == "__main__":
    unittest.main()
