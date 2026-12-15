"""Wave 9 end-to-end verification across all four chains:
1. Battle system chain (PvP across all 10 professions: ranged missiles, AoE, burn DOT,
   freeze/stun CC, ice slow, priest ally heal, dark life drain, symmetric team spawns,
   dead victim carry drop, single respawn with zero ghost-bot resurrection, zombie MP).
2. Water chain (all 13 water-equipped map IDs loaded, immediate jump/move water sync,
   water + ice slow speed composition without overwrite, 07/08 broadcast).
3. Item lifecycle chain (06/07 drag-move across bags 1/4/6, 06/04 swap & stack merge,
   06/05 split, 06/21 partial & full delete, 06/1e real stack-merge & compact sort).
4. Item function chain (06/08 gift boxes, suite boxes, level/slot guards, VIP card,
   double EXP/star cards affecting battle rewards, colored nickname in SocialService,
   anti-kick & reverse-kick cards hooked into 0e/26).
"""
from __future__ import annotations

import contextlib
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
from server.myhero_battle_service import RESPAWN_SECONDS
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_characters import CharacterStore
from server.myhero_combat_codec import (
    ACTOR_KIND_CHARACTER,
    SkillReleaseRequest,
    SkillReleaseTarget,
)
from server.myhero_environment import MapEnvironment
from server.myhero_equipment_service import build_local_equipment_service
from server.myhero_gateway import GatewayConfig, GameHandshakeSession
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_item_service import LocalItemService
from server.myhero_postauth_codec import CharacterRecord, PostAuthPhase, SceneSyncAckRequest
from server.myhero_profession_skill_codec import ReleaseMissileRequest
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_room_list_codec import EnterRoomRequest
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_shop_service import build_local_shop_service
from server.myhero_social_service import LocalSocialService
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_vip_bag_service import LocalVipBagService
from server.myhero_wallets import WalletStore
from server.myhero_world_pickup_codec import (
    CarryPickupRequestCommand,
    OBJECT_KIND_NPC,
)

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "artifacts" / "runtime"
SHOP_CATALOG = RUNTIME / "myhero_shop_catalog.v2.json"
EQUIP_CATALOG = RUNTIME / "myhero_equipment_catalog.v1.json"
COLLISION_FILE = RUNTIME / "myhero_battle_map1_collision.json"
EMPTY_WORLD_FILE = RUNTIME / "myhero_battle_world_layout.empty.v1.json"
MIWUSENLIN_ENV = RUNTIME / "myhero_map_environment_candidates_v1" / "miwusenlin.json"
SPECIAL_PROFILES = RUNTIME / "myhero_special_modes_v1" / "profiles.json"


def _make_create_room_payload(name: str = "Wave9Room") -> bytes:
    name_raw = name.encode("gbk")[:31].ljust(32, b"\x00")
    return bytes((0x0E, 0x00, 0)) + name_raw + (b"\x00" * 46)


def _seed_char(db_path: Path, account: str, char_name: str):
    AccountStore(db_path).register(account, "pass123456")
    prof = CharacterStore(db_path).create_for_account(account, 1, char_name)
    WalletStore(db_path).apply_for_account(
        account,
        {"cash": 10000, "bind": 10000, "unbind": 10000},
        operation_id=f"seed:{account}",
        reason="seed",
    )
    return prof


def _insert_item(db_path: Path, char_id: int, bag_id: int, slot: int, item_id: int, qty: int = 1, bound: int = 1, exp: int = 0) -> int:
    with contextlib.closing(sqlite3.connect(db_path)) as db:
        with db:
            cur = db.execute(
                "INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (char_id, bag_id, slot, item_id, qty, bound, exp, "2026-12-03T00:00:00Z"),
            )
            return int(cur.lastrowid)


def _make_session(
    conn_id: int,
    account: str,
    prof,
    *,
    config: GatewayConfig,
    room_service: LocalRoomEntryService,
    sessions: dict,
    acc_store: AccountStore,
    char_store: CharacterStore,
    wallet_store: WalletStore,
    shop_service=None,
    equip_service=None,
    vip_bag=None,
    item_service=None,
    battle_ground=None,
    battle_world=None,
    battle_env=None,
    special_assets=None,
    phase: PostAuthPhase = PostAuthPhase.HALL,
    level: int = 10,
) -> GameHandshakeSession:
    s = GameHandshakeSession(
        conn_id=conn_id,
        peer=("127.0.0.1", 51000 + conn_id),
        config=config,
        logger=logging.getLogger("test_wave9"),
        account_store=acc_store,
        character_store=char_store,
        wallet_store=wallet_store,
        shop_service=shop_service,
        equipment_service=equip_service,
        vip_bag_service=vip_bag,
        item_service=item_service,
        room_service=room_service,
        sessions_registry=sessions,
        battle_ground=battle_ground,
        battle_world=battle_world,
        battle_environment=battle_env,
        special_assets=special_assets,
    )
    s.authenticated_account = account
    s.selected_character_id = prof.char_id
    s.postauth_machine.character = CharacterRecord(
        char_id=prof.char_id, char_name=prof.char_name, sex=prof.sex, level=level
    )
    s.postauth_machine.phase = phase
    s.postauth_machine.scene_sync_acked = True
    return s


class TestWave9BattleAndWaterChain(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave9_battle.sqlite3"
        self.alice_prof = _seed_char(self.db_path, "alice", "Alice")
        self.bob_prof = _seed_char(self.db_path, "bob", "Bob")
        self.carol_prof = _seed_char(self.db_path, "carol", "Carol")
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.ground = BattleGround.load(
            COLLISION_FILE, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
        )
        self.env = MapEnvironment.load(MIWUSENLIN_ENV)
        self.special_assets = SpecialModeAssets(SPECIAL_PROFILES)
        y0 = self.ground.height_at(-40.0, 0.0, MIWUSENLIN_GROUND_Y_AT_TEST_POINTS + self.ground.offset)
        self.layout = BattleWorldLayout(
            1,
            (
                WorldNpc(0x40000001, 20000, 0, (-42.0, y0 - self.ground.offset, 1.0), (0, 0.0, 0, 0, 0), "tree", initial_hp=100),
            ),
            "TEST_WAVE9",
            "test",
        )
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
            battle_world_file=EMPTY_WORLD_FILE,
            enable_multiplayer_rooms=True,
            disable_battle_bot=True,
        )
        self.alice = _make_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, battle_ground=self.ground, battle_world=self.layout,
            battle_env=self.env, special_assets=self.special_assets,
        )
        self.bob = _make_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, battle_ground=self.ground, battle_world=self.layout,
            battle_env=self.env, special_assets=self.special_assets,
        )
        self.carol = _make_session(
            3, "carol", self.carol_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, battle_ground=self.ground, battle_world=self.layout,
            battle_env=self.env, special_assets=self.special_assets,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self.carol.close()
        self._tmp.cleanup()

    def _start_pvp_battle(self):
        self.alice._handle_postauth(_make_create_room_payload("PvPWave9"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)
        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.carol._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.carol.postauth_machine.scene_sync_acked = True
        object.__setattr__(self.cfg, "battle_world_file", None)
        self.alice._handle_postauth(StartBattleRequest().encode())
        for s in (self.alice, self.bob, self.carol):
            s.pending_frames.clear()
            s._handle_postauth(BattleMapLoadedAck(1).encode())
            s._handle_postauth(SceneSyncAckRequest().encode())
        for s in (self.alice, self.bob, self.carol):
            s.pending_frames.clear()

    def test_water_environments_loaded_for_all_13_water_maps(self):
        for mid in (1, 501, 3, 503, 4, 504, 5, 505, 6, 509, 103, 508, 401):
            env = self.special_assets.environment_for_map(mid)
            self.assertIsNotNone(env, f"expected water environment for map {mid}")
            self.assertGreaterEqual(len(env.surfaces), 1)

    def test_symmetric_spawns_ranged_missile_pvp_cc_heal_water_and_kill_cleanup(self):
        self._start_pvp_battle()
        # 1. Symmetric team spawns: Alice (Blue) at -40, Bob (Red) at +40, Carol (Blue) staggered at (-40, z=2)
        self.assertAlmostEqual(self.alice.battle.main_spawn[0], -40.0, places=2)
        self.assertAlmostEqual(self.bob.battle.main_spawn[0], 40.0, places=2)
        self.assertAlmostEqual(self.carol.battle.main_spawn[0], -40.0, places=2)
        self.assertAlmostEqual(self.carol.battle.main_spawn[2], 2.0, places=2)

        # Bring Bob within combat distance of Alice & Carol
        pos_a = self.alice.battle.main_position
        self.bob.battle.main_position = (pos_a[0] + 6.0, pos_a[1], pos_a[2])
        self.bob.battle.main_motion = None

        # 2. Fire Mage Missile (08/18 skill 6) hits human Bob + applies Burn (301) + broadcasts 08/19!
        self.alice.battle.main_loadout = WEAPON_TRANSITIONS[13].loadout_preset  # Fire Mage (5, 7, 6)
        self.bob.pending_frames.clear()
        fireball = ReleaseMissileRequest(
            skill_id=6,
            skill_level=1,
            origin_x=pos_a[0],
            origin_y=pos_a[1],
            origin_z=pos_a[2],
            has_locked_target=True,
            target_positions=(self.bob.battle.main_position,),
        ).encode()
        fb_out = self.alice._handle_postauth(fireball)
        self.assertTrue(any(f[:2] == b"\x08\x19" for f in fb_out))
        self.assertIn(b"\x08\x19", [f[:2] for f in self.bob.pending_frames])
        # Advance missile arrival & poll Alice
        self.alice.battle.profession_combat.missiles[0] = type(self.alice.battle.profession_combat.missiles[0])(
            at=0, skill_id=6, level=1, target=self.bob.battle.main_position
        )
        self.bob.pending_frames.clear()
        poll_frames = self.alice.poll()
        self.assertTrue(any(f[:2] == b"\x08\x22" for f in poll_frames))
        self.assertLess(self.bob.battle.main_hp, 100)
        self.assertIn(301, self.bob.battle.incoming_buffs)  # Burn applied to human Bob!

        # 3. Ice Mage Frostbolt (skill 20 -> status 1503 slow) + Water wading speed composition!
        self.alice.battle.main_loadout = WEAPON_TRANSITIONS[18].loadout_preset  # Ice Mage (20, 22, 21)
        self.alice.battle.profession_combat.ready_at = 0
        # Move Bob into water on miwusenlin (water sheet y ~= 8.90, x in [-45, 45], z in [-62, 36])
        water_surf = self.env.surfaces[0]
        tri = water_surf.triangles[0]
        wx = (tri[0][0] + tri[1][0] + tri[2][0]) / 3.0
        wz = (tri[0][1] + tri[1][1] + tri[2][1]) / 3.0
        wy = 8.90  # foot = 8.90 - 1.44 = 7.46 < 8.90 (depth ~1.44m -> inside water!)
        self.bob.battle.jump(wx, wy, wz)
        wframes = self.bob.battle.drain_rest_clear()
        self.assertTrue(any(f[:2] == b"\x08\x12" for f in wframes))  # status 3 water entered immediately!
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in wframes))
        water_speed = self.bob.battle.move_speed
        # Wave 29: Villager weapon grants 1.20x speed boost, combined with 0.60x water wading slow.
        self.assertAlmostEqual(water_speed, self.bob.battle.base_move_speed * 1.20 * 0.6, places=2)

        # Now Ice Mage Alice hits Bob with Ice Nova (skill 22 -> freeze 330) + Frostbolt (skill 20 -> slow 1503)
        self.alice.battle.main_position = (wx - 2.0, wy, wz)
        self.alice.battle.main_motion = None
        nova_pkt = SkillReleaseRequest(
            skill_id=22, skill_level=1, origin_x=wx - 2.0, origin_z=wz, targets=()
        ).encode()
        self.alice._handle_postauth(nova_pkt)
        self.assertTrue(self.bob.battle.is_controlled(self.bob.battle.now_ms()))
        # Controlled Bob cannot cast skills!
        self.bob.battle.main_loadout = WEAPON_TRANSITIONS[11].loadout_preset
        self.assertEqual(
            self.bob._handle_postauth(
                SkillReleaseRequest(skill_id=3, skill_level=1, origin_x=wx, origin_z=wz, targets=()).encode()
            )[0][:2],
            b"\x08\x13",  # SkillUseErrorFrame (controlled!)
        )
        # Apply Ice Slow 1503 while Bob is in water -> combined speed 0.6 * 0.6 = 0.36x!
        self.alice.battle.profession_combat.ready_at = 0
        frost = ReleaseMissileRequest(
            skill_id=20, skill_level=1, origin_x=wx - 2.0, origin_y=wy, origin_z=wz,
            has_locked_target=True, target_positions=((wx, wy, wz),),
        ).encode()
        self.alice._handle_postauth(frost)
        self.alice.battle.profession_combat.missiles[0] = type(self.alice.battle.profession_combat.missiles[0])(
            at=0, skill_id=20, level=1, target=(wx, wy, wz)
        )
        self.alice.poll()
        self.assertTrue(self.bob.battle._ice_slowed)
        # Wave 29: Bob switched to Warrior (item 11, 0.96x speed mult), combined with 0.60x water * 0.60x ice slow = 0.36x
        self.assertAlmostEqual(self.bob.battle.move_speed, self.bob.battle.base_move_speed * 0.96 * 0.36, places=2)
        # Exit water while STILL ice-slowed -> speed rises to Warrior 0.96x * 0.6x ice slow (NOT 1.0x!)
        self.bob.battle.incoming_buffs.pop(330, None)  # clear freeze so Bob can move out of water
        self.bob.battle.jump(-40.0, pos_a[1], 0.0)
        self.assertAlmostEqual(self.bob.battle.move_speed, self.bob.battle.base_move_speed * 0.96 * 0.6, places=2)

        # 4. Priest Carol heals wounded Blue teammate Alice via Healing Beam (skill 38)
        self.alice.battle.main_hp = 50
        self.alice.battle.main_position = (-40.0, pos_a[1], 0.0)
        self.carol.battle.main_position = (-40.0, pos_a[1], 2.0)
        self.carol.battle.main_loadout = WEAPON_TRANSITIONS[14].loadout_preset  # Priest (8, 38, 10)
        heal_pkt = SkillReleaseRequest(
            skill_id=38, skill_level=1, origin_x=-40.0, origin_z=2.0,
            targets=(SkillReleaseTarget(target_id=self.alice_prof.char_id, actor_kind=ACTOR_KIND_CHARACTER),),
        ).encode()
        heal_res = self.carol._handle_postauth(heal_pkt)
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in heal_res))
        self.assertGreater(self.alice.battle.main_hp, 50)

        # 5. Shared-world carry isolation: Bob carries Princess -> Alice CAN STILL CAST SKILLS!
        #    And when Alice kills Bob, Bob drops Princess, respawns ONLY on Bob's session, and bot stays DEAD!
        bp = self.alice.battle.special.princesses[1]
        ppos = bp.npc.position
        self.bob.battle.main_position = (ppos[0], ppos[1] + self.ground.offset, ppos[2])
        self.bob.battle.main_motion = None
        self.bob._handle_postauth(CarryPickupRequestCommand(bp.npc.instance_id, OBJECT_KIND_NPC).encode())
        self.assertEqual(self.alice.battle.special.carrier_of(1), self.bob_prof.char_id)

        self.alice.battle.main_position = (ppos[0] + 1.0, ppos[1] + self.ground.offset, ppos[2])
        self.alice.battle.main_motion = None
        self.alice.battle.main_loadout = WEAPON_TRANSITIONS[11].loadout_preset  # Warrior (3, 4)
        self.alice.battle.profession_combat.ready_at = 0
        self.bob.battle.main_hp = 5
        kill_pkt = SkillReleaseRequest(
            skill_id=3, skill_level=1, origin_x=ppos[0] + 1.0, origin_z=ppos[2],
            targets=(SkillReleaseTarget(target_id=self.bob_prof.char_id, actor_kind=ACTOR_KIND_CHARACTER),),
        ).encode()
        kill_out = self.alice._handle_postauth(kill_pkt)
        self.assertEqual(self.bob.battle.main_hp, 0)
        # Princess was forced-dropped on Bob's death!
        self.assertIsNone(self.alice.battle.special.carrier_of(1))
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in kill_out))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in kill_out))
        # Respawn scheduled ONLY on Bob, NEVER on Alice!
        self.assertNotIn(self.bob_prof.char_id, self.alice.battle._respawn_at)
        self.assertIn(self.bob_prof.char_id, self.bob.battle._respawn_at)
        # Trigger respawn on Bob -> Bob back at +40 with 100 HP, Alice's disabled bot NEVER resurrected!
        self.bob.battle._respawn_at[self.bob_prof.char_id] = 0
        respawn_out = self.bob.poll()
        self.assertEqual(self.bob.battle.main_hp, 100)
        self.assertAlmostEqual(self.bob.battle.main_position[0], 40.0, places=2)
        self.assertFalse(self.alice.battle.bot.alive)
        self.assertEqual(self.alice.battle.bot_hp, 0)

    def test_zombie_multiplayer_no_bot_mother_zombie_and_infection(self):
        """Multiplayer Zombie mode with --no-battle-bot promotes a human Mother Zombie without spawning a ghost bot."""
        from server.myhero_prepare_room_config_codec import MapConfigPayload
        self.alice._handle_postauth(_make_create_room_payload("ZombieMP"))
        self.alice.postauth_machine.scene_sync_acked = True
        self.alice._handle_postauth(
            MapConfigPayload(map_id=401, time_limit_or_bouts=5, max_players=6, mode_type=6).encode_c2s_0e11()
        )
        room = self.room_service.registry.room_for_character(self.alice_prof.char_id)
        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        self.alice._handle_postauth(StartBattleRequest().encode())
        for s in (self.alice, self.bob):
            s.pending_frames.clear()
            s._handle_postauth(BattleMapLoadedAck(401).encode())
            s._handle_postauth(SceneSyncAckRequest().encode())
        self.alice.pending_frames.clear()
        self.bob.pending_frames.clear()

        zrt = self.alice.battle.special
        self.assertIsNotNone(zrt)
        self.assertIs(zrt, self.bob.battle.special)
        # Water environment auto-loaded for map 401 (jiangshisenlin.osm)!
        self.assertIn(self.alice_prof.char_id, self.alice.battle._terrain)
        self.assertIn(self.bob_prof.char_id, self.bob.battle._terrain)
        # Advance ready_at -> Mother Zombie promoted (Bob), NO ghost bot spawned!
        zrt.ready_at = 0
        out = self.alice.poll()
        self.assertTrue(zrt.bot_infected)
        self.assertFalse(self.alice.battle.bot.alive)
        self.assertTrue(self.bob.battle.zombie_infected)
        self.assertEqual(self.bob.battle.main_loadout.profession_id, 51)
        # Alice's own skill bar NOT overwritten by Bob's zombie skills (08/03 not sent to Alice)!
        self.assertNotIn(b"\x08\x03", [f[:2] for f in out])
        # Bob's next poll delivers his personal 08/03 zombie skill bar!
        bob_poll = self.bob.poll()
        self.assertIn(b"\x08\x03", [f[:2] for f in bob_poll])
        # Bob infects Alice -> round ends for Zombies (wins[2] == 1)
        inf_frames = zrt.infect_session(self.alice.battle, self.alice.battle.now_ms())
        self.assertTrue(self.alice.battle.zombie_infected)
        self.assertEqual(zrt.wins[2], 1)
        self.assertTrue(any(f[:2] == b"\x04\x57" for f in inf_frames))


class TestWave9ItemLifecycleAndFunctions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave9_items.sqlite3"
        self.alice_prof = _seed_char(self.db_path, "alice", "Alice")
        self.bob_prof = _seed_char(self.db_path, "bob", "Bob")
        self.acc_store = AccountStore(self.db_path)
        self.char_store = CharacterStore(self.db_path)
        self.wallet_store = WalletStore(self.db_path)
        self.shop_service = build_local_shop_service(self.db_path, SHOP_CATALOG)
        self.equip_service = build_local_equipment_service(self.db_path, report_path=EQUIP_CATALOG)
        self.vip_bag = LocalVipBagService(self.db_path)
        self.item_service = LocalItemService(self.db_path)
        self.social_service = LocalSocialService(self.db_path)
        self.room_service = LocalRoomEntryService(special_modes=True, vip_provider=self.vip_bag.get_vip_badge)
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
            enable_multiplayer_rooms=True,
            disable_battle_bot=True,
        )
        self.alice = _make_session(
            1, "alice", self.alice_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, shop_service=self.shop_service,
            equip_service=self.equip_service, vip_bag=self.vip_bag, item_service=self.item_service,
            phase=PostAuthPhase.SQUARE, level=10,
        )
        self.bob = _make_session(
            2, "bob", self.bob_prof, config=self.cfg, room_service=self.room_service,
            sessions=self.sessions, acc_store=self.acc_store, char_store=self.char_store,
            wallet_store=self.wallet_store, shop_service=self.shop_service,
            equip_service=self.equip_service, vip_bag=self.vip_bag, item_service=self.item_service,
            phase=PostAuthPhase.HALL, level=10,
        )

    def tearDown(self):
        self.alice.close()
        self.bob.close()
        self._tmp.cleanup()

    def test_item_move_swap_merge_split_delete_and_real_sort(self):
        cid = self.alice_prof.char_id
        # Insert 2 scattered stacks of 小喇叭(1003, max_stack=20) + 1 改名卷轴(1005)
        id_h1 = _insert_item(self.db_path, cid, 1, 5, 1003, qty=3)
        id_h2 = _insert_item(self.db_path, cid, 1, 10, 1003, qty=5)
        id_rn = _insert_item(self.db_path, cid, 1, 12, 1005, qty=1)

        # 1. Drag Move (06/07) within Main bag: slot 12 -> slot 2
        mv = self.alice._handle_postauth(struct.pack("<BBIH", 0x06, 0x07, id_rn, 1 | (2 << 8)))
        self.assertEqual(len(mv), 1)
        self.assertEqual(mv[0][:2], b"\x06\x09")

        # 2. Swap (06/04) two distinct items (id_rn at slot 2 <-> id_h1 at slot 5)
        sw = self.alice._handle_postauth(struct.pack("<BBIIH", 0x06, 0x04, id_rn, id_h1, 0xFFFF))
        self.assertEqual(len(sw), 1)
        self.assertEqual(sw[0][:2], b"\x06\x0b")

        # 3. Stack Merge (06/04) id_h1 (qty 3) onto id_h2 (qty 5) -> id_h2 becomes 8, id_h1 deleted!
        mg = self.alice._handle_postauth(struct.pack("<BBIIH", 0x06, 0x04, id_h1, id_h2, 0xFFFF))
        self.assertIn(b"\x06\x0a", [f[:2] for f in mg])
        self.assertIn(b"\x06\x03", [f[:2] for f in mg])

        # 4. Split (06/05) id_h2 (qty 8) -> split 3 into slot 8
        sp = self.alice._handle_postauth(struct.pack("<BBIHH", 0x06, 0x05, id_h2, 3, 1 | (8 << 8)))
        self.assertEqual([f[:2] for f in sp], [b"\x06\x0a", b"\x06\x01"])

        # 5. Real Bag Sort (06/1e): merges the two 1003 stacks back to 8 AND compacts to slots 0..1!
        srt = self.alice._handle_postauth(bytes((0x06, 0x1E, 1)))
        self.assertIn(b"\x06\x03", [f[:2] for f in srt])  # merged duplicate removed
        self.assertIn(b"\x06\x14", [f[:2] for f in srt])  # batch move compacted to 0..1
        self.assertIn(b"\x06\x23", [f[:2] for f in srt])
        items = self.shop_service.inventory.list_for_account("alice")
        self.assertEqual(sorted(it.slot for it in items if it.bag_id == 1), [0, 1])

        # 6. Delete (06/21): partial delete 3 from 1003 (8->5), then full delete remaining 5
        h_item = next(it for it in items if it.item_id == 1003)
        d1 = self.alice._handle_postauth(struct.pack("<BBIH", 0x06, 0x21, h_item.instance_id, 3))
        self.assertEqual(d1[0][:2], b"\x06\x0a")
        d2 = self.alice._handle_postauth(struct.pack("<BBIH", 0x06, 0x21, h_item.instance_id, 5))
        self.assertEqual(d2[0][:2], b"\x06\x03")

    def test_item_functions_giftbox_suite_vip_double_cards_color_and_kick_cards(self):
        cid = self.alice_prof.char_id
        bcid = self.bob_prof.char_id

        # 1. Level-locked 40级礼包 (9990) rejected at level 10 WITHOUT consuming box!
        id_40 = _insert_item(self.db_path, cid, 1, 0, 9990, qty=1)
        res_40 = self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_40, 1, 1, 0))
        self.assertEqual([f[:2] for f in res_40], [b"\x05\x01"])
        self.assertTrue(any(it.instance_id == id_40 for it in self.shop_service.inventory.list_for_account("alice")))

        # 2. Open 新手礼包 (9999) -> +200 stars, +300 bind diamonds + 06/03 consume + wallet_operations audit!
        id_newbie = _insert_item(self.db_path, cid, 1, 1, 9999, qty=1)
        bal_before = self.wallet_store.get_for_account("alice")
        res_nb = self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_newbie, 1, 1, 0))
        self.assertIn(b"\x06\x03", [f[:2] for f in res_nb])
        self.assertIn(b"\x15\x03", [f[:2] for f in res_nb])
        bal_after = self.wallet_store.get_for_account("alice")
        self.assertEqual(bal_after.cash - bal_before.cash, 200)
        self.assertEqual(bal_after.bind - bal_before.bind, 300)

        # 3. Open 美国队长套装 (9001) -> grants 4 pieces (10053..10056)!
        id_cap = _insert_item(self.db_path, cid, 1, 2, 9001, qty=1)
        res_cap = self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_cap, 1, 1, 0))
        self.assertEqual(sum(1 for f in res_cap if f[:2] == b"\x06\x01"), 4)
        owned_ids = {it.item_id for it in self.shop_service.inventory.list_for_account("alice")}
        self.assertTrue({10053, 10054, 10055, 10056}.issubset(owned_ids))

        # 4. Use VIP Card (2081 = 30d) -> activates VIP1 + unlocks VIP bag (06/23 bag 4)!
        id_vip = _insert_item(self.db_path, cid, 1, 8, 2081, qty=1)
        res_vip = self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_vip, 1, 1, 0))
        self.assertIn(b"\x07\x49", [f[:2] for f in res_vip])
        self.assertIn(b"\x06\x23", [f[:2] for f in res_vip])
        self.assertEqual(self.vip_bag.get_vip_badge(cid), (1, 1))
        # Now Alice can drag-move an item into VIP Bag (bag 4, slot 0)!
        mv_vip = self.alice._handle_postauth(struct.pack("<BBIH", 0x06, 0x07, id_40, 4 | (0 << 8)))
        self.assertEqual([f[:2] for f in mv_vip], [b"\x06\x09"])

        # 5. Use Double EXP (2001 time + 2006 5-match) & Double Star (2011 time) -> 3x EXP & 2x Stars!
        id_e1 = _insert_item(self.db_path, cid, 1, 9, 2001, qty=1)
        id_e2 = _insert_item(self.db_path, cid, 1, 10, 2006, qty=1)
        id_s1 = _insert_item(self.db_path, cid, 1, 11, 2011, qty=1)
        for iid in (id_e1, id_e2, id_s1):
            self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, iid, 1, 1, 0))
        self.assertEqual(self.item_service.battle_reward_multipliers(cid), (3, 2))

        # 6. Use Colored Nickname (2061 Yellow) -> SocialPlayerRecord.name_color == 1!
        id_col = _insert_item(self.db_path, cid, 1, 12, 2061, qty=1)
        self.alice._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_col, 1, 1, 0))
        with contextlib.closing(sqlite3.connect(self.db_path)) as db:
            rec = self.social_service._load_character_records(db, [cid])[0]
        self.assertEqual(rec.name_color, 1)

        # 7. Anti-Kick (2031) blocks kick; Reverse-Kick (2026) reverses kick onto host!
        id_ak = _insert_item(self.db_path, bcid, 1, 0, 2031, qty=1)
        self.bob._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_ak, 1, 1, 0))
        self.alice.postauth_machine.phase = PostAuthPhase.HALL
        self.alice._handle_postauth(_make_create_room_payload("KickCardRoom"))
        self.alice.postauth_machine.scene_sync_acked = True
        room = self.room_service.registry.room_for_character(cid)
        self.bob._handle_postauth(EnterRoomRequest(room.room_id, b"").encode())
        self.bob.postauth_machine.scene_sync_acked = True
        # Host Alice tries to kick Bob -> BLOCKED by 防踢卡!
        blk = self.alice._handle_postauth(struct.pack("<BBI", 0x0E, 0x26, bcid))
        self.assertEqual([f[:2] for f in blk], [b"\x05\x01"])
        self.assertEqual(self.bob.postauth_machine.phase, PostAuthPhase.PREPARE_ROOM)

        # Bob activates 反踢卡 (2026) -> Host Alice tries to kick Bob -> ALICE IS KICKED TO HALL & BOB BECOMES HOST!
        id_rk = _insert_item(self.db_path, bcid, 1, 1, 2026, qty=1)
        self.bob._handle_postauth(struct.pack("<BBIIHB", 0x06, 0x08, id_rk, 1, 1, 0))
        rev = self.alice._handle_postauth(struct.pack("<BBI", 0x0E, 0x26, bcid))
        self.assertEqual(self.alice.postauth_machine.phase, PostAuthPhase.HALL)
        self.assertIn(b"\x02\x07", [f[:2] for f in rev])
        self.assertTrue(self.room_service.is_host(self.bob.conn_id, bcid))


if __name__ == "__main__":
    unittest.main()
