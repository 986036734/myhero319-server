"""Wave 21 tests: Warrior L1 left-hand shield (ID=20, pos=130) & server missing-attribute wiring fixes."""
from __future__ import annotations

import contextlib
import dataclasses
import math
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from server.myhero_accounts import AccountStore
from server.myhero_battle_rewards import BattleRewardStore
from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout, WorldNpc
from server.myhero_cake_runtime import CakeRuntime, CakeStore
from server.myhero_characters import CharacterStore
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_levels import LevelStore
from server.myhero_loadout_codec import ActorEquipSyncCommand, WARRIOR_L1_PRESET
from server.myhero_map_mechanisms import resolve_spring_trajectory
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_princess_runtime import PrincessRuntime
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_room_service import LocalRoomEntryService
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wallets import WalletStore
from server.myhero_wave13_service import LocalWave13Service, equip_overdue_fee_for_duration
from server.myhero_world_pickup_codec import CarryPickupRequestCommand
from server.myhero_zombie_runtime import ZombieRuntime


class _FlatGround:
    offset = 0.0

    def height_at(self, x: float, z: float, ref_y: float = 0.0) -> float:
        return 12.0


class Wave21WarriorShieldAndWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "wave21.sqlite3"
        self.accounts = AccountStore(self.db_path)
        self.characters = CharacterStore(self.db_path)
        self.wallets = WalletStore(self.db_path)
        self.levels = LevelStore(self.db_path)
        self.rewards = BattleRewardStore(self.db_path)
        self.accounts.register("alice", "pass1234")
        self.alice_row = self.characters.create_for_account("alice", 1, "AliceWarrior")
        self.alice_char = CharacterRecord(
            char_id=self.alice_row.char_id,
            char_name=self.alice_row.char_name,
            sex=1,
            level=10,
        )
        rt_dir = Path(__file__).resolve().parents[1] / "artifacts" / "runtime"
        self.ground = BattleGround.load(
            rt_dir / "myhero_battle_map1_collision.json",
            map_id=1,
            actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE,
        )
        self.world = BattleWorldLayout.load(
            rt_dir / "myhero_battle_world_layout.empty.v1.json",
            rt_dir / "myhero_battle_map1_collision.json",
        )
        self.special_assets = SpecialModeAssets(rt_dir / "myhero_special_modes_v1" / "profiles.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_w21_1_warrior_shield_in_weapon_catalog_spawn_pickup_and_q_swap(self) -> None:
        # 1. WEAPON_TRANSITIONS: only Warrior L1 (item 11) carries shield 20 (Wepon_dunpai_Z_01.jbo)
        w11 = WEAPON_TRANSITIONS[11]
        self.assertEqual(w11.loadout_preset.shield_item_id, 20)
        self.assertEqual(w11.loadout_preset.shield_jbo, "Wepon_dunpai_Z_01.jbo")
        for item_id, spec in WEAPON_TRANSITIONS.items():
            if item_id != 11:
                self.assertEqual(spec.loadout_preset.shield_item_id, 0, f"unexpected shield on item {item_id}")

        # 2. LocalBattleSession initial loadout (main player + bot) equips (129, 11) and (130, 20)
        battle = LocalBattleSession(
            self.alice_char,
            map_id=501,
            ground=self.ground,
            move_speed=9.0,
            world_layout=self.world,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=1,
        )
        frames = battle.map_loaded(501)
        battle.scene_ready()
        # Original opening flow: gameplay battle spawns human as Villager L1 (prof=1, weapon=0 -> Wepon_shuzhi_Z_01.jbo, skill 2)
        self.assertEqual(battle.main_loadout.profession_id, 1)
        self.assertEqual(battle.main_loadout.weapon_item_id, 0)
        self.assertEqual(battle.main_loadout.skill_ids, (2,))
        self.assertEqual(battle.main_shield_item_id, 0)
        equips = [ActorEquipSyncCommand.decode(f) for f in frames if f[:2] == b"\x04\x24"]
        by_actor = {e.char_id: {it.equip_pos: it.item_base_id for it in e.items} for e in equips}
        self.assertNotIn(self.alice_char.char_id, by_actor)  # Villager has no weapon/shield slot -> client attaches Wepon_shuzhi_Z_01.jbo
        self.assertEqual(by_actor[battle.bot_id], {129: 11, 130: 20})

        # Picking up Warrior Long Sword (11) transitions Villager -> Warrior L1 after pickup animation
        clock = [battle.now_ms()]
        battle.now_ms = lambda: clock[0]
        sword_obj_id = 0x51009911
        battle.ground_weapons[sword_obj_id] = (11, battle.main_position, None)
        sword_frames = list(battle.pickup(CarryPickupRequestCommand(sword_obj_id)))
        clock[0] += 1100
        sword_frames.extend(battle.poll())
        sword_eq = ActorEquipSyncCommand.decode(next(f for f in sword_frames if f[:2] == b"\x04\x24"))
        self.assertEqual({it.equip_pos: it.item_base_id for it in sword_eq.items}, {129: 11, 130: 20})
        self.assertEqual(battle.main_shield_item_id, 20)

        # 3. Picking up Knight lance (16) clears shield (130); Q-swap back to Warrior (11) restores shield (130 -> 20)
        lance_obj_id = 0x51009916
        battle.ground_weapons[lance_obj_id] = (16, battle.main_position, None)
        pick_frames = list(battle.pickup(CarryPickupRequestCommand(lance_obj_id)))
        clock[0] += 1100
        pick_frames.extend(battle.poll())
        pick_eq = ActorEquipSyncCommand.decode(next(f for f in pick_frames if f[:2] == b"\x04\x24"))
        self.assertEqual({it.equip_pos: it.item_base_id for it in pick_eq.items}, {129: 16})
        self.assertEqual(battle.main_shield_item_id, 0)

        swap_to_warrior = battle.switch_previous_weapon()
        w_eq = ActorEquipSyncCommand.decode(next(f for f in swap_to_warrior if f[:2] == b"\x04\x24"))
        self.assertEqual({it.equip_pos: it.item_base_id for it in w_eq.items}, {129: 11, 130: 20})
        self.assertEqual(battle.main_shield_item_id, 20)

        swap_to_knight = battle.switch_previous_weapon()
        k_eq = ActorEquipSyncCommand.decode(next(f for f in swap_to_knight if f[:2] == b"\x04\x24"))
        self.assertEqual({it.equip_pos: it.item_base_id for it in k_eq.items}, {129: 16})
        self.assertEqual(battle.main_shield_item_id, 0)

    def test_w21_2_cake_runtime_cream_count_property(self) -> None:
        store = CakeStore(self.rewards)
        dummy_sess = SimpleNamespace(character=self.alice_char, now_ms=lambda: 10000)
        cake = CakeRuntime(dummy_sess, store, "alice", (0.0, 12.0, 0.0), prepare_delivery=lambda fs: fs)
        self.assertGreater(cake.state.cream, 0)
        self.assertEqual(cake.cream_count, cake.state.cream)

    def test_w21_3_springboard_reads_world_npc_layout_yaw(self) -> None:
        yaw = math.pi / 2.0  # +X direction
        npc = WorldNpc(0x52000099, 17004, 0, (0.0, 12.0, 0.0), (0, 0.0, 0, 0, 0), "spring", yaw=yaw)
        height, (tx, ty, tz) = resolve_spring_trajectory((0.0, 12.0, 0.0), npc, _FlatGround())
        self.assertEqual(height, 18.0)
        self.assertAlmostEqual(tx, 22.0, places=3)
        self.assertAlmostEqual(tz, 0.0, places=3)
        self.assertEqual(ty, 12.0)

    def test_w21_4_equip_overdue_price_table_and_0631_fee(self) -> None:
        self.assertEqual(equip_overdue_fee_for_duration(10001, 7 * 86400), 50)
        self.assertEqual(equip_overdue_fee_for_duration(10001, 15 * 86400), 80)
        self.assertEqual(equip_overdue_fee_for_duration(10001, 30 * 86400), 120)

        w13 = LocalWave13Service(self.db_path, wallet_store=self.wallets)
        now = int(time.time())
        with contextlib.closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS character_inventory ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, char_id INTEGER, item_id INTEGER, expires_at INTEGER)"
            )
            cur = db.execute(
                "INSERT INTO character_inventory(char_id, item_id, expires_at) VALUES(?,?,?)",
                (self.alice_char.char_id, 10001, now + 3600),
            )
            inst_id = int(cur.lastrowid)
        self.wallets.apply_for_account("alice", {"unbind": 250}, operation_id="seed_w21", reason="test")
        before = self.wallets.get_for_account("alice")

        def renew(duration):
            return w13.handle_equip_add_fee(
                "alice", self.alice_char.char_id, struct.pack("<BBII", 6, 49, inst_id, duration), now_sec=now
            )

        for invalid in (0, 1, 7, 8 * 86400):
            self.assertFalse(any(f[:2] == b"\x06\x1d" for f in renew(invalid)))
        self.assertEqual(self.wallets.get_for_account("alice"), before)
        expiry = now + 3600
        for days, fee in ((7, 50), (15, 80), (30, 120)):
            frames = renew(days * 86400)
            expiry += days * 86400
            self.assertIn(struct.pack("<BBIIB", 6, 29, inst_id, expiry, 0), frames)
            after = self.wallets.get_for_account("alice")
            self.assertEqual(before.unbind - after.unbind, fee)
            self.assertEqual((before.cash, before.bind), (after.cash, after.bind))
            before = after
        with contextlib.closing(sqlite3.connect(self.db_path)) as db, db:
            self.assertEqual(db.execute("SELECT expires_at FROM character_inventory WHERE id=?", (inst_id,)).fetchone()[0], expiry)
            db.execute("UPDATE character_inventory SET expires_at=0 WHERE id=?", (inst_id,))
        self.wallets.apply_for_account("alice", {"unbind": 100}, operation_id="extra_w21", reason="test")
        before = self.wallets.get_for_account("alice")
        self.assertFalse(any(f[:2] == b"\x06\x1d" for f in renew(604800)))
        self.assertEqual(self.wallets.get_for_account("alice"), before)
        self.assertIsNone(equip_overdue_fee_for_duration(2071, 604800))

    def test_w21_5_hot_join_frames_on_princess_and_zombie_runtimes(self) -> None:
        # Princess hot-join (map 1 is Princess Rescue, mode_type=1)
        p_battle = LocalBattleSession(
            self.alice_char,
            map_id=1,
            ground=self.ground,
            move_speed=9.0,
            world_layout=dataclasses.replace(self.world, map_id=1),
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=1,
        )
        p_battle.map_loaded(1)
        p_battle.scene_ready()
        p_rt = PrincessRuntime(p_battle)
        p_battle.special = p_rt
        p_frames = p_battle.hot_join_sync_frames()
        self.assertTrue(any(f[:2] == b"\x0e\x56" for f in p_frames))

        # Zombie hot-join (map 401 is Zombie, mode_type=6) + shield on WARRIOR_L1_PRESET human loadout
        z_battle = LocalBattleSession(
            self.alice_char,
            map_id=401,
            ground=self.special_assets.grounds[401],
            move_speed=9.0,
            gameplay=False,
            camp=1,
            special_assets=self.special_assets,
        )
        z_battle.map_loaded(401)
        z_battle.scene_ready()
        z_rt = ZombieRuntime(z_battle, weapon=self.special_assets.zombie_weapon, rounds=5)
        z_battle.special = z_rt
        z_frames = z_battle.hot_join_sync_frames()
        self.assertTrue(any(f[:2] == b"\x04\x35" for f in z_frames))
        self.assertTrue(any(f[:2] == b"\x04\x57" for f in z_frames))
        # Human loadout includes Warrior L1 shield 20; zombie infection clears slot 130
        human_f = z_rt.loadout(self.alice_char.char_id, WARRIOR_L1_PRESET, main=True)
        h_eq = ActorEquipSyncCommand.decode(next(f for f in human_f if f[:2] == b"\x04\x24"))
        self.assertEqual({it.equip_pos: it.item_base_id for it in h_eq.items}, {129: 11, 130: 20})
        zomb_f = z_rt.loadout(self.alice_char.char_id, z_rt.zombie, main=True)
        z_eq = ActorEquipSyncCommand.decode(next(f for f in zomb_f if f[:2] == b"\x04\x24"))
        self.assertNotIn(130, {it.equip_pos for it in z_eq.items})

    def test_w21_6_room_prioritization_players_fallback(self) -> None:
        svc = LocalRoomEntryService()
        fake_rooms = [
            SimpleNamespace(room_id=2, players=(SimpleNamespace(player_id=100),)),
            SimpleNamespace(room_id=1, players=(SimpleNamespace(player_id=200),)),
        ]
        svc.registry = SimpleNamespace(list_rooms=lambda: fake_rooms)
        fake_vip = SimpleNamespace(get_vip_badge=lambda cid: (3, 0) if cid == 100 else (0, 0))
        ranked = svc.list_rooms_prioritized(vip_bag_service=fake_vip)
        self.assertEqual([r.room_id for r in ranked], [2, 1])


if __name__ == "__main__":
    unittest.main()
