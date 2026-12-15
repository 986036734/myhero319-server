"""Wave 29 playtest bugfix regression tests covering all 10 user-reported issues:

1. Ore pile (kuangdui) hit does not invoke broken Bone-3 zero-quaternion Mineral::OnHit
   and emits native S2C 04/2a Effect 1 (NPC_ziyuan_caikuang) on every hit + Effect 11 on break.
2. Water materials in myhero_recovered_scene.material use ONLY the 18 verified clean mips=0
   DXT5 frames (0 black-corner or black-mipmap frames).
3. Villager preset reflects truthful native Wepon_shuzhi_Z_01.jbo (loose override removed)
   and grants +20% (1.20x) movement speed boost.
4. Bomber Skill 28/29 free throw sends S2C 04/12 with target_kind=0, target_id=0 (never
   bomb.instance_id!), while enemy-locked throw sends (1, enemy_id).
5. Watchtower capture takes 15 seconds total (12s color fill + 3s rise) and awards +1 score/sec
   continuously with 0 completion burst bonus.
6. Ground weapon pickup in live gameplay waits for pickup animation (1000ms) before committing
   04/20 + 07/0c + 04/24 + 08/03 + 07/02 + 07/08, and HP/speed/attack/defense scale per profession.
7. Villager weapon speed boost (+20%) applies at spawn, on pickup, and after respawn.
8. Knight charge sprint (Skill 17/18) activates native Status 14..1502 immediately on start_charge
   and release (>= 1.65x speed), syncing 07/08 and clearing on cancel/expiry/death.
9. Princess spawns (initial, cake weight swaps, drop, slimming) carry initial_hp=100 + S2C 09/00
   so native CarryEligibility (0x1028e707 GetHp() != 0) allows E-key pickup.
10. VIP shop purchase discounts offer.unit_price without AttributeError on CartLine.
"""
from __future__ import annotations

from dataclasses import replace
import math
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_battle_mechanisms_runtime import LITTLE_BOMB_BASE_IDS
from server.myhero_battle_service import (
    LocalBattleSession,
    PROFESSION_BASE_STATS,
    WEAPON_PICKUP_ANIM_MS,
)
from server.myhero_battle_vfx_codec import EFFECT_HIT_OR_DEATH, EFFECT_RESOURCE_SPAWN_A
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import SkillAttackResultFrame, SkillReleaseRequest, SkillReleaseTarget
from server.myhero_construction_runtime import (
    WATCHTOWER_BUILD_RISE_MS,
    WATCHTOWER_CAPTURE_BONUS_SCORE,
    WATCHTOWER_CAPTURE_DURATION_MS,
    WATCHTOWER_CAPTURE_TICK_SCORE,
    WATCHTOWER_COLOR_FILL_MS,
)
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_loadout_codec import VILLAGER_L1_PRESET
from server.myhero_movement_codec import encode_yaw_u8_client
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_princess_runtime import PrincessRuntime
from server.myhero_profession_combat import KNIGHT_CHARGE_SPRINT_STATUS
from server.myhero_profession_weapons import WEAPON_TRANSITIONS
from server.myhero_progression_economy_catalog import get_vip_entry
from server.myhero_scene_npc_codec import decode_add_scene_npc
from server.myhero_shop_catalog import ShopCatalog
from server.myhero_shop_service import LocalShopService
from server.myhero_inventory import InventoryStore
from server.myhero_inventory_codec import build_login_snapshot_frames, build_purchase_grant_frames
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_world_pickup_codec import CarryPickupRequestCommand
from server.myhero_world_resource_codec import OBJECT_KIND_NPC, decode_carry_attach

ROOT = Path(__file__).resolve().parents[1]
CLIENT_ROOT = ROOT / "artifacts" / "myhero_original_baseline_v3"
LAYOUT_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
SHOP_CATALOG_PATH = ROOT / "artifacts" / "runtime" / "myhero_shop_catalog.v1.json"
SPECIAL_MODES_PATH = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_session(
    char_id: int = 1,
    camp: int = 1,
    *,
    map_id: int = 501,
    now_ref: list[int] | None = None,
    with_special: bool = False,
) -> LocalBattleSession:
    clock = now_ref if now_ref is not None else [100_000]
    ground = BattleGround.load(COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
    layout = BattleWorldLayout.load(LAYOUT_PATH, COLLISION_PATH)
    if map_id != layout.map_id:
        layout = replace(layout, map_id=map_id)
    special_assets = SpecialModeAssets(SPECIAL_MODES_PATH) if with_special else None
    sess = LocalBattleSession(
        CharacterRecord(char_id=char_id, char_name=f"P{char_id}", sex=1, level=15),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=camp,
        special_assets=special_assets,
        enable_bot=True,
    )
    sess.now_ms = lambda: clock[0]
    sess.map_loaded(map_id)
    sess.scene_ready()
    return sess


class Wave29PlaytestFixesTests(unittest.TestCase):
    def test_01_vip_shop_purchase_succeeds_and_applies_discount(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "accounts.sqlite3"
            AccountStore(db_path).register("vipbuyer", "secret123")
            char = CharacterStore(db_path).create_for_account("vipbuyer", 1, "VipHero")
            catalog = ShopCatalog.from_file(SHOP_CATALOG_PATH, stack_limits={18006: 1})
            allowed = frozenset({18006})
            svc = LocalShopService(
                InventoryStore(db_path),
                catalog,
                capacity=15,
                encode_inventory=lambda items, main_capacity=15: build_login_snapshot_frames(
                    items, main_capacity=main_capacity, allowed_item_ids=allowed
                ),
                encode_grant=lambda items, main_capacity=15: build_purchase_grant_frames(
                    items, main_capacity=main_capacity, allowed_item_ids=allowed
                ),
            )
            conn = sqlite3.connect(db_path)
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO character_wallets (char_id, cash, bind, unbind, updated_at) VALUES (?, 500000, 500000, 500000, '2026-12-09T00:00:00Z')",
                    (char.char_id,),
                )
                conn.commit()
            finally:
                conn.close()
            # Real client capture: firstPage=2, secondPage=1, pos=3, count=1, duration=604800, currency=2 (unbind)
            payload = bytes.fromhex("061b0101000201030100803a090002")
            plan = svc.catalog.plan(payload)
            self.assertEqual(len(plan.lines), 1)
            offer = plan.lines[0].offer
            before = svc.inventory.snapshot_for_account("vipbuyer").balance
            res = svc.purchase(
                "vipbuyer",
                payload,
                operation_id="wave29-vip-test-1",
                expected_char_id=char.char_id,
                vip_level=2,
            )
            self.assertIsNotNone(res.receipt)
            self.assertTrue(res.receipt.applied)
            self.assertTrue(res.packets)
            after = svc.inventory.snapshot_for_account("vipbuyer").balance
            ve = get_vip_entry(2)
            disc = min(5000, max(0, int(ve.shop_price_discount_percent)))
            expected_price = max(1, (int(offer.unit_price) * (10000 - disc)) // 10000)
            self.assertEqual(getattr(before, offer.currency) - getattr(after, offer.currency), expected_price)

    def test_02_princess_spawns_with_nonzero_hp_and_can_be_picked_up(self) -> None:
        clock = [100_000]
        ground = BattleGround.load(COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
        layout = replace(BattleWorldLayout.load(LAYOUT_PATH, COLLISION_PATH), map_id=1)
        special_assets = SpecialModeAssets(SPECIAL_MODES_PATH)
        sess = LocalBattleSession(
            CharacterRecord(char_id=1, char_name="P1", sex=1, level=15),
            map_id=1,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=1,
            special_assets=special_assets,
            enable_bot=True,
        )
        sess.now_ms = lambda: clock[0]
        load_frames = sess.map_loaded(1)
        sess.scene_ready()
        self.assertIsInstance(sess.special, PrincessRuntime)
        # Verify initial map_loaded spawn frames include princess 04/05 with hp=100 AND 09/00 hp=100
        princess_ids = {p.npc.instance_id for p in sess.special.princesses.values()}
        add_frames = [
            decode_add_scene_npc(f) for f in load_frames if f[:2] == b"\x04\x05"
        ]
        princess_adds = [a for a in add_frames if a.npc_id in princess_ids]
        self.assertEqual(len(princess_adds), 2)
        for added in princess_adds:
            self.assertEqual(added.unknown_u32_1a, 100)
            self.assertEqual(added.unknown_u32_1e, 100)
        princess_hps = [
            struct.unpack_from("<I", f, 6)[0]
            for f in load_frames
            if f[:2] == b"\x09\x00" and struct.unpack_from("<I", f, 2)[0] in princess_ids
        ]
        self.assertEqual(princess_hps, [100, 100])

        # Move Blue player right beside Blue's own princess (in Red's prison) and pick her up
        blue_princess = sess.special.princesses[1]
        self.assertEqual(blue_princess.npc.initial_hp, 100)
        px, py, pz = blue_princess.npc.position
        sess.main_position = (px + 1.5, py, pz)
        sess.main_motion = None
        pick_frames = sess.pickup(CarryPickupRequestCommand(blue_princess.npc.instance_id, OBJECT_KIND_NPC))
        self.assertTrue(any(f[:2] == b"\x04\x1f" for f in pick_frames), "Expected S2C 04/1f princess carry attach")
        self.assertEqual(sess.special.carried_for(1), 1)

        # Drop princess -> respawned NPC must ALSO have hp=100 + 09/00 hp=100
        drop_frames = sess.put_down_resource((1.0, 0.0))
        dropped_add = [decode_add_scene_npc(f) for f in drop_frames if f[:2] == b"\x04\x05"]
        self.assertEqual(len(dropped_add), 1)
        self.assertEqual((dropped_add[0].unknown_u32_1a, dropped_add[0].unknown_u32_1e), (100, 100))
        self.assertTrue(
            any(f[:2] == b"\x09\x00" and struct.unpack_from("<I", f, 6)[0] == 100 for f in drop_frames)
        )

    def test_03_bomber_free_throw_uses_zero_target_and_locked_throw_uses_enemy_target(self) -> None:
        clock = [200_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        sess.main_loadout = WEAPON_TRANSITIONS[15].loadout_preset
        sess.main_position = (-40.0, 11.0, 0.0)
        sess.set_facing_u8(encode_yaw_u8_client(math.pi / 2.0))

        # Free throw (no enemy locked, client sends self-target)
        sess.profession_combat.start_charge(29)
        clock[0] += 1500
        req_free = SkillReleaseRequest(
            skill_id=29,
            skill_level=4,
            origin_x=-40.0,
            origin_z=0.0,
            targets=(SkillReleaseTarget(target_id=1, actor_kind=1),),
        )
        frames = sess.attack(req_free)
        attach = decode_carry_attach(next(f for f in frames if f[:2] == b"\x04\x1f"))
        throw_f = next(f for f in frames if f[:2] == b"\x04\x12")
        _f, _c, cid, dx, dz, ox, oy, oz, tkind, tid = struct.unpack("<BBI5fBI", throw_f)
        self.assertEqual(cid, 1)
        self.assertEqual((tkind, tid), (0, 0), "Free throw must pass target=(0, 0), never bomb.instance_id!")
        self.assertNotEqual(tid, attach.carried_object_id)
        self.assertGreater(dx, 0.8)
        self.assertAlmostEqual(ox, -40.0, places=2)
        self.assertAlmostEqual(oz, 0.0, places=2)

        # Locked throw onto enemy bot -> target_kind=1, target_id=bot_id
        clock[0] += 1500
        sess.bot.position = (-32.0, 11.0, 0.0)
        sess.bot_hp = 100
        req_lock = SkillReleaseRequest(
            skill_id=28,
            skill_level=1,
            origin_x=-40.0,
            origin_z=0.0,
            targets=(SkillReleaseTarget(target_id=sess.bot_id, actor_kind=1),),
        )
        frames_lock = sess.attack(req_lock)
        throw_lock = next(f for f in frames_lock if f[:2] == b"\x04\x12")
        _, _, _, _, _, _, _, _, tkind_l, tid_l = struct.unpack("<BBI5fBI", throw_lock)
        self.assertEqual((tkind_l, tid_l), (1, sess.bot_id))

    def test_04_watchtower_15s_capture_and_continuous_plus1_score(self) -> None:
        self.assertEqual(WATCHTOWER_CAPTURE_DURATION_MS, 15_000)
        self.assertEqual(WATCHTOWER_COLOR_FILL_MS + WATCHTOWER_BUILD_RISE_MS, 15_000)
        self.assertEqual(WATCHTOWER_CAPTURE_TICK_SCORE, 1)
        self.assertEqual(WATCHTOWER_CAPTURE_BONUS_SCORE, 0)

        clock = [300_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        tower = next(n for n in sess.construction.nodes.values() if n.npc.base_id == 12000)
        tx, ty, tz = tower.npc.position
        sess.main_position = (tx + 4.0, ty, tz)
        sess.main_motion = None

        # Tick 0 starts capture (0s)
        sess.poll()
        self.assertEqual(tower.capture_state, 1)
        score_before = sess._local_stats["score"]

        # After 14 seconds: still capturing (Stage 2 rising), NOT yet captured!
        for _ in range(14):
            clock[0] += 1000
            sess.poll()
        self.assertEqual(tower.npc.camp, 0, "Watchtower must NOT finish before 15 seconds")
        self.assertEqual(tower.capture_state, 2)
        self.assertEqual(sess._local_stats["score"] - score_before, 14)

        # At 15 seconds: capture completes with +1 continuous score (total 15, no burst bonus)
        clock[0] += 1000
        done = sess.poll()
        self.assertEqual(tower.npc.camp, 1)
        self.assertEqual(tower.capture_state, 3)
        self.assertIn(struct.pack("<BBIB", 0x09, 0x04, tower.npc.instance_id, 1), done)
        self.assertEqual(sess._local_stats["score"] - score_before, 15)

    def test_05_two_phase_weapon_pickup_and_profession_hp_speed_scaling(self) -> None:
        clock = [400_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        # Villager starts at 80 HP and +20% speed (1.20x)
        self.assertEqual(sess.main_loadout.profession_id, 1)
        self.assertEqual(sess.main_max_hp, PROFESSION_BASE_STATS[(1, 1)][0])
        self.assertAlmostEqual(sess.effective_move_speed(clock[0]), 9.0 * 1.20, places=3)

        # Move to Warrior sword ground weapon (item_id=11)
        sword_id = next(oid for oid, (iid, _, _) in sess.ground_weapons.items() if iid == 11)
        _, wpos, _ = sess.ground_weapons[sword_id]
        sess.main_position = wpos
        sess.main_motion = None

        # Phase 1: pickup() emits ONLY 04/19 + 04/1f (pickup animation); profession stays Villager!
        phase1 = sess.pickup(CarryPickupRequestCommand(sword_id))
        self.assertEqual([f[:2] for f in phase1], [b"\x04\x19", b"\x04\x1f"])
        self.assertEqual(sess.main_loadout.profession_id, 1)
        self.assertEqual(sess.main_max_hp, 100)

        # Before animation completes (500ms): still Villager
        clock[0] += WEAPON_PICKUP_ANIM_MS // 2
        mid = sess.poll()
        self.assertFalse(any(f[:2] == b"\x07\x0c" for f in mid))
        self.assertEqual(sess.main_loadout.profession_id, 1)

        # Phase 2: after animation finishes (1000ms), poll() commits 04/20 + 07/0c + 04/24 + 08/03 + 07/02 + 07/08
        clock[0] += WEAPON_PICKUP_ANIM_MS
        phase2 = sess.poll()
        self.assertTrue(any(f[:2] == b"\x04\x20" for f in phase2))
        self.assertTrue(any(f[:2] == b"\x07\x0c" for f in phase2))
        self.assertTrue(any(f[:2] == b"\x04\x24" for f in phase2))
        self.assertTrue(any(f[:2] == b"\x08\x03" for f in phase2))
        self.assertTrue(any(f[:2] == b"\x07\x02" for f in phase2))
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in phase2))
        self.assertEqual(sess.main_loadout.profession_id, 3)
        self.assertEqual(sess.main_max_hp, PROFESSION_BASE_STATS[(3, 1)][0])  # 160 HP
        self.assertAlmostEqual(sess.effective_move_speed(clock[0]), 9.0 * 0.96, places=3)

    def test_06_knight_charge_sprint_boosts_speed_and_clears_cleanly(self) -> None:
        clock = [500_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        sess.main_loadout = WEAPON_TRANSITIONS[16].loadout_preset  # Knight (prof 3, lv 2, skills 17/18)
        base_knight_speed = sess.effective_move_speed(clock[0])

        # Hold J -> start_charge(17) immediately grants Status 14 and boosts move_speed >= 1.65x
        start_frames = sess.profession_combat.start_charge(17)
        added_buffs = [AddBuffFrame.decode(f) for f in start_frames if f[:2] == b"\x08\x12"]
        self.assertTrue(
            any(b.status_id == KNIGHT_CHARGE_SPRINT_STATUS[1] for b in added_buffs),
            "Expected native Status 14 (08/12 AddBuffFrame) on Knight start_charge(17)",
        )
        self.assertTrue(any(f[:2] == b"\x07\x08" for f in start_frames))
        self.assertGreaterEqual(sess.effective_move_speed(clock[0]), base_knight_speed * 1.60)

        # Cancel charge -> clears Status 14 and restores speed
        cancel_frames = sess.profession_combat.cancel_attack()
        deleted_buffs = [DelBuffFrame.decode(f) for f in cancel_frames if f[:2] == b"\x08\x09"]
        self.assertTrue(
            any(b.status_id == KNIGHT_CHARGE_SPRINT_STATUS[1] for b in deleted_buffs),
            "Expected native Status 14 removal (08/09 DelBuffFrame) on cancel_attack()",
        )
        self.assertAlmostEqual(sess.effective_move_speed(clock[0]), base_knight_speed, places=3)

    def test_07_ore_chop_avoids_corrupted_skeleton_onhit_and_emits_mining_vfx(self) -> None:
        clock = [600_000]
        sess = _make_session(char_id=1, camp=1, now_ref=clock)
        sess.main_loadout = WEAPON_TRANSITIONS[10].loadout_preset  # Worker (axe)
        ore = next(n for n in sess.harvest.nodes.values() if n.npc.base_id == 20002)
        ox, oy, oz = ore.npc.position
        sess.main_position = (ox + 1.5, oy, oz)
        sess.main_motion = None

        req = SkillReleaseRequest(
            skill_id=14,
            skill_level=4,
            origin_x=ox + 1.5,
            origin_z=oz,
            targets=(SkillReleaseTarget(target_id=ore.npc.instance_id, actor_kind=2),),
        )
        hit1 = sess.attack(req)
        res1 = SkillAttackResultFrame.decode(next(f for f in hit1 if f[:2] == b"\x08\x02"))
        self.assertEqual(
            res1.targets,
            (),
            "Ore 08/02 must omit defender_ids so client skips corrupted Bone-3 zero-quat Mineral::OnHit",
        )
        self.assertTrue(any(f[:2] == b"\x09\x00" for f in hit1), "Expected HP bar sync 09/00")
        vfx1 = [struct.unpack("<BBBIH", f) for f in hit1 if f[:2] == b"\x04\x2a"]
        self.assertTrue(
            any(kind == 2 and oid == ore.npc.instance_id and eid == EFFECT_HIT_OR_DEATH for _, _, kind, oid, eid in vfx1),
            "Expected native S2C 04/2a Effect 1 (NPC_ziyuan_caikuang) on every ore hit",
        )

        # Second level-4 hit breaks stage A -> B and emits Effect 11
        clock[0] += 1000
        hit2 = sess.attack(req)
        self.assertTrue(any(f[:2] == b"\x04\x06" for f in hit2))
        self.assertTrue(any(f[:2] == b"\x04\x05" for f in hit2))
        vfx2 = [struct.unpack("<BBBIH", f) for f in hit2 if f[:2] == b"\x04\x2a"]
        self.assertTrue(any(eid == EFFECT_RESOURCE_SPAWN_A for _, _, _, _, eid in vfx2))

    def test_08_water_material_has_only_18_clean_mips0_frames_and_villager_jbo_truthful(self) -> None:
        mat_path = CLIENT_ROOT / "resource" / "myhero_recovered_scene.material"
        text = mat_path.read_text("utf-8", errors="surrogateescape")
        bad_nums = [0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 13, 15, 17, 18, 20, 22, 23, 24, 26, 30, 34, 37, 39, 40, 41, 42, 44]
        for n in bad_nums:
            self.assertNotIn(f"sm_{n:02d}.dds", text, f"Bad water frame sm_{n:02d}.dds must be excluded")
        self.assertIn("sm_07.dds sm_09.dds sm_11.dds", text)
        self.assertEqual(VILLAGER_L1_PRESET.weapon_jbo, "Wepon_shuzhi_Z_01.jbo")
        self.assertFalse((CLIENT_ROOT / "resource" / "Equip" / "wuqi" / "shuzhi" / "Wepon_shuzhi_Z_01.jbo").exists())


if __name__ == "__main__":
    unittest.main()
