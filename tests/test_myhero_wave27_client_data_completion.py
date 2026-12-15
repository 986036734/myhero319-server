"""Wave 27 client-data completion & battle pipeline regression tests.

Covers all 5 Wave 27 native client-data completions:
1. Priest/Dark-Priest `_heal()` & Zombie Skill 103 respect real `main_max_hp` (never clamp to 100)
2. Unified damage pipeline: Suite invuln (3030/3043), Magic Shield (3046 + DelBuff on break),
   Flame Buff (3042 +20% damage + DelBuff on expiry), and EquipBase ATK/DEF in PvP & Bot combat
3. StatusBase 1010 (重击眩晕), 1011 (亡者尖啸眩晕), and 1013 (致残减速) enforcement
4. PassiveSkillTreeService modifiers (1000..1012) & ItemBuffCardService cards (7 贵族特权, 10 凶手提示)
5. All 21 extra map layouts upgraded with neutral watchtowers (camp=0), Red yaw=pi, native springs, and paired portals
"""
from __future__ import annotations

import math
import struct
import unittest
from pathlib import Path

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_combat_codec import SkillReleaseRequest, SkillReleaseTarget
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_loadout_codec import WARRIOR_L1_PRESET
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_profession_combat import Buff
from server.myhero_profession_skill_codec import get_skill_level
from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
from server.myhero_shared_battle import SharedBattleWorld
from server.myhero_special_mode_assets import SpecialModeAssets


ROOT = Path(__file__).resolve().parent.parent
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


def _make_pair(
    *,
    map_id: int = 501,
    p1_kwargs: dict | None = None,
    p2_kwargs: dict | None = None,
):
    special = SpecialModeAssets(SPECIAL_PROFILES)
    ground = special.grounds.get(map_id) or BattleGround.load(
        COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
    )
    layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
    if layout.map_id != map_id:
        layout = BattleWorldLayout(map_id, layout.objects, layout.policy, layout.source_sha256)
    clock = [20_000]
    s1 = LocalBattleSession(
        CharacterRecord(char_id=7001, char_name="HeroBlue", sex=1, level=20),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=1,
        special_assets=special,
        enable_bot=False,
        **(p1_kwargs or {}),
    )
    s1.now_ms = lambda: clock[0]
    sw = SharedBattleWorld(1, s1)
    s2 = LocalBattleSession(
        CharacterRecord(char_id=7002, char_name="HeroRed", sex=1, level=20),
        map_id=map_id,
        ground=ground,
        move_speed=9.0,
        world_layout=layout,
        world_pickups=True,
        harvest=True,
        gameplay=True,
        camp=2,
        special_assets=special,
        enable_bot=False,
        shared_world=sw,
        **(p2_kwargs or {}),
    )
    s2.now_ms = lambda: clock[0]
    for s in (s1, s2):
        s.map_loaded(map_id)
        s.scene_ready()
    return s1, s2, clock


class Wave27ClientDataCompletionTests(unittest.TestCase):
    def test_01_heal_uses_real_main_max_hp_for_geared_players_and_evolved_zombies(self):
        s1, s2, _clock = _make_pair(
            map_id=501,
            p1_kwargs={"passive_modifiers": {"max_hp_flat": 80.0}},
        )
        self.assertEqual(s1.main_max_hp, 180)
        s1.main_hp = 140
        frames = s1.profession_combat._heal(38, 1, 20, target_sess=s1)
        self.assertEqual(s1.main_hp, 160, "Healing must not clamp HP > 100 down to 100")
        hp_frame = next(f for f in frames if f[:2] == b"\x07\x02")
        _, _, cid, max_hp, cur_hp = struct.unpack("<BBIII", hp_frame)
        self.assertEqual((cid, max_hp, cur_hp), (7001, 180, 160))

        # Zombie Skill 103 (Dying Breath Heal) on a 260-max-HP evolved zombie
        z1, z2, zclock = _make_pair(map_id=401)
        z1.special.ready_at = zclock[0] + 10_000
        z1.special.end_at = z1.special.ready_at + 240_000
        zclock[0] += 11_000
        z1.poll()
        z1.loadout_initialized = True
        z1.zombie_infected = True
        z2.zombie_infected = True
        z1.special.evolve_zombie(z2, 5)
        self.assertEqual(z2.main_max_hp, 260)
        z2.main_hp = 200
        z2.main_position = z1.main_position
        req = SkillReleaseRequest(103, 1, z1.main_position[0], z1.main_position[2], ())
        zframes = z1.attack(req)
        self.assertEqual(z2.main_hp, 240, "Zombie Skill 103 must heal up to real max_hp=260")
        zhp = [f for f in zframes if f[:2] == b"\x07\x02" and struct.unpack("<BBIII", f)[2] == 7002]
        self.assertTrue(zhp)
        self.assertEqual(struct.unpack("<BBIII", zhp[0])[3:], (260, 240))

    def test_02_suite_invuln_magic_shield_3046_and_flame_buff_3042_in_pvp_combat(self):
        # Captain America suite (10053..10056 -> Suite 3030 复仇心切) gets 3s spawn invuln on battle entry
        s1, s2, clock = _make_pair(
            map_id=501,
            p2_kwargs={"equipped_item_ids": (10053, 10054, 10055, 10056)},
        )
        s1.main_loadout = WARRIOR_L1_PRESET
        s2.main_position = (s1.main_position[0] + 1.5, s1.main_position[1], s1.main_position[2])
        s2.main_motion = None
        s2.scene_ready_frames()
        spec = get_skill_level(3, 1)

        # While invulnerable, PvP skill deals 0 damage
        hp_before = s2.main_hp
        s1.profession_combat._damage_human(spec, 1, 25, clock[0], s2)
        self.assertEqual(s2.main_hp, hp_before, "Suite 3030 invuln must prevent PvP skill damage")

        # Advance past 3s spawn invuln -> grant Suite 3046 Magic Shield (35 HP)
        clock[0] += 4000
        s2.poll()
        s2._suite_shield_hp = 35
        s2._suite_shield_buff_id = 3046
        f1 = s1.profession_combat._damage_human(spec, 1, 20, clock[0], s2)
        self.assertEqual(s2.main_hp, hp_before, "35-HP Magic Shield must absorb 20 damage completely")
        self.assertLess(s2._suite_shield_hp, 35)
        self.assertNotIn(DelBuffFrame(7002, 3046).encode(), f1)

        # Second hit breaks shield -> emits DelBuff 3046 & spills overflow onto HP
        f2 = s1.profession_combat._damage_human(spec, 1, 30, clock[0], s2)
        self.assertEqual(s2._suite_shield_hp, 0)
        self.assertLess(s2.main_hp, hp_before)
        self.assertIn(
            DelBuffFrame(7002, 3046).encode(),
            f2,
            "Breaking Suite 3046 magic shield must emit DelBuff 3046 (buff_mofadun_posui)",
        )

        # Suite 3042 Flame Buff adds +20% outgoing damage and expires after 15s with DelBuff 3042
        base_dmg = s1.scale_outgoing_damage(20, clock[0])
        s1._suite_flame_until_ms = clock[0] + 15_000
        flame_dmg = s1.scale_outgoing_damage(20, clock[0])
        self.assertEqual(flame_dmg, int(round(base_dmg * 1.20)))
        clock[0] += 16_000
        exp_frames = s1.poll()
        self.assertIn(
            DelBuffFrame(7001, 3042).encode(),
            exp_frames,
            "Expiring Suite 3042 flame buff must emit DelBuff 3042",
        )

    def test_03_status_1010_1011_stun_and_1013_cripple_slow_enforced(self):
        s1, _s2, clock = _make_pair(map_id=501)
        self.assertFalse(s1.is_controlled(clock[0]))
        s1.incoming_buffs[1011] = Buff(clock[0] + 2000, clock[0] + 1000, 101, 1, False, 7002)
        self.assertTrue(s1.is_controlled(clock[0]), "Status 1011 (亡者尖啸眩晕) must control player")
        s1.incoming_buffs.clear()
        s1.incoming_buffs[1010] = Buff(clock[0] + 2000, clock[0] + 1000, 3, 1, False, 7002)
        self.assertTrue(s1.is_controlled(clock[0]), "Status 1010 (重击眩晕) must control player")
        s1.incoming_buffs.clear()

        # Status 1013 (致残减速) triggers slow speed sync
        base_spd = s1.effective_move_speed(clock[0])
        s1.incoming_buffs[1013] = Buff(clock[0] + 3000, clock[0] + 1000, 3, 1, False, 7002)
        s1.poll()
        self.assertTrue(s1._ice_slowed)
        self.assertAlmostEqual(s1.effective_move_speed(clock[0]), base_spd * 0.6, places=3)

    def test_04_passive_skill_modifiers_and_item_buff_cards_active_in_battle(self):
        s1, s2, clock = _make_pair(
            map_id=501,
            p1_kwargs={"passive_modifiers": {"attack_pct": 0.20}},
            p2_kwargs={
                "passive_modifiers": {
                    "max_hp_flat": 30.0,
                    "defense_pct": 0.20,
                    "move_speed_pct": 0.15,
                    "shield_hp": 25.0,
                    "respawn_speed_pct": 0.20,
                },
                "active_item_cards": (7, 10),
            },
        )
        self.assertEqual(s2.main_max_hp, 130)
        self.assertEqual(s2._suite_shield_hp, 25)
        self.assertEqual(s2._suite_shield_buff_id, 1002)
        self.assertTrue(s2._noble_privilege)
        self.assertTrue(s2._killer_hint_active)
        # Wave 29: Villager base speed boost is 1.20x, stacked with passive +15% move_speed_pct.
        self.assertAlmostEqual(s2.effective_move_speed(clock[0]), 9.0 * 1.20 * 1.15, places=3)

        # Scene ready emits AddBuff 1002 (强化盾)
        sr_frames = s2.scene_ready_frames()
        self.assertIn(AddBuffFrame(7002, 1002, 7002).encode(), sr_frames)

        # Lethal hit triggers ItemBuff card 10 (凶手提示) naming attacker HeroBlue
        s2._suite_shield_hp = 0
        s2.main_hp = 10
        spec = get_skill_level(3, 1)
        kill_frames = s1.profession_combat._damage_human(spec, 1, 40, clock[0], s2)
        self.assertEqual(s2.main_hp, 0)
        self.assertEqual(s2.last_killer_id, 7001)
        self.assertTrue(
            any(f[:2] == b"\x05\x01" and "HeroBlue".encode("gbk") in f for f in kill_frames),
            "ItemBuff card 10 (凶手提示) must emit killer hint naming attacker",
        )

    def test_05_all_21_extra_map_layouts_neutral_watchtowers_red_yaw_springs_and_portals(self):
        assets = SpecialModeAssets(SPECIAL_PROFILES)
        self.assertEqual(len(assets.extra_layouts), 21)
        for mid, lay in sorted(assets.extra_layouts.items()):
            wts = [o for o in lay.objects if o.kind == "watchtower"]
            self.assertTrue(all(o.camp == 0 for o in wts), f"map {mid} watchtowers must start neutral camp=0")
            red_blds = [o for o in lay.objects if o.camp == 2]
            for rb in red_blds:
                self.assertAlmostEqual(rb.yaw, math.pi, places=4, msg=f"map {mid} Red building yaw must be pi")
            if mid != 802:
                portals = [o for o in lay.objects if o.base_id == 17014]
                self.assertEqual(len(portals), 2, f"map {mid} should have paired neutral portals 17014")
            if mid in (2, 502):
                self.assertEqual(sum(1 for o in lay.objects if o.base_id == 18004), 2)
            if mid in (6, 509):
                self.assertEqual(sum(1 for o in lay.objects if o.base_id == 17018), 2)


if __name__ == "__main__":
    unittest.main()
