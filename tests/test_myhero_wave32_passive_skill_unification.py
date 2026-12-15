"""Wave 32 regression tests for unified PassiveSkill storage (Wave 12 + Wave 17).

Verifies:
1. Table-driven talent points: CharacterLevel (all 89 rows = 0) never grants synthetic
   1/level or 10-point defaults; VipLevel follows exact addTalentPoint values.
2. Bidirectional read/write & plan switching between LocalOuterGrowthService and
   PassiveSkillTreeService, preserving unknown skill IDs, >3 plan counts, and metadata.
3. Legacy JSON & pre-unification conflict resolution policy.
4. Restart persistence across fresh service instances on a temporary SQLite DB.
5. Actual battle effectiveness in LocalBattleSession after saving via outer growth
   and switching plans.
6. Atomic dual-table transaction rollback on mid-transaction DB failure or invalid input.
"""
from __future__ import annotations

import contextlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from server.myhero_battle_service import LocalBattleSession
from server.myhero_battle_world import BattleWorldLayout
from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_outer_growth_service import LocalOuterGrowthService
from server.myhero_passive_skill_store import (
    PASSIVE_STORAGE_CONFLICT_POLICY,
    UnifiedPassiveSkillStore,
    level_talent_points,
    vip_talent_points,
)
from server.myhero_postauth_codec import CharacterRecord
from server.myhero_progression_economy_catalog import CHARACTER_LEVEL_CATALOG, VIP_LEVEL_CATALOG
from server.myhero_proto_codec import (
    PassiveSkillBinaryProto,
    PassiveSkillPlanProto,
    PassiveSkillSeriaDataProto,
)
from server.myhero_special_mode_assets import SpecialModeAssets
from server.myhero_wave17_systems import PASSIVE_TALENT_EFFECTS, PassiveSkillTreeService


ROOT = Path(__file__).resolve().parent.parent
COLLISION_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_map1_collision.json"
WORLD_PATH = ROOT / "artifacts" / "runtime" / "myhero_battle_world_layout.v1.json"
SPECIAL_PROFILES = ROOT / "artifacts" / "runtime" / "myhero_special_modes_v1" / "profiles.json"


class Wave32PassiveSkillUnificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "passive_unification.sqlite3"
        self.outer = LocalOuterGrowthService(self.db_path)
        self.tree = PassiveSkillTreeService(self.db_path)
        self.char_id = 32001

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_table_driven_talent_points_never_fabricate_level_defaults(self) -> None:
        # Native CharacterLevel has 89 rows, all with rewardTalentPointNum == 0.
        self.assertEqual(len(CHARACTER_LEVEL_CATALOG), 89)
        self.assertTrue(all(e.reward_talent_point_num == 0 for e in CHARACTER_LEVEL_CATALOG.values()))
        for lvl in (0, 1, 2, 10, 50, 89, 120):
            self.assertEqual(level_talent_points(lvl), 0)

        # Native VipLevel addTalentPoint: VIP 0/1 -> 0, VIP 2 -> 1, VIP 3..6 -> 2, VIP 7 -> 3.
        expected_vip = {0: 0, 1: 0, 2: 1, 3: 2, 4: 2, 5: 2, 6: 2, 7: 3, 99: 0}
        for vip_lvl, expected in expected_vip.items():
            self.assertEqual(vip_talent_points(vip_lvl), expected)
            outer_pb = self.outer.get_passive_skills(self.char_id + vip_lvl, level=45, vip_level=vip_lvl)
            self.assertEqual(outer_pb.level_add_talent_point_num, 0)
            self.assertEqual(outer_pb.vip_add_talent_point_num, expected)
            self.assertEqual(outer_pb.bought_talent_point_num, 0)

            tree_pb = self.tree.to_proto(self.char_id + vip_lvl, level=45, vip_level=vip_lvl)
            self.assertEqual(tree_pb.level_add_talent_point_num, 0)
            self.assertEqual(tree_pb.vip_add_talent_point_num, expected)
            self.assertEqual(tree_pb.bought_talent_point_num, 0)

        # Double-check VIP_LEVEL_CATALOG itself matches.
        for k, row in VIP_LEVEL_CATALOG.items():
            self.assertEqual(vip_talent_points(k), row.add_talent_point)

    def test_02_bidirectional_read_write_plan_switch_unknown_ids_metadata_and_restart(self) -> None:
        # 1. Outer growth saves a 4-plan protobuf containing metadata + unknown IDs + known IDs.
        initial = PassiveSkillBinaryProto(
            level_add_talent_point_num=0,
            vip_add_talent_point_num=2,
            bought_talent_point_num=3,
            select_plan_index=1,
            passive_skill_plan=(
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=42, talent_point=9),
                        PassiveSkillSeriaDataProto(skill_id=1000, talent_point=3),
                    )
                ),
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=1003, talent_point=4),
                        PassiveSkillSeriaDataProto(skill_id=9999, talent_point=7),
                    )
                ),
                PassiveSkillPlanProto(passive_skill_data=()),
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=1012, talent_point=5),
                        PassiveSkillSeriaDataProto(skill_id=777, talent_point=2),
                    )
                ),
            ),
            version_num=9,
        )
        self.outer.save_passive_skills(self.char_id, initial)

        # 2. PassiveSkillTreeService immediately sees the saved protobuf, unknown IDs, and 4 plans.
        active, plans = self.tree.get_plans(self.char_id)
        self.assertEqual(active, 1)
        self.assertEqual(plans[0], {42: 9, 1000: 3})
        self.assertEqual(plans[1], {1003: 4, 9999: 7})
        self.assertEqual(plans[3], {1012: 5, 777: 2})
        self.assertEqual(self.tree.to_proto(self.char_id), initial)
        # Active modifiers apply only known compat IDs (1003 -> +12% speed); unknown 9999 ignored cleanly.
        self.assertEqual(self.tree.active_modifiers(self.char_id), {"move_speed_pct": 0.12})

        # 3. Switch to plan 3 (4th slot) via PassiveSkillTreeService -> preserves all metadata & unknown IDs.
        switched = self.tree.switch_plan(self.char_id, 3)
        self.assertEqual(switched.select_plan_index, 3)
        self.assertEqual(switched.vip_add_talent_point_num, 2)
        self.assertEqual(switched.bought_talent_point_num, 3)
        self.assertEqual(switched.version_num, 9)
        self.assertEqual(len(switched.passive_skill_plan), 4)
        self.assertEqual(self.outer.get_passive_skills(self.char_id), switched)
        self.assertEqual(self.tree.active_modifiers(self.char_id), {"max_hp_flat": 50.0})

        # 4. Update plan 2 via PassiveSkillTreeService.save_plan (including an unknown ID 5555).
        updated = self.tree.save_plan(
            self.char_id,
            2,
            {1001: 6, 5555: 8},  # known 1001 clamped to 5; unknown 5555 preserved at 8
            set_active=True,
        )
        self.assertEqual(updated.select_plan_index, 2)
        self.assertEqual(updated.vip_add_talent_point_num, 2)
        self.assertEqual(updated.bought_talent_point_num, 3)
        self.assertEqual(updated.version_num, 9)
        # Other plans untouched (including plan 0 unknown 42:9 and plan 3 unknown 777:2).
        self.assertEqual(
            self.outer.get_passive_skills(self.char_id).passive_skill_plan[0].passive_skill_data,
            initial.passive_skill_plan[0].passive_skill_data,
        )
        self.assertEqual(
            self.outer.get_passive_skills(self.char_id).passive_skill_plan[2].passive_skill_data,
            (
                PassiveSkillSeriaDataProto(skill_id=1001, talent_point=5),
                PassiveSkillSeriaDataProto(skill_id=5555, talent_point=8),
            ),
        )
        self.assertEqual(self.tree.active_modifiers(self.char_id), {"defense_pct": 0.20})

        # 5. Restart persistence: construct brand new service instances pointing to the same DB.
        outer2 = LocalOuterGrowthService(self.db_path)
        tree2 = PassiveSkillTreeService(self.db_path)
        reloaded = outer2.get_passive_skills(self.char_id)
        self.assertEqual(reloaded, updated)
        self.assertEqual(tree2.to_proto(self.char_id), updated)
        self.assertEqual(tree2.active_modifiers(self.char_id), {"defense_pct": 0.20})

        # 6. Switch back via LocalOuterGrowthService.switch_passive_skill_plan -> battle sees plan 0.
        outer2.switch_passive_skill_plan(self.char_id, 0)
        self.assertEqual(tree2.get_plans(self.char_id)[0], 0)
        self.assertAlmostEqual(tree2.active_modifiers(self.char_id)["attack_pct"], 0.12, places=6)

    def _exec_sql(self, sql: str, params: tuple = ()) -> list[tuple]:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                cur = conn.execute(sql, params)
                return cur.fetchall()

    def test_03_legacy_json_preservation_and_conflict_resolution_policy(self) -> None:
        self.assertEqual(
            PassiveSkillTreeService.conflict_policy,
            PASSIVE_STORAGE_CONFLICT_POLICY,
        )
        # Case A: Legacy JSON-only DB (character_passive_plans populated, character_passive_skills absent).
        cid_legacy = 32101
        self._exec_sql(
            "INSERT INTO character_passive_plans(char_id, active_plan, plans_json) VALUES (?, ?, ?)",
            (cid_legacy, 1, '{"0": {"1000": 2, "8888": 4}, "1": {"1012": 3, "7777": 6}, "2": {}}'),
        )
        pb_legacy = self.outer.get_passive_skills(cid_legacy, level=30, vip_level=3)
        self.assertEqual(pb_legacy.level_add_talent_point_num, 0)
        self.assertEqual(pb_legacy.vip_add_talent_point_num, 2)  # VIP 3 -> 2
        self.assertEqual(pb_legacy.select_plan_index, 1)
        self.assertEqual(self.tree.active_modifiers(cid_legacy), {"max_hp_flat": 30.0})
        self.assertEqual(self.tree.get_plans(cid_legacy)[1][0], {1000: 2, 8888: 4})
        self.assertEqual(self.tree.get_plans(cid_legacy)[1][1], {1012: 3, 7777: 6})

        # Case B: Corrupt protobuf blob + valid legacy JSON -> safe fallback to legacy JSON.
        cid_corrupt = 32102
        self._exec_sql(
            "INSERT INTO character_passive_skills(char_id, plan_blob, select_plan_index, updated_at) VALUES (?, ?, ?, ?)",
            (cid_corrupt, b"\xff\xff\xff\xff\xff", 0, 1000),
        )
        self._exec_sql(
            "INSERT INTO character_passive_plans(char_id, active_plan, plans_json) VALUES (?, ?, ?)",
            (cid_corrupt, 0, '{"0": {"1000": 4}}'),
        )
        self.assertAlmostEqual(self.tree.active_modifiers(cid_corrupt)["attack_pct"], 0.16, places=6)

        # Case C: Divergence with non-empty protobuf vs different legacy JSON -> protobuf wins canonically.
        cid_conflict = 32103
        proto_auth = PassiveSkillBinaryProto(
            level_add_talent_point_num=0,
            vip_add_talent_point_num=3,
            bought_talent_point_num=2,
            select_plan_index=0,
            passive_skill_plan=(
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=1000, talent_point=5),
                        PassiveSkillSeriaDataProto(skill_id=1234, talent_point=1),
                    )
                ),
            ),
            version_num=4,
        )
        self._exec_sql(
            "INSERT INTO character_passive_skills(char_id, plan_blob, select_plan_index, updated_at) VALUES (?, ?, ?, ?)",
            (cid_conflict, proto_auth.encode(), 0, 2000),
        )
        self._exec_sql(
            "INSERT INTO character_passive_plans(char_id, active_plan, plans_json) VALUES (?, ?, ?)",
            (cid_conflict, 2, '{"0": {"1001": 1}, "1": {}, "2": {"1012": 5}}'),
        )
        self.assertEqual(self.outer.get_passive_skills(cid_conflict), proto_auth)
        self.assertAlmostEqual(self.tree.active_modifiers(cid_conflict)["attack_pct"], 0.20, places=6)
        self.assertNotIn("max_hp_flat", self.tree.active_modifiers(cid_conflict))

        # Case D: Empty protobuf stub (0 skills) + populated legacy JSON -> adopts legacy plans & preserves proto metadata.
        cid_stub = 32104
        empty_stub = PassiveSkillBinaryProto(
            level_add_talent_point_num=0,
            vip_add_talent_point_num=2,
            bought_talent_point_num=5,
            select_plan_index=0,
            passive_skill_plan=(PassiveSkillPlanProto(passive_skill_data=()),),
            version_num=6,
        )
        self._exec_sql(
            "INSERT INTO character_passive_skills(char_id, plan_blob, select_plan_index, updated_at) VALUES (?, ?, ?, ?)",
            (cid_stub, empty_stub.encode(), 0, 2000),
        )
        self._exec_sql(
            "INSERT INTO character_passive_plans(char_id, active_plan, plans_json) VALUES (?, ?, ?)",
            (cid_stub, 1, '{"0": {}, "1": {"1002": 2, "6000": 3}, "2": {}}'),
        )
        adopted = self.outer.get_passive_skills(cid_stub)
        self.assertEqual(adopted.vip_add_talent_point_num, 2)
        self.assertEqual(adopted.bought_talent_point_num, 5)
        self.assertEqual(adopted.version_num, 6)
        self.assertEqual(adopted.select_plan_index, 1)
        self.assertEqual(self.tree.active_modifiers(cid_stub), {"shield_hp": 30.0})
        self.assertEqual(self.tree.get_plans(cid_stub)[1][1], {1002: 2, 6000: 3})

        # Case E: Explicit empty save via unified API clears BOTH tables so empty state persists.
        self.outer.save_passive_skills(cid_stub, empty_stub)
        self.assertEqual(self.outer.get_passive_skills(cid_stub), empty_stub)
        self.assertEqual(self.tree.active_modifiers(cid_stub), {})

    def test_04_outer_growth_saved_plans_take_actual_effect_in_battle(self) -> None:
        # Save two plans via LocalOuterGrowthService (protobuf path).
        plans_pb = PassiveSkillBinaryProto(
            level_add_talent_point_num=0,
            vip_add_talent_point_num=2,
            bought_talent_point_num=0,
            select_plan_index=0,
            passive_skill_plan=(
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=1000, talent_point=5),  # +20% attack_pct
                        PassiveSkillSeriaDataProto(skill_id=1012, talent_point=3),  # +30 max_hp_flat
                        PassiveSkillSeriaDataProto(skill_id=9999, talent_point=4),  # unknown preserved
                    )
                ),
                PassiveSkillPlanProto(
                    passive_skill_data=(
                        PassiveSkillSeriaDataProto(skill_id=1001, talent_point=5),  # +20% defense_pct
                        PassiveSkillSeriaDataProto(skill_id=1002, talent_point=2),  # 30 shield_hp
                        PassiveSkillSeriaDataProto(skill_id=1003, talent_point=5),  # +15% move_speed_pct
                    )
                ),
            ),
        )
        self.outer.save_passive_skills(self.char_id, plans_pb)

        special = SpecialModeAssets(SPECIAL_PROFILES)
        ground = special.grounds.get(501) or BattleGround.load(
            COLLISION_PATH, map_id=1, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE
        )
        layout = BattleWorldLayout.load(WORLD_PATH, COLLISION_PATH)
        if layout.map_id != 501:
            layout = BattleWorldLayout(501, layout.objects, layout.policy, layout.source_sha256)

        # Battle session 1 reads plan 0 via PassiveSkillTreeService.active_modifiers (same path as gateway).
        mods0 = self.tree.active_modifiers(self.char_id)
        sess0 = LocalBattleSession(
            CharacterRecord(char_id=self.char_id, char_name="HeroPlan0", sex=1, level=20),
            map_id=501,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=1,
            special_assets=special,
            enable_bot=False,
            passive_modifiers=mods0,
        )
        self.assertEqual(sess0.main_max_hp, 130)
        self.assertEqual(sess0.scale_outgoing_damage(20, 20_000), 24)  # 20 * 1.20
        sess0.close()

        # Switch to plan 1 -> new battle session receives defense/shield/speed modifiers.
        self.tree.switch_plan(self.char_id, 1)
        mods1 = self.tree.active_modifiers(self.char_id)
        sess1 = LocalBattleSession(
            CharacterRecord(char_id=self.char_id, char_name="HeroPlan1", sex=1, level=20),
            map_id=501,
            ground=ground,
            move_speed=9.0,
            world_layout=layout,
            world_pickups=True,
            harvest=True,
            gameplay=True,
            camp=1,
            special_assets=special,
            enable_bot=False,
            passive_modifiers=mods1,
        )
        self.assertEqual(sess1.main_max_hp, 100)
        self.assertEqual(sess1._suite_shield_hp, 30)
        self.assertAlmostEqual(sess1.effective_move_speed(20_000), 9.0 * 1.20 * 1.15, places=3)
        # Incoming 50 dmg -> 20% defense reduction = 40 -> 30 absorbed by shield -> 10 HP damage (100 -> 90).
        applied, hp_after = sess1.apply_incoming_damage(50, 20_000)
        self.assertEqual((applied, hp_after, sess1._suite_shield_hp), (10, 90, 0))
        sess1.close()

    def test_05_transaction_rollback_on_db_error_and_invalid_inputs(self) -> None:
        baseline = PassiveSkillBinaryProto(
            level_add_talent_point_num=0,
            vip_add_talent_point_num=1,
            bought_talent_point_num=0,
            select_plan_index=0,
            passive_skill_plan=(
                PassiveSkillPlanProto(
                    passive_skill_data=(PassiveSkillSeriaDataProto(skill_id=1000, talent_point=2),)
                ),
                PassiveSkillPlanProto(
                    passive_skill_data=(PassiveSkillSeriaDataProto(skill_id=1001, talent_point=3),)
                ),
                PassiveSkillPlanProto(passive_skill_data=()),
            ),
        )
        self.outer.save_passive_skills(self.char_id, baseline)

        # Invalid arguments must reject without mutating either table.
        with self.assertRaises(ValueError):
            self.tree.save_plan(self.char_id, -1, {1000: 1})
        with self.assertRaises(ValueError):
            self.tree.save_plan(self.char_id, 5, {1000: 1})
        with self.assertRaises(ValueError):
            self.tree.save_plan(self.char_id, 0, {-10: 1})
        with self.assertRaises(ValueError):
            self.tree.save_plan(self.char_id, 0, {1000: -2})
        with self.assertRaises(ValueError):
            self.tree.switch_plan(self.char_id, 9)
        self.assertEqual(self.outer.get_passive_skills(self.char_id), baseline)

        # Install a SQLite trigger that aborts writes to character_passive_plans (second table in dual-write).
        self._exec_sql(
            """CREATE TRIGGER fail_plans_mirror
               BEFORE UPDATE ON character_passive_plans
               BEGIN
                   SELECT RAISE(ABORT, 'simulated_mirror_failure');
               END"""
        )
        try:
            mutated = PassiveSkillBinaryProto(
                level_add_talent_point_num=0,
                vip_add_talent_point_num=3,
                bought_talent_point_num=9,
                select_plan_index=1,
                passive_skill_plan=(
                    PassiveSkillPlanProto(
                        passive_skill_data=(PassiveSkillSeriaDataProto(skill_id=1012, talent_point=5),)
                    ),
                    PassiveSkillPlanProto(passive_skill_data=()),
                ),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                self.outer.save_passive_skills(self.char_id, mutated)
            with self.assertRaises(sqlite3.IntegrityError):
                self.tree.save_plan(self.char_id, 0, {1012: 5})
            with self.assertRaises(sqlite3.IntegrityError):
                self.tree.switch_plan(self.char_id, 1)
        finally:
            self._exec_sql("DROP TRIGGER IF EXISTS fail_plans_mirror")

        # BOTH tables must remain exactly at baseline (no split-brain partial write!).
        prow = self._exec_sql(
            "SELECT plan_blob, select_plan_index FROM character_passive_skills WHERE char_id=?",
            (self.char_id,),
        )[0]
        jrow = self._exec_sql(
            "SELECT active_plan, plans_json FROM character_passive_plans WHERE char_id=?",
            (self.char_id,),
        )[0]
        self.assertEqual(PassiveSkillBinaryProto.decode(bytes(prow[0])), baseline)
        self.assertEqual(prow[1], 0)
        self.assertEqual(jrow[0], 0)
        self.assertIn('"1000": 2', jrow[1])
        self.assertNotIn('"1012"', jrow[1])

    def test_edit_preserves_opaque_entries_until_explicit_removal(self):
        self.tree.save_plan(self.char_id, 0, {1003: 2, 9999: 4})
        self.tree.save_plan(self.char_id, 0, {1001: 1})
        self.assertEqual(self.tree.get_plans(self.char_id)[1][0], {1001: 1, 9999: 4})
        self.tree.save_plan(self.char_id, 0, {9999: 0})
        self.assertEqual(self.tree.get_plans(self.char_id)[1][0], {})

    def test_invalid_selection_and_duplicate_bonuses(self):
        skill = PassiveSkillSeriaDataProto(1001, 3)
        plan = PassiveSkillPlanProto((skill, skill))
        data = PassiveSkillBinaryProto(select_plan_index=0, passive_skill_plan=(plan,))
        self.outer.save_passive_skills(self.char_id, data)
        self.assertEqual(self.tree.active_modifiers(self.char_id), {"defense_pct": 0.12})
        with self.assertRaises(ValueError):
            self.outer.save_passive_skills(self.char_id, PassiveSkillBinaryProto(
                select_plan_index=3, passive_skill_plan=(plan,)))
        self.assertEqual(self.outer.get_passive_skills(self.char_id), data)

    def test_06_dual_entry_import_hygiene(self) -> None:
        self.assertEqual(len(PASSIVE_TALENT_EFFECTS), 13)
        cmd = [
            sys.executable,
            "-B",
            "-c",
            (
                "import myhero_passive_skill_store as s, myhero_outer_growth_service as o, "
                "myhero_wave17_systems as w; "
                "assert s.level_talent_points(89) == 0 and s.vip_talent_points(7) == 3"
            ),
        ]
        res = subprocess.run(cmd, cwd=str(ROOT / "server"), capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
