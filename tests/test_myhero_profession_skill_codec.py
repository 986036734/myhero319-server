"""Unit tests for server.myhero_profession_skill_codec (pure stdlib)."""

from __future__ import annotations

import struct
import unittest

from server.myhero_profession_skill_codec import (
    ACTOR_KIND_CHARACTER,
    ACTOR_KIND_NPC,
    AddStatusListFrame,
    AddStatusSingleFrame,
    KEY_STATUS_CATALOG,
    PROFESSION_CATALOG,
    ProfessionSkillCodecError,
    ReleaseMissileRequest,
    RemoveStatusFrame,
    SKILL_CATALOG,
    SKILL_TARGET_CATALOG,
    SkillEffectResultFrame,
    SkillEffectTargetEntry,
    SkillUseErrorCode,
    SkillUseErrorFrame,
    StartChargeSkillRequest,
    StatusEntry,
    get_profession_tier,
    is_ally_heal_skill,
    is_building_repair_skill,
    is_charge_skill,
    is_missile_skill,
)


class TestMyHeroProfessionSkillCodec(unittest.TestCase):
    def test_c2s_0816_start_charge_and_0818_release_missile(self) -> None:
        chg = StartChargeSkillRequest(skill_id=6)
        chg_wire = chg.encode()
        self.assertEqual(chg_wire, struct.pack("<BBH", 0x08, 0x16, 6))
        self.assertEqual(StartChargeSkillRequest.decode(chg_wire), chg)

        mis = ReleaseMissileRequest(
            skill_id=26,
            skill_level=1,
            has_locked_target=True,
            origin_x=1.5,
            origin_y=20.0,
            origin_z=-3.25,
            target_positions=((10.0, 20.0, 5.0), (12.0, 20.0, 6.0)),
        )
        mis_wire = mis.encode()
        self.assertEqual(len(mis_wire), 19 + 2 * 12)
        dec = ReleaseMissileRequest.decode(mis_wire)
        self.assertEqual(dec.skill_id, 26)
        self.assertEqual(dec.skill_level, 1)
        self.assertTrue(dec.has_locked_target)
        self.assertAlmostEqual(dec.origin_x, 1.5, places=5)
        self.assertEqual(len(dec.target_positions), 2)
        self.assertAlmostEqual(dec.target_positions[1][0], 12.0, places=5)

    def test_s2c_status_0809_0811_0812_exact_wire(self) -> None:
        rem = RemoveStatusFrame(actor_id=10001, actor_kind=ACTOR_KIND_CHARACTER, status_id=338, u8_at_09=1)
        rem_wire = rem.encode()
        self.assertEqual(rem_wire, struct.pack("<BBIBHB", 0x08, 0x09, 10001, 1, 338, 1))
        self.assertEqual(RemoveStatusFrame.decode(rem_wire), rem)

        e1 = StatusEntry(status_id=304, caster_id=7, caster_kind=1, u16_at_07=0)
        e2 = StatusEntry(status_id=343, caster_id=8, caster_kind=2, u16_at_07=5)
        lst = AddStatusListFrame(actor_id=10001, actor_kind=ACTOR_KIND_CHARACTER, entries=(e1, e2))
        lst_wire = lst.encode()
        self.assertEqual(len(lst_wire), 9 + 2 * 9)
        self.assertEqual(AddStatusListFrame.decode(lst_wire), lst)

        single = AddStatusSingleFrame(actor_id=9001, actor_kind=ACTOR_KIND_NPC, entry=e1)
        single_wire = single.encode()
        self.assertEqual(len(single_wire), 16)
        self.assertEqual(AddStatusSingleFrame.decode(single_wire), single)

    def test_s2c_0813_skill_error_and_0822_skill_effect_result(self) -> None:
        err = SkillUseErrorFrame(skill_id=38, error_code=SkillUseErrorCode.LOCK_SKILL_NO_TARGET)
        err_wire = err.encode()
        self.assertEqual(err_wire, struct.pack("<BBHB", 0x08, 0x13, 38, 8))
        self.assertEqual(SkillUseErrorFrame.decode(err_wire), err)

        t1 = SkillEffectTargetEntry(target_id=10002, target_kind=ACTOR_KIND_CHARACTER, outcome_u16=1)
        t2 = SkillEffectTargetEntry(
            target_id=10003,
            target_kind=ACTOR_KIND_CHARACTER,
            outcome_u16=2,
            unread_bytes_05=b"\x01\x02\x03\x04",
            unread_bytes_0b=b"\xaa" * 9,
        )
        res = SkillEffectResultFrame(
            caster_id=10001,
            caster_kind=ACTOR_KIND_CHARACTER,
            skill_id=10,
            skill_level=1,
            targets=(t1, t2),
        )
        res_wire = res.encode()
        self.assertEqual(len(res_wire), 11 + 2 * 20)
        self.assertEqual(SkillEffectResultFrame.decode(res_wire), res)

    def test_profession_skill_catalog_invariants(self) -> None:
        self.assertEqual(len(PROFESSION_CATALOG), 17)
        self.assertEqual(len(SKILL_CATALOG), 28)
        self.assertEqual(len(SKILL_TARGET_CATALOG), 15)
        self.assertEqual(len(KEY_STATUS_CATALOG), 14)

        # Every referenced skill exists in SKILL_CATALOG and target rule exists in SKILL_TARGET_CATALOG
        for p in PROFESSION_CATALOG.values():
            for sid in p.unique_skill_ids:
                self.assertIn(sid, SKILL_CATALOG)
                self.assertIn(SKILL_CATALOG[sid].target_rule_id, SKILL_TARGET_CATALOG)

        # Priest L1 healing & Worker L1 building repair & Archer/Mage missile/charge flags
        priest = get_profession_tier(6, 1)
        self.assertEqual(priest.equip_slots, ((129, 14),))
        self.assertEqual(priest.unique_skill_ids, (8, 38, 10))
        self.assertTrue(is_ally_heal_skill(38))
        self.assertTrue(is_ally_heal_skill(10))
        self.assertFalse(is_ally_heal_skill(39))  # Dark Priest life drain targets enemies

        worker = get_profession_tier(2, 1)
        self.assertEqual(worker.equip_slots, ((129, 10),))
        self.assertTrue(is_building_repair_skill(15))

        warrior = get_profession_tier(3, 1)
        self.assertEqual(warrior.equip_slots, ((129, 11), (130, 20)))
        self.assertTrue(is_charge_skill(4))
        self.assertFalse(is_charge_skill(3))

        self.assertTrue(is_missile_skill(5))
        self.assertTrue(is_missile_skill(27))
        self.assertFalse(is_missile_skill(7))

    def test_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(ProfessionSkillCodecError):
            StartChargeSkillRequest.decode(b"\x08\x16\x01")
        with self.assertRaises(ProfessionSkillCodecError):
            ReleaseMissileRequest.decode(struct.pack("<BBHBBBfff", 0x08, 0x18, 5, 1, 0, 2, 0.0, 0.0, 0.0))
        with self.assertRaises(ProfessionSkillCodecError):
            AddStatusListFrame.decode(struct.pack("<BBIBH", 0x08, 0x11, 1, 1, 1) + b"\x00" * 4)
        with self.assertRaises(ProfessionSkillCodecError):
            SkillEffectResultFrame.decode(struct.pack("<BBIBHBB", 0x08, 0x22, 1, 1, 10, 1, 1) + b"\x00" * 5)
        with self.assertRaises(ProfessionSkillCodecError):
            get_profession_tier(99, 1)


if __name__ == "__main__":
    unittest.main()
