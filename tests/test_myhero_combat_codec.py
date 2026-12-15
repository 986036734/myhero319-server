"""Unit tests for server/myhero_combat_codec.py and binary anchor verification."""

from __future__ import annotations

import struct
import unittest
from pathlib import Path

from server.myhero_combat_codec import (
    ACTOR_KIND_CHARACTER,
    ACTOR_KIND_NPC,
    CHARACTER_ATTR_FAMILY,
    CHARACTER_DIE_LENGTH,
    CHARACTER_HP_SYNC_LENGTH,
    CMD_C2S_SKILL_RELEASE,
    CMD_S2C_CHARACTER_DIE,
    CMD_S2C_CHARACTER_HP_SYNC,
    CMD_S2C_FRESH_USER_POS,
    CMD_S2C_KILL_NOTIFY,
    CMD_S2C_SKILL_ATTACK_RESULT,
    CMD_S2C_START_MISSILE,
    CMD_S2C_START_XULI_SKILL,
    CMD_S2C_USER_RELIVE_FLAG,
    COMBAT_FAMILY,
    DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
    FRESH_USER_POS_LENGTH,
    KILL_NOTIFY_LENGTH,
    SCENE_FAMILY,
    USER_RELIVE_FLAG_LENGTH,
    AttackResultEntry,
    CharacterDieFrame,
    CharacterHpSyncFrame,
    CombatCodecError,
    FreshUserPosFrame,
    KillNotifyFrame,
    SkillAttackResultFrame,
    SkillReleaseRequest,
    SkillReleaseTarget,
    StartMissileFrame,
    StartXuliSkillFrame,
    UserReliveFlagFrame,
    build_attack_result,
    build_melee_hit_sequence,
    is_attack_outcome_applied,
    spawn_hp_fields,
)
from tools import recover_myhero_combat_protocol as verifier


class CombatCodecTest(unittest.TestCase):
    def test_attack_outcome_filter_mirrors_client_branching(self) -> None:
        # 0x100da20f: test cl, 0xa (skip) -> 0x100da214: test cl, 4 (apply) -> 0x100da219: cmp cx, 0
        self.assertTrue(is_attack_outcome_applied(0x0000))
        self.assertTrue(is_attack_outcome_applied(0x0004))
        self.assertTrue(is_attack_outcome_applied(0x0104))
        self.assertFalse(is_attack_outcome_applied(0x0002))
        self.assertFalse(is_attack_outcome_applied(0x0008))
        self.assertFalse(is_attack_outcome_applied(0x000E))  # skip bit wins over force bit
        self.assertFalse(is_attack_outcome_applied(0x0001))
        self.assertFalse(is_attack_outcome_applied(0x0010))
        with self.assertRaises(CombatCodecError):
            is_attack_outcome_applied(-1)
        with self.assertRaises(CombatCodecError):
            is_attack_outcome_applied(0x10000)

    def test_c2s_08_01_skill_release_exact_wire_layout(self) -> None:
        req = SkillReleaseRequest(
            skill_id=DEFAULT_WARRIOR_BASIC_ATTACK_SKILL_ID,
            skill_level=1,
            origin_x=-34.5,
            origin_z=12.25,
            targets=(
                SkillReleaseTarget(target_id=1879048193, actor_kind=ACTOR_KIND_CHARACTER),
                SkillReleaseTarget(target_id=99, actor_kind=ACTOR_KIND_NPC),
            ),
        )
        raw = req.encode()
        self.assertEqual(len(raw), 14 + 5 * 2)
        self.assertEqual(raw[0], COMBAT_FAMILY)
        self.assertEqual(raw[1], CMD_C2S_SKILL_RELEASE)
        self.assertEqual(struct.unpack_from("<H", raw, 2)[0], 3)
        self.assertEqual(raw[4], 1)
        self.assertEqual(req.u8_at_04, 1)
        self.assertAlmostEqual(struct.unpack_from("<f", raw, 5)[0], -34.5, places=5)
        self.assertAlmostEqual(struct.unpack_from("<f", raw, 9)[0], 12.25, places=5)
        self.assertEqual(raw[0x0D], 2)
        self.assertEqual(struct.unpack_from("<IB", raw, 0x0E), (1879048193, 1))
        self.assertEqual(struct.unpack_from("<IB", raw, 0x13), (99, 2))

        decoded = SkillReleaseRequest.decode(raw)
        self.assertEqual(decoded, req)
        self.assertEqual(decoded.target_ids(), (1879048193, 99))

        with self.assertRaises(CombatCodecError):
            SkillReleaseRequest.decode(raw[:-1])

    def test_s2c_08_02_skill_attack_result_exact_wire_layout_and_unknown_preservation(self) -> None:
        frame = SkillAttackResultFrame(
            attacker_id=1879048193,
            skill_id=3,
            skill_level=1,
            origin_x=-34.0,
            origin_z=0.5,
            attacker_kind=ACTOR_KIND_CHARACTER,
            u8_at_12=0x5A,
            targets=(
                AttackResultEntry(target_id=1, actor_kind=1, u32_at_05=0xDEADBEEF, outcome_flags=0),
                AttackResultEntry(target_id=2, actor_kind=1, u32_at_05=73, outcome_flags=0x0002),
                AttackResultEntry(target_id=3, actor_kind=1, u32_at_05=0, outcome_flags=0x0004),
            ),
        )
        raw = frame.encode()
        self.assertEqual(len(raw), 20 + 11 * 3)
        self.assertEqual(raw[0], COMBAT_FAMILY)
        self.assertEqual(raw[1], CMD_S2C_SKILL_ATTACK_RESULT)
        self.assertEqual(struct.unpack_from("<I", raw, 2)[0], 1879048193)
        self.assertEqual(raw[6], 1)
        self.assertEqual(struct.unpack_from("<H", raw, 7)[0], 3)
        self.assertEqual(raw[9], 1)
        self.assertEqual(raw[0x12], 0x5A)
        self.assertEqual(raw[0x13], 3)
        self.assertEqual(struct.unpack_from("<IBIH", raw, 0x14), (1, 1, 0xDEADBEEF, 0))

        decoded = SkillAttackResultFrame.decode(raw)
        self.assertEqual(decoded, frame)
        self.assertEqual(decoded.hit_targets(), (1, 3))

        with self.assertRaises(CombatCodecError):
            SkillAttackResultFrame.decode(raw + b"\x00")

    def test_s2c_07_02_character_hp_sync_exact_wire_layout(self) -> None:
        frame = CharacterHpSyncFrame(char_id=1, max_hp=100, current_hp=27)
        raw = frame.encode()
        self.assertEqual(len(raw), CHARACTER_HP_SYNC_LENGTH)
        self.assertEqual(raw, struct.pack("<BBIII", CHARACTER_ATTR_FAMILY, CMD_S2C_CHARACTER_HP_SYNC, 1, 100, 27))
        self.assertEqual(CharacterHpSyncFrame.decode(raw), frame)

        # Zero current_hp is valid (lethal hit), but zero max_hp must be rejected (unguarded fdivr)
        lethal = CharacterHpSyncFrame(char_id=1879048193, max_hp=100, current_hp=0)
        self.assertEqual(CharacterHpSyncFrame.decode(lethal.encode()), lethal)
        with self.assertRaises(CombatCodecError):
            CharacterHpSyncFrame(char_id=1, max_hp=0, current_hp=0).encode()
        with self.assertRaises(CombatCodecError):
            CharacterHpSyncFrame.decode(struct.pack("<BBIII", 0x07, 0x02, 1, 0, 0))
        with self.assertRaises(CombatCodecError):
            CharacterHpSyncFrame.decode(raw[:-1])

    def test_s2c_04_15_character_die_exact_wire_layout(self) -> None:
        frame = CharacterDieFrame(char_id=1, relive_time_sec=5)
        raw = frame.encode()
        self.assertEqual(len(raw), CHARACTER_DIE_LENGTH)
        self.assertEqual(raw, struct.pack("<BBIH", SCENE_FAMILY, CMD_S2C_CHARACTER_DIE, 1, 5))
        self.assertEqual(CharacterDieFrame.decode(raw), frame)
        with self.assertRaises(CombatCodecError):
            CharacterDieFrame.decode(raw + b"\x00")

    def test_s2c_04_4d_kill_notify_exact_wire_layout(self) -> None:
        frame = KillNotifyFrame(killer_id=1879048193, victim_id=1, u8_at_0a=1, kill_skill_id=3)
        raw = frame.encode()
        self.assertEqual(len(raw), KILL_NOTIFY_LENGTH)
        self.assertEqual(
            raw,
            struct.pack("<BBIIBI", SCENE_FAMILY, CMD_S2C_KILL_NOTIFY, 1879048193, 1, 1, 3),
        )
        self.assertEqual(KillNotifyFrame.decode(raw), frame)
        with self.assertRaises(CombatCodecError):
            KillNotifyFrame.decode(raw[:-1])

    def test_s2c_04_1c_and_04_21_relive_frames(self) -> None:
        relive = UserReliveFlagFrame(char_id=1)
        raw_relive = relive.encode()
        self.assertEqual(len(raw_relive), USER_RELIVE_FLAG_LENGTH)
        self.assertEqual(raw_relive, struct.pack("<BBI", SCENE_FAMILY, CMD_S2C_USER_RELIVE_FLAG, 1))
        self.assertEqual(UserReliveFlagFrame.decode(raw_relive), relive)

        pos = FreshUserPosFrame(char_id=1, pos_x=-34.0, pos_z=2.5)
        raw_pos = pos.encode()
        self.assertEqual(len(raw_pos), FRESH_USER_POS_LENGTH)
        self.assertEqual(
            raw_pos,
            struct.pack("<BBIff", SCENE_FAMILY, CMD_S2C_FRESH_USER_POS, 1, -34.0, 2.5),
        )
        self.assertEqual(FreshUserPosFrame.decode(raw_pos), pos)

    def test_s2c_08_17_and_08_19_roundtrip(self) -> None:
        xuli = StartXuliSkillFrame(attacker_id=1879048193, skill_id=4, skill_level=1)
        raw_xuli = xuli.encode()
        self.assertEqual(len(raw_xuli), 10)
        self.assertEqual(raw_xuli[:2], bytes([COMBAT_FAMILY, CMD_S2C_START_XULI_SKILL]))
        self.assertEqual(StartXuliSkillFrame.decode(raw_xuli), xuli)

        missile = StartMissileFrame(
            attacker_id=1879048193,
            skill_id=11,
            origin=(1.0, 2.0, 3.0),
            target_positions=((4.0, 5.0, 6.0), (7.0, 8.0, 9.0)),
            u8_at_0a=2,
        )
        raw_missile = missile.encode()
        self.assertEqual(len(raw_missile), 24 + 12 * 2)
        self.assertEqual(raw_missile[:2], bytes([COMBAT_FAMILY, CMD_S2C_START_MISSILE]))
        self.assertEqual(StartMissileFrame.decode(raw_missile), missile)

    def test_build_melee_hit_sequence_nonlethal_and_lethal_ordering(self) -> None:
        # Non-lethal hit: S2C 08/02 followed by S2C 07/02 (never 04/01, never 04/15)
        nonlethal = build_melee_hit_sequence(
            attacker_id=1879048193,
            defender_id=1,
            new_hp=50,
            max_hp=100,
            origin=(-34.0, 0.0),
        )
        self.assertEqual(len(nonlethal), 2)
        self.assertEqual(nonlethal[0][:2], b"\x08\x02")
        self.assertEqual(nonlethal[1][:2], b"\x07\x02")
        self.assertEqual(CharacterHpSyncFrame.decode(nonlethal[1]).current_hp, 50)

        # Lethal hit without kill_notify: 08/02 -> 07/02 (hp=0) -> 04/15
        lethal_min = build_melee_hit_sequence(
            attacker_id=1879048193,
            defender_id=1,
            new_hp=0,
            max_hp=100,
            relive_time_sec=5,
            include_kill_notify=False,
        )
        self.assertEqual([f[:2] for f in lethal_min], [b"\x08\x02", b"\x07\x02", b"\x04\x15"])
        self.assertEqual(CharacterDieFrame.decode(lethal_min[2]).relive_time_sec, 5)

        # Lethal hit with kill_notify: 08/02 -> 07/02 -> 04/4d (BEFORE 04/15!) -> 04/15
        lethal_full = build_melee_hit_sequence(
            attacker_id=1879048193,
            defender_id=1,
            new_hp=0,
            max_hp=100,
            skill_id=3,
            relive_time_sec=5,
            include_kill_notify=True,
        )
        self.assertEqual([f[:2] for f in lethal_full], [b"\x08\x02", b"\x07\x02", b"\x04\x4d", b"\x04\x15"])
        kill_frame = KillNotifyFrame.decode(lethal_full[2])
        self.assertEqual((kill_frame.killer_id, kill_frame.victim_id, kill_frame.kill_skill_id), (1879048193, 1, 3))

        # Validation: new_hp > max_hp rejected
        with self.assertRaises(CombatCodecError):
            build_melee_hit_sequence(attacker_id=1, defender_id=2, new_hp=101, max_hp=100)

    def test_spawn_hp_fields_and_build_attack_result_compat(self) -> None:
        self.assertEqual(spawn_hp_fields(100, 100), {"u32_at_1f": 100, "u32_at_23": 100})
        with self.assertRaises(CombatCodecError):
            spawn_hp_fields(0, 0)
        atk = build_attack_result(1879048193, 3, [1])
        self.assertEqual(atk.hit_targets(), (1,))

    def test_static_dll_anchors_pass(self) -> None:
        dll = Path(verifier.DEFAULT_DLL)
        if not dll.exists():
            self.skipTest("EngineCore.dll not present")
        report = verifier.build_report(dll_path=dll)
        self.assertTrue(report["all_checks_passed"], report["dll_verification"]["instruction_anchors"])
        self.assertEqual(report["dll_verification"]["instruction_anchors"]["failed"], 0)
        self.assertEqual(
            report["attack_result_stride_audit"]["s2c_08_02_consumers"],
            ["0x10048823", "0x100da203"],
        )
        self.assertFalse(report["attack_result_stride_audit"]["entry_05_08_has_client_reader"])


if __name__ == "__main__":
    unittest.main()
