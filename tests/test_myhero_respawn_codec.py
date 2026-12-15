"""Unit tests for server/myhero_respawn_codec.py and binary anchor verification."""

from __future__ import annotations

import struct
import unittest
from pathlib import Path

from server.myhero_combat_codec import (
    CharacterDieFrame,
    CharacterHpSyncFrame,
    FreshUserPosFrame,
    UserReliveFlagFrame,
)
from server.myhero_respawn_codec import (
    ACTOR_KIND_CHARACTER,
    ACTOR_KIND_NPC,
    ADD_BUFF_LENGTH,
    ADD_BUFF_LIST_ENTRY_LENGTH,
    ADD_BUFF_LIST_HEADER_LENGTH,
    CMD_S2C_ADD_BUFF,
    CMD_S2C_ADD_BUFF_LIST,
    CMD_S2C_DEL_BUFF,
    COMBAT_FAMILY,
    DEL_BUFF_LENGTH,
    STATUS_ID_DEAD,
    AddBuffFrame,
    AddBuffListFrame,
    BuffEntry,
    DelBuffFrame,
    RespawnCodecError,
    build_dead_status_add,
    build_dead_status_remove,
    build_death_with_dead_status_sequence,
    build_respawn_sequence,
)
from tools import recover_myhero_respawn_protocol as verifier


class RespawnCodecTest(unittest.TestCase):
    def test_s2c_08_12_add_buff_exact_wire_layout_and_validation(self) -> None:
        frame = AddBuffFrame(
            obj_id=1,
            status_id=STATUS_ID_DEAD,
            caster_id=1879048193,
            obj_kind=ACTOR_KIND_CHARACTER,
            caster_kind=ACTOR_KIND_CHARACTER,
            u16_at_0e=0x1234,
        )
        raw = frame.encode()
        self.assertEqual(len(raw), ADD_BUFF_LENGTH)
        self.assertEqual(
            raw,
            struct.pack(
                "<BBIBHIBH",
                COMBAT_FAMILY,
                CMD_S2C_ADD_BUFF,
                1,
                ACTOR_KIND_CHARACTER,
                STATUS_ID_DEAD,
                1879048193,
                ACTOR_KIND_CHARACTER,
                0x1234,
            ),
        )
        self.assertEqual(AddBuffFrame.decode(raw), frame)

        # Exact-length and field validation
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame.decode(raw[:-1])
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame.decode(raw + b"\x00")
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame.decode(b"\x08\x09" + raw[2:])
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame(obj_id=1, status_id=2, caster_id=1, obj_kind=3).encode()
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame(obj_id=1, status_id=2, caster_id=1, caster_kind=0).encode()
        with self.assertRaises(RespawnCodecError):
            AddBuffFrame(obj_id=1, status_id=0x10000, caster_id=1).encode()

    def test_s2c_08_11_add_buff_list_exact_wire_layout_and_stride(self) -> None:
        frame = AddBuffListFrame(
            obj_id=42,
            obj_kind=ACTOR_KIND_CHARACTER,
            entries=(
                BuffEntry(
                    status_id=STATUS_ID_DEAD,
                    caster_id=1879048193,
                    caster_kind=ACTOR_KIND_CHARACTER,
                    u16_at_07=0x0000,
                ),
                BuffEntry(
                    status_id=0x0003,
                    caster_id=99,
                    caster_kind=ACTOR_KIND_NPC,
                    u16_at_07=0x00AA,
                ),
            ),
        )
        raw = frame.encode()
        self.assertEqual(
            len(raw), ADD_BUFF_LIST_HEADER_LENGTH + 2 * ADD_BUFF_LIST_ENTRY_LENGTH
        )
        self.assertEqual(raw[0], COMBAT_FAMILY)
        self.assertEqual(raw[1], CMD_S2C_ADD_BUFF_LIST)
        self.assertEqual(struct.unpack_from("<IBH", raw, 2), (42, ACTOR_KIND_CHARACTER, 2))
        self.assertEqual(
            struct.unpack_from("<HIBH", raw, 9),
            (STATUS_ID_DEAD, 1879048193, ACTOR_KIND_CHARACTER, 0),
        )
        self.assertEqual(
            struct.unpack_from("<HIBH", raw, 18),
            (3, 99, ACTOR_KIND_NPC, 0x00AA),
        )
        self.assertEqual(AddBuffListFrame.decode(raw), frame)

        # Empty list is valid (9 bytes)
        empty = AddBuffListFrame(obj_id=42)
        self.assertEqual(len(empty.encode()), ADD_BUFF_LIST_HEADER_LENGTH)
        self.assertEqual(AddBuffListFrame.decode(empty.encode()), empty)

        # Length mismatch rejected
        with self.assertRaises(RespawnCodecError):
            AddBuffListFrame.decode(raw[:-1])
        with self.assertRaises(RespawnCodecError):
            AddBuffListFrame.decode(raw + b"\x00")

    def test_s2c_08_09_del_buff_exact_wire_layout_and_validation(self) -> None:
        frame = DelBuffFrame(
            obj_id=1,
            status_id=STATUS_ID_DEAD,
            obj_kind=ACTOR_KIND_CHARACTER,
            skip_end_effect_flag=0,
        )
        raw = frame.encode()
        self.assertEqual(len(raw), DEL_BUFF_LENGTH)
        self.assertEqual(
            raw,
            struct.pack(
                "<BBIBHB",
                COMBAT_FAMILY,
                CMD_S2C_DEL_BUFF,
                1,
                ACTOR_KIND_CHARACTER,
                STATUS_ID_DEAD,
                0,
            ),
        )
        self.assertEqual(DelBuffFrame.decode(raw), frame)

        # Non-zero skip_end_effect_flag preserved verbatim
        skip = DelBuffFrame(obj_id=1879048193, status_id=2, skip_end_effect_flag=1)
        self.assertEqual(DelBuffFrame.decode(skip.encode()), skip)

        with self.assertRaises(RespawnCodecError):
            DelBuffFrame.decode(raw[:-1])
        with self.assertRaises(RespawnCodecError):
            DelBuffFrame.decode(raw + b"\x00")
        with self.assertRaises(RespawnCodecError):
            DelBuffFrame(obj_id=1, status_id=2, obj_kind=9).encode()
        with self.assertRaises(RespawnCodecError):
            DelBuffFrame(obj_id=1, status_id=2, skip_end_effect_flag=256).encode()

    def test_dead_status_helpers_and_death_sequence_order(self) -> None:
        add_self = build_dead_status_add(1)
        self.assertEqual((add_self.obj_id, add_self.status_id, add_self.caster_id), (1, 2, 1))
        rem = build_dead_status_remove(1)
        self.assertEqual((rem.obj_id, rem.status_id, rem.skip_end_effect_flag), (1, 2, 0))

        # Without max_hp: 04/15 -> 08/12 (status_id=2)
        seq_min = build_death_with_dead_status_sequence(char_id=1, relive_time_sec=5, caster_id=1879048193)
        self.assertEqual([f[:2] for f in seq_min], [b"\x04\x15", b"\x08\x12"])
        self.assertEqual(CharacterDieFrame.decode(seq_min[0]).relive_time_sec, 5)
        self.assertEqual(AddBuffFrame.decode(seq_min[1]).status_id, STATUS_ID_DEAD)

        # With max_hp: 07/02 (hp=0) -> 04/15 -> 08/12 (status_id=2)
        seq_full = build_death_with_dead_status_sequence(
            char_id=1, relive_time_sec=5, caster_id=1879048193, max_hp=100
        )
        self.assertEqual([f[:2] for f in seq_full], [b"\x07\x02", b"\x04\x15", b"\x08\x12"])
        self.assertEqual(CharacterHpSyncFrame.decode(seq_full[0]).current_hp, 0)

    def test_build_respawn_sequence_order_and_guards(self) -> None:
        # Full canonical respawn order: 07/02 -> 04/1c -> 04/21 -> 08/09 (status_id=2)
        seq = build_respawn_sequence(
            char_id=1,
            max_hp=100,
            pos_x=-34.0,
            pos_z=2.5,
        )
        self.assertEqual(
            [f[:2] for f in seq],
            [b"\x07\x02", b"\x04\x1c", b"\x04\x21", b"\x08\x09"],
        )
        hp = CharacterHpSyncFrame.decode(seq[0])
        flag = UserReliveFlagFrame.decode(seq[1])
        pos = FreshUserPosFrame.decode(seq[2])
        del_buff = DelBuffFrame.decode(seq[3])
        self.assertEqual((hp.char_id, hp.max_hp, hp.current_hp), (1, 100, 100))
        self.assertEqual(flag.char_id, 1)
        self.assertEqual((pos.char_id, pos.pos_x, pos.pos_z), (1, -34.0, 2.5))
        self.assertEqual(
            (del_buff.obj_id, del_buff.obj_kind, del_buff.status_id, del_buff.skip_end_effect_flag),
            (1, ACTOR_KIND_CHARACTER, STATUS_ID_DEAD, 0),
        )

        # Optional include_relive_flag=False omits 04/1c while keeping 07/02 -> 04/21 -> 08/09
        seq_no_flag = build_respawn_sequence(
            char_id=1879048193,
            max_hp=120,
            current_hp=80,
            pos_x=10.0,
            pos_z=-5.0,
            include_relive_flag=False,
        )
        self.assertEqual([f[:2] for f in seq_no_flag], [b"\x07\x02", b"\x04\x21", b"\x08\x09"])
        self.assertEqual(CharacterHpSyncFrame.decode(seq_no_flag[0]).current_hp, 80)

        # Invalid HP values rejected
        with self.assertRaises(RespawnCodecError):
            build_respawn_sequence(char_id=1, max_hp=0, pos_x=0.0, pos_z=0.0)
        with self.assertRaises(RespawnCodecError):
            build_respawn_sequence(char_id=1, max_hp=100, current_hp=0, pos_x=0.0, pos_z=0.0)
        with self.assertRaises(RespawnCodecError):
            build_respawn_sequence(char_id=1, max_hp=100, current_hp=101, pos_x=0.0, pos_z=0.0)

    def test_static_dll_respawn_anchors_pass(self) -> None:
        dll = Path(verifier.DEFAULT_DLL)
        if not dll.exists():
            self.skipTest("EngineCore.dll not present")
        report = verifier.build_report(dll_path=dll)
        self.assertTrue(report["all_checks_passed"], report["dll_verification"]["instruction_anchors"])
        self.assertEqual(report["dll_verification"]["instruction_anchors"]["failed"], 0)
        self.assertEqual(
            report["relive_call_site_audit"]["character_relive_vcall_sites"],
            ["0x10220004"],
        )
        self.assertEqual(
            report["relive_call_site_audit"]["unrelated_vtable_2f0_sites"],
            ["0x103c7ea5", "0x103c7eb6"],
        )
        self.assertEqual(
            report["relive_call_site_audit"]["direct_callers_of_Character_Relive_0x10222a60"],
            ["0x1029c8b2"],
        )
        self.assertFalse(report["c2s_relive_audit"]["c2s_relive_request_exists"])
        self.assertFalse(report["live_visual_verification_performed"])


if __name__ == "__main__":
    unittest.main()
