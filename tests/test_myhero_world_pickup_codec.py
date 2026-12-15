"""Unit & static-anchor tests for ground weapon spawn & E-key pickup codec.

NOTE: These tests verify pure-stdlib wire byte encoding/decoding, boundary checks,
TBL32->loadout preset correspondence, and static PE/Capstone/TBL32 anchors ONLY.
They do NOT execute the game binary/Flash client and do NOT claim live runtime integration.
"""

from __future__ import annotations

import math
from pathlib import Path
import struct
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from server.myhero_loadout_codec import (  # noqa: E402
    EQUIP_POS_LEFT_SHIELD,
    EQUIP_POS_RIGHT_WEAPON,
    VILLAGER_L1_PRESET,
    WARRIOR_L1_PRESET,
    WORKER_L1_PRESET,
    decode_actor_equip_sync,
    decode_profession_sync,
    decode_skill_list_sync,
    decode_skill_remove,
)
from server.myhero_world_pickup_codec import (  # noqa: E402
    ADD_NON_CHAR_FLAG_HIDDEN_BUILDING_SPAWN,
    ADD_NON_CHAR_FLAG_VISIBLE_GROUND,
    AXE_WORKER_SPEC,
    AddNonCharacterCommand,
    AttachBuildingWeaponCommand,
    CarryPickupRequestCommand,
    LONGSWORD_WARRIOR_SPEC,
    OBJECT_KIND_NON_CHARACTER,
    SEPARATE_Q_SWITCH_COMMAND,
    SEPARATE_Q_SWITCH_FAMILY,
    SEPARATE_Q_SWITCH_LEN,
    VK_PICKUP_E,
    VK_PICKUP_X,
    VK_SEPARATE_Q,
    VK_SEPARATE_V,
    WorldPickupCodecError,
    build_weapon_pickup_transition_plan,
    decode_add_non_character,
    decode_attach_building_weapon,
    decode_carry_pickup_request,
    decode_pickup_carry_release,
    decode_remove_non_character,
    encode_add_non_character,
    encode_attach_building_weapon,
    encode_carry_pickup_request,
    encode_pickup_carry_release,
    encode_remove_non_character,
    make_visible_ground_weapon_spawn,
    resolve_ground_weapon_spec,
)
from tools.recover_myhero_world_pickup_protocol import (  # noqa: E402
    EXPECTED_DLL_SHA256,
    verify_static_anchors,
)


class TestWorldPickupCodec(unittest.TestCase):
    def test_s2c_04_18_add_non_character_roundtrip_and_exact_bytes(self) -> None:
        frame = make_visible_ground_weapon_spawn(
            obj_id=0x11223344,
            item_base_id=11,
            x=12.5,
            z=24.25,
            camp_type=2,
        )
        self.assertEqual(len(frame), 19)
        self.assertEqual(frame[:2], b"\x04\x18")
        self.assertEqual(frame[2], ADD_NON_CHAR_FLAG_VISIBLE_GROUND)
        self.assertEqual(struct.unpack_from("<I", frame, 3)[0], 0x11223344)
        self.assertEqual(struct.unpack_from("<H", frame, 7)[0], 11)
        self.assertEqual(struct.unpack_from("<ff", frame, 9), (12.5, 24.25))
        self.assertEqual(frame[17], 0)
        self.assertEqual(frame[18], 2)

        decoded = decode_add_non_character(frame)
        self.assertEqual(decoded.obj_id, 0x11223344)
        self.assertEqual(decoded.item_base_id, 11)
        self.assertEqual(decoded.x, 12.5)
        self.assertEqual(decoded.z, 24.25)
        self.assertEqual(decoded.unknown_flag_02, 0)
        self.assertEqual(decoded.unknown_u8_11, 0)
        self.assertEqual(decoded.camp_type, 2)
        self.assertEqual(decoded.trailing, b"")
        self.assertEqual(decoded.encode(), frame)

    def test_s2c_04_18_hidden_flag_and_boundaries(self) -> None:
        hidden = encode_add_non_character(
            obj_id=55,
            item_base_id=10,
            x=-3.5,
            z=7.75,
            unknown_flag_02=ADD_NON_CHAR_FLAG_HIDDEN_BUILDING_SPAWN,
            unknown_u8_11=9,
            camp_type=1,
        )
        dec = decode_add_non_character(hidden)
        self.assertEqual(dec.unknown_flag_02, 1)
        self.assertEqual(dec.unknown_u8_11, 9)
        self.assertAlmostEqual(dec.x, -3.5, places=6)
        self.assertAlmostEqual(dec.z, 7.75, places=6)

        with self.assertRaises(WorldPickupCodecError):
            encode_add_non_character(obj_id=0, item_base_id=11, x=0.0, z=0.0)
        with self.assertRaises(WorldPickupCodecError):
            encode_add_non_character(obj_id=1, item_base_id=0, x=0.0, z=0.0)

        raw_zero = encode_add_non_character(
            obj_id=0, item_base_id=11, x=0.0, z=0.0, allow_zero_ids=True
        )
        with self.assertRaises(WorldPickupCodecError):
            decode_add_non_character(raw_zero)
        self.assertEqual(decode_add_non_character(raw_zero, allow_zero_ids=True).obj_id, 0)

        with self.assertRaises(WorldPickupCodecError):
            AddNonCharacterCommand(obj_id=True, item_base_id=11, x=0.0, z=0.0)  # type: ignore[arg-type]
        with self.assertRaises(WorldPickupCodecError):
            AddNonCharacterCommand(obj_id=1, item_base_id=11, x=math.nan, z=0.0)
        with self.assertRaises(WorldPickupCodecError):
            AddNonCharacterCommand(obj_id=1, item_base_id=11, x=1e40, z=0.0)
        with self.assertRaises(WorldPickupCodecError):
            AddNonCharacterCommand(obj_id=0x1_0000_0000, item_base_id=11, x=0.0, z=0.0)

        with self.assertRaises(WorldPickupCodecError):
            decode_add_non_character(hidden[:-1])
        with self.assertRaises(WorldPickupCodecError):
            decode_add_non_character(hidden + b"\xaa")
        dec_extra = decode_add_non_character(hidden + b"\xaa\xbb", allow_longer=True)
        self.assertEqual(dec_extra.trailing, b"\xaa\xbb")

    def test_c2s_04_10_s2c_04_19_04_2e_04_31_roundtrips_and_gates(self) -> None:
        req = encode_carry_pickup_request(obj_id=9001, obj_kind=OBJECT_KIND_NON_CHARACTER)
        self.assertEqual(req, bytes.fromhex("04102923000003"))
        dec_req = decode_carry_pickup_request(req)
        self.assertEqual(
            dec_req, CarryPickupRequestCommand(obj_id=9001, obj_kind=3, raw=req)
        )

        rem = encode_remove_non_character(obj_id=9001, delete_record_flag=1)
        self.assertEqual(rem, bytes.fromhex("04192923000001"))
        self.assertEqual(decode_remove_non_character(rem).delete_record_flag, 1)
        with self.assertRaises(WorldPickupCodecError):
            encode_remove_non_character(obj_id=9001, delete_record_flag=0)
        self.assertEqual(
            decode_remove_non_character(
                encode_remove_non_character(
                    9001, delete_record_flag=0, allow_zero_delete_flag=True
                )
            ).delete_record_flag,
            0,
        )

        rel = encode_pickup_carry_release(obj_id=9001, obj_kind=OBJECT_KIND_NON_CHARACTER)
        self.assertEqual(rel, bytes.fromhex("042e2923000003"))
        self.assertEqual(decode_pickup_carry_release(rel).obj_kind, 3)

        att = encode_attach_building_weapon(weapon_obj_id=9001, building_npc_id=11008)
        self.assertEqual(len(att), 10)
        dec_att = decode_attach_building_weapon(att)
        self.assertEqual(dec_att.weapon_obj_id, 9001)
        self.assertEqual(dec_att.building_npc_id, 11008)

        with self.assertRaises(WorldPickupCodecError):
            decode_carry_pickup_request(
                bytes([SEPARATE_Q_SWITCH_FAMILY, SEPARATE_Q_SWITCH_COMMAND])
            )
        self.assertEqual(
            (SEPARATE_Q_SWITCH_FAMILY, SEPARATE_Q_SWITCH_COMMAND, SEPARATE_Q_SWITCH_LEN),
            (0x08, 0x1C, 2),
        )
        self.assertEqual(
            (VK_PICKUP_E, VK_PICKUP_X, VK_SEPARATE_Q, VK_SEPARATE_V),
            (0x45, 0x58, 0x51, 0x56),
        )
        with self.assertRaises(WorldPickupCodecError):
            decode_pickup_carry_release(b"\x04\x2f\x01\x00\x00\x00\x03")
        with self.assertRaises(WorldPickupCodecError):
            AttachBuildingWeaponCommand.decode(att[:-1])

    def test_local_weapon_tbl32_mappings_and_loadout_reuse_order(self) -> None:
        sword_spec = resolve_ground_weapon_spec(11)
        self.assertIs(sword_spec, LONGSWORD_WARRIOR_SPEC)
        self.assertEqual(sword_spec.name, "长刀")
        self.assertEqual(sword_spec.objfile, "Wepon_changdao_Z_01.jbo")
        self.assertEqual(sword_spec.osmfile, "Wepon_changdao_Z_01.osm")
        self.assertEqual(sword_spec.equip_pos, EQUIP_POS_RIGHT_WEAPON)
        self.assertEqual(sword_spec.equip_pos, 129)
        self.assertEqual((sword_spec.profession_id, sword_spec.profession_level), (3, 1))
        self.assertEqual(sword_spec.loadout_preset, WARRIOR_L1_PRESET)

        axe_spec = resolve_ground_weapon_spec(10)
        self.assertIs(axe_spec, AXE_WORKER_SPEC)
        self.assertEqual(axe_spec.name, "斧头")
        self.assertEqual(axe_spec.objfile, "Wepon_futou_Z_01.jbo")
        self.assertEqual(axe_spec.osmfile, "Wepon_futou_Z_01.osm")
        self.assertEqual(axe_spec.equip_pos, EQUIP_POS_RIGHT_WEAPON)
        self.assertEqual((axe_spec.profession_id, axe_spec.profession_level), (2, 1))
        self.assertEqual(axe_spec.profession_pendant, "Jbo_worker_01.jbo")
        self.assertEqual(axe_spec.loadout_preset, WORKER_L1_PRESET)

        with self.assertRaises(WorldPickupCodecError):
            resolve_ground_weapon_spec(999)

        # Villager (2,) -> 长刀 (11) Warrior (3, 4)
        plan_warrior = build_weapon_pickup_transition_plan(
            char_id=1001,
            weapon_obj_id=7001,
            item_base_id=11,
            prev_skill_ids=VILLAGER_L1_PRESET.skill_ids,
            is_main_player=True,
            include_shield=False,
            include_pickup_unlock=True,
        )
        self.assertEqual(
            [s.frame[:2] for s in plan_warrior.steps],
            [
                b"\x04\x19",
                b"\x04\x2e",
                b"\x07\x0c",
                b"\x04\x24",
                b"\x08\x04",
                b"\x08\x03",
            ],
        )
        self.assertEqual(decode_remove_non_character(plan_warrior.frames[0]).obj_id, 7001)
        self.assertEqual(decode_pickup_carry_release(plan_warrior.frames[1]).obj_kind, 3)
        prof_w = decode_profession_sync(plan_warrior.frames[2])
        self.assertEqual((prof_w.char_id, prof_w.profession_id, prof_w.profession_level), (1001, 3, 1))
        eq_w = decode_actor_equip_sync(plan_warrior.frames[3])
        self.assertEqual([(e.equip_pos, e.item_base_id) for e in eq_w.items], [(129, 11)])
        self.assertEqual(decode_skill_remove(plan_warrior.frames[4]).skill_id, 2)
        sk_w = decode_skill_list_sync(plan_warrior.frames[5])
        self.assertEqual([(e.skill_id, e.skill_level) for e in sk_w.skills], [(3, 1), (4, 1)])

        # Warrior (3, 4) -> 斧头 (10) Worker (13, 14, 15)
        plan_worker = build_weapon_pickup_transition_plan(
            char_id=1001,
            weapon_obj_id=7002,
            item_base_id=10,
            prev_skill_ids=WARRIOR_L1_PRESET.skill_ids,
            is_main_player=True,
            include_shield=False,
            include_pickup_unlock=False,
        )
        self.assertEqual(
            [s.frame[:2] for s in plan_worker.steps],
            [
                b"\x04\x19",
                b"\x07\x0c",
                b"\x04\x24",
                b"\x08\x04",
                b"\x08\x04",
                b"\x08\x03",
            ],
        )
        prof_wk = decode_profession_sync(plan_worker.frames[1])
        self.assertEqual((prof_wk.char_id, prof_wk.profession_id, prof_wk.profession_level), (1001, 2, 1))
        eq_wk = decode_actor_equip_sync(plan_worker.frames[2])
        self.assertEqual([(e.equip_pos, e.item_base_id) for e in eq_wk.items], [(129, 10)])
        self.assertEqual(decode_skill_remove(plan_worker.frames[3]).skill_id, 3)
        self.assertEqual(decode_skill_remove(plan_worker.frames[4]).skill_id, 4)
        sk_wk = decode_skill_list_sync(plan_worker.frames[5])
        self.assertEqual(
            [(e.skill_id, e.skill_level) for e in sk_wk.skills],
            [(13, 1), (14, 1), (15, 1)],
        )

        # Remote bot pickup (is_main_player=False) omits 04/2e & 08/04/08/03
        plan_remote = build_weapon_pickup_transition_plan(
            char_id=2002,
            weapon_obj_id=7003,
            item_base_id=11,
            prev_skill_ids=(2,),
            is_main_player=False,
            include_shield=True,
        )
        self.assertEqual(
            [s.frame[:2] for s in plan_remote.steps],
            [b"\x04\x19", b"\x07\x0c", b"\x04\x24"],
        )
        eq_r = decode_actor_equip_sync(plan_remote.frames[2])
        self.assertEqual(
            [(e.equip_pos, e.item_base_id) for e in eq_r.items],
            [(EQUIP_POS_RIGHT_WEAPON, 11), (EQUIP_POS_LEFT_SHIELD, 20)],
        )

    def test_static_dll_anchors_v3_assets_and_exclusivity(self) -> None:
        report = verify_static_anchors()
        for info in report["dll_verification"].values():
            self.assertEqual(info["sha256"], EXPECTED_DLL_SHA256)
            self.assertEqual(info["image_base"], "0x10000000")
        self.assertIs(report["pickup_trigger_mode"]["auto_pickup_found"], False)
        self.assertEqual(report["pickup_trigger_mode"]["c2s_0410_sole_caller"], ["0x102970b4"])
        self.assertEqual(report["object_kind_ground_item"], 3)
        self.assertGreaterEqual(report["anchor_verification"]["instruction_anchors_checked"], 35)
        self.assertIn("Wepon_changdao_Z_01.jbo", report["v3_tbl32_and_assets"]["assets"])
        self.assertIn("Wepon_futou_Z_01.jbo", report["v3_tbl32_and_assets"]["assets"])


if __name__ == "__main__":
    unittest.main()
