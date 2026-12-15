"""Unit tests for the battlefield resource (木材/矿石) ground-spawn/carry codec.

NOTE: These tests verify pure-stdlib wire byte encoding/decoding, boundary checks,
the Character+0x104 carry-descriptor mirror, and the reuse boundary against the
already-proven 04/18 / 04/19 / 04/10 / 04/2e builders ONLY. They do NOT execute the
game binary or the Flash client, and they do NOT claim live runtime acceptance,
in-game rendering, or that vanilla servers route harvest produce this way.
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

from server.myhero_world_pickup_codec import (  # noqa: E402
    OBJECT_KIND_CHARACTER,
    OBJECT_KIND_NON_CHARACTER,
    OBJECT_KIND_NPC,
    WorldPickupCodecError,
    decode_add_non_character,
    decode_carry_pickup_request,
    encode_add_non_character,
    encode_remove_non_character,
)
from server.myhero_world_resource_codec import (  # noqa: E402
    CARRY_DESCRIPTOR_KINDS,
    CARRY_DESCRIPTOR_OFFSET,
    CARRY_FLAG_OFFSET,
    CARRY_VARIANT_ALT,
    CARRY_VARIANT_DEFAULT_SUFFIX,
    CARRY_VARIANT_HAND,
    CARRY_VARIANT_SUFFIXES,
    CARRY_VARIANT_UNSPECIFIED,
    CMD_C2S_DROP,
    CMD_C2S_PUT_DOWN,
    CMD_S2C_CARRY_ATTACH,
    CMD_S2C_CARRY_CLEAR,
    EQUIPPABLE_ITEM_TYPE,
    FAMILY_SCENE,
    ITEM_ORE,
    ITEM_WOOD,
    ITEM_WOOD_MUSHROOM,
    ITEM_WOOD_PALM,
    LEN_C2S_DROP,
    LEN_C2S_PUT_DOWN,
    LEN_S2C_CARRY_ATTACH,
    LEN_S2C_CARRY_CLEAR,
    WORLD_RESOURCES,
    CarryAttachCommand,
    CarryClearCommand,
    CarryDescriptor,
    DropRequest,
    WorldResourceCodecError,
    WorldResourceSpec,
    build_ground_resource_spawn,
    decode_carry_attach,
    decode_carry_clear,
    decode_drop_request,
    decode_put_down_request,
    describe_carry_state,
    encode_carry_attach,
    encode_carry_clear,
    encode_drop_request,
    encode_put_down_request,
    is_carry_eligible,
    resolve_world_resource,
)

CARRIER_ID = 0x7A000001
GROUND_OBJ_ID = 0x7F000001


class ConstantsTest(unittest.TestCase):
    def test_family_and_commands(self) -> None:
        self.assertEqual(FAMILY_SCENE, 0x04)
        self.assertEqual(CMD_S2C_CARRY_ATTACH, 0x1F)
        self.assertEqual(CMD_S2C_CARRY_CLEAR, 0x20)
        self.assertEqual(CMD_C2S_PUT_DOWN, 0x43)
        self.assertEqual(CMD_C2S_DROP, 0x42)

    def test_exact_lengths(self) -> None:
        self.assertEqual(LEN_S2C_CARRY_ATTACH, 14)
        self.assertEqual(LEN_S2C_CARRY_CLEAR, 6)
        self.assertEqual(LEN_C2S_PUT_DOWN, 2)
        self.assertEqual(LEN_C2S_DROP, 6)

    def test_character_field_offsets(self) -> None:
        self.assertEqual(CARRY_DESCRIPTOR_OFFSET, 0x104)
        self.assertEqual(CARRY_FLAG_OFFSET, 0x1FC)
        self.assertEqual(CARRY_DESCRIPTOR_KINDS, (OBJECT_KIND_NPC, OBJECT_KIND_NON_CHARACTER))

    def test_variant_suffixes_match_factory_branches(self) -> None:
        self.assertEqual(CARRY_VARIANT_SUFFIXES, {CARRY_VARIANT_HAND: "B", CARRY_VARIANT_ALT: "R"})
        self.assertEqual(CARRY_VARIANT_DEFAULT_SUFFIX, "Z")
        self.assertEqual(CARRY_VARIANT_UNSPECIFIED, 0)


class EligibilityTest(unittest.TestCase):
    def test_kind_three_is_unconditionally_eligible(self) -> None:
        self.assertTrue(is_carry_eligible(OBJECT_KIND_NON_CHARACTER))

    def test_kind_two_has_no_blanket_eligibility(self) -> None:
        # 0x1028e6ea routes kind 2 into the NpcBase.SubType whitelist instead.
        self.assertFalse(is_carry_eligible(OBJECT_KIND_NPC))

    def test_character_kind_is_rejected(self) -> None:
        self.assertFalse(is_carry_eligible(OBJECT_KIND_CHARACTER))

    def test_out_of_range_kind_is_rejected(self) -> None:
        for kind in (0, 4, 0xFF):
            self.assertFalse(is_carry_eligible(kind))

    def test_eligibility_validates_type(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            is_carry_eligible(True)
        with self.assertRaises(WorldResourceCodecError):
            is_carry_eligible(256)


class WorldResourceSpecTest(unittest.TestCase):
    def test_all_four_materials_present(self) -> None:
        self.assertEqual(sorted(WORLD_RESOURCES), [ITEM_WOOD_MUSHROOM, ITEM_WOOD, ITEM_ORE, ITEM_WOOD_PALM])

    def test_exact_item_rows(self) -> None:
        expected = {
            ITEM_WOOD: ("木材", 1, 1, "木材", "mucai.jbo", "cj_use_mucai.osm"),
            ITEM_ORE: ("矿石", 1, 2, "矿石", "kuangshi.jbo", "cj_use_kuangshi.osm"),
            ITEM_WOOD_MUSHROOM: ("蘑菇木材", 1, 1, "木材", "mucai_mogu.jbo", "cj_use_mogumucai.osm"),
            ITEM_WOOD_PALM: ("椰子木材", 1, 1, "椰子木材", "mucai_yezi.jbo", "cj_use_mucai_yezi.osm"),
        }
        for item_id, row in expected.items():
            spec = WORLD_RESOURCES[item_id]
            self.assertEqual(
                (spec.name, spec.item_type, spec.item_subtype, spec.sub_type_desc, spec.objfile, spec.osmfile),
                row,
            )
            self.assertEqual(spec.icon_name, "")
            self.assertTrue(spec.is_material)
            self.assertTrue(spec.has_world_model)

    def test_materials_are_not_equippable(self) -> None:
        # EquipBase only covers ItemBase Type 2 rows; Type 1 is the material tier.
        self.assertEqual(EQUIPPABLE_ITEM_TYPE, 2)
        for spec in WORLD_RESOURCES.values():
            self.assertNotEqual(spec.item_type, EQUIPPABLE_ITEM_TYPE)

    def test_resolve_roundtrip(self) -> None:
        self.assertIs(resolve_world_resource(ITEM_WOOD), WORLD_RESOURCES[ITEM_WOOD])

    def test_resolve_rejects_unknown(self) -> None:
        for bad in (0, 1, 10, 999, 65535):
            with self.assertRaises(WorldResourceCodecError):
                resolve_world_resource(bad)

    def test_resolve_rejects_out_of_range(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            resolve_world_resource(70000)

    def test_spec_without_objfile_refuses_carry(self) -> None:
        spec = WorldResourceSpec(
            item_base_id=9000,
            name="x",
            item_type=1,
            item_subtype=1,
            sub_type_desc="",
            objfile="",
            osmfile="",
        )
        with self.assertRaises(WorldResourceCodecError):
            spec.require_carryable()


class CarryAttachTest(unittest.TestCase):
    def test_exact_hex(self) -> None:
        frame = encode_carry_attach(
            CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD, carried_kind=3, carry_variant=1
        )
        self.assertEqual(frame.hex(), "041f0100007a0100007f03070001")
        self.assertEqual(len(frame), 14)

    def test_field_byte_positions(self) -> None:
        frame = encode_carry_attach(
            CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD, carried_kind=3, carry_variant=2
        )
        self.assertEqual(frame[0:2], b"\x04\x1f")
        self.assertEqual(struct.unpack_from("<I", frame, 2)[0], CARRIER_ID)
        self.assertEqual(struct.unpack_from("<I", frame, 6)[0], GROUND_OBJ_ID)
        self.assertEqual(frame[10], OBJECT_KIND_NON_CHARACTER)
        self.assertEqual(struct.unpack_from("<H", frame, 11)[0], ITEM_WOOD)
        self.assertEqual(frame[13], 2)

    def test_roundtrip_preserves_every_field(self) -> None:
        original = CarryAttachCommand(
            carrier_obj_id=CARRIER_ID,
            carried_object_id=GROUND_OBJ_ID,
            carried_kind=3,
            base_id=ITEM_ORE,
            carry_variant=1,
        )
        decoded = decode_carry_attach(original.encode())
        self.assertEqual(decoded.carrier_obj_id, CARRIER_ID)
        self.assertEqual(decoded.carried_object_id, GROUND_OBJ_ID)
        self.assertEqual(decoded.carried_kind, 3)
        self.assertEqual(decoded.base_id, ITEM_ORE)
        self.assertEqual(decoded.carry_variant, 1)
        self.assertEqual(decoded.encode(), original.encode())

    def test_npc_carrier_descriptor_is_allowed(self) -> None:
        # kind 2 is the other branch Character::OnCarry serves.
        frame = encode_carry_attach(
            CARRIER_ID, GROUND_OBJ_ID, 20001, carried_kind=OBJECT_KIND_NPC
        )
        self.assertEqual(decode_carry_attach(frame).carried_kind, OBJECT_KIND_NPC)

    def test_descriptor_kind_outside_two_and_three_is_refused(self) -> None:
        for kind in (0, 1, 4, 255):
            with self.assertRaises(WorldResourceCodecError):
                CarryAttachCommand(
                    carrier_obj_id=CARRIER_ID,
                    carried_object_id=GROUND_OBJ_ID,
                    carried_kind=kind,
                    base_id=ITEM_WOOD,
                )

    def test_zero_carrier_is_refused(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            CarryAttachCommand(
                carrier_obj_id=0,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=ITEM_WOOD,
            )

    def test_field_ranges_are_enforced(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            CarryAttachCommand(
                carrier_obj_id=1 << 32,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=ITEM_WOOD,
            )
        with self.assertRaises(WorldResourceCodecError):
            CarryAttachCommand(
                carrier_obj_id=CARRIER_ID,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=1 << 16,
            )
        with self.assertRaises(WorldResourceCodecError):
            CarryAttachCommand(
                carrier_obj_id=CARRIER_ID,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=ITEM_WOOD,
                carry_variant=256,
            )

    def test_bool_is_not_an_int(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            CarryAttachCommand(
                carrier_obj_id=CARRIER_ID,
                carried_object_id=GROUND_OBJ_ID,
                carried_kind=3,
                base_id=True,  # type: ignore[arg-type]
            )

    def test_variant_suffix_property(self) -> None:
        base = dict(
            carrier_obj_id=CARRIER_ID,
            carried_object_id=GROUND_OBJ_ID,
            carried_kind=3,
            base_id=ITEM_WOOD,
        )
        self.assertEqual(CarryAttachCommand(**base, carry_variant=1).variant_suffix, "B")
        self.assertEqual(CarryAttachCommand(**base, carry_variant=2).variant_suffix, "R")
        self.assertEqual(CarryAttachCommand(**base, carry_variant=0).variant_suffix, "Z")
        self.assertEqual(CarryAttachCommand(**base, carry_variant=7).variant_suffix, "Z")

    def test_decode_rejects_wrong_family(self) -> None:
        frame = bytearray(encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD))
        frame[0] = 0x06
        with self.assertRaises(WorldResourceCodecError):
            decode_carry_attach(bytes(frame))

    def test_decode_rejects_wrong_command(self) -> None:
        frame = bytearray(encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD))
        frame[1] = 0x20
        with self.assertRaises(WorldResourceCodecError):
            decode_carry_attach(bytes(frame))

    def test_decode_rejects_short_frames(self) -> None:
        frame = encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD)
        for cut in range(0, 14):
            with self.assertRaises(WorldResourceCodecError):
                decode_carry_attach(frame[:cut])

    def test_decode_allows_trailing_only_on_request(self) -> None:
        frame = encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD)
        with self.assertRaises(WorldResourceCodecError):
            decode_carry_attach(frame + b"\x00")
        decoded = decode_carry_attach(frame + b"\x00", allow_longer=True)
        self.assertEqual(decoded.trailing, b"\x00")
        self.assertEqual(decoded.encode(), frame)


class CarryClearTest(unittest.TestCase):
    def test_exact_hex(self) -> None:
        frame = encode_carry_clear(CARRIER_ID)
        self.assertEqual(frame.hex(), "04200100007a")
        self.assertEqual(len(frame), 6)

    def test_roundtrip(self) -> None:
        decoded = decode_carry_clear(encode_carry_clear(CARRIER_ID))
        self.assertEqual(decoded.carrier_obj_id, CARRIER_ID)
        self.assertEqual(decoded.encode(), encode_carry_clear(CARRIER_ID))

    def test_zero_carrier_is_refused(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            CarryClearCommand(carrier_obj_id=0)

    def test_short_frame_is_refused(self) -> None:
        for cut in range(0, 6):
            with self.assertRaises(WorldResourceCodecError):
                decode_carry_clear(encode_carry_clear(CARRIER_ID)[:cut])


class PutDownAndDropTest(unittest.TestCase):
    def test_put_down_is_two_bytes(self) -> None:
        frame = encode_put_down_request()
        self.assertEqual(frame, b"\x04\x43")
        self.assertEqual(len(frame), 2)

    def test_put_down_roundtrip_and_payload_rejection(self) -> None:
        self.assertEqual(decode_put_down_request(b"\x04\x43").encode(), b"\x04\x43")
        with self.assertRaises(WorldResourceCodecError):
            decode_put_down_request(b"\x04\x43\x00")

    def test_drop_is_six_bytes_with_u32_at_offset_two(self) -> None:
        frame = encode_drop_request(GROUND_OBJ_ID)
        self.assertEqual(frame.hex(), "04420100007f")
        self.assertEqual(len(frame), 6)
        self.assertEqual(struct.unpack_from("<I", frame, 2)[0], GROUND_OBJ_ID)

    def test_drop_roundtrip(self) -> None:
        decoded = decode_drop_request(encode_drop_request(0xDEADBEEF))
        self.assertEqual(decoded.payload, 0xDEADBEEF)
        self.assertEqual(decoded.encode(), encode_drop_request(0xDEADBEEF))

    def test_drop_validates_payload(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            DropRequest(payload=-1)
        with self.assertRaises(WorldResourceCodecError):
            DropRequest(payload=1 << 32)


class CarryDescriptorTest(unittest.TestCase):
    def test_empty_descriptor(self) -> None:
        self.assertTrue(CarryDescriptor().is_empty)

    def test_consistency_check_accepts_matching_frame(self) -> None:
        attach = CarryAttachCommand(
            carrier_obj_id=CARRIER_ID,
            carried_object_id=GROUND_OBJ_ID,
            carried_kind=3,
            base_id=ITEM_ORE,
            carry_variant=1,
        )
        descriptor = CarryDescriptor(
            object_kind=3, base_id=ITEM_ORE, object_id=GROUND_OBJ_ID, variant=1
        )
        descriptor.assert_consistent_with(attach)

    def test_consistency_check_rejects_drift(self) -> None:
        attach = CarryAttachCommand(
            carrier_obj_id=CARRIER_ID,
            carried_object_id=GROUND_OBJ_ID,
            carried_kind=3,
            base_id=ITEM_ORE,
            carry_variant=1,
        )
        for descriptor in (
            CarryDescriptor(object_kind=2, base_id=ITEM_ORE, object_id=GROUND_OBJ_ID, variant=1),
            CarryDescriptor(object_kind=3, base_id=ITEM_WOOD, object_id=GROUND_OBJ_ID, variant=1),
            CarryDescriptor(object_kind=3, base_id=ITEM_ORE, object_id=1, variant=1),
            CarryDescriptor(object_kind=3, base_id=ITEM_ORE, object_id=GROUND_OBJ_ID, variant=0),
        ):
            with self.assertRaises(WorldResourceCodecError):
                descriptor.assert_consistent_with(attach)


class GroundSpawnReuseTest(unittest.TestCase):
    def test_spawn_is_identical_to_the_reused_04_18_builder(self) -> None:
        ours = build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_ORE, 41.5, 8.25)
        reused = encode_add_non_character(
            obj_id=GROUND_OBJ_ID, item_base_id=ITEM_ORE, x=41.5, z=8.25
        )
        self.assertEqual(ours, reused)
        self.assertEqual(len(ours), 19)

    def test_spawn_decodes_back_to_the_material(self) -> None:
        for item_id in WORLD_RESOURCES:
            frame = build_ground_resource_spawn(GROUND_OBJ_ID, item_id, 1.0, 2.0)
            decoded = decode_add_non_character(frame)
            self.assertEqual(decoded.item_base_id, item_id)
            self.assertEqual(decoded.obj_id, GROUND_OBJ_ID)

    def test_spawn_refuses_unmodelled_materials(self) -> None:
        for bad in (0, 1, 9, 100):
            with self.assertRaises(WorldResourceCodecError):
                build_ground_resource_spawn(GROUND_OBJ_ID, bad, 0.0, 0.0)

    def test_spawn_refuses_zero_object_id(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            build_ground_resource_spawn(0, ITEM_WOOD, 0.0, 0.0)

    def test_spawn_refuses_non_finite_coordinates(self) -> None:
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(WorldResourceCodecError):
                build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_WOOD, bad, 0.0)

    def test_camp_type_is_validated(self) -> None:
        with self.assertRaises(WorldResourceCodecError):
            build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_WOOD, 0.0, 0.0, camp_type=256)


class LoopInvariantTest(unittest.TestCase):
    def test_every_frame_is_family_04(self) -> None:
        frames = [
            build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_WOOD, 0.0, 0.0),
            encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_WOOD),
            encode_carry_clear(CARRIER_ID),
            encode_put_down_request(),
            encode_drop_request(GROUND_OBJ_ID),
            encode_remove_non_character(GROUND_OBJ_ID),
        ]
        self.assertEqual({frame[0] for frame in frames}, {0x04})

    def test_loop_never_emits_inventory_family(self) -> None:
        # 06/01 is a generic container add; nothing recovered links harvest to it.
        frames = [
            build_ground_resource_spawn(GROUND_OBJ_ID, ITEM_ORE, 0.0, 0.0),
            encode_carry_attach(CARRIER_ID, GROUND_OBJ_ID, ITEM_ORE),
            encode_carry_clear(CARRIER_ID),
            encode_put_down_request(),
        ]
        for frame in frames:
            self.assertNotEqual(frame[0], 0x06)

    def test_c2s_pickup_still_decodes_through_the_reuse_surface(self) -> None:
        frame = b"\x04\x10" + struct.pack("<I", GROUND_OBJ_ID) + b"\x03"
        decoded = decode_carry_pickup_request(frame)
        self.assertEqual(decoded.obj_id, GROUND_OBJ_ID)
        self.assertEqual(decoded.obj_kind, OBJECT_KIND_NON_CHARACTER)

    def test_codec_error_is_a_pickup_codec_error(self) -> None:
        self.assertTrue(issubclass(WorldResourceCodecError, WorldPickupCodecError))

    def test_describe_carry_state(self) -> None:
        self.assertEqual(describe_carry_state(None), {"carrying": False})
        attach = CarryAttachCommand(
            carrier_obj_id=CARRIER_ID,
            carried_object_id=GROUND_OBJ_ID,
            carried_kind=3,
            base_id=ITEM_WOOD,
            carry_variant=1,
        )
        described = describe_carry_state(attach)
        self.assertTrue(described["carrying"])
        self.assertEqual(described["base_id"], ITEM_WOOD)
        self.assertEqual(described["variant_suffix"], "B")


if __name__ == "__main__":
    unittest.main()
