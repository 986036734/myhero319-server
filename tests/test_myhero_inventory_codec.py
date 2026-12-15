"""Unit tests for ``server.myhero_inventory_codec``."""

from __future__ import annotations

import struct
import unittest

from server.myhero_inventory import InventoryItem
from server.myhero_inventory_codec import (
    CMD_ADD_ONE_ITEM,
    CMD_ALL_ITEMS_SNAPSHOT,
    CMD_PACKAGE_CAPACITY,
    CMD_PACKAGE_SIZES,
    DEFAULT_MAIN_BAG_CAPACITY,
    INVENTORY_FAMILY,
    MAIN_BAG_GRID_SLOTS,
    InventoryCodecError,
    ItemAttribute,
    PackageID,
    WireItem,
    build_login_snapshot_frames,
    build_purchase_grant_frames,
    decode_add_item,
    decode_all_items_snapshot,
    decode_package_capacity,
    decode_package_sizes,
    encode_add_item,
    encode_all_items_snapshot,
    encode_package_capacity,
    encode_package_sizes,
    wire_item_from_storage,
)


class ItemAttributeCodecTests(unittest.TestCase):
    def test_minimal_required_num_roundtrip(self) -> None:
        attr = ItemAttribute(num=1)
        raw = attr.encode()
        self.assertEqual(raw, b"\x08\x01")
        self.assertEqual(ItemAttribute.decode(raw), attr)

    def test_all_fields_roundtrip(self) -> None:
        attr = ItemAttribute(
            num=5,
            bind=True,
            overdue_time_in_sec=1796476800,
            overdue=False,
            received=True,
            used=False,
            viewed=True,
            validtimes=3,
            real_profession_level=60,
            init_time_in_day=7,
            overdue_time_in_sec_on_receive=604800,
        )
        raw = attr.encode()
        self.assertEqual(ItemAttribute.decode(raw), attr)

    def test_rejects_missing_required_num(self) -> None:
        # Only bind=true (field 2), missing required field 1 (num)
        with self.assertRaises(InventoryCodecError):
            ItemAttribute.decode(b"\x10\x01")

    def test_rejects_zero_num(self) -> None:
        with self.assertRaises(InventoryCodecError):
            ItemAttribute(num=0)
        with self.assertRaises(InventoryCodecError):
            ItemAttribute.decode(b"\x08\x00")

    def test_rejects_unknown_field_or_bad_wire_type(self) -> None:
        with self.assertRaises(InventoryCodecError):
            ItemAttribute.decode(b"\x08\x01\x60\x01")  # field 12 unknown
        with self.assertRaises(InventoryCodecError):
            ItemAttribute.decode(b"\x0a\x01\x00")  # field 1 wrong wire type 2

    def test_rejects_non_boolean_bool_varint(self) -> None:
        with self.assertRaises(InventoryCodecError):
            ItemAttribute.decode(b"\x08\x01\x10\x02")  # bind=2 invalid


class WireItemAndFrameCodecTests(unittest.TestCase):
    def _sample_wire_item(self, *, instance_id: int = 1, item_base_id: int = 10054, slot: int = 0) -> WireItem:
        return WireItem(
            instance_id=instance_id,
            item_base_id=item_base_id,
            bag_type=PackageID.MAIN,
            slot=slot,
            attribute=ItemAttribute(
                num=1,
                bind=True,
                overdue_time_in_sec=1796476800,
                overdue=False,
                viewed=False,
            ),
        )

    def test_single_item_0601_exact_layout_and_roundtrip(self) -> None:
        item = self._sample_wire_item(instance_id=42, item_base_id=10054, slot=3)
        frame = encode_add_item(item)
        attr_raw = item.attribute.encode()
        expected = struct.pack("<BBIHBBH", INVENTORY_FAMILY, CMD_ADD_ONE_ITEM, 42, 10054, 1, 3, len(attr_raw)) + attr_raw
        self.assertEqual(frame, expected)
        self.assertEqual(decode_add_item(frame), item)

    def test_snapshot_0602_exact_layout_and_roundtrip(self) -> None:
        item_a = self._sample_wire_item(instance_id=1, item_base_id=10054, slot=0)
        item_b = self._sample_wire_item(instance_id=2, item_base_id=18006, slot=1)
        frame = encode_all_items_snapshot((item_a, item_b))
        self.assertEqual(frame[:2], bytes((INVENTORY_FAMILY, CMD_ALL_ITEMS_SNAPSHOT)))
        pb_len = struct.unpack_from("<H", frame, 2)[0]
        self.assertEqual(len(frame), 4 + pb_len)
        self.assertEqual(decode_all_items_snapshot(frame), (item_a, item_b))

    def test_snapshot_0602_empty_allowed(self) -> None:
        frame = encode_all_items_snapshot(())
        self.assertEqual(frame, b"\x06\x02\x00\x00")
        self.assertEqual(decode_all_items_snapshot(frame), ())

    def test_snapshot_rejects_duplicate_instance_or_slot(self) -> None:
        a = self._sample_wire_item(instance_id=1, item_base_id=10054, slot=0)
        dup_id = self._sample_wire_item(instance_id=1, item_base_id=18006, slot=1)
        dup_slot = self._sample_wire_item(instance_id=2, item_base_id=18006, slot=0)
        with self.assertRaises(InventoryCodecError):
            encode_all_items_snapshot((a, dup_id))
        with self.assertRaises(InventoryCodecError):
            encode_all_items_snapshot((a, dup_slot))

    def test_package_capacity_0623_valid_and_null_deref_guard(self) -> None:
        frame = encode_package_capacity(PackageID.MAIN, 15)
        self.assertEqual(frame, b"\x06\x23\x01\x0f")
        decoded = decode_package_capacity(frame)
        self.assertEqual(decoded.bag_type, PackageID.MAIN)
        self.assertEqual(decoded.capacity, 15)

        # bag_type 0 or 7 would dereference NULL at 0x1003a082 in EngineCore.dll
        for bad_bag in (0, 7, 255):
            with self.assertRaises(InventoryCodecError):
                encode_package_capacity(bad_bag, 15)
            with self.assertRaises(InventoryCodecError):
                decode_package_capacity(bytes((0x06, 0x23, bad_bag, 15)))

        # capacity > 25 for Main bag rejected
        with self.assertRaises(InventoryCodecError):
            encode_package_capacity(PackageID.MAIN, MAIN_BAG_GRID_SLOTS + 1)

    def test_package_sizes_061f_exact_10_bytes(self) -> None:
        frame = encode_package_sizes(main_capacity=20, time_capacity=0, vip_capacity=5, main2_capacity=15)
        self.assertEqual(len(frame), 10)
        self.assertEqual(frame, bytes((0x06, 0x1F, 20, 0, 0, 0, 0, 0, 5, 15)))
        decoded = decode_package_sizes(frame)
        self.assertEqual(decoded.main_capacity, 20)
        self.assertEqual(decoded.vip_capacity, 5)
        self.assertEqual(decoded.main2_capacity, 15)
        self.assertEqual(decoded.reserved, b"\x00\x00\x00\x00")

        # Truncated frame must be rejected (prevents unchecked client OOB read at ebx+8/ebx+9)
        with self.assertRaises(InventoryCodecError):
            decode_package_sizes(frame[:-1])

    def test_rejects_truncated_and_trailing_bytes(self) -> None:
        item = self._sample_wire_item()
        add_frame = encode_add_item(item)
        snap_frame = encode_all_items_snapshot((item,))

        with self.assertRaises(InventoryCodecError):
            decode_add_item(add_frame[:-1])
        with self.assertRaises(InventoryCodecError):
            decode_add_item(add_frame + b"\x00")
        with self.assertRaises(InventoryCodecError):
            decode_all_items_snapshot(snap_frame[:-1])
        with self.assertRaises(InventoryCodecError):
            decode_all_items_snapshot(snap_frame + b"\x00")

    def test_wire_item_bounds(self) -> None:
        # slot 25 exceeds ePackageID_Main 25-slot grid (0..24)
        with self.assertRaises(InventoryCodecError):
            self._sample_wire_item(slot=25)
        # bag_type=2 (Time) has 0 UI slots
        with self.assertRaises(InventoryCodecError):
            WireItem(1, 10054, PackageID.TIME, 0, ItemAttribute(num=1))
        # item_base_id > u16 max rejected
        with self.assertRaises(InventoryCodecError):
            WireItem(1, 70000, PackageID.MAIN, 0, ItemAttribute(num=1))


class StorageAdapterAndSequenceTests(unittest.TestCase):
    def test_storage_to_wire_boundary_checks(self) -> None:
        stored = InventoryItem(
            instance_id=7,
            char_id=99,
            bag_id=1,
            slot=0,
            item_id=10054,
            quantity=1,
            bound=True,
            expires_at=1796476800,
        )
        wire = wire_item_from_storage(
            stored,
            main_capacity=DEFAULT_MAIN_BAG_CAPACITY,
            allowed_item_ids={10054, 18006},
        )
        self.assertEqual(wire.instance_id, 7)
        self.assertEqual(wire.item_base_id, 10054)
        self.assertEqual(wire.bag_type, PackageID.MAIN)
        self.assertEqual(wire.slot, 0)
        self.assertEqual(wire.attribute.num, 1)
        self.assertTrue(wire.attribute.bind)
        self.assertEqual(wire.attribute.overdue_time_in_sec, 1796476800)
        self.assertFalse(wire.attribute.viewed)

        # Permanent item (expires_at=0) omits overdueTimeInSec
        perm = InventoryItem(8, 99, 1, 1, 18006, 1, True, 0)
        wire_perm = wire_item_from_storage(perm, allowed_item_ids={10054, 18006})
        self.assertIsNone(wire_perm.attribute.overdue_time_in_sec)

        # Storage slot >= unlocked capacity rejected
        locked_slot = InventoryItem(9, 99, 1, 15, 10054, 1, True, 0)
        with self.assertRaises(InventoryCodecError):
            wire_item_from_storage(locked_slot, main_capacity=15)

        # Unverified item_id rejected when allowlist supplied
        unknown_item = InventoryItem(10, 99, 1, 2, 65000, 1, True, 0)
        with self.assertRaises(InventoryCodecError):
            wire_item_from_storage(unknown_item, allowed_item_ids={10054, 18006})

        # Storage bag_id != 1 rejected
        other_bag = InventoryItem(11, 99, 2, 0, 10054, 1, True, 0)
        with self.assertRaises(InventoryCodecError):
            wire_item_from_storage(other_bag)

    def test_login_and_purchase_sequences(self) -> None:
        item_10054 = InventoryItem(1, 10, 1, 0, 10054, 1, True, 1796476800)
        item_18006 = InventoryItem(2, 10, 1, 1, 18006, 1, True, 1796476800)

        login_frames = build_login_snapshot_frames(
            (item_10054, item_18006),
            main_capacity=15,
            allowed_item_ids={10054, 18006},
        )
        self.assertEqual(len(login_frames), 2)
        decoded_items = decode_all_items_snapshot(login_frames[0])
        self.assertEqual(len(decoded_items), 2)
        self.assertTrue(all(it.attribute.viewed is True for it in decoded_items))
        cap = decode_package_capacity(login_frames[1])
        self.assertEqual((cap.bag_type, cap.capacity), (PackageID.MAIN, 15))

        # Empty login only needs capacity frame
        empty_login = build_login_snapshot_frames((), main_capacity=15)
        self.assertEqual(empty_login, (b"\x06\x23\x01\x0f",))

        # Purchase grant (snapshot default) sets viewed=False for HUD new-item badge
        grant_frames = build_purchase_grant_frames(
            (item_10054,),
            main_capacity=15,
            allowed_item_ids={10054, 18006},
            prefer_snapshot=True,
        )
        self.assertEqual(len(grant_frames), 1)
        granted = decode_all_items_snapshot(grant_frames[0])
        self.assertEqual(len(granted), 1)
        self.assertEqual(granted[0].item_base_id, 10054)
        self.assertFalse(granted[0].attribute.viewed)

        # Purchase grant single-item mode emits 0x06/0x01
        single_frames = build_purchase_grant_frames(
            (item_18006,),
            main_capacity=15,
            allowed_item_ids={10054, 18006},
            prefer_snapshot=False,
        )
        self.assertEqual(len(single_frames), 1)
        self.assertEqual(decode_add_item(single_frames[0]).item_base_id, 18006)


if __name__ == "__main__":
    unittest.main()
