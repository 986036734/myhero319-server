"""Unit tests for ``server.myhero_item_equip_message_catalog``."""

from __future__ import annotations

import unittest

from server.myhero_item_equip_message_catalog import (
    EQUIP_BASE_CATALOG,
    ITEM_BASE_CATALOG,
    SYSTEM_MESSAGE_CATALOG,
    TABLE_MESSAGE_CATALOG,
    get_equip,
    get_equips_for_profession,
    get_equips_in_suite,
    get_item,
    get_system_message,
    get_table_message,
    search_system_messages,
)


class TestItemEquipMessageCatalog(unittest.TestCase):
    def test_exact_row_counts(self) -> None:
        self.assertEqual(len(ITEM_BASE_CATALOG), 237)
        self.assertEqual(len(EQUIP_BASE_CATALOG), 143)
        self.assertEqual(len(SYSTEM_MESSAGE_CATALOG), 354)
        self.assertEqual(len(TABLE_MESSAGE_CATALOG), 100)

    def test_item_and_equip_lookups(self) -> None:
        wood = get_item(2)
        self.assertIsNotNone(wood)
        assert wood is not None
        self.assertEqual(wood.name, "蘑菇木材")
        self.assertEqual(wood.obj_file, "mucai_mogu.jbo")
        self.assertIsNone(get_item(99999999))

        axe = get_equip(10)
        self.assertIsNotNone(axe)
        assert axe is not None
        self.assertEqual(axe.equip_name, "斧头")
        self.assertEqual(axe.profession_id, 2)
        self.assertEqual(axe.profession_level, 1)

        worker_lv1 = get_equips_for_profession(2, 1)
        self.assertGreater(len(worker_lv1), 0)
        self.assertTrue(all(e.profession_id == 2 and e.profession_level == 1 for e in worker_lv1))

        suite_groups = {e.equip_group_id for e in EQUIP_BASE_CATALOG.values() if e.equip_group_id > 0}
        self.assertGreater(len(suite_groups), 0)
        gid = min(suite_groups)
        members = get_equips_in_suite(gid)
        self.assertGreater(len(members), 0)
        self.assertTrue(all(e.equip_group_id == gid for e in members))

    def test_system_and_table_messages(self) -> None:
        # 0xe6 (230) is the verified StartBuildCake insufficient-cream sysmsg ID (EngineCore.dll @ 0x10078808)
        msg230 = get_system_message(230)
        self.assertIsNotNone(msg230)
        assert msg230 is not None
        self.assertGreater(len(msg230.text), 0)

        self.assertEqual(search_system_messages(""), ())
        hits = search_system_messages("房间")
        self.assertGreater(len(hits), 0)

        first_tid = min(TABLE_MESSAGE_CATALOG.keys())
        tmsg = get_table_message(first_tid)
        self.assertIsNotNone(tmsg)
        self.assertIsNone(get_table_message(999999))


if __name__ == "__main__":
    unittest.main()
