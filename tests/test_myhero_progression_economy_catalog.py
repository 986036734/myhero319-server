"""Unit tests for ``server.myhero_progression_economy_catalog``."""

from __future__ import annotations

import unittest

from server.myhero_progression_economy_catalog import (
    ARSENAL_DATA_CATALOG,
    CHARACTER_LEVEL_CATALOG,
    GAME_MODE_CATALOG,
    GUIDE_REWARD_CATALOG,
    ITEM_BUFF_EFFECT_CATALOG,
    LABEL_CATALOG,
    LOGIN_SIGN_REWARD_CATALOG,
    NPC_BASE_CATALOG,
    PACKAGE_OPEN_CATALOG,
    SHOP_ITEM_CATALOG,
    SHOP_TAB_CATALOG,
    SQUARE_NPC_CATALOG,
    USER_REWARD_CATALOG,
    VIP_LEVEL_CATALOG,
    RewardItemSpec,
    ShopPriceOption,
    get_level_for_total_exp,
    get_shop_items_for_page,
    get_vip_entry,
    parse_reward_item_tuples,
    parse_shop_price_options,
)


class TestProgressionEconomyCatalog(unittest.TestCase):
    def test_exact_catalog_row_counts(self) -> None:
        self.assertEqual(len(GAME_MODE_CATALOG), 6)
        self.assertEqual(len(CHARACTER_LEVEL_CATALOG), 89)
        self.assertEqual(len(VIP_LEVEL_CATALOG), 7)
        self.assertEqual(len(LOGIN_SIGN_REWARD_CATALOG), 32)
        self.assertEqual(len(USER_REWARD_CATALOG), 18)
        self.assertEqual(len(PACKAGE_OPEN_CATALOG), 35)
        self.assertEqual(len(LABEL_CATALOG), 14)
        self.assertEqual(len(ARSENAL_DATA_CATALOG), 10)
        self.assertEqual(len(GUIDE_REWARD_CATALOG), 6)
        self.assertEqual(len(SQUARE_NPC_CATALOG), 8)
        self.assertEqual(len(NPC_BASE_CATALOG), 93)
        self.assertEqual(len(ITEM_BUFF_EFFECT_CATALOG), 17)
        self.assertEqual(len(SHOP_TAB_CATALOG), 4)
        self.assertEqual(len(SHOP_ITEM_CATALOG), 158)

    def test_parsers_and_properties(self) -> None:
        opts = parse_shop_price_options("2-500-604800;2-750-1296000;2-1000-2592000")
        self.assertEqual(
            opts,
            (
                ShopPriceOption(2, 500, 604800),
                ShopPriceOption(2, 750, 1296000),
                ShopPriceOption(2, 1000, 2592000),
            ),
        )
        items = parse_reward_item_tuples("9994-1-1-0;2071-2-0-86400;")
        self.assertEqual(
            items,
            (
                RewardItemSpec(9994, 1, True, 0),
                RewardItemSpec(2071, 2, False, 86400),
            ),
        )
        self.assertEqual(SHOP_ITEM_CATALOG[(1, 0, 1, 1)].price_options, opts)
        self.assertEqual(LOGIN_SIGN_REWARD_CATALOG[0].items, (RewardItemSpec(9994, 1, True, 0),))
        self.assertEqual(USER_REWARD_CATALOG[(1, 1)].diamond_num, 50)
        self.assertEqual(PACKAGE_OPEN_CATALOG[(1, 1)].money_value, 10)
        self.assertEqual(ARSENAL_DATA_CATALOG[(2, 2)].name, "投弹手")
        self.assertEqual(ITEM_BUFF_EFFECT_CATALOG[(1, 1)].name, "双倍经验效果")
        self.assertEqual(SHOP_TAB_CATALOG[(1, 2)].tab_id, 2)
        self.assertGreater(len(GAME_MODE_CATALOG[1].map_ids), 0)

    def test_helper_queries(self) -> None:
        self.assertIsNone(get_vip_entry(0))
        vip1 = get_vip_entry(1)
        self.assertIsNotNone(vip1)
        assert vip1 is not None
        self.assertEqual(vip1.vip_package_grid_num, 25)
        self.assertAlmostEqual(vip1.add_war_award_exp_percent, 0.4, places=5)

        page_items = get_shop_items_for_page(0, 1)
        self.assertGreater(len(page_items), 0)
        self.assertEqual(page_items[0].first_page_id, 0)
        self.assertEqual(page_items[0].second_page_id, 1)

        self.assertEqual(get_level_for_total_exp(0), 1)
        self.assertEqual(get_level_for_total_exp(10**9), 89)
        with self.assertRaises(ValueError):
            get_level_for_total_exp(-1)

        # Every SquareNpcInfo.npc_id resolves in NpcBase
        for snpc in SQUARE_NPC_CATALOG.values():
            self.assertIn(snpc.npc_id, NPC_BASE_CATALOG)


if __name__ == "__main__":
    unittest.main()
