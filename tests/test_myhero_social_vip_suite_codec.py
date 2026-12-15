"""Unit tests for server.myhero_social_vip_suite_codec (pure stdlib)."""

from __future__ import annotations

import struct
import unittest

from server.myhero_social_vip_suite_codec import (
    ACTION_RULE_CATALOG,
    FRIEND_RECOMMEND_CATALOG,
    RankingListRequest,
    RankingPlayerQueryRequest,
    SUITE_CATALOG,
    SUIT_TAB_CATALOG,
    SocialAddBlacklistRequest,
    SocialAddFriendRequest,
    SocialBattleMateListRequest,
    SocialBlacklistRequest,
    SocialFansListRequest,
    SocialListRequest,
    SocialNewFansCountResponse,
    SocialPageRequest,
    SocialRemoveBlacklistRequest,
    SocialRemoveFriendRequest,
    SocialTarget0d12Request,
    SocialTarget0d17Request,
    SocialVipSuiteCodecError,
    VIP_OPEN_CATALOG,
    can_coexist_with_run,
    compute_vip_price,
    find_friend_recommend_for_level,
    resolve_active_suite_buffs,
)


class TestMyHeroSocialVipSuiteCodec(unittest.TestCase):
    def test_family_0d_frames_exact_wire(self) -> None:
        cases = [
            (SocialListRequest(), b"\x0d\x00", SocialListRequest.decode),
            (
                SocialAddFriendRequest(10002, ""),
                struct.pack("<BBI32s", 0x0D, 0x02, 10002, b""),
                SocialAddFriendRequest.decode,
            ),
            (
                SocialAddFriendRequest(0, "HeroB"),
                struct.pack("<BBI32s", 0x0D, 0x02, 0, b"HeroB"),
                SocialAddFriendRequest.decode,
            ),
            (SocialRemoveFriendRequest(10002), struct.pack("<BBI", 0x0D, 0x04, 10002), SocialRemoveFriendRequest.decode),
            (SocialPageRequest(2), struct.pack("<BBI", 0x0D, 0x06, 2), SocialPageRequest.decode),
            (SocialBlacklistRequest(), b"\x0d\x09", SocialBlacklistRequest.decode),
            (
                SocialAddBlacklistRequest(10003, ""),
                struct.pack("<BBI32s", 0x0D, 0x0B, 10003, b""),
                SocialAddBlacklistRequest.decode,
            ),
            (
                SocialRemoveBlacklistRequest(10003),
                struct.pack("<BBI", 0x0D, 0x0D, 10003),
                SocialRemoveBlacklistRequest.decode,
            ),
            (SocialFansListRequest(), b"\x0d\x0f", SocialFansListRequest.decode),
            (SocialTarget0d12Request(10002), struct.pack("<BBI", 0x0D, 0x12, 10002), SocialTarget0d12Request.decode),
            (SocialBattleMateListRequest(), b"\x0d\x14", SocialBattleMateListRequest.decode),
            (SocialTarget0d17Request(10003), struct.pack("<BBI", 0x0D, 0x17, 10003), SocialTarget0d17Request.decode),
            (RankingListRequest(1), b"\x0d\x1c\x01", RankingListRequest.decode),
            (RankingPlayerQueryRequest(10001), struct.pack("<BBI", 0x0D, 0x20, 10001), RankingPlayerQueryRequest.decode),
            (SocialNewFansCountResponse(5), struct.pack("<BBH", 0x0D, 0x26, 5), SocialNewFansCountResponse.decode),
        ]
        for obj, expected, dec in cases:
            wire = obj.encode()
            self.assertEqual(wire, expected)
            self.assertEqual(dec(wire), obj)

    def test_table_catalog_helpers(self) -> None:
        self.assertEqual(len(SUITE_CATALOG), 15)
        self.assertEqual(len(SUIT_TAB_CATALOG), 10)
        self.assertEqual(len(VIP_OPEN_CATALOG), 3)
        self.assertEqual(len(FRIEND_RECOMMEND_CATALOG), 21)
        self.assertEqual(len(ACTION_RULE_CATALOG), 36)

        # Iron Man suite (10005..10008 -> buff 3040)
        self.assertEqual(resolve_active_suite_buffs([10005, 10006, 10007]), ())
        self.assertEqual(resolve_active_suite_buffs([10005, 10006, 10007, 10008]), (3040,))
        # Viking suite has no buff
        self.assertEqual(resolve_active_suite_buffs([10001, 10002, 10003, 10004]), ())

        self.assertEqual(compute_vip_price(3), 2980)
        self.assertEqual(compute_vip_price(1, apply_discount=False), 17882)
        self.assertEqual(compute_vip_price(1, apply_discount=True), round(17882 * 0.8880000114440918))

        rec15 = find_friend_recommend_for_level(15)
        self.assertIsNotNone(rec15)
        assert rec15 is not None
        self.assertEqual((rec15.exp, rec15.star, rec15.map_id), (150, 150, 103))
        self.assertIsNone(find_friend_recommend_for_level(5))

        self.assertTrue(can_coexist_with_run("build"))
        self.assertTrue(can_coexist_with_run("carry"))
        self.assertFalse(can_coexist_with_run("dizziness"))

    def test_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(SocialVipSuiteCodecError):
            SocialPageRequest.decode(b"\x0d\x06\x01")
        with self.assertRaises(SocialVipSuiteCodecError):
            RankingListRequest(300).encode()
        with self.assertRaises(SocialVipSuiteCodecError):
            compute_vip_price(99)


if __name__ == "__main__":
    unittest.main()
