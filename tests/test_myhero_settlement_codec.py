"""Unit tests for server/myhero_settlement_codec.py."""

from __future__ import annotations

import math
import struct
import unittest

from server.myhero_settlement_codec import (
    WIN_CAMP_BLUE,
    WIN_CAMP_DRAW,
    WIN_CAMP_RED,
    BattleSettlementCommand,
    BattleTimeAndRateCommand,
    BattleTimeCommand,
    FightRewardBoxCommand,
    GrabGoldRefreshCommand,
    GrabTreasureChestStartCommand,
    PlayerBattleScoreCommand,
    PrincessInitCommand,
    PrincessStateCommand,
    ScoreRateCommand,
    SettlementCodecError,
    SwitchSettlementWindowCommand,
    TeamPkResultCommand,
    WarResultAwardEntry,
    parse_war_result_award_param,
)


class TestMyHeroSettlementCodec(unittest.TestCase):
    def test_timer_and_score_rate_packets(self) -> None:
        t1 = BattleTimeAndRateCommand(score_rate=1.5, end_time_ms=600000, ready_end_time_ms=5000)
        raw1 = t1.encode()
        self.assertEqual(len(raw1), 14)
        self.assertEqual(raw1[:2], bytes((0x04, 0x36)))
        dec1 = BattleTimeAndRateCommand.decode(raw1)
        self.assertAlmostEqual(dec1.score_rate, 1.5, places=6)
        self.assertEqual((dec1.end_time_ms, dec1.ready_end_time_ms), (600000, 5000))

        t2 = BattleTimeCommand(end_time_ms=900000, ready_end_time_ms=10000)
        raw2 = t2.encode()
        self.assertEqual(len(raw2), 10)
        self.assertEqual(BattleTimeCommand.decode(raw2), t2)

        sr = ScoreRateCommand(score_rate=2.0, flag=1)
        raw_sr = sr.encode()
        self.assertEqual(len(raw_sr), 7)
        dec_sr = ScoreRateCommand.decode(raw_sr)
        self.assertAlmostEqual(dec_sr.score_rate, 2.0, places=6)
        self.assertEqual(dec_sr.flag, 1)

    def test_teampk_and_grab_gold_packets(self) -> None:
        tpk = TeamPkResultCommand(blue_score=15, red_score=12)
        raw = tpk.encode()
        self.assertEqual(len(raw), 6)
        self.assertEqual(raw, struct.pack("<BBHH", 0x04, 0x5B, 15, 12))
        self.assertEqual(TeamPkResultCommand.decode(raw), tpk)

        gg = GrabGoldRefreshCommand(char_id=1, exp=250, gold=120, score=40)
        raw_gg = gg.encode()
        self.assertEqual(len(raw_gg), 18)
        self.assertEqual(GrabGoldRefreshCommand.decode(raw_gg), gg)

    def test_princess_and_player_score_packets(self) -> None:
        ps = PrincessStateCommand(camp=1, princess_state=2, pos=0.75)
        raw_ps = ps.encode()
        self.assertEqual(len(raw_ps), 8)
        dec_ps = PrincessStateCommand.decode(raw_ps)
        self.assertEqual((dec_ps.camp, dec_ps.princess_state), (1, 2))
        self.assertAlmostEqual(dec_ps.pos, 0.75, places=6)

        pi = PrincessInitCommand(red_state=1, red_pos=0.0, blue_state=1, blue_pos=1.0, param_c=10, param_10=20, param_14=30)
        raw_pi = pi.encode()
        self.assertEqual(len(raw_pi), 24)
        self.assertEqual(PrincessInitCommand.decode(raw_pi), pi)

        sc = PlayerBattleScoreCommand(char_id=1, total_score=350)
        raw_sc = sc.encode()
        self.assertEqual(len(raw_sc), 10)
        self.assertEqual(PlayerBattleScoreCommand.decode(raw_sc), sc)

    def test_settlement_and_reward_box_packets(self) -> None:
        for camp in (WIN_CAMP_DRAW, WIN_CAMP_BLUE, WIN_CAMP_RED):
            raw = BattleSettlementCommand(win_camp=camp).encode()
            self.assertEqual(raw, bytes((0x0E, 0x30, camp)))
            self.assertEqual(BattleSettlementCommand.decode(raw), BattleSettlementCommand(win_camp=camp))

        sw = SwitchSettlementWindowCommand(show=1)
        self.assertEqual(len(sw.encode()), 6)
        self.assertEqual(SwitchSettlementWindowCommand.decode(sw.encode()), sw)

        gc = GrabTreasureChestStartCommand(countdown_end_sec=15000)
        self.assertEqual(len(gc.encode()), 6)
        self.assertEqual(GrabTreasureChestStartCommand.decode(gc.encode()), gc)

        fb = FightRewardBoxCommand(countdown_end_sec=20000, box_num_limit=3, box_type=1)
        raw_fb = fb.encode()
        self.assertEqual(len(raw_fb), 8)
        self.assertEqual(raw_fb, struct.pack("<BBIBB", 0x0E, 0x3D, 20000, 3, 1))
        self.assertEqual(FightRewardBoxCommand.decode(raw_fb), fb)

    def test_war_result_award_param_parser(self) -> None:
        parsed = parse_war_result_award_param("1-500-50;2-200-50;8-400-50")
        self.assertEqual(parsed[1], WarResultAwardEntry(1, 500, 50))
        self.assertEqual(parsed[2], WarResultAwardEntry(2, 200, 50))
        self.assertEqual(parsed[8], WarResultAwardEntry(8, 400, 50))

    def test_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(SettlementCodecError):
            BattleSettlementCommand(win_camp=3).encode()
        with self.assertRaises(SettlementCodecError):
            BattleSettlementCommand.decode(b"\x0e\x30\x09")
        with self.assertRaises(SettlementCodecError):
            TeamPkResultCommand.decode(b"\x04\x5b\x01")
        with self.assertRaises(SettlementCodecError):
            BattleTimeAndRateCommand(score_rate=math.nan, end_time_ms=1, ready_end_time_ms=1).encode()
        with self.assertRaises(SettlementCodecError):
            parse_war_result_award_param("1-500")


if __name__ == "__main__":
    unittest.main()
