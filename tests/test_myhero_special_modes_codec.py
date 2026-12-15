"""Unit tests for ``server.myhero_special_modes_codec``."""

from __future__ import annotations

import struct
import unittest

from server.myhero_special_modes_codec import (
    CAKE_INSUFFICIENT_CREAM_SYSMSG_ID,
    BattleAdditionValueS2C,
    BattleModeTimerInitS2C,
    CakeBuildProgressS2C,
    CakeFullStateS2C,
    CakeRoomExpGotUpdateS2C,
    CakeRoomMaxPlayerUpdateS2C,
    CakeRoomPlayerStatsInitS2C,
    CampType,
    ChangeCakeRoomC2S,
    PrincessInitStateS2C,
    PrincessState,
    PrincessStateS2C,
    RunOffCooldownS2C,
    SpecialModeCodecError,
    StandardBattleTimerSyncS2C,
    StartBuildCakeC2S,
    StartBuildCakeS2C,
    StopBuildCakeC2S,
    StopBuildCakeS2C,
    TeamResourceSnapshotS2C,
    TeamStoneUpdateS2C,
    TeamWoodUpdateS2C,
    ZombieReadyCountdownS2C,
    ZombieRoundSyncS2C,
    calc_cake_build_permille,
)


class TestSpecialModesCodec(unittest.TestCase):
    def test_princess_rescue_and_team_resources_exact_wire(self) -> None:
        self.assertEqual(CampType.BLUE, 1)
        self.assertEqual(CampType.RED, 2)
        self.assertEqual(
            [int(x) for x in PrincessState],
            [1, 2, 3, 4, 5],
        )

        p1 = PrincessStateS2C(CampType.BLUE, PrincessState.SELF_CARRYING, 0.425)
        raw1 = p1.encode()
        self.assertEqual(len(raw1), 8)
        self.assertEqual(raw1[:4], bytes([0x0E, 0x09, 1, 3]))
        dec1 = PrincessStateS2C.decode(raw1)
        self.assertEqual((dec1.camp, dec1.state), (1, 3))
        self.assertAlmostEqual(dec1.pos_norm, 0.425, places=6)

        p2 = PrincessInitStateS2C(
            red_state=PrincessState.IN_THRONE,
            red_pos_norm=1.0,
            blue_state=PrincessState.IN_ENEMY_PRISON,
            blue_pos_norm=0.0,
            red_protect_time=12,
            blue_protect_time=5,
            max_protect_time=30,
        )
        raw2 = p2.encode()
        self.assertEqual(len(raw2), 24)
        self.assertEqual(raw2[:2], b"\x0e\x56")
        self.assertEqual(PrincessInitStateS2C.decode(raw2), p2)

        res = TeamResourceSnapshotS2C(flag_or_camp=1, wood=250, stone=120,sodm_arg_b=7,sodm_arg_f=9)
        self.assertEqual(res.encode(),struct.pack('<BBBIIII',0x0e,0x0b,1,250,120,7,9))
        self.assertEqual(len(res.encode()), 19)
        self.assertEqual(struct.unpack_from('<II',res.encode(),11),(7,9))
        self.assertEqual(TeamResourceSnapshotS2C.decode(res.encode()), res)

        wood = TeamWoodUpdateS2C(310)
        stone = TeamStoneUpdateS2C(185)
        self.assertEqual(TeamWoodUpdateS2C.decode(wood.encode()), wood)
        self.assertEqual(TeamStoneUpdateS2C.decode(stone.encode()), stone)

    def test_zombie_mode_and_battle_timers_exact_wire(self) -> None:
        init = BattleModeTimerInitS2C(end_time_sec=1700000600, ready_end_time_sec=1700000030, mode_flag=1, sub_param=2)
        raw_init = init.encode()
        self.assertEqual(len(raw_init), 12)
        self.assertEqual(raw_init[:2], b"\x04\x35")
        self.assertEqual(BattleModeTimerInitS2C.decode(raw_init), init)

        std = StandardBattleTimerSyncS2C(speed_or_scale=1.5, end_time_sec=1700000600, ready_end_time_sec=1700000010)
        raw_std = std.encode()
        self.assertEqual(len(raw_std), 14)
        self.assertEqual(StandardBattleTimerSyncS2C.decode(raw_std), std)

        zsync = ZombieRoundSyncS2C(ready_end_time_sec=1700000020, end_time_sec=1700000400, zombie_flag=3)
        raw_z = zsync.encode()
        self.assertEqual(len(raw_z), 11)
        # Verify reversed timestamp order (+2 = ready_end_time, +6 = end_time)
        self.assertEqual(struct.unpack_from("<II", raw_z, 2), (1700000020, 1700000400))
        self.assertEqual(ZombieRoundSyncS2C.decode(raw_z), zsync)

        zready = ZombieReadyCountdownS2C(1700000015)
        self.assertEqual(ZombieReadyCountdownS2C.decode(zready.encode()), zready)

        runoff = RunOffCooldownS2C(1700000300)
        self.assertEqual(RunOffCooldownS2C.decode(runoff.encode()), runoff)

        addv = BattleAdditionValueS2C(exp_add_pct=40, money_add_pct=50, extra_add_pct=20)
        self.assertEqual(len(addv.encode()), 8)
        self.assertEqual(BattleAdditionValueS2C.decode(addv.encode()), addv)

    def test_cake_room_all_10_packets_and_progress_formula(self) -> None:
        self.assertEqual(CAKE_INSUFFICIENT_CREAM_SYSMSG_ID, 230)
        self.assertEqual(calc_cake_build_permille(0, 100), 0)
        self.assertEqual(calc_cake_build_permille(25, 100), 2500)
        self.assertEqual(calc_cake_build_permille(100, 100), 10000)
        self.assertEqual(calc_cake_build_permille(101, 100), 0)
        self.assertEqual(calc_cake_build_permille(5, 0), 0)
        self.assertEqual(calc_cake_build_permille(1048576,1048576),1808)

        cases = [
            (ChangeCakeRoomC2S(0), ChangeCakeRoomC2S, 6),
            (ChangeCakeRoomC2S(105), ChangeCakeRoomC2S, 6),
            (StartBuildCakeC2S(9001), StartBuildCakeC2S, 6),
            (StartBuildCakeS2C(42), StartBuildCakeS2C, 6),
            (StopBuildCakeC2S(), StopBuildCakeC2S, 2),
            (StopBuildCakeS2C(42), StopBuildCakeS2C, 6),
            (CakeBuildProgressS2C(9001, 45), CakeBuildProgressS2C, 10),
            (CakeFullStateS2C(9001, 3, 45, 100, 1.5), CakeFullStateS2C, 19),
            (CakeRoomPlayerStatsInitS2C(1200, 8, 12), CakeRoomPlayerStatsInitS2C, 14),
            (CakeRoomExpGotUpdateS2C(1500), CakeRoomExpGotUpdateS2C, 6),
            (CakeRoomMaxPlayerUpdateS2C(16), CakeRoomMaxPlayerUpdateS2C, 6),
        ]
        for msg, cls, expected_len in cases:
            raw = msg.encode()
            self.assertEqual(len(raw), expected_len, msg=f"length mismatch for {cls.__name__}")
            self.assertEqual(cls.decode(raw), msg)

    def test_rejects_malformed_frames_and_bad_types(self) -> None:
        with self.assertRaises(SpecialModeCodecError):
            PrincessStateS2C.decode(b"\x0e\x09\x01")
        with self.assertRaises(SpecialModeCodecError):
            PrincessStateS2C.decode(b"\x04\x09\x01\x02\x00\x00\x00\x00")
        with self.assertRaises(SpecialModeCodecError):
            StopBuildCakeC2S.decode(b"\x04\x74\x00")
        with self.assertRaises(SpecialModeCodecError):
            CakeFullStateS2C(1, 300, 0, 100, 1.0).encode()
        with self.assertRaises(SpecialModeCodecError):
            TeamWoodUpdateS2C(True).encode()  # type: ignore[arg-type]
        with self.assertRaises(SpecialModeCodecError):
            BattleAdditionValueS2C(70000, 0, 0).encode()
        with self.assertRaises(SpecialModeCodecError):
            TeamResourceSnapshotS2C.decode(struct.pack('<BBBII',0x0e,0x0b,1,250,120))

    def test_float_payloads_reject_nonfinite_and_float32_overflow(self):
        for value in (float('nan'),float('inf'),-float('inf'),1e100,-1e100):
            for frame in (PrincessStateS2C(1,1,value),PrincessInitStateS2C(1,value,1,0,0,0,0),
                          StandardBattleTimerSyncS2C(value,1,2),CakeFullStateS2C(1,1,0,100,value)):
                with self.subTest(frame=type(frame).__name__,value=value):
                    with self.assertRaises(SpecialModeCodecError):frame.encode()


if __name__ == "__main__":
    unittest.main()
