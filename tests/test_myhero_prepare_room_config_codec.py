"""Unit tests for server.myhero_prepare_room_config_codec (pure stdlib)."""

from __future__ import annotations

import struct
import unittest

from server.myhero_prepare_room_config_codec import (
    AddRoomPrepareUserResponse,
    ChangeCampRequest,
    ChangeCampResponse,
    ClientMapLoadingAck,
    EnterFightLoadingResponse,
    KickPlayerRequest,
    MapConfigPayload,
    NotifyReturnPrepareSceneResponse,
    PLAYER_ENTRY_LENGTH,
    PrepareRoomConfigCodecError,
    ReadyForBattleRequest,
    RemoveRoomUserResponse,
    SendRoomUserStateDataResponse,
    SetModeTimeRequest,
    SetRoomSizeRequest,
    SetTeamLifeRequest,
    SetTimeLimitRequest,
    StartBattleRequest,
    StartLoadProgressResponse,
    UpdateLoadProgressRequest,
    UpdateLoadProgressResponse,
    build_map_config_from_gamemap_row,
    decode_prepare_room_c2s,
)


class TestMyHeroPrepareRoomConfigCodec(unittest.TestCase):
    def test_map_config_c2s_0e11_and_s2c_0e12_exact_wire(self) -> None:
        cfg = MapConfigPayload(
            map_id=501,
            time_limit_or_bouts=1200,
            max_players=24,
            mode_type=8,
            room_size_or_flag=0,
            team_life=150,
        )
        c2s = cfg.encode_c2s_0e11()
        s2c = cfg.encode_s2c_0e12()
        self.assertEqual(len(c2s), 16)
        self.assertEqual(len(s2c), 16)
        self.assertEqual(c2s, struct.pack("<BBHIIBBH", 0x0E, 0x11, 501, 1200, 24, 8, 0, 150))
        self.assertEqual(s2c, struct.pack("<BBHIIBBH", 0x0E, 0x12, 501, 1200, 24, 8, 0, 150))
        self.assertEqual(MapConfigPayload.decode_c2s_0e11(c2s), cfg)
        self.assertEqual(MapConfigPayload.decode_s2c_0e12(s2c), cfg)
        self.assertEqual(decode_prepare_room_c2s(c2s), cfg)

    def test_gamemap_row_preset_modes_1_2_6_7_8(self) -> None:
        mode1 = build_map_config_from_gamemap_row(
            {"ID": 1, "ModeType": 1, "timeLimitList": "1200;600", "userNumMaxLimitList": "24;10;6", "BoutTimesList": "", "TeamLifeList": ""}
        )
        self.assertEqual((mode1.map_id, mode1.time_limit_or_bouts, mode1.max_players, mode1.mode_type, mode1.team_life), (1, 1200, 24, 1, 0))

        mode6 = build_map_config_from_gamemap_row(
            {"ID": 401, "ModeType": 6, "timeLimitList": "1200;600", "userNumMaxLimitList": "24;10;6", "BoutTimesList": "5;8;13", "TeamLifeList": ""}
        )
        self.assertEqual((mode6.map_id, mode6.time_limit_or_bouts, mode6.max_players, mode6.mode_type, mode6.team_life), (401, 5, 24, 6, 0))

        mode8 = build_map_config_from_gamemap_row(
            {"ID": 501, "ModeType": 8, "timeLimitList": "1200;600", "userNumMaxLimitList": "24;20;10", "BoutTimesList": "", "TeamLifeList": "150;100;50"}
        )
        self.assertEqual((mode8.map_id, mode8.time_limit_or_bouts, mode8.max_players, mode8.mode_type, mode8.team_life), (501, 1200, 24, 8, 150))

        mode7 = build_map_config_from_gamemap_row(
            {"ID": 206, "ModeType": 7, "timeLimitList": "240", "userNumMaxLimitList": "24", "BoutTimesList": "", "TeamLifeList": ""}
        )
        self.assertEqual((mode7.map_id, mode7.time_limit_or_bouts, mode7.max_players, mode7.mode_type, mode7.team_life), (206, 0, 24, 7, 0))

    def test_all_other_c2s_prepare_room_frames(self) -> None:
        cases = [
            (SetRoomSizeRequest(10), b"\x0e\x13\x0a"),
            (SetTeamLifeRequest(150), b"\x0e\x15\x96\x00"),
            (StartBattleRequest(True), b"\x0e\x17"),
            (StartBattleRequest(False), b"\x0e\x19"),
            (ReadyForBattleRequest(True), b"\x0e\x1b"),
            (ReadyForBattleRequest(False), b"\x0e\x20"),
            (SetTimeLimitRequest(600), struct.pack("<BBI", 0x0E, 0x1C, 600)),
            (KickPlayerRequest(10002), struct.pack("<BBI", 0x0E, 0x26, 10002)),
            (ChangeCampRequest(2), b"\x0e\x27\x02"),
            (ClientMapLoadingAck(501), struct.pack("<BBH", 0x0E, 0x37, 501)),
            (UpdateLoadProgressRequest(75), b"\x0e\x43\x4b"),
            (SetModeTimeRequest(8), b"\x0e\x4f\x08"),
        ]
        for obj, expected in cases:
            wire = obj.encode()
            self.assertEqual(wire, expected)
            self.assertEqual(decode_prepare_room_c2s(wire), obj)

    def test_all_s2c_prepare_room_delta_and_load_frames(self) -> None:
        cc = ChangeCampResponse(player_id=10001, camp=2)
        self.assertEqual(cc.encode(), struct.pack("<BBIB", 0x0E, 0x28, 10001, 2))
        self.assertEqual(ChangeCampResponse.decode(cc.encode()), cc)

        entry = bytearray(PLAYER_ENTRY_LENGTH)
        struct.pack_into("<I", entry, 0, 10002)
        entry[0x45] = 1
        add_user = AddRoomPrepareUserResponse(bytes(entry))
        add_wire = add_user.encode()
        self.assertEqual(len(add_wire), 72)
        self.assertEqual(add_wire[:2], b"\x0e\x29")
        dec_add = AddRoomPrepareUserResponse.decode(add_wire)
        self.assertEqual(dec_add.player_id, 10002)
        self.assertEqual(dec_add.camp, 1)

        rem = RemoveRoomUserResponse(10002)
        self.assertEqual(rem.encode(), struct.pack("<BBI", 0x0E, 0x2E, 10002))
        self.assertEqual(RemoveRoomUserResponse.decode(rem.encode()), rem)

        self.assertEqual(EnterFightLoadingResponse().encode(), b"\x0e\x31")
        self.assertEqual(EnterFightLoadingResponse.decode(b"\x0e\x31"), EnterFightLoadingResponse())

        self.assertEqual(StartLoadProgressResponse().encode(), b"\x0e\x41")
        self.assertEqual(StartLoadProgressResponse.decode(b"\x0e\x41"), StartLoadProgressResponse())

        upd = UpdateLoadProgressResponse(10001, 100)
        self.assertEqual(upd.encode(), struct.pack("<BBIB", 0x0E, 0x44, 10001, 100))
        self.assertEqual(UpdateLoadProgressResponse.decode(upd.encode()), upd)

        self.assertEqual(NotifyReturnPrepareSceneResponse().encode(), b"\x0e\x55")
        self.assertEqual(NotifyReturnPrepareSceneResponse.decode(b"\x0e\x55"), NotifyReturnPrepareSceneResponse())

        st = SendRoomUserStateDataResponse(10001, b"\x08\x01\x10\x02")
        st_wire = st.encode()
        self.assertEqual(st_wire, struct.pack("<BBIH", 0x0E, 0x67, 10001, 4) + b"\x08\x01\x10\x02")
        self.assertEqual(SendRoomUserStateDataResponse.decode(st_wire), st)

    def test_strict_validation_rejects_malformed_inputs(self) -> None:
        with self.assertRaises(PrepareRoomConfigCodecError):
            ChangeCampRequest(0).encode()
        with self.assertRaises(PrepareRoomConfigCodecError):
            ChangeCampResponse(10001, 3).encode()
        with self.assertRaises(PrepareRoomConfigCodecError):
            AddRoomPrepareUserResponse(b"\x00" * 69).encode()
        with self.assertRaises(PrepareRoomConfigCodecError):
            SendRoomUserStateDataResponse.decode(struct.pack("<BBIH", 0x0E, 0x67, 1, 5) + b"\x01\x02")
        with self.assertRaises(PrepareRoomConfigCodecError):
            MapConfigPayload.decode_c2s_0e11(b"\x0e\x12" + b"\x00" * 14)
        with self.assertRaises(PrepareRoomConfigCodecError):
            decode_prepare_room_c2s(b"\x0e\xfe")
        with self.assertRaises(PrepareRoomConfigCodecError):
            StartBattleRequest(1).encode()  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
