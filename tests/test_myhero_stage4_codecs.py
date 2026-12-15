"""Unit tests for Stage 4 standalone codecs:
- server.myhero_battle_interact_codec
- server.myhero_outer_loop_codec
"""

from __future__ import annotations

import struct
import unittest

from server.myhero_battle_interact_codec import (
    BattleExitTriggerRequest,
    BattleInteractCodecError,
    BuildingContactRequest,
    FightRewardBoxDataResponse,
    NpcTriggerVisualResponse,
    OtherObjectHitNpcTriggerRequest,
    SceneNpcTriggerRequest,
    SceneTouchPickupRequest,
    SpringBoardCompressRequest,
)
from server.myhero_outer_loop_codec import (
    BagOp0605Request,
    BagOp0608Request,
    BagOp0621Request,
    ChatChannelBroadcast,
    ChatSendRequest,
    ChatSystemMessage,
    GuideFlagFrame,
    GuideNoticeFrame,
    MagicBoxAction0631Request,
    MailNotifyFrame,
    OuterLoopCodecError,
    PackageOpenCellRequest,
    QuestActionRequest,
    QuestListProtobufResponse,
    QuestListRequest,
    S2C_GUIDE_CENTER_NOTICE,
    S2C_GUIDE_NOTICE_16,
    S2C_MAIL_EVENT_1148,
    S2C_MAIL_STATE_ON,
    SelectGuideModeRequest,
)


class TestStage4BattleInteractCodec(unittest.TestCase):
    def test_scene_04_triggers_exact_wire(self) -> None:
        cases = [
            (SceneNpcTriggerRequest(9001), struct.pack("<BBI", 0x04, 0x2B, 9001), SceneNpcTriggerRequest.decode),
            (SpringBoardCompressRequest(9002), struct.pack("<BBI", 0x04, 0x26, 9002), SpringBoardCompressRequest.decode),
            (BuildingContactRequest(9003), struct.pack("<BBI", 0x04, 0x41, 9003), BuildingContactRequest.decode),
            (SceneTouchPickupRequest(9004), struct.pack("<BBI", 0x04, 0x1D, 9004), SceneTouchPickupRequest.decode),
            (OtherObjectHitNpcTriggerRequest(500, 2, 9005), struct.pack("<BBIBI", 0x04, 0x64, 500, 2, 9005), OtherObjectHitNpcTriggerRequest.decode),
            (NpcTriggerVisualResponse(9005), struct.pack("<BBI", 0x04, 0x65, 9005), NpcTriggerVisualResponse.decode),
            (BattleExitTriggerRequest(), b"\x04\x74", BattleExitTriggerRequest.decode),
        ]
        for obj, expected, dec in cases:
            wire = obj.encode()
            self.assertEqual(wire, expected)
            self.assertEqual(dec(wire), obj)

    def test_s2c_071e_boxdata_protobuf_roundtrip(self) -> None:
        box = FightRewardBoxDataResponse.for_item_base_id(11, stars=250, exp=500, level=1)
        wire = box.encode()
        self.assertEqual(wire[:2], b"\x07\x1e")
        dec = FightRewardBoxDataResponse.decode(wire)
        self.assertEqual(dec, box)
        self.assertEqual(dec.stars, 250)
        self.assertEqual(dec.exp, 500)
        self.assertEqual(dec.item_base_id, 11)
        self.assertEqual(dec.level, 1)

    def test_rejects_malformed_battle_interact(self) -> None:
        with self.assertRaises(BattleInteractCodecError):
            SceneNpcTriggerRequest.decode(b"\x04\x2b\x01\x02")
        with self.assertRaises(BattleInteractCodecError):
            FightRewardBoxDataResponse.decode(b"\x07\x1e\x05\x00\x08\x01")


class TestStage4OuterLoopCodec(unittest.TestCase):
    def test_chat_05_roundtrip(self) -> None:
        req = ChatSendRequest(channel=1, message="你好勇士")
        wire = req.encode()
        self.assertEqual(wire[:3], b"\x05\x03\x01")
        self.assertEqual(ChatSendRequest.decode(wire), req)

        sys_msg = ChatSystemMessage(message="系统公告", flag_03=1)
        sys_wire = sys_msg.encode()
        self.assertEqual(ChatSystemMessage.decode(sys_wire), sys_msg)

        bc = ChatChannelBroadcast(channel=1, sender_id=10001, sender_name="测试玩家", message="开团了", flags_u8=3)
        bc_wire = bc.encode()
        self.assertEqual(len(bc_wire), 42 + len("开团了".encode("utf-8")))
        self.assertEqual(ChatChannelBroadcast.decode(bc_wire), bc)

    def test_bag_magicbox_mail_quest_guide_roundtrip(self) -> None:
        cases = [
            (BagOp0605Request(1, 2, 3), BagOp0605Request.decode, 10),
            (BagOp0608Request(10, 20, 30, 0), BagOp0608Request.decode, 13),
            (BagOp0621Request(42, 7), BagOp0621Request.decode, 8),
            (PackageOpenCellRequest(1, 25), PackageOpenCellRequest.decode, 4),
            (MagicBoxAction0631Request(1, 5), MagicBoxAction0631Request.decode, 10),
            (MailNotifyFrame(S2C_MAIL_EVENT_1148), MailNotifyFrame.decode, 2),
            (MailNotifyFrame(S2C_MAIL_STATE_ON), MailNotifyFrame.decode, 2),
            (QuestActionRequest(101, 1), QuestActionRequest.decode, 5),
            (QuestListRequest(), QuestListRequest.decode, 2),
            (QuestListProtobufResponse(b"\x08\x01\x10\x02"), QuestListProtobufResponse.decode, 8),
            (SelectGuideModeRequest(1), SelectGuideModeRequest.decode, 3),
            (GuideNoticeFrame(S2C_GUIDE_NOTICE_16, 12), GuideNoticeFrame.decode, 6),
            (GuideNoticeFrame(S2C_GUIDE_CENTER_NOTICE, 99), GuideNoticeFrame.decode, 6),
            (GuideFlagFrame(1), GuideFlagFrame.decode, 3),
        ]
        for obj, dec, expected_len in cases:
            wire = obj.encode()
            self.assertEqual(len(wire), expected_len)
            self.assertEqual(dec(wire), obj)

    def test_rejects_malformed_outer_loop(self) -> None:
        with self.assertRaises(OuterLoopCodecError):
            SelectGuideModeRequest(3).encode()
        with self.assertRaises(OuterLoopCodecError):
            ChatSendRequest.decode(b"\x05\x03\x01\x05\x00ab")
        with self.assertRaises(OuterLoopCodecError):
            QuestListProtobufResponse.decode(b"\x16\x03\x04\x00\x01")
        with self.assertRaises(OuterLoopCodecError):
            MailNotifyFrame(0x09).encode()


if __name__ == "__main__":
    unittest.main()
