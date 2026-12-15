"""Unit tests for ``server.myhero_proto_codec`` (pure-stdlib Protobuf2 wire codecs
for all 5 embedded ``FileDescriptorProto`` schemas recovered from EngineCore.dll).
"""

from __future__ import annotations

import pathlib
import re
import struct
import unittest

from server.myhero_proto_codec import (
    QUEST_DATA_VERSION_NUM,
    USER_DATA_VERSION_NUM,
    AllQuestDataProto,
    BoxDataProto,
    ClientSysInfoProto,
    DailyItemDataProto,
    ElementBaseDataProto,
    ElementDataProto,
    EquipPackageDataProto,
    ItemAttributeProto,
    LevelRewardDataProto,
    LotteryAllGridDataProto,
    LotteryGridDataProto,
    MailAllItemDataProto,
    MailDetailProto,
    MailTitleListProto,
    MailTitleProto,
    MyHeroProtoError,
    PassiveSkillBinaryProto,
    PassiveSkillPlanProto,
    PassiveSkillSeriaDataProto,
    QuestBaseDataProto,
    QuestDataProto,
    QuestPriceDataProto,
    RewardDataProto,
    RewardItemProto,
    RoomBaseUserDataProto,
    SuggestionProto,
    SystemConfigAudioProto,
    SystemConfigFunctionProto,
    SystemConfigProto,
    SystemConfigVideoProto,
    UserAllItemDataProto,
    UserDailyDataProto,
    WatchedUserDataProto,
    _enc_varint,
    _iter_fields,
    _tag,
)

WORKSPACE = pathlib.Path(__file__).resolve().parents[1]
PROTO_DIR = WORKSPACE / "artifacts" / "reports" / "recovered_protos"


def _parse_proto_message_fields(proto_path: pathlib.Path) -> dict[str, dict[int, tuple[str, str]]]:
    """Parse ``message Name { label type name = number; ... }`` from recovered .proto."""
    text = proto_path.read_text(encoding="utf-8")
    msgs: dict[str, dict[int, tuple[str, str]]] = {}
    cur_msg: str | None = None
    brace_depth = 0
    in_enum = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        m_msg = re.match(r"^message\s+(\w+)\s*\{", line)
        if m_msg and cur_msg is None:
            cur_msg = m_msg.group(1)
            msgs[cur_msg] = {}
            brace_depth = 1
            in_enum = False
            continue
        if cur_msg is not None:
            if re.match(r"^enum\s+\w+\s*\{", line):
                in_enum = True
                brace_depth += 1
                continue
            if "{" in line:
                brace_depth += line.count("{")
            if "}" in line:
                brace_depth -= line.count("}")
                if brace_depth == 1:
                    in_enum = False
                elif brace_depth == 0:
                    cur_msg = None
                continue
            if not in_enum:
                m_f = re.match(r"^(required|optional|repeated)\s+([\w.]+)\s+\w+\s*=\s*(\d+)", line)
                if m_f:
                    label, ftype, fno = m_f.group(1), m_f.group(2), int(m_f.group(3))
                    msgs[cur_msg][fno] = (label, ftype)
    return msgs


def _expected_wire_type(ftype: str) -> int:
    if ftype in ("uint32", "uint64", "int32", "int64", "bool", "sint32", "sint64") or "VersionNum" in ftype:
        return 0
    if ftype in ("float", "fixed32", "sfixed32"):
        return 5
    if ftype in ("double", "fixed64", "sfixed64"):
        return 1
    return 2  # string, bytes, nested message


class TestProtoWirePrimitivesAndErrors(unittest.TestCase):
    def test_malformed_wire_inputs_raise(self) -> None:
        with self.assertRaises(MyHeroProtoError):
            _iter_fields("not-bytes")  # type: ignore[arg-type]
        # Truncated varint
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x08\x80")
        # Varint overflow (> 63 shift)
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x08" + b"\x81" * 11 + b"\x01")
        # Truncated length-delimited field
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x0a\x05abc")
        # Truncated fixed32
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x0d\x01\x02")
        # Truncated fixed64
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x09\x01\x02\x03\x04")
        # Unsupported wire type 3 (start group)
        with self.assertRaises(MyHeroProtoError):
            _iter_fields(b"\x0b")

    def test_type_strictness_on_encode(self) -> None:
        # bool must not be accepted as uint32
        with self.assertRaises(MyHeroProtoError):
            RoomBaseUserDataProto(level=True).encode()  # type: ignore[arg-type]
        # negative uint32 rejected
        with self.assertRaises(MyHeroProtoError):
            RoomBaseUserDataProto(level=-1).encode()
        # overflow uint32 rejected
        with self.assertRaises(MyHeroProtoError):
            RoomBaseUserDataProto(level=0x1_0000_0000).encode()
        # int must not be accepted as bool
        with self.assertRaises(MyHeroProtoError):
            ItemAttributeProto(num=1, bind=1).encode()  # type: ignore[arg-type]
        # bool must not be accepted as float
        with self.assertRaises(MyHeroProtoError):
            SystemConfigAudioProto(True, True, True, 0.5).encode()  # type: ignore[arg-type]
        # negative uint64 rejected
        with self.assertRaises(MyHeroProtoError):
            MailDetailProto(mail_id=1, main_text="hi", send_money=-5).encode()

    def test_unknown_fields_skipped_gracefully(self) -> None:
        base = RoomBaseUserDataProto(name="Hero", level=15).encode()
        extra = (
            _tag(99, 0) + _enc_varint(12345)
            + _tag(100, 2) + _enc_varint(3) + b"xyz"
            + _tag(101, 5) + struct.pack("<f", 1.5)
            + _tag(102, 1) + struct.pack("<Q", 0x1122334455667788)
        )
        decoded = RoomBaseUserDataProto.decode(base + extra)
        self.assertEqual(decoded, RoomBaseUserDataProto(name="Hero", level=15))


class TestUserDataProtos(unittest.TestCase):
    def test_room_base_user_data_roundtrip(self) -> None:
        msg = RoomBaseUserDataProto(
            name="疯狂勇士01",
            level=30,
            label=7,
            vip_level=3,
            vip_type=2,
            state=1,
            nick_name_color=0xFFCC00,
        )
        raw = msg.encode()
        self.assertEqual(RoomBaseUserDataProto.decode(raw), msg)
        self.assertEqual(RoomBaseUserDataProto.decode(b""), RoomBaseUserDataProto())

    def test_box_and_lottery_roundtrip(self) -> None:
        box = BoxDataProto(star=500, exp=1200, item_data=b"\x01\x02\x03", level=4)
        self.assertEqual(BoxDataProto.decode(box.encode()), box)

        grid = LotteryGridDataProto(
            grid_index=2,
            star=100,
            empty=False,
            free_open_chance=True,
            item_data=b"\xaa\xbb",
            exp=250,
            bluestone=10,
        )
        self.assertEqual(LotteryGridDataProto.decode(grid.encode()), grid)

        board = LotteryAllGridDataProto(
            quality=3,
            grid_num=12,
            open_grid_cost=50,
            opened_grid_data=(b"\x10", b"\x20"),
            all_grid_data=(grid, LotteryGridDataProto(grid_index=3, empty=True)),
            min_percent_item_data=(b"\xfe\xff",),
        )
        self.assertEqual(LotteryAllGridDataProto.decode(board.encode()), board)
        with self.assertRaises(MyHeroProtoError):
            LotteryAllGridDataProto.decode(b"")

    def test_passive_skill_and_watched_user_roundtrip(self) -> None:
        ps = PassiveSkillBinaryProto(
            level_add_talent_point_num=10,
            vip_add_talent_point_num=2,
            bought_talent_point_num=3,
            select_plan_index=1,
            passive_skill_plan=(
                PassiveSkillPlanProto((PassiveSkillSeriaDataProto(101, 3), PassiveSkillSeriaDataProto(102, 5))),
                PassiveSkillPlanProto(()),
            ),
            version_num=USER_DATA_VERSION_NUM,
        )
        self.assertEqual(PassiveSkillBinaryProto.decode(ps.encode()), ps)
        with self.assertRaises(MyHeroProtoError):
            PassiveSkillSeriaDataProto.decode(_tag(1, 0) + _enc_varint(101))

        watched = WatchedUserDataProto(
            equip_package_data=EquipPackageDataProto((b"\x01\x02", b"\x03\x04")),
            version_num=USER_DATA_VERSION_NUM,
        )
        self.assertEqual(WatchedUserDataProto.decode(watched.encode()), watched)

        all_items = UserAllItemDataProto((b"\xaa", b"\xbb\xcc"))
        self.assertEqual(UserAllItemDataProto.decode(all_items.encode()), all_items)
        self.assertEqual([fn for fn, _, _ in _iter_fields(all_items.encode())], [1, 1])

    def test_daily_data_and_sys_info_roundtrip(self) -> None:
        daily = UserDailyDataProto(
            init_level=5,
            exp=300,
            star=90,
            blue_stone=12,
            kill_num=8,
            killed_num=3,
            first_blood_times=1,
            max_serial_kill_num=4,
            revenge_times=2,
            game_share_times=1,
            complete_war_times=5,
            handover_day_quest_num=3,
            fresh_lottery_times=2,
            use_cream_num=1,
            item_data=DailyItemDataProto((1001, 1002, 1003)),
        )
        self.assertEqual(UserDailyDataProto.decode(daily.encode()), daily)

        # Packed repeated uint32 tolerance on DailyItemData.itemList
        packed_body = _enc_varint(10) + _enc_varint(20) + _enc_varint(300)
        packed_wire = _tag(1, 2) + _enc_varint(len(packed_body)) + packed_body
        self.assertEqual(DailyItemDataProto.decode(packed_wire), DailyItemDataProto((10, 20, 300)))

        sys_info = ClientSysInfoProto(
            user_name="玩家A",
            version_num="1.0.2013",
            mac_addr="00:11:22:33:44:55",
            ip="127.0.0.1",
            ping=24,
            mem_total_size=4096,
            max_used_mem_size=1024,
            virtual_mem_size=2048,
            cpu_type="Intel Core",
            frame=60,
            gpu_type="GTX",
            gpu_mem_size=1024,
            max_mem_time_stamp=1700000000,
            virtual_mem_time_stamp=1700000001,
            account_name="acc001",
        )
        self.assertEqual(ClientSysInfoProto.decode(sys_info.encode()), sys_info)


class TestItemMailQuestSystemConfigProtos(unittest.TestCase):
    def test_item_attribute_roundtrip_and_required(self) -> None:
        item = ItemAttributeProto(
            num=5,
            bind=True,
            overdue_time_in_sec=86400,
            overdue=False,
            received=True,
            used=False,
            viewed=True,
            valid_times=3,
            real_profession_level=4,
            init_time_in_day=7,
            overdue_time_on_receive=3600,
        )
        self.assertEqual(ItemAttributeProto.decode(item.encode()), item)
        with self.assertRaises(MyHeroProtoError):
            ItemAttributeProto.decode(b"")

    def test_mail_protos_roundtrip_and_required(self) -> None:
        mt = MailTitleProto(
            create_time_in_sec=1700000000,
            mail_type=1,
            mail_id=42,
            from_id=100,
            dest_id=200,
            mail_state=0,
            title="系统奖励",
            from_user_name="系统",
            dest_user_name="勇士",
            have_attachment=True,
        )
        mtl = MailTitleListProto((mt,))
        self.assertEqual(MailTitleListProto.decode(mtl.encode()), mtl)
        with self.assertRaises(MyHeroProtoError):
            MailTitleProto.decode(_tag(1, 0) + _enc_varint(1))

        mail_items = MailAllItemDataProto((b"\xde\xad", b"\xbe\xef"))
        self.assertEqual(MailAllItemDataProto.decode(mail_items.encode()), mail_items)
        # Mail.AllItemData uses field 4 (distinct from UserData.AllItemData field 1)
        self.assertEqual([fn for fn, _, _ in _iter_fields(mail_items.encode())], [4, 4])

        detail = MailDetailProto(
            mail_id=42,
            main_text="恭喜获得战利品",
            send_money=0x1_0000_0001,  # uint64 > 32-bit
            all_item_data=mail_items.encode(),
        )
        self.assertEqual(MailDetailProto.decode(detail.encode()), detail)
        with self.assertRaises(MyHeroProtoError):
            MailDetailProto.decode(_tag(1, 0) + _enc_varint(42))

        sug = SuggestionProto(type=2, title="建议", content="希望增加新地图")
        self.assertEqual(SuggestionProto.decode(sug.encode()), sug)
        with self.assertRaises(MyHeroProtoError):
            SuggestionProto.decode(_tag(1, 0) + _enc_varint(2))

    def test_quest_protos_full_hierarchy_roundtrip(self) -> None:
        ri = RewardItemProto(item_base_id=5001, num=2, need_bind=True, overdue_time_in_sec=7200)
        rd = RewardDataProto(
            reward_type=1,
            reward_exp=500,
            money_type=1,
            money_num=100,
            reward_item_list=(ri,),
            optional_reward_item_list=(RewardItemProto(item_base_id=5002, num=1),),
        )
        lr = LevelRewardDataProto(level_need_num=5, reward_data=rd)
        eb = ElementBaseDataProto(
            element_id=10,
            need_type=3,
            need_num=5,
            desc="击杀5名敌军",
            level_reward_data=(lr,),
        )
        qbase = QuestBaseDataProto(
            quest_id=9001,
            title="新手首战",
            type=1,
            desc="完成一场迷雾森林对战",
            element_base_data=(eb,),
            reward_data=(rd,),
            price_data=(QuestPriceDataProto(money_type=2, money_num=50),),
            client_script="quest_9001.lua",
            need_level=1,
            max_level=30,
        )
        qbase_raw = qbase.encode()
        self.assertEqual(QuestBaseDataProto.decode(qbase_raw), qbase)
        # Field 4 is intentionally skipped in QuestBaseData
        self.assertNotIn(4, [fn for fn, _, _ in _iter_fields(qbase_raw)])

        qdata = QuestDataProto(
            quest_id=9001,
            state=2,
            reward_level=1,
            element_data=(ElementDataProto(element_id=10, completed_num=5),),
            quest_base_data=qbase_raw,
        )
        all_q = AllQuestDataProto(
            quest_data=(qdata,),
            fresh_day_quest_time_in_sec=1700000100,
            fresh_day_quest_times=1,
            fresh_day_challenge_quest_time_in_sec=1700000200,
            fresh_week_challenge_quest_time_in_sec=1700000300,
            version_num=QUEST_DATA_VERSION_NUM,
        )
        self.assertEqual(AllQuestDataProto.decode(all_q.encode()), all_q)

        for cls in (
            ElementDataProto,
            RewardItemProto,
            RewardDataProto,
            LevelRewardDataProto,
            ElementBaseDataProto,
            QuestPriceDataProto,
            QuestBaseDataProto,
            QuestDataProto,
        ):
            with self.assertRaises(MyHeroProtoError):
                cls.decode(b"")

    def test_system_config_roundtrip_and_required(self) -> None:
        cfg = SystemConfigProto(
            audio=SystemConfigAudioProto(True, 0.75, False, 0.25),
            video=SystemConfigVideoProto(True, 2, 4, 3),
            func=SystemConfigFunctionProto(True, False, True, False, True, False),
        )
        decoded = SystemConfigProto.decode(cfg.encode())
        self.assertEqual(decoded, cfg)
        self.assertAlmostEqual(decoded.audio.bgm_volume, 0.75, places=6)
        self.assertAlmostEqual(decoded.audio.game_sound_volume, 0.25, places=6)
        for cls in (SystemConfigAudioProto, SystemConfigVideoProto, SystemConfigFunctionProto, SystemConfigProto):
            with self.assertRaises(MyHeroProtoError):
                cls.decode(b"")


class TestCrossCheckAgainstRecoveredProtoSchemas(unittest.TestCase):
    """Verify every encoded codec matches field numbers and wire types in recovered_protos/*.proto."""

    def test_all_32_codecs_match_recovered_proto_files(self) -> None:
        if not PROTO_DIR.is_dir():
            self.skipTest("recovered_protos directory not present")

        samples: list[tuple[str, str, object]] = [
            ("ItemAttribute.proto", "ItemAttribute", ItemAttributeProto(1, True, 2, False, True, False, True, 3, 4, 5, 6)),
            ("Mail.proto", "MailTitle", MailTitleProto(1, 2, 3, 4, "t", 5, 6, "a", "b", True)),
            ("Mail.proto", "MailTitleList", MailTitleListProto((MailTitleProto(1, 2, 3, 4, "t"),))),
            ("Mail.proto", "AllItemData", MailAllItemDataProto((b"x",))),
            ("Mail.proto", "MailDetail", MailDetailProto(1, "m", b"a", 99)),
            ("Mail.proto", "Suggestion", SuggestionProto(1, "t", "c")),
            ("SystemConfig.proto", "SystemConfig_Audio", SystemConfigAudioProto(True, 0.5, True, 0.5)),
            ("SystemConfig.proto", "SystemConfig_Video", SystemConfigVideoProto(True, 1, 2, 3)),
            ("SystemConfig.proto", "SystemConfig_Function", SystemConfigFunctionProto(True, False, True, False, True, False)),
            (
                "SystemConfig.proto",
                "SystemConfig",
                SystemConfigProto(
                    SystemConfigAudioProto(True, 0.5, True, 0.5),
                    SystemConfigVideoProto(True, 1, 2, 3),
                    SystemConfigFunctionProto(True, False, True, False, True, False),
                ),
            ),
            ("UserData.proto", "AllItemData", UserAllItemDataProto((b"x",))),
            ("UserData.proto", "BoxData", BoxDataProto(1, 2, b"x", 3)),
            ("UserData.proto", "LotteryGridData", LotteryGridDataProto(1, 2, True, False, b"x", 3, 4)),
            (
                "UserData.proto",
                "LotteryAllGridData",
                LotteryAllGridDataProto(1, 2, 3, (b"a",), (LotteryGridDataProto(1),), (b"b",)),
            ),
            ("UserData.proto", "PassiveSkillSeriaData", PassiveSkillSeriaDataProto(1, 2)),
            ("UserData.proto", "PassiveSkillPlan", PassiveSkillPlanProto((PassiveSkillSeriaDataProto(1, 2),))),
            (
                "UserData.proto",
                "PassiveSkillBinary",
                PassiveSkillBinaryProto(1, 2, 3, 4, (PassiveSkillPlanProto(),), USER_DATA_VERSION_NUM),
            ),
            ("UserData.proto", "EquipPackageData", EquipPackageDataProto((b"x",))),
            ("UserData.proto", "WatchedUserData", WatchedUserDataProto(EquipPackageDataProto(), USER_DATA_VERSION_NUM)),
            ("UserData.proto", "RoomBaseUserData", RoomBaseUserDataProto("n", 1, 2, 3, 4, 5, 6)),
            ("UserData.proto", "DailyItemData", DailyItemDataProto((1, 2))),
            (
                "UserData.proto",
                "UserDailyData",
                UserDailyDataProto(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, DailyItemDataProto((1,))),
            ),
            (
                "UserData.proto",
                "ClientSysInfo",
                ClientSysInfoProto("a", "b", "c", "d", 1, 2, 3, 4, "e", 5, "f", 6, 7, 8, "g"),
            ),
            ("Quest.proto", "RewardItem", RewardItemProto(1, 2, True, 3)),
            (
                "Quest.proto",
                "RewardData",
                RewardDataProto(1, 2, 3, 4, (RewardItemProto(1, 1),), (RewardItemProto(2, 1),)),
            ),
            (
                "Quest.proto",
                "LevelRewardData",
                LevelRewardDataProto(1, RewardDataProto(1)),
            ),
            (
                "Quest.proto",
                "ElementBaseData",
                ElementBaseDataProto(1, 2, 3, "d", (LevelRewardDataProto(1, RewardDataProto(1)),)),
            ),
            ("Quest.proto", "QuestPriceData", QuestPriceDataProto(1, 2)),
            (
                "Quest.proto",
                "QuestBaseData",
                QuestBaseDataProto(
                    1,
                    "t",
                    2,
                    "d",
                    1,
                    30,
                    (ElementBaseDataProto(1, 2),),
                    (RewardDataProto(1),),
                    (QuestPriceDataProto(1, 2),),
                    "s.lua",
                ),
            ),
            ("Quest.proto", "ElementData", ElementDataProto(1, 2)),
            ("Quest.proto", "QuestData", QuestDataProto(1, 2, 3, (ElementDataProto(1, 2),), b"x")),
            (
                "Quest.proto",
                "AllQuestData",
                AllQuestDataProto((QuestDataProto(1, 2),), 1, 2, 3, 4, QUEST_DATA_VERSION_NUM),
            ),
        ]

        parsed_cache: dict[str, dict[str, dict[int, tuple[str, str]]]] = {}
        for proto_file, msg_name, instance in samples:
            if proto_file not in parsed_cache:
                parsed_cache[proto_file] = _parse_proto_message_fields(PROTO_DIR / proto_file)
            schema_fields = parsed_cache[proto_file][msg_name]
            raw = instance.encode()  # type: ignore[attr-defined]
            encoded_pairs = {(fn, wt) for fn, wt, _ in _iter_fields(raw)}
            expected_pairs = {(fno, _expected_wire_type(ftype)) for fno, (_, ftype) in schema_fields.items()}
            self.assertEqual(
                encoded_pairs,
                expected_pairs,
                msg=f"Wire field/type mismatch for {proto_file}:{msg_name}",
            )


if __name__ == "__main__":
    unittest.main()
