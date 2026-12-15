"""Pure-stdlib, zero-I/O gameplay progression, economy, mode, VIP, shop, and NPC
catalogs for MyHero (2013), extracted verbatim from v3 ``Resource.data``
(SHA256 ``9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e``).

Covers 14 core ``.tbl32`` tables with exact lossless primary/composite keys (497 verified rows total):
- ``GameMode.tbl32`` (6 modes, key: ``ID``)
- ``CharacterLevel.tbl32`` (89 levels, key: ``ID``)
- ``VipLevel.tbl32`` (7 VIP tiers, key: ``ID``)
- ``LoginSignReward.tbl32`` (32 daily sign-in tiers, key: ``ID``)
- ``UserReward.tbl32`` (18 level-up reward chests, composite key: ``(ID, level)``)
- ``PackageOpen.tbl32`` (35 bag expansion steps, composite key: ``(ID, stage)``)
- ``Label.tbl32`` (14 character titles, key: ``ID``)
- ``ArsenalData.tbl32`` (10 arsenal upgrades, composite key: ``(ID, Level)``)
- ``Guide.tbl32`` (6 newbie tutorial rewards, key: ``ID``)
- ``SquareNpcInfo.tbl32`` (8 main-square NPCs, key: ``ID``)
- ``NpcBase.tbl32`` (93 NPC/monster/princess/scene entities, key: ``ID``)
- ``ItemBuffEffect.tbl32`` (17 item buff effects, composite key: ``(BuffOverTimeType, ID)``)
- ``ShopTab.tbl32`` (4 shop tabs, composite key: ``(ID, TabID)``)
- ``ShopItem.tbl32`` (158 shop items, composite key: ``(ID, firstPageID, secondPageID, pos)``)

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Mapping, Tuple


@dataclass(frozen=True)
class RewardItemSpec:
    item_id: int
    count: int
    bind: bool
    overdue_sec: int


@dataclass(frozen=True)
class ShopPriceOption:
    money_type: int
    price: int
    duration_sec: int


def parse_reward_item_tuples(raw: str) -> Tuple[RewardItemSpec, ...]:
    """Parse ``itemID-count-bind-overdue;...`` reward strings."""
    out: list[RewardItemSpec] = []
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = [b.strip() for b in part.split("-")]
        if len(bits) >= 4:
            out.append(RewardItemSpec(int(bits[0]), int(bits[1]), bool(int(bits[2])), int(bits[3])))
        elif len(bits) == 2:
            out.append(RewardItemSpec(int(bits[0]), int(bits[1]), False, 0))
    return tuple(out)


def parse_shop_price_options(raw: str) -> Tuple[ShopPriceOption, ...]:
    """Parse ``moneyType-price-durationSec;...`` strings from ``ShopItem.tbl32``."""
    out: list[ShopPriceOption] = []
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        bits = [b.strip() for b in part.split("-")]
        if len(bits) == 3:
            out.append(ShopPriceOption(int(bits[0]), int(bits[1]), int(bits[2])))
        elif len(bits) == 2:
            out.append(ShopPriceOption(int(bits[0]), int(bits[1]), 0))
    return tuple(out)


def parse_semicolon_ints(raw: str) -> Tuple[int, ...]:
    return tuple(int(p.strip()) for p in (raw or "").split(";") if p.strip())


@dataclass(frozen=True)
class GameModeEntry:
    id: int
    map_id: int
    name: str
    create_room_index: int
    victory_conditions: str
    mode_desc: str
    time_mode: int
    map_id_list_raw: str
    need_open: int
    need_show: int

    @property
    def map_ids(self) -> Tuple[int, ...]:
        return parse_semicolon_ints(self.map_id_list_raw)


@dataclass(frozen=True)
class CharacterLevelEntry:
    id: int
    exp_needed: int
    war_result_award_param: str
    level_award_param: str
    open_lottery_grid_cost_param: str
    reward_talent_point_num: int
    max_buy_talent_point_num: int
    challenge_profession_times: int
    rest_base_exp: int
    grab_gold_exp_on_time: int


@dataclass(frozen=True)
class VipLevelEntry:
    id: int
    max_grow_value: int
    vip_package_grid_num: int
    add_war_award_exp_percent: float
    add_war_award_exp_value: int
    add_war_award_money_percent: float
    add_war_award_money_value: int
    no_run_off_punish: bool
    can_be_kicked: bool
    shop_price_discount_percent: int
    super_room: bool
    add_war_box_open_num: int
    add_rest_exp_percent: int
    add_talent_point: int
    add_max_friend_num: int
    add_max_black_num: int


@dataclass(frozen=True)
class LoginSignRewardEntry:
    id: int
    exp: int
    diamond: int
    star: int
    blue_stone: int
    item_list_raw: str

    @property
    def items(self) -> Tuple[RewardItemSpec, ...]:
        return parse_reward_item_tuples(self.item_list_raw)


@dataclass(frozen=True)
class UserRewardEntry:
    id: int
    level: int
    exp_num: int
    diamond_num: int
    stars_num: int
    sapphire_num: int
    item_raw: str

    @property
    def items(self) -> Tuple[RewardItemSpec, ...]:
        return parse_reward_item_tuples(self.item_raw)


@dataclass(frozen=True)
class PackageOpenEntry:
    id: int
    stage: int
    need_level: int
    money_type: int
    money_value: int


@dataclass(frozen=True)
class LabelEntry:
    id: int
    need_level: int
    price_raw: str
    res: str


@dataclass(frozen=True)
class ArsenalDataEntry:
    id: int
    level: int
    name: str
    build_name: str
    skill1_name: str
    skill2_name: str
    need_money: int
    money_type: int


@dataclass(frozen=True)
class GuideRewardEntry:
    id: int
    money_type: int
    money_num: int
    exp: int
    item_list_raw: str

    @property
    def items(self) -> Tuple[RewardItemSpec, ...]:
        return parse_reward_item_tuples(self.item_list_raw)


@dataclass(frozen=True)
class SquareNpcEntry:
    id: int
    npc_id: int
    is_active: bool
    is_load: bool
    can_click: bool
    name_offset: float = 0.0
    disable_image_raw: str = "null"


@dataclass(frozen=True)
class NpcBaseEntry:
    id: int
    name: str
    npc_type: int
    sub_type: int
    obj_file: str
    osm_file: str
    can_be_attack: bool


@dataclass(frozen=True)
class ItemBuffEffectEntry:
    id: int
    overtime_type: int
    name: str
    desc: str
    param: str
    show_pos: int


@dataclass(frozen=True)
class ShopTabEntry:
    id: int
    tab_id: int
    tab_name: str
    second_tab_raw: str


@dataclass(frozen=True)
class ShopItemEntry:
    id: int
    first_page_id: int
    second_page_id: int
    pos: int
    item_base_id: int
    price_raw: str
    need_bind: bool

    @property
    def price_options(self) -> Tuple[ShopPriceOption, ...]:
        return parse_shop_price_options(self.price_raw)


GAME_MODE_CATALOG: Final[Mapping[int, GameModeEntry]] = {
    0: GameModeEntry(0, 0, '随机模式', 0, '随机一个模式', '随机选择一个模式进行游戏', '时间', '0', 0, 0),
    1: GameModeEntry(1, 1, '抢公主', 1, '胜利条件：将自己的公主带回城堡！', '背景故事：公主被抢走了，拿起武器营救我们的公主吧！', '时间', '1;2;3;4;5;6', 1, 0),
    2: GameModeEntry(2, 101, '大乱斗', 2, '模式目标：最大限度击杀敌人', '背景故事：宁可错杀一万，不会放走一人', '时间', '101;102;103', 1, 0),
    6: GameModeEntry(6, 401, '僵尸模式', 4, '作为人类生存下去既是胜利', '所有人都变了，城堡也没了，它们来了', '回合', '401', 0, 0),
    7: GameModeEntry(7, 206, '抢金币', 0, '随机一个模式', '抢金币', '时间', '206', 999, 0),
    8: GameModeEntry(8, 501, '团队乱斗', 3, '将对方的团队生命值降低为0', '击杀敌对阵营玩家，使敌对阵营团队生命值降低到0', '时间', '501;502;503;504;505;506;507;508;509', 1, 0),
}

CHARACTER_LEVEL_CATALOG: Final[Mapping[int, CharacterLevelEntry]] = {
    1: CharacterLevelEntry(1, 1600, '1-500-50;2-200-50;8-400-50', 2.0, 1.0, 0, 0, 0, 1.4110000133514404, 1),
    2: CharacterLevelEntry(2, 2100, '1-500-50;2-200-50;8-400-50', 3.0, 1.0, 0, 0, 0, 1.5110000371932983, 2),
    3: CharacterLevelEntry(3, 7300, '1-500-50;2-200-50;8-400-50', 4.0, 1.0, 0, 0, 1, 1.611434817314148, 3),
    4: CharacterLevelEntry(4, 8700, '1-500-50;2-200-50;8-400-50', 5.0, 1.0, 0, 0, 0, 1.918724775314331, 4),
    5: CharacterLevelEntry(5, 10000, '1-500-50;2-200-50;8-400-50', 6.0, 1.0, 0, 0, 1, 2.2260146141052246, 5),
    6: CharacterLevelEntry(6, 15700, '1-500-50;2-200-50;8-400-50', 7.0, 1.0, 0, 0, 0, 3.4672539234161377, 6),
    7: CharacterLevelEntry(7, 17600, '1-500-50;2-200-50;8-400-50', 8.0, 1.0, 0, 0, 0, 3.8869900703430176, 7),
    8: CharacterLevelEntry(8, 23200, '1-500-50;2-200-50;8-400-50', 9.0, 1.0, 0, 0, 1, 5.135604381561279, 8),
    9: CharacterLevelEntry(9, 31300, '1-500-50;2-200-50;8-400-50', 10.0, 1.0, 0, 0, 0, 6.910348892211914, 9),
    10: CharacterLevelEntry(10, 47000, '1-2000-50;2-700-50;8-1600-50', 12.0, 1.0, 0, 0, 0, 10.370989799499512, 10),
    11: CharacterLevelEntry(11, 52600, '1-2000-50;2-700-50;8-1600-50', 14.0, 1.0, 0, 0, 0, 11.601471900939941, 11),
    12: CharacterLevelEntry(12, 68900, '1-2000-50;2-700-50;8-1600-50', 16.0, 1.0, 0, 0, 0, 15.193264961242676, 12),
    13: CharacterLevelEntry(13, 75500, '1-2000-50;2-700-50;8-1600-50', 18.0, 1.0, 0, 0, 0, 16.649961471557617, 13),
    14: CharacterLevelEntry(14, 82100, '1-2000-50;2-700-50;8-1600-50', 20.0, 1.0, 0, 0, 0, 18.105337142944336, 14),
    15: CharacterLevelEntry(15, 102500, '1-2000-50;2-700-50;8-1600-50', 22.0, 1.0, 0, 0, 0, 22.603313446044922, 15),
    16: CharacterLevelEntry(16, 110100, '1-2000-50;2-700-50;8-1600-50', 24.0, 1.0, 0, 0, 0, 24.286226272583008, 16),
    17: CharacterLevelEntry(17, 117700, '1-2000-50;2-700-50;8-1600-50', 26.0, 1.0, 0, 0, 0, 25.967817306518555, 17),
    18: CharacterLevelEntry(18, 154300, '1-2000-50;2-700-50;8-1600-50', 28.0, 1.0, 0, 0, 0, 34.03095626831055, 18),
    19: CharacterLevelEntry(19, 163700, '1-2000-50;2-700-50;8-1600-50', 30.0, 1.0, 0, 0, 0, 36.10091018676758, 19),
    20: CharacterLevelEntry(20, 301300, '1-10000-50;2-3300-50;8-8000-50', 40.0, 1.0, 0, 0, 0, 66.43216705322266, 20),
    21: CharacterLevelEntry(21, 349900, '1-10000-50;2-3300-50;8-8000-50', 43.0, 1.0, 0, 0, 0, 77.14411163330078, 21),
    22: CharacterLevelEntry(22, 365500, '1-10000-50;2-3300-50;8-8000-50', 46.0, 1.0, 0, 0, 0, 80.58837127685547, 22),
    23: CharacterLevelEntry(23, 381100, '1-10000-50;2-3300-50;8-8000-50', 49.0, 1.0, 0, 0, 0, 84.03394317626953, 23),
    24: CharacterLevelEntry(24, 435900, '1-10000-50;2-3300-50;8-8000-50', 52.0, 1.0, 0, 0, 0, 96.10450744628906, 24),
    25: CharacterLevelEntry(25, 453000, '1-10000-50;2-3300-50;8-8000-50', 55.0, 1.0, 0, 0, 0, 99.88874816894531, 25),
    26: CharacterLevelEntry(26, 470200, '1-10000-50;2-3300-50;8-8000-50', 58.0, 1.0, 0, 0, 0, 103.67430877685547, 26),
    27: CharacterLevelEntry(27, 562400, '1-10000-50;2-3300-50;8-8000-50', 61.0, 1.0, 0, 0, 0, 123.99083709716797, 27),
    28: CharacterLevelEntry(28, 582200, '1-10000-50;2-3300-50;8-8000-50', 64.0, 1.0, 0, 0, 0, 128.35829162597656, 28),
    29: CharacterLevelEntry(29, 729900, '1-10000-50;2-3300-50;8-8000-50', 67.0, 1.0, 0, 0, 0, 160.9294891357422, 29),
    30: CharacterLevelEntry(30, 1504900, '1-24500-50;2-8000-5;8-19600-50', 70.0, 1.0, 0, 0, 0, 331.7839660644531, 30),
    31: CharacterLevelEntry(31, 1831800, '1-24500-50;2-8000-5;8-19600-50', 74.0, 1.0, 0, 0, 0, 403.84649658203125, 31),
    32: CharacterLevelEntry(32, 1894900, '1-24500-50;2-8000-5;8-19600-50', 78.0, 1.0, 0, 0, 0, 417.7471618652344, 32),
    33: CharacterLevelEntry(33, 1959500, '1-24500-50;2-8000-5;8-19600-50', 82.0, 1.0, 0, 0, 0, 431.9935302734375, 33),
    34: CharacterLevelEntry(34, 2025800, '1-24500-50;2-8000-5;8-19600-50', 86.0, 1.0, 0, 0, 0, 446.6067810058594, 34),
    35: CharacterLevelEntry(35, 2148500, '1-24500-50;2-8000-5;8-19600-50', 90.0, 1.0, 0, 0, 0, 473.6680908203125, 35),
    36: CharacterLevelEntry(36, 2219900, '1-24500-50;2-8000-5;8-19600-50', 94.0, 1.0, 0, 0, 0, 489.3978271484375, 36),
    37: CharacterLevelEntry(37, 2293200, '1-24500-50;2-8000-5;8-19600-50', 98.0, 1.0, 0, 0, 0, 505.5567932128906, 37),
    38: CharacterLevelEntry(38, 2368500, '1-24500-50;2-8000-5;8-19600-50', 102.0, 1.0, 0, 0, 0, 522.1648559570312, 38),
    39: CharacterLevelEntry(39, 2491400, '1-24500-50;2-8000-5;8-19600-50', 105.0, 1.0, 0, 0, 0, 549.2507934570312, 39),
    40: CharacterLevelEntry(40, 3385200, '1-45500-50;2-14800-50;8-36400-50', 110.0, 1.0, 0, 0, 0, 746.30078125, 40),
    41: CharacterLevelEntry(41, 3562900, '1-45500-50;2-14800-50;8-36400-50', 115.0, 1.0, 0, 0, 0, 785.474853515625, 41),
    42: CharacterLevelEntry(42, 3663600, '1-45500-50;2-14800-50;8-36400-50', 120.0, 1.0, 0, 0, 0, 807.685791015625, 42),
    43: CharacterLevelEntry(43, 3768200, '1-45500-50;2-14800-50;8-36400-50', 125.0, 1.0, 0, 0, 0, 830.7488403320312, 43),
    44: CharacterLevelEntry(44, 3876900, '1-45500-50;2-14800-50;8-36400-50', 130.0, 1.0, 0, 0, 0, 854.7050170898438, 44),
    45: CharacterLevelEntry(45, 4079600, '1-45500-50;2-14800-50;8-36400-50', 135.0, 1.0, 0, 0, 0, 899.3910522460938, 45),
    46: CharacterLevelEntry(46, 4198800, '1-45500-50;2-14800-50;8-36400-50', 140.0, 1.0, 0, 0, 0, 925.662353515625, 46),
    47: CharacterLevelEntry(47, 4416000, '1-45500-50;2-14800-50;8-36400-50', 145.0, 1.0, 0, 0, 0, 973.5538330078125, 47),
    48: CharacterLevelEntry(48, 4546400, '1-45500-50;2-14800-50;8-36400-50', 150.0, 1.0, 0, 0, 0, 1002.3033447265625, 48),
    49: CharacterLevelEntry(49, 4778900, '1-45500-50;2-14800-50;8-36400-50', 155.0, 1.0, 0, 0, 0, 1053.5660400390625, 49),
    50: CharacterLevelEntry(50, 6097600, '1-73000-50;2-23700-50;8-58400-50', 160.0, 1.0, 0, 0, 0, 1344.2818603515625, 50),
    51: CharacterLevelEntry(51, 6226400, '1-73000-50;2-23700-50;8-58400-50', 165.0, 1.0, 0, 0, 0, 1372.6632080078125, 51),
    52: CharacterLevelEntry(52, 6489100, '1-73000-50;2-23700-50;8-58400-50', 170.0, 1.0, 0, 0, 0, 1430.5889892578125, 52),
    53: CharacterLevelEntry(53, 6634000, '1-73000-50;2-23700-50;8-58400-50', 175.0, 1.0, 0, 0, 0, 1462.540283203125, 53),
    54: CharacterLevelEntry(54, 6917200, '1-73000-50;2-23700-50;8-58400-50', 180.0, 1.0, 0, 0, 0, 1524.956787109375, 54),
    55: CharacterLevelEntry(55, 7079300, '1-73000-50;2-23700-50;8-58400-50', 185.0, 1.0, 0, 0, 0, 1560.7047119140625, 55),
    56: CharacterLevelEntry(56, 7383800, '1-73000-50;2-23700-50;8-58400-50', 190.0, 1.0, 0, 0, 0, 1627.8402099609375, 56),
    57: CharacterLevelEntry(57, 7564200, '1-73000-50;2-23700-50;8-58400-50', 195.0, 1.0, 0, 0, 0, 1667.6116943359375, 57),
    58: CharacterLevelEntry(58, 7891200, '1-73000-50;2-23700-50;8-58400-50', 200.0, 1.0, 0, 0, 0, 1739.69287109375, 58),
    59: CharacterLevelEntry(59, 8230700, '1-73000-50;2-23700-50;8-58400-50', 205.0, 1.0, 0, 0, 0, 1814.5347900390625, 59),
    60: CharacterLevelEntry(60, 10242300, '1-107000-50;2-34700-50;3-85600-50', 210.0, 1.0, 0, 0, 0, 2258.0224609375, 60),
    61: CharacterLevelEntry(61, 10597200, '1-107000-50;2-34700-50;3-85600-50', 215.0, 1.0, 0, 0, 0, 2336.255126953125, 61),
    62: CharacterLevelEntry(62, 10793100, '1-107000-50;2-34700-50;3-85600-50', 220.0, 1.0, 0, 0, 0, 2379.43359375, 62),
    63: CharacterLevelEntry(63, 11179200, '1-107000-50;2-34700-50;3-85600-50', 225.0, 1.0, 0, 0, 0, 2464.557861328125, 63),
    64: CharacterLevelEntry(64, 11582400, '1-107000-50;2-34700-50;3-85600-50', 230.0, 1.0, 0, 0, 0, 2553.44482421875, 64),
    65: CharacterLevelEntry(65, 11822100, '1-107000-50;2-34700-50;3-85600-50', 235.0, 1.0, 0, 0, 0, 2606.29541015625, 65),
    66: CharacterLevelEntry(66, 12258700, '1-107000-50;2-34700-50;3-85600-50', 240.0, 1.0, 0, 0, 0, 2702.536865234375, 66),
    67: CharacterLevelEntry(67, 12713300, '1-107000-50;2-34700-50;3-85600-50', 245.0, 1.0, 0, 0, 0, 2802.7724609375, 67),
    68: CharacterLevelEntry(68, 13186500, '1-107000-50;2-34700-50;3-85600-50', 250.0, 1.0, 0, 0, 0, 2907.081298828125, 68),
    69: CharacterLevelEntry(69, 13678400, '1-107000-50;2-34700-50;3-85600-50', 255.0, 1.0, 0, 0, 0, 3015.539794921875, 69),
    70: CharacterLevelEntry(70, 16419300, '1-147500-50;2-47800-50;8-118000-50', 260.0, 1.0, 0, 0, 0, 3619.78173828125, 70),
    71: CharacterLevelEntry(71, 16672100, '1-147500-50;2-47800-50;8-118000-50', 265.0, 1.0, 0, 0, 0, 3675.5263671875, 71),
    72: CharacterLevelEntry(72, 17175000, '1-147500-50;2-47800-50;8-118000-50', 270.0, 1.0, 0, 0, 0, 3786.384033203125, 72),
    73: CharacterLevelEntry(73, 17702400, '1-147500-50;2-47800-50;8-118000-50', 275.0, 1.0, 0, 0, 0, 3902.659912109375, 73),
    74: CharacterLevelEntry(74, 18021700, '1-147500-50;2-47800-50;8-118000-50', 280.0, 1.0, 0, 0, 0, 3973.03857421875, 74),
    75: CharacterLevelEntry(75, 18597700, '1-147500-50;2-47800-50;8-118000-50', 285.0, 1.0, 0, 0, 0, 4100.0390625, 75),
    76: CharacterLevelEntry(76, 19199700, '1-147500-50;2-47800-50;8-118000-50', 290.0, 1.0, 0, 0, 0, 4232.75, 76),
    77: CharacterLevelEntry(77, 19828000, '1-147500-50;2-47800-50;8-118000-50', 295.0, 1.0, 0, 0, 0, 4371.27099609375, 77),
    78: CharacterLevelEntry(78, 20483200, '1-147500-50;2-47800-50;8-118000-50', 300.0, 1.0, 0, 0, 0, 4515.6982421875, 78),
    79: CharacterLevelEntry(79, 21407900, '1-147500-50;2-47800-50;8-118000-50', 305.0, 1.0, 0, 0, 0, 4719.564453125, 79),
    80: CharacterLevelEntry(80, 25809000, '1-194500-50;2-63000-50;8-155600-50', 310.0, 1.0, 0, 0, 0, 5689.81591796875, 80),
    81: CharacterLevelEntry(81, 26165300, '1-194500-50;2-63000-50;8-155600-50', 315.0, 1.0, 0, 0, 0, 5768.37548828125, 81),
    82: CharacterLevelEntry(82, 26843000, '1-194500-50;2-63000-50;8-155600-50', 320.0, 1.0, 0, 0, 0, 5917.78857421875, 82),
    83: CharacterLevelEntry(83, 27557000, '1-194500-50;2-63000-50;8-155600-50', 325.0, 1.0, 0, 0, 0, 6075.18115234375, 83),
    84: CharacterLevelEntry(84, 28307600, '1-194500-50;2-63000-50;8-155600-50', 330.0, 1.0, 0, 0, 0, 6240.673828125, 84),
    85: CharacterLevelEntry(85, 29095600, '1-194500-50;2-63000-50;8-155600-50', 335.0, 1.0, 0, 0, 0, 6414.39208984375, 85),
    86: CharacterLevelEntry(86, 29921500, '1-194500-50;2-63000-50;8-155600-50', 340.0, 1.0, 0, 0, 0, 6596.45849609375, 86),
    87: CharacterLevelEntry(87, 31084400, '1-194500-50;2-63000-50;8-155600-50', 345.0, 1.0, 0, 0, 0, 6852.83056640625, 87),
    88: CharacterLevelEntry(88, 31989500, '1-194500-50;2-63000-50;8-155600-50', 350.0, 1.0, 0, 0, 0, 7052.3701171875, 88),
    89: CharacterLevelEntry(89, 33236500, '1-194500-50;2-63000-50;8-155600-50', 355.0, 1.0, 0, 0, 0, 7327.271484375, 89),
}

VIP_LEVEL_CATALOG: Final[Mapping[int, VipLevelEntry]] = {
    1: VipLevelEntry(1, 400, 25, 0.4000000059604645, 0, 0.4000000059604645, 0, False, True, 0, True, 1, 4000, 0, 5, 5),
    2: VipLevelEntry(2, 1000, 25, 0.5, 0, 0.5, 0, True, True, 200, True, 1, 5000, 1, 10, 10),
    3: VipLevelEntry(3, 2000, 25, 0.6000000238418579, 0, 0.6000000238418579, 0, True, True, 400, True, 2, 6000, 2, 15, 15),
    4: VipLevelEntry(4, 3600, 25, 0.699999988079071, 0, 0.699999988079071, 0, True, True, 600, True, 2, 7000, 2, 20, 20),
    5: VipLevelEntry(5, 6400, 25, 0.800000011920929, 0, 0.800000011920929, 0, True, True, 800, True, 2, 8000, 2, 25, 25),
    6: VipLevelEntry(6, 9600, 25, 0.8999999761581421, 0, 0.8999999761581421, 0, True, True, 1000, True, 2, 9000, 2, 30, 30),
    7: VipLevelEntry(7, 0, 25, 1.0, 0, 1.0, 0, True, True, 2000, True, 2, 10000, 3, 40, 40),
}

LOGIN_SIGN_REWARD_CATALOG: Final[Mapping[int, LoginSignRewardEntry]] = {
    0: LoginSignRewardEntry(0, 0, 0, 0, 0, '9994-1-1-0;'),
    1: LoginSignRewardEntry(1, 0, 0, 500, 0, ''),
    2: LoginSignRewardEntry(2, 0, 10, 800, 0, ''),
    3: LoginSignRewardEntry(3, 0, 40, 1100, 0, '1003-3-1-0;'),
    4: LoginSignRewardEntry(4, 0, 70, 1400, 0, '19901-1-1-86400;'),
    5: LoginSignRewardEntry(5, 0, 100, 1700, 0, '50005-1-1-86400;'),
    6: LoginSignRewardEntry(6, 0, 130, 2000, 0, '2071-2-1-0;'),
    7: LoginSignRewardEntry(7, 0, 160, 2500, 0, '2071-2-1-0;2072-2-1-0;'),
    10: LoginSignRewardEntry(10, 0, 0, 0, 0, '9994-1-1-0;'),
    11: LoginSignRewardEntry(11, 0, 0, 500, 0, ''),
    12: LoginSignRewardEntry(12, 0, 10, 800, 0, ''),
    13: LoginSignRewardEntry(13, 0, 40, 1100, 0, '1003-3-1-0;'),
    14: LoginSignRewardEntry(14, 0, 70, 1400, 0, '19901-1-1-86400;'),
    15: LoginSignRewardEntry(15, 0, 100, 1700, 0, '50005-1-1-86400;'),
    16: LoginSignRewardEntry(16, 0, 130, 2000, 0, '2071-2-1-0;'),
    17: LoginSignRewardEntry(17, 0, 160, 2500, 0, '2071-2-1-0;2072-2-1-0;'),
    20: LoginSignRewardEntry(20, 0, 0, 0, 0, '9994-1-1-0;'),
    21: LoginSignRewardEntry(21, 0, 0, 500, 0, ''),
    22: LoginSignRewardEntry(22, 0, 10, 800, 0, ''),
    23: LoginSignRewardEntry(23, 0, 40, 1100, 0, '1003-3-1-0;'),
    24: LoginSignRewardEntry(24, 0, 70, 1400, 0, '19901-1-1-86400;'),
    25: LoginSignRewardEntry(25, 0, 100, 1700, 0, '50005-1-1-86400;'),
    26: LoginSignRewardEntry(26, 0, 130, 2000, 0, '2071-2-1-0;'),
    27: LoginSignRewardEntry(27, 0, 160, 2500, 0, '2071-2-1-0;2072-2-1-0;'),
    30: LoginSignRewardEntry(30, 0, 0, 0, 0, '9994-1-1-0;'),
    31: LoginSignRewardEntry(31, 0, 0, 500, 0, ''),
    32: LoginSignRewardEntry(32, 0, 10, 800, 0, ''),
    33: LoginSignRewardEntry(33, 0, 40, 1100, 0, '1003-3-1-0;'),
    34: LoginSignRewardEntry(34, 0, 70, 1400, 0, '19901-1-1-86400;'),
    35: LoginSignRewardEntry(35, 0, 100, 1700, 0, '50005-1-1-86400;'),
    36: LoginSignRewardEntry(36, 0, 130, 2000, 0, '2071-2-1-0;'),
    37: LoginSignRewardEntry(37, 0, 160, 2500, 0, '2071-2-1-0;2072-2-1-0;'),
}

USER_REWARD_CATALOG: Final[Mapping[Tuple[int, int], UserRewardEntry]] = {
    (1, 1): UserRewardEntry(1, 1, 0, 50, 1400, 0, '2071-1-1-0;'),
    (1, 2): UserRewardEntry(1, 2, 0, 50, 1400, 0, '2072-1-1-0'),
    (1, 3): UserRewardEntry(1, 3, 0, 50, 1400, 0, '2073-1-1-0'),
    (1, 4): UserRewardEntry(1, 4, 0, 50, 1400, 0, '2016-1-1-0'),
    (1, 5): UserRewardEntry(1, 5, 0, 50, 1400, 0, '2006-1-1-0;'),
    (1, 6): UserRewardEntry(1, 6, 0, 50, 1400, 0, '2036-1-1-0;10006-1-1-86400'),
    (2, 1): UserRewardEntry(2, 1, 0, 50, 1400, 0, '2071-1-1-0;'),
    (2, 2): UserRewardEntry(2, 2, 0, 50, 1400, 0, '2072-1-1-0'),
    (2, 3): UserRewardEntry(2, 3, 0, 50, 1400, 0, '2073-1-1-0'),
    (2, 4): UserRewardEntry(2, 4, 0, 50, 1400, 0, '2016-1-1-0'),
    (2, 5): UserRewardEntry(2, 5, 0, 50, 1400, 0, '2006-1-1-0;'),
    (2, 6): UserRewardEntry(2, 6, 0, 50, 1400, 0, '2036-1-1-0;10005-1-1-86400'),
    (3, 1): UserRewardEntry(3, 1, 0, 10, 10, 10, '2031-1-1-0;2036-1-1-0'),
    (3, 2): UserRewardEntry(3, 2, 0, 20, 20, 20, '2041-1-1-0;2046-1-1-0'),
    (3, 3): UserRewardEntry(3, 3, 0, 30, 30, 30, '2046-1-1-0;2051-1-1-0'),
    (3, 4): UserRewardEntry(3, 4, 0, 40, 40, 40, '2061-1-1-0;2071-1-1-0'),
    (3, 5): UserRewardEntry(3, 5, 0, 50, 50, 50, '2076-1-1-0;2031-1-1-0'),
    (3, 6): UserRewardEntry(3, 6, 0, 60, 60, 60, '2016-1-1-0;2011-1-1-0'),
}

PACKAGE_OPEN_CATALOG: Final[Mapping[Tuple[int, int], PackageOpenEntry]] = {
    (1, 1): PackageOpenEntry(1, 1, 1, 3, 10),
    (1, 2): PackageOpenEntry(1, 2, 1, 3, 20),
    (1, 3): PackageOpenEntry(1, 3, 1, 3, 30),
    (1, 4): PackageOpenEntry(1, 4, 1, 3, 40),
    (1, 5): PackageOpenEntry(1, 5, 1, 3, 50),
    (1, 6): PackageOpenEntry(1, 6, 1, 3, 60),
    (1, 7): PackageOpenEntry(1, 7, 1, 3, 70),
    (1, 8): PackageOpenEntry(1, 8, 1, 3, 80),
    (1, 9): PackageOpenEntry(1, 9, 1, 3, 90),
    (1, 10): PackageOpenEntry(1, 10, 1, 3, 100),
    (6, 1): PackageOpenEntry(6, 1, 1, 3, 110),
    (6, 2): PackageOpenEntry(6, 2, 1, 3, 120),
    (6, 3): PackageOpenEntry(6, 3, 1, 3, 130),
    (6, 4): PackageOpenEntry(6, 4, 1, 3, 140),
    (6, 5): PackageOpenEntry(6, 5, 1, 3, 150),
    (6, 6): PackageOpenEntry(6, 6, 1, 3, 160),
    (6, 7): PackageOpenEntry(6, 7, 1, 3, 170),
    (6, 8): PackageOpenEntry(6, 8, 1, 3, 180),
    (6, 9): PackageOpenEntry(6, 9, 1, 3, 190),
    (6, 10): PackageOpenEntry(6, 10, 1, 3, 200),
    (6, 11): PackageOpenEntry(6, 11, 1, 3, 210),
    (6, 12): PackageOpenEntry(6, 12, 1, 3, 220),
    (6, 13): PackageOpenEntry(6, 13, 1, 3, 230),
    (6, 14): PackageOpenEntry(6, 14, 1, 3, 240),
    (6, 15): PackageOpenEntry(6, 15, 1, 3, 250),
    (6, 16): PackageOpenEntry(6, 16, 1, 3, 260),
    (6, 17): PackageOpenEntry(6, 17, 1, 3, 270),
    (6, 18): PackageOpenEntry(6, 18, 1, 3, 280),
    (6, 19): PackageOpenEntry(6, 19, 1, 3, 290),
    (6, 20): PackageOpenEntry(6, 20, 1, 3, 300),
    (6, 21): PackageOpenEntry(6, 21, 1, 3, 310),
    (6, 22): PackageOpenEntry(6, 22, 1, 3, 320),
    (6, 23): PackageOpenEntry(6, 23, 1, 3, 330),
    (6, 24): PackageOpenEntry(6, 24, 1, 3, 340),
    (6, 25): PackageOpenEntry(6, 25, 1, 3, 350),
}

LABEL_CATALOG: Final[Mapping[int, LabelEntry]] = {
    0: LabelEntry(0, 0, '3-1', 'img_NewNameplates_5'),
    1: LabelEntry(1, 0, '3-10', 'img_NewNameplates_4'),
    2: LabelEntry(2, 0, '3-10', 'img_NewNameplates_6'),
    3: LabelEntry(3, 0, '3-10', 'img_NewNameplates_8'),
    4: LabelEntry(4, 0, '3-10', 'img_NewNameplates_1'),
    5: LabelEntry(5, 5, '3-10', 'img_NewNameplates_2'),
    6: LabelEntry(6, 10, '3-10', 'img_NewNameplates_7'),
    7: LabelEntry(7, 10, '1-10', 'img_NewNameplates_3'),
    8: LabelEntry(8, 10, '2-10', 'img_NewNameplates_10'),
    9: LabelEntry(9, 15, '1-10', 'img_NewNameplates_12'),
    10: LabelEntry(10, 20, '1-10', 'img_NewNameplates_9'),
    11: LabelEntry(11, 20, '2-10', 'img_NewNameplates_11'),
    12: LabelEntry(12, 25, '2-10', 'img_NewNameplates_13'),
    13: LabelEntry(13, 35, '2-10', 'img_NewNameplates_14'),
}

ARSENAL_DATA_CATALOG: Final[Mapping[Tuple[int, int], ArsenalDataEntry]] = {
    (2, 1): ArsenalDataEntry(2, 1, '工人', '采集者工厂', '筑成之术', '猛砍', 10, 3),
    (2, 2): ArsenalDataEntry(2, 2, '投弹手', '爆破专家工厂', '炫目飞弹', '', 10, 3),
    (3, 1): ArsenalDataEntry(3, 1, '战士', '守卫者工厂', '回旋斩', '', 10, 3),
    (3, 2): ArsenalDataEntry(3, 2, '骑士', '暗影守卫工厂', '突刺冲击', '', 10, 3),
    (4, 1): ArsenalDataEntry(4, 1, '弓箭手', '猎杀者工厂', '疾风矢', '', 10, 3),
    (4, 2): ArsenalDataEntry(4, 2, '火枪手', '神射手工厂', '箭雨', '', 10, 3),
    (5, 1): ArsenalDataEntry(5, 1, '火法', '大元素师工厂', '蓄力火球', '爆炎之环', 10, 3),
    (5, 2): ArsenalDataEntry(5, 2, '冰法', '元素圣者工厂', '蓄力霜弹', '霜冻之环', 10, 3),
    (6, 1): ArsenalDataEntry(6, 1, '牧师', '祭司工厂', '治愈', '治愈之环', 10, 3),
    (6, 2): ArsenalDataEntry(6, 2, '祭祀', '黑暗祭司工厂', '生命吸取', '黑雾之环', 10, 3),
}

GUIDE_REWARD_CATALOG: Final[Mapping[int, GuideRewardEntry]] = {
    1: GuideRewardEntry(1, 1, 0, 0, ''),
    2: GuideRewardEntry(2, 3, 100, 0, '1003-1-1-0'),
    3: GuideRewardEntry(3, 1, 0, 0, ''),
    4: GuideRewardEntry(4, 1, 0, 0, ''),
    5: GuideRewardEntry(5, 3, 100, 0, '18306-1-1-86400'),
    6: GuideRewardEntry(6, 0, 0, 0, ''),
}

SQUARE_NPC_CATALOG: Final[Mapping[int, SquareNpcEntry]] = {
    1: SquareNpcEntry(1, 11011, True, True, True, -3.0, 'null'),
    2: SquareNpcEntry(2, 11012, True, True, True, 2.0, 'null'),
    3: SquareNpcEntry(3, 11013, True, True, True, 1.0, 'New_img_BuildImage_Expedition'),
    4: SquareNpcEntry(4, 11016, True, True, True, 1.0, 'null'),
    5: SquareNpcEntry(5, 11017, True, True, True, 1.0, 'null'),
    6: SquareNpcEntry(6, 11018, True, True, True, 1.0, 'null'),
    7: SquareNpcEntry(7, 11019, True, True, True, 1.0, 'New_img_BuildImage_WeaponShop'),
    8: SquareNpcEntry(8, 11020, False, False, False, 2.0, 'null'),
}

NPC_BASE_CATALOG: Final[Mapping[int, NpcBaseEntry]] = {
    11000: NpcBaseEntry(11000, '工人建筑', 1, 3, 'caijizhe.jbo', 'cj_use_caijizhe.osm', False),
    11001: NpcBaseEntry(11001, '投弹手建筑', 1, 3, 'baopozhuanjia.jbo', 'cj_use_baopozhuanjia.osm', False),
    11002: NpcBaseEntry(11002, '火法建筑', 1, 3, 'dayuansushi.jbo', 'cj_use_dayuansushi.osm', False),
    11003: NpcBaseEntry(11003, '冰法建筑', 1, 3, 'yuansushengzhe.jbo', 'cj_use_yuansushengzhe.osm', False),
    11004: NpcBaseEntry(11004, '牧师建筑', 1, 3, 'jisi.jbo', 'cj_use_jisi.osm', False),
    11005: NpcBaseEntry(11005, '祭祀建筑', 1, 3, 'heianjisi.jbo', 'cj_use_heianjisi.osm', False),
    11006: NpcBaseEntry(11006, '弓箭手建筑', 1, 3, 'lieshazhe.jbo', 'cj_use_lieshazhe.osm', False),
    11007: NpcBaseEntry(11007, '火枪手建筑', 1, 3, 'shensheshou.jbo', 'cj_use_shensheshou.osm', False),
    11008: NpcBaseEntry(11008, '战士建筑', 1, 3, 'shouweizhe.jbo', 'cj_use_shouweizhe.osm', False),
    11009: NpcBaseEntry(11009, '骑士建筑', 1, 3, 'anyingshouwei.jbo', 'cj_use_anyingshouwei.osm', False),
    11011: NpcBaseEntry(11011, '竞技场建筑', 1, 28, 'jingjichang.jbo', 'cj_use_jingjichang.osm', False),
    11012: NpcBaseEntry(11012, '商店建筑', 1, 28, 'shangdian.jbo', 'cj_use_shangdian.osm', False),
    11013: NpcBaseEntry(11013, '飞艇建筑', 1, 28, 'feiting.jbo', 'cj_use_feiting.osm', False),
    11014: NpcBaseEntry(11014, '交友建筑', 1, 28, 'jiaoyou.jbo', 'cj_use_jiaoyou.osm', False),
    11015: NpcBaseEntry(11015, '公会建筑', 1, 28, 'gonghui.jbo', 'cj_use_gonghui.osm', False),
    11016: NpcBaseEntry(11016, '魔盒建筑', 1, 28, 'mohe.jbo', 'cj_use_mohe.osm', False),
    11017: NpcBaseEntry(11017, '名人堂建筑', 1, 28, 'mingrentang.jbo', 'cj_use_mingrentang.osm', False),
    11018: NpcBaseEntry(11018, '蛋糕房建筑', 1, 28, 'dangaofang.jbo', 'cj_use_dangaofang.osm', False),
    11019: NpcBaseEntry(11019, '兵器库建筑', 1, 28, 'bingqiku.jbo', 'cj_use_bingqiku.osm', False),
    11020: NpcBaseEntry(11020, '家园建筑', 1, 28, 'jiayuan.jbo', 'cj_use_jiayuan.osm', False),
    11021: NpcBaseEntry(11021, '可制作的蛋糕', 1, 34, 'guajidangao.jbo', 'cj_use_guajidangao.osm', False),
    12000: NpcBaseEntry(12000, '塔哨', 1, 2, 'tashao.jbo', 'cj_use_tashao.osm', False),
    12001: NpcBaseEntry(12001, '碉堡', 1, 7, 'diaobao.jbo', 'cj_use_diaobao.osm', False),
    12002: NpcBaseEntry(12002, '无阵营塔哨', 1, 29, 'tashao_null.jbo', 'cj_use_tashao_null.osm', False),
    13000: NpcBaseEntry(13000, '公主1', 1, 1, 'gongzhuA.jbo', 'cj_use_gongzhu_A.osm', False),
    13001: NpcBaseEntry(13001, '公主2', 1, 1, 'gongzhuB.jbo', 'cj_use_gongzhu_B.osm', False),
    13002: NpcBaseEntry(13002, '公主3', 1, 1, 'gongzhuC.jbo', 'cj_use_gongzhu_C.osm', False),
    13003: NpcBaseEntry(13003, '公主4', 1, 1, 'gongzhuD.jbo', 'cj_use_gongzhu_D.osm', False),
    14000: NpcBaseEntry(14000, '迷雾地牢', 1, 12, 'dilaomen.jbo', 'cj_use_dilaomen.osm', False),
    14001: NpcBaseEntry(14001, '水晶地牢', 1, 12, 'shuijingdilao.jbo', 'cj_use_shuijingdilao.osm', False),
    14002: NpcBaseEntry(14002, '黄金地牢', 1, 12, 'huangjindilao.jbo', 'cj_use_huangjindilao.osm', False),
    14003: NpcBaseEntry(14003, '龙骨地牢', 1, 12, 'longgudilao.jbo', 'cj_use_longgudilao.osm', False),
    14004: NpcBaseEntry(14004, '蘑菇地牢', 1, 12, 'mgcdilao.jbo', 'cj_use_mgcdilaomen.osm', False),
    15000: NpcBaseEntry(15000, '小鸡', 1, 27, 'xiaoji.jbo', 'cj_use_xiaoji.osm', True),
    15001: NpcBaseEntry(15001, '小鸭', 1, 27, 'xiaoya.jbo', 'cj_use_xiaoya.osm', True),
    16000: NpcBaseEntry(16000, '蛋糕', 1, 4, 'dangao.jbo', 'cj_use_dangao.osm', False),
    16001: NpcBaseEntry(16001, '大炸弹', 1, 15, 'dazhadan.jbo', 'cj_use_dazhadan.osm', True),
    16002: NpcBaseEntry(16002, '超级炸弹', 1, 15, 'chaojizhadan.jbo', 'cj_use_chaojizhadan.osm', True),
    16003: NpcBaseEntry(16003, '小炸弹1', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16004: NpcBaseEntry(16004, '魔法药水', 1, 24, 'mofayaoshui.jbo', 'cj_use_mofayaoshui.osm', False),
    16005: NpcBaseEntry(16005, '礼盒1', 1, 25, 'liheA.jbo', 'cj_use_lihe_A.osm', False),
    16006: NpcBaseEntry(16006, '礼盒2', 1, 25, 'liheB.jbo', 'cj_use_lihe_B.osm', False),
    16007: NpcBaseEntry(16007, '宝箱', 1, 25, 'baoxiangA.jbo', 'cj_use_baoxiang_A.osm', False),
    16008: NpcBaseEntry(16008, '金币NPC', 1, 30, 'xingxing.jbo', 'cj_use_xingxing.osm', False),
    16009: NpcBaseEntry(16009, '经验NPC', 1, 31, 'jingyan.jbo', 'cj_use_jingyan.osm', False),
    16010: NpcBaseEntry(16010, '小炸弹2', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16011: NpcBaseEntry(16011, '小炸弹3', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16012: NpcBaseEntry(16012, '小炸弹4', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16013: NpcBaseEntry(16013, '小炸弹5', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16014: NpcBaseEntry(16014, '小炸弹6', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16015: NpcBaseEntry(16015, '小炸弹7', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', False),
    16016: NpcBaseEntry(16016, '宝箱2', 1, 25, 'baoxiangA.jbo', 'cj_use_baoxiang_A.osm', False),
    17000: NpcBaseEntry(17000, '小弹簧垫', 1, 9, 'xiaotanhuangA.jbo', 'cj_use_xiaotanhuang_A.osm', True),
    17001: NpcBaseEntry(17001, '透明小弹簧垫', 1, 9, 'xiaotanhuang0.jbo', 'cj_use_xiaotanhuang_tm.osm', False),
    17002: NpcBaseEntry(17002, '梯子', 1, 18, 'tiziA.jbo', 'cj_use_tizi_A.osm', True),
    17003: NpcBaseEntry(17003, '透明梯子', 1, 18, 'tizi0.jbo', 'cj_use_tizi_tm.osm', False),
    17004: NpcBaseEntry(17004, '大弹簧垫', 1, 8, 'datanhuang_weijian.jbo', 'cj_use_datanhuang_weijian.osm', False),
    17005: NpcBaseEntry(17005, '大弹簧垫', 1, 8, 'datanhuang_wancheng.jbo', 'cj_use_datanhuang_wancheng.osm', False),
    17006: NpcBaseEntry(17006, '大弹簧垫弹出部分', 1, 8, 'datanhuang3.jbo', 'cj_use_datanhuang3.osm', False),
    17007: NpcBaseEntry(17007, '城堡左大门', 1, 11, 'zuodamenA.jbo', 'cj_use_zuodamen_A.osm', True),
    17008: NpcBaseEntry(17008, '城堡右大门', 1, 11, 'youdamenA.jbo', 'cj_use_youdamen_A.osm', True),
    17009: NpcBaseEntry(17009, '透明城堡左大门', 1, 11, 'zuodamen0.jbo', 'cj_use_zuodamen_tm.osm', False),
    17010: NpcBaseEntry(17010, '透明城堡右大门', 1, 11, 'youdamen0.jbo', 'cj_use_youdamen_tm.osm', False),
    17011: NpcBaseEntry(17011, '井', 1, 20, 'jing.jbo', 'cj_use_jing.osm', False),
    17012: NpcBaseEntry(17012, '井盖', 1, 10, 'jinggaiA.jbo', 'cj_use_jinggai_A.osm', True),
    17013: NpcBaseEntry(17013, '透明井盖', 1, 10, 'jinggai0.jbo', 'cj_use_jinggai_tm.osm', False),
    17014: NpcBaseEntry(17014, '传送门（不带阵营的）', 1, 26, 'chuansongmen.jbo', 'cj_use_chuansongmen.osm', False),
    17016: NpcBaseEntry(17016, '火焰建筑', 1, 23, 'huoyanjianzhu.jbo', 'cj_use_huoyanjianzhu.osm', False),
    17017: NpcBaseEntry(17017, '竞技场火焰石（火焰建筑）', 1, 23, 'huoyanshi.jbo', 'cj_use_huoyanshi.osm', False),
    17018: NpcBaseEntry(17018, '蘑菇弹簧', 1, 9, 'mogutanhuang.jbo', 'cj_use_mogutanhuang.osm', False),
    17019: NpcBaseEntry(17019, '公主笼子', 1, 35, 'gongzhulongzi.jbo', 'cj_gongzhulongzi.osm', False),
    18000: NpcBaseEntry(18000, '伸缩桥', 1, 33, 'shensuoqiao.jbo', 'cj_use_shensuoqiao.osm', False),
    18001: NpcBaseEntry(18001, '透明伸缩桥(暂时不用)', 1, 33, 'shensuoqiao0.jbo', 'cj_use_shensuoqiao_tm.osm', False),
    18002: NpcBaseEntry(18002, '伸缩桥(未建)', 1, 33, 'shensuoqiao_weijian.jbo', 'cj_use_shensuoqiao_weijian.osm', False),
    18003: NpcBaseEntry(18003, '浮动石块（樱之谷）', 1, 36, 'fushi_yingzhigu.jbo', 'cj_use_fushi_yingzhigu.osm', False),
    18004: NpcBaseEntry(18004, '中立弹簧', 1, 37, 'zhonglitanhuang.jbo', 'cj_use_zhonglitanhuang.osm', False),
    19001: NpcBaseEntry(19001, '木栅栏', 1, 0, 'muzhalan1.jbo', 'cj_use_muzhalan1.osm', True),
    19002: NpcBaseEntry(19002, '大石块', 1, 19, 'dashikuaiA.jbo', 'cj_use_dashikuai_A.osm', True),
    19003: NpcBaseEntry(19003, '小石块', 1, 19, 'xiaoshikuaiA.jbo', 'cj_use_xiaoshikuai_A.osm', True),
    19004: NpcBaseEntry(19004, '蘑菇城挡路石', 1, 19, 'mgdanglushiA.jbo', 'cj_use_mgdanglushi_A.osm', True),
    20000: NpcBaseEntry(20000, '树木', 1, 5, 'shumuA.jbo', 'cj_use_shumu_A.osm', True),
    20001: NpcBaseEntry(20001, '树桩', 1, 21, 'shuzhuang.jbo', 'cj_use_shuzhuang.osm', False),
    20002: NpcBaseEntry(20002, '矿堆1', 1, 6, 'kuangduiA.jbo', 'cj_use_kuangdui_A.osm', True),
    20003: NpcBaseEntry(20003, '矿堆2', 1, 6, 'kuangduiB.jbo', 'cj_use_kuangdui_B.osm', True),
    20004: NpcBaseEntry(20004, '矿堆3', 1, 6, 'kuangduiC.jbo', 'cj_use_kuangdui_C.osm', True),
    20005: NpcBaseEntry(20005, '矿堆4', 1, 6, 'kuangduiD.jbo', 'cj_use_kuangdui_D.osm', False),
    20006: NpcBaseEntry(20006, '椰子树', 1, 5, 'yezishuA.jbo', 'cj_use_yezishu_A.osm', True),
    20007: NpcBaseEntry(20007, '椰子树桩', 1, 21, 'shuzhuang_yezi.jbo', 'cj_use_shuzhuang.osm', False),
    20008: NpcBaseEntry(20008, '蘑菇树', 1, 5, 'mogushuA.jbo', 'cj_use_mogushu_A.osm', True),
    20009: NpcBaseEntry(20009, '蘑菇树桩', 1, 21, 'shuzhuang_mogu.jbo', 'cj_use_mogushuzhuang.osm', False),
    40000: NpcBaseEntry(40000, '训练假人', 2, 1, 'xunlianjiaren.jbo', 'cj_use_jiaren.osm', True),
    40100: NpcBaseEntry(40100, '萝卜特', 2, 1, 'jianzhuzhihun.jbo', 'cj_use_jianzhuzhihun.osm', True),
    40101: NpcBaseEntry(40101, '小鸡', 2, 1, 'xiaoji.jbo', 'cj_use_xiaoji.osm', True),
}

ITEM_BUFF_EFFECT_CATALOG: Final[Mapping[Tuple[int, int], ItemBuffEffectEntry]] = {
    (1, 1): ItemBuffEffectEntry(1, 1, '双倍经验效果', '双倍经验（天）', '', 2),
    (1, 2): ItemBuffEffectEntry(2, 1, '双倍收益效果', '双倍收益（天）', '', 3),
    (1, 3): ItemBuffEffectEntry(3, 1, '豪华包间', '无视逃跑惩罚', '', 0),
    (1, 4): ItemBuffEffectEntry(4, 1, '隐者之雾', '失败战绩不累加', '', 10),
    (1, 5): ItemBuffEffectEntry(5, 1, '昵称变色', '改变角色昵称颜色', 'ffff00;7070fa;ff00ff;f39725', 12),
    (1, 6): ItemBuffEffectEntry(6, 1, '炫彩字体', '改变角色聊天字体颜色', '1', 6),
    (1, 7): ItemBuffEffectEntry(7, 1, '禁言效果', '禁言', '', 0),
    (1, 8): ItemBuffEffectEntry(8, 1, '防踢卡效果', '防止被从游戏等待房间或战斗场景内踢出。', '', 9),
    (1, 9): ItemBuffEffectEntry(9, 1, '反踢卡效果', '在游戏等待房间内将踢自己的人反踢出游戏等待房间而自己不被踢出。', '', 9),
    (1, 10): ItemBuffEffectEntry(10, 1, '凶手提示', '有效时间内，在游戏场景中以特殊效果显示最后一名杀死道具使用者的玩家角色。', '', 11),
    (2, 1): ItemBuffEffectEntry(1, 2, '双倍经验效果', '双倍经验（场次）', '', 2),
    (2, 2): ItemBuffEffectEntry(2, 2, '双倍收益效果', '双倍收益（场次）', '', 3),
    (2, 3): ItemBuffEffectEntry(3, 2, '贵族特权', '死亡扣积分无时间倍数', '', 7),
    (2, 4): ItemBuffEffectEntry(4, 2, '职业证书', '死亡不掉职业', '', 7),
    (2, 5): ItemBuffEffectEntry(5, 2, '退场保护', '不受逃跑惩罚的影响', '', 8),
    (2, 6): ItemBuffEffectEntry(6, 2, '战场特权', '失败战绩不累加', '', 8),
    (3, 1): ItemBuffEffectEntry(1, 3, 'VIP特权', '获得VIP效果', '', 1),
}

SHOP_TAB_CATALOG: Final[Mapping[Tuple[int, int], ShopTabEntry]] = {
    (1, 2): ShopTabEntry(1, 2, '#c52D8FE#o162441装备#O#C', '1-#c333331#b头部#C#B;\n2-#c333331#b身体#C#B;\n3-#c333331#b脚部#C#B;\n4-#c333331#b双手#C#B;'),
    (1, 3): ShopTabEntry(1, 3, '#c52D8FE#o162441装饰#O#C', '1-#c333331#b背挂#C#B;\n2-#c333331#b脸饰#C#B;\n3-#c333331#b头饰#C#B;\n4-#c333331#b泡泡#C#B;\n5-#c333331#b色彩#C#B;\n6-#c333331#b包间#C#B;'),
    (1, 4): ShopTabEntry(1, 4, '#c52D8FE#o162441道具#O#C', '1-#c333331#b收益#C#B;\n2-#c333331#b辅助#C#B;\n3-#c333331#b功能#C#B;'),
    (1, 6): ShopTabEntry(1, 6, '#c52D8FE#o162441套装#O#C', '1-#c333331#b套装#C#B;'),
}

SHOP_ITEM_CATALOG: Final[Mapping[Tuple[int, int, int, int], ShopItemEntry]] = {
    (1, 0, 1, 1): ShopItemEntry(1, 0, 1, 1, 10054, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 2): ShopItemEntry(1, 0, 1, 2, 10006, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 3): ShopItemEntry(1, 0, 1, 3, 10062, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 4): ShopItemEntry(1, 0, 1, 4, 10026, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 5): ShopItemEntry(1, 0, 1, 5, 10014, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 6): ShopItemEntry(1, 0, 1, 6, 10034, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 7): ShopItemEntry(1, 0, 1, 7, 10018, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 8): ShopItemEntry(1, 0, 1, 8, 10022, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 9): ShopItemEntry(1, 0, 1, 9, 10010, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 1, 10): ShopItemEntry(1, 0, 1, 10, 10038, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 0, 2, 1): ShopItemEntry(1, 0, 2, 1, 10053, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 2): ShopItemEntry(1, 0, 2, 2, 10005, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 3): ShopItemEntry(1, 0, 2, 3, 10061, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 4): ShopItemEntry(1, 0, 2, 4, 10025, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 5): ShopItemEntry(1, 0, 2, 5, 10013, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 6): ShopItemEntry(1, 0, 2, 6, 10033, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 7): ShopItemEntry(1, 0, 2, 7, 10017, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 8): ShopItemEntry(1, 0, 2, 8, 10021, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 9): ShopItemEntry(1, 0, 2, 9, 10009, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 2, 10): ShopItemEntry(1, 0, 2, 10, 10037, '2-600-604800;2-900-1296000;2-1200-2592000', True),
    (1, 0, 3, 1): ShopItemEntry(1, 0, 3, 1, 10056, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 2): ShopItemEntry(1, 0, 3, 2, 10008, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 3): ShopItemEntry(1, 0, 3, 3, 10064, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 4): ShopItemEntry(1, 0, 3, 4, 10028, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 5): ShopItemEntry(1, 0, 3, 5, 10016, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 6): ShopItemEntry(1, 0, 3, 6, 10036, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 7): ShopItemEntry(1, 0, 3, 7, 10020, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 8): ShopItemEntry(1, 0, 3, 8, 10024, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 9): ShopItemEntry(1, 0, 3, 9, 10012, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 3, 10): ShopItemEntry(1, 0, 3, 10, 10040, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 1): ShopItemEntry(1, 0, 4, 1, 10055, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 2): ShopItemEntry(1, 0, 4, 2, 10007, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 3): ShopItemEntry(1, 0, 4, 3, 10063, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 4): ShopItemEntry(1, 0, 4, 4, 10027, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 5): ShopItemEntry(1, 0, 4, 5, 10015, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 6): ShopItemEntry(1, 0, 4, 6, 10035, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 7): ShopItemEntry(1, 0, 4, 7, 10019, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 8): ShopItemEntry(1, 0, 4, 8, 10023, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 9): ShopItemEntry(1, 0, 4, 9, 10011, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 0, 4, 10): ShopItemEntry(1, 0, 4, 10, 10039, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 1, 1, 1): ShopItemEntry(1, 1, 1, 1, 2007, '2-200-0', True),
    (1, 1, 1, 2): ShopItemEntry(1, 1, 1, 2, 2017, '2-200-0', True),
    (1, 1, 1, 3): ShopItemEntry(1, 1, 1, 3, 2002, '2-400-0', True),
    (1, 1, 1, 4): ShopItemEntry(1, 1, 1, 4, 2012, '2-400-0', True),
    (1, 1, 1, 5): ShopItemEntry(1, 1, 1, 5, 1005, '2-4980-0', True),
    (1, 2, 1, 1): ShopItemEntry(1, 2, 1, 1, 18002, '2-300-604800;2-450-1296000;2-600-2592000', True),
    (1, 2, 1, 2): ShopItemEntry(1, 2, 1, 2, 18003, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 2, 1, 3): ShopItemEntry(1, 2, 1, 3, 18006, '2-300-604800;2-450-1296000;2-600-2592000', True),
    (1, 2, 1, 4): ShopItemEntry(1, 2, 1, 4, 18011, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 2, 2, 1): ShopItemEntry(1, 2, 2, 1, 18201, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 2, 2): ShopItemEntry(1, 2, 2, 2, 18202, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 2, 3): ShopItemEntry(1, 2, 2, 3, 18203, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 2, 2, 4): ShopItemEntry(1, 2, 2, 4, 18204, '2-500-604800;2-750-1296000;2-1000-2592000', True),
    (1, 2, 3, 1): ShopItemEntry(1, 2, 3, 1, 18401, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 3, 2): ShopItemEntry(1, 2, 3, 2, 18402, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 3, 3): ShopItemEntry(1, 2, 3, 3, 18403, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 2, 3, 4): ShopItemEntry(1, 2, 3, 4, 18404, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 2, 3, 5): ShopItemEntry(1, 2, 3, 5, 18405, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 2, 4, 1): ShopItemEntry(1, 2, 4, 1, 18301, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 4, 2): ShopItemEntry(1, 2, 4, 2, 18302, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 2, 4, 3): ShopItemEntry(1, 2, 4, 3, 18303, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 2, 4, 4): ShopItemEntry(1, 2, 4, 4, 18305, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 2, 4, 5): ShopItemEntry(1, 2, 4, 5, 18306, '2-400-604800;2-600-1296000;2-800-2592000', True),
    (1, 3, 1, 1): ShopItemEntry(1, 3, 1, 1, 18504, '2-880-604800;2-1480-1296000;2-2280-2592000', True),
    (1, 3, 1, 2): ShopItemEntry(1, 3, 1, 2, 18505, '2-880-604800;2-1480-1296000;2-2280-2592000', True),
    (1, 3, 1, 3): ShopItemEntry(1, 3, 1, 3, 18512, '2-880-604800;2-1480-1296000;2-2280-2592000', True),
    (1, 3, 2, 1): ShopItemEntry(1, 3, 2, 1, 19004, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 2, 2): ShopItemEntry(1, 3, 2, 2, 19005, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 2, 3): ShopItemEntry(1, 3, 2, 3, 19007, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 2, 4): ShopItemEntry(1, 3, 2, 4, 19008, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 3, 1): ShopItemEntry(1, 3, 3, 1, 19501, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 3, 2): ShopItemEntry(1, 3, 3, 2, 19502, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 3, 3): ShopItemEntry(1, 3, 3, 3, 19503, '2-500-604800;2-700-1296000;2-1000-2592000', True),
    (1, 3, 4, 1): ShopItemEntry(1, 3, 4, 1, 19901, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 2): ShopItemEntry(1, 3, 4, 2, 19902, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 3): ShopItemEntry(1, 3, 4, 3, 19903, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 4): ShopItemEntry(1, 3, 4, 4, 19904, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 5): ShopItemEntry(1, 3, 4, 5, 19905, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 6): ShopItemEntry(1, 3, 4, 6, 19906, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 7): ShopItemEntry(1, 3, 4, 7, 19907, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 8): ShopItemEntry(1, 3, 4, 8, 19908, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 4, 9): ShopItemEntry(1, 3, 4, 9, 19909, '2-200-604800;2-300-1296000;2-400-2592000', True),
    (1, 3, 5, 1): ShopItemEntry(1, 3, 5, 1, 2065, '2-200-0', True),
    (1, 3, 5, 2): ShopItemEntry(1, 3, 5, 2, 2085, '2-360-0', True),
    (1, 3, 5, 3): ShopItemEntry(1, 3, 5, 3, 2089, '2-680-0', True),
    (1, 3, 5, 4): ShopItemEntry(1, 3, 5, 4, 2066, '2-200-0', True),
    (1, 3, 5, 5): ShopItemEntry(1, 3, 5, 5, 2086, '2-360-0', True),
    (1, 3, 5, 6): ShopItemEntry(1, 3, 5, 6, 2090, '2-680-0', True),
    (1, 3, 5, 7): ShopItemEntry(1, 3, 5, 7, 2067, '2-200-0', True),
    (1, 3, 5, 8): ShopItemEntry(1, 3, 5, 8, 2087, '2-360-0', True),
    (1, 3, 5, 9): ShopItemEntry(1, 3, 5, 9, 2091, '2-680-0', True),
    (1, 3, 5, 10): ShopItemEntry(1, 3, 5, 10, 2068, '2-200-0', True),
    (1, 3, 5, 11): ShopItemEntry(1, 3, 5, 11, 2088, '2-360-0', True),
    (1, 3, 5, 12): ShopItemEntry(1, 3, 5, 12, 2092, '2-680-0', True),
    (1, 3, 5, 13): ShopItemEntry(1, 3, 5, 13, 2057, '2-200-0', True),
    (1, 3, 5, 14): ShopItemEntry(1, 3, 5, 14, 2058, '2-360-0', True),
    (1, 3, 5, 15): ShopItemEntry(1, 3, 5, 15, 2059, '2-680-0', True),
    (1, 3, 6, 1): ShopItemEntry(1, 3, 6, 1, 50005, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 3, 6, 2): ShopItemEntry(1, 3, 6, 2, 50006, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 3, 6, 3): ShopItemEntry(1, 3, 6, 3, 50007, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 3, 6, 4): ShopItemEntry(1, 3, 6, 4, 50008, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 3, 6, 5): ShopItemEntry(1, 3, 6, 5, 50009, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 3, 6, 6): ShopItemEntry(1, 3, 6, 6, 50010, '2-680-604800;2-980-1296000;2-1480-2592000', True),
    (1, 4, 1, 1): ShopItemEntry(1, 4, 1, 1, 2002, '2-400-0', True),
    (1, 4, 1, 2): ShopItemEntry(1, 4, 1, 2, 2003, '2-600-0', True),
    (1, 4, 1, 3): ShopItemEntry(1, 4, 1, 3, 2004, '2-1000-0', True),
    (1, 4, 1, 4): ShopItemEntry(1, 4, 1, 4, 2007, '2-200-0', True),
    (1, 4, 1, 5): ShopItemEntry(1, 4, 1, 5, 2008, '2-400-0', True),
    (1, 4, 1, 6): ShopItemEntry(1, 4, 1, 6, 2009, '2-600-0', True),
    (1, 4, 1, 7): ShopItemEntry(1, 4, 1, 7, 2012, '2-400-0', True),
    (1, 4, 1, 8): ShopItemEntry(1, 4, 1, 8, 2013, '2-600-0', True),
    (1, 4, 1, 9): ShopItemEntry(1, 4, 1, 9, 2014, '2-1000-0', True),
    (1, 4, 1, 10): ShopItemEntry(1, 4, 1, 10, 2017, '2-200-0', True),
    (1, 4, 1, 11): ShopItemEntry(1, 4, 1, 11, 2018, '2-400-0', True),
    (1, 4, 1, 12): ShopItemEntry(1, 4, 1, 12, 2019, '2-600-0', True),
    (1, 4, 2, 1): ShopItemEntry(1, 4, 2, 1, 2047, '2-360-0', True),
    (1, 4, 2, 2): ShopItemEntry(1, 4, 2, 2, 2048, '2-680-0', True),
    (1, 4, 2, 3): ShopItemEntry(1, 4, 2, 3, 2049, '2-980-0', True),
    (1, 4, 2, 4): ShopItemEntry(1, 4, 2, 4, 2052, '2-100-0', True),
    (1, 4, 2, 5): ShopItemEntry(1, 4, 2, 5, 2053, '2-150-0', True),
    (1, 4, 2, 6): ShopItemEntry(1, 4, 2, 6, 2054, '2-200-0', True),
    (1, 4, 2, 7): ShopItemEntry(1, 4, 2, 7, 2037, '2-300-0', True),
    (1, 4, 2, 8): ShopItemEntry(1, 4, 2, 8, 2038, '2-500-0', True),
    (1, 4, 2, 9): ShopItemEntry(1, 4, 2, 9, 2039, '2-800-0', True),
    (1, 4, 2, 10): ShopItemEntry(1, 4, 2, 10, 2076, '2-300-0', True),
    (1, 4, 3, 1): ShopItemEntry(1, 4, 3, 1, 2081, '2-2980-0', True),
    (1, 4, 3, 2): ShopItemEntry(1, 4, 3, 2, 2082, '2-8680-0', True),
    (1, 4, 3, 3): ShopItemEntry(1, 4, 3, 3, 2083, '2-15880-0', True),
    (1, 4, 3, 4): ShopItemEntry(1, 4, 3, 4, 2073, '2-100-0', True),
    (1, 4, 3, 5): ShopItemEntry(1, 4, 3, 5, 1003, '2-100-0', True),
    (1, 4, 3, 6): ShopItemEntry(1, 4, 3, 6, 1004, '2-300-0', True),
    (1, 4, 3, 7): ShopItemEntry(1, 4, 3, 7, 1006, '2-300-0', True),
    (1, 4, 3, 8): ShopItemEntry(1, 4, 3, 8, 1015, '2-300-0', True),
    (1, 4, 3, 9): ShopItemEntry(1, 4, 3, 9, 2071, '2-300-0', True),
    (1, 4, 3, 10): ShopItemEntry(1, 4, 3, 10, 2072, '2-500-0', True),
    (1, 4, 3, 11): ShopItemEntry(1, 4, 3, 11, 2042, '2-300-0', True),
    (1, 4, 3, 12): ShopItemEntry(1, 4, 3, 12, 2043, '2-500-0', True),
    (1, 4, 3, 13): ShopItemEntry(1, 4, 3, 13, 2044, '2-800-0', True),
    (1, 4, 3, 14): ShopItemEntry(1, 4, 3, 14, 2027, '2-360-0', True),
    (1, 4, 3, 15): ShopItemEntry(1, 4, 3, 15, 2028, '2-680-0', True),
    (1, 4, 3, 16): ShopItemEntry(1, 4, 3, 16, 2029, '2-980-0', True),
    (1, 4, 3, 17): ShopItemEntry(1, 4, 3, 17, 2032, '2-200-0', True),
    (1, 4, 3, 18): ShopItemEntry(1, 4, 3, 18, 2033, '2-360-0', True),
    (1, 4, 3, 19): ShopItemEntry(1, 4, 3, 19, 2034, '2-680-0', True),
    (1, 4, 3, 20): ShopItemEntry(1, 4, 3, 20, 1005, '2-4980-0', True),
    (2, 1, 1, 1): ShopItemEntry(2, 1, 1, 1, 1003, '2-100-0', True),
    (2, 1, 1, 2): ShopItemEntry(2, 1, 1, 2, 1004, '2-300-0', True),
    (2, 1, 1, 3): ShopItemEntry(2, 1, 1, 3, 1015, '2-300-0', True),
    (2, 1, 1, 4): ShopItemEntry(2, 1, 1, 4, 2073, '2-100-0', True),
    (2, 1, 1, 5): ShopItemEntry(2, 1, 1, 5, 2071, '2-300-0', True),
    (2, 1, 1, 6): ShopItemEntry(2, 1, 1, 6, 2072, '2-500-0', True),
    (2, 1, 2, 1): ShopItemEntry(2, 1, 2, 1, 18011, '2-50-604800;2-80-1296000;2-120-2592000', True),
    (2, 1, 2, 2): ShopItemEntry(2, 1, 2, 2, 18201, '2-50-604800;2-80-1296000;2-120-2592000', True),
    (2, 1, 2, 3): ShopItemEntry(2, 1, 2, 3, 18306, '2-50-604800;2-80-1296000;2-120-2592000', True),
    (2, 1, 2, 4): ShopItemEntry(2, 1, 2, 4, 18401, '2-50-604800;2-80-1296000;2-120-2592000', True),
    (2, 1, 2, 5): ShopItemEntry(2, 1, 2, 5, 9001, '2-200-0', True),
    (2, 1, 2, 6): ShopItemEntry(2, 1, 2, 6, 9002, '2-200-0', True),
    (2, 1, 2, 7): ShopItemEntry(2, 1, 2, 7, 9003, '2-200-0', True),
}


def get_vip_entry(vip_level: int) -> VipLevelEntry | None:
    """Return VIP perk entry for VIP 1..7, or None for VIP 0 / out of range."""
    return VIP_LEVEL_CATALOG.get(vip_level)


def get_shop_items_for_page(
    first_page_id: int,
    second_page_id: int | None = None,
    shop_id: int | None = None,
) -> Tuple[ShopItemEntry, ...]:
    """List shop items for a tab (and optional sub-tab / shop_id), ordered by ``(shop_id, second_page_id, pos)``."""
    matched = [
        item for item in SHOP_ITEM_CATALOG.values()
        if item.first_page_id == first_page_id
        and (second_page_id is None or item.second_page_id == second_page_id)
        and (shop_id is None or item.id == shop_id)
    ]
    matched.sort(key=lambda x: (x.id, x.second_page_id, x.pos))
    return tuple(matched)


def get_level_for_total_exp(total_exp: int) -> int:
    """Resolve character level (1..89) from cumulative EXP against ``CharacterLevel.tbl32``."""
    if total_exp < 0:
        raise ValueError("total_exp must be non-negative")
    level = 1
    for lv in sorted(CHARACTER_LEVEL_CATALOG.keys()):
        if total_exp >= CHARACTER_LEVEL_CATALOG[lv].exp_needed:
            level = lv
        else:
            break
    return level


__all__ = [
    "RewardItemSpec",
    "ShopPriceOption",
    "parse_reward_item_tuples",
    "parse_shop_price_options",
    "parse_semicolon_ints",
    "GameModeEntry",
    "CharacterLevelEntry",
    "VipLevelEntry",
    "LoginSignRewardEntry",
    "UserRewardEntry",
    "PackageOpenEntry",
    "LabelEntry",
    "ArsenalDataEntry",
    "GuideRewardEntry",
    "SquareNpcEntry",
    "NpcBaseEntry",
    "ItemBuffEffectEntry",
    "ShopTabEntry",
    "ShopItemEntry",
    "GAME_MODE_CATALOG",
    "CHARACTER_LEVEL_CATALOG",
    "VIP_LEVEL_CATALOG",
    "LOGIN_SIGN_REWARD_CATALOG",
    "USER_REWARD_CATALOG",
    "PACKAGE_OPEN_CATALOG",
    "LABEL_CATALOG",
    "ARSENAL_DATA_CATALOG",
    "GUIDE_REWARD_CATALOG",
    "SQUARE_NPC_CATALOG",
    "NPC_BASE_CATALOG",
    "ITEM_BUFF_EFFECT_CATALOG",
    "SHOP_TAB_CATALOG",
    "SHOP_ITEM_CATALOG",
    "get_vip_entry",
    "get_shop_items_for_page",
    "get_level_for_total_exp",
]
