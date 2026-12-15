"""Pure-stdlib codec for MyHero (2013) Family 0x0D (Friend/Fans/Ranking/Invite)
and table-verified catalogs for the final 5 remaining gameplay `.tbl32` tables:
- ``Suite.tbl32`` (15 rows: costume set item IDs & set buff IDs)
- ``SuitTab.tbl32`` (10 rows: shop suit tab groupings)
- ``VipOpen.tbl32`` (3 rows: VIP 30/90/180-day plans, prices, discount windows)
- ``FriendRecommend.tbl32`` (21 rows: level-bracket friend recommendation rewards)
- ``ActionRule.tbl32`` (36 rows: action state transitions & coexist flags)

Every wire offset, length, event ID, and table row is statically verified against
legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and v3 ``Resource.data`` by
``tools/recover_myhero_remaining_static_gaps.py``.

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Collection, Final, Mapping, Tuple

FAMILY_SOCIAL: Final[int] = 0x0D

# Proven Family 0x0D wire opcodes (verified in EngineCore.dll)
C2S_SOCIAL_LIST_REQ: Final[int] = 0x00            # 2B: 0x10023992 (Friend list)
C2S_SOCIAL_ADD_FRIEND: Final[int] = 0x02          # 38B: 0x1009c7a9 (<BBI32s target_id, target_name)
C2S_SOCIAL_REMOVE_FRIEND: Final[int] = 0x04       # 6B: 0x1009c884 (u32 target_id)
C2S_SOCIAL_PAGE_REQ: Final[int] = 0x06            # 6B: 0x10023931 (u32 page_index >= 1)
C2S_SOCIAL_BLACKLIST_REQ: Final[int] = 0x09       # 2B: 0x100239e0 (Blacklist)
C2S_SOCIAL_ADD_BLACKLIST: Final[int] = 0x0B       # 38B: 0x1009c716 (<BBI32s target_id, target_name)
C2S_SOCIAL_REMOVE_BLACKLIST: Final[int] = 0x0D    # 6B: 0x1009c89b (u32 target_id)
C2S_SOCIAL_FANS_LIST_REQ: Final[int] = 0x0F       # 2B: 0x10023a1e (Fans list)
C2S_SOCIAL_OP_0D12: Final[int] = 0x12             # 6B: 0x1009c8c4 (u32 target_id, Remove fan)
C2S_SOCIAL_REMOVE_FAN: Final[int] = 0x12
C2S_SOCIAL_BATTLEMATE_LIST_REQ: Final[int] = 0x14 # 2B: 0x10023a4b (BattleMate/Temp list)
C2S_SOCIAL_OP_0D17: Final[int] = 0x17             # 6B: 0x1009c8e4 (u32 target_id, Remove BattleMate)
C2S_SOCIAL_REMOVE_BATTLEMATE: Final[int] = 0x17
C2S_RANKING_LIST_REQ: Final[int] = 0x1C           # 3B: 0x100aff05 (u8 rank_type)
C2S_RANKING_PLAYER_QUERY: Final[int] = 0x20       # 6B: 0x100afe73 (u32 char_id)
S2C_NEW_FANS_COUNT: Final[int] = 0x26             # 4B: 0x1008388b (u16 count -> ege_UI_Friend_UpdateNewFansNum 0x10e8)

EVENT_UPDATE_NEW_FANS_NUM: Final[int] = 0x10E8


class SocialVipSuiteCodecError(ValueError):
    """Raised on malformed frame length, opcode, or out-of-range field."""


def _check_u8(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFF):
        raise SocialVipSuiteCodecError(f"{name} must be u8 int, got {val!r}")
    return val


def _check_u16(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFF):
        raise SocialVipSuiteCodecError(f"{name} must be u16 int, got {val!r}")
    return val


def _check_u32(name: str, val: int) -> int:
    if type(val) is not int or not (0 <= val <= 0xFFFFFFFF):
        raise SocialVipSuiteCodecError(f"{name} must be u32 int, got {val!r}")
    return val


def _check_hdr(raw: bytes, cmd: int, exact_len: int) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise SocialVipSuiteCodecError(f"frame must be bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if len(data) != exact_len:
        raise SocialVipSuiteCodecError(f"0d/{cmd:02x} requires exact {exact_len}B, got {len(data)}B")
    if data[0] != FAMILY_SOCIAL or data[1] != cmd:
        raise SocialVipSuiteCodecError(f"expected 0d/{cmd:02x}, got {data[0]:02x}/{data[1]:02x}")
    return data


# ---------------------------------------------------------------------------
# Family 0x0D Wire Frames
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SocialListRequest:
    """C2S ``0d/00`` (2B): ``[0d, 00]`` (``0x10023992``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_SOCIAL, C2S_SOCIAL_LIST_REQ))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialListRequest":
        _check_hdr(raw, C2S_SOCIAL_LIST_REQ, 2)
        return cls()


@dataclass(frozen=True)
class SocialPageRequest:
    """C2S ``0d/06`` (6B): ``[0d, 06, u32_le page_index]`` (``0x10023931``)."""

    page_index: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_SOCIAL_PAGE_REQ, _check_u32("page_index", self.page_index))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialPageRequest":
        data = _check_hdr(raw, C2S_SOCIAL_PAGE_REQ, 6)
        return cls(page_index=struct.unpack_from("<I", data, 2)[0])


def _pack_target_name32(name: str) -> bytes:
    if not isinstance(name, str):
        raise SocialVipSuiteCodecError(f"target_name must be str, got {type(name).__name__}")
    raw = name.encode("utf-8")
    if len(raw) > 31:
        raise SocialVipSuiteCodecError(f"target_name exceeds 31 UTF-8 bytes ({len(raw)})")
    return raw + b"\x00" * (32 - len(raw))


def _unpack_target_name32(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    trimmed = raw if nul < 0 else raw[:nul]
    try:
        return trimmed.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SocialVipSuiteCodecError("target_name is not valid UTF-8") from exc


@dataclass(frozen=True)
class SocialAddFriendRequest:
    """C2S ``0d/02`` (38B): ``[0d, 02, u32 target_id, char[32] target_name]`` (``0x1009c7a9``)."""

    target_id: int = 0
    target_name: str = ""

    def encode(self) -> bytes:
        return struct.pack(
            "<BBI32s",
            FAMILY_SOCIAL,
            C2S_SOCIAL_ADD_FRIEND,
            _check_u32("target_id", self.target_id),
            _pack_target_name32(self.target_name),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "SocialAddFriendRequest":
        data = _check_hdr(raw, C2S_SOCIAL_ADD_FRIEND, 38)
        tid = struct.unpack_from("<I", data, 2)[0]
        name = _unpack_target_name32(data[6:38])
        return cls(target_id=tid, target_name=name)


@dataclass(frozen=True)
class SocialRemoveFriendRequest:
    """C2S ``0d/04`` (6B): ``[0d, 04, u32_le target_id]`` (``0x1009c884``)."""

    target_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_SOCIAL_REMOVE_FRIEND, _check_u32("target_id", self.target_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialRemoveFriendRequest":
        data = _check_hdr(raw, C2S_SOCIAL_REMOVE_FRIEND, 6)
        return cls(target_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SocialBlacklistRequest:
    """C2S ``0d/09`` (2B): ``[0d, 09]`` (``0x100239e0``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_SOCIAL, C2S_SOCIAL_BLACKLIST_REQ))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialBlacklistRequest":
        _check_hdr(raw, C2S_SOCIAL_BLACKLIST_REQ, 2)
        return cls()


@dataclass(frozen=True)
class SocialAddBlacklistRequest:
    """C2S ``0d/0b`` (38B): ``[0d, 0b, u32 target_id, char[32] target_name]`` (``0x1009c716``)."""

    target_id: int = 0
    target_name: str = ""

    def encode(self) -> bytes:
        return struct.pack(
            "<BBI32s",
            FAMILY_SOCIAL,
            C2S_SOCIAL_ADD_BLACKLIST,
            _check_u32("target_id", self.target_id),
            _pack_target_name32(self.target_name),
        )

    @classmethod
    def decode(cls, raw: bytes) -> "SocialAddBlacklistRequest":
        data = _check_hdr(raw, C2S_SOCIAL_ADD_BLACKLIST, 38)
        tid = struct.unpack_from("<I", data, 2)[0]
        name = _unpack_target_name32(data[6:38])
        return cls(target_id=tid, target_name=name)


@dataclass(frozen=True)
class SocialRemoveBlacklistRequest:
    """C2S ``0d/0d`` (6B): ``[0d, 0d, u32_le target_id]`` (``0x1009c89b``)."""

    target_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_SOCIAL_REMOVE_BLACKLIST, _check_u32("target_id", self.target_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialRemoveBlacklistRequest":
        data = _check_hdr(raw, C2S_SOCIAL_REMOVE_BLACKLIST, 6)
        return cls(target_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SocialFansListRequest:
    """C2S ``0d/0f`` (2B): ``[0d, 0f]`` (``0x10023a1e``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_SOCIAL, C2S_SOCIAL_FANS_LIST_REQ))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialFansListRequest":
        _check_hdr(raw, C2S_SOCIAL_FANS_LIST_REQ, 2)
        return cls()


@dataclass(frozen=True)
class SocialBattleMateListRequest:
    """C2S ``0d/14`` (2B): ``[0d, 14]`` (``0x10023a4b``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_SOCIAL, C2S_SOCIAL_BATTLEMATE_LIST_REQ))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialBattleMateListRequest":
        _check_hdr(raw, C2S_SOCIAL_BATTLEMATE_LIST_REQ, 2)
        return cls()


@dataclass(frozen=True)
class SocialTarget0d12Request:
    """C2S ``0d/12`` (6B): ``[0d, 12, u32_le target_id]`` (``0x1009c8c4``)."""

    target_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_SOCIAL_OP_0D12, _check_u32("target_id", self.target_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialTarget0d12Request":
        data = _check_hdr(raw, C2S_SOCIAL_OP_0D12, 6)
        return cls(target_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SocialTarget0d17Request:
    """C2S ``0d/17`` (6B): ``[0d, 17, u32_le target_id]`` (``0x1009c8e4``)."""

    target_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_SOCIAL_OP_0D17, _check_u32("target_id", self.target_id))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialTarget0d17Request":
        data = _check_hdr(raw, C2S_SOCIAL_OP_0D17, 6)
        return cls(target_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class RankingListRequest:
    """C2S ``0d/1c`` (3B): ``[0d, 1c, u8 rank_type]`` (``0x100aff05``)."""

    rank_type: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", FAMILY_SOCIAL, C2S_RANKING_LIST_REQ, _check_u8("rank_type", self.rank_type))

    @classmethod
    def decode(cls, raw: bytes) -> "RankingListRequest":
        data = _check_hdr(raw, C2S_RANKING_LIST_REQ, 3)
        return cls(rank_type=data[2])


@dataclass(frozen=True)
class RankingPlayerQueryRequest:
    """C2S ``0d/20`` (6B): ``[0d, 20, u32_le char_id]`` (``0x100afe73``)."""

    char_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_SOCIAL, C2S_RANKING_PLAYER_QUERY, _check_u32("char_id", self.char_id))

    @classmethod
    def decode(cls, raw: bytes) -> "RankingPlayerQueryRequest":
        data = _check_hdr(raw, C2S_RANKING_PLAYER_QUERY, 6)
        return cls(char_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class SocialNewFansCountResponse:
    """S2C ``0d/26`` (4B): ``[0d, 26, u16_le new_fans_count]`` -> ``ege_UI_Friend_UpdateNewFansNum (0x10e8)``."""

    new_fans_count: int

    def encode(self) -> bytes:
        return struct.pack("<BBH", FAMILY_SOCIAL, S2C_NEW_FANS_COUNT, _check_u16("new_fans_count", self.new_fans_count))

    @classmethod
    def decode(cls, raw: bytes) -> "SocialNewFansCountResponse":
        data = _check_hdr(raw, S2C_NEW_FANS_COUNT, 4)
        return cls(new_fans_count=struct.unpack_from("<H", data, 2)[0])


# ---------------------------------------------------------------------------
# Table-verified Static Catalogs: Suite, SuitTab, VipOpen, FriendRecommend, ActionRule
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SuiteSpec:
    suite_id: int
    group_name: str
    item_ids: Tuple[int, ...]
    buff_ids: Tuple[int, ...]


@dataclass(frozen=True)
class SuitTabSpec:
    tab_id: int
    suit_name: str
    suit_list: str


@dataclass(frozen=True)
class VipOpenPlan:
    plan_id: int
    vip_time_days: int
    cost: int
    vip_type: int
    discount_rate: float
    discount_start_time: str
    discount_end_time: str


@dataclass(frozen=True)
class FriendRecommendSpec:
    rec_id: int
    min_level: int
    max_level: int
    max_num: int
    exp: int
    star: int
    map_id: int


@dataclass(frozen=True)
class ActionRuleSpec:
    action_id: int
    action_name: str
    change_list: Tuple[str, ...]
    mutex_list: Tuple[str, ...]
    coexist: bool


SUITE_CATALOG: Final[Mapping[int, SuiteSpec]] = {
    1: SuiteSpec(1, "维京人套装", (10001, 10002, 10003, 10004), ()),
    2: SuiteSpec(2, "钢铁侠套装", (10005, 10006, 10007, 10008), (3040,)),
    3: SuiteSpec(3, "战国武将套装", (10013, 10014, 10015, 10016), (3040,)),
    4: SuiteSpec(4, "木乃伊套装", (10017, 10018, 10019, 10020), (3060,)),
    5: SuiteSpec(5, "僵尸套装", (10021, 10022, 10023, 10024), (3050,)),
    6: SuiteSpec(6, "斯巴达套装", (10025, 10026, 10027, 10028), (3050,)),
    7: SuiteSpec(7, "蛮力士套装", (10029, 10030, 10031, 10032), ()),
    8: SuiteSpec(8, "橄榄球员套装", (10033, 10034, 10035, 10036), (3060,)),
    9: SuiteSpec(9, "圣骑士套装", (10041, 10042, 10043, 10044), ()),
    10: SuiteSpec(10, "骑士套装", (10045, 10046, 10047, 10048), ()),
    11: SuiteSpec(11, "美国队长套装", (10053, 10054, 10055, 10056), (3030,)),
    12: SuiteSpec(12, "金刚狼套装", (10057, 10058, 10059, 10060), ()),
    13: SuiteSpec(13, "熊猫人套装", (10061, 10062, 10063, 10064), (3070,)),
    14: SuiteSpec(14, "狮子王套装", (10009, 10010, 10011, 10012), (3030,)),
    15: SuiteSpec(15, "S.W.A.T套装", (10037, 10038, 10039, 10040), (3070,)),
}

SUIT_TAB_CATALOG: Final[Mapping[int, SuitTabSpec]] = {
    1: SuitTabSpec(1, "美国队长-套装", "1-0-1-1;1-0-2-1;1-0-4-1;1-0-3-1"),
    2: SuitTabSpec(2, "钢铁侠-套装", "1-0-1-2;1-0-2-2;1-0-4-2;1-0-3-2"),
    3: SuitTabSpec(3, "熊猫人-套装", "1-0-1-3;1-0-2-3;1-0-4-3;1-0-3-3"),
    4: SuitTabSpec(4, "斯巴达-套装", "1-0-1-4;1-0-2-4;1-0-4-4;1-0-3-4"),
    5: SuitTabSpec(5, "战国武将-套装", "1-0-1-5;1-0-2-5;1-0-4-5;1-0-3-5"),
    6: SuitTabSpec(6, "橄榄球员-套装", "1-0-1-6;1-0-2-6;1-0-4-6;1-0-3-6"),
    7: SuitTabSpec(7, "木乃伊-套装", "1-0-1-7;1-0-2-7;1-0-4-7;1-0-3-7"),
    8: SuitTabSpec(8, "僵尸-套装", "1-0-1-8;1-0-2-8;1-0-4-8;1-0-3-8"),
    9: SuitTabSpec(9, "狮子王-套装", "1-0-1-9;1-0-2-9;1-0-4-9;1-0-3-9"),
    10: SuitTabSpec(10, "防暴警察-套装", "1-0-1-10;1-0-2-10;1-0-4-10;1-0-3-10"),
}

VIP_OPEN_CATALOG: Final[Mapping[int, VipOpenPlan]] = {
    1: VipOpenPlan(1, 180, 17882, 3, 0.8880000114440918, "2012-12-12 00:00:00", "2013-12-12 00:00:00"),
    2: VipOpenPlan(2, 90, 8680, 2, 1.0, "2012-12-12 00:00:00", "2013-12-12 00:00:00"),
    3: VipOpenPlan(3, 30, 2980, 1, 1.0, "2012-12-12 00:00:00", "2013-12-12 00:00:00"),
}

FRIEND_RECOMMEND_CATALOG: Final[Mapping[int, FriendRecommendSpec]] = {
    10: FriendRecommendSpec(10, 10, 15, 10, 100, 100, 103),
    11: FriendRecommendSpec(11, 10, 16, 10, 110, 110, 103),
    12: FriendRecommendSpec(12, 10, 17, 10, 120, 120, 103),
    13: FriendRecommendSpec(13, 10, 18, 10, 130, 130, 103),
    14: FriendRecommendSpec(14, 10, 19, 10, 140, 140, 103),
    15: FriendRecommendSpec(15, 10, 20, 10, 150, 150, 103),
    16: FriendRecommendSpec(16, 11, 21, 10, 160, 160, 103),
    17: FriendRecommendSpec(17, 12, 22, 10, 170, 170, 103),
    18: FriendRecommendSpec(18, 13, 23, 10, 180, 180, 103),
    19: FriendRecommendSpec(19, 14, 24, 10, 190, 190, 103),
    20: FriendRecommendSpec(20, 15, 25, 10, 200, 200, 103),
    21: FriendRecommendSpec(21, 16, 26, 10, 210, 210, 103),
    22: FriendRecommendSpec(22, 17, 27, 10, 220, 220, 103),
    23: FriendRecommendSpec(23, 18, 28, 10, 230, 230, 103),
    24: FriendRecommendSpec(24, 19, 29, 10, 240, 240, 103),
    25: FriendRecommendSpec(25, 20, 30, 10, 250, 250, 103),
    26: FriendRecommendSpec(26, 21, 31, 10, 260, 260, 103),
    27: FriendRecommendSpec(27, 22, 32, 10, 270, 270, 103),
    28: FriendRecommendSpec(28, 23, 33, 10, 280, 280, 103),
    29: FriendRecommendSpec(29, 24, 34, 10, 290, 290, 103),
    30: FriendRecommendSpec(30, 25, 35, 10, 300, 300, 103),
}

ACTION_RULE_CATALOG: Final[Mapping[int, ActionRuleSpec]] = {
    0: ActionRuleSpec(0, "stand", ("run",), (), True),
    1: ActionRuleSpec(1, "run", ("run",), (), True),
    2: ActionRuleSpec(2, "jump", ("run",), (), True),
    3: ActionRuleSpec(3, "down", ("run",), (), True),
    4: ActionRuleSpec(4, "pick ", ("run",), (), False),
    5: ActionRuleSpec(5, "carry", ("run",), (), True),
    6: ActionRuleSpec(6, "princess", ("run",), (), True),
    7: ActionRuleSpec(7, "throw ", ("run",), (), False),
    8: ActionRuleSpec(8, "put", ("run",), (), True),
    10: ActionRuleSpec(10, "look", ("run",), (), False),
    11: ActionRuleSpec(11, "win  ", ("run",), (), False),
    12: ActionRuleSpec(12, "lose", ("run",), (), False),
    13: ActionRuleSpec(13, "await_1", ("run",), (), False),
    14: ActionRuleSpec(14, "await_2", ("run",), (), False),
    15: ActionRuleSpec(15, "await_3", ("run",), (), False),
    16: ActionRuleSpec(16, "await_4", ("run",), (), False),
    17: ActionRuleSpec(17, "seat  ", ("run",), (), False),
    18: ActionRuleSpec(18, "sit", ("run",), (), False),
    19: ActionRuleSpec(19, "up", ("run",), (), False),
    20: ActionRuleSpec(20, "dead_1", ("run",), (), False),
    21: ActionRuleSpec(21, "drowning ", (), (), False),
    22: ActionRuleSpec(22, "dizziness", (), (), False),
    23: ActionRuleSpec(23, "dizzinessmove ", (), (), False),
    24: ActionRuleSpec(24, "st_po_thump", ("run",), (), True),
    25: ActionRuleSpec(25, "", (), (), False),
    26: ActionRuleSpec(26, "", (), (), False),
    27: ActionRuleSpec(27, "", (), (), False),
    28: ActionRuleSpec(28, "po_thump", ("run",), (), True),
    29: ActionRuleSpec(29, "", (), (), False),
    30: ActionRuleSpec(30, "attack_1", ("run",), (), True),
    31: ActionRuleSpec(31, "attack_2", ("run",), (), True),
    32: ActionRuleSpec(32, "attack_3", ("run",), (), True),
    33: ActionRuleSpec(33, "lock", ("run",), (), False),
    34: ActionRuleSpec(34, "thump", ("run",), (), False),
    35: ActionRuleSpec(35, "thump_1", ("run",), (), False),
    36: ActionRuleSpec(36, "build", ("run",), (), True),
}


def resolve_active_suite_buffs(equipped_item_ids: Collection[int]) -> Tuple[int, ...]:
    """Return sorted unique buff IDs granted by any complete 4-piece Suite worn."""
    equipped = set(equipped_item_ids)
    buffs: set[int] = set()
    for s in SUITE_CATALOG.values():
        if s.item_ids and s.buff_ids and set(s.item_ids).issubset(equipped):
            buffs.update(s.buff_ids)
    return tuple(sorted(buffs))


def compute_vip_price(plan_id: int, *, apply_discount: bool = False) -> int:
    if plan_id not in VIP_OPEN_CATALOG:
        raise SocialVipSuiteCodecError(f"unknown VIP plan_id={plan_id}")
    plan = VIP_OPEN_CATALOG[plan_id]
    return int(round(plan.cost * plan.discount_rate)) if apply_discount else plan.cost


def find_friend_recommend_for_level(level: int) -> FriendRecommendSpec | None:
    """Return exact row matching ID==level (10..30), or None outside range."""
    return FRIEND_RECOMMEND_CATALOG.get(level)


def can_coexist_with_run(action_name: str) -> bool:
    key = action_name.strip().lower()
    for rule in ACTION_RULE_CATALOG.values():
        if rule.action_name.strip().lower() == key:
            return rule.coexist and ("run" in rule.change_list)
    return False


__all__ = [
    "FAMILY_SOCIAL",
    "C2S_SOCIAL_LIST_REQ",
    "C2S_SOCIAL_ADD_FRIEND",
    "C2S_SOCIAL_REMOVE_FRIEND",
    "C2S_SOCIAL_PAGE_REQ",
    "C2S_SOCIAL_BLACKLIST_REQ",
    "C2S_SOCIAL_ADD_BLACKLIST",
    "C2S_SOCIAL_REMOVE_BLACKLIST",
    "C2S_SOCIAL_FANS_LIST_REQ",
    "C2S_SOCIAL_OP_0D12",
    "C2S_SOCIAL_REMOVE_FAN",
    "C2S_SOCIAL_BATTLEMATE_LIST_REQ",
    "C2S_SOCIAL_OP_0D17",
    "C2S_SOCIAL_REMOVE_BATTLEMATE",
    "C2S_RANKING_LIST_REQ",
    "C2S_RANKING_PLAYER_QUERY",
    "S2C_NEW_FANS_COUNT",
    "EVENT_UPDATE_NEW_FANS_NUM",
    "SocialVipSuiteCodecError",
    "SocialListRequest",
    "SocialAddFriendRequest",
    "SocialRemoveFriendRequest",
    "SocialPageRequest",
    "SocialBlacklistRequest",
    "SocialAddBlacklistRequest",
    "SocialRemoveBlacklistRequest",
    "SocialFansListRequest",
    "SocialBattleMateListRequest",
    "SocialTarget0d12Request",
    "SocialTarget0d17Request",
    "RankingListRequest",
    "RankingPlayerQueryRequest",
    "SocialNewFansCountResponse",
    "SuiteSpec",
    "SuitTabSpec",
    "VipOpenPlan",
    "FriendRecommendSpec",
    "ActionRuleSpec",
    "SUITE_CATALOG",
    "SUIT_TAB_CATALOG",
    "VIP_OPEN_CATALOG",
    "FRIEND_RECOMMEND_CATALOG",
    "ACTION_RULE_CATALOG",
    "resolve_active_suite_buffs",
    "compute_vip_price",
    "find_friend_recommend_for_level",
    "can_coexist_with_run",
]
