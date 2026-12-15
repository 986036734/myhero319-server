"""Pure-stdlib Protobuf wire codecs for MyHero (2013), derived 1-to-1 from the 5
FileDescriptorProto schemas losslessly reconstructed from legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``):

- ``artifacts/reports/recovered_protos/ItemAttribute.proto``
- ``artifacts/reports/recovered_protos/Mail.proto``
- ``artifacts/reports/recovered_protos/SystemConfig.proto``
- ``artifacts/reports/recovered_protos/UserData.proto``
- ``artifacts/reports/recovered_protos/Quest.proto``

Requires zero third-party packages (no ``google.protobuf`` dependency).
Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final, Tuple

USER_DATA_VERSION_NUM: Final[int] = 2012100901
QUEST_DATA_VERSION_NUM: Final[int] = 2012100901


class MyHeroProtoError(ValueError):
    """Raised on malformed protobuf wire bytes or invalid field values."""


# ---------------------------------------------------------------------------
# Pure-stdlib Protobuf2 wire primitives
# ---------------------------------------------------------------------------
def _enc_varint(v: int) -> bytes:
    if type(v) is not int or v < 0:
        raise MyHeroProtoError(f"varint must be non-negative int, got {v!r}")
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _dec_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
        if shift > 63:
            raise MyHeroProtoError("varint overflow")
    raise MyHeroProtoError("truncated varint")


def _tag(field_no: int, wire_type: int) -> bytes:
    return _enc_varint((field_no << 3) | wire_type)


def _w_u32(out: bytearray, field_no: int, val: int | None) -> None:
    if val is None:
        return
    if type(val) is not int or not (0 <= val <= 0xFFFFFFFF):
        raise MyHeroProtoError(f"field {field_no} u32 out of range: {val!r}")
    out.extend(_tag(field_no, 0))
    out.extend(_enc_varint(val))


def _w_u64(out: bytearray, field_no: int, val: int | None) -> None:
    if val is None:
        return
    if type(val) is not int or not (0 <= val <= 0xFFFFFFFFFFFFFFFF):
        raise MyHeroProtoError(f"field {field_no} u64 out of range: {val!r}")
    out.extend(_tag(field_no, 0))
    out.extend(_enc_varint(val))


def _w_bool(out: bytearray, field_no: int, val: bool | None) -> None:
    if val is None:
        return
    if type(val) is not bool:
        raise MyHeroProtoError(f"field {field_no} must be bool, got {val!r}")
    out.extend(_tag(field_no, 0))
    out.append(1 if val else 0)


def _w_f32(out: bytearray, field_no: int, val: float | None) -> None:
    if val is None:
        return
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise MyHeroProtoError(f"field {field_no} must be float/int, got {val!r}")
    out.extend(_tag(field_no, 5))
    out.extend(struct.pack("<f", float(val)))


def _w_bytes(out: bytearray, field_no: int, val: bytes | None) -> None:
    if val is None:
        return
    if not isinstance(val, (bytes, bytearray)):
        raise MyHeroProtoError(f"field {field_no} must be bytes")
    b = bytes(val)
    out.extend(_tag(field_no, 2))
    out.extend(_enc_varint(len(b)))
    out.extend(b)


def _w_str(out: bytearray, field_no: int, val: str | None) -> None:
    if val is None:
        return
    if not isinstance(val, str):
        raise MyHeroProtoError(f"field {field_no} must be str")
    _w_bytes(out, field_no, val.encode("utf-8"))


def _iter_fields(buf: bytes) -> list[tuple[int, int, object]]:
    if not isinstance(buf, (bytes, bytearray)):
        raise MyHeroProtoError("protobuf input must be bytes")
    data = bytes(buf)
    pos = 0
    out: list[tuple[int, int, object]] = []
    while pos < len(data):
        t, pos = _dec_varint(data, pos)
        fn, wt = t >> 3, t & 7
        if wt == 0:
            v, pos = _dec_varint(data, pos)
            out.append((fn, wt, v))
        elif wt == 2:
            ln, pos = _dec_varint(data, pos)
            if pos + ln > len(data):
                raise MyHeroProtoError(f"truncated length-delimited field {fn}")
            out.append((fn, wt, data[pos : pos + ln]))
            pos += ln
        elif wt == 5:
            if pos + 4 > len(data):
                raise MyHeroProtoError(f"truncated fixed32 field {fn}")
            out.append((fn, wt, data[pos : pos + 4]))
            pos += 4
        elif wt == 1:
            if pos + 8 > len(data):
                raise MyHeroProtoError(f"truncated fixed64 field {fn}")
            out.append((fn, wt, data[pos : pos + 8]))
            pos += 8
        else:
            raise MyHeroProtoError(f"unsupported wire type {wt} on field {fn}")
    return out


# ---------------------------------------------------------------------------
# 1. UserData.proto: RoomBaseUserData (0e/67), BoxData (07/1e), Lottery* (MagicBox)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RoomBaseUserDataProto:
    """``command.userdata.RoomBaseUserData`` (used in ``S2C 0e/67``)."""

    name: str | None = None            # field 1
    level: int | None = None           # field 2
    label: int | None = None           # field 3
    vip_level: int | None = None       # field 4
    vip_type: int | None = None        # field 5
    state: int | None = None           # field 6
    nick_name_color: int | None = None # field 7

    def encode(self) -> bytes:
        out = bytearray()
        _w_str(out, 1, self.name)
        _w_u32(out, 2, self.level)
        _w_u32(out, 3, self.label)
        _w_u32(out, 4, self.vip_level)
        _w_u32(out, 5, self.vip_type)
        _w_u32(out, 6, self.state)
        _w_u32(out, 7, self.nick_name_color)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "RoomBaseUserDataProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 2:
                kw["name"] = val.decode("utf-8")
            elif fn == 2 and wt == 0:
                kw["level"] = val
            elif fn == 3 and wt == 0:
                kw["label"] = val
            elif fn == 4 and wt == 0:
                kw["vip_level"] = val
            elif fn == 5 and wt == 0:
                kw["vip_type"] = val
            elif fn == 6 and wt == 0:
                kw["state"] = val
            elif fn == 7 and wt == 0:
                kw["nick_name_color"] = val
        return cls(**kw)


@dataclass(frozen=True)
class LotteryGridDataProto:
    """``command.userdata.LotteryGridData`` (MagicBox slot)."""

    grid_index: int | None = None        # field 1
    star: int | None = None              # field 2
    empty: bool | None = None            # field 3
    free_open_chance: bool | None = None # field 4
    item_data: bytes | None = None       # field 5
    exp: int | None = None               # field 6
    bluestone: int | None = None         # field 7

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.grid_index)
        _w_u32(out, 2, self.star)
        _w_bool(out, 3, self.empty)
        _w_bool(out, 4, self.free_open_chance)
        _w_bytes(out, 5, self.item_data)
        _w_u32(out, 6, self.exp)
        _w_u32(out, 7, self.bluestone)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "LotteryGridDataProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["grid_index"] = val
            elif fn == 2 and wt == 0:
                kw["star"] = val
            elif fn == 3 and wt == 0:
                kw["empty"] = bool(val)
            elif fn == 4 and wt == 0:
                kw["free_open_chance"] = bool(val)
            elif fn == 5 and wt == 2:
                kw["item_data"] = val
            elif fn == 6 and wt == 0:
                kw["exp"] = val
            elif fn == 7 and wt == 0:
                kw["bluestone"] = val
        return cls(**kw)


@dataclass(frozen=True)
class LotteryAllGridDataProto:
    """``command.userdata.LotteryAllGridData`` (MagicBox full board)."""

    quality: int                                       # field 1 required
    grid_num: int                                      # field 2 required
    open_grid_cost: int                                # field 6 required
    opened_grid_data: Tuple[bytes, ...] = ()           # field 3 repeated
    all_grid_data: Tuple[LotteryGridDataProto, ...] = ()  # field 4 repeated
    min_percent_item_data: Tuple[bytes, ...] = ()      # field 5 repeated

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.quality)
        _w_u32(out, 2, self.grid_num)
        for b in self.opened_grid_data:
            _w_bytes(out, 3, b)
        for g in self.all_grid_data:
            _w_bytes(out, 4, g.encode())
        for b in self.min_percent_item_data:
            _w_bytes(out, 5, b)
        _w_u32(out, 6, self.open_grid_cost)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "LotteryAllGridDataProto":
        quality = grid_num = open_grid_cost = None
        opened: list[bytes] = []
        grids: list[LotteryGridDataProto] = []
        min_pct: list[bytes] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                quality = val
            elif fn == 2 and wt == 0:
                grid_num = val
            elif fn == 3 and wt == 2:
                opened.append(val)
            elif fn == 4 and wt == 2:
                grids.append(LotteryGridDataProto.decode(val))
            elif fn == 5 and wt == 2:
                min_pct.append(val)
            elif fn == 6 and wt == 0:
                open_grid_cost = val
        if quality is None or grid_num is None or open_grid_cost is None:
            raise MyHeroProtoError("LotteryAllGridData missing required fields (1, 2, 6)")
        return cls(
            quality=quality,
            grid_num=grid_num,
            open_grid_cost=open_grid_cost,
            opened_grid_data=tuple(opened),
            all_grid_data=tuple(grids),
            min_percent_item_data=tuple(min_pct),
        )


@dataclass(frozen=True)
class UserAllItemDataProto:
    """``command.userdata.AllItemData`` (field 1 repeated bytes)."""

    item_data: Tuple[bytes, ...] = ()

    def encode(self) -> bytes:
        out = bytearray()
        for b in self.item_data:
            _w_bytes(out, 1, b)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "UserAllItemDataProto":
        items = [val for fn, wt, val in _iter_fields(buf) if fn == 1 and wt == 2]
        return cls(item_data=tuple(items))


@dataclass(frozen=True)
class BoxDataProto:
    """``command.userdata.BoxData`` (used in ``S2C 07/1e`` battlefield box drop)."""

    star: int | None = None        # field 1
    exp: int | None = None         # field 2
    item_data: bytes | None = None # field 3
    level: int | None = None       # field 4

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.star)
        _w_u32(out, 2, self.exp)
        _w_bytes(out, 3, self.item_data)
        _w_u32(out, 4, self.level)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "BoxDataProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["star"] = val
            elif fn == 2 and wt == 0:
                kw["exp"] = val
            elif fn == 3 and wt == 2:
                kw["item_data"] = val
            elif fn == 4 and wt == 0:
                kw["level"] = val
        return cls(**kw)


@dataclass(frozen=True)
class PassiveSkillSeriaDataProto:
    """``command.userdata.PassiveSkillSeriaData``."""

    skill_id: int      # field 1 required
    talent_point: int  # field 2 required

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.skill_id)
        _w_u32(out, 2, self.talent_point)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "PassiveSkillSeriaDataProto":
        sid = tp = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                sid = val
            elif fn == 2 and wt == 0:
                tp = val
        if sid is None or tp is None:
            raise MyHeroProtoError("PassiveSkillSeriaData missing required fields (1, 2)")
        return cls(skill_id=sid, talent_point=tp)


@dataclass(frozen=True)
class PassiveSkillPlanProto:
    """``command.userdata.PassiveSkillPlan``."""

    passive_skill_data: Tuple[PassiveSkillSeriaDataProto, ...] = ()  # field 1 repeated

    def encode(self) -> bytes:
        out = bytearray()
        for entry in self.passive_skill_data:
            _w_bytes(out, 1, entry.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "PassiveSkillPlanProto":
        entries = [
            PassiveSkillSeriaDataProto.decode(val)
            for fn, wt, val in _iter_fields(buf)
            if fn == 1 and wt == 2
        ]
        return cls(passive_skill_data=tuple(entries))


@dataclass(frozen=True)
class PassiveSkillBinaryProto:
    """``command.userdata.PassiveSkillBinary``."""

    level_add_talent_point_num: int | None = None           # field 1
    vip_add_talent_point_num: int | None = None             # field 2
    bought_talent_point_num: int | None = None              # field 3
    select_plan_index: int | None = None                    # field 4
    passive_skill_plan: Tuple[PassiveSkillPlanProto, ...] = ()  # field 5 repeated
    version_num: int | None = USER_DATA_VERSION_NUM         # field 6

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.level_add_talent_point_num)
        _w_u32(out, 2, self.vip_add_talent_point_num)
        _w_u32(out, 3, self.bought_talent_point_num)
        _w_u32(out, 4, self.select_plan_index)
        for plan in self.passive_skill_plan:
            _w_bytes(out, 5, plan.encode())
        _w_u32(out, 6, self.version_num)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "PassiveSkillBinaryProto":
        kw: dict = {"version_num": None}
        plans: list[PassiveSkillPlanProto] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["level_add_talent_point_num"] = val
            elif fn == 2 and wt == 0:
                kw["vip_add_talent_point_num"] = val
            elif fn == 3 and wt == 0:
                kw["bought_talent_point_num"] = val
            elif fn == 4 and wt == 0:
                kw["select_plan_index"] = val
            elif fn == 5 and wt == 2:
                plans.append(PassiveSkillPlanProto.decode(val))
            elif fn == 6 and wt == 0:
                kw["version_num"] = val
        return cls(passive_skill_plan=tuple(plans), **kw)


@dataclass(frozen=True)
class EquipPackageDataProto:
    """``command.userdata.EquipPackageData``."""

    item_data: Tuple[bytes, ...] = ()  # field 1 repeated

    def encode(self) -> bytes:
        out = bytearray()
        for b in self.item_data:
            _w_bytes(out, 1, b)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "EquipPackageDataProto":
        items = [val for fn, wt, val in _iter_fields(buf) if fn == 1 and wt == 2]
        return cls(item_data=tuple(items))


@dataclass(frozen=True)
class WatchedUserDataProto:
    """``command.userdata.WatchedUserData``."""

    equip_package_data: EquipPackageDataProto | None = None  # field 1
    version_num: int | None = USER_DATA_VERSION_NUM          # field 2

    def encode(self) -> bytes:
        out = bytearray()
        if self.equip_package_data is not None:
            _w_bytes(out, 1, self.equip_package_data.encode())
        _w_u32(out, 2, self.version_num)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "WatchedUserDataProto":
        eq = None
        ver = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 2:
                eq = EquipPackageDataProto.decode(val)
            elif fn == 2 and wt == 0:
                ver = val
        return cls(equip_package_data=eq, version_num=ver)


@dataclass(frozen=True)
class DailyItemDataProto:
    """``command.userdata.DailyItemData``."""

    item_list: Tuple[int, ...] = ()  # field 1 repeated uint32

    def encode(self) -> bytes:
        out = bytearray()
        for x in self.item_list:
            _w_u32(out, 1, x)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "DailyItemDataProto":
        items: list[int] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                items.append(val)
            elif fn == 1 and wt == 2:
                # Also tolerate packed repeated uint32 if ever sent
                p = 0
                while p < len(val):
                    v, p = _dec_varint(val, p)
                    items.append(v)
        return cls(item_list=tuple(items))


@dataclass(frozen=True)
class UserDailyDataProto:
    """``command.userdata.UserDailyData`` (15 optional fields)."""

    init_level: int | None = None                  # field 1
    exp: int | None = None                         # field 2
    star: int | None = None                        # field 3
    blue_stone: int | None = None                  # field 4
    kill_num: int | None = None                    # field 5
    killed_num: int | None = None                  # field 6
    first_blood_times: int | None = None           # field 7
    max_serial_kill_num: int | None = None         # field 8
    revenge_times: int | None = None               # field 9
    game_share_times: int | None = None            # field 10
    complete_war_times: int | None = None          # field 11
    handover_day_quest_num: int | None = None      # field 12
    fresh_lottery_times: int | None = None         # field 13
    use_cream_num: int | None = None               # field 14
    item_data: DailyItemDataProto | None = None    # field 15

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.init_level)
        _w_u32(out, 2, self.exp)
        _w_u32(out, 3, self.star)
        _w_u32(out, 4, self.blue_stone)
        _w_u32(out, 5, self.kill_num)
        _w_u32(out, 6, self.killed_num)
        _w_u32(out, 7, self.first_blood_times)
        _w_u32(out, 8, self.max_serial_kill_num)
        _w_u32(out, 9, self.revenge_times)
        _w_u32(out, 10, self.game_share_times)
        _w_u32(out, 11, self.complete_war_times)
        _w_u32(out, 12, self.handover_day_quest_num)
        _w_u32(out, 13, self.fresh_lottery_times)
        _w_u32(out, 14, self.use_cream_num)
        if self.item_data is not None:
            _w_bytes(out, 15, self.item_data.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "UserDailyDataProto":
        u32_map = {
            1: "init_level",
            2: "exp",
            3: "star",
            4: "blue_stone",
            5: "kill_num",
            6: "killed_num",
            7: "first_blood_times",
            8: "max_serial_kill_num",
            9: "revenge_times",
            10: "game_share_times",
            11: "complete_war_times",
            12: "handover_day_quest_num",
            13: "fresh_lottery_times",
            14: "use_cream_num",
        }
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn in u32_map and wt == 0:
                kw[u32_map[fn]] = val
            elif fn == 15 and wt == 2:
                kw["item_data"] = DailyItemDataProto.decode(val)
        return cls(**kw)


@dataclass(frozen=True)
class ClientSysInfoProto:
    """``command.userdata.ClientSysInfo`` (15 optional telemetry fields)."""

    user_name: str | None = None               # field 1
    version_num: str | None = None             # field 2
    mac_addr: str | None = None                # field 3
    ip: str | None = None                      # field 4
    ping: int | None = None                    # field 5
    mem_total_size: int | None = None          # field 6
    max_used_mem_size: int | None = None       # field 7
    virtual_mem_size: int | None = None        # field 8
    cpu_type: str | None = None                # field 9
    frame: int | None = None                   # field 10
    gpu_type: str | None = None                # field 11
    gpu_mem_size: int | None = None            # field 12
    max_mem_time_stamp: int | None = None      # field 13
    virtual_mem_time_stamp: int | None = None  # field 14
    account_name: str | None = None            # field 15

    def encode(self) -> bytes:
        out = bytearray()
        _w_str(out, 1, self.user_name)
        _w_str(out, 2, self.version_num)
        _w_str(out, 3, self.mac_addr)
        _w_str(out, 4, self.ip)
        _w_u32(out, 5, self.ping)
        _w_u32(out, 6, self.mem_total_size)
        _w_u32(out, 7, self.max_used_mem_size)
        _w_u32(out, 8, self.virtual_mem_size)
        _w_str(out, 9, self.cpu_type)
        _w_u32(out, 10, self.frame)
        _w_str(out, 11, self.gpu_type)
        _w_u32(out, 12, self.gpu_mem_size)
        _w_u32(out, 13, self.max_mem_time_stamp)
        _w_u32(out, 14, self.virtual_mem_time_stamp)
        _w_str(out, 15, self.account_name)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "ClientSysInfoProto":
        str_map = {1: "user_name", 2: "version_num", 3: "mac_addr", 4: "ip", 9: "cpu_type", 11: "gpu_type", 15: "account_name"}
        u32_map = {5: "ping", 6: "mem_total_size", 7: "max_used_mem_size", 8: "virtual_mem_size", 10: "frame", 12: "gpu_mem_size", 13: "max_mem_time_stamp", 14: "virtual_mem_time_stamp"}
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn in str_map and wt == 2:
                kw[str_map[fn]] = val.decode("utf-8")
            elif fn in u32_map and wt == 0:
                kw[u32_map[fn]] = val
        return cls(**kw)


# ---------------------------------------------------------------------------
# 2. ItemAttribute.proto
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ItemAttributeProto:
    """``command.item.ItemAttribute`` (11 fields)."""

    num: int                                      # field 1 required
    bind: bool | None = None                      # field 2
    overdue_time_in_sec: int | None = None        # field 3
    overdue: bool | None = None                   # field 4
    received: bool | None = None                  # field 5
    used: bool | None = None                      # field 6
    viewed: bool | None = None                    # field 7
    valid_times: int | None = None                # field 8
    real_profession_level: int | None = None      # field 9
    init_time_in_day: int | None = None           # field 10
    overdue_time_on_receive: int | None = None    # field 11

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.num)
        _w_bool(out, 2, self.bind)
        _w_u32(out, 3, self.overdue_time_in_sec)
        _w_bool(out, 4, self.overdue)
        _w_bool(out, 5, self.received)
        _w_bool(out, 6, self.used)
        _w_bool(out, 7, self.viewed)
        _w_u32(out, 8, self.valid_times)
        _w_u32(out, 9, self.real_profession_level)
        _w_u32(out, 10, self.init_time_in_day)
        _w_u32(out, 11, self.overdue_time_on_receive)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "ItemAttributeProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["num"] = val
            elif fn == 2 and wt == 0:
                kw["bind"] = bool(val)
            elif fn == 3 and wt == 0:
                kw["overdue_time_in_sec"] = val
            elif fn == 4 and wt == 0:
                kw["overdue"] = bool(val)
            elif fn == 5 and wt == 0:
                kw["received"] = bool(val)
            elif fn == 6 and wt == 0:
                kw["used"] = bool(val)
            elif fn == 7 and wt == 0:
                kw["viewed"] = bool(val)
            elif fn == 8 and wt == 0:
                kw["valid_times"] = val
            elif fn == 9 and wt == 0:
                kw["real_profession_level"] = val
            elif fn == 10 and wt == 0:
                kw["init_time_in_day"] = val
            elif fn == 11 and wt == 0:
                kw["overdue_time_on_receive"] = val
        if "num" not in kw:
            raise MyHeroProtoError("ItemAttribute missing required field 1 (num)")
        return cls(**kw)


# ---------------------------------------------------------------------------
# 3. Mail.proto (Family 0x12)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class MailTitleProto:
    """``command.mail.MailTitle`` (10 fields)."""

    create_time_in_sec: int              # field 1 required
    mail_type: int                       # field 2 required
    mail_id: int                         # field 3 required
    mail_state: int                      # field 6 required
    title: str                           # field 7 required
    from_id: int | None = None           # field 4
    dest_id: int | None = None           # field 5
    from_user_name: str | None = None    # field 8
    dest_user_name: str | None = None    # field 9
    have_attachment: bool | None = None  # field 10

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.create_time_in_sec)
        _w_u32(out, 2, self.mail_type)
        _w_u32(out, 3, self.mail_id)
        _w_u32(out, 4, self.from_id)
        _w_u32(out, 5, self.dest_id)
        _w_u32(out, 6, self.mail_state)
        _w_str(out, 7, self.title)
        _w_str(out, 8, self.from_user_name)
        _w_str(out, 9, self.dest_user_name)
        _w_bool(out, 10, self.have_attachment)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "MailTitleProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["create_time_in_sec"] = val
            elif fn == 2 and wt == 0:
                kw["mail_type"] = val
            elif fn == 3 and wt == 0:
                kw["mail_id"] = val
            elif fn == 4 and wt == 0:
                kw["from_id"] = val
            elif fn == 5 and wt == 0:
                kw["dest_id"] = val
            elif fn == 6 and wt == 0:
                kw["mail_state"] = val
            elif fn == 7 and wt == 2:
                kw["title"] = val.decode("utf-8")
            elif fn == 8 and wt == 2:
                kw["from_user_name"] = val.decode("utf-8")
            elif fn == 9 and wt == 2:
                kw["dest_user_name"] = val.decode("utf-8")
            elif fn == 10 and wt == 0:
                kw["have_attachment"] = bool(val)
        for req in ("create_time_in_sec", "mail_type", "mail_id", "mail_state", "title"):
            if req not in kw:
                raise MyHeroProtoError(f"MailTitle missing required field {req}")
        return cls(**kw)


@dataclass(frozen=True)
class MailTitleListProto:
    """``command.mail.MailTitleList``."""

    mails: Tuple[MailTitleProto, ...] = ()

    def encode(self) -> bytes:
        out = bytearray()
        for m in self.mails:
            _w_bytes(out, 1, m.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "MailTitleListProto":
        mails = [MailTitleProto.decode(val) for fn, wt, val in _iter_fields(buf) if fn == 1 and wt == 2]
        return cls(mails=tuple(mails))


@dataclass(frozen=True)
class MailDetailProto:
    """``command.mail.MailDetail``."""

    mail_id: int                      # field 1 required
    main_text: str                    # field 2 required
    all_item_data: bytes = b""        # field 4 required
    send_money: int | None = None     # field 3 optional uint64

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.mail_id)
        _w_str(out, 2, self.main_text)
        _w_u64(out, 3, self.send_money)
        _w_bytes(out, 4, self.all_item_data)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "MailDetailProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["mail_id"] = val
            elif fn == 2 and wt == 2:
                kw["main_text"] = val.decode("utf-8")
            elif fn == 3 and wt == 0:
                kw["send_money"] = val
            elif fn == 4 and wt == 2:
                kw["all_item_data"] = val
        for req in ("mail_id", "main_text", "all_item_data"):
            if req not in kw:
                raise MyHeroProtoError(f"MailDetail missing required field {req}")
        return cls(**kw)


@dataclass(frozen=True)
class MailAllItemDataProto:
    """``command.mail.AllItemData`` (note: repeated bytes on field 4, unlike UserData.AllItemData field 1)."""

    item_data: Tuple[bytes, ...] = ()  # field 4 repeated

    def encode(self) -> bytes:
        out = bytearray()
        for b in self.item_data:
            _w_bytes(out, 4, b)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "MailAllItemDataProto":
        items = [val for fn, wt, val in _iter_fields(buf) if fn == 4 and wt == 2]
        return cls(item_data=tuple(items))


@dataclass(frozen=True)
class SuggestionProto:
    """``command.mail.Suggestion``."""

    type: int      # field 1 required
    title: str     # field 2 required
    content: str   # field 3 required

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.type)
        _w_str(out, 2, self.title)
        _w_str(out, 3, self.content)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "SuggestionProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["type"] = val
            elif fn == 2 and wt == 2:
                kw["title"] = val.decode("utf-8")
            elif fn == 3 and wt == 2:
                kw["content"] = val.decode("utf-8")
        for req in ("type", "title", "content"):
            if req not in kw:
                raise MyHeroProtoError(f"Suggestion missing required field {req}")
        return cls(**kw)


# ---------------------------------------------------------------------------
# 4. Quest.proto (Family 0x16)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ElementDataProto:
    """``command.quest.ElementData``."""

    element_id: int      # field 1 required
    completed_num: int   # field 2 required

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.element_id)
        _w_u32(out, 2, self.completed_num)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "ElementDataProto":
        eid = cnum = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                eid = val
            elif fn == 2 and wt == 0:
                cnum = val
        if eid is None or cnum is None:
            raise MyHeroProtoError("ElementData missing required fields (1, 2)")
        return cls(element_id=eid, completed_num=cnum)


@dataclass(frozen=True)
class RewardItemProto:
    """``command.quest.RewardItem``."""

    item_base_id: int                          # field 1 required
    num: int                                   # field 2 required
    need_bind: bool | None = None              # field 3
    overdue_time_in_sec: int | None = None     # field 4

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.item_base_id)
        _w_u32(out, 2, self.num)
        _w_bool(out, 3, self.need_bind)
        _w_u32(out, 4, self.overdue_time_in_sec)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "RewardItemProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["item_base_id"] = val
            elif fn == 2 and wt == 0:
                kw["num"] = val
            elif fn == 3 and wt == 0:
                kw["need_bind"] = bool(val)
            elif fn == 4 and wt == 0:
                kw["overdue_time_in_sec"] = val
        if "item_base_id" not in kw or "num" not in kw:
            raise MyHeroProtoError("RewardItem missing required fields (1, 2)")
        return cls(**kw)


@dataclass(frozen=True)
class RewardDataProto:
    """``command.quest.RewardData``."""

    reward_type: int                                           # field 1 required
    reward_exp: int | None = None                              # field 2
    money_type: int | None = None                              # field 3
    money_num: int | None = None                               # field 4
    reward_item_list: Tuple[RewardItemProto, ...] = ()         # field 5 repeated
    optional_reward_item_list: Tuple[RewardItemProto, ...] = ()  # field 6 repeated

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.reward_type)
        _w_u32(out, 2, self.reward_exp)
        _w_u32(out, 3, self.money_type)
        _w_u32(out, 4, self.money_num)
        for item in self.reward_item_list:
            _w_bytes(out, 5, item.encode())
        for item in self.optional_reward_item_list:
            _w_bytes(out, 6, item.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "RewardDataProto":
        kw: dict = {}
        items: list[RewardItemProto] = []
        opt_items: list[RewardItemProto] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["reward_type"] = val
            elif fn == 2 and wt == 0:
                kw["reward_exp"] = val
            elif fn == 3 and wt == 0:
                kw["money_type"] = val
            elif fn == 4 and wt == 0:
                kw["money_num"] = val
            elif fn == 5 and wt == 2:
                items.append(RewardItemProto.decode(val))
            elif fn == 6 and wt == 2:
                opt_items.append(RewardItemProto.decode(val))
        if "reward_type" not in kw:
            raise MyHeroProtoError("RewardData missing required field 1 (reward_type)")
        return cls(
            reward_item_list=tuple(items),
            optional_reward_item_list=tuple(opt_items),
            **kw,
        )


@dataclass(frozen=True)
class LevelRewardDataProto:
    """``command.quest.LevelRewardData``."""

    level_need_num: int             # field 1 required
    reward_data: RewardDataProto    # field 2 required

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.level_need_num)
        _w_bytes(out, 2, self.reward_data.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "LevelRewardDataProto":
        lnum = rdata = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                lnum = val
            elif fn == 2 and wt == 2:
                rdata = RewardDataProto.decode(val)
        if lnum is None or rdata is None:
            raise MyHeroProtoError("LevelRewardData missing required fields (1, 2)")
        return cls(level_need_num=lnum, reward_data=rdata)


@dataclass(frozen=True)
class ElementBaseDataProto:
    """``command.quest.ElementBaseData``."""

    element_id: int                                            # field 1 required
    need_type: int                                             # field 2 required
    need_num: int | None = None                                # field 3
    desc: str | None = None                                    # field 4
    level_reward_data: Tuple[LevelRewardDataProto, ...] = ()   # field 5 repeated

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.element_id)
        _w_u32(out, 2, self.need_type)
        _w_u32(out, 3, self.need_num)
        _w_str(out, 4, self.desc)
        for lr in self.level_reward_data:
            _w_bytes(out, 5, lr.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "ElementBaseDataProto":
        kw: dict = {}
        lrs: list[LevelRewardDataProto] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["element_id"] = val
            elif fn == 2 and wt == 0:
                kw["need_type"] = val
            elif fn == 3 and wt == 0:
                kw["need_num"] = val
            elif fn == 4 and wt == 2:
                kw["desc"] = val.decode("utf-8")
            elif fn == 5 and wt == 2:
                lrs.append(LevelRewardDataProto.decode(val))
        if "element_id" not in kw or "need_type" not in kw:
            raise MyHeroProtoError("ElementBaseData missing required fields (1, 2)")
        return cls(level_reward_data=tuple(lrs), **kw)


@dataclass(frozen=True)
class QuestPriceDataProto:
    """``command.quest.QuestPriceData``."""

    money_type: int   # field 1 required
    money_num: int    # field 2 required

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.money_type)
        _w_u32(out, 2, self.money_num)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "QuestPriceDataProto":
        mtype = mnum = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                mtype = val
            elif fn == 2 and wt == 0:
                mnum = val
        if mtype is None or mnum is None:
            raise MyHeroProtoError("QuestPriceData missing required fields (1, 2)")
        return cls(money_type=mtype, money_num=mnum)


@dataclass(frozen=True)
class QuestBaseDataProto:
    """``command.quest.QuestBaseData`` (serialized into ``QuestData.questBaseData``).
    Note: field 4 is unused in the original schema (desc is field 5).
    """

    quest_id: int                                              # field 1 required
    title: str                                                 # field 2 required
    type: int                                                  # field 3 required
    desc: str                                                  # field 5 required
    need_level: int                                            # field 10 required
    max_level: int                                             # field 11 required
    element_base_data: Tuple[ElementBaseDataProto, ...] = ()   # field 6 repeated
    reward_data: Tuple[RewardDataProto, ...] = ()              # field 7 repeated
    price_data: Tuple[QuestPriceDataProto, ...] = ()           # field 8 repeated
    client_script: str | None = None                           # field 9 optional

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.quest_id)
        _w_str(out, 2, self.title)
        _w_u32(out, 3, self.type)
        _w_str(out, 5, self.desc)
        for eb in self.element_base_data:
            _w_bytes(out, 6, eb.encode())
        for rd in self.reward_data:
            _w_bytes(out, 7, rd.encode())
        for pd in self.price_data:
            _w_bytes(out, 8, pd.encode())
        _w_str(out, 9, self.client_script)
        _w_u32(out, 10, self.need_level)
        _w_u32(out, 11, self.max_level)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "QuestBaseDataProto":
        kw: dict = {}
        ebs: list[ElementBaseDataProto] = []
        rds: list[RewardDataProto] = []
        pds: list[QuestPriceDataProto] = []
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["quest_id"] = val
            elif fn == 2 and wt == 2:
                kw["title"] = val.decode("utf-8")
            elif fn == 3 and wt == 0:
                kw["type"] = val
            elif fn == 5 and wt == 2:
                kw["desc"] = val.decode("utf-8")
            elif fn == 6 and wt == 2:
                ebs.append(ElementBaseDataProto.decode(val))
            elif fn == 7 and wt == 2:
                rds.append(RewardDataProto.decode(val))
            elif fn == 8 and wt == 2:
                pds.append(QuestPriceDataProto.decode(val))
            elif fn == 9 and wt == 2:
                kw["client_script"] = val.decode("utf-8")
            elif fn == 10 and wt == 0:
                kw["need_level"] = val
            elif fn == 11 and wt == 0:
                kw["max_level"] = val
        for req in ("quest_id", "title", "type", "desc", "need_level", "max_level"):
            if req not in kw:
                raise MyHeroProtoError(f"QuestBaseData missing required field {req}")
        return cls(
            element_base_data=tuple(ebs),
            reward_data=tuple(rds),
            price_data=tuple(pds),
            **kw,
        )


@dataclass(frozen=True)
class QuestDataProto:
    """``command.quest.QuestData``."""

    quest_id: int                                 # field 1 required
    state: int                                    # field 2 required
    reward_level: int | None = None               # field 3
    element_data: Tuple[ElementDataProto, ...] = ()  # field 4 repeated
    quest_base_data: bytes | None = None          # field 5 optional bytes

    def encode(self) -> bytes:
        out = bytearray()
        _w_u32(out, 1, self.quest_id)
        _w_u32(out, 2, self.state)
        _w_u32(out, 3, self.reward_level)
        for e in self.element_data:
            _w_bytes(out, 4, e.encode())
        _w_bytes(out, 5, self.quest_base_data)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "QuestDataProto":
        qid = state = rlvl = None
        elems: list[ElementDataProto] = []
        base_data = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                qid = val
            elif fn == 2 and wt == 0:
                state = val
            elif fn == 3 and wt == 0:
                rlvl = val
            elif fn == 4 and wt == 2:
                elems.append(ElementDataProto.decode(val))
            elif fn == 5 and wt == 2:
                base_data = val
        if qid is None or state is None:
            raise MyHeroProtoError("QuestData missing required fields (1, 2)")
        return cls(
            quest_id=qid,
            state=state,
            reward_level=rlvl,
            element_data=tuple(elems),
            quest_base_data=base_data,
        )


@dataclass(frozen=True)
class AllQuestDataProto:
    """``command.quest.AllQuestData`` (payload of ``S2C 16/03``)."""

    quest_data: Tuple[QuestDataProto, ...] = ()           # field 1 repeated
    fresh_day_quest_time_in_sec: int | None = None        # field 2
    fresh_day_quest_times: int | None = None              # field 3
    fresh_day_challenge_quest_time_in_sec: int | None = None   # field 4
    fresh_week_challenge_quest_time_in_sec: int | None = None  # field 5
    version_num: int | None = QUEST_DATA_VERSION_NUM      # field 6

    def encode(self) -> bytes:
        out = bytearray()
        for q in self.quest_data:
            _w_bytes(out, 1, q.encode())
        _w_u32(out, 2, self.fresh_day_quest_time_in_sec)
        _w_u32(out, 3, self.fresh_day_quest_times)
        _w_u32(out, 4, self.fresh_day_challenge_quest_time_in_sec)
        _w_u32(out, 5, self.fresh_week_challenge_quest_time_in_sec)
        _w_u32(out, 6, self.version_num)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "AllQuestDataProto":
        qs: list[QuestDataProto] = []
        kw: dict = {"version_num": None}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 2:
                qs.append(QuestDataProto.decode(val))
            elif fn == 2 and wt == 0:
                kw["fresh_day_quest_time_in_sec"] = val
            elif fn == 3 and wt == 0:
                kw["fresh_day_quest_times"] = val
            elif fn == 4 and wt == 0:
                kw["fresh_day_challenge_quest_time_in_sec"] = val
            elif fn == 5 and wt == 0:
                kw["fresh_week_challenge_quest_time_in_sec"] = val
            elif fn == 6 and wt == 0:
                kw["version_num"] = val
        return cls(quest_data=tuple(qs), **kw)


# ---------------------------------------------------------------------------
# 5. SystemConfig.proto
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SystemConfigAudioProto:
    bgm_on: bool
    bgm_volume: float
    game_sound_on: bool
    game_sound_volume: float

    def encode(self) -> bytes:
        out = bytearray()
        _w_bool(out, 1, self.bgm_on)
        _w_f32(out, 2, self.bgm_volume)
        _w_bool(out, 3, self.game_sound_on)
        _w_f32(out, 4, self.game_sound_volume)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "SystemConfigAudioProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["bgm_on"] = bool(val)
            elif fn == 2 and wt == 5:
                kw["bgm_volume"] = struct.unpack("<f", val)[0]
            elif fn == 3 and wt == 0:
                kw["game_sound_on"] = bool(val)
            elif fn == 4 and wt == 5:
                kw["game_sound_volume"] = struct.unpack("<f", val)[0]
        if len(kw) < 4:
            raise MyHeroProtoError("SystemConfigAudio missing required fields")
        return cls(**kw)


@dataclass(frozen=True)
class SystemConfigVideoProto:
    full_screen: bool
    shadow_type: int
    anti_aliasing: int
    particle_effects: int

    def encode(self) -> bytes:
        out = bytearray()
        _w_bool(out, 1, self.full_screen)
        _w_u32(out, 2, self.shadow_type)
        _w_u32(out, 3, self.anti_aliasing)
        _w_u32(out, 4, self.particle_effects)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "SystemConfigVideoProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["full_screen"] = bool(val)
            elif fn == 2 and wt == 0:
                kw["shadow_type"] = val
            elif fn == 3 and wt == 0:
                kw["anti_aliasing"] = val
            elif fn == 4 and wt == 0:
                kw["particle_effects"] = val
        if len(kw) < 4:
            raise MyHeroProtoError("SystemConfigVideo missing required fields")
        return cls(**kw)


@dataclass(frozen=True)
class SystemConfigFunctionProto:
    name_always_show: bool
    shield_building_tips: bool
    decline_battle: bool
    decline_stranger_mail: bool
    decline_faction_invite: bool
    shield_stranger_pri_chat: bool

    def encode(self) -> bytes:
        out = bytearray()
        _w_bool(out, 1, self.name_always_show)
        _w_bool(out, 2, self.shield_building_tips)
        _w_bool(out, 3, self.decline_battle)
        _w_bool(out, 4, self.decline_stranger_mail)
        _w_bool(out, 5, self.decline_faction_invite)
        _w_bool(out, 6, self.shield_stranger_pri_chat)
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "SystemConfigFunctionProto":
        kw: dict = {}
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 0:
                kw["name_always_show"] = bool(val)
            elif fn == 2 and wt == 0:
                kw["shield_building_tips"] = bool(val)
            elif fn == 3 and wt == 0:
                kw["decline_battle"] = bool(val)
            elif fn == 4 and wt == 0:
                kw["decline_stranger_mail"] = bool(val)
            elif fn == 5 and wt == 0:
                kw["decline_faction_invite"] = bool(val)
            elif fn == 6 and wt == 0:
                kw["shield_stranger_pri_chat"] = bool(val)
        if len(kw) < 6:
            raise MyHeroProtoError("SystemConfigFunction missing required fields")
        return cls(**kw)


@dataclass(frozen=True)
class SystemConfigProto:
    audio: SystemConfigAudioProto
    video: SystemConfigVideoProto
    func: SystemConfigFunctionProto

    def encode(self) -> bytes:
        out = bytearray()
        _w_bytes(out, 1, self.audio.encode())
        _w_bytes(out, 2, self.video.encode())
        _w_bytes(out, 3, self.func.encode())
        return bytes(out)

    @classmethod
    def decode(cls, buf: bytes) -> "SystemConfigProto":
        audio = video = func = None
        for fn, wt, val in _iter_fields(buf):
            if fn == 1 and wt == 2:
                audio = SystemConfigAudioProto.decode(val)
            elif fn == 2 and wt == 2:
                video = SystemConfigVideoProto.decode(val)
            elif fn == 3 and wt == 2:
                func = SystemConfigFunctionProto.decode(val)
        if audio is None or video is None or func is None:
            raise MyHeroProtoError("SystemConfig missing required submessages (1, 2, 3)")
        return cls(audio=audio, video=video, func=func)


__all__ = [
    "USER_DATA_VERSION_NUM",
    "QUEST_DATA_VERSION_NUM",
    "MyHeroProtoError",
    "RoomBaseUserDataProto",
    "LotteryGridDataProto",
    "LotteryAllGridDataProto",
    "UserAllItemDataProto",
    "BoxDataProto",
    "PassiveSkillSeriaDataProto",
    "PassiveSkillPlanProto",
    "PassiveSkillBinaryProto",
    "EquipPackageDataProto",
    "WatchedUserDataProto",
    "DailyItemDataProto",
    "UserDailyDataProto",
    "ClientSysInfoProto",
    "ItemAttributeProto",
    "MailTitleProto",
    "MailTitleListProto",
    "MailDetailProto",
    "MailAllItemDataProto",
    "SuggestionProto",
    "ElementDataProto",
    "RewardItemProto",
    "RewardDataProto",
    "LevelRewardDataProto",
    "ElementBaseDataProto",
    "QuestPriceDataProto",
    "QuestBaseDataProto",
    "QuestDataProto",
    "AllQuestDataProto",
    "SystemConfigAudioProto",
    "SystemConfigVideoProto",
    "SystemConfigFunctionProto",
    "SystemConfigProto",
]
