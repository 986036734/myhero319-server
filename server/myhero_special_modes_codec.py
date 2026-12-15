"""Pure-stdlib wire codecs for MyHero (2013) special game modes, recovered directly
from legacy ``EngineCore.dll`` (SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``):

1. **Princess Rescue & Team Resources** (Family ``0x0e`` @ ``0x100b8110``):
   - ``S2C 0e/09``: Princess state update (``camp, state, pos_norm`` -> ``ege_Main_PrincessState``)
   - ``S2C 0e/56``: Full Princess state + protection timers init (``ege_Main_InitPrincessState`` + ``ege_Main_PrincessProtectTime``)
   - ``S2C 0e/0b``: Team resource snapshot (``wood, stone``)
   - ``S2C 0e/0c``: Team wood update (``ege_Main_Wood``)
   - ``S2C 0e/0d``: Team stone update (``ege_Main_Stone``)

2. **Zombie Mode & Battle Timers / Bonuses** (Family ``0x04`` @ ``0x100b6110``):
   - ``S2C 04/35``: Battle/Zombie time & mode init (``end_time, ready_time, mode_flag, sub_param``; ``mode_flag == 1`` activates Zombie HUD)
   - ``S2C 04/36``: Standard battle timer sync (``speed_scale, end_time, ready_time``)
   - ``S2C 04/57``: Zombie round start/resync (``ready_time, end_time, zombie_flag``)
   - ``S2C 04/6f``: Zombie pre-infection ready countdown (``ege_Main_ZombieReady``)
   - ``S2C 04/70``: Run-off penalty cooldown timer (``ege_UI_OnRunOffCooldownShow``)
   - ``S2C 04/71``: Battle addition reward percentages (``ege_UI_NotifyAdditionValue``)

3. **Cake / Rest Room Mini-Game** (Family ``0x04`` @ ``0x10082140`` & ``0x0e/66``):
   - ``C2S 0e/66``: Request change/find cake room (``room_id = 0`` for random)
   - ``C2S 04/72``: Request start building cake (``cake_npc_id``)
   - ``S2C 04/73``: Player started building cake (``player_id``)
   - ``C2S 04/74``: Request stop building cake
   - ``S2C 04/75``: Player stopped building cake (``player_id``)
   - ``S2C 04/76``: Cake build progress update (``cake_npc_id, current_progress``)
   - ``S2C 04/77``: Full cake state sync (``cake_npc_id, cake_level, current_progress, max_progress, exp_rate``)
   - ``S2C 04/78``: Cake room player stats init (``exp_got, cream_used, cream_remaining``)
   - ``S2C 04/79``: Cake room player exp_got update
   - ``S2C 04/7a``: Cake room max player count update

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
import math
from dataclasses import dataclass
from enum import IntEnum
from typing import Final

CMD_SCENE_BATTLE: Final[int] = 0x04
CMD_ROOM_PRINCESS: Final[int] = 0x0E

# Verified at 0x10078808 (`push 0xe6; call 0x10092ae0`) when player tries StartBuildCake with 0 cream.
CAKE_INSUFFICIENT_CREAM_SYSMSG_ID: Final[int] = 0xE6  # 230 in SystemMessageStringInfo.tbl32


class SpecialModeCodecError(ValueError):
    """Raised on malformed frame bytes or out-of-range field values."""


def _f32(value: float, name: str) -> float:
    if (type(value) not in (int,float) or not math.isfinite(value)
            or abs(value)>3.4028234663852886e38):
        raise SpecialModeCodecError(f'{name} must be a finite float32')
    return float(value)


def _resource_codec():
    try:
        from server.myhero_build_codec import TeamBattleResourceInitCommand
    except ModuleNotFoundError:
        from myhero_build_codec import TeamBattleResourceInitCommand
    return TeamBattleResourceInitCommand


class CampType(IntEnum):
    """Verified at 0x100fd000 (`eCampType_Blue = 1`) and 0x100fd048 (`eCampType_Red = 2`)."""

    BLUE = 1
    RED = 2


class PrincessState(IntEnum):
    """Verified at 0x100fd090..0x100fd1b0 in EngineCore.dll Lua constant registrations."""

    IN_ENEMY_PRISON = 1  # ePrincessState_InEnemyPrison
    ENEMY_CARRYING = 2   # ePrincessState_EnemyCarrying
    SELF_CARRYING = 3    # ePrincessState_SelfCarrying
    IN_THRONE = 4        # ePrincessState_InThrone
    LOST = 5             # ePrincessState_Lost


def _expect_header(buf: bytes, cmd: int, param: int, exact_len: int) -> None:
    if not isinstance(buf, (bytes, bytearray)):
        raise SpecialModeCodecError("frame must be bytes")
    if len(buf) != exact_len:
        raise SpecialModeCodecError(f"0x{cmd:02x}/0x{param:02x} requires {exact_len} bytes, got {len(buf)}")
    if buf[0] != cmd or buf[1] != param:
        raise SpecialModeCodecError(
            f"expected header (0x{cmd:02x}, 0x{param:02x}), got (0x{buf[0]:02x}, 0x{buf[1]:02x})"
        )


def _u8(v: int, name: str) -> int:
    if type(v) is not int or not (0 <= v <= 0xFF):
        raise SpecialModeCodecError(f"{name} must be u8, got {v!r}")
    return v


def _u16(v: int, name: str) -> int:
    if type(v) is not int or not (0 <= v <= 0xFFFF):
        raise SpecialModeCodecError(f"{name} must be u16, got {v!r}")
    return v


def _u32(v: int, name: str) -> int:
    if type(v) is not int or not (0 <= v <= 0xFFFFFFFF):
        raise SpecialModeCodecError(f"{name} must be u32, got {v!r}")
    return v


# ---------------------------------------------------------------------------
# 1. Princess Rescue & Team Resources (Family 0x0e @ 0x100b8110)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PrincessStateS2C:
    """``S2C 0e/09`` (8 bytes) @ ``0x100b81b6`` -> ``ege_Main_PrincessState (0x503)``."""

    camp: int
    state: int
    pos_norm: float

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBBf",
            CMD_ROOM_PRINCESS,
            0x09,
            _u8(int(self.camp), "camp"),
            _u8(int(self.state), "state"),
            _f32(self.pos_norm,'pos_norm'),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "PrincessStateS2C":
        _expect_header(buf, CMD_ROOM_PRINCESS, 0x09, 8)
        _, _, camp, state, pos_norm = struct.unpack("<BBBBf", buf)
        return cls(camp=camp, state=state, pos_norm=pos_norm)


@dataclass(frozen=True)
class PrincessInitStateS2C:
    """``S2C 0e/56`` (24 bytes) @ ``0x100b820e`` -> ``ege_Main_InitPrincessState (0x502)``
    + ``ege_Main_PrincessProtectTime (0x50c)``.
    """

    red_state: int
    red_pos_norm: float
    blue_state: int
    blue_pos_norm: float
    red_protect_time: int
    blue_protect_time: int
    max_protect_time: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBfBfIII",
            CMD_ROOM_PRINCESS,
            0x56,
            _u8(int(self.red_state), "red_state"),
            _f32(self.red_pos_norm,'red_pos_norm'),
            _u8(int(self.blue_state), "blue_state"),
            _f32(self.blue_pos_norm,'blue_pos_norm'),
            _u32(self.red_protect_time, "red_protect_time"),
            _u32(self.blue_protect_time, "blue_protect_time"),
            _u32(self.max_protect_time, "max_protect_time"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "PrincessInitStateS2C":
        _expect_header(buf, CMD_ROOM_PRINCESS, 0x56, 24)
        _, _, rs, rp, bs, bp, rpt, bpt, mpt = struct.unpack("<BBBfBfIII", buf)
        return cls(
            red_state=rs,
            red_pos_norm=rp,
            blue_state=bs,
            blue_pos_norm=bp,
            red_protect_time=rpt,
            blue_protect_time=bpt,
            max_protect_time=mpt,
        )


@dataclass(frozen=True)
class TeamResourceSnapshotS2C:
    """``S2C 0e/0b`` (19 bytes): wood/stone and SODM+0xe8 arguments.

    0x101e8f5c/0x101e8f63 also read u32 at wire+15/+11. The final
    two arguments remain neutral unless their gameplay meaning is confirmed.
    Encoding is shared with the existing construction codec.
    """

    flag_or_camp: int
    wood: int
    stone: int
    sodm_arg_b: int = 0
    sodm_arg_f: int = 0

    def encode(self) -> bytes:
        try:
            return _resource_codec()(self.flag_or_camp,self.wood,self.stone,self.sodm_arg_b,self.sodm_arg_f).encode()
        except ValueError as error:raise SpecialModeCodecError(str(error)) from error

    @classmethod
    def decode(cls, buf: bytes) -> "TeamResourceSnapshotS2C":
        try:
            data=_resource_codec().decode(buf)
        except ValueError as error:raise SpecialModeCodecError(str(error)) from error
        return cls(data.flag_or_camp,data.wood,data.stone,data.sodm_arg_b,data.sodm_arg_f)


@dataclass(frozen=True)
class TeamWoodUpdateS2C:
    """``S2C 0e/0c`` (6 bytes) @ ``0x100b8292`` -> ``ege_Main_Wood (0x500)``."""

    wood: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_ROOM_PRINCESS, 0x0C, _u32(self.wood, "wood"))

    @classmethod
    def decode(cls, buf: bytes) -> "TeamWoodUpdateS2C":
        _expect_header(buf, CMD_ROOM_PRINCESS, 0x0C, 6)
        _, _, wood = struct.unpack("<BBI", buf)
        return cls(wood=wood)


@dataclass(frozen=True)
class TeamStoneUpdateS2C:
    """``S2C 0e/0d`` (6 bytes) @ ``0x100b82a5`` -> ``ege_Main_Stone (0x4fd)``."""

    stone: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_ROOM_PRINCESS, 0x0D, _u32(self.stone, "stone"))

    @classmethod
    def decode(cls, buf: bytes) -> "TeamStoneUpdateS2C":
        _expect_header(buf, CMD_ROOM_PRINCESS, 0x0D, 6)
        _, _, stone = struct.unpack("<BBI", buf)
        return cls(stone=stone)


# ---------------------------------------------------------------------------
# 2. Zombie Mode & Battle Timers / Bonuses (Family 0x04 @ 0x100b6110)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BattleModeTimerInitS2C:
    """``S2C 04/35`` (12 bytes) @ ``0x100b6424``.
    When ``mode_flag == 1``, activates Zombie Mode HUD (``0x50f/0x510/0x513``).
    """

    end_time_sec: int
    ready_end_time_sec: int
    mode_flag: int
    sub_param: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIBB",
            CMD_SCENE_BATTLE,
            0x35,
            _u32(self.end_time_sec, "end_time_sec"),
            _u32(self.ready_end_time_sec, "ready_end_time_sec"),
            _u8(self.mode_flag, "mode_flag"),
            _u8(self.sub_param, "sub_param"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "BattleModeTimerInitS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x35, 12)
        _, _, et, rt, mf, sp = struct.unpack("<BBIIBB", buf)
        return cls(end_time_sec=et, ready_end_time_sec=rt, mode_flag=mf, sub_param=sp)


@dataclass(frozen=True)
class StandardBattleTimerSyncS2C:
    """``S2C 04/36`` (14 bytes) @ ``0x100b6588`` -> ``ege_Main_GameTimeBegin (0x50d)``
    + ``ege_Main_GameReadyTimeBegin (0x50e)``.
    """

    speed_or_scale: float
    end_time_sec: int
    ready_end_time_sec: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfII",
            CMD_SCENE_BATTLE,
            0x36,
            _f32(self.speed_or_scale,'speed_or_scale'),
            _u32(self.end_time_sec, "end_time_sec"),
            _u32(self.ready_end_time_sec, "ready_end_time_sec"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "StandardBattleTimerSyncS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x36, 14)
        _, _, sc, et, rt = struct.unpack("<BBfII", buf)
        return cls(speed_or_scale=sc, end_time_sec=et, ready_end_time_sec=rt)


@dataclass(frozen=True)
class ZombieRoundSyncS2C:
    """``S2C 04/57`` (11 bytes) @ ``0x100b663d`` -> ``ege_Main_ZombieGameTimeBegin (0x50f)``
    + ``ege_Main_InitZombieData (0x513)``.
    Note reversed timestamp order vs ``04/35``: ``+2`` is ``ready_end_time_sec``, ``+6`` is ``end_time_sec``.
    """

    ready_end_time_sec: int
    end_time_sec: int
    zombie_flag: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIB",
            CMD_SCENE_BATTLE,
            0x57,
            _u32(self.ready_end_time_sec, "ready_end_time_sec"),
            _u32(self.end_time_sec, "end_time_sec"),
            _u8(self.zombie_flag, "zombie_flag"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "ZombieRoundSyncS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x57, 11)
        _, _, rt, et, zf = struct.unpack("<BBIIB", buf)
        return cls(ready_end_time_sec=rt, end_time_sec=et, zombie_flag=zf)


@dataclass(frozen=True)
class ZombieReadyCountdownS2C:
    """``S2C 04/6f`` (6 bytes) @ ``0x100b6731`` -> ``ege_Main_ZombieReady (0x511)``."""

    ready_end_time_sec: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x6F, _u32(self.ready_end_time_sec, "ready_end_time_sec"))

    @classmethod
    def decode(cls, buf: bytes) -> "ZombieReadyCountdownS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x6F, 6)
        _, _, rt = struct.unpack("<BBI", buf)
        return cls(ready_end_time_sec=rt)


@dataclass(frozen=True)
class RunOffCooldownS2C:
    """``S2C 04/70`` (6 bytes) @ ``0x100b709c`` -> ``ege_UI_OnRunOffCooldownShow (0x11e9)``."""

    penalty_end_time_sec: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x70, _u32(self.penalty_end_time_sec, "penalty_end_time_sec"))

    @classmethod
    def decode(cls, buf: bytes) -> "RunOffCooldownS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x70, 6)
        _, _, et = struct.unpack("<BBI", buf)
        return cls(penalty_end_time_sec=et)


@dataclass(frozen=True)
class BattleAdditionValueS2C:
    """``S2C 04/71`` (8 bytes) @ ``0x100b70e5`` -> ``ege_UI_NotifyAdditionValue (0x11ea)``."""

    exp_add_pct: int
    money_add_pct: int
    extra_add_pct: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBHHH",
            CMD_SCENE_BATTLE,
            0x71,
            _u16(self.exp_add_pct, "exp_add_pct"),
            _u16(self.money_add_pct, "money_add_pct"),
            _u16(self.extra_add_pct, "extra_add_pct"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "BattleAdditionValueS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x71, 8)
        _, _, a, b, c = struct.unpack("<BBHHH", buf)
        return cls(exp_add_pct=a, money_add_pct=b, extra_add_pct=c)


# ---------------------------------------------------------------------------
# 3. Cake / Rest Room Mini-Game (Family 0x04 @ 0x10082140 + C2S 0e/66)
# ---------------------------------------------------------------------------
def calc_cake_build_permille(current_progress: int, max_progress: int) -> int:
    """Exact client integer progress formula verified at ``0x100789b1``:
    ``if max_progress > 0 and current_progress <= max_progress: ((current_progress * 10000) & 0xffffffff) // max_progress else 0``.
    Native IMUL keeps the low 32 bits; EDX is then zeroed before unsigned DIV.
    """
    _u32(current_progress, "current_progress")
    _u32(max_progress, "max_progress")
    if max_progress == 0 or current_progress > max_progress:
        return 0
    return ((current_progress * 10000) & 0xffffffff) // max_progress


@dataclass(frozen=True)
class ChangeCakeRoomC2S:
    """``C2S 0e/66`` (6 bytes) @ ``0x100b8740`` (``room_id = 0`` for random switch)."""

    room_id: int = 0

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_ROOM_PRINCESS, 0x66, _u32(self.room_id, "room_id"))

    @classmethod
    def decode(cls, buf: bytes) -> "ChangeCakeRoomC2S":
        _expect_header(buf, CMD_ROOM_PRINCESS, 0x66, 6)
        _, _, rid = struct.unpack("<BBI", buf)
        return cls(room_id=rid)


@dataclass(frozen=True)
class StartBuildCakeC2S:
    """``C2S 04/72`` (6 bytes) @ ``0x100787c0``."""

    cake_npc_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x72, _u32(self.cake_npc_id, "cake_npc_id"))

    @classmethod
    def decode(cls, buf: bytes) -> "StartBuildCakeC2S":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x72, 6)
        _, _, cid = struct.unpack("<BBI", buf)
        return cls(cake_npc_id=cid)


@dataclass(frozen=True)
class StartBuildCakeS2C:
    """``S2C 04/73`` (6 bytes) @ ``0x100821e6`` -> ``ege_CakeRoom_CakeBuild_SwitchWindow(1)``."""

    player_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x73, _u32(self.player_id, "player_id"))

    @classmethod
    def decode(cls, buf: bytes) -> "StartBuildCakeS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x73, 6)
        _, _, pid = struct.unpack("<BBI", buf)
        return cls(player_id=pid)


@dataclass(frozen=True)
class StopBuildCakeC2S:
    """``C2S 04/74`` (2 bytes) @ ``0x100b88f0``."""

    def encode(self) -> bytes:
        return struct.pack("<BB", CMD_SCENE_BATTLE, 0x74)

    @classmethod
    def decode(cls, buf: bytes) -> "StopBuildCakeC2S":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x74, 2)
        return cls()


@dataclass(frozen=True)
class StopBuildCakeS2C:
    """``S2C 04/75`` (6 bytes) @ ``0x100821fd`` -> ``ege_CakeRoom_CakeBuild_SwitchWindow(0)``."""

    player_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x75, _u32(self.player_id, "player_id"))

    @classmethod
    def decode(cls, buf: bytes) -> "StopBuildCakeS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x75, 6)
        _, _, pid = struct.unpack("<BBI", buf)
        return cls(player_id=pid)


@dataclass(frozen=True)
class CakeBuildProgressS2C:
    """``S2C 04/76`` (10 bytes) @ ``0x10082292`` -> ``ege_CakeRoom_CakeBuild_SetBuildPercentage (0x2d1f)``."""

    cake_npc_id: int
    current_progress: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBII",
            CMD_SCENE_BATTLE,
            0x76,
            _u32(self.cake_npc_id, "cake_npc_id"),
            _u32(self.current_progress, "current_progress"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "CakeBuildProgressS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x76, 10)
        _, _, cid, cur = struct.unpack("<BBII", buf)
        return cls(cake_npc_id=cid, current_progress=cur)


@dataclass(frozen=True)
class CakeFullStateS2C:
    """``S2C 04/77`` (19 bytes) @ ``0x10082214`` -> ``SetCakeLevel (0x2d19)``
    + ``SetBuildPercentage (0x2d1f)`` + ``SetExpRate (0x2d11)``.
    """

    cake_npc_id: int
    cake_level: int
    current_progress: int
    max_progress: int
    exp_rate: float

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIBIIf",
            CMD_SCENE_BATTLE,
            0x77,
            _u32(self.cake_npc_id, "cake_npc_id"),
            _u8(self.cake_level, "cake_level"),
            _u32(self.current_progress, "current_progress"),
            _u32(self.max_progress, "max_progress"),
            _f32(self.exp_rate,'exp_rate'),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "CakeFullStateS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x77, 19)
        _, _, cid, lvl, cur, mx, rate = struct.unpack("<BBIBIIf", buf)
        return cls(cake_npc_id=cid, cake_level=lvl, current_progress=cur, max_progress=mx, exp_rate=rate)


@dataclass(frozen=True)
class CakeRoomPlayerStatsInitS2C:
    """``S2C 04/78`` (14 bytes) @ ``0x10082196`` -> ``UpdateToolTip (0x2d20)`` + ``SetCreamNum (0x2d12)``."""

    exp_got: int
    cream_used: int
    cream_remaining: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIII",
            CMD_SCENE_BATTLE,
            0x78,
            _u32(self.exp_got, "exp_got"),
            _u32(self.cream_used, "cream_used"),
            _u32(self.cream_remaining, "cream_remaining"),
        )

    @classmethod
    def decode(cls, buf: bytes) -> "CakeRoomPlayerStatsInitS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x78, 14)
        _, _, exp_got, cream_used, cream_rem = struct.unpack("<BBIII", buf)
        return cls(exp_got=exp_got, cream_used=cream_used, cream_remaining=cream_rem)


@dataclass(frozen=True)
class CakeRoomExpGotUpdateS2C:
    """``S2C 04/79`` (6 bytes) @ ``0x100821c2`` -> ``UpdateToolTip (0x2d20)``."""

    exp_got: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x79, _u32(self.exp_got, "exp_got"))

    @classmethod
    def decode(cls, buf: bytes) -> "CakeRoomExpGotUpdateS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x79, 6)
        _, _, exp_got = struct.unpack("<BBI", buf)
        return cls(exp_got=exp_got)


@dataclass(frozen=True)
class CakeRoomMaxPlayerUpdateS2C:
    """``S2C 04/7a`` (6 bytes) @ ``0x100821d4`` -> ``SetPlayerNum (0x2d15)``."""

    max_player_num: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", CMD_SCENE_BATTLE, 0x7A, _u32(self.max_player_num, "max_player_num"))

    @classmethod
    def decode(cls, buf: bytes) -> "CakeRoomMaxPlayerUpdateS2C":
        _expect_header(buf, CMD_SCENE_BATTLE, 0x7A, 6)
        _, _, mx = struct.unpack("<BBI", buf)
        return cls(max_player_num=mx)


__all__ = [
    "CMD_SCENE_BATTLE",
    "CMD_ROOM_PRINCESS",
    "CAKE_INSUFFICIENT_CREAM_SYSMSG_ID",
    "SpecialModeCodecError",
    "CampType",
    "PrincessState",
    "PrincessStateS2C",
    "PrincessInitStateS2C",
    "TeamResourceSnapshotS2C",
    "TeamWoodUpdateS2C",
    "TeamStoneUpdateS2C",
    "BattleModeTimerInitS2C",
    "StandardBattleTimerSyncS2C",
    "ZombieRoundSyncS2C",
    "ZombieReadyCountdownS2C",
    "RunOffCooldownS2C",
    "BattleAdditionValueS2C",
    "calc_cake_build_permille",
    "ChangeCakeRoomC2S",
    "StartBuildCakeC2S",
    "StartBuildCakeS2C",
    "StopBuildCakeC2S",
    "StopBuildCakeS2C",
    "CakeBuildProgressS2C",
    "CakeFullStateS2C",
    "CakeRoomPlayerStatsInitS2C",
    "CakeRoomExpGotUpdateS2C",
    "CakeRoomMaxPlayerUpdateS2C",
]
