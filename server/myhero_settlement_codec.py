"""Pure-stdlib wire codec for MyHero (2013) battle timer, scoring, victory & settlement protocol.

All wire offsets, field widths, switch targets, and Lua event mappings below
are statically verified against legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
ImageBase ``0x10000000``) and v3 ``Resource.data`` / ``Data.index.txt`` by
``tools/recover_myhero_settlement_protocol.py``.

No socket, file, database, or gateway I/O is performed here.

Proven S2C packet set
---------------------
Battle clock & scoring (``GamePro_Main`` family ``0x04`` @ ``0x100b6110``):
  - ``04/36`` (14B, ``0x100b6588``): ``f32 score_rate, u32 end_time_ms, u32 ready_end_ms``
    -> ``ege_Main_GameTimeBegin``, ``ege_Main_GameReadyTimeBegin``, ``ege_Main_MainRole_ScorRate``.
  - ``04/68`` (10B, ``0x100b67a0``): ``u32 end_time_ms, u32 ready_end_ms``
    -> ``ege_Main_GameTimeBegin``, ``ege_Main_GameReadyTimeBegin``.
  - ``04/53`` ( 7B, ``0x100b684f``): ``f32 score_rate, u8 flag``
    -> ``ege_Main_MainRole_ScorRate``.
  - ``04/5b`` ( 6B, ``0x100b6a1b``): ``u16 blue_score, u16 red_score``
    -> ``ege_UI_TeamPKConfig``, ``ege_UI_TeamPKResult`` (Mode 8 TeamPK, e.g. Map 501).
  - ``04/67`` (18B, ``0x100b6f43``): ``u32 char_id, u32 exp, u32 gold, u32 score``
    -> GrabGold exp/gold/score refresh.

Match state, settlement & reward boxes (``GamePro_Main`` family ``0x0E`` @ ``0x100b8110``):
  - ``0e/09`` ( 8B, ``0x100b81b6``): ``u8 camp, u8 princess_state, f32 pos``
    -> ``ege_Main_PrincessState``.
  - ``0e/56`` (24B, ``0x100b820e``): both camps' princess state/pos + 3 u32 counters.
  - ``0e/0a`` (10B, ``0x100b8263``): ``u32 char_id, u32 total_score``
    -> ``SODM+0xc4`` (``0x101e86f0``, accumulates blue/red camp score) + leaderboard update.
  - ``0e/30`` ( 3B, ``0x100b8161`` -> ``0x1007be20``): ``u8 win_camp`` (0=draw, 1=blue, 2=red)
    -> ``ege_UI_OnBattleFinal``, ``ege_UI_BattleResultInfo``, ``ege_UI_OnStopGameLocalTime``,
       ``ege_UI_SetASRoomInfo``, ``SODM+0x164``.
  - ``0e/3e`` ( 6B, ``0x100b83a6``): ``u32 show_flag``
    -> ``ege_UI_SwitchASWindow``, ``ege_UI_UpdateNamePlateInASWindow``.
  - ``0e/3c`` ( 6B, ``0x100b83d7``): ``u32 countdown_end_sec``
    -> ``ege_UI_GrabTreasureChestStart``.
  - ``0e/3d`` ( 8B, ``0x100b8429``): ``u32 countdown_end_sec, u8 box_num_limit, u8 box_type``
    -> ``ege_UI_UpdateGetBoxType``, ``ege_UI_StartCompeteBox``, ``ege_UI_UpdateBoxNumLimit``.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import struct

FAMILY_SCENE = 0x04
FAMILY_HALL_ROOM = 0x0E

# Family 0x04 commands
CMD_S2C_GAME_TIME_AND_RATE = 0x36       # 14B
CMD_S2C_SCORE_RATE = 0x53               #  7B
CMD_S2C_TEAMPK_RESULT = 0x5B            #  6B
CMD_S2C_GRAB_GOLD_REFRESH = 0x67        # 18B
CMD_S2C_GAME_TIME = 0x68                # 10B

# Family 0x0E commands
CMD_S2C_PRINCESS_STATE = 0x09           #  8B
CMD_S2C_PLAYER_BATTLE_SCORE = 0x0A      # 10B
CMD_S2C_BATTLE_SETTLEMENT = 0x30        #  3B
CMD_S2C_GRAB_CHEST_START = 0x3C         #  6B
CMD_S2C_FIGHT_REWARD_BOX = 0x3D         #  8B
CMD_S2C_SWITCH_SETTLEMENT_UI = 0x3E     #  6B
CMD_S2C_PRINCESS_INIT = 0x56            # 24B

WIN_CAMP_DRAW = 0
WIN_CAMP_BLUE = 1
WIN_CAMP_RED = 2

# GameMode.tbl32 IDs
MODE_PRINCESS = 1
MODE_FREE_PK = 2
MODE_ZOMBIE = 6
MODE_GRAB_GOLD = 7
MODE_TEAM_PK = 8


class SettlementCodecError(ValueError):
    """Raised when a battle timer/score/settlement packet is malformed."""


def _u8(name: str, v: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not (0 <= v <= 0xFF):
        raise SettlementCodecError(f"{name} must be u8, got {v!r}")
    return v


def _u16(name: str, v: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not (0 <= v <= 0xFFFF):
        raise SettlementCodecError(f"{name} must be u16, got {v!r}")
    return v


def _u32(name: str, v: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not (0 <= v <= 0xFFFFFFFF):
        raise SettlementCodecError(f"{name} must be u32, got {v!r}")
    return v


def _f32(name: str, v: float) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
        raise SettlementCodecError(f"{name} must be finite float, got {v!r}")
    if abs(v) > 3.4028234663852886e38:
        raise SettlementCodecError(f"{name} exceeds float32 range")
    return float(v)


def _check_hdr(payload: bytes, fam: int, cmd: int, size: int) -> None:
    if len(payload) != size:
        raise SettlementCodecError(f"{fam:02x}/{cmd:02x} expects {size}B, got {len(payload)}B")
    if payload[0] != fam or payload[1] != cmd:
        raise SettlementCodecError(f"expected {fam:02x}/{cmd:02x}, got {payload[0]:02x}/{payload[1]:02x}")


@dataclass(frozen=True)
class BattleTimeAndRateCommand:
    """S2C 04/36 (14B): sync score rate, match end time, and ready countdown."""

    score_rate: float
    end_time_ms: int
    ready_end_time_ms: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfII",
            FAMILY_SCENE,
            CMD_S2C_GAME_TIME_AND_RATE,
            _f32("score_rate", self.score_rate),
            _u32("end_time_ms", self.end_time_ms),
            _u32("ready_end_time_ms", self.ready_end_time_ms),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BattleTimeAndRateCommand":
        _check_hdr(payload, FAMILY_SCENE, CMD_S2C_GAME_TIME_AND_RATE, 14)
        rate, end_ms, ready_ms = struct.unpack_from("<fII", payload, 2)
        if not math.isfinite(rate):
            raise SettlementCodecError("non-finite score_rate in 04/36")
        return cls(score_rate=rate, end_time_ms=end_ms, ready_end_time_ms=ready_ms)


@dataclass(frozen=True)
class BattleTimeCommand:
    """S2C 04/68 (10B): sync match end time and ready countdown."""

    end_time_ms: int
    ready_end_time_ms: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBII",
            FAMILY_SCENE,
            CMD_S2C_GAME_TIME,
            _u32("end_time_ms", self.end_time_ms),
            _u32("ready_end_time_ms", self.ready_end_time_ms),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BattleTimeCommand":
        _check_hdr(payload, FAMILY_SCENE, CMD_S2C_GAME_TIME, 10)
        end_ms, ready_ms = struct.unpack_from("<II", payload, 2)
        return cls(end_time_ms=end_ms, ready_end_time_ms=ready_ms)


@dataclass(frozen=True)
class ScoreRateCommand:
    """S2C 04/53 (7B): sync score rate multiplier and flag."""

    score_rate: float
    flag: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfB",
            FAMILY_SCENE,
            CMD_S2C_SCORE_RATE,
            _f32("score_rate", self.score_rate),
            _u8("flag", self.flag),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ScoreRateCommand":
        _check_hdr(payload, FAMILY_SCENE, CMD_S2C_SCORE_RATE, 7)
        rate, flag = struct.unpack_from("<fB", payload, 2)
        if not math.isfinite(rate):
            raise SettlementCodecError("non-finite score_rate in 04/53")
        return cls(score_rate=rate, flag=flag)


@dataclass(frozen=True)
class TeamPkResultCommand:
    """S2C 04/5b (6B): Mode 8 (TeamPK) blue/red camp remaining life or score."""

    blue_score: int
    red_score: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBHH",
            FAMILY_SCENE,
            CMD_S2C_TEAMPK_RESULT,
            _u16("blue_score", self.blue_score),
            _u16("red_score", self.red_score),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "TeamPkResultCommand":
        _check_hdr(payload, FAMILY_SCENE, CMD_S2C_TEAMPK_RESULT, 6)
        blue, red = struct.unpack_from("<HH", payload, 2)
        return cls(blue_score=blue, red_score=red)


@dataclass(frozen=True)
class GrabGoldRefreshCommand:
    """S2C 04/67 (18B): Mode 7 GrabGold player exp/gold/score update."""

    char_id: int
    exp: int
    gold: int
    score: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIII",
            FAMILY_SCENE,
            CMD_S2C_GRAB_GOLD_REFRESH,
            _u32("char_id", self.char_id),
            _u32("exp", self.exp),
            _u32("gold", self.gold),
            _u32("score", self.score),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "GrabGoldRefreshCommand":
        _check_hdr(payload, FAMILY_SCENE, CMD_S2C_GRAB_GOLD_REFRESH, 18)
        cid, exp, gold, score = struct.unpack_from("<IIII", payload, 2)
        return cls(char_id=cid, exp=exp, gold=gold, score=score)


@dataclass(frozen=True)
class PrincessStateCommand:
    """S2C 0e/09 (8B): update one camp's princess state and normalized position."""

    camp: int
    princess_state: int
    pos: float

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBBf",
            FAMILY_HALL_ROOM,
            CMD_S2C_PRINCESS_STATE,
            _u8("camp", self.camp),
            _u8("princess_state", self.princess_state),
            _f32("pos", self.pos),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "PrincessStateCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_PRINCESS_STATE, 8)
        camp, st, pos = struct.unpack_from("<BBf", payload, 2)
        if not math.isfinite(pos):
            raise SettlementCodecError("non-finite pos in 0e/09")
        return cls(camp=camp, princess_state=st, pos=pos)


@dataclass(frozen=True)
class PrincessInitCommand:
    """S2C 0e/56 (24B): initialize red/blue princess state/pos and 3 timer/counter u32s."""

    red_state: int
    red_pos: float
    blue_state: int
    blue_pos: float
    param_c: int = 0
    param_10: int = 0
    param_14: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBfBfIII",
            FAMILY_HALL_ROOM,
            CMD_S2C_PRINCESS_INIT,
            _u8("red_state", self.red_state),
            _f32("red_pos", self.red_pos),
            _u8("blue_state", self.blue_state),
            _f32("blue_pos", self.blue_pos),
            _u32("param_c", self.param_c),
            _u32("param_10", self.param_10),
            _u32("param_14", self.param_14),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "PrincessInitCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_PRINCESS_INIT, 24)
        rs, rp, bs, bp, pc, p10, p14 = struct.unpack_from("<BfBfIII", payload, 2)
        if not (math.isfinite(rp) and math.isfinite(bp)):
            raise SettlementCodecError("non-finite pos in 0e/56")
        return cls(
            red_state=rs,
            red_pos=rp,
            blue_state=bs,
            blue_pos=bp,
            param_c=pc,
            param_10=p10,
            param_14=p14,
        )


@dataclass(frozen=True)
class PlayerBattleScoreCommand:
    """S2C 0e/0a (10B): update character's battle score and accumulate camp score."""

    char_id: int
    total_score: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBII",
            FAMILY_HALL_ROOM,
            CMD_S2C_PLAYER_BATTLE_SCORE,
            _u32("char_id", self.char_id),
            _u32("total_score", self.total_score),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "PlayerBattleScoreCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_PLAYER_BATTLE_SCORE, 10)
        cid, score = struct.unpack_from("<II", payload, 2)
        return cls(char_id=cid, total_score=score)


@dataclass(frozen=True)
class BattleSettlementCommand:
    """S2C 0e/30 (3B): finalize battle match (win_camp: 0=draw, 1=blue, 2=red)."""

    win_camp: int

    def encode(self) -> bytes:
        camp = _u8("win_camp", self.win_camp)
        if camp not in (WIN_CAMP_DRAW, WIN_CAMP_BLUE, WIN_CAMP_RED):
            raise SettlementCodecError(f"win_camp must be 0/1/2, got {camp}")
        return struct.pack("<BBB", FAMILY_HALL_ROOM, CMD_S2C_BATTLE_SETTLEMENT, camp)

    @classmethod
    def decode(cls, payload: bytes) -> "BattleSettlementCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_BATTLE_SETTLEMENT, 3)
        camp = payload[2]
        if camp not in (WIN_CAMP_DRAW, WIN_CAMP_BLUE, WIN_CAMP_RED):
            raise SettlementCodecError(f"win_camp must be 0/1/2, got {camp}")
        return cls(win_camp=camp)


@dataclass(frozen=True)
class SwitchSettlementWindowCommand:
    """S2C 0e/3e (6B): toggle Alssailt settlement scoreboard window."""

    show: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_HALL_ROOM, CMD_S2C_SWITCH_SETTLEMENT_UI, _u32("show", self.show))

    @classmethod
    def decode(cls, payload: bytes) -> "SwitchSettlementWindowCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_SWITCH_SETTLEMENT_UI, 6)
        (show,) = struct.unpack_from("<I", payload, 2)
        return cls(show=show)


@dataclass(frozen=True)
class GrabTreasureChestStartCommand:
    """S2C 0e/3c (6B): start post-match treasure chest grab countdown."""

    countdown_end_sec: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBI",
            FAMILY_HALL_ROOM,
            CMD_S2C_GRAB_CHEST_START,
            _u32("countdown_end_sec", self.countdown_end_sec),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "GrabTreasureChestStartCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_GRAB_CHEST_START, 6)
        (end_sec,) = struct.unpack_from("<I", payload, 2)
        return cls(countdown_end_sec=end_sec)


@dataclass(frozen=True)
class FightRewardBoxCommand:
    """S2C 0e/3d (8B): open FightReward post-match box draw UI."""

    countdown_end_sec: int
    box_num_limit: int
    box_type: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIBB",
            FAMILY_HALL_ROOM,
            CMD_S2C_FIGHT_REWARD_BOX,
            _u32("countdown_end_sec", self.countdown_end_sec),
            _u8("box_num_limit", self.box_num_limit),
            _u8("box_type", self.box_type),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "FightRewardBoxCommand":
        _check_hdr(payload, FAMILY_HALL_ROOM, CMD_S2C_FIGHT_REWARD_BOX, 8)
        end_sec, limit, btype = struct.unpack_from("<IBB", payload, 2)
        return cls(countdown_end_sec=end_sec, box_num_limit=limit, box_type=btype)


@dataclass(frozen=True)
class WarResultAwardEntry:
    """One mode entry parsed from CharacterLevel.tbl32 `warResultAwardParam`."""

    mode_id: int
    param_a: int
    param_b: int


def parse_war_result_award_param(raw: str) -> dict[int, WarResultAwardEntry]:
    """Parse CharacterLevel.tbl32 ``warResultAwardParam`` (e.g. ``1-500-50;2-200-50;8-400-50``)."""
    result: dict[int, WarResultAwardEntry] = {}
    for chunk in raw.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split("-")
        if len(parts) != 3:
            raise SettlementCodecError(f"invalid warResultAwardParam entry: {chunk!r}")
        mode_id, pa, pb = int(parts[0]), int(parts[1]), int(parts[2])
        result[mode_id] = WarResultAwardEntry(mode_id=mode_id, param_a=pa, param_b=pb)
    return result
