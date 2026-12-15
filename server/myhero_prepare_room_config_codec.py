"""Pure-stdlib codec for MyHero (2013) PrepareRoom C2S/S2C config, camp, kick,
roster-delta, and load-progress protocol (Family 0x0e).

Complements—without duplicating or modifying—the existing modules:
- ``server/myhero_room_codec.py``            (C2S 0e/00, S2C 0e/03)
- ``server/myhero_room_list_codec.py``       (C2S 0e/02, S2C 0e/04, 0e/06, 0e/45, 0e/46)
- ``server/myhero_prepare_room_codec.py``    (S2C 0e/2a full snapshot, 70B player entry)
- ``server/myhero_prepare_actions_codec.py`` (S2C 0e/14, 16, 18, 1a, 1f, 21, 22, 23, 24, 2f, 50)

Every wire opcode, length, field offset, and type below is statically anchored in
``EngineCore.dll`` (SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified by
``tools/recover_myhero_prepare_room_protocol.py``.

Zero file, socket, or database I/O. Safe to import from any working directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final, Mapping

FAMILY_ROOM: Final[int] = 0x0E

# ---------------------------------------------------------------------------
# Proven C2S opcodes in GamePro_PrepareRoom (EngineCore.dll 0x100b0255..0x100b3bd0)
# ---------------------------------------------------------------------------
C2S_SET_MAP: Final[int] = 0x11               # 16B: OnSetRoomCareer (0x100b2270) & OnSetMap (0x100b35a0)
C2S_SET_ROOM_SIZE: Final[int] = 0x13         #  3B: OnSetRoomSize (0x100b2190) -> S2C 0e/14
C2S_SET_TEAM_LIFE: Final[int] = 0x15         #  4B: OnSetTeamLife (0x100b3b50) -> S2C 0e/16
C2S_START_BATTLE: Final[int] = 0x17          #  2B: StartBattle(true) (0x100b2100)
C2S_CANCEL_START_BATTLE: Final[int] = 0x19   #  2B: StartBattle(false) (0x100b216f)
C2S_PLAYER_READY: Final[int] = 0x1B          #  2B: ReadyForBattle(true) (0x100b2070) -> S2C 0e/1f
C2S_SET_TIME_LIMIT: Final[int] = 0x1C        #  6B: OnSetTimeLimit (0x100b2200, min*60 sec) -> S2C 0e/23
C2S_PLAYER_CANCEL_READY: Final[int] = 0x20   #  2B: ReadyForBattle(false) (0x100b20df) -> S2C 0e/21
C2S_KICK_PLAYER: Final[int] = 0x26           #  6B: KickPlayer (0x100b3810) & NotifyKickPlayer cb (0x100b06c0)
C2S_CHANGE_CAMP: Final[int] = 0x27           #  3B: OnChangeCamp (0x100b36e0) -> S2C 0e/28
C2S_CLIENT_MAP_LOADING_ACK: Final[int] = 0x37  # 4B: auto-sent inside S2C 0e/31 handler (0x100b107a)
C2S_UPDATE_LOAD_PROGRESS: Final[int] = 0x43  #  3B: UpdateLoadProgress (0x100b3750) -> S2C 0e/44
C2S_SET_MODE_TIME: Final[int] = 0x4F         #  3B: OnSetModeTime (0x100b2730) -> S2C 0e/50

# ---------------------------------------------------------------------------
# Proven S2C opcodes in GamePro_PrepareRoom::HandleFamily0x0e (0x100b0810)
# (all 9 cases not modelled by myhero_prepare_room_codec or myhero_prepare_actions_codec)
# ---------------------------------------------------------------------------
S2C_NOTIFY_SET_MAP: Final[int] = 0x12              # 16B: S2C_NotifySetMapCommand (0x100b0bf8)
S2C_CHANGE_CAMP: Final[int] = 0x28                 #  7B: update UDM/actor/roster camp (0x100b0b49)
S2C_ADD_ROOM_PREPARE_USER: Final[int] = 0x29       # 72B: S2C_AddRoomPrepareUserCommand (0x100b0988)
S2C_REMOVE_ROOM_USER: Final[int] = 0x2E            #  6B: S2C_RemoveRoomUserCommand (0x100b0ab6)
S2C_ENTER_FIGHT_LOADING: Final[int] = 0x31         #  2B: ege_UI_SwitchFightLoadingWindow + C2S 0e/37 (0x100b0d89)
S2C_START_LOAD_PROGRESS: Final[int] = 0x41         #  2B: ege_PrepareRoom_StartLoadProgress + map load (0x100b0c96)
S2C_UPDATE_LOAD_PROGRESS: Final[int] = 0x44        #  7B: ege_PrepareRoom_UpdateLoadProgress (0x100b0d5e)
S2C_NOTIFY_RETURN_PREPARE_SCENE: Final[int] = 0x55 #  2B: S2C_NotifyReturnPrepareSceneCommand (0x100b1143)
S2C_SEND_ROOM_USER_STATE_DATA: Final[int] = 0x67   # 8+N: command::room::S2C_SendRoomUserStateDataCommand (0x100b11c5)

PLAYER_ENTRY_LENGTH: Final[int] = 0x46  # 70 bytes, matching myhero_prepare_room_codec.PLAYER_ENTRY_LENGTH
PROVEN_ACTIVE_CAMPS: Final[tuple[int, int]] = (1, 2)  # 1=eCampType_Blue, 2=eCampType_Red

# UI event IDs proven by push <id> at each handler site
EVENT_SET_MAP: Final[int] = 0x04DD
EVENT_START_LOAD_PROGRESS: Final[int] = 0x04E3
EVENT_UPDATE_LOAD_PROGRESS: Final[int] = 0x04E4
EVENT_SWITCH_FIGHT_LOADING: Final[int] = 0x113A
EVENT_OPEN_TEMPORARY_BACKPACK: Final[int] = 0x11C9


class PrepareRoomConfigCodecError(ValueError):
    """Raised on malformed frame length, opcode, or out-of-range field."""


def _check_int(name: str, val: int, lo: int, hi: int) -> int:
    if type(val) is not int:
        raise PrepareRoomConfigCodecError(f"{name} must be int, got {type(val).__name__}")
    if not (lo <= val <= hi):
        raise PrepareRoomConfigCodecError(f"{name}={val} out of range [{lo}, {hi}]")
    return val


def _check_u8(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFF)


def _check_u16(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFFFF)


def _check_u32(name: str, val: int) -> int:
    return _check_int(name, val, 0, 0xFFFFFFFF)


def _check_header(raw: bytes, cmd: int, expected_len: int) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise PrepareRoomConfigCodecError(f"frame must be bytes, got {type(raw).__name__}")
    data = bytes(raw)
    if len(data) != expected_len:
        raise PrepareRoomConfigCodecError(
            f"0e/{cmd:02x} requires exact {expected_len}B, got {len(data)}B"
        )
    if data[0] != FAMILY_ROOM or data[1] != cmd:
        raise PrepareRoomConfigCodecError(
            f"expected header 0e/{cmd:02x}, got {data[0]:02x}/{data[1]:02x}"
        )
    return data


# ---------------------------------------------------------------------------
# C2S 0e/11 & S2C 0e/12: SetMap / NotifySetMap (identical 16-byte wire layout)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class MapConfigPayload:
    """Shared 16-byte layout of C2S ``0e/11`` and S2C ``0e/12`` (also mirrors
    ``0e/2a`` header bytes ``[2..15]``).

    Offsets (proven at ``0x100b2388..0x100b26e0`` and ``0x100b0bf8..0x100b0c91``):
    - ``[2..3]``   u16 LE ``map_id`` (``GameMap.ID`` -> ``RoomManager+0x38``)
    - ``[4..7]``   u32 LE ``time_limit_or_bouts`` (``timeLimitList[0]`` for modes
      1/2/8 or ``BoutTimesList[0]`` for mode 6 -> ``RoomManager+0x0c``)
    - ``[8..11]``  u32 LE ``max_players`` (``userNumMaxLimitList[0]`` ->
      ``RoomManager+0x10``)
    - ``[12]``     u8     ``mode_type`` (``GameMap.ModeType`` ->
      ``RoomManager+0x08``; ``0e/12`` skips ``ege_PrepareRoom_SetMap`` if ``== 7``)
    - ``[13]``     u8     ``room_size_or_flag`` (-> ``RoomManager+0x14``)
    - ``[14..15]`` u16 LE ``team_life`` (``TeamLifeList[0]`` for mode 8, else 0 ->
      ``RoomManager+0x18``)
    """

    map_id: int
    time_limit_or_bouts: int
    max_players: int
    mode_type: int
    room_size_or_flag: int = 0
    team_life: int = 0

    def _encode_with_cmd(self, cmd: int) -> bytes:
        return struct.pack(
            "<BBHIIBBH",
            FAMILY_ROOM,
            cmd,
            _check_u16("map_id", self.map_id),
            _check_u32("time_limit_or_bouts", self.time_limit_or_bouts),
            _check_u32("max_players", self.max_players),
            _check_u8("mode_type", self.mode_type),
            _check_u8("room_size_or_flag", self.room_size_or_flag),
            _check_u16("team_life", self.team_life),
        )

    @classmethod
    def _decode_with_cmd(cls, raw: bytes, cmd: int) -> "MapConfigPayload":
        data = _check_header(raw, cmd, 16)
        _, _, map_id, time_or_bouts, max_players, mode_type, flag, team_life = struct.unpack(
            "<BBHIIBBH", data
        )
        return cls(
            map_id=map_id,
            time_limit_or_bouts=time_or_bouts,
            max_players=max_players,
            mode_type=mode_type,
            room_size_or_flag=flag,
            team_life=team_life,
        )

    def encode_c2s_0e11(self) -> bytes:
        return self._encode_with_cmd(C2S_SET_MAP)

    def encode_s2c_0e12(self) -> bytes:
        return self._encode_with_cmd(S2C_NOTIFY_SET_MAP)

    @classmethod
    def decode_c2s_0e11(cls, raw: bytes) -> "MapConfigPayload":
        return cls._decode_with_cmd(raw, C2S_SET_MAP)

    @classmethod
    def decode_s2c_0e12(cls, raw: bytes) -> "MapConfigPayload":
        return cls._decode_with_cmd(raw, S2C_NOTIFY_SET_MAP)


def _first_semicolon_int(text: object) -> int:
    if not isinstance(text, str) or not text.strip():
        return 0
    head = text.split(";", 1)[0].strip()
    if not head:
        return 0
    return int(head)


def build_map_config_from_gamemap_row(row: Mapping[str, object]) -> MapConfigPayload:
    """Reproduce the exact client ``OnSetRoomCareer`` (``0x100b2388..0x100b26cf``)
    defaults from one ``GameMap.tbl32`` row dict.

    - ``mode_type in (1, 2, 8)``: ``time_limit_or_bouts = first(timeLimitList)``
    - ``mode_type == 6``:         ``time_limit_or_bouts = first(BoutTimesList)``
    - ``max_players = first(userNumMaxLimitList)``
    - ``team_life = first(TeamLifeList)`` if ``mode_type == 8`` else ``0``
    """
    map_id = _check_u16("ID", int(row["ID"]))
    mode_type = _check_u8("ModeType", int(row["ModeType"]))
    if mode_type in (1, 2, 8):
        time_or_bouts = _first_semicolon_int(row.get("timeLimitList", ""))
    elif mode_type == 6:
        time_or_bouts = _first_semicolon_int(row.get("BoutTimesList", ""))
    else:
        time_or_bouts = 0
    max_players = _first_semicolon_int(row.get("userNumMaxLimitList", ""))
    team_life = _first_semicolon_int(row.get("TeamLifeList", "")) if mode_type == 8 else 0
    return MapConfigPayload(
        map_id=map_id,
        time_limit_or_bouts=time_or_bouts,
        max_players=max_players,
        mode_type=mode_type,
        room_size_or_flag=0,
        team_life=team_life,
    )


# ---------------------------------------------------------------------------
# Remaining C2S PrepareRoom requests
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SetRoomSizeRequest:
    """C2S ``0e/13`` (3B): ``[0e, 13, u8 room_size]`` (``0x100b2190``)."""

    room_size: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", FAMILY_ROOM, C2S_SET_ROOM_SIZE, _check_u8("room_size", self.room_size))

    @classmethod
    def decode(cls, raw: bytes) -> "SetRoomSizeRequest":
        data = _check_header(raw, C2S_SET_ROOM_SIZE, 3)
        return cls(room_size=data[2])


@dataclass(frozen=True)
class SetTeamLifeRequest:
    """C2S ``0e/15`` (4B): ``[0e, 15, u16_le team_life]`` (``0x100b3b50``)."""

    team_life: int

    def encode(self) -> bytes:
        return struct.pack("<BBH", FAMILY_ROOM, C2S_SET_TEAM_LIFE, _check_u16("team_life", self.team_life))

    @classmethod
    def decode(cls, raw: bytes) -> "SetTeamLifeRequest":
        data = _check_header(raw, C2S_SET_TEAM_LIFE, 4)
        return cls(team_life=struct.unpack_from("<H", data, 2)[0])


@dataclass(frozen=True)
class StartBattleRequest:
    """C2S ``0e/17`` (start=True) / ``0e/19`` (start=False), 2B (``0x100b2100``)."""

    start: bool

    def encode(self) -> bytes:
        if type(self.start) is not bool:
            raise PrepareRoomConfigCodecError("start must be bool")
        return bytes((FAMILY_ROOM, C2S_START_BATTLE if self.start else C2S_CANCEL_START_BATTLE))

    @classmethod
    def decode(cls, raw: bytes) -> "StartBattleRequest":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 2 or raw[0] != FAMILY_ROOM:
            raise PrepareRoomConfigCodecError("StartBattleRequest requires 2B 0e/17 or 0e/19")
        if raw[1] == C2S_START_BATTLE:
            return cls(start=True)
        if raw[1] == C2S_CANCEL_START_BATTLE:
            return cls(start=False)
        raise PrepareRoomConfigCodecError(f"unexpected StartBattle command 0x{raw[1]:02x}")


@dataclass(frozen=True)
class ReadyForBattleRequest:
    """C2S ``0e/1b`` (ready=True) / ``0e/20`` (ready=False), 2B (``0x100b2070``)."""

    ready: bool

    def encode(self) -> bytes:
        if type(self.ready) is not bool:
            raise PrepareRoomConfigCodecError("ready must be bool")
        return bytes((FAMILY_ROOM, C2S_PLAYER_READY if self.ready else C2S_PLAYER_CANCEL_READY))

    @classmethod
    def decode(cls, raw: bytes) -> "ReadyForBattleRequest":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 2 or raw[0] != FAMILY_ROOM:
            raise PrepareRoomConfigCodecError("ReadyForBattleRequest requires 2B 0e/1b or 0e/20")
        if raw[1] == C2S_PLAYER_READY:
            return cls(ready=True)
        if raw[1] == C2S_PLAYER_CANCEL_READY:
            return cls(ready=False)
        raise PrepareRoomConfigCodecError(f"unexpected ReadyForBattle command 0x{raw[1]:02x}")


@dataclass(frozen=True)
class SetTimeLimitRequest:
    """C2S ``0e/1c`` (6B): ``[0e, 1c, u32_le time_seconds]`` (``0x100b2200``)."""

    time_seconds: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_ROOM, C2S_SET_TIME_LIMIT, _check_u32("time_seconds", self.time_seconds))

    @classmethod
    def decode(cls, raw: bytes) -> "SetTimeLimitRequest":
        data = _check_header(raw, C2S_SET_TIME_LIMIT, 6)
        return cls(time_seconds=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class KickPlayerRequest:
    """C2S ``0e/26`` (6B): ``[0e, 26, u32_le target_player_id]`` (``0x100b3810`` & ``0x100b06c0``)."""

    target_player_id: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBI", FAMILY_ROOM, C2S_KICK_PLAYER, _check_u32("target_player_id", self.target_player_id)
        )

    @classmethod
    def decode(cls, raw: bytes) -> "KickPlayerRequest":
        data = _check_header(raw, C2S_KICK_PLAYER, 6)
        return cls(target_player_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class ChangeCampRequest:
    """C2S ``0e/27`` (3B): ``[0e, 27, u8 camp]`` (``0x100b36e0``)."""

    camp: int

    def encode(self, *, allow_non_active_camp: bool = False) -> bytes:
        camp = _check_u8("camp", self.camp)
        if not allow_non_active_camp and camp not in PROVEN_ACTIVE_CAMPS:
            raise PrepareRoomConfigCodecError(
                f"camp must be in {PROVEN_ACTIVE_CAMPS} (Blue=1, Red=2), got {camp}"
            )
        return struct.pack("<BBB", FAMILY_ROOM, C2S_CHANGE_CAMP, camp)

    @classmethod
    def decode(cls, raw: bytes) -> "ChangeCampRequest":
        data = _check_header(raw, C2S_CHANGE_CAMP, 3)
        return cls(camp=data[2])


@dataclass(frozen=True)
class ClientMapLoadingAck:
    """C2S ``0e/37`` (4B): ``[0e, 37, u16_le map_id]`` (auto-sent at ``0x100b107a``)."""

    map_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBH", FAMILY_ROOM, C2S_CLIENT_MAP_LOADING_ACK, _check_u16("map_id", self.map_id))

    @classmethod
    def decode(cls, raw: bytes) -> "ClientMapLoadingAck":
        data = _check_header(raw, C2S_CLIENT_MAP_LOADING_ACK, 4)
        return cls(map_id=struct.unpack_from("<H", data, 2)[0])


@dataclass(frozen=True)
class UpdateLoadProgressRequest:
    """C2S ``0e/43`` (3B): ``[0e, 43, u8 progress_percent]`` (``0x100b3750``)."""

    progress_percent: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBB", FAMILY_ROOM, C2S_UPDATE_LOAD_PROGRESS, _check_u8("progress_percent", self.progress_percent)
        )

    @classmethod
    def decode(cls, raw: bytes) -> "UpdateLoadProgressRequest":
        data = _check_header(raw, C2S_UPDATE_LOAD_PROGRESS, 3)
        return cls(progress_percent=data[2])


@dataclass(frozen=True)
class SetModeTimeRequest:
    """C2S ``0e/4f`` (3B): ``[0e, 4f, u8 value]`` (``0x100b2730`` -> S2C ``0e/50``)."""

    value: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", FAMILY_ROOM, C2S_SET_MODE_TIME, _check_u8("value", self.value))

    @classmethod
    def decode(cls, raw: bytes) -> "SetModeTimeRequest":
        data = _check_header(raw, C2S_SET_MODE_TIME, 3)
        return cls(value=data[2])


# ---------------------------------------------------------------------------
# Remaining 8 S2C PrepareRoom responses (0e/12 is MapConfigPayload above)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ChangeCampResponse:
    """S2C ``0e/28`` (7B): ``[0e, 28, u32_le player_id, u8 camp]`` (``0x100b0b49``)."""

    player_id: int
    camp: int

    def encode(self, *, allow_non_active_camp: bool = False) -> bytes:
        pid = _check_u32("player_id", self.player_id)
        camp = _check_u8("camp", self.camp)
        if not allow_non_active_camp and camp not in PROVEN_ACTIVE_CAMPS:
            raise PrepareRoomConfigCodecError(
                f"camp must be in {PROVEN_ACTIVE_CAMPS} (Blue=1, Red=2), got {camp}"
            )
        return struct.pack("<BBIB", FAMILY_ROOM, S2C_CHANGE_CAMP, pid, camp)

    @classmethod
    def decode(cls, raw: bytes) -> "ChangeCampResponse":
        data = _check_header(raw, S2C_CHANGE_CAMP, 7)
        _, _, pid, camp = struct.unpack("<BBIB", data)
        return cls(player_id=pid, camp=camp)


@dataclass(frozen=True)
class AddRoomPrepareUserResponse:
    """S2C ``0e/29`` (72B): ``[0e, 29]`` + exact 70B ``stRoomUser`` entry
    (``S2C_AddRoomPrepareUserCommand`` at ``0x100b0988``).

    Callers build ``player_entry_raw`` using ``PreparePlayer.encode()`` from
    ``server/myhero_prepare_room_codec.py`` (exact 70 bytes).
    """

    player_entry_raw: bytes

    @property
    def player_id(self) -> int:
        return struct.unpack_from("<I", self.player_entry_raw, 0)[0]

    @property
    def camp(self) -> int:
        return self.player_entry_raw[0x45]

    def encode(self) -> bytes:
        if not isinstance(self.player_entry_raw, (bytes, bytearray)):
            raise PrepareRoomConfigCodecError("player_entry_raw must be bytes")
        entry = bytes(self.player_entry_raw)
        if len(entry) != PLAYER_ENTRY_LENGTH:
            raise PrepareRoomConfigCodecError(
                f"player_entry_raw must be exact {PLAYER_ENTRY_LENGTH}B, got {len(entry)}B"
            )
        return bytes((FAMILY_ROOM, S2C_ADD_ROOM_PREPARE_USER)) + entry

    @classmethod
    def decode(cls, raw: bytes) -> "AddRoomPrepareUserResponse":
        data = _check_header(raw, S2C_ADD_ROOM_PREPARE_USER, 2 + PLAYER_ENTRY_LENGTH)
        return cls(player_entry_raw=data[2:])


@dataclass(frozen=True)
class RemoveRoomUserResponse:
    """S2C ``0e/2e`` (6B): ``[0e, 2e, u32_le player_id]`` (``S2C_RemoveRoomUserCommand`` at ``0x100b0ab6``)."""

    player_id: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_ROOM, S2C_REMOVE_ROOM_USER, _check_u32("player_id", self.player_id))

    @classmethod
    def decode(cls, raw: bytes) -> "RemoveRoomUserResponse":
        data = _check_header(raw, S2C_REMOVE_ROOM_USER, 6)
        return cls(player_id=struct.unpack_from("<I", data, 2)[0])


@dataclass(frozen=True)
class EnterFightLoadingResponse:
    """S2C ``0e/31`` (2B): switches to FightLoading UI (``0x113a``) and triggers C2S ``0e/37`` (``0x100b0d89``)."""

    def encode(self) -> bytes:
        try:
            from server.myhero_battle_codec import BattleStartLoadCommand
        except ModuleNotFoundError:
            from myhero_battle_codec import BattleStartLoadCommand
        return BattleStartLoadCommand().encode()

    @classmethod
    def decode(cls, raw: bytes) -> "EnterFightLoadingResponse":
        _check_header(raw, S2C_ENTER_FIGHT_LOADING, 2)
        return cls()


@dataclass(frozen=True)
class StartLoadProgressResponse:
    """S2C ``0e/41`` (2B): begins map preload (``0x491``) and ``ege_PrepareRoom_StartLoadProgress`` (``0x4e3``)."""

    def encode(self) -> bytes:
        try:
            from server.myhero_battle_codec import BattlePreloadNotifyCommand
        except ModuleNotFoundError:
            from myhero_battle_codec import BattlePreloadNotifyCommand
        return BattlePreloadNotifyCommand().encode()

    @classmethod
    def decode(cls, raw: bytes) -> "StartLoadProgressResponse":
        _check_header(raw, S2C_START_LOAD_PROGRESS, 2)
        return cls()


@dataclass(frozen=True)
class UpdateLoadProgressResponse:
    """S2C ``0e/44`` (7B): ``[0e, 44, u32_le player_id, u8 progress_percent]`` (``0x100b0d5e``)."""

    player_id: int
    progress_percent: int

    def encode(self) -> bytes:
        try:
            from server.myhero_battle_codec import BattleLoadProgressCommand
        except ModuleNotFoundError:
            from myhero_battle_codec import BattleLoadProgressCommand
        return BattleLoadProgressCommand(_check_u32('player_id',self.player_id),
            _check_u8('progress_percent',self.progress_percent)).encode()

    @classmethod
    def decode(cls, raw: bytes) -> "UpdateLoadProgressResponse":
        data = _check_header(raw, S2C_UPDATE_LOAD_PROGRESS, 7)
        _, _, pid, pct = struct.unpack("<BBIB", data)
        return cls(player_id=pid, progress_percent=pct)


@dataclass(frozen=True)
class NotifyReturnPrepareSceneResponse:
    """S2C ``0e/55`` (2B): ``S2C_NotifyReturnPrepareSceneCommand`` -> ``ege_OpenTemporaryBackpack`` (``0x11c9``)."""

    def encode(self) -> bytes:
        return bytes((FAMILY_ROOM, S2C_NOTIFY_RETURN_PREPARE_SCENE))

    @classmethod
    def decode(cls, raw: bytes) -> "NotifyReturnPrepareSceneResponse":
        _check_header(raw, S2C_NOTIFY_RETURN_PREPARE_SCENE, 2)
        return cls()


@dataclass(frozen=True)
class SendRoomUserStateDataResponse:
    """S2C ``0e/67`` (``8 + pb_len`` B): ``command::room::S2C_SendRoomUserStateDataCommand`` (``0x100b11c5``).

    Layout proven at ``0x100b124b..0x100b129e``:
    - ``[2..5]`` u32 LE ``player_id``
    - ``[6..7]`` u16 LE ``pb_len``
    - ``[8..8+pb_len]`` serialized protobuf message passed to ``ParseFromArray``.
    """

    player_id: int
    protobuf_payload: bytes

    def encode(self) -> bytes:
        pid = _check_u32("player_id", self.player_id)
        if not isinstance(self.protobuf_payload, (bytes, bytearray)):
            raise PrepareRoomConfigCodecError("protobuf_payload must be bytes")
        pb = bytes(self.protobuf_payload)
        pb_len = _check_u16("pb_len", len(pb))
        return struct.pack("<BBIH", FAMILY_ROOM, S2C_SEND_ROOM_USER_STATE_DATA, pid, pb_len) + pb

    @classmethod
    def decode(cls, raw: bytes) -> "SendRoomUserStateDataResponse":
        if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8:
            raise PrepareRoomConfigCodecError("0e/67 requires at least 8B")
        data = bytes(raw)
        if data[0] != FAMILY_ROOM or data[1] != S2C_SEND_ROOM_USER_STATE_DATA:
            raise PrepareRoomConfigCodecError(f"expected header 0e/67, got {data[0]:02x}/{data[1]:02x}")
        _, _, pid, pb_len = struct.unpack_from("<BBIH", data, 0)
        if len(data) != 8 + pb_len:
            raise PrepareRoomConfigCodecError(
                f"0e/67 declared pb_len={pb_len} (total {8 + pb_len}B), got {len(data)}B"
            )
        return cls(player_id=pid, protobuf_payload=data[8:])


def decode_prepare_room_c2s(raw: bytes) -> object:
    """Dispatch any of the 13 proven PrepareRoom C2S 0x0e frames."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 2:
        raise PrepareRoomConfigCodecError("frame must be at least 2 bytes")
    if raw[0] != FAMILY_ROOM:
        raise PrepareRoomConfigCodecError(f"expected family 0x0e, got 0x{raw[0]:02x}")
    cmd = raw[1]
    if cmd == C2S_SET_MAP:
        return MapConfigPayload.decode_c2s_0e11(raw)
    if cmd == C2S_SET_ROOM_SIZE:
        return SetRoomSizeRequest.decode(raw)
    if cmd == C2S_SET_TEAM_LIFE:
        return SetTeamLifeRequest.decode(raw)
    if cmd in (C2S_START_BATTLE, C2S_CANCEL_START_BATTLE):
        return StartBattleRequest.decode(raw)
    if cmd in (C2S_PLAYER_READY, C2S_PLAYER_CANCEL_READY):
        return ReadyForBattleRequest.decode(raw)
    if cmd == C2S_SET_TIME_LIMIT:
        return SetTimeLimitRequest.decode(raw)
    if cmd == C2S_KICK_PLAYER:
        return KickPlayerRequest.decode(raw)
    if cmd == C2S_CHANGE_CAMP:
        return ChangeCampRequest.decode(raw)
    if cmd == C2S_CLIENT_MAP_LOADING_ACK:
        return ClientMapLoadingAck.decode(raw)
    if cmd == C2S_UPDATE_LOAD_PROGRESS:
        return UpdateLoadProgressRequest.decode(raw)
    if cmd == C2S_SET_MODE_TIME:
        return SetModeTimeRequest.decode(raw)
    raise PrepareRoomConfigCodecError(f"unhandled PrepareRoom C2S command 0e/{cmd:02x}")


__all__ = [
    "FAMILY_ROOM",
    "C2S_SET_MAP",
    "C2S_SET_ROOM_SIZE",
    "C2S_SET_TEAM_LIFE",
    "C2S_START_BATTLE",
    "C2S_CANCEL_START_BATTLE",
    "C2S_PLAYER_READY",
    "C2S_SET_TIME_LIMIT",
    "C2S_PLAYER_CANCEL_READY",
    "C2S_KICK_PLAYER",
    "C2S_CHANGE_CAMP",
    "C2S_CLIENT_MAP_LOADING_ACK",
    "C2S_UPDATE_LOAD_PROGRESS",
    "C2S_SET_MODE_TIME",
    "S2C_NOTIFY_SET_MAP",
    "S2C_CHANGE_CAMP",
    "S2C_ADD_ROOM_PREPARE_USER",
    "S2C_REMOVE_ROOM_USER",
    "S2C_ENTER_FIGHT_LOADING",
    "S2C_START_LOAD_PROGRESS",
    "S2C_UPDATE_LOAD_PROGRESS",
    "S2C_NOTIFY_RETURN_PREPARE_SCENE",
    "S2C_SEND_ROOM_USER_STATE_DATA",
    "PLAYER_ENTRY_LENGTH",
    "PROVEN_ACTIVE_CAMPS",
    "EVENT_SET_MAP",
    "EVENT_START_LOAD_PROGRESS",
    "EVENT_UPDATE_LOAD_PROGRESS",
    "EVENT_SWITCH_FIGHT_LOADING",
    "EVENT_OPEN_TEMPORARY_BACKPACK",
    "PrepareRoomConfigCodecError",
    "MapConfigPayload",
    "build_map_config_from_gamemap_row",
    "SetRoomSizeRequest",
    "SetTeamLifeRequest",
    "StartBattleRequest",
    "ReadyForBattleRequest",
    "SetTimeLimitRequest",
    "KickPlayerRequest",
    "ChangeCampRequest",
    "ClientMapLoadingAck",
    "UpdateLoadProgressRequest",
    "SetModeTimeRequest",
    "ChangeCampResponse",
    "AddRoomPrepareUserResponse",
    "RemoveRoomUserResponse",
    "EnterFightLoadingResponse",
    "StartLoadProgressResponse",
    "UpdateLoadProgressResponse",
    "NotifyReturnPrepareSceneResponse",
    "SendRoomUserStateDataResponse",
    "decode_prepare_room_c2s",
]
