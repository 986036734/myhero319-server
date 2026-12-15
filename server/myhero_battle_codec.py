"""Pure-data battle initialization & loading codec for MyHero (疯狂勇士).

Pure-stdlib module (zero file/network I/O). Implements ONLY packet layouts,
constants, and state-machine invariants statically proven against the unified
legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified by
``tools/recover_myhero_battle_protocol.py``.

Scope: minimal closed-loop transition from ``GamePro_PrepareRoom`` (5) into
``GamePro_Main`` (6) so that:
  1. The battle map (e.g. ``miwusenlin.osm``, map_id 1 / 501 / 800) loads cleanly.
  2. The local player (``MainPlayer``) spawns visible and movable on the map.
  3. Remote players / temporary server-controlled bots (reusing the normal
     remote ``Character`` chain without writing account DB rows) have their
     ``stCharacterData`` registered and spawn via ``SODM::Tick`` when in range.

Proven minimal wire sequence (PrepareRoom -> Battle):
  1. C2S ``0e/17`` (2B): host clicks Start (``StartBattle(true)``, ``0x100b2161``).
  2. S2C ``0e/31`` (2B): triggers ``FightLoading``, unloads PrepareRoom ``.osm``
     (``0x4c1``), loads ``tableGameMap[RoomManager+0x38]`` (``0x4c0``), and
     auto-sends C2S ``0e/37`` (``0x100b0d89..0x100b10a2``).
     (Alternative from any procedure: S2C ``0e/33``, 11B, ``0x10082a97``.)
  3. C2S ``0e/37`` (4B): ``0e 37 <u16_le map_id>`` client map-load ACK
     (``0x100b107a`` / ``0x10082e31``).
  4. S2C ``04/14`` (5B): ``IntoScene(battle_map_id, scene_type=0)`` via
     ``server/myhero_scene_transition_codec.py``. Fires ``0x4b3``:
       - ``GamePro_PrepareRoom::Exit(6)`` fires ``0x4c2`` (destroys old actors)
         and explicitly skips ``0x4c1`` (scene unload) and ``0x4c4`` (SODM clear)
         at ``0x100b1801..0x100b1805``.
       - ``GamePro_Main::Enter(5)`` opens Battle HUD and enables SODM view-range
         culling (``SODM+0x16c(1)`` at ``0x100b7ba8``).
       - ``SceneService::0x4b3`` configures ``FollowCamera`` (does NOT load map).
       - ``ResourceService::0x4b3`` fires ``0x113a(0)`` to hide ``FightLoading``.
  5. (If a remote player / bot was not already in PrepareRoom ``0e/2a``)
     S2C ``0e/29`` (72B): ``0e 29`` + 70B ``PreparePlayer`` entry. Calls
     ``SODM+0x18`` (``0x101e0fd0``) to create/refresh ``stCharacterData``
     without clearing existing players (works in PrepareRoom ``0x100b0988`` and
     in ``GamePro_Main`` via delegation ``0x100b85bd -> 0x10082973``).
  6. S2C ``04/01`` (39B, ``ScenePlayerPosCommand`` in ``myhero_postauth_codec.py``):
       - Wire Y rule (``0x101e2771..0x101e279b``): when ``wire_y <= 99999999.0``,
         client adds ``+1.5`` (``0x1089afe0``) and skips ``0x146b`` raycast.
         Use ``wire_y_from_ground_y(ground_y) == ground_y - 1.5``.
       - For ``char_id == MainCharID`` in ``GamePro_Main``: ``04/01`` immediately
         calls ``CreateSceneObject(0x101e4d50)`` at ``0x101e28c8``.
       - For ``char_id != MainCharID`` in ``GamePro_Main``: ``04/01`` stores
         position/stats and sets ``+0x11 = 1``; ``SODM::Tick`` (``0x101e3780 ->
         0x101e3bff``) spawns the remote ``Character`` when XZ distance to
         ``(main_x, main_z - 10.0)`` is ``<= 44.0`` meters (``40.0 + 4.0``).
  7. S2C ``02/0d`` (3B, ``load_data_type = 1``): releases ``SceneChangeWaitTime``
     blackout and auto-sends C2S ``04/1a`` (2B, ``0x1008112e``).
  8. C2S ``04/1a`` (2B): client scene-sync-complete ACK.
  9. (Optional battle HUD timer) S2C ``04/35`` (12B): sets match/ready timers
     (``0x100b6424`` -> ``0x50d`` / ``0x50e``). Movement does NOT depend on it;
     WASD/Jump/Stop use C2S ``04/03`` (29B) / ``04/2c`` (32B) and S2C ``04/04``
     (33B) / ``04/2d`` (36B) in ``server/myhero_movement_codec.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import struct
from typing import Mapping, Sequence

try:
    from server.myhero_prepare_room_codec import (
        HEADER_LENGTH as PREPARE_HEADER_LENGTH,
        PLAYER_COUNT_OFFSET as PREPARE_PLAYER_COUNT_OFFSET,
        PLAYER_ENTRY_LENGTH,
        PREPARE_ROOM_COMMAND,
        PREPARE_ROOM_FAMILY,
        PreparePlayer,
        PrepareRoomCodecError,
        decode_prepare_room,
    )
    from server.myhero_scene_transition_codec import (
        BATTLE_MODE_TYPES,
        EVENT_ENTER_MAIN_BATTLE,
        NON_PREPARE_ROOM_MAPS,
        NonPrepareMapSummary,
    )
except ModuleNotFoundError:  # Direct gateway / server directory execution.
    from myhero_prepare_room_codec import (
        HEADER_LENGTH as PREPARE_HEADER_LENGTH,
        PLAYER_COUNT_OFFSET as PREPARE_PLAYER_COUNT_OFFSET,
        PLAYER_ENTRY_LENGTH,
        PREPARE_ROOM_COMMAND,
        PREPARE_ROOM_FAMILY,
        PreparePlayer,
        PrepareRoomCodecError,
        decode_prepare_room,
    )
    from myhero_scene_transition_codec import (
        BATTLE_MODE_TYPES,
        EVENT_ENTER_MAIN_BATTLE,
        NON_PREPARE_ROOM_MAPS,
        NonPrepareMapSummary,
    )

# ---------------------------------------------------------------------------
# Protocol families, commands, and exact wire lengths
# ---------------------------------------------------------------------------

FAMILY_SCENE = 0x04
FAMILY_ROOM = 0x0E

# C2S commands
CMD_C2S_SCENE_SYNC_ACK = 0x1A        # 04/1a (2B)
CMD_C2S_START_BATTLE = 0x17          # 0e/17 (2B)
CMD_C2S_CANCEL_START_BATTLE = 0x19   # 0e/19 (2B)
CMD_C2S_BATTLE_MAP_LOADED = 0x37     # 0e/37 (4B: 0e 37 <u16 map_id>)

# S2C commands
CMD_S2C_ADD_PLAYER = 0x29            # 0e/29 (72B: 0e 29 + 70B PreparePlayer)
CMD_S2C_BATTLE_START_LOAD = 0x31     # 0e/31 (2B: 0e 31)
CMD_S2C_BATTLE_DIRECT_LOAD = 0x33    # 0e/33 (11B: 0e 33 u16 u16 u16 u16 u8)
CMD_S2C_BATTLE_PRELOAD_NOTIFY = 0x41 # 0e/41 (2B: 0e 41)
CMD_S2C_BATTLE_LOAD_PROGRESS = 0x44  # 0e/44 (7B: 0e 44 <u32 char_id> <u8 pct>)
CMD_S2C_BATTLE_TIME_SYNC = 0x35      # 04/35 (12B: 04 35 u32 u32 u8 u8)
CMD_S2C_BATTLE_TIME_SYNC_EX = 0x36   # 04/36 (14B: 04 36 f32 u32 u32)

# Proven exact canonical lengths
LEN_C2S_SCENE_SYNC_ACK = 2
LEN_C2S_START_BATTLE = 2
LEN_C2S_CANCEL_START_BATTLE = 2
LEN_C2S_BATTLE_MAP_LOADED = 4

LEN_S2C_ADD_PLAYER = 2 + PLAYER_ENTRY_LENGTH  # 72 bytes
LEN_S2C_BATTLE_START_LOAD = 2
LEN_S2C_BATTLE_DIRECT_LOAD = 11
LEN_S2C_BATTLE_PRELOAD_NOTIFY = 2
LEN_S2C_BATTLE_LOAD_PROGRESS = 7
LEN_S2C_BATTLE_TIME_SYNC = 12
LEN_S2C_BATTLE_TIME_SYNC_EX = 14

# ---------------------------------------------------------------------------
# Proven client geometry / culling constants (EngineCore.dll)
# ---------------------------------------------------------------------------

#: Exact f64 constant at 0x1089afe0 added by SODM::04/01 (0x101e2792) to
#: wire pos_y whenever wire_y <= RAYCAST_SENTINEL_THRESHOLD (99999999.0).
BATTLE_WIRE_Y_OFFSET = 1.5
#: 100000000.0 (0x1085c358) - 1.0 (0x1089aca8) tested at 0x101e2771 / 0x101e285d.
RAYCAST_SENTINEL_THRESHOLD = 99999999.0
#: Sentinel value that causes SODM::04/01 to skip +1.5 and run event 0x146b raycast.
RAYCAST_SENTINEL_Y = 100000000.0

#: SODM view-range culling constants initialized at 0x101df420 and enabled in
#: GamePro_Main::Enter via SODM+0x16c(1) at 0x100b7ba8:
#:   spawn threshold   = 40.0 (0x1089acbc) + 4.0 (0x1089acc0) = 44.0 m
#:   despawn threshold = 50.0 (0x1089acb8) + 4.0 (0x1089acc0) = 54.0 m
#:   view center Z bias = -10.0 m (0x101e3811 fsub [0x1089acf0]=10.0)
REMOTE_SPAWN_BASE_RADIUS = 40.0
REMOTE_DESPAWN_BASE_RADIUS = 50.0
REMOTE_CULL_MARGIN_EXTRA = 4.0
REMOTE_SPAWN_RADIUS_METERS = REMOTE_SPAWN_BASE_RADIUS + REMOTE_CULL_MARGIN_EXTRA
REMOTE_DESPAWN_RADIUS_METERS = REMOTE_DESPAWN_BASE_RADIUS + REMOTE_CULL_MARGIN_EXTRA
VIEW_CENTER_Z_OFFSET_METERS = -10.0

#: GamePro_Main::Enter ModeType switch (0x100b7917..0x100b7bd4):
#: ModeType in {1, 2, 5, 6, 7, 8} all take the standard battle HUD branch 0x100b7934.
STANDARD_BATTLE_ENTER_MODE_TYPES: frozenset[int] = frozenset({1, 2, 5, 6, 7, 8})

#: Verified battle maps sharing miwusenlin.osm (5459-tri collision verified in
#: artifacts/reports/myhero_battle_spawn_geometry_20261130.json).
MIWUSENLIN_BATTLE_MAP_IDS: tuple[int, ...] = (1, 501, 800)

#: Local verified map-1 / miwusenlin.osm test spawn geometry (NOT official spawn points).
MIWUSENLIN_GROUND_Y_AT_TEST_POINTS = 10.78753470219391
MIWUSENLIN_BLUE_TEST_XZ: tuple[float, float] = (-40.0, 0.0)
MIWUSENLIN_RED_TEST_XZ: tuple[float, float] = (40.0, 0.0)

_F32_MAX = 3.4028234663852886e38


class BattleCodecError(ValueError):
    """Raised when a battle protocol frame, field, or sequence is invalid."""


# ---------------------------------------------------------------------------
# Strict primitive validators
# ---------------------------------------------------------------------------

def _as_bytes(data: bytes, label: str = "frame") -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise BattleCodecError(f"{label} must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BattleCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise BattleCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BattleCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise BattleCodecError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BattleCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise BattleCodecError(f"{name} out of u32 range: {value}")
    return value


def _check_f32(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BattleCodecError(f"{name} must be a real number, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval) or abs(fval) > _F32_MAX:
        raise BattleCodecError(f"{name} must be a finite f32, got {value!r}")
    return fval


def _check_header_len(
    frame: bytes,
    family: int,
    command: int,
    expected_len: int,
    name: str,
    *,
    allow_longer: bool = False,
) -> tuple[bytes, bytes]:
    raw = _as_bytes(frame)
    if len(raw) < expected_len:
        raise BattleCodecError(
            f"{name} ({family:02x}/{command:02x}) requires at least {expected_len}B, got {len(raw)}B"
        )
    if len(raw) > expected_len and not allow_longer:
        raise BattleCodecError(
            f"{name} ({family:02x}/{command:02x}) requires exact {expected_len}B, got {len(raw)}B"
        )
    if raw[0] != family or raw[1] != command:
        raise BattleCodecError(
            f"{name} header mismatch: expected {family:02x}/{command:02x}, "
            f"got {raw[0]:02x}/{raw[1]:02x}"
        )
    return raw[:expected_len], raw[expected_len:]


# ---------------------------------------------------------------------------
# Battle map & geometry helpers
# ---------------------------------------------------------------------------

def require_battle_map(map_id: int) -> NonPrepareMapSummary:
    """Validate that ``map_id`` is a verified ModeType != 3 battle map with local OSM."""
    _check_u16("map_id", map_id)
    entry = NON_PREPARE_ROOM_MAPS.get(map_id)
    if entry is None:
        raise BattleCodecError(
            f"map_id {map_id} is not a verified battle map in GameMap.tbl32"
        )
    if entry.mode_type not in BATTLE_MODE_TYPES:
        raise BattleCodecError(
            f"map_id {map_id} has ModeType={entry.mode_type}, which does not route to "
            f"event 0x{EVENT_ENTER_MAIN_BATTLE:04x} (GamePro_Main)"
        )
    if not entry.osm_present_in_v3:
        raise BattleCodecError(
            f"map_id {map_id} ({entry.file_name}) is missing its .osm resource in v3 Resource.data"
        )
    return entry


def wire_y_from_ground_y(ground_y: float) -> float:
    """Convert a collision ground Y to the ``04/01`` wire ``pos_y`` value.

    Proven by ``SODM::04/01`` (``0x101e2771..0x101e279b``): whenever
    ``wire_y <= 99999999.0``, the client unconditionally adds ``1.5``
    (``0x1089afe0``) into ``stCharacterData+0x58`` and skips the ``0x146b``
    raycast. Subtracting ``1.5`` aligns the resulting ``stCharacterData+0x58``
    with ``ground_y`` (identical to verified PrepareRoom behavior).
    """
    gy = _check_f32("ground_y", ground_y)
    wire_y = gy - BATTLE_WIRE_Y_OFFSET
    if wire_y > RAYCAST_SENTINEL_THRESHOLD:
        raise BattleCodecError(
            f"ground_y {gy} produces wire_y {wire_y} above raycast sentinel threshold "
            f"{RAYCAST_SENTINEL_THRESHOLD}"
        )
    return wire_y


def ground_y_from_wire_y(wire_y: float) -> float:
    """Compute the ``stCharacterData+0x58`` world Y produced by ``SODM::04/01``."""
    wy = _check_f32("wire_y", wire_y)
    if wy > RAYCAST_SENTINEL_THRESHOLD:
        raise BattleCodecError(
            f"wire_y {wy} triggers client 0x146b raycast instead of +1.5 offset"
        )
    return wy + BATTLE_WIRE_Y_OFFSET


def remote_view_distance_xz(
    main_xz: tuple[float, float],
    remote_xz: tuple[float, float],
) -> float:
    """XZ distance used by ``SODM::0x101e41b0`` for remote player/bot spawning.

    ``SODM::Tick`` (``0x101e37e6..0x101e381d``) sets the view center to
    ``(main_x, 0.0, main_z - 10.0)`` and measures 2D XZ distance to the remote
    character's position.
    """
    mx = _check_f32("main_x", main_xz[0])
    mz = _check_f32("main_z", main_xz[1])
    rx = _check_f32("remote_x", remote_xz[0])
    rz = _check_f32("remote_z", remote_xz[1])
    cx = mx
    cz = mz + VIEW_CENTER_Z_OFFSET_METERS
    return math.hypot(rx - cx, rz - cz)


def is_within_remote_spawn_range(
    main_xz: tuple[float, float],
    remote_xz: tuple[float, float],
) -> bool:
    """True when ``SODM::Tick`` (``0x101e3780 -> 0x101e3bff``) will spawn a remote Character."""
    return remote_view_distance_xz(main_xz, remote_xz) <= REMOTE_SPAWN_RADIUS_METERS


# ---------------------------------------------------------------------------
# Proven C2S packet codecs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StartBattleRequest:
    """C2S ``0e/17`` (2B): host clicks Start (``0x100b2161``)."""

    raw: bytes = field(default=bytes((FAMILY_ROOM, CMD_C2S_START_BATTLE)), repr=False)

    def encode(self) -> bytes:
        return bytes((FAMILY_ROOM, CMD_C2S_START_BATTLE))

    @classmethod
    def decode(cls, frame: bytes) -> "StartBattleRequest":
        body, _ = _check_header_len(
            frame, FAMILY_ROOM, CMD_C2S_START_BATTLE, LEN_C2S_START_BATTLE, cls.__name__
        )
        return cls(raw=body)


@dataclass(frozen=True)
class CancelStartBattleRequest:
    """C2S ``0e/19`` (2B): host cancels Start (``0x100b2178``)."""

    raw: bytes = field(default=bytes((FAMILY_ROOM, CMD_C2S_CANCEL_START_BATTLE)), repr=False)

    def encode(self) -> bytes:
        return bytes((FAMILY_ROOM, CMD_C2S_CANCEL_START_BATTLE))

    @classmethod
    def decode(cls, frame: bytes) -> "CancelStartBattleRequest":
        body, _ = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_C2S_CANCEL_START_BATTLE,
            LEN_C2S_CANCEL_START_BATTLE,
            cls.__name__,
        )
        return cls(raw=body)


@dataclass(frozen=True)
class BattleMapLoadedAck:
    """C2S ``0e/37`` (4B): client map-load ACK sent after ``0e/31`` or ``0e/33``.

    Emitted at ``0x100b107a..0x100b10a2`` (after ``0e/31``) and
    ``0x10082b08..0x10082b2c`` / ``0x10082e31..0x10082e54`` (after ``0e/33``).
    Wire layout: ``0e 37 <u16_le map_id>``.
    """

    map_id: int
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u16("map_id", self.map_id)

    def encode(self) -> bytes:
        return struct.pack("<BBH", FAMILY_ROOM, CMD_C2S_BATTLE_MAP_LOADED, self.map_id)

    @classmethod
    def decode(cls, frame: bytes) -> "BattleMapLoadedAck":
        body, _ = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_C2S_BATTLE_MAP_LOADED,
            LEN_C2S_BATTLE_MAP_LOADED,
            cls.__name__,
        )
        (map_id,) = struct.unpack_from("<H", body, 2)
        return cls(map_id=map_id, raw=body)


@dataclass(frozen=True)
class SceneSyncAck:
    """C2S ``04/1a`` (2B): client auto-ACK sent upon S2C ``02/0d`` (``load_data_type=1``).

    Emitted at ``0x1008112e..0x1008114c`` (``GameProcedure::fam02``).
    """

    raw: bytes = field(default=bytes((FAMILY_SCENE, CMD_C2S_SCENE_SYNC_ACK)), repr=False)

    def encode(self) -> bytes:
        return bytes((FAMILY_SCENE, CMD_C2S_SCENE_SYNC_ACK))

    @classmethod
    def decode(cls, frame: bytes) -> "SceneSyncAck":
        body, _ = _check_header_len(
            frame, FAMILY_SCENE, CMD_C2S_SCENE_SYNC_ACK, LEN_C2S_SCENE_SYNC_ACK, cls.__name__
        )
        return cls(raw=body)


# ---------------------------------------------------------------------------
# Proven S2C packet codecs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BattleStartLoadCommand:
    """S2C ``0e/31`` (2B): PrepareRoom start-loading command (``0x100b0d89``).

    Reads zero payload bytes. Uses ``RoomManager+0x38`` (set by ``0e/2a``) to
    look up ``tableGameMap``, opens ``FightLoading`` (``0x113a(1)``), unloads
    the PrepareRoom scene (``0x4c1``), loads the battle ``.osm`` (``0x4c0``),
    starts map BGM, and sends C2S ``0e/37 <u16 map_id>``.
    """

    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=bytes((FAMILY_ROOM, CMD_S2C_BATTLE_START_LOAD)), repr=False)

    def encode(self) -> bytes:
        return bytes((FAMILY_ROOM, CMD_S2C_BATTLE_START_LOAD))

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "BattleStartLoadCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_S2C_BATTLE_START_LOAD,
            LEN_S2C_BATTLE_START_LOAD,
            cls.__name__,
            allow_longer=allow_longer,
        )
        return cls(trailing=trailing, raw=body + trailing)


@dataclass(frozen=True)
class BattleDirectLoadCommand:
    """S2C ``0e/33`` (11B): direct map-load command in ``GameProcedure::fam0e`` (``0x10082a97``).

    Wire layout (all LE, verified at ``0x10082a9c..0x10082c1e``):
      - ``[0..1]``: ``0e 33``
      - ``[2..3]``: ``u16 map_id`` (looked up in ``tableGameMap``)
      - ``[4..5]``: ``u16 user_num`` (written to loading info struct ``+0x3c``)
      - ``[6..7]``: ``u16 max_user_num`` (stored to ``RoomManager+0x10`` & info ``+0x40``)
      - ``[8..9]``: ``u16 field_08`` (subtracted from ``user_num`` for info ``+0x44``)
      - ``[10]``:   ``u8 flag_0a`` (written to info ``+0x48``; checked ``!= 0`` at ``0x10082c9d``)
    Unloads old scene (``0x4c1``), loads ``map_id`` (``0x4c0``), and sends C2S ``0e/37``.
    """

    map_id: int
    user_num: int = 1
    max_user_num: int = 6
    field_08: int = 0
    flag_0a: int = 0
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u16("map_id", self.map_id)
        _check_u16("user_num", self.user_num)
        _check_u16("max_user_num", self.max_user_num)
        _check_u16("field_08", self.field_08)
        _check_u8("flag_0a", self.flag_0a)

    def encode(self, *, require_verified_battle_map: bool = False) -> bytes:
        if require_verified_battle_map:
            require_battle_map(self.map_id)
        return struct.pack(
            "<BBHHHHB",
            FAMILY_ROOM,
            CMD_S2C_BATTLE_DIRECT_LOAD,
            self.map_id,
            self.user_num,
            self.max_user_num,
            self.field_08,
            self.flag_0a,
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "BattleDirectLoadCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_S2C_BATTLE_DIRECT_LOAD,
            LEN_S2C_BATTLE_DIRECT_LOAD,
            cls.__name__,
            allow_longer=allow_longer,
        )
        map_id, user_num, max_user_num, field_08, flag_0a = struct.unpack_from("<HHHHB", body, 2)
        return cls(
            map_id=map_id,
            user_num=user_num,
            max_user_num=max_user_num,
            field_08=field_08,
            flag_0a=flag_0a,
            trailing=trailing,
            raw=body + trailing,
        )


@dataclass(frozen=True)
class BattlePreloadNotifyCommand:
    """S2C ``0e/41`` (2B): PrepareRoom background preload trigger (``0x100b0c96``).

    Reads zero payload bytes. Looks up ``RoomManager+0x38`` in ``tableGameMap``
    and fires ``0x491`` (scene filename), ``0x4e3`` (``StartLoadProgress``),
    ``0x4ba`` (async preload), and ``0x4d7``.
    """

    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=bytes((FAMILY_ROOM, CMD_S2C_BATTLE_PRELOAD_NOTIFY)), repr=False)

    def encode(self) -> bytes:
        return bytes((FAMILY_ROOM, CMD_S2C_BATTLE_PRELOAD_NOTIFY))

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "BattlePreloadNotifyCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_S2C_BATTLE_PRELOAD_NOTIFY,
            LEN_S2C_BATTLE_PRELOAD_NOTIFY,
            cls.__name__,
            allow_longer=allow_longer,
        )
        return cls(trailing=trailing, raw=body + trailing)


@dataclass(frozen=True)
class BattleLoadProgressCommand:
    """S2C ``0e/44`` (7B): PrepareRoom per-player load progress update (``0x100b0d5e``).

    Wire layout: ``0e 44 <u32_le char_id> <u8 percent>``. Fires ``0x4e4``
    (``ege_PrepareRoom_UpdateLoadProgress``).
    """

    char_id: int
    percent: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("char_id", self.char_id)
        _check_u8("percent", self.percent)

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIB", FAMILY_ROOM, CMD_S2C_BATTLE_LOAD_PROGRESS, self.char_id, self.percent
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "BattleLoadProgressCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_S2C_BATTLE_LOAD_PROGRESS,
            LEN_S2C_BATTLE_LOAD_PROGRESS,
            cls.__name__,
            allow_longer=allow_longer,
        )
        char_id, percent = struct.unpack_from("<IB", body, 2)
        return cls(char_id=char_id, percent=percent, trailing=trailing, raw=body + trailing)


@dataclass(frozen=True)
class AddBattlePlayerCommand:
    """S2C ``0e/29`` (72B): add/refresh one ``stCharacterData`` via ``SODM+0x18``.

    Works in BOTH ``GamePro_PrepareRoom`` (``0x100b0988``, logs
    ``'S2C_AddRoomPrepareUserCommand,添加一个玩家！'``) AND ``GamePro_Main``
    (delegates at ``0x100b85bd`` -> ``GameProcedure::fam0e`` ``0x10082973`` ->
    ``SODM+0x18`` ``0x101e0fd0``) without clearing existing players.

    Ideal for registering a server-controlled remote bot ``Character`` (using an
    ephemeral ``bot_id`` without writing account DB rows) before sending its
    ``S2C 04/01`` spawn frame.
    """

    player: PreparePlayer
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.player, PreparePlayer):
            raise BattleCodecError(
                f"player must be a PreparePlayer, got {type(self.player).__name__}"
            )

    def encode(
        self,
        *,
        allow_invalid_sex: bool = False,
        allow_invalid_camp: bool = False,
    ) -> bytes:
        try:
            entry = self.player.to_bytes(
                allow_invalid_sex=allow_invalid_sex,
                allow_invalid_camp=allow_invalid_camp,
            )
        except PrepareRoomCodecError as exc:
            raise BattleCodecError(f"invalid PreparePlayer for 0e/29: {exc}") from exc
        if len(entry) != PLAYER_ENTRY_LENGTH:
            raise BattleCodecError(f"expected {PLAYER_ENTRY_LENGTH}B entry, got {len(entry)}B")
        return bytes((FAMILY_ROOM, CMD_S2C_ADD_PLAYER)) + entry

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "AddBattlePlayerCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_ROOM,
            CMD_S2C_ADD_PLAYER,
            LEN_S2C_ADD_PLAYER,
            cls.__name__,
            allow_longer=allow_longer,
        )
        synthetic_hdr = bytearray(PREPARE_HEADER_LENGTH)
        synthetic_hdr[0] = PREPARE_ROOM_FAMILY
        synthetic_hdr[1] = PREPARE_ROOM_COMMAND
        synthetic_hdr[PREPARE_PLAYER_COUNT_OFFSET] = 1
        try:
            player = decode_prepare_room(bytes(synthetic_hdr) + body[2:]).players[0]
        except PrepareRoomCodecError as exc:
            raise BattleCodecError(f"invalid 0e/29 PreparePlayer payload: {exc}") from exc
        return cls(player=player, trailing=trailing, raw=body + trailing)


@dataclass(frozen=True)
class BattleTimeSyncCommand:
    """S2C ``04/35`` (12B): match/ready end timestamps & round info (``0x100b6424``).

    Client converts ``end_time_sec`` and ``ready_end_time_sec`` through
    ``0x1007c660`` (subtracting ``server_now_sec = (local_ms + offset_ms) / 1000``):
      - ``ready_remaining = max(0, ready_end_time_sec - server_now_sec)``
      - ``game_remaining  = max(0, end_time_sec - server_now_sec) - ready_remaining``
    Fires ``0x50d`` (``ege_Main_GameTimeBegin``, ``game_remaining``) and
    ``0x50e`` (``ege_Main_GameReadyTimeBegin``, ``ready_remaining``) for standard
    modes (ModeType != 6). To start with zero ready countdown, set
    ``ready_end_time_sec <= server_now_sec``.
    """

    end_time_sec: int
    ready_end_time_sec: int
    round_index: int = 1
    total_rounds: int = 1
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("end_time_sec", self.end_time_sec)
        _check_u32("ready_end_time_sec", self.ready_end_time_sec)
        _check_u8("round_index", self.round_index)
        _check_u8("total_rounds", self.total_rounds)

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIBB",
            FAMILY_SCENE,
            CMD_S2C_BATTLE_TIME_SYNC,
            self.end_time_sec,
            self.ready_end_time_sec,
            self.round_index,
            self.total_rounds,
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "BattleTimeSyncCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_SCENE,
            CMD_S2C_BATTLE_TIME_SYNC,
            LEN_S2C_BATTLE_TIME_SYNC,
            cls.__name__,
            allow_longer=allow_longer,
        )
        end_time_sec, ready_end_time_sec, round_index, total_rounds = struct.unpack_from(
            "<IIBB", body, 2
        )
        return cls(
            end_time_sec=end_time_sec,
            ready_end_time_sec=ready_end_time_sec,
            round_index=round_index,
            total_rounds=total_rounds,
            trailing=trailing,
            raw=body + trailing,
        )


@dataclass(frozen=True)
class BattleTimeSyncWithFloatCommand:
    """S2C ``04/36`` (14B): float + match/ready end timestamps (``0x100b6588``).

    Wire layout: ``04 36 <f32 f32_at_02> <u32 end_time_sec> <u32 ready_end_time_sec>``.
    Fires ``0x50d``, ``0x50e``, and ``0x4fb`` with ``(f32_at_02, 0)``.
    """

    f32_at_02: float
    end_time_sec: int
    ready_end_time_sec: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_f32("f32_at_02", self.f32_at_02)
        _check_u32("end_time_sec", self.end_time_sec)
        _check_u32("ready_end_time_sec", self.ready_end_time_sec)

    def encode(self) -> bytes:
        return struct.pack(
            "<BBfII",
            FAMILY_SCENE,
            CMD_S2C_BATTLE_TIME_SYNC_EX,
            float(self.f32_at_02),
            self.end_time_sec,
            self.ready_end_time_sec,
        )

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "BattleTimeSyncWithFloatCommand":
        body, trailing = _check_header_len(
            frame,
            FAMILY_SCENE,
            CMD_S2C_BATTLE_TIME_SYNC_EX,
            LEN_S2C_BATTLE_TIME_SYNC_EX,
            cls.__name__,
            allow_longer=allow_longer,
        )
        f32_at_02, end_time_sec, ready_end_time_sec = struct.unpack_from("<fII", body, 2)
        return cls(
            f32_at_02=f32_at_02,
            end_time_sec=end_time_sec,
            ready_end_time_sec=ready_end_time_sec,
            trailing=trailing,
            raw=body + trailing,
        )


# ---------------------------------------------------------------------------
# Convenience function APIs (matching existing codec conventions)
# ---------------------------------------------------------------------------

def encode_battle_start_load() -> bytes:
    """Encode S2C ``0e/31`` (2B): start loading ``RoomManager+0x38`` battle map."""
    return BattleStartLoadCommand().encode()


def decode_battle_start_load(frame: bytes, *, allow_longer: bool = False) -> BattleStartLoadCommand:
    return BattleStartLoadCommand.decode(frame, allow_longer=allow_longer)


def encode_battle_direct_load(
    map_id: int,
    *,
    user_num: int = 1,
    max_user_num: int = 6,
    field_08: int = 0,
    flag_0a: int = 0,
    require_verified_battle_map: bool = False,
) -> bytes:
    """Encode S2C ``0e/33`` (11B): direct map-load command."""
    return BattleDirectLoadCommand(
        map_id=map_id,
        user_num=user_num,
        max_user_num=max_user_num,
        field_08=field_08,
        flag_0a=flag_0a,
    ).encode(require_verified_battle_map=require_verified_battle_map)


def decode_battle_direct_load(
    frame: bytes, *, allow_longer: bool = False
) -> BattleDirectLoadCommand:
    return BattleDirectLoadCommand.decode(frame, allow_longer=allow_longer)


def encode_battle_preload_notify() -> bytes:
    """Encode S2C ``0e/41`` (2B): background preload notification."""
    return BattlePreloadNotifyCommand().encode()


def encode_battle_load_progress(char_id: int, percent: int) -> bytes:
    """Encode S2C ``0e/44`` (7B): per-player loading progress update."""
    return BattleLoadProgressCommand(char_id=char_id, percent=percent).encode()


def encode_add_battle_player(player: PreparePlayer) -> bytes:
    """Encode S2C ``0e/29`` (72B): register/refresh one remote player or bot in SODM."""
    return AddBattlePlayerCommand(player=player).encode()


def decode_add_battle_player(
    frame: bytes, *, allow_longer: bool = False
) -> AddBattlePlayerCommand:
    return AddBattlePlayerCommand.decode(frame, allow_longer=allow_longer)


def encode_battle_time_sync(
    end_time_sec: int,
    ready_end_time_sec: int,
    *,
    round_index: int = 1,
    total_rounds: int = 1,
) -> bytes:
    """Encode S2C ``04/35`` (12B): match/ready end timestamps and round info."""
    return BattleTimeSyncCommand(
        end_time_sec=end_time_sec,
        ready_end_time_sec=ready_end_time_sec,
        round_index=round_index,
        total_rounds=total_rounds,
    ).encode()


def decode_battle_time_sync(frame: bytes, *, allow_longer: bool = False) -> BattleTimeSyncCommand:
    return BattleTimeSyncCommand.decode(frame, allow_longer=allow_longer)


def decode_c2s_battle_control(
    frame: bytes,
) -> StartBattleRequest | CancelStartBattleRequest | BattleMapLoadedAck | SceneSyncAck:
    """Decode any proven C2S battle-init control/ACK frame."""
    raw = _as_bytes(frame)
    if len(raw) < 2:
        raise BattleCodecError(f"C2S battle frame must be >= 2B, got {len(raw)}B")
    key = (raw[0], raw[1])
    if key == (FAMILY_ROOM, CMD_C2S_START_BATTLE):
        return StartBattleRequest.decode(raw)
    if key == (FAMILY_ROOM, CMD_C2S_CANCEL_START_BATTLE):
        return CancelStartBattleRequest.decode(raw)
    if key == (FAMILY_ROOM, CMD_C2S_BATTLE_MAP_LOADED):
        return BattleMapLoadedAck.decode(raw)
    if key == (FAMILY_SCENE, CMD_C2S_SCENE_SYNC_ACK):
        return SceneSyncAck.decode(raw)
    raise BattleCodecError(f"unsupported C2S battle control opcode {raw[0]:02x}/{raw[1]:02x}")


# ---------------------------------------------------------------------------
# Proven sequence invariant checker
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BattleInitStep:
    """One S2C/C2S step in the PrepareRoom -> GamePro_Main initialization flow."""

    direction: str  # "C2S" or "S2C"
    opcode: str     # e.g. "0e/31", "0e/37", "04/14", "0e/29", "04/01", "02/0d", "04/1a", "04/35"
    map_id: int | None = None
    char_id: int | None = None
    load_data_type: int | None = None


def validate_battle_init_sequence(
    steps: Sequence[BattleInitStep],
    *,
    main_char_id: int,
    preexisting_sodm_char_ids: Sequence[int] = (),
) -> tuple[bool, list[str]]:
    """Validate statically proven ordering invariants for PrepareRoom -> Battle.

    Enforces only invariants with direct binary proof:
      1. Map load (S2C ``0e/31`` or ``0e/33``) MUST precede S2C ``04/14``
         (``IntoScene`` battle map), because ``GamePro_PrepareRoom::Exit(6)``
         skips ``0x4c1`` and neither ``GamePro_Main::Enter`` nor
         ``SceneService::0x4b3`` loads the battle ``.osm`` (``0x4c0``).
      2. Client map-load ACK (C2S ``0e/37``) arrives between ``0e/31``/``0e/33``
         and S2C ``04/14`` (or if omitted from trace, ``0e/31``/``0e/33`` still
         must precede ``04/14``).
      3. S2C ``04/14`` must name a verified battle map (ModeType != 3, local OSM).
      4. Every S2C ``04/01`` must occur AFTER ``04/14`` (otherwise
         ``PrepareRoom::Exit(6)`` fires ``0x4c2`` and destroys the actor) AND
         its ``char_id`` must already exist in ``SODM`` (via PrepareRoom
         ``0e/2a`` / ``07/01`` in ``preexisting_sodm_char_ids`` or a preceding
         S2C ``0e/29``), otherwise ``0x101e25e3`` dereferences NULL.
      5. MainPlayer ``04/01`` must occur before S2C ``02/0d`` (``load_data_type=1``).
    """
    _check_u32("main_char_id", main_char_id)
    errors: list[str] = []
    known_sodm: set[int] = set(preexisting_sodm_char_ids)

    idx_load: int | None = None
    idx_ack_0e37: int | None = None
    idx_0414: int | None = None
    idx_main_0401: int | None = None
    idx_020d: int | None = None

    for idx, step in enumerate(steps):
        key = (step.direction.upper(), step.opcode.lower())
        if key in (("S2C", "0e/31"), ("S2C", "0e/33")):
            if idx_load is None:
                idx_load = idx
            if key == ("S2C", "0e/33") and step.map_id is not None:
                try:
                    require_battle_map(step.map_id)
                except BattleCodecError as exc:
                    errors.append(f"step {idx}: {exc}")
        elif key == ("C2S", "0e/37"):
            if idx_load is None:
                errors.append(f"step {idx}: C2S 0e/37 precedes S2C 0e/31 or 0e/33")
            if idx_ack_0e37 is None:
                idx_ack_0e37 = idx
        elif key == ("S2C", "04/14"):
            if idx_0414 is None:
                idx_0414 = idx
            if step.map_id is None:
                errors.append(f"step {idx}: S2C 04/14 requires an explicit battle map_id")
            else:
                try:
                    require_battle_map(step.map_id)
                except BattleCodecError as exc:
                    errors.append(f"step {idx}: {exc}")
            if idx_load is None:
                errors.append(
                    f"step {idx}: S2C 04/14 precedes S2C 0e/31 or 0e/33; "
                    "GamePro_Main::Enter and SceneService::0x4b3 do NOT load the battle .osm"
                )
        elif key in (("S2C", "0e/29"), ("S2C", "0e/2a")):
            if step.char_id is not None:
                known_sodm.add(step.char_id)
        elif key == ("S2C", "04/01"):
            if idx_0414 is None:
                errors.append(
                    f"step {idx}: S2C 04/01 precedes S2C 04/14; PrepareRoom::Exit(6) "
                    "fires 0x4c2 which destroys pre-transition actors"
                )
            if step.char_id is None:
                errors.append(f"step {idx}: S2C 04/01 requires char_id")
            else:
                if step.char_id not in known_sodm:
                    errors.append(
                        f"step {idx}: S2C 04/01 char_id={step.char_id} missing from SODM "
                        "(must be registered by 0e/2a or 0e/29 first; 0x101e25e3 NULL deref)"
                    )
                if step.char_id == main_char_id and idx_main_0401 is None:
                    idx_main_0401 = idx
        elif key == ("S2C", "02/0d"):
            if step.load_data_type != 1:
                errors.append(
                    f"step {idx}: S2C 02/0d in battle init should use load_data_type=1 "
                    f"(got {step.load_data_type})"
                )
            if idx_020d is None:
                idx_020d = idx

    if idx_load is None:
        errors.append("missing S2C 0e/31 (or 0e/33) battle scene load command")
    if idx_0414 is None:
        errors.append("missing S2C 04/14 (IntoScene) battle map transition")
    if idx_main_0401 is None:
        errors.append(f"missing S2C 04/01 spawn for main_char_id={main_char_id}")
    if idx_020d is None:
        errors.append("missing S2C 02/0d (load_data_type=1) scene sync finish")
    if idx_main_0401 is not None and idx_020d is not None and idx_main_0401 > idx_020d:
        errors.append("MainPlayer S2C 04/01 must precede S2C 02/0d(1)")
    if idx_ack_0e37 is not None and idx_0414 is not None and idx_ack_0e37 > idx_0414:
        errors.append("C2S 0e/37 map-loaded ACK should precede S2C 04/14")

    return (len(errors) == 0, errors)
