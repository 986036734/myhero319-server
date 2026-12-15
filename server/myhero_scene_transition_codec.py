"""S2C 0x04/0x14 (IntoScene) codec and verified PrepareRoom map catalog for MyHero.

Pure-data module (stdlib only, zero file/network I/O). Models only fields and
catalog entries statically proven from the original legacy EngineCore.dll
(SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00,
image base 0x10000000) and the v3 Resource.data + Data.index.txt GameMap.tbl32
table (record 5715, key e322a320:6c28a099).

Proven wire layout of S2C 0x04/0x14 (IntoScene):
  [0]     u8      family = 0x04
  [1]     u8      command = 0x14
  [2..3]  u16 LE  map_id        (tableGameMap key; ModeType==3 -> 0x4B2 PrepareRoom,
                                 ModeType in 1,2,4..9 -> 0x4B3 Main battle)
  [4]     u8      scene_type    (read at 0x10082463 for 'IntoScene[ID:%u,Type:%u]'
                                 log only; not branched on or stored; enum unproven)

Exhaustive listener audit across EngineCore.dll:
  - Family 0x04 (event 0xC74) has 1 subscriber: MainLogicService (0x1001fe09),
    which dispatches to active GamePro::vtable[+0x1c].
  - All 7 GamePro_* classes route cmd 0x14 to GameProcedure::fam04 (0x10082140 ->
    0x1008245e):
      * Login, CharSelect, CharCreate, Square, Hall: 0x10044810 -> jmp 0x10082140
      * PrepareRoom (0x100b07d0): intercepts only cmd 0x24, calls 0x10082140
      * Main (0x100b6110): cmd 0x14 -> group 42 -> default 0x100b71ae -> 0x10082140
  - 0x1008245e passes the raw frame pointer (edi) as pParam to events 0x4B2 and
    0x4B3. Across the entire .text section, exactly 4 services register for 0x4B2
    and 0x4B3:
      * MainLogicService (0x100224ae / 0x10022660): reads ONLY word [ebx+2]
      * SceneService (0x1016834e / 0x10168365): ignores pParam
      * AudioService (0x101c717e): no-op, ignores pParam
      * ResourceService (0x101c8d12): fires 0x113a(0), ignores pParam
  - No handler or listener reads offset >= 5, and no length check exists in
    0x10082140. Therefore 5 bytes is proven minimum and sufficient (canonical);
    longer frames cannot be disproven on the wire and are supported via
    ``allow_longer=True`` preserving trailing bytes verbatim.

Converges on PrepareRoom (ModeType == 3) only. Does not model battle state and
never fabricates default map_id 1 (ID 1 is ModeType 1 battle map miwusenlin.osm).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Mapping, Sequence

SCENE_FAMILY = 0x04
INTO_SCENE_COMMAND = 0x14

#: Highest wire offset read by any handler/listener is wire[4] (0x10082463).
INTO_SCENE_MIN_LENGTH = 5
#: Canonical emitted length; client performs no length check so longer frames are
#: not disproven and may be decoded with allow_longer=True.
INTO_SCENE_LENGTH = INTO_SCENE_MIN_LENGTH

#: tableGameMap ModeType value routed to event 0x4B2 -> GamePro_PrepareRoom.
MODE_TYPE_PREPARE_ROOM = 3
#: tableGameMap ModeType values routed to event 0x4B3 -> GamePro_Main (battle).
BATTLE_MODE_TYPES: frozenset[int] = frozenset({1, 2, 4, 5, 6, 7, 8, 9})

EVENT_ENTER_PREPARE_ROOM = 0x04B2
EVENT_ENTER_MAIN_BATTLE = 0x04B3

#: RoomInfo (0e/03) room_type value that SKIPS RoomManager+0x04 (host_char_id)
#: and RoomManager+0x1c (room_name) at 0x1008290c..0x10082910.
ROOM_INFO_TYPE_SKIP_HOST_INIT = 3


class SceneTransitionCodecError(ValueError):
    """Raised when a scene-transition frame or PrepareRoom map choice is invalid."""


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SceneTransitionCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFF:
        raise SceneTransitionCodecError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SceneTransitionCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFF:
        raise SceneTransitionCodecError(f"{name} out of u16 range: {value}")
    return value


@dataclass(frozen=True)
class PrepareRoomMapEntry:
    """Verified ModeType == 3 row from GameMap.tbl32 (tableGameMap)."""

    map_id: int
    name: str
    file_name: str
    mode_type: int
    time_limit_list: str
    user_num_max_limit_list: str
    small_map_res: str
    map_size: str
    background_music: str
    deathline: int
    bout_times_list: str
    time_of_one_bout_in_sec: int
    map_desc: str
    map_img_btn: str
    map_btn_icon: str
    team_life_list: str
    bg_music_loop_space: str
    osm_present_in_v3: bool
    osm_record_id: int
    osm_c3_size: int
    bgm_present_in_v3: bool
    bgm_record_id: int

    @property
    def is_prepare_room(self) -> bool:
        return self.mode_type == MODE_TYPE_PREPARE_ROOM

    @property
    def dispatch_event(self) -> int | None:
        if self.mode_type == MODE_TYPE_PREPARE_ROOM:
            return EVENT_ENTER_PREPARE_ROOM
        if self.mode_type in BATTLE_MODE_TYPES:
            return EVENT_ENTER_MAIN_BATTLE
        return None

    def to_dict(self) -> dict:
        return {
            "map_id": self.map_id,
            "name": self.name,
            "file_name": self.file_name,
            "mode_type": self.mode_type,
            "time_limit_list": self.time_limit_list,
            "user_num_max_limit_list": self.user_num_max_limit_list,
            "small_map_res": self.small_map_res,
            "map_size": self.map_size,
            "background_music": self.background_music,
            "deathline": self.deathline,
            "bout_times_list": self.bout_times_list,
            "time_of_one_bout_in_sec": self.time_of_one_bout_in_sec,
            "map_desc": self.map_desc,
            "map_img_btn": self.map_img_btn,
            "map_btn_icon": self.map_btn_icon,
            "team_life_list": self.team_life_list,
            "bg_music_loop_space": self.bg_music_loop_space,
            "osm_present_in_v3": self.osm_present_in_v3,
            "osm_record_id": self.osm_record_id,
            "osm_c3_size": self.osm_c3_size,
            "bgm_present_in_v3": self.bgm_present_in_v3,
            "bgm_record_id": self.bgm_record_id,
            "dispatch_event": self.dispatch_event,
        }


@dataclass(frozen=True)
class NonPrepareMapSummary:
    """Summary of a verified non-PrepareRoom row in GameMap.tbl32 (out of scope for entry)."""

    map_id: int
    mode_type: int
    file_name: str
    name: str
    osm_present_in_v3: bool


#: All ModeType == 3 PrepareRoom maps recovered from GameMap.tbl32 in v3 Resource.data.
PREPARE_ROOM_MAP_CATALOG: Mapping[int, PrepareRoomMapEntry] = {
    201: PrepareRoomMapEntry(
        map_id=201,
        name="\u51c6\u5907\u623f\u95f4",  # 准备房间
        file_name="ready_leyuan.osm",
        mode_type=3,
        time_limit_list="",
        user_num_max_limit_list="",
        small_map_res="img_Heisenlin",
        map_size="-140;70;280;140",
        background_music="Music_haidaochuan.ogg",
        deathline=24,
        bout_times_list="",
        time_of_one_bout_in_sec=0,
        map_desc="\u65b0\u52a0\u5b57\u6bb5\u8bf7\u586b\u8868",  # 新加字段请填表
        map_img_btn="ditu_zhongtu01",
        map_btn_icon="ditu_zhongtu01",
        team_life_list="",
        bg_music_loop_space="500",
        osm_present_in_v3=True,
        osm_record_id=1807,
        osm_c3_size=84121,
        bgm_present_in_v3=True,
        bgm_record_id=3292,
    ),
    202: PrepareRoomMapEntry(
        map_id=202,
        name="\u51c6\u5907\u623f\u95f42",  # 准备房间2
        file_name="ready2_leyuan.osm",
        mode_type=3,
        time_limit_list="",
        user_num_max_limit_list="",
        small_map_res="img_Heisenlin",
        map_size="-140;70;280;140",
        background_music="Music_huangjincheng.ogg",
        deathline=24,
        bout_times_list="",
        time_of_one_bout_in_sec=0,
        map_desc="\u65b0\u52a0\u5b57\u6bb5\u8bf7\u586b\u8868",  # 新加字段请填表
        map_img_btn="ditu_zhongtu01",
        map_btn_icon="ditu_zhongtu01",
        team_life_list="",
        bg_music_loop_space="500",
        osm_present_in_v3=True,
        osm_record_id=3063,
        osm_c3_size=89430,
        bgm_present_in_v3=True,
        bgm_record_id=5777,
    ),
}

#: Ordered tuple of valid PrepareRoom map IDs (ModeType == 3, local OSM verified).
PREPARE_ROOM_MAP_IDS: tuple[int, ...] = tuple(sorted(PREPARE_ROOM_MAP_CATALOG))

#: Remaining 27 rows from GameMap.tbl32 (all route to 0x4B3 GamePro_Main battle, NOT PrepareRoom).
NON_PREPARE_ROOM_MAPS: Mapping[int, NonPrepareMapSummary] = {
    1: NonPrepareMapSummary(1, 1, "miwusenlin.osm", "\u8ff7\u96fe\u68ee\u6797", True),
    2: NonPrepareMapSummary(2, 1, "jixiedao.osm", "\u60ac\u7a7a\u98de\u8247", True),
    3: NonPrepareMapSummary(3, 1, "huangjincheng.osm", "\u739b\u96c5\u9ec4\u91d1\u57ce", True),
    4: NonPrepareMapSummary(4, 1, "longbandao.osm", "\u9f99\u5893\u534a\u5c9b", True),
    5: NonPrepareMapSummary(5, 1, "longqundao.osm", "\u9f99\u5893\u7fa4\u5c9b", True),
    6: NonPrepareMapSummary(6, 1, "jumozhicheng.osm", "\u5de8\u8611\u4e4b\u57ce", True),
    7: NonPrepareMapSummary(7, 1, "yingzhigu.osm", "\u6a31\u4e4b\u8c37", True),
    8: NonPrepareMapSummary(8, 1, "dixiacheng.osm", "\u7194\u5ca9\u5730\u4e0b\u57ce", True),
    101: NonPrepareMapSummary(101, 2, "jingjichang.osm", "\u5ca9\u6d46\u7ade\u6280\u573a", True),
    102: NonPrepareMapSummary(102, 2, "bingxuejingjichang.osm", "\u51b0\u96ea\u7ade\u6280\u573a", True),
    103: NonPrepareMapSummary(103, 2, "dangaoshengyan.osm", "\u86cb\u7cd5\u76db\u5bb4", True),
    206: NonPrepareMapSummary(206, 7, "maliao.osm", "\u561b\u54e9\u55f7", True),
    301: NonPrepareMapSummary(301, 4, "rest_cake.osm", "\u6302\u673a\u623f\u95f4", True),
    401: NonPrepareMapSummary(401, 6, "jiangshisenlin.osm", "\u50f5\u5c38\u68ee\u6797", True),
    501: NonPrepareMapSummary(501, 8, "miwusenlin.osm", "\u8ff7\u96fe\u68ee\u6797", True),
    502: NonPrepareMapSummary(502, 8, "jixiedao.osm", "\u60ac\u7a7a\u98de\u8247", True),
    503: NonPrepareMapSummary(503, 8, "huangjincheng.osm", "\u739b\u96c5\u9ec4\u91d1\u57ce", True),
    504: NonPrepareMapSummary(504, 8, "longbandao.osm", "\u9f99\u5893\u534a\u5c9b", True),
    505: NonPrepareMapSummary(505, 8, "longqundao.osm", "\u9f99\u5893\u7fa4\u5c9b", True),
    506: NonPrepareMapSummary(506, 8, "jingjichang.osm", "\u5ca9\u6d46\u7ade\u6280\u573a", True),
    507: NonPrepareMapSummary(507, 8, "bingxuejingjichang.osm", "\u51b0\u96ea\u7ade\u6280\u573a", True),
    508: NonPrepareMapSummary(508, 8, "dangaoshengyan.osm", "\u86cb\u7cd5\u76db\u5bb4", True),
    509: NonPrepareMapSummary(509, 8, "jumozhicheng.osm", "\u5de8\u8611\u4e4b\u57ce", True),
    800: NonPrepareMapSummary(800, 8, "miwusenlin.osm", "\u9996\u6b21\u4f53\u9a8c", True),
    801: NonPrepareMapSummary(801, 5, "xinshou.osm", "\u65b0\u624b\u6d4b\u8bd5", True),
    802: NonPrepareMapSummary(802, 9, "xiaoji.osm", "\u52c7\u95ef\u9e21\u9635", True),
    904: NonPrepareMapSummary(904, 1, "miwusenlinceshi.osm", "\u65b0\u8ff7\u96fe\u68ee\u6797", False),
}


def get_prepare_room_map(map_id: int) -> PrepareRoomMapEntry | None:
    """Return the verified PrepareRoom map entry for ``map_id``, or None."""
    if isinstance(map_id, bool) or not isinstance(map_id, int):
        return None
    return PREPARE_ROOM_MAP_CATALOG.get(map_id)


def require_prepare_room_map(map_id: int) -> PrepareRoomMapEntry:
    """Validate that ``map_id`` is a proven ModeType == 3 PrepareRoom map."""
    _check_u16("map_id", map_id)
    entry = PREPARE_ROOM_MAP_CATALOG.get(map_id)
    if entry is not None:
        return entry
    other = NON_PREPARE_ROOM_MAPS.get(map_id)
    if other is not None:
        raise SceneTransitionCodecError(
            f"map_id {map_id} ({other.file_name}) has ModeType={other.mode_type}, "
            f"which routes to event 0x4B3 (GamePro_Main battle), not 0x4B2 "
            f"(GamePro_PrepareRoom); valid PrepareRoom map IDs are {PREPARE_ROOM_MAP_IDS}"
        )
    raise SceneTransitionCodecError(
        f"map_id {map_id} does not exist in GameMap.tbl32; "
        f"valid PrepareRoom map IDs are {PREPARE_ROOM_MAP_IDS}"
    )


def list_prepare_room_maps() -> tuple[PrepareRoomMapEntry, ...]:
    """Return all verified ModeType == 3 PrepareRoom maps sorted by map_id."""
    return tuple(PREPARE_ROOM_MAP_CATALOG[mid] for mid in PREPARE_ROOM_MAP_IDS)


@dataclass(frozen=True)
class IntoScenePacket:
    """S2C 0x04/0x14 (IntoScene) decoded frame.

    ``map_id`` (wire[2..3], u16 LE) selects the tableGameMap row.
    ``scene_type`` (wire[4], u8) is logged by 'IntoScene[ID:%u,Type:%u]' at
    0x10082463 and not branched on or stored by any reader; its server enum is
    unproven.
    ``trailing`` preserves any extra bytes past offset 4 when decoded with
    ``allow_longer=True``.
    """

    map_id: int
    scene_type: int = 0
    trailing: bytes = b""
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u16("map_id", self.map_id)
        _check_u8("scene_type", self.scene_type)
        if not isinstance(self.trailing, (bytes, bytearray)):
            raise SceneTransitionCodecError("trailing must be bytes")

    @property
    def prepare_room_map(self) -> PrepareRoomMapEntry | None:
        return PREPARE_ROOM_MAP_CATALOG.get(self.map_id)

    @property
    def target_event(self) -> int | None:
        if self.map_id in PREPARE_ROOM_MAP_CATALOG:
            return EVENT_ENTER_PREPARE_ROOM
        other = NON_PREPARE_ROOM_MAPS.get(self.map_id)
        if other is not None and other.mode_type in BATTLE_MODE_TYPES:
            return EVENT_ENTER_MAIN_BATTLE
        return None

    def to_dict(self) -> dict:
        entry = self.prepare_room_map
        return {
            "family": SCENE_FAMILY,
            "command": INTO_SCENE_COMMAND,
            "length": len(self.raw) or (INTO_SCENE_LENGTH + len(self.trailing)),
            "map_id": self.map_id,
            "scene_type": self.scene_type,
            "is_prepare_room_map": entry is not None,
            "target_event": f"0x{self.target_event:04x}" if self.target_event is not None else None,
            "prepare_room_osm": entry.file_name if entry is not None else None,
            "trailing_hex": self.trailing.hex(),
        }


def encode_into_scene(
    map_id: int,
    scene_type: int = 0,
    *,
    trailing: bytes = b"",
    require_prepare_room_map_id: bool = False,
) -> bytes:
    """Encode S2C 0x04/0x14 (IntoScene).

    Emits 5 bytes by default (``04 14 <u16_le map_id> <u8 scene_type>``). Pass
    ``require_prepare_room_map_id=True`` to enforce that ``map_id`` is a verified
    ModeType == 3 PrepareRoom map (201 or 202).
    """
    _check_u16("map_id", map_id)
    _check_u8("scene_type", scene_type)
    if not isinstance(trailing, (bytes, bytearray)):
        raise SceneTransitionCodecError("trailing must be bytes")
    if require_prepare_room_map_id:
        require_prepare_room_map(map_id)
    return struct.pack("<BBHB", SCENE_FAMILY, INTO_SCENE_COMMAND, map_id, scene_type) + bytes(
        trailing
    )


def encode_prepare_room_into_scene(
    map_id: int,
    scene_type: int = 0,
    *,
    trailing: bytes = b"",
) -> bytes:
    """Encode S2C 0x04/0x14 restricted to verified ModeType == 3 PrepareRoom maps.

    Requires an explicit ``map_id`` (201 or 202); never defaults to battle map 1.
    """
    return encode_into_scene(
        map_id,
        scene_type,
        trailing=trailing,
        require_prepare_room_map_id=True,
    )


def decode_into_scene(frame: bytes, *, allow_longer: bool = False) -> IntoScenePacket:
    """Decode S2C 0x04/0x14 (IntoScene).

    Rejects frames shorter than 5 bytes because 0x10082463 unconditionally reads
    ``byte [edi + 4]``. Rejects frames longer than 5 bytes unless
    ``allow_longer=True``, in which case extra bytes are preserved verbatim in
    ``trailing``.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise SceneTransitionCodecError("frame must be bytes")
    if len(frame) < INTO_SCENE_MIN_LENGTH:
        raise SceneTransitionCodecError(
            f"IntoScene (04/14) frame must be at least {INTO_SCENE_MIN_LENGTH} bytes, "
            f"got {len(frame)}"
        )
    if len(frame) > INTO_SCENE_MIN_LENGTH and not allow_longer:
        raise SceneTransitionCodecError(
            f"IntoScene (04/14) frame is {len(frame)} bytes; pass allow_longer=True "
            f"to keep the extra {len(frame) - INTO_SCENE_MIN_LENGTH} bytes as opaque trailing data"
        )
    if frame[0] != SCENE_FAMILY:
        raise SceneTransitionCodecError(f"family must be 0x04, got 0x{frame[0]:02x}")
    if frame[1] != INTO_SCENE_COMMAND:
        raise SceneTransitionCodecError(f"command must be 0x14, got 0x{frame[1]:02x}")
    map_id, scene_type = struct.unpack_from("<HB", frame, 2)
    return IntoScenePacket(
        map_id=map_id,
        scene_type=scene_type,
        trailing=bytes(frame[INTO_SCENE_MIN_LENGTH:]),
        raw=bytes(frame),
    )


@dataclass(frozen=True)
class PrepareRoomTransitionStep:
    """One S2C step in the Hall -> PrepareRoom transition sequence."""

    opcode: str  # "0e/03", "04/14", "0e/2a", or "02/0d"
    room_type: int | None = None  # for 0e/03
    map_id: int | None = None  # for 04/14 (PrepareRoom map) or 0e/2a (room match map)


def validate_prepare_room_transition_order(
    steps: Sequence[PrepareRoomTransitionStep],
) -> tuple[bool, list[str]]:
    """Check statically proven ordering invariants for entering GamePro_PrepareRoom.

    Proven minimal order:
      1. S2C 0e/03 with room_type != 3 (populates RoomManager+0x00 room_id,
         RoomManager+0x04 host_char_id, RoomManager+0x1c room_name; Hall entry
         0x1002eab0(4) zeroed all of them, and room_type == 3 skips host/name).
      2. S2C 04/14 with a verified ModeType == 3 map_id (201 or 202):
         fires 0x4B2 -> MainLogicService -> GamePro_PrepareRoom::Enter (opens UI
         and fires 0x4f4 ege_PrepareRoom_ClearData) -> SceneService 0x4C0 loads
         ready_leyuan.osm / ready2_leyuan.osm -> compares RoomManager+0x04
         against local char_id at 0x10082561 and fires 0x4cf
         (ege_PrepareRoom_SetRoomOwner) -> sets RoomManager+0x38 = map_id.
      3. S2C 0e/2a (SendRoomPrepareData):
         must arrive AFTER 04/14 so 04/14's Enter() 0x4f4 ClearData does not wipe
         its UI updates (0x4dc/0x4da/0x4d9/0x4db/0x4dd/0x4ea) and 04/14's
         0x100825cb does not overwrite RoomManager+0x38 with 201/202.
    """
    errors: list[str] = []
    idx_0e03_host: int | None = None
    idx_0414: int | None = None
    idx_0e2a: int | None = None

    for idx, step in enumerate(steps):
        if step.opcode == "0e/03":
            if step.room_type == ROOM_INFO_TYPE_SKIP_HOST_INIT:
                errors.append(
                    f"step {idx}: 0e/03 with room_type==3 skips RoomManager+0x04 "
                    f"(host_char_id) and RoomManager+0x1c (room_name) at 0x1008290c..0x10082910"
                )
            elif idx_0e03_host is None:
                idx_0e03_host = idx
        elif step.opcode == "04/14":
            if idx_0414 is None:
                idx_0414 = idx
            if step.map_id is None:
                errors.append(f"step {idx}: 04/14 requires an explicit PrepareRoom map_id (201 or 202)")
            else:
                try:
                    require_prepare_room_map(step.map_id)
                except SceneTransitionCodecError as exc:
                    errors.append(f"step {idx}: {exc}")
        elif step.opcode == "0e/2a":
            if idx_0e2a is None:
                idx_0e2a = idx

    if idx_0e03_host is None:
        errors.append(
            "missing S2C 0e/03 with room_type != 3 to initialize RoomManager+0x04 (host_char_id)"
        )
    if idx_0414 is None:
        errors.append("missing S2C 04/14 (IntoScene) with a ModeType == 3 PrepareRoom map_id")
    if idx_0e2a is None:
        errors.append("missing S2C 0e/2a (SendRoomPrepareData)")

    if idx_0e03_host is not None and idx_0414 is not None and idx_0e03_host > idx_0414:
        errors.append(
            "S2C 0e/03 (room_type != 3) must precede S2C 04/14 so RoomManager+0x04 "
            "is populated before 0x10082561 host comparison"
        )
    if idx_0414 is not None and idx_0e2a is not None and idx_0e2a < idx_0414:
        errors.append(
            "S2C 0e/2a must follow S2C 04/14; otherwise 04/14 -> GamePro_PrepareRoom::Enter "
            "fires 0x4f4 (ege_PrepareRoom_ClearData) and 0x100825cb overwrites RoomManager+0x38"
        )

    return (len(errors) == 0, errors)
