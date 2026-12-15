"""Pure-stdlib codec for MyHero (疯狂勇士) Hall room list (S2C 0x0e/0x06, 0x0e/0x45,
0x0e/0x46) and room join / failure protocol (C2S 0x0e/0x02 & S2C 0x0e/0x04).

Scope and evidence discipline:
- All wire offsets, widths, encodings, enum constants, and downstream UI consumers
  are statically verified against legacy ``EngineCore.dll``
  (SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
  image base ``0x10000000``) and v3 ``Resource.data`` tables/scripts.
- Existing ``EnterRoomRequest`` (C2S ``0e/02``), ``EnterRoomErrorResponse`` (S2C ``0e/04``),
  and ``EmptyRoomListResponse`` (S2C ``0e/06`` count=0) from
  ``server/myhero_postauth_codec.py`` are imported and reused verbatim—never duplicated.
- Unknown / unread bytes inside the 0x33-byte (51B) ``0e/06`` room entry
  (``+0x24`` 1B, ``+0x2b..+0x2f`` 5B, ``+0x32`` 1B — exhaustively proven unread in
  ``0x100300a0``, ``0x1002f8d8``, ``0x1002fa05``, and all UI listeners) are kept
  neutral and preserved verbatim on decode.
- Enum fields with non-trivial defaults (``channel_type`` in ``0e/06`` / ``0e/45``,
  ``room_state`` in ``RoomListEntry``) have NO implicit ``0`` default; callers must
  choose explicit proven values.

Proven binary anchors (``EngineCore.dll``):
- ``NetWorkService`` family ``0x0e`` -> event ``0xC70`` (``0x100d2b10``) ->
  ``MainLogicService`` (``0x1001fdd7``, sole listener) -> ``GamePro::vtable[+0x20]``.
- ``GamePro_Hall::fam0e`` (``0x100c25f0``) is the ONLY state handling ``0e/04``
  (``0x100c2674``, jump table ``0x100c2ca8``) and ``0e/06, 0e/45, 0e/46``
  (``0x100c2ba3 -> RoomManager::0x1002ed90``).
- ``RoomManager::0x1002f8d8`` (``0e/06``):
  - ``wire[2]`` -> ``RoomManager+0x20c`` (``eGameChannelType``)
  - ``wire[3]`` -> ``append_flag`` (``0`` clears vector for channel; nonzero appends)
  - ``wire[4..5]`` -> ``u16_le room_count``
  - ``wire[6 + i*0x33 ..]`` -> ``TransRoomDataToClient`` (``0x100300a0``) ->
    sorted ascending by ``room_id`` (``0x10036150`` -> ``0x1002e4c0``).
  - Does NOT redraw UI directly; ``S2C 02/0d 00`` (``0x10081165``) calls
    ``RoomManager::0x10030930(0) -> UpdateRoomListToUI (0x100306f0)`` (8 rooms/page).
- ``TransRoomDataToClient`` (``0x100300a0``) + ``UIManager::OnEvent 0x10ed``
  (``0x10117fa5``, ``ege_UI_AddOneRoomInfo``) + ``RoomList.lua``:
  - ``+0x00..+0x03`` ``u32_le`` ``room_id`` (``m_nIntRoomID``)
  - ``+0x04..+0x23`` ``char[32]`` UTF-8 ``room_name`` (``MultiByteToWideChar(CP_UTF8, 0, src, 0x20, ...)``, NUL-truncated, ``m_strRoomName``)
  - ``+0x24`` ``u8`` unread in client (neutral)
  - ``+0x25..+0x26`` ``u16_le`` ``map_id`` (``tableGameMap`` lookup -> ``m_nMapID`` & ``m_nModeID = row.ModeType``)
  - ``+0x27`` ``u8`` ``has_password`` (``!= 0`` -> ``m_nPassWord``)
  - ``+0x28`` ``u8`` ``cur_players`` (``m_nCurNum``)
  - ``+0x29`` ``u8`` ``max_players`` (``m_nMaxNum``)
  - ``+0x2a`` ``u8`` ``room_state`` (``eRoomState`` -> ``m_nRoomState``)
  - ``+0x2b..+0x2f`` ``bytes[5]`` unread in client (neutral)
  - ``+0x30..+0x31`` ``u16_le`` ``room_label_item_id`` (``0`` = default background & no effect; ``>0`` = ``tableItemBase`` lookup -> ``m_strRoomLable`` / ``m_strRoomEffect``)
  - ``+0x32`` ``u8`` unread in client (neutral)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct
from typing import ClassVar, Collection, Mapping, Optional, Sequence, Tuple

try:
    from server.myhero_postauth_codec import (
        EmptyRoomListResponse, EnterRoomErrorResponse, EnterRoomRequest,
        MAX_ENTER_ROOM_PASSWORD_BYTES, PacketDirection, ProtocolDecodeError,
        ProtocolEncodeError, ProtocolError,
    )
except ModuleNotFoundError:
    from myhero_postauth_codec import (
        EmptyRoomListResponse, EnterRoomErrorResponse, EnterRoomRequest,
        MAX_ENTER_ROOM_PASSWORD_BYTES, PacketDirection, ProtocolDecodeError,
        ProtocolEncodeError, ProtocolError,
    )


# ---------------------------------------------------------------------------
# Proven wire constants
# ---------------------------------------------------------------------------

ROOM_LIST_FAMILY = 0x0E

ENTER_ROOM_COMMAND = 0x02
ENTER_ROOM_ERROR_COMMAND = 0x04
ROOM_LIST_COMMAND = 0x06
ROOM_LIST_UPSERT_COMMAND = 0x45
ROOM_LIST_REMOVE_COMMAND = 0x46

ROOM_LIST_HEADER_SIZE = 6           # [0]=0e [1]=06 [2]=channel [3]=append [4..5]=u16 count
ROOM_LIST_ENTRY_SIZE = 0x33         # 51 bytes (0x1002f99b: add edi, 0x33)
ROOM_LIST_NAME_SIZE = 0x20          # 32 bytes (0x10030165: mov eax, 0x20)
ROOM_LIST_UNREAD_BYTES_2B_SIZE = 5  # entry[0x2b..0x2f]
ROOM_LIST_PAGE_SIZE = 8             # client-side paging in 0x100306f0 / 0x10030930

ROOM_LIST_UPSERT_LENGTH = 3 + ROOM_LIST_ENTRY_SIZE  # 54 bytes (0x1002fa65: add ebp, 3)
ROOM_LIST_REMOVE_LENGTH = 6                         # 6 bytes  (0x1002fd4b: cmp ecx, [edx+2])

#: ModeType values present in GameMode.tbl32 (excluding PrepareRoom ModeType==3).
#: RoomList.lua calls GameProduceHall:GetRoomModelIcon(ModeID) (0x100c1eb0), which
#: looks up ModeID in tableGameMode; ModeType==3 (maps 201/202) returns nil there.
VALID_HALL_MATCH_MODE_TYPES = frozenset({1, 2, 6, 7, 8})


# ---------------------------------------------------------------------------
# Proven client enum constants (EngineCore.dll 0x100fd82e..0x100fdab6)
# ---------------------------------------------------------------------------

class GameChannelType(IntEnum):
    """Proven ``eGameChannelType_*`` Lua constants registered at 0x100fd82e..0x100fd95a.

    Used in ``S2C 0e/06`` ``wire[2]``, ``S2C 0e/45`` ``wire[2]``, ``RoomManager+0x20c``,
    ``C2S 0e/00`` ``wire[2]``, ``S2C 0e/54``, and event ``0x1103``
    (``ege_UI_NotifyRoomChannel``).
    """

    NONE = 0    # eGameChannelType_None   (0x100fd82e: push ebx; ebx==0)
    SYS = 1     # eGameChannelType_Sys    (0x100fd875: push 1)
    NEWER = 2   # eGameChannelType_Newer  (0x100fd8bd: push 2; 新手频道 Roomlist_btn_yekaLow)
    PRIMER = 3  # eGameChannelType_Primer (0x100fd905: push 3; 初级频道 Roomlist_btn_yekaMed)
    MAX = 4     # eGameChannelType_Max    (0x100fd94d: push 4)


class RoomState(IntEnum):
    """Proven ``eRoomState_*`` Lua constants registered at 0x100fd995..0x100fdab6.

    Consumed by ``RoomList.lua`` ``RoomList_SetRoomState`` (L695..701):
    - ``WAITING (0)``, ``PREPARE_PK (1)``, ``FINAL (6)`` -> ``"New_img_R_Ready"``
    - ``WAIT_START_PK (2)``, ``FIGHTING (3)`` (and any other value) -> ``"New_img_R_Ing"``
    """

    WAITING = 0        # eRoomState_Waiting     (0x100fd995: push ebx; ebx==0)
    PREPARE_PK = 1     # eRoomState_PerparePK   (0x100fd9dc: push 1; original spelling)
    WAIT_START_PK = 2  # eRoomState_WaitStartPK (0x100fda24: push 2)
    FIGHTING = 3       # eRoomState_Fighting    (0x100fda6c: push 3)
    FINAL = 6          # eRoomState_Final       (0x100fdab4: push 6)


class EnterRoomErrorCode(IntEnum):
    """Proven ``S2C 0e/04`` error codes in ``GamePro_Hall::fam0e`` (0x100c2674, table 0x100c2ca8).

    Note the non-sequential swap at codes 8 and 9:
    - code ``8`` jumps to ``0x100c2a1b`` -> ``Program_Num_39`` (已经结束战斗)
    - code ``9`` jumps to ``0x100c29c4`` -> ``Program_Num_38`` (正在进行抢宝箱)
    - codes ``0, 10..13, >=15`` all take default ``0x100c2ae4`` -> ``Program_Num_40`` (未知错误).
    """

    ROOM_NOT_FOUND = 1               # 0x100c26ae -> Program_Num_32: 房间不存在
    ROOM_FULL = 2                    # 0x100c26ff -> Program_Num_33: 房间已满
    PASSWORD_REQUIRED = 3            # 0x100c2756 -> 0x111c/0xc80 password prompt (Program_Num_28/29)
    WRONG_PASSWORD = 4               # 0x100c2877 -> Program_Num_34: 密码错误
    PLEASE_WAIT = 5                  # 0x100c28c8 -> Program_Num_35: 请稍后……
    NO_MATCHING_ROOM_TYPE = 6        # 0x100c291f -> Program_Num_36: 找不到指定类型的房间
    PREPARE_COUNTDOWN_IN_PROGRESS = 7  # 0x100c2970 -> Program_Num_37: 准备房间正在开始倒计时
    BATTLE_ALREADY_ENDED = 8         # 0x100c2a1b -> Program_Num_39: 已经结束战斗
    TREASURE_GRAB_IN_PROGRESS = 9    # 0x100c29c4 -> Program_Num_38: 正在进行抢宝箱
    WRONG_CHANNEL = 14               # 0x100c2a72 -> tableSystemMessageStringInfo[211]: 该房间不在此频道内，不能进入


@dataclass(frozen=True)
class EnterRoomErrorInfo:
    """Static metadata for one ``S2C 0e/04`` error branch."""

    code: int
    handler_va: str
    ui_action: str
    source_key: str
    localized_text: str


ENTER_ROOM_ERROR_CATALOG: Mapping[int, EnterRoomErrorInfo] = {
    1: EnterRoomErrorInfo(1, "0x100c26ae", "alert", "Program_Num_32", "房间不存在"),
    2: EnterRoomErrorInfo(2, "0x100c26ff", "alert", "Program_Num_33", "房间已满"),
    3: EnterRoomErrorInfo(
        3,
        "0x100c2756",
        "open_password_dialog_0x111c_return_0xc80",
        "Program_Num_28/Program_Num_29",
        "房间密码 / 请输入房间密码",
    ),
    4: EnterRoomErrorInfo(4, "0x100c2877", "alert", "Program_Num_34", "密码错误"),
    5: EnterRoomErrorInfo(5, "0x100c28c8", "alert", "Program_Num_35", "请稍后……"),
    6: EnterRoomErrorInfo(6, "0x100c291f", "alert", "Program_Num_36", "找不到指定类型的房间"),
    7: EnterRoomErrorInfo(7, "0x100c2970", "alert", "Program_Num_37", "准备房间正在开始倒计时"),
    8: EnterRoomErrorInfo(8, "0x100c2a1b", "alert", "Program_Num_39", "已经结束战斗"),
    9: EnterRoomErrorInfo(9, "0x100c29c4", "alert", "Program_Num_38", "正在进行抢宝箱"),
    14: EnterRoomErrorInfo(
        14,
        "0x100c2a72",
        "alert",
        "tableSystemMessageStringInfo[211]",
        "该房间不在此频道内，不能进入",
    ),
}

DEFAULT_ENTER_ROOM_ERROR_INFO = EnterRoomErrorInfo(
    code=-1,
    handler_va="0x100c2ae4",
    ui_action="alert",
    source_key="Program_Num_40",
    localized_text="未知错误",
)


def describe_enter_room_error(error_code: int) -> EnterRoomErrorInfo:
    """Return the exact client handling metadata for any ``u8`` ``0e/04`` error code."""
    _check_u8("error_code", error_code)
    info = ENTER_ROOM_ERROR_CATALOG.get(error_code)
    if info is not None:
        return info
    return EnterRoomErrorInfo(
        code=error_code,
        handler_va=DEFAULT_ENTER_ROOM_ERROR_INFO.handler_va,
        ui_action=DEFAULT_ENTER_ROOM_ERROR_INFO.ui_action,
        source_key=DEFAULT_ENTER_ROOM_ERROR_INFO.source_key,
        localized_text=DEFAULT_ENTER_ROOM_ERROR_INFO.localized_text,
    )


# ---------------------------------------------------------------------------
# Internal validation & UTF-8 fixed-buffer helpers
# ---------------------------------------------------------------------------

def _check_int(name: str, value: int, minimum: int, maximum: int) -> int:
    if type(value) is not int and not isinstance(value, IntEnum):
        raise ProtocolEncodeError(f"{name} must be an integer, got {type(value).__name__}")
    ival = int(value)
    if not (minimum <= ival <= maximum):
        raise ProtocolEncodeError(f"{name} out of range [{minimum}, {maximum}]: {ival}")
    return ival


def _check_u8(name: str, value: int) -> int:
    return _check_int(name, value, 0, 0xFF)


def _check_u16(name: str, value: int) -> int:
    return _check_int(name, value, 0, 0xFFFF)


def _check_u32(name: str, value: int) -> int:
    return _check_int(name, value, 0, 0xFFFFFFFF)


def encode_utf8_fixed_room_name(
    text: str,
    size: int = ROOM_LIST_NAME_SIZE,
    *,
    require_nul: bool = True,
    allow_truncate: bool = False,
) -> bytes:
    """Encode a UTF-8 room name into the 32-byte ``0e/06`` entry name field.

    ``TransRoomDataToClient`` (``0x10030162`` -> ``0x1002e420`` -> ``0x1001f872``)
    passes ``CP_UTF8 (0xfde9)`` and explicit length ``0x20`` to
    ``MultiByteToWideChar``, then erases from the first ``wchar == 0`` onward
    (``0x1001f894``). NUL-padding all remaining bytes ensures the full 32-byte
    slice is valid UTF-8 and cleanly terminated at the exact name length.
    """
    if not isinstance(text, str):
        raise ProtocolEncodeError(f"room_name must be str, got {type(text).__name__}")
    if size < 1:
        raise ProtocolEncodeError(f"room_name buffer size must be >= 1, got {size}")
    if "\x00" in text:
        raise ProtocolEncodeError("embedded NUL character is not allowed in room_name")
    raw = text.encode("utf-8")
    limit = size - 1 if require_nul else size
    if len(raw) > limit:
        if not allow_truncate:
            raise ProtocolEncodeError(
                f"UTF-8 room_name length {len(raw)} exceeds max {limit} for {size}B field"
            )
        # Truncate cleanly on a UTF-8 codepoint boundary.
        raw = raw[:limit].decode("utf-8", errors="ignore").encode("utf-8")
    return raw + b"\x00" * (size - len(raw))


def decode_utf8_fixed_room_name(raw: bytes) -> str:
    """Decode the 32-byte UTF-8 room name field, stopping at the first NUL byte."""
    if len(raw) != ROOM_LIST_NAME_SIZE:
        raise ProtocolDecodeError(
            f"room_name field must be {ROOM_LIST_NAME_SIZE}B, got {len(raw)}B"
        )
    nul = raw.find(b"\x00")
    chunk = raw if nul < 0 else raw[:nul]
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolDecodeError(f"room_name is not valid UTF-8: {exc}") from exc


# ---------------------------------------------------------------------------
# S2C 0x0e/0x06 (RoomListEntry & RoomListResponse), 0x0e/0x45, 0x0e/0x46
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RoomListEntry:
    """One 51-byte (``0x33``) room entry inside ``S2C 0e/06`` or ``S2C 0e/45``.

    Every read field is proven by ``TransRoomDataToClient`` (``0x100300a0``) and
    ``UIManager::OnEvent 0x10ed`` (``0x10117fa5``). The 7 unread bytes
    (``+0x24``, ``+0x2b..+0x2f``, ``+0x32``) are preserved neutrally.

    Note: ``room_state`` has NO implicit default so callers cannot silently assume
    an unverified enum value; pass ``RoomState.WAITING`` (``0``, proven at
    ``0x100fd995``) or another explicit proven ``RoomState``.
    """

    room_id: int
    room_name: str
    map_id: int
    has_password: bool
    cur_players: int
    max_players: int
    room_state: int
    room_label_item_id: int = 0  # proven safe: 0x100301da jbe 0x100303f7 -> empty label/effect
    unread_u8_at_24: int = 0
    unread_bytes_at_2b: bytes = b"\x00" * ROOM_LIST_UNREAD_BYTES_2B_SIZE
    unread_u8_at_32: int = 0

    def encode(
        self,
        *,
        require_name_nul: bool = True,
        allow_truncate_name: bool = False,
    ) -> bytes:
        room_id = _check_u32("room_id", self.room_id)
        map_id = _check_u16("map_id", self.map_id)
        if not isinstance(self.has_password, bool):
            raise ProtocolEncodeError(
                f"has_password must be bool, got {type(self.has_password).__name__}"
            )
        cur_players = _check_u8("cur_players", self.cur_players)
        max_players = _check_u8("max_players", self.max_players)
        room_state = _check_u8("room_state", self.room_state)
        label_id = _check_u16("room_label_item_id", self.room_label_item_id)
        u8_24 = _check_u8("unread_u8_at_24", self.unread_u8_at_24)
        u8_32 = _check_u8("unread_u8_at_32", self.unread_u8_at_32)
        if not isinstance(self.unread_bytes_at_2b, (bytes, bytearray)):
            raise ProtocolEncodeError("unread_bytes_at_2b must be bytes")
        raw_2b = bytes(self.unread_bytes_at_2b)
        if len(raw_2b) != ROOM_LIST_UNREAD_BYTES_2B_SIZE:
            raise ProtocolEncodeError(
                f"unread_bytes_at_2b must be {ROOM_LIST_UNREAD_BYTES_2B_SIZE}B, got {len(raw_2b)}B"
            )
        name_buf = encode_utf8_fixed_room_name(
            self.room_name,
            ROOM_LIST_NAME_SIZE,
            require_nul=require_name_nul,
            allow_truncate=allow_truncate_name,
        )
        wire = (
            struct.pack("<I", room_id)
            + name_buf
            + struct.pack(
                "<BHBBBB",
                u8_24,
                map_id,
                1 if self.has_password else 0,
                cur_players,
                max_players,
                room_state,
            )
            + raw_2b
            + struct.pack("<HB", label_id, u8_32)
        )
        assert len(wire) == ROOM_LIST_ENTRY_SIZE
        return wire

    @classmethod
    def decode(cls, raw: bytes) -> "RoomListEntry":
        if len(raw) != ROOM_LIST_ENTRY_SIZE:
            raise ProtocolDecodeError(
                f"RoomListEntry requires exact {ROOM_LIST_ENTRY_SIZE}B, got {len(raw)}B"
            )
        room_id = struct.unpack_from("<I", raw, 0x00)[0]
        room_name = decode_utf8_fixed_room_name(raw[0x04:0x24])
        unread_u8_at_24 = raw[0x24]
        map_id = struct.unpack_from("<H", raw, 0x25)[0]
        has_password = raw[0x27] != 0
        cur_players = raw[0x28]
        max_players = raw[0x29]
        room_state = raw[0x2A]
        unread_bytes_at_2b = bytes(raw[0x2B:0x30])
        room_label_item_id = struct.unpack_from("<H", raw, 0x30)[0]
        unread_u8_at_32 = raw[0x32]
        return cls(
            room_id=room_id,
            room_name=room_name,
            map_id=map_id,
            has_password=has_password,
            cur_players=cur_players,
            max_players=max_players,
            room_state=room_state,
            room_label_item_id=room_label_item_id,
            unread_u8_at_24=unread_u8_at_24,
            unread_bytes_at_2b=unread_bytes_at_2b,
            unread_u8_at_32=unread_u8_at_32,
        )

    def validate_for_gateway(
        self,
        *,
        valid_hall_map_ids: Optional[Collection[int]] = None,
        allow_nonzero_label_item: bool = False,
    ) -> None:
        """Check proven client runtime preconditions before emitting an entry.

        1. ``room_id >= 1`` (avoid room_id 0 ambiguity with cleared ``RoomManager``).
        2. ``max_players >= 1`` and ``cur_players <= max_players``.
        3. If ``valid_hall_map_ids`` is provided, ``map_id`` MUST be in that set
           (because ``0x10030136`` aborts on unknown ``tableGameMap`` ID while
           ``0x1002f953`` still pushes uninitialized stack memory into the vector,
           and ``GetRoomModelIcon`` returns nil for PrepareRoom ModeType==3).
        4. ``room_label_item_id == 0`` unless ``allow_nonzero_label_item=True``
           (nonzero requires a verified ``ItemBase.tbl32`` row with valid ``ResFile``).
        """
        if self.room_id < 1:
            raise ProtocolEncodeError(f"gateway room_id must be >= 1, got {self.room_id}")
        if self.max_players < 1:
            raise ProtocolEncodeError(f"gateway max_players must be >= 1, got {self.max_players}")
        if self.cur_players > self.max_players:
            raise ProtocolEncodeError(
                f"gateway cur_players ({self.cur_players}) exceeds max_players ({self.max_players})"
            )
        if valid_hall_map_ids is not None and self.map_id not in valid_hall_map_ids:
            raise ProtocolEncodeError(
                f"map_id {self.map_id} is not in valid Hall match map catalog"
            )
        if self.room_label_item_id != 0 and not allow_nonzero_label_item:
            raise ProtocolEncodeError(
                f"room_label_item_id={self.room_label_item_id} requires verified tableItemBase entry"
            )


@dataclass(frozen=True)
class RoomListResponse:
    """S2C ``0x0e/0x06`` (``6 + 51*N`` bytes): Full or appended Hall room list.

    - ``channel_type`` (``wire[2]``): ``eGameChannelType``; NO implicit default.
    - ``append_flag`` (``wire[3]``): ``0`` clears the client vector for
      ``channel_type`` before inserting; nonzero appends to existing entries.
    - ``entries`` (``wire[6..]``): ``count = len(entries)`` (``u16_le`` at
      ``wire[4..5]``), each ``0x33`` (51) bytes.
    - When ``entries == ()``, ``encode()`` produces the exact same 6 bytes as
      ``EmptyRoomListResponse(game_mode=channel_type, append_flag=append_flag)``.
    - Paging is client-side (8 entries per page); no paging fields exist on wire.
    - Client does NOT refresh the Hall UI inside ``0e/06``; follow with
      ``S2C 02/0d 00`` (``SceneSyncFinishCommand(load_data_type=0)``).
    """

    FAMILY: ClassVar[int] = ROOM_LIST_FAMILY
    COMMAND: ClassVar[int] = ROOM_LIST_COMMAND
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    MIN_LENGTH: ClassVar[int] = ROOM_LIST_HEADER_SIZE

    channel_type: int
    entries: Tuple[RoomListEntry, ...] = ()
    append_flag: int = 0
    trailing: bytes = b""

    def encode(
        self,
        *,
        require_name_nul: bool = True,
        allow_truncate_name: bool = False,
    ) -> bytes:
        channel_type = _check_u8("channel_type", self.channel_type)
        append_flag = _check_u8("append_flag", self.append_flag)
        count = len(self.entries)
        if count > 0xFFFF:
            raise ProtocolEncodeError(f"room_count {count} exceeds u16 max 65535")
        if self.trailing:
            raise ProtocolEncodeError(
                "RoomListResponse refuses to emit non-empty opaque trailing bytes"
            )
        header = struct.pack(
            "<BBBBH",
            self.FAMILY,
            self.COMMAND,
            channel_type,
            append_flag,
            count,
        )
        body = b"".join(
            entry.encode(
                require_name_nul=require_name_nul,
                allow_truncate_name=allow_truncate_name,
            )
            for entry in self.entries
        )
        return header + body

    @classmethod
    def decode(cls, payload: bytes, *, allow_trailing: bool = False) -> "RoomListResponse":
        if len(payload) < cls.MIN_LENGTH:
            raise ProtocolDecodeError(
                f"RoomListResponse requires >= {cls.MIN_LENGTH}B header, got {len(payload)}B"
            )
        if payload[0] != cls.FAMILY or payload[1] != cls.COMMAND:
            raise ProtocolDecodeError(
                f"RoomListResponse header mismatch: expected 0e 06, "
                f"got {payload[0]:02x} {payload[1]:02x}"
            )
        channel_type, append_flag, count = struct.unpack_from("<BBH", payload, 2)
        expected_len = ROOM_LIST_HEADER_SIZE + count * ROOM_LIST_ENTRY_SIZE
        if len(payload) < expected_len:
            raise ProtocolDecodeError(
                f"RoomListResponse count={count} requires {expected_len}B, got {len(payload)}B"
            )
        if len(payload) > expected_len and not allow_trailing:
            raise ProtocolDecodeError(
                f"RoomListResponse count={count} expects exact {expected_len}B, "
                f"got {len(payload)}B (pass allow_trailing=True to keep extra bytes)"
            )
        entries = tuple(
            RoomListEntry.decode(
                payload[
                    ROOM_LIST_HEADER_SIZE
                    + i * ROOM_LIST_ENTRY_SIZE : ROOM_LIST_HEADER_SIZE
                    + (i + 1) * ROOM_LIST_ENTRY_SIZE
                ]
            )
            for i in range(count)
        )
        return cls(
            channel_type=channel_type,
            entries=entries,
            append_flag=append_flag,
            trailing=bytes(payload[expected_len:]),
        )


@dataclass(frozen=True)
class RoomListUpsertCommand:
    """S2C ``0x0e/0x45`` (54B): Live single-room add/update in Hall (``0x1002fa05``).

    Precondition: ``RoomManager+0x108`` must already have a map entry for
    ``channel_type`` (created by an earlier ``S2C 0e/06`` for that channel),
    otherwise ``0x1002fa44`` returns early without inserting. When present and the
    updated room falls on the active page of ``RoomManager+0x20c``, the client
    automatically calls ``RoomManager::0x10030930`` to refresh the Hall UI.
    """

    FAMILY: ClassVar[int] = ROOM_LIST_FAMILY
    COMMAND: ClassVar[int] = ROOM_LIST_UPSERT_COMMAND
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = ROOM_LIST_UPSERT_LENGTH

    channel_type: int
    entry: RoomListEntry

    def encode(
        self,
        *,
        require_name_nul: bool = True,
        allow_truncate_name: bool = False,
    ) -> bytes:
        channel_type = _check_u8("channel_type", self.channel_type)
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, channel_type) + self.entry.encode(
            require_name_nul=require_name_nul,
            allow_truncate_name=allow_truncate_name,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "RoomListUpsertCommand":
        if len(payload) != cls.EXACT_LENGTH:
            raise ProtocolDecodeError(
                f"RoomListUpsertCommand (0e 45) requires exact {cls.EXACT_LENGTH}B, "
                f"got {len(payload)}B"
            )
        if payload[0] != cls.FAMILY or payload[1] != cls.COMMAND:
            raise ProtocolDecodeError(
                f"RoomListUpsertCommand header mismatch: expected 0e 45, "
                f"got {payload[0]:02x} {payload[1]:02x}"
            )
        return cls(channel_type=payload[2], entry=RoomListEntry.decode(payload[3:]))


@dataclass(frozen=True)
class RoomListRemoveCommand:
    """S2C ``0x0e/0x46`` (6B): Live single-room removal in Hall (``0x1002fc9c``).

    Searches all channels in ``RoomManager+0x108`` for ``room_id``, erases the
    matching entry, and refreshes the Hall UI via ``RoomManager::0x10030930``
    if the removed entry belonged to ``RoomManager+0x20c`` at or before the
    current page.
    """

    FAMILY: ClassVar[int] = ROOM_LIST_FAMILY
    COMMAND: ClassVar[int] = ROOM_LIST_REMOVE_COMMAND
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = ROOM_LIST_REMOVE_LENGTH

    room_id: int

    def encode(self) -> bytes:
        room_id = _check_u32("room_id", self.room_id)
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, room_id)

    @classmethod
    def decode(cls, payload: bytes) -> "RoomListRemoveCommand":
        if len(payload) != cls.EXACT_LENGTH:
            raise ProtocolDecodeError(
                f"RoomListRemoveCommand (0e 46) requires exact {cls.EXACT_LENGTH}B, "
                f"got {len(payload)}B"
            )
        if payload[0] != cls.FAMILY or payload[1] != cls.COMMAND:
            raise ProtocolDecodeError(
                f"RoomListRemoveCommand header mismatch: expected 0e 46, "
                f"got {payload[0]:02x} {payload[1]:02x}"
            )
        return cls(room_id=struct.unpack_from("<I", payload, 2)[0])


# ---------------------------------------------------------------------------
# Reused C2S 0x0e/0x02 & S2C 0x0e/0x04 helpers (no duplicate packet classes)
# ---------------------------------------------------------------------------

def encode_enter_room_request(
    room_id: int,
    password: bytes | str = b"",
    *,
    enforce_client_password_cap: bool = True,
) -> bytes:
    """Encode ``C2S 0e/02`` via reused ``EnterRoomRequest``.

    ``NetWorkService`` (``0x100d26b5`` -> ``0x10052ca0``) converts the dialog
    password with ``WideCharToMultiByte(CP_UTF8, ..., max=0x0a)``, so the real
    client writes at most ``MAX_ENTER_ROOM_PASSWORD_BYTES`` (10) UTF-8 bytes
    with no NUL terminator.
    """
    if isinstance(password, str):
        if "\x00" in password:
            raise ProtocolEncodeError("embedded NUL is not allowed in room password")
        pw_bytes = password.encode("utf-8")
    elif isinstance(password, (bytes, bytearray)):
        pw_bytes = bytes(password)
    else:
        raise ProtocolEncodeError(f"password must be bytes or str, got {type(password).__name__}")
    if enforce_client_password_cap and len(pw_bytes) > MAX_ENTER_ROOM_PASSWORD_BYTES:
        raise ProtocolEncodeError(
            f"password length {len(pw_bytes)} exceeds client UTF-8 cap "
            f"{MAX_ENTER_ROOM_PASSWORD_BYTES}B (0x100d26b5)"
        )
    return EnterRoomRequest(room_id=room_id, password=pw_bytes).encode()


def decode_enter_room_request(payload: bytes) -> EnterRoomRequest:
    """Decode ``C2S 0e/02`` via reused ``EnterRoomRequest.decode``."""
    return EnterRoomRequest.decode(payload)


def decode_enter_room_password_utf8(req: EnterRoomRequest) -> str:
    """Decode ``EnterRoomRequest.password`` as UTF-8, tolerating trailing NUL pad.

    Proven client quirk at ``0x100d26b5..0x100d26e2``: ``0x10052ca0`` converts
    at most 10 UTF-8 bytes into a zeroed stack buffer, whereas ``0x10044450``
    sets ``wire[6]`` (``pw_len``) to the ``CP_ACP`` length without clamping to 10.
    For >10-byte inputs, trailing ``0x00`` bytes can appear after byte 10; stopping
    at the first NUL recovers the actual UTF-8 bytes written by ``0x10052ca0``.
    """
    raw = req.password
    nul = raw.find(b"\x00")
    chunk = raw if nul < 0 else raw[:nul]
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolDecodeError(f"EnterRoomRequest password is not valid UTF-8: {exc}") from exc


def build_enter_room_error(room_id: int, error_code: int) -> EnterRoomErrorResponse:
    """Construct ``S2C 0e/04`` via reused ``EnterRoomErrorResponse``."""
    _check_u32("room_id", room_id)
    _check_u8("error_code", error_code)
    return EnterRoomErrorResponse(room_id=int(room_id), error_code=int(error_code))


def paginate_room_list(
    entries: Sequence[RoomListEntry],
    page_index: int = 0,
) -> Tuple[Tuple[RoomListEntry, ...], int]:
    """Mirror client-side room list sorting and 8-per-page slicing (0x10030930 / 0x100306f0).

    Returns ``(page_entries, effective_page_index)`` after sorting ascending by
    ``room_id`` (matching ``0x10036150`` -> ``0x1002e4c0``).
    """
    ordered = sorted(entries, key=lambda e: e.room_id)
    total = len(ordered)
    page_count = (total + ROOM_LIST_PAGE_SIZE - 1) // ROOM_LIST_PAGE_SIZE if total else 0
    if page_index >= page_count:
        effective_page = 0
    elif page_index < 0:
        effective_page = max(0, page_count - 1)
    else:
        effective_page = page_index
    start = effective_page * ROOM_LIST_PAGE_SIZE
    end = min(total, start + ROOM_LIST_PAGE_SIZE)
    return tuple(ordered[start:end]), effective_page


__all__ = [
    # Reused from myhero_postauth_codec
    "EmptyRoomListResponse",
    "EnterRoomErrorResponse",
    "EnterRoomRequest",
    "MAX_ENTER_ROOM_PASSWORD_BYTES",
    "PacketDirection",
    "ProtocolDecodeError",
    "ProtocolEncodeError",
    "ProtocolError",
    # New proven constants & enums
    "ROOM_LIST_FAMILY",
    "ENTER_ROOM_COMMAND",
    "ENTER_ROOM_ERROR_COMMAND",
    "ROOM_LIST_COMMAND",
    "ROOM_LIST_UPSERT_COMMAND",
    "ROOM_LIST_REMOVE_COMMAND",
    "ROOM_LIST_HEADER_SIZE",
    "ROOM_LIST_ENTRY_SIZE",
    "ROOM_LIST_NAME_SIZE",
    "ROOM_LIST_UNREAD_BYTES_2B_SIZE",
    "ROOM_LIST_PAGE_SIZE",
    "ROOM_LIST_UPSERT_LENGTH",
    "ROOM_LIST_REMOVE_LENGTH",
    "VALID_HALL_MATCH_MODE_TYPES",
    "GameChannelType",
    "RoomState",
    "EnterRoomErrorCode",
    "EnterRoomErrorInfo",
    "ENTER_ROOM_ERROR_CATALOG",
    "DEFAULT_ENTER_ROOM_ERROR_INFO",
    "describe_enter_room_error",
    # Codec types & helpers
    "encode_utf8_fixed_room_name",
    "decode_utf8_fixed_room_name",
    "RoomListEntry",
    "RoomListResponse",
    "RoomListUpsertCommand",
    "RoomListRemoveCommand",
    "encode_enter_room_request",
    "decode_enter_room_request",
    "decode_enter_room_password_utf8",
    "build_enter_room_error",
    "paginate_room_list",
]
