"""Pure-stdlib codec and minimal state machine for MyHero (疯狂勇士) post-auth packets.

Scope and evidence discipline:
- All wire formats implemented here as typed packet classes are statically verified
  against ``artifacts/myhero_client_extracted/app/EngineCore.dll`` (image base 0x10000000).
- Packets whose full wire layouts or downstream consumers are NOT statically closed
  (e.g., ``04 14`` IntoScene, ``07 61`` UserDailyData protobuf, ``0e 00`` CreateRoom 81B,
  non-empty ``0e 06`` room list entries, ``0e 2a`` SendRoomPrepareData) are NOT encoded
  as fabricated payloads; they are exposed only through safe logging / skeleton metadata
  via ``UnknownPostAuthPacket`` and ``SKELETON_PACKET_SPECS``.
- Baseline correction documented from ``FUN_100d2a00`` jump table ``0x100d2c9c``:
  family ``0x02`` dispatches to event ``0xC6F`` -> ``GamePro::vtable[+0x14]``
  (``GamePro_Login::FUN_100c0220``), whereas family ``0x03`` dispatches to event
  ``0xC6E`` -> ``GamePro::vtable[+0x10]`` (``GamePro_Login::FUN_100c01a0``).
  Therefore ``S2C 02 01 00`` is silently ignored by ``GamePro_Login``; the actual
  stage-2 gateway auth success packet is ``S2C 02 03 <u64_le server_time_ms>`` (10B),
  which triggers ``C2S 03 0a`` and then ``S2C 03 01 <u8 num> ...``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import logging
import struct
from typing import ClassVar, Dict, List, Mapping, Optional, Sequence, Tuple, Type, Union
import zlib


# ---------------------------------------------------------------------------
# Wire framing constants (EngineCore.dll FUN_100d3910 / FUN_100d3410)
# ---------------------------------------------------------------------------

FRAME_HEADER_SIZE = 4
FRAME_LENGTH_MASK = 0x00FFFFFF
FRAME_FLAG_ZLIB = 0x40000000
DEFAULT_MAX_PAYLOAD_SIZE = 0x100000  # 1 MiB safety cap for decoder

GATEWAY_LOGIN_MAGIC = 0x77FC6D79
GATEWAY_TICKET_SIZE = 48
CHAR_NAME_BUFFER_SIZE = 32
CHAR_LIST_ENTRY_SIZE = 37  # 4B char_id + 32B char_name + 1B trailing byte (0x10264dc0)
MAX_ENTER_ROOM_PASSWORD_BYTES = 10  # 0x100d26b5: mov edx, 0xa


class ProtocolError(ValueError):
    """Base error for wire framing or packet encode/decode validation failures."""


class ProtocolDecodeError(ProtocolError):
    """Raised when a statically closed packet fails wire-format validation."""


class ProtocolEncodeError(ProtocolError):
    """Raised when a packet field violates proven wire-format constraints."""


class PacketDirection(IntEnum):
    """Direction of a packet relative to the game client."""

    C2S = 0
    S2C = 1


class GameProcType(IntEnum):
    """Client top-level state enum returned by GamePro::GetType() (vtable +0x04)."""

    LOGIN = 0         # GamePro_Login (vtable 0x108621fc, event 0x4AD)
    CHAR_SELECT = 1   # GamePro_CharSelect (vtable 0x10861dc4, event 0x4AF)
    CHAR_CREATE = 2   # GamePro_CharCreate (vtable 0x1085de2c, event 0x4AE)
    SQUARE = 3        # GamePro_Square (vtable 0x108614b4, event 0x4B0)
    HALL = 4          # GamePro_Hall (vtable 0x108624f4, event 0x4B1)
    PREPARE_ROOM = 5  # GamePro_PrepareRoom (vtable 0x10861994, event 0x4B2)
    MAIN = 6          # GamePro_Main (vtable 0x10861ccc, event 0x4B3)


class PacketFamily(IntEnum):
    """Network packet families dispatched by FUN_100d2a00 (jump table 0x100d2c9c)."""

    SYSTEM_00 = 0x00
    LOGIN_STAGE1 = 0x01
    GATEWAY_STATE = 0x02
    CHARACTER = 0x03
    SCENE = 0x04
    FAMILY_05 = 0x05
    FAMILY_06 = 0x06
    USER_DATA = 0x07
    FAMILY_08 = 0x08
    FAMILY_09 = 0x09
    FAMILY_0D = 0x0D
    HALL_ROOM = 0x0E
    FAMILY_12 = 0x12
    FAMILY_14 = 0x14
    FAMILY_15 = 0x15
    FAMILY_16 = 0x16
    FAMILY_18 = 0x18


# Proven family -> (event_id, GamePro vtable byte offset) from FUN_100d2a00 & FUN_100216f0
FAMILY_DISPATCH_TABLE: Mapping[int, Tuple[int, int]] = {
    0x00: (0xC6C, 0x08),
    0x01: (0xC6D, 0x0C),
    0x02: (0xC6F, 0x14),
    0x03: (0xC6E, 0x10),
    0x04: (0xC74, 0x1C),
    0x05: (0xC71, 0x24),
    0x06: (0xC76, 0x30),
    0x07: (0xC73, 0x18),
    0x08: (0xC75, 0x2C),
    0x09: (0xC78, 0x38),
    0x0D: (0xC85, 0x3C),
    0x0E: (0xC70, 0x20),
    0x12: (0xC84, 0x48),
    0x14: (0xC72, 0x28),
    0x15: (0xC77, 0x34),
    0x16: (0xC86, 0x4C),
    0x18: (0xC87, 0x50),
}


class GatewayLoginErrorCode(IntEnum):
    """Error codes handled by GamePro_Login::FUN_100c0220 for S2C 02 02."""

    ERR_0_UI_1A = 0  # maps to dialog code 0x1A
    ERR_1_UI_1C = 1  # maps to dialog code 0x1C
    ERR_2_UI_1B = 2  # maps to dialog code 0x1B


class SexType(IntEnum):
    """Proven SexType constants registered at 0x100fddcb / 0x100fde13 & 0x10073db0."""

    MALE = 1    # SexType_Male -> testRole_M.jbo
    FEMALE = 2  # SexType_Female -> testRole_F.jbo


class CreateCharStatus(IntEnum):
    """Status codes handled by GamePro_CharCreate::FUN_10044620 for S2C 03 03."""

    OK = 0                    # triggers C2S 03 0a + event 0x4AF (GamePro_CharSelect)
    NAME_ERR_22 = 1           # Program_Num_22 via event 0x2C84
    NAME_FORMAT_ERROR = 2     # '角色名字格式化错误'
    SENSITIVE_WORD = 3        # '敏感词'
    VERIFY_SERVER_CLOSED = 4  # '名字验证服务器关闭'


class SetRoleNameOp(IntEnum):
    """Operation type byte at offset +2 of C2S 07 22 / S2C 07 23."""

    LOGIN_CREATE = 1  # Lua LoginCreate @ 0x10044820
    RENAME_2 = 2      # Rename path @ 0x10086ec0 / 0x10081d7d
    RENAME_3 = 3      # Rename path @ 0x10081d7d


class SceneLoadDataType(IntEnum):
    """loadDataType byte at offset +2 of S2C 02 0d (FUN_10081000 @ 0x10081110)."""

    HALL = 0             # refreshes RoomManager Hall UI (0x10030930 / 0x100311a0)
    SQUARE_OR_SCENE = 1  # auto-sends C2S 04 1a (2B)


# ---------------------------------------------------------------------------
# Wire framing helpers
# ---------------------------------------------------------------------------

def encode_frame(payload: bytes, *, compress: bool = False) -> bytes:
    """Wrap a raw packet payload in the 4-byte LE low-24-bit length frame."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ProtocolEncodeError("payload must be bytes-like")
    raw = bytes(payload)
    wire = zlib.compress(raw) if compress else raw
    if len(wire) > FRAME_LENGTH_MASK:
        raise ProtocolEncodeError(
            f"wire payload length {len(wire)} exceeds 24-bit max {FRAME_LENGTH_MASK}"
        )
    header = len(wire) | (FRAME_FLAG_ZLIB if compress else 0)
    return struct.pack("<I", header) + wire


def decode_frame(
    data: bytes,
    *,
    max_payload_size: int = DEFAULT_MAX_PAYLOAD_SIZE,
) -> Tuple[bytes, int, bool]:
    """Decode one framed packet from ``data``.

    Returns ``(payload, consumed_bytes, was_compressed)``.
    Raises ``ProtocolDecodeError`` on truncation, oversize frame, or corrupt zlib.
    """
    if len(data) < FRAME_HEADER_SIZE:
        raise ProtocolDecodeError(
            f"truncated frame header: need {FRAME_HEADER_SIZE}B, got {len(data)}B"
        )
    header = struct.unpack_from("<I", data, 0)[0]
    wire_len = header & FRAME_LENGTH_MASK
    compressed = bool(header & FRAME_FLAG_ZLIB)
    if wire_len > max_payload_size:
        raise ProtocolDecodeError(
            f"wire length {wire_len} exceeds max_payload_size {max_payload_size}"
        )
    total = FRAME_HEADER_SIZE + wire_len
    if len(data) < total:
        raise ProtocolDecodeError(
            f"truncated frame body: need {total}B, got {len(data)}B"
        )
    body = data[FRAME_HEADER_SIZE:total]
    if compressed:
        try:
            payload = zlib.decompress(body)
        except zlib.error as exc:
            raise ProtocolDecodeError(f"invalid zlib frame body: {exc}") from exc
        if len(payload) > max_payload_size:
            raise ProtocolDecodeError(
                f"decompressed payload length {len(payload)} exceeds max {max_payload_size}"
            )
        return payload, total, True
    return bytes(body), total, False


class FrameStreamDecoder:
    """Incremental TCP stream decoder for MyHero 4-byte length-prefixed frames."""

    def __init__(self, *, max_payload_size: int = DEFAULT_MAX_PAYLOAD_SIZE) -> None:
        self._buf = bytearray()
        self._max_payload_size = max_payload_size

    def feed(self, chunk: bytes) -> List[bytes]:
        """Append incoming TCP bytes and return all complete decoded payloads."""
        self._buf.extend(chunk)
        frames: List[bytes] = []
        while len(self._buf) >= FRAME_HEADER_SIZE:
            header = struct.unpack_from("<I", self._buf, 0)[0]
            wire_len = header & FRAME_LENGTH_MASK
            if wire_len > self._max_payload_size:
                raise ProtocolDecodeError(
                    f"stream frame length {wire_len} exceeds max {self._max_payload_size}"
                )
            total = FRAME_HEADER_SIZE + wire_len
            if len(self._buf) < total:
                break
            payload, consumed, _ = decode_frame(
                bytes(self._buf[:total]),
                max_payload_size=self._max_payload_size,
            )
            del self._buf[:consumed]
            frames.append(payload)
        return frames

    @property
    def buffered_bytes(self) -> int:
        return len(self._buf)


# ---------------------------------------------------------------------------
# Fixed-length C-string helpers (GBK/ASCII NUL-padded)
# ---------------------------------------------------------------------------

def encode_fixed_cstring(
    text: str,
    size: int,
    *,
    encoding: str = "gbk",
    require_nul: bool = True,
) -> bytes:
    """Encode ``text`` into a NUL-padded fixed-size buffer."""
    try:
        raw = text.encode(encoding)
    except UnicodeEncodeError as exc:
        raise ProtocolEncodeError(f"cannot encode {text!r} as {encoding}: {exc}") from exc
    if b"\x00" in raw:
        raise ProtocolEncodeError("embedded NUL byte is not allowed in C-string field")
    max_len = size - 1 if require_nul else size
    if len(raw) > max_len:
        raise ProtocolEncodeError(
            f"encoded string length {len(raw)} exceeds max {max_len} for {size}B buffer"
        )
    return raw + b"\x00" * (size - len(raw))


def decode_fixed_cstring(raw: bytes, *, encoding: str = "gbk") -> str:
    """Decode a NUL-terminated fixed-size buffer (stopping at first NUL)."""
    nul = raw.find(b"\x00")
    chunk = raw if nul == -1 else raw[:nul]
    try:
        return chunk.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ProtocolDecodeError(f"cannot decode C-string as {encoding}: {exc}") from exc


def _check_header_and_exact_len(
    payload: bytes,
    family: int,
    command: int,
    exact_len: int,
    name: str,
) -> None:
    if len(payload) != exact_len:
        raise ProtocolDecodeError(
            f"{name} ({family:02x} {command:02x}) requires exact length {exact_len}B, "
            f"got {len(payload)}B"
        )
    if payload[0] != family or payload[1] != command:
        raise ProtocolDecodeError(
            f"{name} header mismatch: expected {family:02x} {command:02x}, "
            f"got {payload[0]:02x} {payload[1]:02x}"
        )


def _check_u8(name: str, value: int) -> int:
    if not (0 <= value <= 0xFF):
        raise ProtocolEncodeError(f"{name} out of u8 range: {value}")
    return value


def _check_u16(name: str, value: int) -> int:
    if not (0 <= value <= 0xFFFF):
        raise ProtocolEncodeError(f"{name} out of u16 range: {value}")
    return value


def _check_u32(name: str, value: int) -> int:
    if not (0 <= value <= 0xFFFFFFFF):
        raise ProtocolEncodeError(f"{name} out of u32 range: {value}")
    return value


def _check_u64(name: str, value: int) -> int:
    if not (0 <= value <= 0xFFFFFFFFFFFFFFFF):
        raise ProtocolEncodeError(f"{name} out of u64 range: {value}")
    return value


# ---------------------------------------------------------------------------
# Statically closed packets — Family 0x02 (Gateway Auth / State / Sync)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GatewayLoginRequest:
    """C2S 02 01 (54B): Stage-2 gateway login request (FUN_100d2400 @ 0x100d2638)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x01
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 54

    ticket: bytes
    magic: int = GATEWAY_LOGIN_MAGIC

    def encode(self) -> bytes:
        _check_u32("magic", self.magic)
        if len(self.ticket) > GATEWAY_TICKET_SIZE:
            raise ProtocolEncodeError(
                f"ticket length {len(self.ticket)} exceeds {GATEWAY_TICKET_SIZE}B"
            )
        padded = self.ticket + b"\x00" * (GATEWAY_TICKET_SIZE - len(self.ticket))
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, self.magic) + padded

    @classmethod
    def decode(cls, payload: bytes) -> "GatewayLoginRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        magic = struct.unpack_from("<I", payload, 2)[0]
        raw_ticket = payload[6:54]
        return cls(ticket=raw_ticket, magic=magic)

    @property
    def ticket_cstring(self) -> str:
        return decode_fixed_cstring(self.ticket, encoding="ascii")


@dataclass(frozen=True)
class GatewayLoginErrorResponse:
    """S2C 02 02 (3B): GatewayLoginError (GamePro_Login::FUN_100c0220 @ 0x100c02e4)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x02
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    error_code: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, _check_u8("error_code", self.error_code))

    @classmethod
    def decode(cls, payload: bytes) -> "GatewayLoginErrorResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(error_code=payload[2])


@dataclass(frozen=True)
class GatewayLoginSuccessResponse:
    """S2C 02 03 (10B): Gateway login OK (GamePro_Login::FUN_100c0220 @ 0x100c027e).

    Client logs '登陆网关成功', syncs time via FUN_100d2850(lo, hi, 0), and
    immediately sends C2S 03 0a ('请求角色列表').
    """

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x03
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 10

    server_time_ms: int

    def encode(self) -> bytes:
        _check_u64("server_time_ms", self.server_time_ms)
        return struct.pack("<BBQ", self.FAMILY, self.COMMAND, self.server_time_ms)

    @classmethod
    def decode(cls, payload: bytes) -> "GatewayLoginSuccessResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        server_time_ms = struct.unpack_from("<Q", payload, 2)[0]
        return cls(server_time_ms=server_time_ms)


@dataclass(frozen=True)
class EnterSquareRequest:
    """C2S 02 04 (2B): Request enter Square (NetWorkService case 0x4A9 @ 0x100d249f)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x04
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "EnterSquareRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class EnterSquareCommand:
    """S2C 02 05 (3B): Enter Square state (GamePro_Base::FUN_10081000 @ 0x10081025).

    ``init_flag`` is written to ``GamePro_Square+4``; ``GamePro_Square::Enter``
    (@ 0x100ae3f3) returns early if ``init_flag == 0``, so ``1`` is required to
    load ``square.osm`` and complete Square initialization.
    """

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x05
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    init_flag: int = 1

    def encode(self) -> bytes:
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, _check_u8("init_flag", self.init_flag))

    @classmethod
    def decode(cls, payload: bytes) -> "EnterSquareCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(init_flag=payload[2])


@dataclass(frozen=True)
class EnterHallRequest:
    """C2S 02 06 (2B): Request enter Hall (NetWorkService case 0x4AA @ 0x100d24e4)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x06
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "EnterHallRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class EnterHallCommand:
    """S2C 02 07 (2B): Enter Hall state (GamePro_Base::FUN_10081000 @ 0x10081050)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x07
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "EnterHallCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class ReturnToLoginRequest:
    """C2S 02 08 (2B): Return to login / logout (MainLogicService @ 0x1002329d)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x08
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "ReturnToLoginRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class ServerTimeSyncCommand:
    """S2C 02 0a (14B): Server time sync (GamePro_Base::FUN_10081000 @ 0x100810ae)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x0A
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 14

    server_time_ms: int
    sync_param: int = 0

    def encode(self) -> bytes:
        _check_u64("server_time_ms", self.server_time_ms)
        _check_u32("sync_param", self.sync_param)
        return struct.pack(
            "<BBQI", self.FAMILY, self.COMMAND, self.server_time_ms, self.sync_param
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ServerTimeSyncCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        server_time_ms, sync_param = struct.unpack_from("<QI", payload, 2)
        return cls(server_time_ms=server_time_ms, sync_param=sync_param)


@dataclass(frozen=True)
class SceneSyncFinishCommand:
    """S2C 02 0d (3B): End of scene-transition sync (FUN_10081000 @ 0x100810cf).

    Logs '流程跳转服务器消息同步结束 loadDataType:%d'.
    - ``load_data_type == 0`` (HALL): refreshes RoomManager Hall UI.
    - ``load_data_type == 1`` (SQUARE_OR_SCENE): client auto-sends C2S 04 1a (2B).
    """

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x0D
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    load_data_type: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBB", self.FAMILY, self.COMMAND, _check_u8("load_data_type", self.load_data_type)
        )

    @classmethod
    def decode(cls, payload: bytes) -> "SceneSyncFinishCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(load_data_type=payload[2])


@dataclass(frozen=True)
class DisconnectNotifyRequest:
    """C2S 02 0e (2B): Disconnect notify (MainLogicService @ 0x10023356)."""

    FAMILY: ClassVar[int] = 0x02
    COMMAND: ClassVar[int] = 0x0E
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "DisconnectNotifyRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


# ---------------------------------------------------------------------------
# Statically closed packets — Family 0x03 (Character List / Create / Select)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CharListRequest:
    """C2S 03 0a (2B): Request character list (0x100c029b & 0x10044682)."""

    FAMILY: ClassVar[int] = 0x03
    COMMAND: ClassVar[int] = 0x0A
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "CharListRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class CharListEntry:
    """Single 37-byte (0x25) character entry inside S2C 03 01.

    Proven by GamePro_CharSelect::FUN_100bac70 (reads u32 char_id at +0 and
    NUL-terminated char_name at +4) and UserDataManager::FUN_10264dc0 (copies
    exact 37 bytes = 9 dwords + 1 byte into UserDataManager+0x9c).
    Note: ``byte_36`` has proven 1-byte width; its semantic mapping to ``SexType``
    is strongly inferred from the identical 37-byte prefix of S2C 07 01.
    """

    char_id: int
    char_name: str
    byte_36: int = SexType.MALE

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        _check_u8("byte_36", self.byte_36)
        name_buf = encode_fixed_cstring(self.char_name, CHAR_NAME_BUFFER_SIZE, require_nul=True)
        return struct.pack("<I", self.char_id) + name_buf + struct.pack("<B", self.byte_36)

    @classmethod
    def decode(cls, raw: bytes) -> "CharListEntry":
        if len(raw) != CHAR_LIST_ENTRY_SIZE:
            raise ProtocolDecodeError(
                f"CharListEntry requires {CHAR_LIST_ENTRY_SIZE}B, got {len(raw)}B"
            )
        char_id = struct.unpack_from("<I", raw, 0)[0]
        char_name = decode_fixed_cstring(raw[4:36])
        byte_36 = raw[36]
        return cls(char_id=char_id, char_name=char_name, byte_36=byte_36)


@dataclass(frozen=True)
class CharListResponse:
    """S2C 03 01 (3 + 37*num B): Character list (FUN_100c01a0 & FUN_100bac70).

    - ``len(entries) == 0`` (3B): triggers event 0x4AE -> GamePro_CharCreate.
    - ``len(entries) >= 1`` (40B for 1 char): triggers event 0x4AF -> GamePro_CharSelect,
      immediately re-dispatches to FUN_100bac70, and auto-sends C2S 03 06 <char_id>.
    """

    FAMILY: ClassVar[int] = 0x03
    COMMAND: ClassVar[int] = 0x01
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    MIN_LENGTH: ClassVar[int] = 3

    entries: Tuple[CharListEntry, ...] = ()

    def encode(self) -> bytes:
        if len(self.entries) > 0xFF:
            raise ProtocolEncodeError(f"too many character entries: {len(self.entries)}")
        header = struct.pack("<BBB", self.FAMILY, self.COMMAND, len(self.entries))
        return header + b"".join(entry.encode() for entry in self.entries)

    @classmethod
    def decode(cls, payload: bytes) -> "CharListResponse":
        if len(payload) < cls.MIN_LENGTH:
            raise ProtocolDecodeError(
                f"CharListResponse requires >= {cls.MIN_LENGTH}B, got {len(payload)}B"
            )
        if payload[0] != cls.FAMILY or payload[1] != cls.COMMAND:
            raise ProtocolDecodeError(
                f"CharListResponse header mismatch: {payload[0]:02x} {payload[1]:02x}"
            )
        count = payload[2]
        expected_len = 3 + count * CHAR_LIST_ENTRY_SIZE
        if len(payload) != expected_len:
            raise ProtocolDecodeError(
                f"CharListResponse count={count} requires {expected_len}B, got {len(payload)}B"
            )
        entries = tuple(
            CharListEntry.decode(
                payload[3 + i * CHAR_LIST_ENTRY_SIZE : 3 + (i + 1) * CHAR_LIST_ENTRY_SIZE]
            )
            for i in range(count)
        )
        return cls(entries=entries)


@dataclass(frozen=True)
class CreateCharRequest:
    """C2S 03 02 (3B): Confirm sex / create character (FUN_1006ed40 @ 0x1006ed6b)."""

    FAMILY: ClassVar[int] = 0x03
    COMMAND: ClassVar[int] = 0x02
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 3

    sex: int  # 1 = SexType.MALE, 2 = SexType.FEMALE

    def encode(self) -> bytes:
        if self.sex not in (SexType.MALE, SexType.FEMALE):
            raise ProtocolEncodeError(
                f"CreateCharRequest sex must be 1 (MALE) or 2 (FEMALE), got {self.sex}"
            )
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, self.sex)

    @classmethod
    def decode(cls, payload: bytes) -> "CreateCharRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        sex = payload[2]
        if sex not in (SexType.MALE, SexType.FEMALE):
            raise ProtocolDecodeError(
                f"CreateCharRequest invalid sex byte {sex}; expected 1 or 2"
            )
        return cls(sex=sex)


@dataclass(frozen=True)
class CreateCharResponse:
    """S2C 03 03 (3B): Character creation result (GamePro_CharCreate::FUN_10044620)."""

    FAMILY: ClassVar[int] = 0x03
    COMMAND: ClassVar[int] = 0x03
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    status: int = CreateCharStatus.OK

    def encode(self) -> bytes:
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, _check_u8("status", self.status))

    @classmethod
    def decode(cls, payload: bytes) -> "CreateCharResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(status=payload[2])


@dataclass(frozen=True)
class SelectCharRequest:
    """C2S 03 06 (6B): Select character by ID (FUN_100bac70 @ 0x100bacd3 & 0x100bad10)."""

    FAMILY: ClassVar[int] = 0x03
    COMMAND: ClassVar[int] = 0x06
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 6

    char_id: int

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, self.char_id)

    @classmethod
    def decode(cls, payload: bytes) -> "SelectCharRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        char_id = struct.unpack_from("<I", payload, 2)[0]
        return cls(char_id=char_id)


# ---------------------------------------------------------------------------
# Statically closed packets — Family 0x04 (Scene Spawn / Sync)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScenePlayerPosCommand:
    """S2C 04 01 (39B): Scene player spawn/transform data (SODM::+0x1c @ 0x101e25b0).

    Prerequisite: the player's ``SceneObjectData`` MUST already exist in
    ``SceneObjectDataManager`` (created by S2C 07 01 or a preceding 0e 2a
    player entry); otherwise ``0x101e25e3``
    logs 'ID=%d 的玩家，缺失基本数据!' and dereferences NULL.
    Exact byte widths/types are proven for all 39 bytes; fields whose gameplay
    semantics are not named in DLL strings use neutral offset names.
    """

    FAMILY: ClassVar[int] = 0x04
    COMMAND: ClassVar[int] = 0x01
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 39

    char_id: int
    pos_x: float = 0.0
    pos_y: float = 0.0
    pos_z: float = 0.0
    f32_at_12: float = 0.0   # MoveSpeed (arg+0x10 -> obj+0x60); 0 cannot translate.
    u32_at_16: int = 0       # payload+0x16 (arg+0x14 -> obj+0x64)
    f32_at_1a: float = 0.0   # JumpHeight (arg+0x18 -> obj+0x68).
    u8_at_1e: int = 0        # Idle regeneration flag (arg+0x1c -> obj+0x10).
    u32_at_1f: int = 0       # CurrentHP (arg+0x1d -> obj+0x9c).
    u32_at_23: int = 0       # MaxHP (arg+0x21 -> obj+0xa0); live profiles require >0.

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        _check_u32("u32_at_16", self.u32_at_16)
        _check_u8("u8_at_1e", self.u8_at_1e)
        _check_u32("u32_at_1f", self.u32_at_1f)
        _check_u32("u32_at_23", self.u32_at_23)
        return struct.pack(
            "<BBIffffIfBII",
            self.FAMILY,
            self.COMMAND,
            self.char_id,
            self.pos_x,
            self.pos_y,
            self.pos_z,
            self.f32_at_12,
            self.u32_at_16,
            self.f32_at_1a,
            self.u8_at_1e,
            self.u32_at_1f,
            self.u32_at_23,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ScenePlayerPosCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        (
            char_id,
            pos_x,
            pos_y,
            pos_z,
            f32_at_12,
            u32_at_16,
            f32_at_1a,
            u8_at_1e,
            u32_at_1f,
            u32_at_23,
        ) = struct.unpack_from("<IffffIfBII", payload, 2)
        return cls(
            char_id=char_id,
            pos_x=pos_x,
            pos_y=pos_y,
            pos_z=pos_z,
            f32_at_12=f32_at_12,
            u32_at_16=u32_at_16,
            f32_at_1a=f32_at_1a,
            u8_at_1e=u8_at_1e,
            u32_at_1f=u32_at_1f,
            u32_at_23=u32_at_23,
        )


@dataclass(frozen=True)
class SceneSyncAckRequest:
    """C2S 04 1a (2B): Client ack auto-sent upon S2C 02 0d 01 (0x1008112e)."""

    FAMILY: ClassVar[int] = 0x04
    COMMAND: ClassVar[int] = 0x1A
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "SceneSyncAckRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


# ---------------------------------------------------------------------------
# Statically closed packets — Family 0x07 (Main User Data / Naming / Sign)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MainUserDataCommand:
    """S2C 07 01 (60B): Main character profile (SODM::+0x20 0x101e28e0 -> UDM::+0x08 0x102647d0).

    Every single byte [0x00..0x3B] is directly consumed with zero gaps:
    - [0x02..0x05] u32_le char_id       -> SOD key & UDM+0xc4 (proven)
    - [0x06..0x25] char[32] char_name   -> SOD+0x34 & UDM+0xc8 (proven)
    - [0x26]       u8 sex               -> SOD+0x30 & UDM+0xe4 -> UpdateFakeCharacterSex (proven)
    - [0x27..0x28] u16_le u16_at_27     -> SOD+0x28 & UDM+0xe6 (exact width proven; label unconfirmed)
    - [0x29..0x2a] u16_le u16_at_29     -> UDM+0xe8 (zero-extended to u32)
    - [0x2b..0x2e] u32_le u32_at_2b     -> UDM+0xf0
    - [0x2f..0x32] u32_le u32_at_2f     -> UDM+0xf4
    - [0x33]       u8 anti_addiction    -> UDM+0x12c -> event 0x11e2 ege_UI_SwitchAnit (proven)
    - [0x34..0x37] u32_le u32_at_34     -> UDM+0x11c
    - [0x38..0x3b] u32_le u32_at_38     -> UDM+0xec
    """

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x01
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 60

    char_id: int
    char_name: str
    sex: int = SexType.MALE
    u16_at_27: int = 1
    u16_at_29: int = 0
    u32_at_2b: int = 0
    u32_at_2f: int = 0
    anti_addiction_flag: int = 0
    u32_at_34: int = 0
    u32_at_38: int = 0

    def encode(self) -> bytes:
        _check_u32("char_id", self.char_id)
        if self.sex not in (SexType.MALE, SexType.FEMALE):
            raise ProtocolEncodeError(
                f"MainUserDataCommand sex must be 1 (MALE) or 2 (FEMALE), got {self.sex}"
            )
        _check_u16("u16_at_27", self.u16_at_27)
        _check_u16("u16_at_29", self.u16_at_29)
        _check_u32("u32_at_2b", self.u32_at_2b)
        _check_u32("u32_at_2f", self.u32_at_2f)
        _check_u8("anti_addiction_flag", self.anti_addiction_flag)
        _check_u32("u32_at_34", self.u32_at_34)
        _check_u32("u32_at_38", self.u32_at_38)
        name_buf = encode_fixed_cstring(self.char_name, CHAR_NAME_BUFFER_SIZE, require_nul=True)
        return (
            struct.pack("<BBI", self.FAMILY, self.COMMAND, self.char_id)
            + name_buf
            + struct.pack(
                "<BHHIIBII",
                self.sex,
                self.u16_at_27,
                self.u16_at_29,
                self.u32_at_2b,
                self.u32_at_2f,
                self.anti_addiction_flag,
                self.u32_at_34,
                self.u32_at_38,
            )
        )

    @classmethod
    def decode(cls, payload: bytes) -> "MainUserDataCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        char_id = struct.unpack_from("<I", payload, 2)[0]
        char_name = decode_fixed_cstring(payload[6:38])
        (
            sex,
            u16_at_27,
            u16_at_29,
            u32_at_2b,
            u32_at_2f,
            anti_addiction_flag,
            u32_at_34,
            u32_at_38,
        ) = struct.unpack_from("<BHHIIBII", payload, 38)
        return cls(
            char_id=char_id,
            char_name=char_name,
            sex=sex,
            u16_at_27=u16_at_27,
            u16_at_29=u16_at_29,
            u32_at_2b=u32_at_2b,
            u32_at_2f=u32_at_2f,
            anti_addiction_flag=anti_addiction_flag,
            u32_at_34=u32_at_34,
            u32_at_38=u32_at_38,
        )


@dataclass(frozen=True)
class UserCombatStatsCommand:
    """S2C 07 03 (30B): 7 x u32_le role statistics (SODM::+0x24 -> UDM::0x10264e10).

    Proven formula usage in UDM vtable +0x60..+0x6c:
    - ratio_a = u32_at_02 / (u32_at_02 + u32_at_06)  (0x10265c20)
    - ratio_b = u32_at_12 / u32_at_0e                (0x10265ca0)
    Triggers event 0x10A5 (ege_UI_AppRoleInfo).
    """

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x03
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 30

    u32_at_02: int = 0  # UDM+0xfc
    u32_at_06: int = 0  # UDM+0x100
    u32_at_0a: int = 0  # UDM+0x104
    u32_at_0e: int = 0  # UDM+0x10c
    u32_at_12: int = 0  # UDM+0x108
    u32_at_16: int = 0  # UDM+0x110
    u32_at_1a: int = 0  # UDM+0x114

    def encode(self) -> bytes:
        vals = (
            self.u32_at_02,
            self.u32_at_06,
            self.u32_at_0a,
            self.u32_at_0e,
            self.u32_at_12,
            self.u32_at_16,
            self.u32_at_1a,
        )
        for idx, v in enumerate(vals):
            _check_u32(f"stat[{idx}]", v)
        return struct.pack("<BB7I", self.FAMILY, self.COMMAND, *vals)

    @classmethod
    def decode(cls, payload: bytes) -> "UserCombatStatsCommand":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        vals = struct.unpack_from("<7I", payload, 2)
        return cls(*vals)


@dataclass(frozen=True)
class SetRoleNameRequest:
    """C2S 07 22 (39B): Set/create or rename role name (Lua LoginCreate @ 0x10044820)."""

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x22
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 39

    op_type: int
    param: int
    name: str

    def encode(self) -> bytes:
        _check_u8("op_type", self.op_type)
        _check_u32("param", self.param)
        name_buf = encode_fixed_cstring(self.name, CHAR_NAME_BUFFER_SIZE, require_nul=True)
        return struct.pack("<BBBI", self.FAMILY, self.COMMAND, self.op_type, self.param) + name_buf

    @classmethod
    def decode(cls, payload: bytes) -> "SetRoleNameRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        op_type, param = struct.unpack_from("<BI", payload, 2)
        name = decode_fixed_cstring(payload[7:39])
        return cls(op_type=op_type, param=param, name=name)


@dataclass(frozen=True)
class SetRoleNameResponse:
    """S2C 07 23 (4B): Role name validation result (GamePro_Base::FUN_100811b0 @ 0x10081d72)."""

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x23
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 4

    op_type: int
    status: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBB",
            self.FAMILY,
            self.COMMAND,
            _check_u8("op_type", self.op_type),
            _check_u8("status", self.status),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "SetRoleNameResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(op_type=payload[2], status=payload[3])


@dataclass(frozen=True)
class QueryDailySignRequest:
    """C2S 07 60 (2B): Query daily login sign state (GamePro_Square::Enter -> 0x100ae790)."""

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x60
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "QueryDailySignRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


@dataclass(frozen=True)
class DailySignStateResponse:
    """S2C 07 62 (5B): Daily login sign reward state (FUN_100811b0 @ 0x10081f5f)."""

    FAMILY: ClassVar[int] = 0x07
    COMMAND: ClassVar[int] = 0x62
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 5

    sign_days: int = 0
    signed_today: int = 0
    u8_at_04: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBBB",
            self.FAMILY,
            self.COMMAND,
            _check_u8("sign_days", self.sign_days),
            _check_u8("signed_today", self.signed_today),
            _check_u8("u8_at_04", self.u8_at_04),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "DailySignStateResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(sign_days=payload[2], signed_today=payload[3], u8_at_04=payload[4])


# ---------------------------------------------------------------------------
# Statically closed packets — Family 0x0e (Hall Room Actions & Empty Room List)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CreateRoomErrorResponse:
    """S2C 0e 01 (3B): Create room failure (GamePro_Hall::FUN_100c25f0 @ 0x100c2651)."""

    FAMILY: ClassVar[int] = 0x0E
    COMMAND: ClassVar[int] = 0x01
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 3

    error_code: int

    def encode(self) -> bytes:
        return struct.pack("<BBB", self.FAMILY, self.COMMAND, _check_u8("error_code", self.error_code))

    @classmethod
    def decode(cls, payload: bytes) -> "CreateRoomErrorResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls(error_code=payload[2])


@dataclass(frozen=True)
class EnterRoomRequest:
    """C2S 0e 02 (7 + pw_len B): Enter room (GamePro_Hall 0x100c18ec & NetWorkService 0x100d2685)."""

    FAMILY: ClassVar[int] = 0x0E
    COMMAND: ClassVar[int] = 0x02
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    MIN_LENGTH: ClassVar[int] = 7

    room_id: int
    password: bytes = b""

    def encode(self) -> bytes:
        _check_u32("room_id", self.room_id)
        if len(self.password) > 0xFF:
            raise ProtocolEncodeError(f"password length {len(self.password)} exceeds u8 max 255")
        return (
            struct.pack("<BBIB", self.FAMILY, self.COMMAND, self.room_id, len(self.password))
            + self.password
        )

    @classmethod
    def decode(cls, payload: bytes) -> "EnterRoomRequest":
        if len(payload) < cls.MIN_LENGTH:
            raise ProtocolDecodeError(
                f"EnterRoomRequest requires >= {cls.MIN_LENGTH}B, got {len(payload)}B"
            )
        if payload[0] != cls.FAMILY or payload[1] != cls.COMMAND:
            raise ProtocolDecodeError(
                f"EnterRoomRequest header mismatch: {payload[0]:02x} {payload[1]:02x}"
            )
        room_id, pw_len = struct.unpack_from("<IB", payload, 2)
        expected = 7 + pw_len
        if len(payload) != expected:
            raise ProtocolDecodeError(
                f"EnterRoomRequest pw_len={pw_len} requires {expected}B, got {len(payload)}B"
            )
        return cls(room_id=room_id, password=bytes(payload[7:expected]))


@dataclass(frozen=True)
class EnterRoomErrorResponse:
    """S2C 0e 04 (7B): Enter room failure (GamePro_Hall::FUN_100c25f0 @ 0x100c2674)."""

    FAMILY: ClassVar[int] = 0x0E
    COMMAND: ClassVar[int] = 0x04
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 7

    room_id: int
    error_code: int

    def encode(self) -> bytes:
        _check_u32("room_id", self.room_id)
        _check_u8("error_code", self.error_code)
        return struct.pack("<BBIB", self.FAMILY, self.COMMAND, self.room_id, self.error_code)

    @classmethod
    def decode(cls, payload: bytes) -> "EnterRoomErrorResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        room_id, error_code = struct.unpack_from("<IB", payload, 2)
        return cls(room_id=room_id, error_code=error_code)


@dataclass(frozen=True)
class EmptyRoomListResponse:
    """S2C 0e 06 (6B, count=0): Closed empty Hall room list (RoomManager @ 0x1002f8d8).

    Only the 6-byte header with ``count == 0`` is statically closed without unread
    entry gaps. Non-empty ``0e 06`` payloads (each entry is 0x33 bytes with 7 unread
    bytes in ``0x100300a0``) are treated as partial/unverified skeleton records so
    no unverified room-entry bytes are fabricated.
    """

    FAMILY: ClassVar[int] = 0x0E
    COMMAND: ClassVar[int] = 0x06
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.S2C
    EXACT_LENGTH: ClassVar[int] = 6

    game_mode: int = 0
    append_flag: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBBH",
            self.FAMILY,
            self.COMMAND,
            _check_u8("game_mode", self.game_mode),
            _check_u8("append_flag", self.append_flag),
            0,
        )

    @classmethod
    def decode(cls, payload: bytes) -> "EmptyRoomListResponse":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        game_mode, append_flag, count = struct.unpack_from("<BBH", payload, 2)
        if count != 0:
            raise ProtocolDecodeError(
                f"EmptyRoomListResponse only accepts count=0, got count={count}"
            )
        return cls(game_mode=game_mode, append_flag=append_flag)


@dataclass(frozen=True)
class FastSelectRoomRequest:
    """C2S 0e 0e (2B): Quick-join room request (GamePro_Hall::FastSelectRoom @ 0x100c19e0)."""

    FAMILY: ClassVar[int] = 0x0E
    COMMAND: ClassVar[int] = 0x0E
    DIRECTION: ClassVar[PacketDirection] = PacketDirection.C2S
    EXACT_LENGTH: ClassVar[int] = 2

    def encode(self) -> bytes:
        return bytes((self.FAMILY, self.COMMAND))

    @classmethod
    def decode(cls, payload: bytes) -> "FastSelectRoomRequest":
        _check_header_and_exact_len(
            payload, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        return cls()


# ---------------------------------------------------------------------------
# Safe unknown / partially-recovered packet skeleton & registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PartialPacketSpec:
    """Metadata-only skeleton for partially analyzed packets (never fabricated)."""

    direction: PacketDirection
    family: int
    command: int
    name: str
    handler_va: str
    known_prefix_note: str


SKELETON_PACKET_SPECS: Mapping[Tuple[PacketDirection, int, int], PartialPacketSpec] = {
    (PacketDirection.S2C, 0x04, 0x14): PartialPacketSpec(
        direction=PacketDirection.S2C,
        family=0x04,
        command=0x14,
        name="IntoSceneCommand (skeleton)",
        handler_va="0x1008245e",
        known_prefix_note="u16_le map_id at +2, u8 scene_type at +4; tableGameMap & PrepareRoom/Main prerequisites unclosed",
    ),
    (PacketDirection.S2C, 0x07, 0x61): PartialPacketSpec(
        direction=PacketDirection.S2C,
        family=0x07,
        command=0x61,
        name="UserDailyDataProtobuf (skeleton)",
        handler_va="0x100683e0",
        known_prefix_note="u16_le proto_len at +2, followed by command.userdata.UserDailyData protobuf bytes",
    ),
    (PacketDirection.C2S, 0x0E, 0x00): PartialPacketSpec(
        direction=PacketDirection.C2S,
        family=0x0E,
        command=0x00,
        name="CreateRoomRequest (skeleton)",
        handler_va="0x100c0c00..0x100c12ef",
        known_prefix_note="0x51 (81B) payload; game_mode at +2 and map/round fields partially recovered",
    ),
    (PacketDirection.S2C, 0x0E, 0x06): PartialPacketSpec(
        direction=PacketDirection.S2C,
        family=0x0E,
        command=0x06,
        name="RoomListNonEmpty (skeleton)",
        handler_va="0x1002f8d8 / 0x100300a0",
        known_prefix_note="6B header + count * 0x33B entries; 7 unread bytes per entry (+0x24, +0x2b..+0x2f, +0x32)",
    ),
    (PacketDirection.S2C, 0x0E, 0x2A): PartialPacketSpec(
        direction=PacketDirection.S2C,
        family=0x0E,
        command=0x2A,
        name="SendRoomPrepareData (skeleton)",
        handler_va="0x100b18e0",
        known_prefix_note="19B header + u8 player_count at +0x12 * 0x46B entries; entry fields unclosed",
    ),
}


@dataclass(frozen=True)
class UnknownPostAuthPacket:
    """Safe wrapper for unknown or non-closed packets (logs without fabricating)."""

    direction: PacketDirection
    family: int
    command: int
    raw_payload: bytes
    skeleton_spec: Optional[PartialPacketSpec] = None
    note: str = "unrecognized_or_unclosed"

    def format_log_line(self) -> str:
        dir_label = "C2S" if self.direction == PacketDirection.C2S else "S2C"
        skeleton_info = (
            f" skeleton={self.skeleton_spec.name}@{self.skeleton_spec.handler_va}"
            if self.skeleton_spec is not None
            else ""
        )
        preview = self.raw_payload[:32].hex()
        suffix = "..." if len(self.raw_payload) > 32 else ""
        return (
            f"[UNCLOSED {dir_label}] fam=0x{self.family:02x} cmd=0x{self.command:02x} "
            f"len={len(self.raw_payload)} note={self.note}{skeleton_info} hex={preview}{suffix}"
        )


PostAuthPacket = Union[
    GatewayLoginRequest,
    GatewayLoginErrorResponse,
    GatewayLoginSuccessResponse,
    EnterSquareRequest,
    EnterSquareCommand,
    EnterHallRequest,
    EnterHallCommand,
    ReturnToLoginRequest,
    ServerTimeSyncCommand,
    SceneSyncFinishCommand,
    DisconnectNotifyRequest,
    CharListRequest,
    CharListResponse,
    CreateCharRequest,
    CreateCharResponse,
    SelectCharRequest,
    ScenePlayerPosCommand,
    SceneSyncAckRequest,
    MainUserDataCommand,
    UserCombatStatsCommand,
    SetRoleNameRequest,
    SetRoleNameResponse,
    QueryDailySignRequest,
    DailySignStateResponse,
    CreateRoomErrorResponse,
    EnterRoomRequest,
    EnterRoomErrorResponse,
    EmptyRoomListResponse,
    FastSelectRoomRequest,
]

CLOSED_PACKET_TYPES: Tuple[Type[PostAuthPacket], ...] = (
    GatewayLoginRequest,
    GatewayLoginErrorResponse,
    GatewayLoginSuccessResponse,
    EnterSquareRequest,
    EnterSquareCommand,
    EnterHallRequest,
    EnterHallCommand,
    ReturnToLoginRequest,
    ServerTimeSyncCommand,
    SceneSyncFinishCommand,
    DisconnectNotifyRequest,
    CharListRequest,
    CharListResponse,
    CreateCharRequest,
    CreateCharResponse,
    SelectCharRequest,
    ScenePlayerPosCommand,
    SceneSyncAckRequest,
    MainUserDataCommand,
    UserCombatStatsCommand,
    SetRoleNameRequest,
    SetRoleNameResponse,
    QueryDailySignRequest,
    DailySignStateResponse,
    CreateRoomErrorResponse,
    EnterRoomRequest,
    EnterRoomErrorResponse,
    EmptyRoomListResponse,
    FastSelectRoomRequest,
)

PACKET_REGISTRY: Dict[Tuple[PacketDirection, int, int], Type[PostAuthPacket]] = {
    (cls.DIRECTION, cls.FAMILY, cls.COMMAND): cls for cls in CLOSED_PACKET_TYPES
}


def decode_packet(
    payload: bytes,
    direction: PacketDirection,
    *,
    logger: Optional[logging.Logger] = None,
) -> Union[PostAuthPacket, UnknownPostAuthPacket]:
    """Decode a raw payload for ``direction``.

    - Statically closed commands are parsed strictly (raising ``ProtocolDecodeError``
      if truncated or malformed).
    - Non-empty ``S2C 0e 06`` and any unknown/skeleton command are returned as
      ``UnknownPostAuthPacket`` and safely logged without fabricating state.
    """
    if len(payload) < 2:
        raise ProtocolDecodeError(
            f"packet payload must be >= 2 bytes (family + command), got {len(payload)}B"
        )
    family = payload[0]
    command = payload[1]
    key = (direction, family, command)

    # Special case: S2C 0e 06 is statically closed ONLY when count == 0 (6B).
    if key == (PacketDirection.S2C, 0x0E, 0x06):
        if len(payload) < 6:
            raise ProtocolDecodeError(
                f"S2C 0e 06 requires >= 6B header, got {len(payload)}B"
            )
        count = struct.unpack_from("<H", payload, 4)[0]
        if count == 0:
            return EmptyRoomListResponse.decode(payload)
        unknown = UnknownPostAuthPacket(
            direction=direction,
            family=family,
            command=command,
            raw_payload=bytes(payload),
            skeleton_spec=SKELETON_PACKET_SPECS.get(key),
            note=f"non_empty_room_list_unclosed(count={count})",
        )
        if logger is not None:
            logger.info(unknown.format_log_line())
        return unknown

    pkt_cls = PACKET_REGISTRY.get(key)
    if pkt_cls is not None:
        return pkt_cls.decode(payload)

    note = "baseline_invalid_02_01_ignored_by_client" if key == (PacketDirection.S2C, 0x02, 0x01) else "unrecognized_or_unclosed"
    unknown = UnknownPostAuthPacket(
        direction=direction,
        family=family,
        command=command,
        raw_payload=bytes(payload),
        skeleton_spec=SKELETON_PACKET_SPECS.get(key),
        note=note,
    )
    if logger is not None:
        logger.info(unknown.format_log_line())
    return unknown


# ---------------------------------------------------------------------------
# Minimal post-auth server state machine (strictly closed transitions only)
# ---------------------------------------------------------------------------

class PostAuthPhase(IntEnum):
    """Server-side tracking of verified post-stage-2 client progression."""

    AWAITING_GATEWAY_LOGIN = 0
    AWAITING_CHAR_LIST = 1
    CHAR_CREATE = 2
    CHAR_SELECT = 3
    SQUARE = 4
    HALL = 5
    DISCONNECTED = 6
    PREPARE_ROOM = 7
    BATTLE_LOADING = 8
    BATTLE = 9


@dataclass
class CharacterRecord:
    """Minimal account character state used by the synthetic server state machine."""

    char_id: int
    char_name: str
    sex: int = SexType.MALE
    level: int = 1


@dataclass
class PostAuthSessionMachine:
    """Minimal pure-logic server state machine for post-auth progression.

    Supports both proven branches after ``C2S 02 01``:
    1) No-char branch: ``02 01 -> 02 03 -> 03 0a -> 03 01(num=0) -> [03 02 -> 03 03(0) -> 03 0a] -> 03 01(num=1) -> 03 06 -> Hall/Square``
    2) Existing-char branch: ``02 01 -> 02 03 -> 03 0a -> 03 01(num=1) -> 03 06 -> Hall/Square``

    Never fabricates replies for unknown or non-closed packets.
    """

    target_landing: GameProcType = GameProcType.HALL
    character: Optional[CharacterRecord] = None
    default_char_id: int = 10001
    default_char_name: str = "Hero001"
    server_time_ms: int = 1700000000000
    send_combat_stats: bool = True
    phase: PostAuthPhase = PostAuthPhase.AWAITING_GATEWAY_LOGIN
    scene_sync_acked: bool = False
    unknown_packets: List[UnknownPostAuthPacket] = field(default_factory=list)
    logger: Optional[logging.Logger] = None

    def handle_c2s_payload(self, payload: bytes) -> List[PostAuthPacket]:
        """Process one decoded C2S payload and return S2C packets to send."""
        pkt = decode_packet(payload, PacketDirection.C2S, logger=self.logger)
        if isinstance(pkt, UnknownPostAuthPacket):
            self.unknown_packets.append(pkt)
            return []

        if isinstance(pkt, GatewayLoginRequest):
            if pkt.magic != GATEWAY_LOGIN_MAGIC:
                return [GatewayLoginErrorResponse(error_code=GatewayLoginErrorCode.ERR_0_UI_1A)]
            self.phase = PostAuthPhase.AWAITING_CHAR_LIST
            return [GatewayLoginSuccessResponse(server_time_ms=self.server_time_ms)]

        if isinstance(pkt, CharListRequest):
            if self.character is None:
                self.phase = PostAuthPhase.CHAR_CREATE
                return [CharListResponse(entries=())]
            self.phase = PostAuthPhase.CHAR_SELECT
            entry = CharListEntry(
                char_id=self.character.char_id,
                char_name=self.character.char_name,
                byte_36=self.character.sex,
            )
            return [CharListResponse(entries=(entry,))]

        if isinstance(pkt, CreateCharRequest):
            if self.phase != PostAuthPhase.CHAR_CREATE:
                return [CreateCharResponse(status=CreateCharStatus.NAME_ERR_22)]
            if self.character is None:
                self.character = CharacterRecord(
                    char_id=self.default_char_id,
                    char_name=self.default_char_name,
                    sex=pkt.sex,
                )
            else:
                self.character.sex = pkt.sex
            # Client on S2C 03 03 00 immediately sends C2S 03 0a and switches to CharSelect
            self.phase = PostAuthPhase.AWAITING_CHAR_LIST
            return [CreateCharResponse(status=CreateCharStatus.OK)]

        if isinstance(pkt, SetRoleNameRequest):
            if not pkt.name or len(pkt.name.encode("gbk")) > 24:
                return [SetRoleNameResponse(op_type=pkt.op_type, status=3)]
            if self.character is None:
                self.character = CharacterRecord(
                    char_id=self.default_char_id,
                    char_name=pkt.name,
                    sex=SexType.MALE,
                )
            else:
                self.character.char_name = pkt.name
            return [SetRoleNameResponse(op_type=pkt.op_type, status=1)]

        if isinstance(pkt, SelectCharRequest):
            if self.character is None or pkt.char_id != self.character.char_id:
                return []
            replies: List[PostAuthPacket] = [
                MainUserDataCommand(
                    char_id=self.character.char_id,
                    char_name=self.character.char_name,
                    sex=self.character.sex,
                    u16_at_27=self.character.level,
                )
            ]
            if self.send_combat_stats:
                replies.append(UserCombatStatsCommand())
            if self.target_landing == GameProcType.SQUARE:
                replies.extend(self._build_enter_square_sequence())
            else:
                replies.extend(self._build_enter_hall_sequence())
            return replies

        if isinstance(pkt, EnterHallRequest):
            return self._build_enter_hall_sequence()

        if isinstance(pkt, EnterSquareRequest):
            return self._build_enter_square_sequence()

        if isinstance(pkt, QueryDailySignRequest):
            return [DailySignStateResponse(sign_days=0, signed_today=0, u8_at_04=0)]

        if isinstance(pkt, SceneSyncAckRequest):
            self.scene_sync_acked = True
            return []

        if isinstance(pkt, (ReturnToLoginRequest, DisconnectNotifyRequest)):
            self.phase = PostAuthPhase.DISCONNECTED
            return []

        # Closed C2S room requests (0e 02 / 0e 0e) require map/PrepareRoom packets
        # that are not statically closed yet; log safely and do not fabricate.
        unclosed = UnknownPostAuthPacket(
            direction=PacketDirection.C2S,
            family=pkt.FAMILY,
            command=pkt.COMMAND,
            raw_payload=bytes(payload),
            note="closed_request_but_downstream_room_transition_unclosed",
        )
        self.unknown_packets.append(unclosed)
        if self.logger is not None:
            self.logger.info(unclosed.format_log_line())
        return []

    def handle_c2s_frames(self, stream_bytes: bytes) -> bytes:
        """Convenience wire helper: decode framed C2S bytes and return framed S2C bytes."""
        decoder = FrameStreamDecoder()
        out = bytearray()
        for payload in decoder.feed(stream_bytes):
            for reply in self.handle_c2s_payload(payload):
                out.extend(encode_frame(reply.encode()))
        return bytes(out)

    def _build_enter_hall_sequence(self) -> List[PostAuthPacket]:
        self.phase = PostAuthPhase.HALL
        return [
            EnterHallCommand(),
            EmptyRoomListResponse(game_mode=0, append_flag=0),
            SceneSyncFinishCommand(load_data_type=SceneLoadDataType.HALL),
        ]

    def _build_enter_square_sequence(self) -> List[PostAuthPacket]:
        self.phase = PostAuthPhase.SQUARE
        self.scene_sync_acked = False
        char_id = self.character.char_id if self.character is not None else self.default_char_id
        return [
            EnterSquareCommand(init_flag=1),
            ScenePlayerPosCommand(char_id=char_id),
            SceneSyncFinishCommand(load_data_type=SceneLoadDataType.SQUARE_OR_SCENE),
        ]
