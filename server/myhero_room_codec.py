"""Room family (0x0e) codec: C2S 0e/00 create-room request and S2C 0e/03 room info.

Scope is deliberately narrow. Only fields whose offset, width and byte order are
proven from EngineCore.dll instructions are decoded structurally. Everything the
client loads into the frame buffer without a proven semantic stays opaque and is
returned verbatim, because the real client frames contain uninitialised stack
residue in exactly those regions (see DEEPSEEK report, evidence E-0e00-05).

Provenance (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00,
image base 0x10000000):

  0e/00 builder      0x100c0c00..0x100c12ef
    0x100c0cd4  c6 84 24 2c 01 00 00 0e   mov byte [esp+0x12c],0x0e   wire[0]
    0x100c0cdc  c6 84 24 2d 01 00 00 00   mov byte [esp+0x12d],0x00   wire[1]
    0x100c12dc  88 8c 24 2e 01 00 00      mov [esp+0x12e],cl         wire[2]
    0x100c0d11  8d 94 24 37 01 00 00      lea edx,[esp+0x137]        wire+3   (esp-8)
    0x100c0d92  8d 84 24 57 01 00 00      lea eax,[esp+0x157]        wire+0x23(esp-8)
    0x100c0db5  66 89 84 24 6f 01 00 00   mov word  [esp+0x16f],ax   wire+0x43
    0x100c11c7  89 84 24 71 01 00 00      mov dword [esp+0x171],eax  wire+0x45
    0x100c11f7  89 84 24 75 01 00 00      mov dword [esp+0x175],eax  wire+0x49
    0x100c1180  88 84 24 7a 01 00 00      mov byte  [esp+0x17a],al   wire+0x4e
    0x100c109a  88 84 24 79 01 00 00      mov byte  [esp+0x179],al   wire+0x4d
    0x100c12b8  66 89 84 24 7b 01 00 00   mov word  [esp+0x17b],ax   wire+0x4f
    0x100c12e3  b9 51 00 00 00            mov ecx,0x51               length 81

  0e/03 reader       0x10082902 (dispatch: 0x10082893 cmd-3, byte table 0x10082f08,
                     dword table 0x10082ecc, group 0 -> 0x10082902)
    0x10082907  8b 4f 02                  mov ecx,[edi+2]            wire[2..5]
    0x1008290a  89 08                     mov [eax],ecx              room_id -> mgr+0x00
    0x10082917  8b 57 06                  mov edx,[edi+6]            wire[6..9]
    0x10082921  89 50 04                  mov [eax+4],edx            host -> mgr+0x04
    0x1008291a  8d 4f 0a                  lea ecx,[edi+0x0a]         wire+0x0a name
    0x1008290c  80 7f 2a 03               cmp byte [edi+0x2a],3      wire[0x2a]

There is no length validation anywhere in that dispatcher, so the codec is the
only place that can enforce frame sizes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterable

ROOM_FAMILY = 0x0E

CREATE_ROOM_COMMAND = 0x00
CREATE_ROOM_LENGTH = 81  # 0x51, proven by `mov ecx,0x51` at 0x100c12e3

ROOM_INFO_COMMAND = 0x03
ROOM_INFO_MIN_LENGTH = 43  # 0x2b: last field read by this proven handler is wire[0x2a]
ROOM_INFO_LENGTH = ROOM_INFO_MIN_LENGTH  # compatibility alias; not proof of every listener

#: GamePro_PrepareRoom branch in the 0e/03 reader (cmp byte [edi+0x2a],3 at 0x1008290c).
ROOM_TYPE_PREPARE = 3

_NAME_SIZE = 32  # sprintf_s(dst, 0x20, "%s", str) at 0x100c0d1b / 0x100c0d9c

# wire offsets inside the 81 byte create-room frame
_CREATE_NAME_OFFSET = 3
_CREATE_NAME_END = _CREATE_NAME_OFFSET + _NAME_SIZE  # 0x23
_CREATE_TEXT_B_OFFSET = _CREATE_NAME_END  # 0x23
_CREATE_TEXT_B_END = _CREATE_TEXT_B_OFFSET + _NAME_SIZE  # 0x43
_CREATE_TAIL_OFFSET = _CREATE_TEXT_B_END  # 0x43
_CREATE_TAIL_SIZE = CREATE_ROOM_LENGTH - _CREATE_TAIL_OFFSET  # 14

# wire offsets inside the 43 byte 0e/03 room info frame
_INFO_ROOM_ID_OFFSET = 2
_INFO_HOST_ID_OFFSET = 6
_INFO_NAME_OFFSET = 0x0A
_INFO_ROOM_TYPE_OFFSET = 0x2A


class RoomCodecError(ValueError):
    """Raised when a frame cannot be decoded without guessing."""


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _cstring(raw: bytes) -> bytes:
    end = raw.find(b"\x00")
    return raw if end < 0 else raw[:end]


def encode_cstring(text: str, size: int, *, allow_truncate: bool = False) -> bytes:
    """Encode a NUL terminated UTF-8 string into a fixed ``size`` byte field.

    The client uses ``sprintf_s(dst, 0x20, "%s", ...)`` for this fixed buffer.
    This encoder rejects an oversized name by default. Explicit truncation keeps
    the longest complete UTF-8 prefix, never a partial codepoint.
    """
    if size < 1:
        raise RoomCodecError("field size must be >= 1")
    encoded = text.encode("utf-8")
    limit = size - 1
    if len(encoded) > limit:
        if not allow_truncate:
            raise RoomCodecError(
                f"text needs {len(encoded)} bytes, field only holds {limit}"
            )
        encoded = encoded[:limit].decode("utf-8", errors="ignore").encode("utf-8")
    return encoded + b"\x00" * (size - len(encoded))


def decode_cstring(raw: bytes) -> str:
    return _cstring(raw).decode("utf-8", "surrogateescape")


@dataclass(frozen=True)
class CreateRoomRequest:
    """C2S 0e/00, exactly 81 bytes.

    ``tail_raw`` covers wire[0x43..0x50]. Its sub fields are proven by width and
    byte order but only partially by meaning, so they are exposed as views over
    the preserved bytes instead of being modelled as required semantics.
    """

    game_mode: int
    room_name: str
    text_field_b_raw: bytes
    tail_raw: bytes
    raw: bytes = field(repr=False)

    # --- typed views over the proven widths inside tail_raw -----------------
    @property
    def u16_at_0x43(self) -> int:
        return _u16(self.tail_raw, 0)

    @property
    def team_life_u32(self) -> int:
        """wire[0x45..0x48]; value of the map team life config (see error string)."""
        return _u32(self.tail_raw, 2)

    @property
    def round_count_u32(self) -> int:
        """wire[0x49..0x4c]; zombie mode map round count config."""
        return _u32(self.tail_raw, 6)

    @property
    def u8_at_0x4d(self) -> int:
        return self.tail_raw[10]

    @property
    def u8_at_0x4e(self) -> int:
        return self.tail_raw[11]

    @property
    def u16_at_0x4f(self) -> int:
        return _u16(self.tail_raw, 12)

    @property
    def text_field_b(self) -> str:
        return decode_cstring(self.text_field_b_raw)

    def to_dict(self) -> dict:
        return {
            "family": ROOM_FAMILY,
            "command": CREATE_ROOM_COMMAND,
            "length": len(self.raw),
            "game_mode": self.game_mode,
            "room_name": self.room_name,
            "text_field_b_raw_hex": self.text_field_b_raw.hex(),
            "text_field_b_text": self.text_field_b,
            "tail_raw_hex": self.tail_raw.hex(),
            "u16_at_0x43": self.u16_at_0x43,
            "team_life_u32": self.team_life_u32,
            "round_count_u32": self.round_count_u32,
            "u8_at_0x4d": self.u8_at_0x4d,
            "u8_at_0x4e": self.u8_at_0x4e,
            "u16_at_0x4f": self.u16_at_0x4f,
        }


def decode_create_room_request(frame: bytes) -> CreateRoomRequest:
    if len(frame) != CREATE_ROOM_LENGTH:
        raise RoomCodecError(
            f"create-room frame must be {CREATE_ROOM_LENGTH} bytes, got {len(frame)}"
        )
    if frame[0] != ROOM_FAMILY:
        raise RoomCodecError(f"family must be 0x0e, got 0x{frame[0]:02x}")
    if frame[1] != CREATE_ROOM_COMMAND:
        raise RoomCodecError(f"command must be 0x00, got 0x{frame[1]:02x}")

    name_raw = frame[_CREATE_NAME_OFFSET:_CREATE_NAME_END]
    terminator = name_raw.find(b"\x00")
    if terminator < 0:
        raise RoomCodecError(
            "room name region 0x03..0x22 has no NUL terminator; the client always "
            "terminates it with sprintf_s, so this frame is malformed"
        )
    if terminator == 0:
        raise RoomCodecError("room name is empty; the client rejects that before send")
    try:
        room_name = name_raw[:terminator].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoomCodecError(f"room name is not valid UTF-8: {exc}") from exc

    return CreateRoomRequest(
        game_mode=frame[2],
        room_name=room_name,
        text_field_b_raw=frame[_CREATE_TEXT_B_OFFSET:_CREATE_TEXT_B_END],
        tail_raw=frame[_CREATE_TAIL_OFFSET:],
        raw=bytes(frame),
    )


@dataclass(frozen=True)
class RoomInfo:
    room_id: int
    host_char_id: int
    room_name: str
    room_type: int
    trailing: bytes = b""
    raw: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict:
        return {
            "family": ROOM_FAMILY,
            "command": ROOM_INFO_COMMAND,
            "length": len(self.raw),
            "room_id": self.room_id,
            "host_char_id": self.host_char_id,
            "room_name": self.room_name,
            "room_type": self.room_type,
            "trailing_hex": self.trailing.hex(),
        }


def encode_room_info(
    room_id: int,
    host_char_id: int,
    room_name: str,
    room_type: int = 0,
    *,
    trailing: bytes = b"",
    allow_truncate: bool = False,
) -> bytes:
    """Build S2C 0e/03.

    The client reads room_id[2..5], host_char_id[6..9], a NUL terminated UTF-8
    name at [0x0a] and room_type at [0x2a]; the name therefore owns 32 bytes and
    the shortest frame the client can read is 43 bytes. ``trailing`` exists only
    so a caller can keep bytes it observed but that this codec does not model.
    """
    if not 0 <= room_id <= 0xFFFFFFFF:
        raise RoomCodecError("room_id out of u32 range")
    if not 0 <= host_char_id <= 0xFFFFFFFF:
        raise RoomCodecError("host_char_id out of u32 range")
    if not 0 <= room_type <= 0xFF:
        raise RoomCodecError("room_type out of u8 range")
    body = bytearray(ROOM_INFO_LENGTH)
    body[0] = ROOM_FAMILY
    body[1] = ROOM_INFO_COMMAND
    struct.pack_into("<I", body, _INFO_ROOM_ID_OFFSET, room_id)
    struct.pack_into("<I", body, _INFO_HOST_ID_OFFSET, host_char_id)
    body[_INFO_NAME_OFFSET:_INFO_ROOM_TYPE_OFFSET] = encode_cstring(
        room_name, _NAME_SIZE, allow_truncate=allow_truncate
    )
    body[_INFO_ROOM_TYPE_OFFSET] = room_type
    return bytes(body) + bytes(trailing)


def decode_room_info(frame: bytes, *, allow_longer: bool = False) -> RoomInfo:
    if len(frame) < ROOM_INFO_LENGTH:
        raise RoomCodecError(
            f"room info frame must be at least {ROOM_INFO_LENGTH} bytes, got {len(frame)}"
        )
    if len(frame) > ROOM_INFO_LENGTH and not allow_longer:
        raise RoomCodecError(
            f"room info frame is {len(frame)} bytes; pass allow_longer=True to keep "
            f"the extra {len(frame) - ROOM_INFO_LENGTH} bytes as opaque trailing data"
        )
    if frame[0] != ROOM_FAMILY:
        raise RoomCodecError(f"family must be 0x0e, got 0x{frame[0]:02x}")
    if frame[1] != ROOM_INFO_COMMAND:
        raise RoomCodecError(f"command must be 0x03, got 0x{frame[1]:02x}")
    name_raw = frame[_INFO_NAME_OFFSET:_INFO_ROOM_TYPE_OFFSET]
    try:
        room_name = _cstring(name_raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RoomCodecError(f"room name is not valid UTF-8: {exc}") from exc
    return RoomInfo(
        room_id=_u32(frame, _INFO_ROOM_ID_OFFSET),
        host_char_id=_u32(frame, _INFO_HOST_ID_OFFSET),
        room_name=room_name,
        room_type=frame[_INFO_ROOM_TYPE_OFFSET],
        trailing=bytes(frame[ROOM_INFO_LENGTH:]),
        raw=bytes(frame),
    )


@dataclass(frozen=True)
class UnknownRoomPacket:
    """Any 0x0e frame this codec does not model. Bytes are never rewritten."""

    command: int
    payload: bytes
    raw: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict:
        return {
            "family": ROOM_FAMILY,
            "command": self.command,
            "length": len(self.raw),
            "payload_hex": self.payload.hex(),
            "recognized": False,
        }


def decode_room_frame(frame: bytes) -> CreateRoomRequest | RoomInfo | UnknownRoomPacket:
    """Dispatch a single 0x0e frame, preserving anything not modelled."""
    if not frame:
        raise RoomCodecError("empty frame")
    if frame[0] != ROOM_FAMILY:
        raise RoomCodecError(f"family must be 0x0e, got 0x{frame[0]:02x}")
    if len(frame) < 2:
        raise RoomCodecError("0x0e frame needs a command byte")
    command = frame[1]
    if command == CREATE_ROOM_COMMAND:
        return decode_create_room_request(frame)
    if command == ROOM_INFO_COMMAND:
        return decode_room_info(frame, allow_longer=True)
    return UnknownRoomPacket(command=command, payload=bytes(frame[2:]), raw=bytes(frame))


def iter_room_frames(frames: Iterable[bytes]) -> list:
    return [decode_room_frame(frame) for frame in frames]
