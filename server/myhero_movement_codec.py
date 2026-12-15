"""MyHero movement protocol codec: C2S 04/03 (29B) -> S2C 04/04 (33B) and
C2S 04/2c (32B) -> S2C 04/2d (36B).

Pure-data module (stdlib only, zero file/network I/O). Every wire offset,
numeric encoding rule, and dispatch fact is statically verified against the
unified legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_movement_protocol.py``.

Verified wire layouts (all multi-byte integers little-endian):

1. C2S ``0x04/0x03`` (exact 29 bytes, ``MainPlayer::StartMove`` flat ``0x10298470``
   and ``MainPlayer::StopMove`` ``0x1029909b``, ctor ``0x1029fc70``):
     - ``[0x00]``       u8       family = ``0x04``
     - ``[0x01]``       u8       command = ``0x03``
     - ``[0x02..0x0a]`` 3x3B     ``start_position`` (x, y, z) as fixed24
     - ``[0x0b..0x13]`` 3x3B     ``target_position`` (x, y, z) as fixed24
     - ``[0x14]``       u8       ``yaw`` (``(b / 256.0) * 2*pi - pi``)
     - ``[0x15..0x1c]`` u64 LE   ``timestamp_ms``

2. S2C ``0x04/0x04`` (exact 33 bytes, ``ActionManager`` ``0x10048dc1`` and
   ``SceneObjectDataManager::+0x40`` ``0x101e4e55``):
     - ``[0x00]``       u8       family = ``0x04``
     - ``[0x01]``       u8       command = ``0x04``
     - ``[0x02..0x05]`` u32 LE   authoritative ``char_id`` (``1..0xffffffff``)
     - ``[0x06..0x20]`` 27B      exact copy of C2S ``04/03`` body ``[0x02..0x1c]``

3. C2S ``0x04/0x2c`` (exact 32 bytes, ``MainPlayer::StartMove`` vertical ``0x102982a9``
   and ``MainPlayer::Jump`` ``0x10299c58``, ctor ``0x1029fd50``):
     - ``[0x00]``       u8       family = ``0x04``
     - ``[0x01]``       u8       command = ``0x2c``
     - ``[0x02..0x0a]`` 3x3B     ``start_position`` (x, y, z) as fixed24
     - ``[0x0b..0x0d]`` 3B       ``vertical_velocity`` as fixed24
     - ``[0x0e..0x16]`` 3x3B     ``target_position`` (x, y, z) as fixed24
     - ``[0x17]``       u8       ``yaw``
     - ``[0x18..0x1f]`` u64 LE   ``timestamp_ms``

4. S2C ``0x04/0x2d`` (exact 36 bytes, ``ActionManager`` ``0x100494be`` and
   ``SceneObjectDataManager::+0x40`` ``0x101e53f0``):
     - ``[0x00]``       u8       family = ``0x04``
     - ``[0x01]``       u8       command = ``0x2d``
     - ``[0x02..0x05]`` u32 LE   authoritative ``char_id`` (``1..0xffffffff``)
     - ``[0x06..0x23]`` 30B      exact copy of C2S ``04/2c`` body ``[0x02..0x1f]``

Proven fixed24 semantics (``0x10046740`` reader, ``0x10046790``/``0x100467a0`` writer):
   A 3-byte fixed24 value is ``(int16_le integer_part, uint8 frac_part)`` with
   sign-magnitude fractional semantics, NOT two's complement ``i16 + u8/256``:
     - Reader ``0x10046740`` checks ``test ax, ax; jle 0x1004676c``:
         * if ``i16 > 0``:  ``float(i16) + frac * (1.0 / 256.0)``
         * if ``i16 <= 0``: ``float(i16) - frac * (1.0 / 256.0)``
     - Writer ``0x100467a0`` compares ``x`` against ``0.0`` (``fcom; test ah, 0x41``):
         * ``i16 = trunc_toward_zero(x)`` via ``_ftol2_sse`` (``0x10379f30``)
         * if ``x > 0.0``:  ``frac = trunc((x - i16) * 256.0)`` (``0x1089ad20``)
         * if ``x <= 0.0``: ``frac = trunc((x - i16) * -256.0)`` (``0x1089ad38``)
   Client quirk: for ``0.0 < x < 1.0``, the writer emits ``i16=0, frac>0``,
   which the reader (``jle``) decodes as ``-frac/256.0``. Because
   ``encode_movement_response`` preserves ``request.raw_payload[2:]`` verbatim,
   no coordinate, yaw, or timestamp byte is altered or re-quantized.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass

MOVEMENT_FAMILY = 0x04

CMD_C2S_MOVE = 0x03
CMD_S2C_MOVE = 0x04
CMD_C2S_JUMP_MOVE = 0x2C
CMD_S2C_JUMP_MOVE = 0x2D

C2S_MOVE_LENGTH = 29
S2C_MOVE_LENGTH = 33
C2S_JUMP_MOVE_LENGTH = 32
S2C_JUMP_MOVE_LENGTH = 36

#: Exact IEEE-754 f64 constants read from EngineCore.dll.
FIXED24_SCALE_RECIP = 1.0 / 256.0  # 0x1089ad30
FIXED24_POS_SCALE = 256.0  # 0x1089ad20
FIXED24_NEG_SCALE = -256.0  # 0x1089ad38
YAW_TWO_PI = 6.2831854820251465  # 0x1089ad28 (float(2*pi) widened to f64)
YAW_PI = 3.1415927410125732  # 0x1085cf60 (float(pi) widened to f64)

_C2S_TO_S2C: dict[int, tuple[int, int]] = {
    CMD_C2S_MOVE: (CMD_S2C_MOVE, C2S_MOVE_LENGTH),
    CMD_C2S_JUMP_MOVE: (CMD_S2C_JUMP_MOVE, C2S_JUMP_MOVE_LENGTH),
}


class MovementCodecError(ValueError):
    """Raised when a movement frame, coordinate, or authoritative char_id is invalid."""


def _as_bytes(payload: bytes, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise MovementCodecError(f"{label} must be bytes-like, got {type(payload).__name__}")
    return bytes(payload)


def _check_char_id(char_id: int) -> int:
    if isinstance(char_id, bool) or not isinstance(char_id, int):
        raise MovementCodecError(f"char_id must be a true int, got {type(char_id).__name__}")
    if not 1 <= char_id <= 0xFFFFFFFF:
        raise MovementCodecError(f"char_id must be in 1..0xffffffff, got {char_id}")
    return char_id


def decode_fixed24(raw: bytes, offset: int = 0) -> float:
    """Decode one 3-byte client fixed24 value matching ``0x10046740`` exactly.

    ``raw[offset : offset + 2]`` is a signed 16-bit little-endian integer
    ``i16`` and ``raw[offset + 2]`` is an unsigned 8-bit fractional magnitude
    ``frac`` scaled by ``1/256``. Matches ``test ax, ax; jle 0x1004676c``:
    ``i16 + frac/256`` when ``i16 > 0``, and ``i16 - frac/256`` when ``i16 <= 0``.
    """
    buf = _as_bytes(raw, label="fixed24 buffer")
    if offset < 0 or offset + 3 > len(buf):
        raise MovementCodecError(
            f"fixed24 slice [{offset}:{offset + 3}] out of bounds for {len(buf)} bytes"
        )
    integer_part = struct.unpack_from("<h", buf, offset)[0]
    frac_byte = buf[offset + 2]
    frac = frac_byte * FIXED24_SCALE_RECIP
    if integer_part > 0:
        return float(integer_part) + frac
    return float(integer_part) - frac


def encode_fixed24_client(value: float) -> bytes:
    """Encode a float using the exact algorithm of client writer ``0x100467a0``.

    Provided for tests and diagnostics; ``encode_movement_response`` never
    re-encodes coordinates and instead preserves raw C2S body bytes verbatim.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MovementCodecError(f"fixed24 value must be a real number, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval):
        raise MovementCodecError(f"fixed24 value must be finite, got {value!r}")
    integer_part = int(fval)  # truncation toward zero, matching _ftol2_sse
    if not -32768 <= integer_part <= 32767:
        raise MovementCodecError(f"fixed24 integer part out of i16 range: {integer_part}")
    remainder = fval - float(integer_part)
    if fval > 0.0:
        frac_byte = int(remainder * FIXED24_POS_SCALE)
    else:
        frac_byte = int(remainder * FIXED24_NEG_SCALE)
    if not 0 <= frac_byte <= 0xFF:
        frac_byte &= 0xFF
    return struct.pack("<hB", integer_part, frac_byte)


def decode_yaw_radians(yaw_u8: int) -> float:
    """Decode a 1-byte wire yaw into radians matching ``0x10046840``."""
    if isinstance(yaw_u8, bool) or not isinstance(yaw_u8, int):
        raise MovementCodecError(f"yaw must be an int, got {type(yaw_u8).__name__}")
    if not 0 <= yaw_u8 <= 0xFF:
        raise MovementCodecError(f"yaw out of u8 range: {yaw_u8}")
    return (float(yaw_u8) * FIXED24_SCALE_RECIP) * YAW_TWO_PI - YAW_PI


def encode_yaw_u8_client(radians: float) -> int:
    """Encode radians to 1-byte wire yaw matching ``0x10046870``."""
    if isinstance(radians, bool) or not isinstance(radians, (int, float)):
        raise MovementCodecError(f"radians must be a real number, got {type(radians).__name__}")
    fval = float(radians)
    if not math.isfinite(fval):
        raise MovementCodecError(f"radians must be finite, got {radians!r}")
    return int(((fval + YAW_PI) / YAW_TWO_PI) * FIXED24_POS_SCALE) & 0xFF


def _decode_vec3_fixed24(raw: bytes, offset: int) -> tuple[float, float, float]:
    return (
        decode_fixed24(raw, offset),
        decode_fixed24(raw, offset + 3),
        decode_fixed24(raw, offset + 6),
    )


@dataclass(frozen=True)
class MovementRequest:
    """Decoded C2S movement request (``04/03`` 29B or ``04/2c`` 32B)."""

    command: int
    start_position: tuple[float, float, float]
    target_position: tuple[float, float, float]
    yaw: int
    timestamp_ms: int
    vertical_velocity: float | None
    raw_payload: bytes

    @property
    def is_jump(self) -> bool:
        return self.command == CMD_C2S_JUMP_MOVE

    @property
    def is_stop(self) -> bool:
        if self.command == CMD_C2S_MOVE and len(self.raw_payload) == C2S_MOVE_LENGTH:
            return self.raw_payload[2:11] == self.raw_payload[11:20]
        return False

    @property
    def yaw_radians(self) -> float:
        return decode_yaw_radians(self.yaw)

    def to_dict(self) -> dict:
        return {
            "family": MOVEMENT_FAMILY,
            "command": self.command,
            "command_hex": f"0x{self.command:02x}",
            "length": len(self.raw_payload),
            "start_position": list(self.start_position),
            "target_position": list(self.target_position),
            "yaw": self.yaw,
            "yaw_hex": f"0x{self.yaw:02x}",
            "yaw_radians": self.yaw_radians,
            "timestamp_ms": self.timestamp_ms,
            "vertical_velocity": self.vertical_velocity,
            "is_jump": self.is_jump,
            "is_stop": self.is_stop,
            "raw_hex": self.raw_payload.hex(),
        }


@dataclass(frozen=True)
class MovementResponse:
    """Decoded S2C movement broadcast (``04/04`` 33B or ``04/2d`` 36B)."""

    command: int
    char_id: int
    start_position: tuple[float, float, float]
    target_position: tuple[float, float, float]
    yaw: int
    timestamp_ms: int
    vertical_velocity: float | None
    raw_payload: bytes

    @property
    def is_jump(self) -> bool:
        return self.command == CMD_S2C_JUMP_MOVE

    @property
    def yaw_radians(self) -> float:
        return decode_yaw_radians(self.yaw)

    def to_dict(self) -> dict:
        return {
            "family": MOVEMENT_FAMILY,
            "command": self.command,
            "command_hex": f"0x{self.command:02x}",
            "length": len(self.raw_payload),
            "char_id": self.char_id,
            "start_position": list(self.start_position),
            "target_position": list(self.target_position),
            "yaw": self.yaw,
            "yaw_hex": f"0x{self.yaw:02x}",
            "yaw_radians": self.yaw_radians,
            "timestamp_ms": self.timestamp_ms,
            "vertical_velocity": self.vertical_velocity,
            "is_jump": self.is_jump,
            "raw_hex": self.raw_payload.hex(),
        }


def decode_movement_request(payload: bytes) -> MovementRequest:
    """Decode one C2S movement request (strictly ``04/03`` 29B or ``04/2c`` 32B)."""
    raw = _as_bytes(payload)
    if len(raw) < 2:
        raise MovementCodecError(f"movement request must be at least 2 bytes, got {len(raw)}")
    family, command = raw[0], raw[1]
    if family != MOVEMENT_FAMILY:
        raise MovementCodecError(
            f"unsupported family 0x{family:02x}; expected 0x{MOVEMENT_FAMILY:02x}"
        )
    if command == CMD_C2S_MOVE:
        if len(raw) != C2S_MOVE_LENGTH:
            raise MovementCodecError(
                f"C2S 04/03 must be exactly {C2S_MOVE_LENGTH} bytes, got {len(raw)}"
            )
        start_pos = _decode_vec3_fixed24(raw, 2)
        target_pos = _decode_vec3_fixed24(raw, 11)
        yaw = raw[20]
        timestamp_ms = struct.unpack_from("<Q", raw, 21)[0]
        return MovementRequest(
            command=command,
            start_position=start_pos,
            target_position=target_pos,
            yaw=yaw,
            timestamp_ms=timestamp_ms,
            vertical_velocity=None,
            raw_payload=raw,
        )
    if command == CMD_C2S_JUMP_MOVE:
        if len(raw) != C2S_JUMP_MOVE_LENGTH:
            raise MovementCodecError(
                f"C2S 04/2c must be exactly {C2S_JUMP_MOVE_LENGTH} bytes, got {len(raw)}"
            )
        start_pos = _decode_vec3_fixed24(raw, 2)
        vertical_velocity = decode_fixed24(raw, 11)
        target_pos = _decode_vec3_fixed24(raw, 14)
        yaw = raw[23]
        timestamp_ms = struct.unpack_from("<Q", raw, 24)[0]
        return MovementRequest(
            command=command,
            start_position=start_pos,
            target_position=target_pos,
            yaw=yaw,
            timestamp_ms=timestamp_ms,
            vertical_velocity=vertical_velocity,
            raw_payload=raw,
        )
    raise MovementCodecError(
        f"unsupported C2S movement command 0x{command:02x}; expected 0x03 or 0x2c"
    )


def encode_movement_response(request: MovementRequest, char_id: int) -> bytes:
    """Encode the closed-loop S2C movement broadcast for ``request``.

    Inserts the server-authoritative ``char_id`` (u32 LE, ``1..0xffffffff``)
    after the S2C ``04/04`` (33B) or ``04/2d`` (36B) header and copies
    ``request.raw_payload[2:]`` verbatim so fixed24 coordinates, yaw, and u64
    timestamp bytes are preserved with zero loss or drift. Never emits ``04/01``.
    """
    if not isinstance(request, MovementRequest):
        raise MovementCodecError(
            f"request must be a MovementRequest, got {type(request).__name__}"
        )
    validated_char_id = _check_char_id(char_id)
    mapping = _C2S_TO_S2C.get(request.command)
    if mapping is None:
        raise MovementCodecError(
            f"unsupported movement request command 0x{request.command:02x}; expected 0x03 or 0x2c"
        )
    s2c_command, expected_c2s_len = mapping
    raw = _as_bytes(request.raw_payload, label="request.raw_payload")
    if len(raw) != expected_c2s_len:
        raise MovementCodecError(
            f"request.raw_payload for 04/{request.command:02x} must be {expected_c2s_len} bytes, "
            f"got {len(raw)}"
        )
    if raw[0] != MOVEMENT_FAMILY or raw[1] != request.command:
        raise MovementCodecError(
            f"request.raw_payload header {raw[:2].hex()} does not match "
            f"04/{request.command:02x}"
        )
    return bytes((MOVEMENT_FAMILY, s2c_command)) + struct.pack("<I", validated_char_id) + raw[2:]


def decode_movement_response(payload: bytes) -> MovementResponse:
    """Decode one S2C movement broadcast (strictly ``04/04`` 33B or ``04/2d`` 36B)."""
    raw = _as_bytes(payload)
    if len(raw) < 2:
        raise MovementCodecError(f"movement response must be at least 2 bytes, got {len(raw)}")
    family, command = raw[0], raw[1]
    if family != MOVEMENT_FAMILY:
        raise MovementCodecError(
            f"unsupported family 0x{family:02x}; expected 0x{MOVEMENT_FAMILY:02x}"
        )
    if command == CMD_S2C_MOVE:
        if len(raw) != S2C_MOVE_LENGTH:
            raise MovementCodecError(
                f"S2C 04/04 must be exactly {S2C_MOVE_LENGTH} bytes, got {len(raw)}"
            )
        char_id = struct.unpack_from("<I", raw, 2)[0]
        start_pos = _decode_vec3_fixed24(raw, 6)
        target_pos = _decode_vec3_fixed24(raw, 15)
        yaw = raw[24]
        timestamp_ms = struct.unpack_from("<Q", raw, 25)[0]
        return MovementResponse(
            command=command,
            char_id=char_id,
            start_position=start_pos,
            target_position=target_pos,
            yaw=yaw,
            timestamp_ms=timestamp_ms,
            vertical_velocity=None,
            raw_payload=raw,
        )
    if command == CMD_S2C_JUMP_MOVE:
        if len(raw) != S2C_JUMP_MOVE_LENGTH:
            raise MovementCodecError(
                f"S2C 04/2d must be exactly {S2C_JUMP_MOVE_LENGTH} bytes, got {len(raw)}"
            )
        char_id = struct.unpack_from("<I", raw, 2)[0]
        start_pos = _decode_vec3_fixed24(raw, 6)
        vertical_velocity = decode_fixed24(raw, 15)
        target_pos = _decode_vec3_fixed24(raw, 18)
        yaw = raw[27]
        timestamp_ms = struct.unpack_from("<Q", raw, 28)[0]
        return MovementResponse(
            command=command,
            char_id=char_id,
            start_position=start_pos,
            target_position=target_pos,
            yaw=yaw,
            timestamp_ms=timestamp_ms,
            vertical_velocity=vertical_velocity,
            raw_payload=raw,
        )
    raise MovementCodecError(
        f"unsupported S2C movement command 0x{command:02x}; expected 0x04 or 0x2d"
    )
