"""MagicBox (Lottery) wire protocol codec for Family ``0x07``.

Every wire layout below is statically verified against ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``):
- C2S ``07/30`` (3B): ``07 30 00`` open MagicBox window
- C2S ``07/31`` (3B): ``07 31 <u8 reason>`` close MagicBox window (0=manual, 1/2=scene switch)
- C2S ``07/25`` (4B @ ``0x10072e80``): ``07 25 <u16_le cost_item_id>`` (0=free, 0x817=2071, 0x818=2072)
- C2S ``07/26`` (3B @ ``0x10072d10``): ``07 26 <u8 grid_index>`` open one grid cell (0-based)
- S2C ``07/24`` (4B @ ``0x100727c0``): ``07 24 <u16_le free_refresh_count>``
- S2C ``07/27`` (``8 + pb_len`` @ ``0x10072470``): ``07 27 <u32_le open_cost> <u16_le pb_len> <LotteryGridData>``
- S2C ``07/28`` (``5 + pb_len`` @ ``0x100723e0``): ``07 28 <u8 mode> <u16_le pb_len> <LotteryAllGridData>``
"""
from __future__ import annotations

import struct

try:
    from server.myhero_proto_codec import LotteryAllGridDataProto, LotteryGridDataProto
except ModuleNotFoundError:
    from myhero_proto_codec import LotteryAllGridDataProto, LotteryGridDataProto  # type: ignore[no-redef]

MAGICBOX_REQUIRED_LEVEL = 10
_GRID_COUNTS = {1: 9, 2: 16, 3: 20}
REFRESH_COST_ITEM_TO_QUALITY = {
    0: 1,       # Free refresh -> Quality 1 (9 grids)
    0x0817: 2,  # Item 2071 (魔晶) -> Quality 2 (16 grids)
    0x0818: 3,  # Item 2072 (魔源) -> Quality 3 (20 grids)
}


class MagicBoxCodecError(ValueError):
    pass


def _u32(value: int) -> int:
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise MagicBoxCodecError('protobuf value must be a u32 integer')
    return value


def _varint(value: int) -> bytes:
    value = _u32(value)
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def encode_magicbox_initialization(
    *,
    quality: int = 1,
    open_grid_cost: int = 0,
    mode: int = 0,
    opened_grids: tuple[LotteryGridDataProto, ...] = (),
) -> bytes:
    """Encode S2C ``07/28`` (``mode=0`` init/open, ``mode=1`` refresh, ``mode=3`` reveal)."""
    if type(quality) is not int or quality not in _GRID_COUNTS:
        raise MagicBoxCodecError('quality must be 1, 2 or 3')
    if type(mode) is not int or mode not in (0, 1, 3):
        raise MagicBoxCodecError('mode must be 0, 1 or 3')
    _u32(open_grid_cost)
    if not opened_grids:
        # Preserve exact minimal wire encoding for empty unopened boards.
        proto = b'\x08' + _varint(quality) + b'\x10' + _varint(_GRID_COUNTS[quality])
        proto += b'\x30' + _varint(open_grid_cost)
    else:
        proto = LotteryAllGridDataProto(
            quality=quality,
            grid_num=_GRID_COUNTS[quality],
            open_grid_cost=open_grid_cost,
            opened_grid_data=tuple(g.encode() for g in opened_grids),
        ).encode()
    if len(proto) > 0xFFFF:
        raise MagicBoxCodecError('LotteryAllGridData exceeds u16 length')
    return struct.pack('<BBBH', 0x07, 0x28, mode, len(proto)) + proto


def encode_magicbox_open_grid_result(
    grid: LotteryGridDataProto,
    *,
    next_open_cost: int = 0,
) -> bytes:
    """Encode S2C ``07/27`` (``0x10072470``): ``<BBIH>`` + ``LotteryGridDataProto``."""
    _u32(next_open_cost)
    if not isinstance(grid, LotteryGridDataProto):
        raise MagicBoxCodecError('grid must be LotteryGridDataProto')
    proto = grid.encode()
    if len(proto) > 0xFFFF:
        raise MagicBoxCodecError('LotteryGridData exceeds u16 length')
    return struct.pack('<BBIH', 0x07, 0x27, next_open_cost, len(proto)) + proto


def encode_magicbox_free_refresh_count(count: int) -> bytes:
    """Encode S2C ``07/24`` (``0x100727c0``): ``<BBH>`` free refresh count."""
    if type(count) is not int or not 0 <= count <= 0xFFFF:
        raise MagicBoxCodecError('free refresh count must be u16 int')
    return struct.pack('<BBH', 0x07, 0x24, count)


def decode_magicbox_window_request(payload: bytes) -> str:
    if payload == b'\x07\x30\x00':
        return 'open'
    if len(payload) == 3 and payload[:2] == b'\x07\x31' and payload[2] in (0, 1, 2):
        return 'close'
    raise MagicBoxCodecError('expected exact 3-byte MagicBox open/close request')


def decode_magicbox_open_grid_request(payload: bytes) -> int:
    """Decode C2S ``07/26`` (3B @ ``0x10072d10``) -> 0-based ``grid_index``."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 3 or payload[:2] != b'\x07\x26':
        raise MagicBoxCodecError('expected exact 3-byte 07/26 open-grid request')
    return int(payload[2])


def decode_magicbox_refresh_request(payload: bytes) -> int:
    """Decode C2S ``07/25`` (4B @ ``0x10072e80``) -> ``cost_item_id`` (0, 0x817, 0x818)."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 4 or payload[:2] != b'\x07\x25':
        raise MagicBoxCodecError('expected exact 4-byte 07/25 refresh request')
    cost_item_id = struct.unpack_from('<H', payload, 2)[0]
    if cost_item_id not in REFRESH_COST_ITEM_TO_QUALITY:
        raise MagicBoxCodecError(f'unsupported MagicBox refresh cost_item_id=0x{cost_item_id:x}')
    return cost_item_id
