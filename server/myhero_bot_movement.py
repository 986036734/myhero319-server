"""Encode server-controlled walking using the proven shared 04/04 layout.

Human movement ACKs keep using the original byte-preserving path. The positive
(0, 1) fixed24 gap cannot be represented by the client reader; server-generated
positions in that interval are explicitly rounded to 0 or 1, never mirrored.
"""
from __future__ import annotations

import math
import struct

try:
    from server.myhero_movement_codec import (
        MovementCodecError, encode_fixed24_client, encode_yaw_u8_client,
        decode_movement_request, encode_movement_response,
    )
except ModuleNotFoundError:
    from myhero_movement_codec import (
        MovementCodecError, encode_fixed24_client, encode_yaw_u8_client,
        decode_movement_request, encode_movement_response,
    )


def encode_server_coordinate(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise MovementCodecError('server coordinate must be finite')
    if 0 < value < 1:
        value = 1 if value >= .5 else 0
    return encode_fixed24_client(value)


def encode_bot_walk(*, actor_id, start, target, yaw, timestamp_ms):
    if type(timestamp_ms) is not int or not 0 <= timestamp_ms <= 0xffffffffffffffff:
        raise MovementCodecError('timestamp must be a u64')
    points = []
    for point in (start, target):
        if not isinstance(point, (tuple, list)) or len(point) != 3:
            raise MovementCodecError('movement position must have three coordinates')
        points.append(b''.join(encode_server_coordinate(v) for v in point))
    request = (b'\x04\x03' + b''.join(points)
               + bytes([encode_yaw_u8_client(yaw)]) + struct.pack('<Q', timestamp_ms))
    return encode_movement_response(decode_movement_request(request), actor_id)
