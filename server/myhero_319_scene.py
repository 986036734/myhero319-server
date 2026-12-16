"""3.19 room-scene data. Original 2013 movement and scene layouts are different."""
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import struct

from server import myhero_postauth_codec as post
from server.myhero_wave18_codec import encode_game_time_sync_s2c, encode_runoff_cooldown_s2c

STARTS = Path(__file__).resolve().parents[1]/'artifacts/runtime_319/scene_starts.json'
TURN = b'\x04\x47'
MOVES = {b'\x04\x03':30, b'\x04\x2c':33, b'\x04\x08':22, TURN:3}


@dataclass
class Round319:
    positions: dict
    deadline: float
    loaded: set = field(default_factory=set)
    started_ms: int = 0
    yaw_bytes: dict = field(default_factory=dict)
    combat: object = None
    world: object = None
    offline_protected: dict = field(default_factory=dict)
    last_tick_mono: float = 0.0


def read_starts():
    return json.loads(STARTS.read_text(encoding='ascii'))


def start_positions(starts, filename, room, camps):
    # Positions alternate between teams. Never derive camp from a reused slot.
    stem = Path(filename).stem
    pts = starts.get(stem)
    if not pts:
        # [重构版自定] Fallback spawn grid for extended maps (zombie/expedition/rest) not in scene_starts.json
        pts = [(-12.0 + (i // 2) * 4.0 if i % 2 == 0 else 12.0 - (i // 2) * 4.0, 10.0, -6.0 + (i % 6) * 2.5) for i in range(24)]
    assigned = {}
    available = set(range(len(pts)))
    for player in room.players:
        camp = camps[player.char_id]
        index = min(available, key=lambda n:(bool(camp and n % 2 != camp-1),n))
        available.remove(index)
        assigned[player.char_id] = tuple(pts[index])
    return assigned


def into_scene(map_id, mode, now_ms):
    return struct.pack('<BBHBQB', 4, 0x14, map_id, 0, now_ms, mode)


def actor(cid, pos):
    x,y,z = pos
    # EngineCore!HandleAddCharacter +0x1e6 adds 1.5 to the wire position.
    return post.ScenePlayerPosCommand(
        char_id=cid, pos_x=x, pos_y=y-1.5, pos_z=z, f32_at_12=18.0,
        f32_at_1a=3.0, u32_at_1f=100, u32_at_23=100).encode()


def clock_frames(mode, seconds, bouts, lives, bout_seconds, now):
    # The remaining protection time was 19 in four player logs. 20 seconds
    # from initialization is a provisional policy, not a captured timestamp.
    frames = [encode_runoff_cooldown_s2c(now+20)]
    ready = now+8
    end = ready + (seconds or bout_seconds)
    if mode == 2:
        frames.append(encode_game_time_sync_s2c(now, ready, end, subcmd=0x36))
    elif mode == 6:
        frames.append(struct.pack('<BBIIBBBB',4,0x88,end,ready,1,bouts,0,0))
    elif mode in (7, 17):
        frames.append(struct.pack('<BBII',4,0x68,end,ready))
    elif mode == 14:
        frames.append(struct.pack('<BBIIBB',4,0x99,end,ready,1,bouts))
    elif mode in (15, 16):
        frames.append(struct.pack('<BBBBBBBBIIIH',4,0xa0,0,1,0,1,1,3,ready,end,ready+60,6))
    else:
        frames.append(struct.pack('<BBII',4,0x35,end,ready))
    if mode == 8:
        frames.append(struct.pack('<BBHHH',4,0x5b,lives,lives,lives))
    return frames


def coordinate(raw, offset):
    # EngineCore 10080490: signed integer + unsigned fraction / 255.
    integer, fraction = struct.unpack_from('<hB',raw,offset)
    return integer + fraction/255.0


def movement(raw, cid):
    key = raw[:2]
    if len(raw) != MOVES.get(key):
        raise ValueError('unexpected movement size')
    if key == TURN:
        # EngineCore 10083ab4 and 10083aef read charID and the original angle byte.
        return None, None, None, struct.pack('<BBIB',4,0x48,cid,raw[2])
    if key == b'\x04\x08':
        x,z,y,stamp = struct.unpack_from('<fffQ',raw,2)
        start = dest = (x,y,z)
        body = raw[2:]
    else:
        start = tuple(coordinate(raw,i) for i in (2,5,8))
        offset = 14 if key == b'\x04\x2c' else 11
        dest = tuple(coordinate(raw,offset+i) for i in (0,3,6))
        stamp, = struct.unpack_from('<Q',raw,len(raw)-9)
        # moveType is request-only. Preserve the exact fixed24 and yaw bytes.
        body = raw[2:-1]
    if not all(math.isfinite(v) and abs(v) <= 1024 for v in (*start,*dest)):
        raise ValueError('movement outside scene bounds')
    return start, dest, stamp, struct.pack('<BBI',4,key[1]+1,cid)+body
