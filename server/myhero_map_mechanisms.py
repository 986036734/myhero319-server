"""Native map mechanism helpers for MyHero (2013):
- Secret Passage (S2C ``04/29``, ``0x100b6175``: ``<BBIB`` + ASCII NUL ``shape_name``)
- Springboards & Catapults (S2C ``04/28``, ``0x100492dc``: ``<BBIf ff``)
- Castle Gates (``17007/17008`` <-> ``17009/17010``)
- Retractable Bridges (``18000`` <-> ``18002``)

Pure-stdlib, zero DB/network I/O, dual-entry safe.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import struct
from typing import Final

FAMILY_SCENE: Final[int] = 0x04
S2C_SPRING_JUMP: Final[int] = 0x28          # 18B: <BBIfff (char_id, height, target_x, target_z)
S2C_SECRET_PASSAGE: Final[int] = 0x29       # 7+N+1 B: <BBIB (char_id, dir_flag) + shape_name\0

# Native NpcBase.tbl32 IDs
SMALL_SPRING_IDS: Final[frozenset[int]] = frozenset({17000, 17018, 18004})
BIG_SPRING_IDS: Final[frozenset[int]] = frozenset({17004, 17005, 17006})
CASTLE_GATE_TOGGLE_PAIRS: Final[dict[int, int]] = {
    17007: 17009,  # Left gate closed -> open/transparent
    17009: 17007,  # Left gate open -> closed
    17008: 17010,  # Right gate closed -> open/transparent
    17010: 17008,  # Right gate open -> closed
}
BRIDGE_TOGGLE_PAIRS: Final[dict[int, int]] = {
    18000: 18002,  # Retractable bridge extended -> retracted
    18002: 18000,  # Retractable bridge retracted -> extended
}
PASSAGE_NPC_IDS: Final[frozenset[int]] = frozenset({17011, 17012, 17013, 17014})


@dataclass(frozen=True, slots=True)
class SecretPassageEvent:
    char_id: int
    dir_flag: int
    shape_name: str


@dataclass(frozen=True, slots=True)
class SpringLaunchEvent:
    char_id: int
    height: float
    target_x: float
    target_z: float


def encode_secret_passage(char_id: int, shape_name: str, dir_flag: int = 0) -> bytes:
    """Encode native S2C ``04/29`` (``S2C_NotifyIntoSecretPassageCommand``, ``0x100b6175``)."""
    if not isinstance(shape_name, str) or not shape_name or "\x00" in shape_name:
        raise ValueError("secret passage shape_name must be a non-empty ASCII string")
    raw_name = shape_name.encode("ascii")
    if len(raw_name) > 128:
        raise ValueError("secret passage shape_name exceeds 128 bytes")
    return struct.pack("<BBIB", FAMILY_SCENE, S2C_SECRET_PASSAGE, int(char_id) & 0xFFFFFFFF, int(dir_flag) & 0xFF) + raw_name + b"\x00"


def decode_secret_passage(raw: bytes) -> SecretPassageEvent:
    """Decode native S2C ``04/29``."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 9:
        raise ValueError("04/29 secret passage requires >= 9 bytes")
    if raw[0] != FAMILY_SCENE or raw[1] != S2C_SECRET_PASSAGE:
        raise ValueError(f"expected 04/29, got {raw[0]:02x}/{raw[1]:02x}")
    char_id, dir_flag = struct.unpack_from("<IB", raw, 2)
    tail = bytes(raw[7:])
    nul = tail.find(b"\x00")
    if nul < 0:
        raise ValueError("04/29 shape_name must be NUL-terminated")
    shape = tail[:nul].decode("ascii")
    return SecretPassageEvent(char_id=char_id, dir_flag=dir_flag, shape_name=shape)


def encode_spring_jump(char_id: int, height: float, target_x: float, target_z: float) -> bytes:
    """Encode native 18B S2C ``04/28`` (``S2C_NotifyUserJumpWithHeightCommand``)."""
    if not all(math.isfinite(v) for v in (height, target_x, target_z)):
        raise ValueError("spring jump coordinates and height must be finite")
    return struct.pack("<BBIfff", FAMILY_SCENE, S2C_SPRING_JUMP, int(char_id) & 0xFFFFFFFF, float(height), float(target_x), float(target_z))


def decode_spring_jump(raw: bytes) -> SpringLaunchEvent:
    """Decode native 18B S2C ``04/28``."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 18:
        raise ValueError("04/28 spring jump requires exactly 18 bytes")
    if raw[0] != FAMILY_SCENE or raw[1] != S2C_SPRING_JUMP:
        raise ValueError(f"expected 04/28, got {raw[0]:02x}/{raw[1]:02x}")
    _, _, char_id, height, tx, tz = struct.unpack("<BBIfff", raw)
    return SpringLaunchEvent(char_id=char_id, height=height, target_x=tx, target_z=tz)


def resolve_spring_trajectory(
    actor_pos: tuple[float, float, float],
    npc=None,
    ground=None,
) -> tuple[float, tuple[float, float, float]]:
    """Compute realistic springboard/catapult arc height and landing floor point.

    When ``npc`` is None (empty layout / synthetic test), falls back to an
    in-place vertical launch of height 10.0 so legacy unit tests remain exact.
    """
    ax, ay, az = float(actor_pos[0]), float(actor_pos[1]), float(actor_pos[2])
    if npc is None:
        return 10.0, (ax, ay, az)
    base_id = int(getattr(npc, "base_id", 0))
    if base_id in BIG_SPRING_IDS:
        height, dist = 18.0, 22.0
    elif base_id in SMALL_SPRING_IDS:
        height, dist = 10.5, 11.0
    else:
        return 10.0, (ax, ay, az)
    # Zero is an explicit +Z heading. Only unconfigured springs aim at center.
    yaw = getattr(npc, "yaw", None)
    if yaw is not None and math.isfinite(yaw):
        dx, dz = math.sin(yaw), math.cos(yaw)
    else:
        npx, _, npz = getattr(npc, "position", actor_pos)
        mag = math.hypot(-npx, -npz)
        dx, dz = ((-npx / mag, -npz / mag) if mag > 1e-3 else (0.0, 1.0))
    # Try full distance then step back until we land on a supported ground cell.
    for scale in (1.0, 0.75, 0.5, 0.25, 0.0):
        tx = ax + dx * dist * scale
        tz = az + dz * dist * scale
        if ground is not None and hasattr(ground, "height_at"):
            fy = ground.height_at(tx, tz, ay)
            if fy is not None and math.isfinite(fy):
                return height, (tx, float(fy), tz)
        elif scale == 1.0:
            return height, (tx, ay, tz)
    return height, (ax, ay, az)


__all__ = [
    "FAMILY_SCENE",
    "S2C_SPRING_JUMP",
    "S2C_SECRET_PASSAGE",
    "SMALL_SPRING_IDS",
    "BIG_SPRING_IDS",
    "CASTLE_GATE_TOGGLE_PAIRS",
    "BRIDGE_TOGGLE_PAIRS",
    "PASSAGE_NPC_IDS",
    "SecretPassageEvent",
    "SpringLaunchEvent",
    "encode_secret_passage",
    "decode_secret_passage",
    "encode_spring_jump",
    "decode_spring_jump",
    "resolve_spring_trajectory",
]
