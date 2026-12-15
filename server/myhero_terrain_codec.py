"""Battle-map wading codec: scene-object speed frames and water-volume tests.

Pure data (stdlib only). No file, socket, PE or Lua access of any kind.

Every offset below is anchored in the legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified byte-for-byte by
``tools/recover_myhero_terrain_speed.py``.

What the binary actually offers
-------------------------------
``Character``/``MainPlayer``/``NonPlayerCharacter`` vtable ``+0x2f4``
(``0x10221fe0``) is a *pure getter*::

    mov eax, [edx+0x5e4]   ; 0x10221fef  Character::GetSceneObjectData
    call eax               ; 0x10221ff5
    fld dword [eax+0x60]   ; 0x10221ff7
    ret                    ; 0x10221ffd

``0x102246b0`` (the same ``+0x5e4`` slot on Character/MainPlayer) returns
``*(this+0x50)``, or ``*(this+0x494)`` when ``+0x554`` returns non-zero
(``0x102246bf``/``0x102246d1``/``0x102246dc``). No branch, multiply, status
lookup or terrain lookup sits between the field and the caller.

``MainPlayer::StartMove`` (flat ``0x10298470``) reads that slot and copies
the value *verbatim* into the move command::

    mov eax, [edx+0x2f4]   ; 0x10298547
    call eax               ; 0x1029854d
    fstp dword [ecx+0x4c]  ; 0x10298555  move_command+0x4c

so the float in ``+0x60`` is the number the command carries, unmodified.

Frame writers of ``+0x60``
--------------------------
Two f32 writers were found in the 0x90-byte windows following 73 direct calls
to the ``SceneObjectDataManager`` lookup ``0x101e3720``. Indirect stores,
copies and writes outside those windows are not excluded by that search.

* ``0x07/0x08`` -> ``SceneObjectDataManager+0x70`` (``0x101e63f0``):
  ``char_id = u32[2..5]``, ``f32[6..9] -> sod+0x60`` (``0x101e642a``/``0x101e642d``),
  ``ret 4`` (``0x101e6435``) - exactly 10 bytes.
* ``0x04/0x01`` -> ``SceneObjectDataManager+0x1c`` (``0x101e25b0``). The fam-04
  dispatcher pushes ``frame+2`` (``0x10082455``), so this handler sees the body
  and 39 wire bytes in total. Body offsets, all verified below:
  ``+0x00`` char_id (``wire[2..5]``), ``+0x04/+0x08/+0x0c`` -> ``sod+0x54/+0x58/+0x5c``
  (``wire[6..17]``), ``+0x10`` -> ``sod+0x60`` (``wire[18..21]``, ``0x101e2639``),
  ``+0x14`` -> ``sod+0x64`` (``wire[22..25]``), ``+0x18`` -> ``sod+0x68``
  (``wire[26..29]``, ``0x101e2651``), ``+0x1c`` -> ``sod+0x10`` (``wire[30]``),
  ``+0x1d`` -> ``sod+0x9c`` (``wire[31..34]``), ``+0x21`` -> ``sod+0xa0``
  (``wire[35..38]``).

``0x07/0x08`` is handled by ``GameProcedure::+0x18`` (``0x100811b0``).
The battle dispatcher ``GamePro_Main::+0x18`` (``0x100b5bf0``) forwards to
that base handler at ``0x100b605b``. Its default case ``0x100b6052`` does
not discard the frame. The battle dispatcher also locally handles ``0x07/0x0d``
(``0x101e6720``), which writes ``sod+0x68`` from the same 10-byte shape
(``0x101e675a``/``0x101e675d``). Those two facts are exposed as
:data:`BATTLE_ROUTED_SOD_SUBCOMMANDS` and
:data:`PROCEDURE_ROUTED_SOD_SUBCOMMANDS` so callers cannot silently assume a
frame will be consumed.

Water is a *volume*, not a flag
-------------------------------
The water surface ``miwusenlincj_mx_shuimian3.mesh`` (archive record 2084)
is a 211-triangle sheet at ``y ~= 8.8998`` over ``x [-45.306, 45.306]`` and
``z [-62.459, 36.145]``. The authored collision floor under it sits
0.87-2.21 m lower, so a wading test compares the *foot* (root minus the
calibrated 1.44 m clearance) against the surface as a **depth**, never as a
symmetric ``abs()`` band.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

try:  # package import in the gateway, flat import in the recovery tools
    from server.myhero_ground import NATIVE_PLAYER_GROUND_CLEARANCE
    from server.myhero_respawn_codec import AddBuffFrame, DelBuffFrame
except ModuleNotFoundError:  # pragma: no cover - exercised by the CLI path
    from myhero_ground import NATIVE_PLAYER_GROUND_CLEARANCE
    from myhero_respawn_codec import AddBuffFrame, DelBuffFrame

__all__ = [
    "BATTLE_ROUTED_SOD_SUBCOMMANDS",
    "PROCEDURE_ROUTED_SOD_SUBCOMMANDS",
    "SOD_ATTRIBUTE_FRAME_LENGTH",
    "SOD_FAMILY",
    "SOD_FLOAT_FIELD_BY_COMMAND",
    "SOD_MOVE_SPEED_FIELD_OFFSET",
    "STATUS_ID_WATER",
    "SceneObjectFloatUpdate",
    "TerrainCodecError",
    "WadingPolicy",
    "WadingState",
    "WadingTracker",
    "WaterSurface",
    "apply_wading_speed",
    "decode_sod_float_update",
    "encode_sod_float_update",
    "plan_wading_transition",
    "status_add_frame",
    "status_remove_frame",
]

SOD_FAMILY = 0x07

#: ``07 08`` -> ``SODM+0x70`` -> ``sod+0x60`` (``GameProcedure::fam07`` only).
CMD_SOD_FLOAT_60 = 0x08
#: ``07 0d`` -> ``SODM+0x80`` -> ``sod+0x68`` (``GamePro_Main::fam07``).
CMD_SOD_FLOAT_68 = 0x0D
#: ``07 09`` -> ``SODM+0x78`` -> ``sod+0x64`` (u32, ``0x101e647d``).
CMD_SOD_U32_64 = 0x09
#: ``07 02`` -> ``SODM+0x64`` -> ``sod+0xa0``/``sod+0x9c`` (u32 pair).
CMD_SOD_U32_PAIR = 0x02

#: Command -> the ``stCharacterData`` field the handler stores into.
SOD_FLOAT_FIELD_BY_COMMAND: dict[int, int] = {
    CMD_SOD_FLOAT_60: 0x60,
    CMD_SOD_FLOAT_68: 0x68,
}

#: Field read by the ``Character+0x2f4`` getter (``0x10221ff7``).
SOD_MOVE_SPEED_FIELD_OFFSET = 0x60

#: ``07 <cmd> | u32 char_id | f32 value`` - handlers ``ret 4`` after the store.
SOD_ATTRIBUTE_FRAME_LENGTH = 10

#: Subcommands handled locally by GamePro_Main, before its common base call.
#: Other values reach that base call through 0x100b6052. Derived from the byte
#: table at ``0x100b60b4`` and the jump table at ``0x100b6088``.
BATTLE_LOCAL_SOD_SUBCOMMANDS: frozenset[int] = frozenset(
    {0x02, 0x09, 0x0B, 0x0C, 0x0D, 0x1E, 0x1F, 0x20, 0x46, 0x55}
)

#: Subcommands routed by ``GameProcedure::+0x18`` (``0x100811b0``); byte table
#: ``0x100820cc`` with default index 55 (``0x10081fc2``).
PROCEDURE_ROUTED_SOD_SUBCOMMANDS: frozenset[int] = frozenset(
    {
        0x01, 0x03, 0x05, 0x08, 0x0A, 0x0E, 0x0F, 0x12, 0x13, 0x14, 0x15, 0x16,
        0x21, 0x23, 0x24, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x33, 0x34, 0x3E, 0x40, 0x41, 0x42, 0x47, 0x49, 0x4A, 0x4B, 0x4C, 0x4D,
        0x4E, 0x50, 0x52, 0x53, 0x54, 0x56, 0x57, 0x59, 0x5A, 0x5B, 0x5D, 0x5E,
        0x5F, 0x61, 0x62, 0x63, 0x66, 0x69,
    }
)

# Effective battle routing includes the GameProcedure fallback. Keep the local
# switch separate so tests cannot mistake a missing local case for a dropped frame.
BATTLE_ROUTED_SOD_SUBCOMMANDS = BATTLE_LOCAL_SOD_SUBCOMMANDS | PROCEDURE_ROUTED_SOD_SUBCOMMANDS

#: ``StatusBase.tbl32`` row 3, ``BuffLoopEffect = buff_rushui``: the water state
#: has no numeric speed column. Native status side effects require separate analysis.
STATUS_ID_WATER = 3

_MAX_COORDINATE = 32768.0
_MIN_SPEED = 1e-3
_MAX_SPEED = 1000.0


class TerrainCodecError(ValueError):
    """Raised for any malformed frame, speed, coordinate or water surface."""


def _as_bytes(payload: bytes, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TerrainCodecError(f"{label} must be bytes-like, got {type(payload).__name__}")
    return bytes(payload)


def _check_char_id(char_id: int) -> int:
    if isinstance(char_id, bool) or not isinstance(char_id, int):
        raise TerrainCodecError(f"char_id must be a true int, got {type(char_id).__name__}")
    if not 1 <= char_id <= 0xFFFFFFFF:
        raise TerrainCodecError(f"char_id must be in 1..0xffffffff, got {char_id}")
    return char_id


def _check_speed(speed: float, *, label: str = "speed") -> float:
    if isinstance(speed, bool) or not isinstance(speed, (int, float)):
        raise TerrainCodecError(f"{label} must be a number, got {type(speed).__name__}")
    value = float(speed)
    if not math.isfinite(value):
        raise TerrainCodecError(f"{label} must be finite")
    if not _MIN_SPEED <= value <= _MAX_SPEED:
        raise TerrainCodecError(f"{label} must be in {_MIN_SPEED}..{_MAX_SPEED}, got {value}")
    return value


@dataclass(frozen=True)
class SceneObjectFloatUpdate:
    """``S2C 0x07/<command>`` that stores one float into ``stCharacterData``."""

    char_id: int
    command: int
    value: float

    FAMILY = SOD_FAMILY
    EXACT_LENGTH = SOD_ATTRIBUTE_FRAME_LENGTH

    def __post_init__(self) -> None:
        _check_char_id(self.char_id)
        if self.command not in SOD_FLOAT_FIELD_BY_COMMAND:
            raise TerrainCodecError(
                f"command must be one of {sorted(SOD_FLOAT_FIELD_BY_COMMAND)}, got 0x{self.command:02x}"
            )
        _check_speed(self.value)

    @property
    def field_offset(self) -> int:
        return SOD_FLOAT_FIELD_BY_COMMAND[self.command]

    @property
    def routed_in_battle(self) -> bool:
        return self.command in BATTLE_ROUTED_SOD_SUBCOMMANDS

    @property
    def routed_in_procedure(self) -> bool:
        return self.command in PROCEDURE_ROUTED_SOD_SUBCOMMANDS

    @property
    def carries_move_speed(self) -> bool:
        """Only ``+0x60`` is read by the ``Character+0x2f4`` getter."""
        return self.field_offset == SOD_MOVE_SPEED_FIELD_OFFSET

    def encode(self) -> bytes:
        return struct.pack("<BBIf", self.FAMILY, self.command, self.char_id, self.value)

    @classmethod
    def decode(cls, payload: bytes) -> "SceneObjectFloatUpdate":
        raw = _as_bytes(payload)
        if len(raw) != cls.EXACT_LENGTH:
            raise TerrainCodecError(
                f"S2C 07/xx must be exactly {cls.EXACT_LENGTH} bytes, got {len(raw)}"
            )
        family, command, char_id, value = struct.unpack("<BBIf", raw)
        if family != cls.FAMILY:
            raise TerrainCodecError(f"family must be 0x{cls.FAMILY:02x}, got 0x{family:02x}")
        frame = cls(char_id=char_id, command=command, value=value)
        if frame.encode() != raw:
            raise TerrainCodecError("frame does not round-trip byte-for-byte")
        return frame


def encode_sod_float_update(char_id: int, value: float, *, command: int = CMD_SOD_FLOAT_60) -> bytes:
    """Encode the 10-byte ``07 <command> | u32 char_id | f32 value`` frame."""
    return SceneObjectFloatUpdate(char_id=char_id, command=command, value=value).encode()


def decode_sod_float_update(payload: bytes) -> SceneObjectFloatUpdate:
    return SceneObjectFloatUpdate.decode(payload)


def status_add_frame(
    char_id: int, *, status_id: int = STATUS_ID_WATER, caster_id: int | None = None
) -> bytes:
    """``S2C 0x08/0x12`` (16B) adding one status; row 3 for water."""
    resolved = _check_char_id(char_id) if caster_id is None else _check_char_id(caster_id)
    return AddBuffFrame(obj_id=_check_char_id(char_id), status_id=status_id, caster_id=resolved).encode()


def status_remove_frame(char_id: int, *, status_id: int = STATUS_ID_WATER) -> bytes:
    """``S2C 0x08/0x09`` (10B) removing one status; row 3 for water."""
    return DelBuffFrame(obj_id=_check_char_id(char_id), status_id=status_id).encode()


@dataclass(frozen=True)
class WadingPolicy:
    """Locally chosen wading behaviour. **No shipped table fixes these numbers.**

    ``StatusBase`` has no speed column, the client has no water branch in the
    speed getter, and no client table carries a water multiplier. The values
    here are an operator setting, not a recovered constant.
    """

    enter_depth_m: float = 0.05
    exit_depth_m: float = 0.01
    speed_multiplier: float = 0.6
    minimum_speed: float = 0.25
    maximum_speed: float = 12.0

    def __post_init__(self) -> None:
        for name in ("enter_depth_m", "exit_depth_m"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise TerrainCodecError(f"{name} must be finite")
            if value < 0:
                raise TerrainCodecError(f"{name} must be non-negative")
        if not self.exit_depth_m < self.enter_depth_m:
            raise TerrainCodecError("exit_depth_m must be smaller than enter_depth_m")
        if not 0.0 < self.speed_multiplier <= 1.0:
            raise TerrainCodecError("speed_multiplier must be in (0, 1]")
        if not 0.0 < self.minimum_speed < self.maximum_speed:
            raise TerrainCodecError("minimum_speed must be positive and below maximum_speed")

    def effective_speed(self, base_speed: float) -> float:
        """``clamp(base * multiplier)`` with no other term."""
        base = _check_speed(base_speed, label="base_speed")
        return min(max(base * self.speed_multiplier, self.minimum_speed), self.maximum_speed)


def apply_wading_speed(base_speed: float, policy: WadingPolicy) -> float:
    return policy.effective_speed(base_speed)


@dataclass(frozen=True)
class WaterSurface:
    """A near-planar water sheet, held as its XZ projection triangles."""

    plane_y: float
    triangles: tuple[tuple[tuple[float, float], ...], ...]
    plane_min_y: float
    plane_max_y: float

    @classmethod
    def from_triangles(
        cls, triangles: Iterable[Sequence[Sequence[float]]], *, max_plane_span_m: float = 0.5
    ) -> "WaterSurface":
        projected: list[tuple[tuple[float, float], ...]] = []
        heights: list[float] = []
        for points in triangles:
            if len(points) != 3:
                raise TerrainCodecError("each water triangle needs exactly three points")
            pts: list[tuple[float, float, float]] = []
            for point in points:
                if len(point) != 3:
                    raise TerrainCodecError("each water point needs three coordinates")
                values = []
                for value in point:
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        raise TerrainCodecError("water coordinates must be numbers")
                    number = float(value)
                    if not math.isfinite(number) or abs(number) > _MAX_COORDINATE:
                        raise TerrainCodecError("water coordinates must be finite and bounded")
                    values.append(number)
                pts.append((values[0], values[1], values[2]))
            (ax, ay, az), (bx, by, bz), (cx, cy, cz) = pts
            area2 = (bx - ax) * (cz - az) - (cx - ax) * (bz - az)
            if abs(area2) < 1e-9:
                continue  # vertical or degenerate in the XZ projection
            projected.append(((ax, az), (bx, bz), (cx, cz)))
            heights.append((ay + by + cy) / 3.0)
        if not projected:
            raise TerrainCodecError("water surface needs at least one non-degenerate triangle")
        ordered = sorted(heights)
        plane = ordered[len(ordered) // 2]
        span = ordered[-1] - ordered[0]
        if span > max_plane_span_m:
            raise TerrainCodecError(
                f"water surface spans {span:.3f} m in Y, above the {max_plane_span_m} m planar limit"
            )
        return cls(
            plane_y=plane,
            triangles=tuple(projected),
            plane_min_y=ordered[0],
            plane_max_y=ordered[-1],
        )

    @property
    def bounds(self) -> tuple[float, float, float, float]:
        xs = [x for tri in self.triangles for x, _ in tri]
        zs = [z for tri in self.triangles for _, z in tri]
        return min(xs), max(xs), min(zs), max(zs)

    def contains_xz(self, x: float, z: float) -> bool:
        if not math.isfinite(x) or not math.isfinite(z):
            raise TerrainCodecError("query coordinates must be finite")
        for (ax, az), (bx, bz), (cx, cz) in self.triangles:
            d1 = (x - bx) * (az - bz) - (ax - bx) * (z - bz)
            d2 = (x - cx) * (bz - cz) - (bx - cx) * (z - cz)
            d3 = (x - ax) * (cz - az) - (cx - ax) * (z - az)
            has_neg = d1 < -1e-9 or d2 < -1e-9 or d3 < -1e-9
            has_pos = d1 > 1e-9 or d2 > 1e-9 or d3 > 1e-9
            if not (has_neg and has_pos):
                return True
        return False

    def depth_at(self, foot_y: float) -> float:
        """Water depth over a foot height; positive means submerged."""
        if not math.isfinite(foot_y):
            raise TerrainCodecError("foot height must be finite")
        return self.plane_y - float(foot_y)


@dataclass(frozen=True)
class WadingState:
    """Result of one :meth:`WadingTracker.observe` call."""

    inside: bool
    transition: str  # "enter" | "stay" | "exit" | "none"
    depth: float
    foot_y: float
    over_surface: bool

    @property
    def changed(self) -> bool:
        return self.transition in ("enter", "exit")


class WadingTracker:
    """Deterministic entry/exit state machine with a depth gap for hysteresis."""

    def __init__(
        self,
        surface: WaterSurface,
        *,
        clearance: float = NATIVE_PLAYER_GROUND_CLEARANCE,
        policy: WadingPolicy | None = None,
    ) -> None:
        if not isinstance(surface, WaterSurface):
            raise TerrainCodecError("surface must be a WaterSurface")
        if isinstance(clearance, bool) or not isinstance(clearance, (int, float)):
            raise TerrainCodecError("clearance must be a number")
        if not math.isfinite(float(clearance)) or not 0.0 <= float(clearance) <= 10.0:
            raise TerrainCodecError("clearance must be finite and in 0..10 m")
        self.surface = surface
        self.clearance = float(clearance)
        self.policy = policy or WadingPolicy()
        self._inside = False

    @property
    def inside(self) -> bool:
        return self._inside

    def observe(self, position: Sequence[float]) -> WadingState:
        if len(position) != 3:
            raise TerrainCodecError("position needs exactly three coordinates")
        x, y, z = (float(v) for v in position)
        if not all(math.isfinite(v) for v in (x, y, z)):
            raise TerrainCodecError("position must be finite")
        foot = y - self.clearance
        over = self.surface.contains_xz(x, z)
        depth = self.surface.depth_at(foot) if over else float("-inf")
        if not self._inside:
            if over and depth >= self.policy.enter_depth_m:
                self._inside = True
                return WadingState(True, "enter", depth, foot, True)
            return WadingState(False, "none", depth, foot, over)
        if not over or depth <= self.policy.exit_depth_m:
            self._inside = False
            return WadingState(False, "exit", depth, foot, over)
        return WadingState(True, "stay", depth, foot, over)


def plan_wading_transition(
    char_id: int,
    *,
    entering: bool,
    base_speed: float,
    policy: WadingPolicy | None = None,
    include_speed_frame: bool = True,
) -> tuple[bytes, ...]:
    """Minimal ordered frames for one wading transition.

    ``enter``: ``08/12`` status 3, then the slowed ``07 08`` value.
    ``exit``: ``08/09`` status 3, then the restored ``07 08`` value.

    The status frame always goes first so a movement change never outlives the
    state that explains it for a frame. That ordering is a local choice: the
    shipped bytes carry no ordering requirement. The battle handler forwards
    ``07 08`` to GameProcedure. Visual and movement acceptance still needs a
    real client; delaying movement acknowledgements is not a substitute.
    """
    policy = policy or WadingPolicy()
    speed = policy.effective_speed(base_speed) if entering else _check_speed(base_speed, label="base_speed")
    frame = encode_sod_float_update(char_id, speed, command=CMD_SOD_FLOAT_60)
    if entering:
        return (status_add_frame(char_id), frame) if include_speed_frame else (status_add_frame(char_id),)
    return (status_remove_frame(char_id), frame) if include_speed_frame else (status_remove_frame(char_id),)
