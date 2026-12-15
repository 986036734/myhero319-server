"""Battlefield resource (木材/矿石) ground-spawn, E-carry and put-down wire codec.

Pure-stdlib module (zero file, network, database, or gateway I/O). It implements
ONLY the wire structures that turn a harvested ``ItemBase`` material row into a
``kind=3`` battlefield object that a player can pick up with ``E`` and put back
down. Every field and length is read from the shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified by
``tools/recover_myhero_world_resource_protocol.py``.

Why this module exists
----------------------
``server/myhero_gather_codec.py`` (lane D3) ended the harvest with ``06/01`` and
stuffed the produce straight into the main backpack. ``06/01`` is only a generic
"add item to a container" frame; nothing recovered links a harvest node to it
(``NpcBase`` has ten columns and none of them names an item). The client instead
ships a complete, self-contained *carry* loop for ``kind=3`` scene objects, and
that loop is item-agnostic: it never filters on ``ItemBase.Type``. This module
models that loop and nothing else.

Scope & non-duplication
-----------------------
Reused verbatim from ``server/myhero_world_pickup_codec.py`` (not re-derived):

* S2C ``04/18`` (19B) spawn of a ``kind=3`` non-character object.
* C2S ``04/10`` (7B) ``E``-key carry request.
* S2C ``04/19`` (7B) removal of the ground object.
* S2C ``04/2e`` (7B) ``E``-lock release (``MainPlayer+0x4f4(1)``).

Newly proven here (the only frames this module encodes itself):

* S2C ``04/1f`` (14B, :class:`CarryAttachCommand`) -- "character C now carries
  object O". ``GameProcedure::fam04`` ``0x100823b9`` -> ``SODM+0x9c``
  ``0x101e7da0``; it writes the four carry-descriptor bytes at
  ``Character+0x104/0x106/0x108/0x10c`` and then invokes
  ``vtable+0x254`` (``0x1021c710`` = ``Character::OnCarry``).
* S2C ``04/20`` (6B, :class:`CarryClearCommand`) -- clears the descriptor and
  calls ``OnCarry``. Used for forced cleanup such as death.
* C2S ``04/3d`` (10B, :class:`MaterialPutDownRequest`) -- ordinary second-E
  put-down, containing the normalized facing X/Z, not a world position.
* S2C ``04/3f`` (14B, :class:`CarryPutDownCommand`) -- invokes the native
  put-down action, resets MainPlayer+0x5f5, then clears the descriptor.
* C2S ``04/43`` / ``04/42`` belong to assist-carry. Their legacy codecs are
  retained for byte compatibility; they are not ordinary material put-down.

Correction: the early E branch at 0x10296dff tests descriptor base_id via
0x10228380. A carried item takes 0x1029b230 -> 04/3d before the assist branch.
The later +0x1fc belongs to MainPlayerCtlManager, not Character; status 13
(StatusBase: cooperative carry) controls it. See the focused byte/log replay
in tools/recover_myhero_carry_putdown_protocol.py.

Explicitly NOT modelled: profession-building and tower placement frames,
harvest damage (``09/00``), node death/before-stump transitions, ``06/xx``
inventory and shop packets, and any respawn policy. ``04/31`` is *not* a carry
frame -- it is ``AttachBuildingWeaponCommand`` and belongs to the profession
building, exactly as ``server/myhero_world_pickup_codec.py`` already models it.
Lane D3's note that ``04/31`` was a generic "搬运" frame is wrong and is not
repeated here.

The document / backpack question
--------------------------------
``06/01`` is a valid generic inventory add, but the recovered evidence does not
connect harvest to it: ``NpcBase`` (10 columns) has no item reference, no
``table*`` drop/gather/produce table exists among the 60 table literals in
``EngineCore.dll``, and ``Character::OnCarry`` resolves a ``kind=3`` item through
``tableItemBase`` only. ``06/01`` is therefore an operator policy choice, not a
recovered behaviour; this module never emits family ``0x06`` and callers must
decide the backpack question above it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import struct
from typing import ClassVar, Final, Mapping, Tuple

try:
    from server.myhero_world_pickup_codec import (
        OBJECT_KIND_CHARACTER,
        OBJECT_KIND_NON_CHARACTER,
        OBJECT_KIND_NPC,
        WorldPickupCodecError,
        decode_add_non_character,
        decode_carry_pickup_request,
        decode_pickup_carry_release,
        decode_remove_non_character,
        encode_add_non_character,
        encode_carry_pickup_request,
        encode_pickup_carry_release,
        encode_remove_non_character,
    )
except ModuleNotFoundError:
    # The one-click launcher runs myhero_gateway.py by absolute file path.
    from myhero_world_pickup_codec import (  # type: ignore[no-redef]
        OBJECT_KIND_CHARACTER,
        OBJECT_KIND_NON_CHARACTER,
        OBJECT_KIND_NPC,
        WorldPickupCodecError,
        decode_add_non_character,
        decode_carry_pickup_request,
        decode_pickup_carry_release,
        decode_remove_non_character,
        encode_add_non_character,
        encode_carry_pickup_request,
        encode_pickup_carry_release,
        encode_remove_non_character,
    )

# ---------------------------------------------------------------------------
# Protocol families, commands, and exact wire sizes
# ---------------------------------------------------------------------------

FAMILY_SCENE: Final[int] = 0x04

#: S2C ``04/1f`` (14B): ``SODM+0x9c`` ``0x101e7da0`` writes the carry descriptor.
CMD_S2C_CARRY_ATTACH: Final[int] = 0x1F
#: S2C ``04/20`` (6B): ``SODM+0xa8`` ``0x101e7e70`` zeroes the carry descriptor.
CMD_S2C_CARRY_CLEAR: Final[int] = 0x20
#: Ordinary material put-down, before the assist-carry branch of E.
CMD_C2S_MATERIAL_PUT_DOWN: Final[int] = 0x3D
CMD_S2C_CARRY_PUT_DOWN: Final[int] = 0x3F
#: C2S ``04/43`` (2B): ``0x1029fdb0`` (``mov cl, 0x43`` at ``0x1029fdb7``).
CMD_C2S_PUT_DOWN: Final[int] = 0x43
#: C2S ``04/42`` (6B, u32 payload): ``0x1029fd90`` (``mov cl, 0x42`` at ``0x1029fd97``).
CMD_C2S_DROP: Final[int] = 0x42

LEN_S2C_CARRY_ATTACH: Final[int] = 14
LEN_S2C_CARRY_CLEAR: Final[int] = 6
LEN_C2S_MATERIAL_PUT_DOWN: Final[int] = 10
LEN_S2C_CARRY_PUT_DOWN: Final[int] = 14
LEN_C2S_PUT_DOWN: Final[int] = 2
LEN_C2S_DROP: Final[int] = 6

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

#: Legacy exported name: this is MainPlayerCtlManager's ASSIST-carry flag,
#: NOT Character's ordinary carrying state. Ordinary E tests sod+0x106 != 0.
CARRY_FLAG_OFFSET: Final[int] = 0x1FC
#: First carry-descriptor byte on the character record (``vtable+0x5e4`` + ``0x104``).
CARRY_DESCRIPTOR_OFFSET: Final[int] = 0x104

#: ``Character::OnCarry`` accepts only these descriptor kinds (``0x1021c809`` compares
#: against ``2``, the ``else`` at ``0x1021cd49`` logs 尝试抱起错误的物件 Type:%u).
CARRY_DESCRIPTOR_KINDS: Final[Tuple[int, ...]] = (
    OBJECT_KIND_NPC,
    OBJECT_KIND_NON_CHARACTER,
)

#: ``0x10290770(handle, variant)`` maps the descriptor's variant byte to a suffix:
#: ``1`` -> ``'B'`` (``0x1029082f``), ``2`` -> ``'R'`` (``0x10290848``),
#: anything else -> ``'Z'`` (``0x10290861``).
CARRY_VARIANT_HAND: Final[int] = 1
CARRY_VARIANT_ALT: Final[int] = 2
CARRY_VARIANT_UNSPECIFIED: Final[int] = 0
CARRY_VARIANT_SUFFIXES: Final[Mapping[int, str]] = {1: "B", 2: "R"}
CARRY_VARIANT_DEFAULT_SUFFIX: Final[str] = "Z"


# ---------------------------------------------------------------------------
# Strict primitive validators (local; no dependency on private helpers)
# ---------------------------------------------------------------------------

class WorldResourceCodecError(WorldPickupCodecError):
    """Raised when a battlefield resource frame cannot be built or parsed."""


def _as_bytes(data: object, label: str = "frame") -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise WorldResourceCodecError(
            f"{label} must be bytes-like, got {type(data).__name__}"
        )
    return bytes(data)


def _check_u8(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldResourceCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U8:
        raise WorldResourceCodecError(f"{name} out of u8 range (0..255): {value}")
    return value


def _check_u16(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldResourceCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U16:
        raise WorldResourceCodecError(f"{name} out of u16 range (0..65535): {value}")
    return value


def _check_u32(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldResourceCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U32:
        raise WorldResourceCodecError(f"{name} out of u32 range: {value}")
    return value


def _check_f32(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WorldResourceCodecError(
            f"{name} must be a real number (bool disallowed), got {type(value).__name__}"
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise WorldResourceCodecError(f"{name} must be finite, got {value!r}")
    try:
        packed = struct.pack("<f", fval)
    except OverflowError as exc:
        raise WorldResourceCodecError(
            f"{name} overflows IEEE-754 float32: {value!r}"
        ) from exc
    roundtripped = struct.unpack("<f", packed)[0]
    if not math.isfinite(roundtripped):
        raise WorldResourceCodecError(f"{name} overflows IEEE-754 float32: {value!r}")
    return roundtripped


def _check_header(frame: object, command: int, min_len: int, label: str) -> bytes:
    raw = _as_bytes(frame, label)
    if len(raw) < 2:
        raise WorldResourceCodecError(f"{label} needs at least 2 bytes, got {len(raw)}")
    if raw[0] != FAMILY_SCENE:
        raise WorldResourceCodecError(
            f"{label} family 0x{raw[0]:02x} != 0x{FAMILY_SCENE:02x}"
        )
    if raw[1] != command:
        raise WorldResourceCodecError(
            f"{label} command 0x{raw[1]:02x} != 0x{command:02x}"
        )
    if len(raw) < min_len:
        raise WorldResourceCodecError(
            f"{label} needs at least {min_len} bytes, got {len(raw)}"
        )
    return raw


def _check_exact_or_trailing(
    raw: bytes, exact: int, label: str, *, allow_longer: bool
) -> Tuple[bytes, bytes]:
    if len(raw) == exact:
        return raw, b""
    if not allow_longer:
        raise WorldResourceCodecError(
            f"{label} must be exactly {exact} bytes, got {len(raw)}"
        )
    return raw[:exact], raw[exact:]


# ---------------------------------------------------------------------------
# ItemBase material rows that may exist as battlefield kind=3 objects
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WorldResourceSpec:
    """One ``ItemBase`` material row, as shipped in ``ItemBase.tbl32``.

    ``objfile``/``osmfile`` are the world model and its 采集-use animation set
    (``cj_use_*``). A ``kind=3`` object needs them: ``ItemObject::Init``
    (``0x10291f00``) resolves the row through ``tableItemBase`` (``0x10291fdc``)
    and stores it at ``+0x140`` for mesh construction.
    """

    item_base_id: int
    name: str
    item_type: int
    item_subtype: int
    sub_type_desc: str
    objfile: str
    osmfile: str
    icon_name: str = ""
    max_overlay_num: int = 0
    sell_price: int = 0

    @property
    def is_material(self) -> bool:
        """``ItemBase.Type == 1`` -- only four rows carry it (2/7/8/501)."""
        return self.item_type == 1

    @property
    def has_world_model(self) -> bool:
        return bool(self.objfile)

    def require_carryable(self) -> None:
        if not self.has_world_model:
            raise WorldResourceCodecError(
                f"ItemBase {self.item_base_id} has no objfile; a kind=3 object "
                "would resolve a base row with nothing to render"
            )


#: Exact ``ItemBase.tbl32`` rows (row size 66, 237 rows) for the four materials
#: D3 named as harvest produce. Re-read byte-exactly by the recovery tool.
ITEM_WOOD_MUSHROOM: Final[int] = 2
ITEM_WOOD: Final[int] = 7
ITEM_ORE: Final[int] = 8
ITEM_WOOD_PALM: Final[int] = 501

WORLD_RESOURCES: Final[Mapping[int, WorldResourceSpec]] = {
    ITEM_WOOD_MUSHROOM: WorldResourceSpec(
        item_base_id=ITEM_WOOD_MUSHROOM,
        name="蘑菇木材",
        item_type=1,
        item_subtype=1,
        sub_type_desc="木材",
        objfile="mucai_mogu.jbo",
        osmfile="cj_use_mogumucai.osm",
        icon_name="",
        max_overlay_num=0,
        sell_price=1,
    ),
    ITEM_WOOD: WorldResourceSpec(
        item_base_id=ITEM_WOOD,
        name="木材",
        item_type=1,
        item_subtype=1,
        sub_type_desc="木材",
        objfile="mucai.jbo",
        osmfile="cj_use_mucai.osm",
        icon_name="",
        max_overlay_num=0,
        sell_price=1,
    ),
    ITEM_ORE: WorldResourceSpec(
        item_base_id=ITEM_ORE,
        name="矿石",
        item_type=1,
        item_subtype=2,
        sub_type_desc="矿石",
        objfile="kuangshi.jbo",
        osmfile="cj_use_kuangshi.osm",
        icon_name="",
        max_overlay_num=0,
        sell_price=1,
    ),
    ITEM_WOOD_PALM: WorldResourceSpec(
        item_base_id=ITEM_WOOD_PALM,
        name="椰子木材",
        item_type=1,
        item_subtype=1,
        sub_type_desc="椰子木材",
        objfile="mucai_yezi.jbo",
        osmfile="cj_use_mucai_yezi.osm",
        icon_name="",
        max_overlay_num=0,
        sell_price=1,
    ),
}

#: ``ItemBase`` rows that carry ``EquipBase`` slots (Type 2, 143 rows). Materials
#: are absent from ``EquipBase``, so they can never be equipped -- they are only
#: carried or stored.
EQUIPPABLE_ITEM_TYPE: Final[int] = 2


def resolve_world_resource(item_base_id: int) -> WorldResourceSpec:
    """Return the material spec for ``item_base_id`` or raise."""
    _check_u16("item_base_id", item_base_id)
    spec = WORLD_RESOURCES.get(item_base_id)
    if spec is None:
        raise WorldResourceCodecError(
            f"ItemBase {item_base_id} is not a known battlefield material; "
            f"known ids: {sorted(WORLD_RESOURCES)}"
        )
    spec.require_carryable()
    return spec


def is_carry_eligible(object_kind: int) -> bool:
    """``E``/``X`` eligibility for a scene object of ``object_kind``.

    Proven at ``0x1028e6ea``: ``kind == 2`` takes the ``NpcBase.SubType``
    whitelist branch (``0x1028e7a0``/``0x1028e7a9``), ``kind == 3`` returns
    ``true`` unconditionally (``0x1028e6fb`` ``mov al, 1``), everything else
    falls through to ``0x1028e7bb`` (``xor al, al``). There is no ``ItemBase``
    filter on the ``kind == 3`` path, so wood and ore are eligible by
    construction.
    """
    _check_u8("object_kind", object_kind)
    return object_kind == OBJECT_KIND_NON_CHARACTER


# ---------------------------------------------------------------------------
# S2C 04/1f (14B) -- CarryAttachCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CarryAttachCommand:
    """S2C ``04/1f`` (14B): character now carries a ``kind=2/3`` object.

    ``GameProcedure::fam04`` ``0x100823b9`` -> ``SODM+0x9c`` ``0x101e7da0``.

    Wire layout (exact 14B, little-endian ``<BBIIBHB``)::

        [0..1]   u8,u8 04 1f
        [2..5]   u32  carrier_obj_id      -> lookup ``(kind=1, id)`` at ``0x101e7da9``
        [6..9]   u32  carried_object_id   -> Character+0x108 (``0x101e7df8``)
        [10]     u8   carried_kind        -> Character+0x104 (``0x101e7de9``); 2 or 3
        [11..12] u16  base_id             -> Character+0x106 (``0x101e7e07``)
        [13]     u8   carry_variant       -> Character+0x10c (``0x101e7dda``)

    After the four stores the handler resolves the carrier again and calls
    ``vtable+0x254`` (``0x1021c710`` = ``Character::OnCarry``), which re-reads the
    descriptor at ``this+0x104`` (``0x1021c77f`` ``add eax, 0x104``), looks the
    base id up in ``tableNpcBase`` (kind 2) or ``tableItemBase`` (kind 3), and
    attaches the model. An unknown base id is *logged and skipped*
    (``0x1021cc2c`` 尝试抱起错误的Item BaseID:%u), so never send one.

    ``carried_object_id`` is stored but not read by ``OnCarry``; it is the ground
    object instance the client just removed, i.e. bookkeeping for later drops.
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_CARRY_ATTACH
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_CARRY_ATTACH

    carrier_obj_id: int
    carried_object_id: int
    carried_kind: int
    base_id: int
    carry_variant: int = CARRY_VARIANT_UNSPECIFIED
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("carrier_obj_id", self.carrier_obj_id)
        _check_u32("carried_object_id", self.carried_object_id)
        _check_u8("carried_kind", self.carried_kind)
        _check_u16("base_id", self.base_id)
        _check_u8("carry_variant", self.carry_variant)
        if self.carried_kind not in CARRY_DESCRIPTOR_KINDS:
            raise WorldResourceCodecError(
                f"carried_kind must be one of {CARRY_DESCRIPTOR_KINDS} "
                f"(Character::OnCarry rejects anything else at 0x1021cd49), "
                f"got {self.carried_kind}"
            )
        if self.carrier_obj_id == 0:
            raise WorldResourceCodecError(
                "carrier_obj_id == 0 cannot resolve a kind=1 record at 0x101e7da9"
            )
        if not isinstance(self.trailing, bytes):
            raise WorldResourceCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise WorldResourceCodecError("raw must be bytes")

    @property
    def variant_suffix(self) -> str:
        return CARRY_VARIANT_SUFFIXES.get(
            self.carry_variant, CARRY_VARIANT_DEFAULT_SUFFIX
        )

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIIBHB",
            self.FAMILY,
            self.COMMAND,
            self.carrier_obj_id,
            self.carried_object_id,
            self.carried_kind,
            self.base_id,
            self.carry_variant,
        )

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "CarryAttachCommand":
        raw = _check_header(
            frame, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _check_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        (carrier_obj_id, carried_object_id, carried_kind, base_id, variant) = (
            struct.unpack_from("<IIBHB", body, 2)
        )
        return cls(
            carrier_obj_id=carrier_obj_id,
            carried_object_id=carried_object_id,
            carried_kind=carried_kind,
            base_id=base_id,
            carry_variant=variant,
            trailing=trailing,
            raw=raw,
        )


# ---------------------------------------------------------------------------
# S2C 04/20 (6B) -- CarryClearCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CarryClearCommand:
    """S2C ``04/20`` (6B): the character no longer carries anything.

    ``GameProcedure::fam04`` ``0x10082404`` -> ``SODM+0xa8`` ``0x101e7e70``,
    which zeroes ``Character+0x10c`` (``0x101e7ea7``), ``+0x104``, ``+0x108`` and
    ``+0x106``, then calls the live actor's ``+0x254`` (OnCarry) at
    ``0x101e7f04`` and ``+0x1dc(0)`` at ``0x101e7f16``. It reads only
    ``[pkt+2]``; nothing else in the frame is touched,
    and the dispatcher performs no length validation (``0x100822e7`` branches on
    ``byte [frame+1]`` alone), so 6B is the exact minimum and maximum sensible
    size.
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_CARRY_CLEAR
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_CARRY_CLEAR

    carrier_obj_id: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("carrier_obj_id", self.carrier_obj_id)
        if self.carrier_obj_id == 0:
            raise WorldResourceCodecError(
                "carrier_obj_id == 0 cannot resolve a kind=1 record at 0x101e7e7b"
            )

    def encode(self) -> bytes:
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, self.carrier_obj_id)

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "CarryClearCommand":
        raw = _check_header(frame, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        body, trailing = _check_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        (carrier_obj_id,) = struct.unpack_from("<I", body, 2)
        return cls(
            carrier_obj_id=carrier_obj_id, trailing=trailing, raw=raw
        )


# ---------------------------------------------------------------------------
# Ordinary material put-down: C2S 04/3d and S2C 04/3f
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MaterialPutDownRequest:
    """C2S 04/3d: normalized facing X/Z at offsets 2/6 (10B).

    0x10296dff -> 0x1029b230; header at 0x1029fd77, length at 0x1029b2a6.
    0x1025fcc0 reads facing, sets Y=0 and normalizes it before serialization.
    This frame has no actor ID or client-selected world position.
    """

    direction_x: float
    direction_z: float

    def __post_init__(self) -> None:
        _check_f32("direction_x", self.direction_x)
        _check_f32("direction_z", self.direction_z)

    def encode(self) -> bytes:
        return struct.pack("<BBff", FAMILY_SCENE, CMD_C2S_MATERIAL_PUT_DOWN,
                           self.direction_x, self.direction_z)

    @classmethod
    def decode(cls, frame: bytes) -> "MaterialPutDownRequest":
        raw = _check_header(frame, CMD_C2S_MATERIAL_PUT_DOWN,
                            LEN_C2S_MATERIAL_PUT_DOWN, cls.__name__)
        body, _ = _check_exact_or_trailing(raw, LEN_C2S_MATERIAL_PUT_DOWN,
                                          cls.__name__, allow_longer=False)
        return cls(*struct.unpack_from("<ff", body, 2))


@dataclass(frozen=True)
class MaterialThrowRequest:
    """C2S 04/11 (22B): facing X/Z followed by actor origin X/Y/Z."""

    direction_x: float
    direction_z: float
    origin_x: float
    origin_y: float
    origin_z: float

    @classmethod
    def decode(cls, frame: bytes) -> "MaterialThrowRequest":
        raw = _check_header(frame,0x11,22,cls.__name__)
        body,_ = _check_exact_or_trailing(raw,22,cls.__name__,allow_longer=False)
        values=struct.unpack_from('<5f',body,2)
        for value in values:
            _check_f32('throw field',value)
        return cls(*values)


def encode_carry_throw(char_id, direction, origin, *, target_kind: int = 0, target_id: int = 0):
    """S2C 04/12 (31B), throw carried object/NPC, clears MainPlayer+0x5f5.

    SODM 0x101e7f20 reads direction@6/10, origin@14/18/22 and optional
    target kind/id@26/27; MainPlayer+0x258=0x1029fb40 releases the latch and
    invokes Character::OnThrow (0x1021d050) -> NonCharacter::OnThrow (0x1028ebc0).
    """
    _check_u32('char_id',char_id)
    _check_u8('target_kind',target_kind)
    _check_u32('target_id',target_id)
    if not char_id or len(direction)!=2 or len(origin)!=3:
        raise WorldResourceCodecError('throw needs an actor, facing and origin')
    values=tuple(_check_f32('throw field',v) for v in (*direction,*origin))
    return struct.pack('<BBI5fBI',FAMILY_SCENE,0x12,char_id,*values,target_kind,target_id)


@dataclass(frozen=True)
class GroundResourceMotion:
    """C2S 04/51 (54B): object u32@2, horizontal X/Z f32@6/10.

    0x102904aa -> 0x10290580 -> 0x10290c40 constructs the packet.
    0x102904c2 stores the object ID, 0x102904cb/0x102904d4 store X/Z,
    and 0x10290534 fixes length 0x36. Remaining ten floats are preserved
    opaque physics data, not trusted as a client-selected ground height.
    """

    obj_id: int
    x: float
    z: float
    physics: Tuple[float, ...]

    @classmethod
    def decode(cls, frame: bytes) -> "GroundResourceMotion":
        raw = _check_header(frame, 0x51, 54, cls.__name__)
        body, _ = _check_exact_or_trailing(raw, 54, cls.__name__, allow_longer=False)
        obj_id, *values = struct.unpack_from('<I12f', body, 2)
        if not obj_id or not all(math.isfinite(value) for value in values):
            raise WorldResourceCodecError('resource motion requires a real object and finite physics values')
        return cls(obj_id, values[0], values[1], tuple(values[2:]))


    def confirmation(self, reporting_char_id: int) -> bytes:
        """S2C 04/5e (58B): object, reporter, X/Z and ten physics floats.

        SODM 0x101e55f9 updates kind-3 cached X/Z and quaternion even for
        the reporting player. 0x100499e3 skips replaying physics for that
        player; using 04/23 instead would reposition its live physics body.
        Without this cache update, WuQi::Tick can snap back to its old X/Z.
        """
        for name, value in (("obj_id", self.obj_id), ("reporting_char_id", reporting_char_id)):
            _check_u32(name, value)
            if not value:
                raise WorldResourceCodecError(name + ' must be nonzero')
        if len(self.physics) != 10:
            raise WorldResourceCodecError('resource motion requires ten remaining physics floats')
        values = tuple(_check_f32('physics', v) for v in (self.x, self.z, *self.physics))
        return struct.pack('<BBII12f', FAMILY_SCENE, 0x5e, self.obj_id,
                           reporting_char_id, *values)


@dataclass(frozen=True)
class CarryPutDownCommand:
    """S2C 04/3f: carrier u32@2, facing f32 X/Z@6/10 (14B).

    Base dispatch 0x100823a3 -> SODM+0xa0 (0x101e8040) calls actor+0x25c
    before zeroing the descriptor. MainPlayer::0x1029fb90 clears +0x5f5,
    the input latch set by the 04/3d sender. 04/20 alone does not reset it.
    """

    carrier_obj_id: int
    direction_x: float
    direction_z: float

    def __post_init__(self) -> None:
        _check_u32("carrier_obj_id", self.carrier_obj_id)
        if not self.carrier_obj_id:
            raise WorldResourceCodecError("carrier_obj_id must be nonzero")
        _check_f32("direction_x", self.direction_x)
        _check_f32("direction_z", self.direction_z)

    def encode(self) -> bytes:
        return struct.pack("<BBIff", FAMILY_SCENE, CMD_S2C_CARRY_PUT_DOWN,
                           self.carrier_obj_id, self.direction_x, self.direction_z)


# ---------------------------------------------------------------------------
# C2S 04/43 (2B) -- legacy name, assist-carry end request
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PutDownRequest:
    """Legacy name for C2S 04/43 (2B): stop cooperative/assist carrying.

    The E handler checks MainPlayerCtlManager+0x1fc after its ordinary
    material branch. This flag comes from status 13, not the 041f descriptor.
    Ordinary material put-down is MaterialPutDownRequest (04/3d).
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_C2S_PUT_DOWN
    EXACT_LENGTH: ClassVar[int] = LEN_C2S_PUT_DOWN

    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.trailing, bytes):
            raise WorldResourceCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise WorldResourceCodecError("raw must be bytes")

    def encode(self) -> bytes:
        return struct.pack("<BB", self.FAMILY, self.COMMAND)

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "PutDownRequest":
        raw = _check_header(frame, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        _body, trailing = _check_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        return cls(trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# C2S 04/42 (6B) -- DropRequest
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DropRequest:
    """C2S ``04/42`` (6B): drop request with one u32 payload.

    Sibling of ``04/43``. Built by ``0x102970e0`` (``0x1029fd90``, ``mov cl, 0x42``
    at ``0x1029fd97``) from the ``E`` handler when nothing is targeted and
    ``SceneObjectManager vt[0x20]()`` (``0x101ff000``) is greater than zero
    (``0x10296f48``/``0x10296f4b``); the payload is written at ``+2`` and the
    length forced to 6 at ``0x10296f5f``. The meaning of the u32 is not proven,
    so callers must treat it as opaque.
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_C2S_DROP
    EXACT_LENGTH: ClassVar[int] = LEN_C2S_DROP

    payload: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("payload", self.payload)
        if not isinstance(self.trailing, bytes):
            raise WorldResourceCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise WorldResourceCodecError("raw must be bytes")

    def encode(self) -> bytes:
        return struct.pack("<BBI", self.FAMILY, self.COMMAND, self.payload)

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "DropRequest":
        raw = _check_header(frame, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__)
        body, trailing = _check_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        (payload,) = struct.unpack_from("<I", body, 2)
        return cls(payload=payload, trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# Carry descriptor mirror (Character+0x104 .. +0x10c)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CarryDescriptor:
    """Client-side mirror of ``Character+0x104`` .. ``Character+0x10c``.

    The four fields are exactly what ``04/1f`` writes and what ``04/20`` zeroes,
    and what ``Character::OnCarry`` reads back at ``this+0x104``. Keeping the
    server state in this shape makes the two frames hard to desynchronise.
    """

    object_kind: int = 0
    base_id: int = 0
    object_id: int = 0
    variant: int = 0

    @property
    def is_empty(self) -> bool:
        return (
            self.object_kind == 0
            and self.base_id == 0
            and self.object_id == 0
            and self.variant == 0
        )

    def assert_consistent_with(self, attach: CarryAttachCommand) -> None:
        if self.object_kind != attach.carried_kind:
            raise WorldResourceCodecError(
                f"descriptor kind {self.object_kind} != frame kind {attach.carried_kind}"
            )
        if self.base_id != attach.base_id:
            raise WorldResourceCodecError(
                f"descriptor base {self.base_id} != frame base {attach.base_id}"
            )
        if self.object_id != attach.carried_object_id:
            raise WorldResourceCodecError(
                f"descriptor object {self.object_id} != frame object "
                f"{attach.carried_object_id}"
            )
        if self.variant != attach.carry_variant:
            raise WorldResourceCodecError(
                f"descriptor variant {self.variant} != frame variant "
                f"{attach.carry_variant}"
            )


# ---------------------------------------------------------------------------
# Thin wrappers
# ---------------------------------------------------------------------------

def encode_carry_attach(
    carrier_obj_id: int,
    carried_object_id: int,
    base_id: int,
    *,
    carried_kind: int = OBJECT_KIND_NON_CHARACTER,
    carry_variant: int = CARRY_VARIANT_UNSPECIFIED,
) -> bytes:
    """Encode S2C ``04/1f`` (14B)."""
    return CarryAttachCommand(
        carrier_obj_id=carrier_obj_id,
        carried_object_id=carried_object_id,
        carried_kind=carried_kind,
        base_id=base_id,
        carry_variant=carry_variant,
    ).encode()


def decode_carry_attach(
    frame: bytes, *, allow_longer: bool = False
) -> CarryAttachCommand:
    """Decode S2C ``04/1f`` (14B)."""
    return CarryAttachCommand.decode(frame, allow_longer=allow_longer)


def encode_carry_clear(carrier_obj_id: int) -> bytes:
    """Encode S2C ``04/20`` (6B)."""
    return CarryClearCommand(carrier_obj_id=carrier_obj_id).encode()


def decode_carry_clear(
    frame: bytes, *, allow_longer: bool = False
) -> CarryClearCommand:
    """Decode S2C ``04/20`` (6B)."""
    return CarryClearCommand.decode(frame, allow_longer=allow_longer)


def encode_put_down_request() -> bytes:
    """Encode C2S ``04/43`` (2B)."""
    return PutDownRequest().encode()


def decode_put_down_request(
    frame: bytes, *, allow_longer: bool = False
) -> PutDownRequest:
    """Decode C2S ``04/43`` (2B)."""
    return PutDownRequest.decode(frame, allow_longer=allow_longer)


def encode_drop_request(payload: int) -> bytes:
    """Encode C2S ``04/42`` (6B)."""
    return DropRequest(payload=payload).encode()


def decode_drop_request(
    frame: bytes, *, allow_longer: bool = False
) -> DropRequest:
    """Decode C2S ``04/42`` (6B)."""
    return DropRequest.decode(frame, allow_longer=allow_longer)


def build_ground_resource_spawn(
    obj_id: int,
    item_base_id: int,
    x: float,
    z: float,
    *,
    camp_type: int = 0,
) -> bytes:
    """Encode the S2C ``04/18`` (19B) spawn of one material as a ground object.

    Delegates to ``server/myhero_world_pickup_codec.py``; this module only adds
    the material preconditions (known ``ItemBase`` row with a world model and a
    non-zero ``item_base_id``).
    """
    _check_u32("obj_id", obj_id)
    spec = resolve_world_resource(item_base_id)
    _check_f32("x", x)
    _check_f32("z", z)
    _check_u8("camp_type", camp_type)
    if obj_id == 0:
        raise WorldResourceCodecError(
            "obj_id == 0 is rejected at 0x101e3387 (HandleAddNonCharacter 未知Item)"
        )
    return encode_add_non_character(
        obj_id=obj_id,
        item_base_id=spec.item_base_id,
        x=x,
        z=z,
        camp_type=camp_type,
    )


def describe_carry_state(
    attach: CarryAttachCommand | None,
) -> Mapping[str, object]:
    """Small JSON-friendly snapshot of the carry state for logs/reports."""
    if attach is None:
        return {"carrying": False}
    return {
        "carrying": True,
        "carrier_obj_id": attach.carrier_obj_id,
        "carried_object_id": attach.carried_object_id,
        "carried_kind": attach.carried_kind,
        "base_id": attach.base_id,
        "carry_variant": attach.carry_variant,
        "variant_suffix": attach.variant_suffix,
    }


__all__ = [
    # constants
    "FAMILY_SCENE",
    "CMD_S2C_CARRY_ATTACH",
    "CMD_S2C_CARRY_CLEAR",
    "CMD_C2S_PUT_DOWN",
    "CMD_C2S_DROP",
    "LEN_S2C_CARRY_ATTACH",
    "LEN_S2C_CARRY_CLEAR",
    "LEN_C2S_PUT_DOWN",
    "LEN_C2S_DROP",
    "CARRY_FLAG_OFFSET",
    "CARRY_DESCRIPTOR_OFFSET",
    "CARRY_DESCRIPTOR_KINDS",
    "CARRY_VARIANT_HAND",
    "CARRY_VARIANT_ALT",
    "CARRY_VARIANT_UNSPECIFIED",
    "CARRY_VARIANT_SUFFIXES",
    "CARRY_VARIANT_DEFAULT_SUFFIX",
    "ITEM_WOOD",
    "ITEM_ORE",
    "ITEM_WOOD_MUSHROOM",
    "ITEM_WOOD_PALM",
    "WORLD_RESOURCES",
    "EQUIPPABLE_ITEM_TYPE",
    # errors
    "WorldResourceCodecError",
    # specs and descriptors
    "WorldResourceSpec",
    "CarryDescriptor",
    "resolve_world_resource",
    "is_carry_eligible",
    # frames
    "CarryAttachCommand",
    "CarryClearCommand",
    "CMD_C2S_MATERIAL_PUT_DOWN",
    "CMD_S2C_CARRY_PUT_DOWN",
    "LEN_C2S_MATERIAL_PUT_DOWN",
    "LEN_S2C_CARRY_PUT_DOWN",
    "MaterialPutDownRequest",
    "GroundResourceMotion",
    "MaterialThrowRequest",
    "encode_carry_throw",
    "CarryPutDownCommand",
    "PutDownRequest",
    "DropRequest",
    "encode_carry_attach",
    "decode_carry_attach",
    "encode_carry_clear",
    "decode_carry_clear",
    "encode_put_down_request",
    "decode_put_down_request",
    "encode_drop_request",
    "decode_drop_request",
    "build_ground_resource_spawn",
    "describe_carry_state",
    # re-exported reuse surface (proven in myhero_world_pickup_codec)
    "OBJECT_KIND_CHARACTER",
    "OBJECT_KIND_NPC",
    "OBJECT_KIND_NON_CHARACTER",
    "encode_add_non_character",
    "decode_add_non_character",
    "encode_remove_non_character",
    "decode_remove_non_character",
    "encode_carry_pickup_request",
    "decode_carry_pickup_request",
    "encode_pickup_carry_release",
    "decode_pickup_carry_release",
]
