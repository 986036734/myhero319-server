"""MyHero backpack/equipment swap, move, relogin restore, and 04/24 merge codec.

Pure-data module (stdlib + sibling codec imports only; zero file, network, or
database I/O). Every wire offset, width, endianness, jump-table case, and
table/UI consumer path below is statically verified against legacy
``EngineCore.dll`` (SHA256
``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``, image base
``0x10000000``) by ``tools/recover_myhero_equipment_protocol.py`` and cross-checked
against ``ItemBase.tbl32``, ``EquipBase.tbl32``, ``ShopItem.tbl32``,
``Backpack.lua``, and ``Backpack.layout``.

Verified C2S -> S2C protocol loop (backpack equip / unequip / replace)
----------------------------------------------------------------------
1. **Double-click / right-click / drag-drop UI trigger**:
   - ``ItemBox`` mouse handlers (``0x10162d70``, ``0x10163320..0x10163602``)
     raise event ``0x053d`` -> ``MainLogicService`` (``0x100258bc -> 0x10022894``)
     -> ``0x10022928 -> 0x1003aaf0`` (switch ``0x1003b548``).
   - ``0x1003ab78`` (double-click / equip-action) calls ``0x1003cb10``
     (``AutoDestForDoubleClick``):
     - From ``Main(1)`` / ``Vip(4)`` / ``Main_2(6)``: requires
       ``ItemBase.Type == 2`` (``[ebx+0x40] == 2``) and ``overdue == 0``
       (``[ebx+0x20] == 0``), looks up ``EquipBase.equipPos`` (``[eax+6]``),
       and targets ``(bag=3, slot=equipPos)``.
     - From ``Equip(3)`` (unequip): finds the first free cell in ``Main(1)``,
       ``Main_2(6)``, or ``Vip(4)`` via ``0x1003bf50`` and targets
       ``(dst_bag, free_slot)``.
2. **C2S ``0x06/0x07``** (8B, :class:`MoveItemRequest`) -> **S2C ``0x06/0x09``**
   (8B, :class:`MoveItemResponse`):
   - Sent by ``0x10038f30`` when the destination cell is empty
     (``0x10038d30 == NULL``).
   - Wire (both C2S ``06/07`` and S2C ``06/09``):
     ``u8 0x06, u8 cmd, u32_le instance_id, u8 bag_type, u8 slot``.
   - Client pre-check ``0x1003c670`` (``bag_type == 3`` at ``0x1003c6a4``)
     requires ``ItemBase.Type == 2``, ``overdue == 0``, and
     ``EquipBase.equipPos == slot``.
   - S2C ``0x06/0x09`` (``0x1008324e -> 0x100397b0``) moves ``instance_id`` to
     ``(bag_type, slot)``, fires ``ege_Package_DelOneItem`` (``0x530``) on the
     old slot, fires ``ege_Package_UpdateOneItem`` (``0x52b``) on the new slot,
     and invokes ``0x10039be0`` to refresh the Backpack preview paperdoll
     (``0x10072fc0 -> 0x10074380``) whenever ``bag_type == 3``.
3. **C2S ``0x06/0x04``** (12B, :class:`SwapItemRequest`) -> **S2C ``0x06/0x0b``**
   (14B, :class:`SwapItemResponse`):
   - Sent by ``0x10038dd0`` when the destination cell already holds an item
     (e.g. equipping a new hat into an occupied ``equipPos=0`` slot).
   - C2S ``06/04`` wire:
     ``u8 0x06, u8 0x04, u32_le src_instance_id, u32_le dst_instance_id, u16_le 0xFFFF``.
   - S2C ``06/0b`` wire (``0x1008327d -> 0x10039eb0``):
     ``u8 0x06, u8 0x0b, u32_le id1, u32_le id2, u8 bag1, u8 slot1, u8 bag2, u8 slot2``.
     Atomically sets ``id1 -> (bag1, slot1)`` and ``id2 -> (bag2, slot2)``,
     updates paperdoll slots via ``0x10039be0``, and raises ``0x52b`` for both.
4. **Login / relogin restoration**:
   - ``S2C 0x06/0x02`` (``AllItemData``, ``viewed=True``) restores both
     ``Main(1)`` items and ``Equip(3)`` items (``slot = equipPos``) into
     ``PackageManager+0x08``.
   - **CRITICAL**: ``0x06/0x1f`` (``0x1003b720``) only calls ``CreateClear``
     (``0x10039ff0``) on bags ``1, 6, 4, 2`` — NOT bag ``3``! Therefore login
     restoration MUST send ``S2C 0x06/0x23(bag_type=3, capacity=16)`` in
     addition to ``S2C 0x06/0x23(bag_type=1, capacity=main_capacity)`` so
     ``0x10039ff0`` emits ``ege_Package_Clear(3)``, ``ege_Package_Create(3)``
     for slots ``0..15``, and syncs the Backpack paperdoll via ``0x10039be0``.
5. **Scene / Battle ``S2C 0x04/24`` merge boundary**:
   - ``SODM::04/24`` (``0x101e6770``, handled in ``GamePro_PrepareRoom`` and
     ``GamePro_Main``; no-op in base ``GameProcedure`` / ``GamePro_Square``)
     zeroes all 11 ``stCharacterData+0xec..+0x100`` slots before applying the
     frame entries.
   - Always use :func:`merge_actor_equip_slots` /
     :func:`build_merged_actor_equip_sync` to combine persistent cosmetic slots
     (``0..8``) with active battle weapon (``129``) and shield (``130``), and
     never emit ``S2C 07/0c`` from cosmetic equipment changes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Any, ClassVar, Final, Iterable, Mapping, Sequence, Tuple

try:
    from server.myhero_inventory_codec import (
        DEFAULT_MAIN_BAG_CAPACITY,
        INVENTORY_FAMILY,
        MAIN_BAG_GRID_SLOTS,
        ItemAttribute,
        PackageID,
        StorageInventoryItemLike,
        WireItem,
        encode_all_items_snapshot,
        encode_package_capacity,
        wire_item_from_storage,
    )
    from server.myhero_loadout_codec import (
        EQUIP_POS_LEFT_SHIELD,
        EQUIP_POS_RIGHT_WEAPON,
        EquipSlotItem,
        encode_actor_equip_sync,
    )
except ModuleNotFoundError:
    from myhero_inventory_codec import (
        DEFAULT_MAIN_BAG_CAPACITY,
        INVENTORY_FAMILY,
        MAIN_BAG_GRID_SLOTS,
        ItemAttribute,
        PackageID,
        StorageInventoryItemLike,
        WireItem,
        encode_all_items_snapshot,
        encode_package_capacity,
        wire_item_from_storage,
    )
    from myhero_loadout_codec import (
        EQUIP_POS_LEFT_SHIELD,
        EQUIP_POS_RIGHT_WEAPON,
        EquipSlotItem,
        encode_actor_equip_sync,
    )

EQUIPMENT_FAMILY: Final[int] = INVENTORY_FAMILY  # 0x06

#: C2S 0x06/0x04 (12B): swap two item instances (e.g. replace equipped slot).
CMD_C2S_SWAP_ITEM: Final[int] = 0x04
#: C2S 0x06/0x07 (8B): move one item instance to an empty (bag_type, slot).
CMD_C2S_MOVE_ITEM: Final[int] = 0x07
#: S2C 0x06/0x09 (8B): commit move of one item instance to (bag_type, slot).
CMD_S2C_MOVE_ITEM: Final[int] = 0x09
#: S2C 0x06/0x0b (14B): commit atomic swap of two item instances & coordinates.
CMD_S2C_SWAP_ITEM: Final[int] = 0x0B

LEN_C2S_SWAP_ITEM: Final[int] = 12
LEN_C2S_MOVE_ITEM: Final[int] = 8
LEN_S2C_MOVE_ITEM: Final[int] = 8
LEN_S2C_SWAP_ITEM: Final[int] = 14

#: Hardcoded trailing u16 written by 0x10038e1e..0x10038e36 in C2S 0x06/0x04.
C2S_SWAP_RESERVED_U16: Final[int] = 0xFFFF

#: ePackageID_Equip capacity (0x1003a068 / 0x1003b780).
EQUIP_BAG_CAPACITY: Final[int] = PackageID.DEFAULT_CAPACITIES[PackageID.EQUIP]  # 16

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

#: Persistent cosmetic equipPos slots (Backpack.lua VecEquieItem[1..9], 0..8).
EQUIP_POS_HEAD: Final[int] = 0          # 头部 / toubu / HeadMesh
EQUIP_POS_BODY: Final[int] = 1          # 身体 / shenti / BodyMesh
EQUIP_POS_BACK: Final[int] = 2          # 背挂 / beigua / BackObj
EQUIP_POS_BOOTS: Final[int] = 3         # 鞋子 / xiezi / BootMesh
EQUIP_POS_GLOVES: Final[int] = 4        # 手套 / shoutao / GloveMesh
EQUIP_POS_FACE: Final[int] = 5          # 面饰 / mianshi / FaceObj
EQUIP_POS_HAT_ORNAMENT: Final[int] = 6  # 头饰 / toushi / HatObj
EQUIP_POS_BUBBLE: Final[int] = 7        # 泡泡 / paopao
EQUIP_POS_ROOM_SKIN: Final[int] = 8     # 房间皮肤 / baojian

PERSISTENT_EQUIP_POSITIONS: Final[frozenset[int]] = frozenset(range(0, 9))
BATTLE_WEAPON_EQUIP_POSITIONS: Final[frozenset[int]] = frozenset(
    {EQUIP_POS_RIGHT_WEAPON, EQUIP_POS_LEFT_SHIELD}
)

EQUIP_POS_NAMES: Final[Mapping[int, str]] = {
    EQUIP_POS_HEAD: "head",
    EQUIP_POS_BODY: "body",
    EQUIP_POS_BACK: "back",
    EQUIP_POS_BOOTS: "boots",
    EQUIP_POS_GLOVES: "gloves",
    EQUIP_POS_FACE: "face",
    EQUIP_POS_HAT_ORNAMENT: "hat_ornament",
    EQUIP_POS_BUBBLE: "bubble",
    EQUIP_POS_ROOM_SKIN: "room_skin",
    EQUIP_POS_RIGHT_WEAPON: "right_weapon",
    EQUIP_POS_LEFT_SHIELD: "left_shield",
}

#: ItemBase.Type value required by 0x1003c6a4 and 0x1003cb38 for equippable items.
ITEM_TYPE_EQUIPMENT: Final[int] = 2

#: Source bag types allowed by 0x1003cb10 for equipping into ePackageID_Equip(3).
EQUIP_SOURCE_BAGS: Final[frozenset[int]] = frozenset(
    {PackageID.MAIN, PackageID.VIP, PackageID.MAIN_2}
)

_MOVE_STRUCT = struct.Struct("<BBIBB")
_SWAP_C2S_STRUCT = struct.Struct("<BBIIH")
_SWAP_S2C_STRUCT = struct.Struct("<BBIIBBBB")


class EquipmentCodecError(ValueError):
    """Raised when an equipment frame, coordinate, or catalog entry is invalid."""


def _as_bytes(data: object, label: str = "frame") -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise EquipmentCodecError(f"{label} must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def _check_int(value: object, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EquipmentCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not lo <= value <= hi:
        raise EquipmentCodecError(f"{name} must be in {lo}..{hi}, got {value}")
    return value


def _check_bag_and_slot(bag_type: object, slot: object, *, label: str = "coord") -> Tuple[int, int]:
    bag = _check_int(bag_type, f"{label}.bag_type", 1, 6)
    cell = _check_int(slot, f"{label}.slot", 0, MAX_U8)
    fixed_limit = PackageID.FIXED_GRID_SLOTS.get(bag)
    if fixed_limit is not None:
        if fixed_limit == 0:
            raise EquipmentCodecError(
                f"{label}.bag_type {bag} ({PackageID.NAMES[bag]}) has 0 UI grid slots"
            )
        if cell >= fixed_limit:
            raise EquipmentCodecError(
                f"{label}.slot {cell} exceeds fixed grid limit {fixed_limit} "
                f"for {PackageID.NAMES[bag]}"
            )
    return bag, cell


def _check_header_and_len(
    frame: object,
    family: int,
    command: int,
    expected_len: int,
    label: str,
    *,
    allow_longer: bool = False,
) -> Tuple[bytes, bytes]:
    raw = _as_bytes(frame, label=label)
    if len(raw) < expected_len:
        raise EquipmentCodecError(
            f"{label} ({family:02x}/{command:02x}) requires {expected_len}B, got {len(raw)}B"
        )
    if raw[0] != family or raw[1] != command:
        raise EquipmentCodecError(
            f"{label} header mismatch: expected {family:02x}/{command:02x}, "
            f"got {raw[0]:02x}/{raw[1]:02x}"
        )
    if len(raw) > expected_len and not allow_longer:
        raise EquipmentCodecError(
            f"{label} requires exact {expected_len}B, got {len(raw)}B"
        )
    return raw[:expected_len], raw[expected_len:]


# ---------------------------------------------------------------------------
# C2S 0x06/0x07 (8B) & S2C 0x06/0x09 (8B)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class MoveItemRequest:
    """C2S ``0x06/0x07`` (8B): move/equip/unequip one item into an empty cell.

    Built by ``0x10038f30``::

        [0]    u8   family      = 0x06
        [1]    u8   command     = 0x07
        [2..5] u32  instance_id (>= 1)
        [6]    u8   dst_bag     (ePackageID_*: 1..6)
        [7]    u8   dst_slot    (0-based cell / equipPos)
    """

    FAMILY: ClassVar[int] = EQUIPMENT_FAMILY
    COMMAND: ClassVar[int] = CMD_C2S_MOVE_ITEM
    EXACT_LENGTH: ClassVar[int] = LEN_C2S_MOVE_ITEM

    instance_id: int
    dst_bag: int
    dst_slot: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int(self.instance_id, "instance_id", 1, MAX_U32)
        _check_bag_and_slot(self.dst_bag, self.dst_slot, label="dst")
        if not isinstance(self.trailing, bytes):
            raise EquipmentCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise EquipmentCodecError("raw must be bytes")

    def encode(self) -> bytes:
        return _MOVE_STRUCT.pack(
            self.FAMILY, self.COMMAND, self.instance_id, self.dst_bag, self.dst_slot
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "MoveItemRequest":
        body, trailing = _check_header_and_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__,
            allow_longer=allow_longer,
        )
        _, _, instance_id, dst_bag, dst_slot = _MOVE_STRUCT.unpack(body)
        return cls(
            instance_id=instance_id,
            dst_bag=dst_bag,
            dst_slot=dst_slot,
            trailing=trailing,
            raw=_as_bytes(frame),
        )


@dataclass(frozen=True, slots=True)
class MoveItemResponse:
    """S2C ``0x06/0x09`` (8B): commit move of one item to ``(bag_type, slot)``.

    Dispatched by ``0x10082fc0`` case ``0x09`` (``0x1008324e -> 0x100397b0``).
    """

    FAMILY: ClassVar[int] = EQUIPMENT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_MOVE_ITEM
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_MOVE_ITEM

    instance_id: int
    bag_type: int
    slot: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int(self.instance_id, "instance_id", 1, MAX_U32)
        _check_bag_and_slot(self.bag_type, self.slot, label="target")
        if not isinstance(self.trailing, bytes):
            raise EquipmentCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise EquipmentCodecError("raw must be bytes")

    def encode(self) -> bytes:
        return _MOVE_STRUCT.pack(
            self.FAMILY, self.COMMAND, self.instance_id, self.bag_type, self.slot
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "MoveItemResponse":
        body, trailing = _check_header_and_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__,
            allow_longer=allow_longer,
        )
        _, _, instance_id, bag_type, slot = _MOVE_STRUCT.unpack(body)
        return cls(
            instance_id=instance_id,
            bag_type=bag_type,
            slot=slot,
            trailing=trailing,
            raw=_as_bytes(frame),
        )


# ---------------------------------------------------------------------------
# C2S 0x06/0x04 (12B) & S2C 0x06/0x0b (14B)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class SwapItemRequest:
    """C2S ``0x06/0x04`` (12B): swap two item instances (same-slot replace).

    Built by ``0x10038dd0``::

        [0]      u8   family          = 0x06
        [1]      u8   command         = 0x04
        [2..5]   u32  src_instance_id (>= 1)
        [6..9]   u32  dst_instance_id (>= 1, != src_instance_id)
        [10..11] u16  reserved_u16    = 0xFFFF (0x10038e1e)
    """

    FAMILY: ClassVar[int] = EQUIPMENT_FAMILY
    COMMAND: ClassVar[int] = CMD_C2S_SWAP_ITEM
    EXACT_LENGTH: ClassVar[int] = LEN_C2S_SWAP_ITEM

    src_instance_id: int
    dst_instance_id: int
    reserved_u16: int = C2S_SWAP_RESERVED_U16
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int(self.src_instance_id, "src_instance_id", 1, MAX_U32)
        _check_int(self.dst_instance_id, "dst_instance_id", 1, MAX_U32)
        if self.src_instance_id == self.dst_instance_id:
            raise EquipmentCodecError(
                f"src_instance_id and dst_instance_id must differ ({self.src_instance_id})"
            )
        _check_int(self.reserved_u16, "reserved_u16", 0, MAX_U16)
        if not isinstance(self.trailing, bytes):
            raise EquipmentCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise EquipmentCodecError("raw must be bytes")

    def encode(self, *, allow_non_ffff_reserved: bool = False) -> bytes:
        if not allow_non_ffff_reserved and self.reserved_u16 != C2S_SWAP_RESERVED_U16:
            raise EquipmentCodecError(
                f"C2S 0x06/0x04 trailing u16 must be 0xFFFF, got 0x{self.reserved_u16:04x}"
            )
        return _SWAP_C2S_STRUCT.pack(
            self.FAMILY,
            self.COMMAND,
            self.src_instance_id,
            self.dst_instance_id,
            self.reserved_u16,
        )

    @classmethod
    def decode(
        cls,
        frame: bytes,
        *,
        allow_longer: bool = False,
        allow_non_ffff_reserved: bool = False,
    ) -> "SwapItemRequest":
        body, trailing = _check_header_and_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__,
            allow_longer=allow_longer,
        )
        _, _, src_id, dst_id, reserved_u16 = _SWAP_C2S_STRUCT.unpack(body)
        if not allow_non_ffff_reserved and reserved_u16 != C2S_SWAP_RESERVED_U16:
            raise EquipmentCodecError(
                f"C2S 0x06/0x04 trailing u16 must be 0xFFFF, got 0x{reserved_u16:04x}"
            )
        return cls(
            src_instance_id=src_id,
            dst_instance_id=dst_id,
            reserved_u16=reserved_u16,
            trailing=trailing,
            raw=_as_bytes(frame),
        )


@dataclass(frozen=True, slots=True)
class SwapItemResponse:
    """S2C ``0x06/0x0b`` (14B): commit atomic coordinate swap of two items.

    Dispatched by ``0x10082fc0`` case ``0x0b`` (``0x1008327d -> 0x10039eb0``)::

        [0]      u8   family        = 0x06
        [1]      u8   command       = 0x0b
        [2..5]   u32  instance_id_1 -> (bag_1, slot_1)
        [6..9]   u32  instance_id_2 -> (bag_2, slot_2)
        [10]     u8   bag_1
        [11]     u8   slot_1
        [12]     u8   bag_2
        [13]     u8   slot_2
    """

    FAMILY: ClassVar[int] = EQUIPMENT_FAMILY
    COMMAND: ClassVar[int] = CMD_S2C_SWAP_ITEM
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_SWAP_ITEM

    instance_id_1: int
    instance_id_2: int
    bag_1: int
    slot_1: int
    bag_2: int
    slot_2: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int(self.instance_id_1, "instance_id_1", 1, MAX_U32)
        _check_int(self.instance_id_2, "instance_id_2", 1, MAX_U32)
        if self.instance_id_1 == self.instance_id_2:
            raise EquipmentCodecError("instance_id_1 and instance_id_2 must differ")
        b1, s1 = _check_bag_and_slot(self.bag_1, self.slot_1, label="loc1")
        b2, s2 = _check_bag_and_slot(self.bag_2, self.slot_2, label="loc2")
        if (b1, s1) == (b2, s2):
            raise EquipmentCodecError(f"swap destinations must differ: {(b1, s1)}")
        if not isinstance(self.trailing, bytes):
            raise EquipmentCodecError("trailing must be bytes")
        if not isinstance(self.raw, bytes):
            raise EquipmentCodecError("raw must be bytes")

    def encode(self) -> bytes:
        return _SWAP_S2C_STRUCT.pack(
            self.FAMILY,
            self.COMMAND,
            self.instance_id_1,
            self.instance_id_2,
            self.bag_1,
            self.slot_1,
            self.bag_2,
            self.slot_2,
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "SwapItemResponse":
        body, trailing = _check_header_and_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__,
            allow_longer=allow_longer,
        )
        _, _, id1, id2, b1, s1, b2, s2 = _SWAP_S2C_STRUCT.unpack(body)
        return cls(
            instance_id_1=id1,
            instance_id_2=id2,
            bag_1=b1,
            slot_1=s1,
            bag_2=b2,
            slot_2=s2,
            trailing=trailing,
            raw=_as_bytes(frame),
        )


# ---------------------------------------------------------------------------
# Convenience encode/decode helpers
# ---------------------------------------------------------------------------

def encode_move_item_request(instance_id: int, dst_bag: int, dst_slot: int) -> bytes:
    """Encode C2S ``0x06/0x07`` (8B)."""
    return MoveItemRequest(instance_id=instance_id, dst_bag=dst_bag, dst_slot=dst_slot).encode()


def decode_move_item_request(frame: bytes, *, allow_longer: bool = False) -> MoveItemRequest:
    return MoveItemRequest.decode(frame, allow_longer=allow_longer)


def encode_move_item_response(instance_id: int, bag_type: int, slot: int) -> bytes:
    """Encode S2C ``0x06/0x09`` (8B)."""
    return MoveItemResponse(instance_id=instance_id, bag_type=bag_type, slot=slot).encode()


def decode_move_item_response(frame: bytes, *, allow_longer: bool = False) -> MoveItemResponse:
    return MoveItemResponse.decode(frame, allow_longer=allow_longer)


def encode_swap_item_request(
    src_instance_id: int,
    dst_instance_id: int,
    *,
    reserved_u16: int = C2S_SWAP_RESERVED_U16,
    allow_non_ffff_reserved: bool = False,
) -> bytes:
    """Encode C2S ``0x06/0x04`` (12B)."""
    return SwapItemRequest(
        src_instance_id=src_instance_id,
        dst_instance_id=dst_instance_id,
        reserved_u16=reserved_u16,
    ).encode(allow_non_ffff_reserved=allow_non_ffff_reserved)


def decode_swap_item_request(
    frame: bytes,
    *,
    allow_longer: bool = False,
    allow_non_ffff_reserved: bool = False,
) -> SwapItemRequest:
    return SwapItemRequest.decode(
        frame,
        allow_longer=allow_longer,
        allow_non_ffff_reserved=allow_non_ffff_reserved,
    )


def encode_swap_item_response(
    instance_id_1: int,
    instance_id_2: int,
    bag_1: int,
    slot_1: int,
    bag_2: int,
    slot_2: int,
) -> bytes:
    """Encode S2C ``0x06/0x0b`` (14B)."""
    return SwapItemResponse(
        instance_id_1=instance_id_1,
        instance_id_2=instance_id_2,
        bag_1=bag_1,
        slot_1=slot_1,
        bag_2=bag_2,
        slot_2=slot_2,
    ).encode()


def decode_swap_item_response(frame: bytes, *, allow_longer: bool = False) -> SwapItemResponse:
    return SwapItemResponse.decode(frame, allow_longer=allow_longer)


def decode_c2s_equipment_packet(
    frame: bytes, *, allow_longer: bool = False
) -> MoveItemRequest | SwapItemRequest:
    """Decode a supported C2S equipment packet (``06/04`` or ``06/07``)."""
    raw = _as_bytes(frame)
    if len(raw) < 2 or raw[0] != EQUIPMENT_FAMILY:
        raise EquipmentCodecError("expected family 0x06 C2S equipment packet")
    if raw[1] == CMD_C2S_MOVE_ITEM:
        return MoveItemRequest.decode(raw, allow_longer=allow_longer)
    if raw[1] == CMD_C2S_SWAP_ITEM:
        return SwapItemRequest.decode(raw, allow_longer=allow_longer)
    raise EquipmentCodecError(f"unsupported C2S family 0x06 equipment command 0x{raw[1]:02x}")


# ---------------------------------------------------------------------------
# ItemBase / EquipBase pure-data catalog & rule validation
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class EquipItemSpec:
    """Joined ``ItemBase.tbl32`` + ``EquipBase.tbl32`` static metadata for one item."""

    item_id: int
    name: str
    item_type: int
    equip_pos: int
    profession_id: int = 0
    profession_level: int = 0
    user_level: int = 1
    attribute_name: str = ""
    objfile: str = ""
    equip_group_id: int = 0

    def __post_init__(self) -> None:
        _check_int(self.item_id, "item_id", 1, MAX_U16)
        _check_int(self.item_type, "item_type", 0, MAX_U8)
        _check_int(self.equip_pos, "equip_pos", 0, MAX_U8)
        _check_int(self.profession_id, "profession_id", 0, MAX_U8)
        _check_int(self.profession_level, "profession_level", 0, MAX_U8)
        _check_int(self.user_level, "user_level", 0, MAX_U8)
        _check_int(self.equip_group_id, "equip_group_id", 0, MAX_U16)

    @property
    def is_persistent_cosmetic(self) -> bool:
        return (
            self.item_type == ITEM_TYPE_EQUIPMENT
            and self.equip_pos in PERSISTENT_EQUIP_POSITIONS
            and self.profession_id == 0
        )


class EquipmentCatalog:
    """In-memory validator built from ``ItemBase.tbl32`` + ``EquipBase.tbl32`` rows."""

    def __init__(self, specs: Iterable[EquipItemSpec]) -> None:
        by_id: dict[int, EquipItemSpec] = {}
        for spec in specs:
            if not isinstance(spec, EquipItemSpec):
                raise EquipmentCodecError(f"expected EquipItemSpec, got {type(spec).__name__}")
            if spec.item_id in by_id:
                raise EquipmentCodecError(f"duplicate item_id {spec.item_id} in EquipmentCatalog")
            by_id[spec.item_id] = spec
        self._by_id: Mapping[int, EquipItemSpec] = by_id

    @property
    def item_ids(self) -> frozenset[int]:
        return frozenset(self._by_id)

    def get(self, item_id: int) -> EquipItemSpec | None:
        return self._by_id.get(item_id)

    def require_persistent_cosmetic(
        self,
        item_id: int,
        *,
        target_slot: int | None = None,
        char_level: int = 1,
    ) -> EquipItemSpec:
        """Validate ``ItemBase``/``EquipBase`` rules for persistent appearance equip."""
        _check_int(item_id, "item_id", 1, MAX_U32)
        _check_int(char_level, "char_level", 1, MAX_U8)
        if target_slot is not None:
            _check_int(target_slot, "target_slot", 0, MAX_U8)
        spec = self._by_id.get(item_id)
        if spec is None:
            raise EquipmentCodecError(f"item_id {item_id} is not present in EquipBase/ItemBase")
        if spec.item_type != ITEM_TYPE_EQUIPMENT:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) has ItemBase.Type={spec.item_type}, expected 2"
            )
        if spec.equip_pos in BATTLE_WEAPON_EQUIP_POSITIONS:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) uses battle slot {spec.equip_pos}; "
                "temporary battle weapons are separate from persistent cosmetics"
            )
        if spec.equip_pos not in PERSISTENT_EQUIP_POSITIONS:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) has unsupported equipPos={spec.equip_pos}"
            )
        if spec.profession_id != 0 or spec.profession_level != 0:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) requires profession "
                f"({spec.profession_id}, {spec.profession_level}) and cannot be equipped as cosmetic"
            )
        if char_level < spec.user_level:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) requires userlevel {spec.user_level}, "
                f"character is level {char_level}"
            )
        if target_slot is not None and target_slot != spec.equip_pos:
            raise EquipmentCodecError(
                f"item_id {item_id} ({spec.name}) requires equipPos={spec.equip_pos}, "
                f"got target_slot={target_slot}"
            )
        return spec

    @classmethod
    def from_tblx_rows(
        cls,
        item_rows: Iterable[Mapping[str, Any]],
        equip_rows: Iterable[Mapping[str, Any]],
    ) -> "EquipmentCatalog":
        items_by_id = {int(row["id"]): row for row in item_rows}
        specs: list[EquipItemSpec] = []
        for erow in equip_rows:
            item_id = int(erow["ID"])
            irow = items_by_id.get(item_id)
            if irow is None:
                continue
            specs.append(
                EquipItemSpec(
                    item_id=item_id,
                    name=str(irow.get("name", erow.get("EquipName", ""))),
                    item_type=int(irow["Type"]),
                    equip_pos=int(erow["equipPos"]),
                    profession_id=int(erow["professionID"]),
                    profession_level=int(erow["professionLevel"]),
                    user_level=int(irow.get("userlevel", 1)),
                    attribute_name=str(erow.get("AttributeName", "")),
                    objfile=str(irow.get("objfile", "")),
                    equip_group_id=int(erow.get("EquipGroupID", 0)),
                )
            )
        return cls(specs)

    @classmethod
    def from_report_dict(cls, data: Mapping[str, Any]) -> "EquipmentCatalog":
        entries = data.get("equip_items")
        if not isinstance(entries, list) or not entries:
            raise EquipmentCodecError("protocol report missing non-empty 'equip_items'")
        specs = [
            EquipItemSpec(
                item_id=int(row["item_id"]),
                name=str(row["name"]),
                item_type=int(row["item_type"]),
                equip_pos=int(row["equip_pos"]),
                profession_id=int(row.get("profession_id", 0)),
                profession_level=int(row.get("profession_level", 0)),
                user_level=int(row.get("user_level", 1)),
                attribute_name=str(row.get("attribute_name", "")),
                objfile=str(row.get("objfile", "")),
                equip_group_id=int(row.get("equip_group_id", 0)),
            )
            for row in entries
        ]
        return cls(specs)


# ---------------------------------------------------------------------------
# Login restore & 04/24 merge helpers
# ---------------------------------------------------------------------------

def equipped_wire_item_from_storage(
    item: StorageInventoryItemLike,
    *,
    equip_pos: int,
    viewed: bool = True,
    overdue: bool = False,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
) -> WireItem:
    """Adapt a storage ``InventoryItem`` into a verified ``ePackageID_Equip(3)`` ``WireItem``."""
    _check_int(equip_pos, "equip_pos", 0, max(PERSISTENT_EQUIP_POSITIONS))
    if equip_pos not in PERSISTENT_EQUIP_POSITIONS:
        raise EquipmentCodecError(
            f"persistent equip_pos must be in 0..8, got {equip_pos}"
        )
    if not isinstance(viewed, bool) or not isinstance(overdue, bool):
        raise EquipmentCodecError("viewed and overdue must be bool")
    item_id = _check_int(item.item_id, "item.item_id", 1, MAX_U16)
    if allowed_item_ids is not None and item_id not in allowed_item_ids:
        raise EquipmentCodecError(f"item_id {item_id} is not in allowed allowlist")
    expires_at = _check_int(item.expires_at, "item.expires_at", 0, MAX_U32)
    if not isinstance(item.bound, bool):
        raise EquipmentCodecError("item.bound must be bool")
    attr = ItemAttribute(
        num=_check_int(item.quantity, "item.quantity", 1, MAX_U32),
        bind=item.bound,
        overdue_time_in_sec=expires_at if expires_at > 0 else None,
        overdue=overdue,
        viewed=viewed,
    )
    return WireItem(
        instance_id=_check_int(item.instance_id, "item.instance_id", 1, MAX_U32),
        item_base_id=item_id,
        bag_type=PackageID.EQUIP,
        slot=equip_pos,
        attribute=attr,
    )


def build_login_inventory_and_equip_frames(
    bag_items: Sequence[StorageInventoryItemLike],
    equipped_entries: Sequence[Tuple[StorageInventoryItemLike, int]],
    *,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
    now: int | None = None,
) -> Tuple[bytes, ...]:
    """Build complete S2C login/relogin restoration frames for Main(1) + Equip(3).

    Order:
    1. ``0x06/0x02`` (``AllItemData``, ``viewed=True``) combining unequipped
       ``Main(1)`` items and equipped ``Equip(3)`` items (omitted if both empty).
    2. ``0x06/0x23(bag_type=1, capacity=main_capacity)`` to rebuild Main bag.
    3. ``0x06/0x23(bag_type=3, capacity=16)`` to rebuild ``ePackageID_Equip``
       and refresh the Backpack paperdoll (``0x06/0x1f`` does NOT touch bag 3).
    """
    _check_int(main_capacity, "main_capacity", 1, MAIN_BAG_GRID_SLOTS)
    if now is not None:
        _check_int(now, "now", 0, MAX_U32)

    wire_items: list[WireItem] = []
    for item in bag_items:
        is_overdue = bool(now is not None and item.expires_at > 0 and item.expires_at <= now)
        wire_items.append(
            wire_item_from_storage(
                item,
                main_capacity=main_capacity,
                viewed=True,
                overdue=is_overdue,
                allowed_item_ids=allowed_item_ids,
            )
        )
    for item, equip_pos in equipped_entries:
        is_overdue = bool(now is not None and item.expires_at > 0 and item.expires_at <= now)
        wire_items.append(
            equipped_wire_item_from_storage(
                item,
                equip_pos=equip_pos,
                viewed=True,
                overdue=is_overdue,
                allowed_item_ids=allowed_item_ids,
            )
        )

    frames: list[bytes] = []
    if wire_items:
        frames.append(encode_all_items_snapshot(wire_items))
    frames.append(encode_package_capacity(PackageID.MAIN, main_capacity))
    frames.append(encode_package_capacity(PackageID.EQUIP, EQUIP_BAG_CAPACITY))
    return tuple(frames)


def merge_actor_equip_slots(
    persistent_slots: Mapping[int, int] | Sequence[EquipSlotItem | Tuple[int, int]],
    *,
    right_weapon_item_id: int = 0,
    left_shield_item_id: int = 0,
) -> Tuple[EquipSlotItem, ...]:
    """Merge persistent cosmetic slots (``0..8``) with battle weapon ``129`` / shield ``130``.

    ``SODM::04/24`` (``0x101e67b0..0x101e69b6``) zeroes all 11 character slots
    before applying entries. Sending cosmetic slots without ``129``/``130``
    would clear the player's battle weapon/shield. This helper enforces strict
    separation: ``persistent_slots`` may only specify ``0..8``, while battle
    slots ``129`` and ``130`` come exclusively from ``right_weapon_item_id`` and
    ``left_shield_item_id`` (omitted when ``0``).
    """
    _check_int(right_weapon_item_id, "right_weapon_item_id", 0, MAX_U16)
    _check_int(left_shield_item_id, "left_shield_item_id", 0, MAX_U16)

    cosmetic_by_pos: dict[int, int] = {}
    if isinstance(persistent_slots, Mapping):
        pairs = list(persistent_slots.items())
    else:
        pairs = [
            (entry.equip_pos, entry.item_base_id)
            if isinstance(entry, EquipSlotItem)
            else (entry[0], entry[1])
            for entry in persistent_slots
        ]

    for pos, item_id in pairs:
        p = _check_int(pos, "equip_pos", 0, MAX_U8)
        if p not in PERSISTENT_EQUIP_POSITIONS:
            raise EquipmentCodecError(
                f"persistent_slots only allows cosmetic positions 0..8, got {p}"
            )
        iid = _check_int(item_id, f"persistent_slots[{p}]", 1, MAX_U16)
        if p in cosmetic_by_pos:
            raise EquipmentCodecError(f"duplicate persistent equip_pos {p}")
        cosmetic_by_pos[p] = iid

    merged = [
        EquipSlotItem(equip_pos=pos, item_base_id=cosmetic_by_pos[pos])
        for pos in sorted(cosmetic_by_pos)
    ]
    if right_weapon_item_id > 0:
        merged.append(
            EquipSlotItem(equip_pos=EQUIP_POS_RIGHT_WEAPON, item_base_id=right_weapon_item_id)
        )
    if left_shield_item_id > 0:
        merged.append(
            EquipSlotItem(equip_pos=EQUIP_POS_LEFT_SHIELD, item_base_id=left_shield_item_id)
        )
    return tuple(merged)


def build_merged_actor_equip_sync(
    char_id: int,
    persistent_slots: Mapping[int, int] | Sequence[EquipSlotItem | Tuple[int, int]],
    *,
    right_weapon_item_id: int = 0,
    left_shield_item_id: int = 0,
) -> bytes:
    """Encode ``S2C 04/24`` preserving both persistent cosmetics and battle weapon/shield."""
    _check_int(char_id, "char_id", 0, MAX_U32)
    merged = merge_actor_equip_slots(
        persistent_slots,
        right_weapon_item_id=right_weapon_item_id,
        left_shield_item_id=left_shield_item_id,
    )
    return encode_actor_equip_sync(char_id, merged)
