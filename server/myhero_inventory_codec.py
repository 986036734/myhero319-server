"""MyHero S2C inventory / backpack wire protocol codec (family ``0x06``).

Pure-data module (stdlib only, zero file, network, or database I/O). Every wire
offset, field width, endianness, protobuf tag, jump-table case, and UI consumer
path below is statically verified against the legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_inventory_protocol.py``
and cross-checked against ``Backpack.lua``, ``Backpack.layout``,
``MainOption.lua``, ``ItemBase.tbl32``, and ``ShopItem.tbl32``.

Verified S2C dispatch & UI consumer chain
-----------------------------------------
1. ``NetWorkService`` family ``0x06`` -> internal event ``0x0c76`` ->
   ``MainLogicService`` (``0x100236cb``) -> ``GameProcedure::vtable+0x30``
   (``0x10082fc0``, shared by all 8 ``GamePro_*`` vtables).
2. ``0x10082fc0`` switches on ``wire[1]`` (``0x01..0x32``) via index table
   ``0x100835a4`` and jump table ``0x10083548``.
3. Proven inventory initialization & item-grant S2C commands:
   - ``0x06/0x1f`` (``0x10083030 -> 0x1003b720``): 10-byte package-capacity
     initializer. Reads ``wire[2]`` (Main), ``wire[3]`` (Time), ``wire[8]``
     (Vip), ``wire[9]`` (Main_2); ``wire[4..7]`` are unread by the client and
     encoded as four zero bytes. Stores capacities in ``PackageManager+0x28``
     and invokes ``0x10039ff0`` on bags ``1, 6, 4, 2``.
   - ``0x06/0x23`` (``0x10083040 -> 0x10039ff0``): 4-byte single-bag capacity
     and rebuild frame: ``u8 bag_type (1..6)``, ``u8 capacity``. Stores
     ``PackageManager+0x28[bag_type] = capacity``, raises ``ege_Package_Clear``
     (``0x528``), then emits ``ege_Package_Create`` (``0x529``) for every grid
     slot (``0..total_slots-1``), looking up existing items by ``(bag_type,
     slot)`` in ``PackageManager+0x08`` via ``0x10038d30``.
     **CRITICAL:** ``bag_type`` outside ``1..6`` dereferences NULL at
     ``0x1003a082`` (``mov ecx, dword ptr [0]``).
   - ``0x06/0x02`` (``0x10083105``): batch item load / snapshot frame:
     ``u8 0x06, u8 0x02, u16 LE pb_len, bytes[pb_len]``. The body is protobuf2
     ``command.userdata.AllItemData`` (``repeated bytes itemData = 1``). Each
     element is a custom binary ``ItemData`` blob (NOT an empty protobuf; the
     empty ``command.userdata.ItemData`` descriptor is unused here). Upserts
     each item via ``0x10039600(mgr, ptr, live_notify=0)``, raises
     ``ege_Package_UpdateOneItem`` (``0x52b``), and raises
     ``ege_Package_AddNewItem`` (``0x52c``) when ``bag_type in {1, 4, 6}`` and
     ``ItemAttribute.viewed == False``. Does **not** clear existing items in
     ``PackageManager+0x08``.
   - ``0x06/0x01`` (``0x10083082``): single item grant frame:
     ``u8 0x06, u8 0x01, ItemData``. Same ``ItemData`` binary blob as
     ``0x06/0x02``, but passes ``live_notify=1`` to ``0x10039600``, enabling
     the live-obtain hook ``0x100aa720`` when the player state flag is set.
4. Proven custom binary ``ItemData`` layout (``0x1005e6c0``):
   - ``[+0x00..+0x03]`` u32 LE ``instance_id`` (``dwThisID``, map key in
     ``PackageManager+0x08``)
   - ``[+0x04..+0x05]`` u16 LE ``item_base_id`` (looked up in
     ``tableItemBase`` / ``ItemBase.tbl32``; 66-byte row copied to
     ``ItemObject+0x38``)
   - ``[+0x06]``        u8     ``bag_type`` (``ePackageID_*``: 1..6)
   - ``[+0x07]``        u8     ``slot`` (0-based wire grid index)
   - ``[+0x08..+0x09]`` u16 LE ``attr_len`` (byte length of protobuf2
     ``command.item.ItemAttribute``)
   - ``[+0x0a..+0x0a+attr_len]`` serialized ``command.item.ItemAttribute``
     (``required uint32 num = 1``; optional ``bind``, ``overdueTimeInSec``
     [absolute Unix epoch seconds, proven at ``0x100833ff..0x10083420``],
     ``overdue``, ``received``, ``used``, ``viewed``, ``validtimes``,
     ``realprofessionlevel``, ``initTimeInDay``, ``overdueTimeInSecOnReceive``).
5. Proven UI display consumer:
   - ``Backpack.lua`` maps ``baoguo`` -> ``PackageID=1`` (``ePackageID_Main``),
     ``baoguo2`` -> ``6``, ``baoguoVip`` -> ``4``, ``linshibaoguo`` -> ``5``.
   - ``ege_Package_Create`` (``0x529``) and ``ege_Package_UpdateOneItem``
     (``0x52b``) call ``ItemBox:CreateOneItem`` / ``UpdateOneItem`` ->
     ``ItemCell`` ctor ``0x10133840`` -> event ``0x531`` ->
     ``PackageManager::GetItemDisplayInfo`` (``0x1003a300``), which reads
     ``ItemBase.name`` (``+0x3c``), ``iconName`` (``+0x5b``), ``desc``
     (``+0x5f``), ``sellMoneyType`` (``+0x4c``), ``ItemAttribute.num``
     (``+0x14``), ``ItemAttribute.bind`` (``+0x18`` + ``has_bind`` bit), and
     ``ItemAttribute.overdue`` (``+0x20``).
   - ``ege_Package_AddOneItem`` (``0x52a``) is dead/empty in ``Backpack.lua``
     and never emitted by ``EngineCore.dll``.
   - ``0x52c`` is ``ege_Package_AddNewItem`` (HUD new-item badge in
     ``MainOption.lua``), NOT ``DelOneItem`` (which is ``0x530``).

Storage vs wire coordinate boundary
-----------------------------------
``server/myhero_inventory.py`` stores ``InventoryItem(instance_id, char_id,
bag_id=1, slot, item_id, quantity, bound, expires_at)``. Wire coordinates are
NOT identical to unbounded storage fields:
- Wire ``item_base_id`` is ``u16`` (``1..65535``); storage allows ``u32``.
- Wire ``ePackageID_Main`` (``1``) has a hardcoded 25-cell UI grid
  (``0x1003a05e``: ``0x19``) with default unlocked capacity ``15``
  (``0x1003b775``: ``0x0f``). Wire ``slot`` is ``u8`` and must lie in
  ``0..unlocked_capacity-1`` (and ``<= 24``) to render in an unlocked Main cell.
- Use :func:`wire_item_from_storage` to enforce these bounds explicitly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final, Iterable, Mapping, Protocol, Sequence

INVENTORY_FAMILY: Final[int] = 0x06

CMD_ADD_ONE_ITEM: Final[int] = 0x01
CMD_ALL_ITEMS_SNAPSHOT: Final[int] = 0x02
CMD_PACKAGE_SIZES: Final[int] = 0x1F
CMD_PACKAGE_CAPACITY: Final[int] = 0x23

#: Fixed wire sizes / header sizes.
ITEM_HEADER_SIZE: Final[int] = 10  # <IHBBH: instance_id, item_base_id, bag_type, slot, attr_len
ADD_ONE_HEADER_SIZE: Final[int] = 2 + ITEM_HEADER_SIZE
ALL_ITEMS_HEADER_SIZE: Final[int] = 4  # <BBH: family, cmd, pb_len
PACKAGE_SIZES_FRAME_SIZE: Final[int] = 10  # <BBBB4sBB
PACKAGE_CAPACITY_FRAME_SIZE: Final[int] = 4  # <BBBB

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

_ITEM_HEADER_STRUCT = struct.Struct("<IHBBH")
_ALL_ITEMS_HEADER_STRUCT = struct.Struct("<BBH")
_PACKAGE_SIZES_STRUCT = struct.Struct("<BBBB4sBB")
_PACKAGE_CAPACITY_STRUCT = struct.Struct("<BBBB")


class InventoryCodecError(ValueError):
    """Raised when an S2C inventory frame, item, or attribute is invalid."""


class PackageID:
    """``ePackageID_*`` enum registered at ``0x100fcbcc..0x100fcdc4``."""

    NONE: Final[int] = 0
    MAIN: Final[int] = 1
    TIME: Final[int] = 2
    EQUIP: Final[int] = 3
    VIP: Final[int] = 4
    TEMP: Final[int] = 5
    MAIN_2: Final[int] = 6
    MAX: Final[int] = 7

    VALID_WIRE_BAGS: Final[frozenset[int]] = frozenset({1, 2, 3, 4, 5, 6})

    NAMES: Final[Mapping[int, str]] = {
        0: "ePackageID_None",
        1: "ePackageID_Main",
        2: "ePackageID_Time",
        3: "ePackageID_Equip",
        4: "ePackageID_Vip",
        5: "ePackageID_Temp",
        6: "ePackageID_Main_2",
        7: "ePackageID_Max",
    }

    #: Total visual grid cells created by ``0x10039ff0`` (jump table ``0x1003a2dc``).
    #: ``VIP`` (4) uses its runtime capacity directly rather than a fixed constant.
    FIXED_GRID_SLOTS: Final[Mapping[int, int]] = {
        1: 25,  # 0x19 @ 0x1003a05e
        2: 0,   # 0x00 @ 0x1003a072
        3: 16,  # 0x10 @ 0x1003a068
        5: 20,  # 0x14 @ 0x1003a078
        6: 25,  # 0x19 @ 0x1003a05e
    }

    #: Default unlocked capacities set by ``0x1003b720(NULL)`` during ``GamePro_Login``.
    DEFAULT_CAPACITIES: Final[Mapping[int, int]] = {
        1: 15,  # 0x0f @ 0x1003b775
        2: 0,   # 0x00 @ 0x1003b77c
        3: 16,  # 0x10 @ 0x1003b780
        4: 0,   # 0x00 @ 0x1003b77c
        5: 20,  # 0x14 @ 0x1003b787
        6: 0,   # 0x00 @ 0x1003b77c
    }


#: Main bag (``ePackageID_Main = 1``) UI grid size and login default capacity.
MAIN_BAG_GRID_SLOTS: Final[int] = PackageID.FIXED_GRID_SLOTS[PackageID.MAIN]
DEFAULT_MAIN_BAG_CAPACITY: Final[int] = PackageID.DEFAULT_CAPACITIES[PackageID.MAIN]


class StorageInventoryItemLike(Protocol):
    """Structural protocol matching ``server.myhero_inventory.InventoryItem``."""

    instance_id: int
    bag_id: int
    slot: int
    item_id: int
    quantity: int
    bound: bool
    expires_at: int


def _as_bytes(payload: object, *, label: str = "payload") -> bytes:
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise InventoryCodecError(f"{label} must be bytes-like, got {type(payload).__name__}")
    return bytes(payload)


def _check_int(value: object, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InventoryCodecError(
            f"{name} must be an int (bool is not allowed), got {type(value).__name__}"
        )
    if not lo <= value <= hi:
        raise InventoryCodecError(f"{name} must be in {lo}..{hi}, got {value}")
    return value


def _check_opt_bool(value: object, name: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise InventoryCodecError(f"{name} must be bool or None, got {type(value).__name__}")
    return value


def _check_opt_u32(value: object, name: str) -> int | None:
    if value is None:
        return None
    return _check_int(value, name, 0, MAX_U32)


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise InventoryCodecError(f"varint value must be non-negative, got {value}")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            return bytes(out)


def _decode_varint(data: bytes, offset: int, *, max_bits: int = 32) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    end = len(data)
    while pos < end:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            if result > (1 << max_bits) - 1:
                raise InventoryCodecError(
                    f"varint at offset {offset} exceeds {max_bits}-bit unsigned range: {result}"
                )
            return result, pos
        shift += 7
        if shift >= 64:
            raise InventoryCodecError(f"malformed varint (too long) at offset {offset}")
    raise InventoryCodecError(f"truncated varint at offset {offset}")


def _decode_bool_varint(data: bytes, offset: int, field_name: str) -> tuple[bool, int]:
    raw, pos = _decode_varint(data, offset, max_bits=64)
    if raw not in (0, 1):
        raise InventoryCodecError(f"protobuf bool field {field_name} must be 0 or 1, got {raw}")
    return bool(raw), pos


@dataclass(frozen=True, slots=True)
class ItemAttribute:
    """Protobuf2 ``command.item.ItemAttribute`` (descriptor VA ``0x107d3b58``).

    Field numbers, types, and C++ struct offsets are verified against
    ``ItemAttribute::MergePartialFromCodedStream`` (``0x1033bc20``):
    - ``num`` (field 1, required uint32): stack count, rendered by ``0x1003a4ef``.
    - ``bind`` (field 2, optional bool): bind badge, checked by ``0x1003a531``.
    - ``overdue_time_in_sec`` (field 3, optional uint32): absolute Unix epoch
      expiry timestamp in seconds (compared to ``server_time_ms / 1000`` at
      ``0x100833ff..0x10083420``). Omit (``None``) for permanent items.
    - ``overdue`` (field 4, optional bool): expired flag checked by
      ``0x1003a35d`` and ``0x1003c0aa``.
    - ``received`` (field 5, optional bool).
    - ``used`` (field 6, optional bool).
    - ``viewed`` (field 7, optional bool): when ``False`` or omitted on a
      ``Main``/``Vip``/``Main_2`` item, ``0x100830cb`` / ``0x100831a2`` raises
      ``ege_Package_AddNewItem`` (``0x52c``) for the HUD new-item badge.
    - ``validtimes`` (field 8, optional uint32).
    - ``real_profession_level`` (field 9, optional uint32).
    - ``init_time_in_day`` (field 10, optional uint32).
    - ``overdue_time_in_sec_on_receive`` (field 11, optional uint32).
    """

    num: int = 1
    bind: bool | None = None
    overdue_time_in_sec: int | None = None
    overdue: bool | None = None
    received: bool | None = None
    used: bool | None = None
    viewed: bool | None = None
    validtimes: int | None = None
    real_profession_level: int | None = None
    init_time_in_day: int | None = None
    overdue_time_in_sec_on_receive: int | None = None

    def __post_init__(self) -> None:
        _check_int(self.num, "num", 1, MAX_U32)
        _check_opt_bool(self.bind, "bind")
        _check_opt_u32(self.overdue_time_in_sec, "overdue_time_in_sec")
        _check_opt_bool(self.overdue, "overdue")
        _check_opt_bool(self.received, "received")
        _check_opt_bool(self.used, "used")
        _check_opt_bool(self.viewed, "viewed")
        _check_opt_u32(self.validtimes, "validtimes")
        _check_opt_u32(self.real_profession_level, "real_profession_level")
        _check_opt_u32(self.init_time_in_day, "init_time_in_day")
        _check_opt_u32(self.overdue_time_in_sec_on_receive, "overdue_time_in_sec_on_receive")

    def encode(self) -> bytes:
        """Serialize to canonical protobuf2 wire bytes."""
        out = bytearray()
        # field 1: required uint32 num (tag 0x08)
        out.append(0x08)
        out += _encode_varint(self.num)
        if self.bind is not None:
            out.append(0x10)
            out.append(1 if self.bind else 0)
        if self.overdue_time_in_sec is not None:
            out.append(0x18)
            out += _encode_varint(self.overdue_time_in_sec)
        if self.overdue is not None:
            out.append(0x20)
            out.append(1 if self.overdue else 0)
        if self.received is not None:
            out.append(0x28)
            out.append(1 if self.received else 0)
        if self.used is not None:
            out.append(0x30)
            out.append(1 if self.used else 0)
        if self.viewed is not None:
            out.append(0x38)
            out.append(1 if self.viewed else 0)
        if self.validtimes is not None:
            out.append(0x40)
            out += _encode_varint(self.validtimes)
        if self.real_profession_level is not None:
            out.append(0x48)
            out += _encode_varint(self.real_profession_level)
        if self.init_time_in_day is not None:
            out.append(0x50)
            out += _encode_varint(self.init_time_in_day)
        if self.overdue_time_in_sec_on_receive is not None:
            out.append(0x58)
            out += _encode_varint(self.overdue_time_in_sec_on_receive)
        return bytes(out)

    @classmethod
    def decode(cls, payload: bytes) -> "ItemAttribute":
        """Strictly decode protobuf2 ``ItemAttribute``; rejects unknown fields or missing ``num``."""
        data = _as_bytes(payload, label="ItemAttribute")
        pos = 0
        end = len(data)
        num: int | None = None
        bind: bool | None = None
        overdue_time_in_sec: int | None = None
        overdue: bool | None = None
        received: bool | None = None
        used: bool | None = None
        viewed: bool | None = None
        validtimes: int | None = None
        real_profession_level: int | None = None
        init_time_in_day: int | None = None
        overdue_time_in_sec_on_receive: int | None = None

        while pos < end:
            tag, pos = _decode_varint(data, pos, max_bits=32)
            field_number = tag >> 3
            wire_type = tag & 0x07
            if wire_type != 0:
                raise InventoryCodecError(
                    f"ItemAttribute field {field_number} has unexpected wire type {wire_type} (expected 0)"
                )
            if field_number == 1:
                num, pos = _decode_varint(data, pos, max_bits=32)
            elif field_number == 2:
                bind, pos = _decode_bool_varint(data, pos, "bind")
            elif field_number == 3:
                overdue_time_in_sec, pos = _decode_varint(data, pos, max_bits=32)
            elif field_number == 4:
                overdue, pos = _decode_bool_varint(data, pos, "overdue")
            elif field_number == 5:
                received, pos = _decode_bool_varint(data, pos, "received")
            elif field_number == 6:
                used, pos = _decode_bool_varint(data, pos, "used")
            elif field_number == 7:
                viewed, pos = _decode_bool_varint(data, pos, "viewed")
            elif field_number == 8:
                validtimes, pos = _decode_varint(data, pos, max_bits=32)
            elif field_number == 9:
                real_profession_level, pos = _decode_varint(data, pos, max_bits=32)
            elif field_number == 10:
                init_time_in_day, pos = _decode_varint(data, pos, max_bits=32)
            elif field_number == 11:
                overdue_time_in_sec_on_receive, pos = _decode_varint(data, pos, max_bits=32)
            else:
                raise InventoryCodecError(f"unknown ItemAttribute field number {field_number}")

        if num is None:
            raise InventoryCodecError(
                "ItemAttribute is missing required field 1 (num); client ParseFromArray rejects it"
            )
        return cls(
            num=num,
            bind=bind,
            overdue_time_in_sec=overdue_time_in_sec,
            overdue=overdue,
            received=received,
            used=used,
            viewed=viewed,
            validtimes=validtimes,
            real_profession_level=real_profession_level,
            init_time_in_day=init_time_in_day,
            overdue_time_in_sec_on_receive=overdue_time_in_sec_on_receive,
        )

    def to_dict(self) -> dict[str, int | bool | None]:
        out: dict[str, int | bool | None] = {"num": self.num}
        for name in (
            "bind",
            "overdue_time_in_sec",
            "overdue",
            "received",
            "used",
            "viewed",
            "validtimes",
            "real_profession_level",
            "init_time_in_day",
            "overdue_time_in_sec_on_receive",
        ):
            val = getattr(self, name)
            if val is not None:
                out[name] = val
        return out


@dataclass(frozen=True, slots=True)
class WireItem:
    """One custom binary ``ItemData`` entry parsed by ``0x1005e6c0``.

    Wire layout (``10 + len(attr_bytes)`` bytes, no padding):
    - ``+0x00`` u32 LE ``instance_id`` (``>= 1`` for real items)
    - ``+0x04`` u16 LE ``item_base_id`` (``ItemBase.tbl32.id``, ``1..65535``)
    - ``+0x06`` u8     ``bag_type`` (``PackageID.VALID_WIRE_BAGS`` = ``1..6``)
    - ``+0x07`` u8     ``slot`` (0-based wire cell index within ``bag_type``)
    - ``+0x08`` u16 LE ``attr_len``
    - ``+0x0a`` bytes  protobuf2 ``ItemAttribute`` (``attr_len`` bytes)
    """

    instance_id: int
    item_base_id: int
    bag_type: int
    slot: int
    attribute: ItemAttribute

    def __post_init__(self) -> None:
        _check_int(self.instance_id, "instance_id", 1, MAX_U32)
        _check_int(self.item_base_id, "item_base_id", 1, MAX_U16)
        _check_int(self.bag_type, "bag_type", 1, 6)
        _check_int(self.slot, "slot", 0, MAX_U8)
        fixed_limit = PackageID.FIXED_GRID_SLOTS.get(self.bag_type)
        if fixed_limit is not None:
            if fixed_limit == 0:
                raise InventoryCodecError(
                    f"bag_type {self.bag_type} ({PackageID.NAMES[self.bag_type]}) has 0 UI grid slots"
                )
            if self.slot >= fixed_limit:
                raise InventoryCodecError(
                    f"wire slot {self.slot} exceeds fixed grid size {fixed_limit} "
                    f"for bag_type {self.bag_type} ({PackageID.NAMES[self.bag_type]})"
                )
        if not isinstance(self.attribute, ItemAttribute):
            raise InventoryCodecError(
                f"attribute must be ItemAttribute, got {type(self.attribute).__name__}"
            )

    def encode(self) -> bytes:
        attr_bytes = self.attribute.encode()
        if len(attr_bytes) > MAX_U16:
            raise InventoryCodecError(f"ItemAttribute exceeds u16 length ({len(attr_bytes)} bytes)")
        return (
            _ITEM_HEADER_STRUCT.pack(
                self.instance_id,
                self.item_base_id,
                self.bag_type,
                self.slot,
                len(attr_bytes),
            )
            + attr_bytes
        )

    @classmethod
    def decode(cls, payload: bytes) -> "WireItem":
        data = _as_bytes(payload, label="ItemData")
        if len(data) < ITEM_HEADER_SIZE:
            raise InventoryCodecError(
                f"ItemData must be at least {ITEM_HEADER_SIZE} bytes, got {len(data)}"
            )
        instance_id, item_base_id, bag_type, slot, attr_len = _ITEM_HEADER_STRUCT.unpack_from(
            data, 0
        )
        expected = ITEM_HEADER_SIZE + attr_len
        if len(data) != expected:
            raise InventoryCodecError(
                f"ItemData header declares {attr_len} attribute bytes (total {expected}), "
                f"got {len(data)} bytes"
            )
        attr = ItemAttribute.decode(data[ITEM_HEADER_SIZE:expected])
        return cls(
            instance_id=instance_id,
            item_base_id=item_base_id,
            bag_type=bag_type,
            slot=slot,
            attribute=attr,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "instance_id": self.instance_id,
            "item_base_id": self.item_base_id,
            "bag_type": self.bag_type,
            "bag_name": PackageID.NAMES.get(self.bag_type, f"unknown_{self.bag_type}"),
            "slot": self.slot,
            "attribute": self.attribute.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class PackageSizes:
    """Decoded S2C ``0x06/0x1f`` package-capacity initialization frame (10 bytes)."""

    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY
    time_capacity: int = 0
    vip_capacity: int = 0
    main2_capacity: int = 0
    reserved: bytes = b"\x00\x00\x00\x00"

    def __post_init__(self) -> None:
        _check_int(self.main_capacity, "main_capacity", 0, MAIN_BAG_GRID_SLOTS)
        _check_int(self.time_capacity, "time_capacity", 0, MAX_U8)
        _check_int(self.vip_capacity, "vip_capacity", 0, MAX_U8)
        _check_int(self.main2_capacity, "main2_capacity", 0, PackageID.FIXED_GRID_SLOTS[PackageID.MAIN_2])
        res = _as_bytes(self.reserved, label="reserved")
        if len(res) != 4:
            raise InventoryCodecError(f"reserved must be exactly 4 bytes, got {len(res)}")

    def to_dict(self) -> dict[str, object]:
        return {
            "family": INVENTORY_FAMILY,
            "command": CMD_PACKAGE_SIZES,
            "main_capacity": self.main_capacity,
            "time_capacity": self.time_capacity,
            "reserved_hex": self.reserved.hex(),
            "vip_capacity": self.vip_capacity,
            "main2_capacity": self.main2_capacity,
        }


@dataclass(frozen=True, slots=True)
class PackageCapacity:
    """Decoded S2C ``0x06/0x23`` single-bag capacity & rebuild frame (4 bytes)."""

    bag_type: int
    capacity: int

    def __post_init__(self) -> None:
        _check_int(self.bag_type, "bag_type", 1, 6)
        fixed_limit = PackageID.FIXED_GRID_SLOTS.get(self.bag_type)
        hi = fixed_limit if fixed_limit is not None else MAX_U8
        _check_int(self.capacity, "capacity", 0, hi)

    def to_dict(self) -> dict[str, object]:
        return {
            "family": INVENTORY_FAMILY,
            "command": CMD_PACKAGE_CAPACITY,
            "bag_type": self.bag_type,
            "bag_name": PackageID.NAMES[self.bag_type],
            "capacity": self.capacity,
        }


def encode_package_sizes(
    *,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    time_capacity: int = 0,
    vip_capacity: int = 0,
    main2_capacity: int = 0,
    reserved: bytes = b"\x00\x00\x00\x00",
) -> bytes:
    """Encode S2C ``0x06/0x1f`` (exact 10-byte frame)."""
    sizes = PackageSizes(
        main_capacity=main_capacity,
        time_capacity=time_capacity,
        vip_capacity=vip_capacity,
        main2_capacity=main2_capacity,
        reserved=reserved,
    )
    return _PACKAGE_SIZES_STRUCT.pack(
        INVENTORY_FAMILY,
        CMD_PACKAGE_SIZES,
        sizes.main_capacity,
        sizes.time_capacity,
        sizes.reserved,
        sizes.vip_capacity,
        sizes.main2_capacity,
    )


def decode_package_sizes(payload: bytes) -> PackageSizes:
    """Strictly decode S2C ``0x06/0x1f`` (must be exactly 10 bytes)."""
    data = _as_bytes(payload)
    if len(data) != PACKAGE_SIZES_FRAME_SIZE:
        raise InventoryCodecError(
            f"0x06/0x1f package sizes frame must be exactly {PACKAGE_SIZES_FRAME_SIZE} bytes, "
            f"got {len(data)}"
        )
    family, cmd, main_cap, time_cap, reserved, vip_cap, main2_cap = _PACKAGE_SIZES_STRUCT.unpack(
        data
    )
    if family != INVENTORY_FAMILY:
        raise InventoryCodecError(f"family must be 0x{INVENTORY_FAMILY:02x}, got 0x{family:02x}")
    if cmd != CMD_PACKAGE_SIZES:
        raise InventoryCodecError(f"command must be 0x{CMD_PACKAGE_SIZES:02x}, got 0x{cmd:02x}")
    return PackageSizes(
        main_capacity=main_cap,
        time_capacity=time_cap,
        vip_capacity=vip_cap,
        main2_capacity=main2_cap,
        reserved=reserved,
    )


def encode_package_capacity(bag_type: int, capacity: int) -> bytes:
    """Encode S2C ``0x06/0x23`` (exact 4-byte frame; refuses ``bag_type`` outside ``1..6``)."""
    msg = PackageCapacity(bag_type=bag_type, capacity=capacity)
    return _PACKAGE_CAPACITY_STRUCT.pack(
        INVENTORY_FAMILY,
        CMD_PACKAGE_CAPACITY,
        msg.bag_type,
        msg.capacity,
    )


def decode_package_capacity(payload: bytes) -> PackageCapacity:
    """Strictly decode S2C ``0x06/0x23`` (must be exactly 4 bytes)."""
    data = _as_bytes(payload)
    if len(data) != PACKAGE_CAPACITY_FRAME_SIZE:
        raise InventoryCodecError(
            f"0x06/0x23 package capacity frame must be exactly {PACKAGE_CAPACITY_FRAME_SIZE} bytes, "
            f"got {len(data)}"
        )
    family, cmd, bag_type, capacity = _PACKAGE_CAPACITY_STRUCT.unpack(data)
    if family != INVENTORY_FAMILY:
        raise InventoryCodecError(f"family must be 0x{INVENTORY_FAMILY:02x}, got 0x{family:02x}")
    if cmd != CMD_PACKAGE_CAPACITY:
        raise InventoryCodecError(f"command must be 0x{CMD_PACKAGE_CAPACITY:02x}, got 0x{cmd:02x}")
    return PackageCapacity(bag_type=bag_type, capacity=capacity)


def encode_add_item(item: WireItem) -> bytes:
    """Encode S2C ``0x06/0x01`` single-item grant frame (``2 + 10 + attr_len`` bytes)."""
    if not isinstance(item, WireItem):
        raise InventoryCodecError(f"item must be WireItem, got {type(item).__name__}")
    return bytes((INVENTORY_FAMILY, CMD_ADD_ONE_ITEM)) + item.encode()


def decode_add_item(payload: bytes) -> WireItem:
    """Strictly decode S2C ``0x06/0x01`` single-item grant frame."""
    data = _as_bytes(payload)
    if len(data) < ADD_ONE_HEADER_SIZE:
        raise InventoryCodecError(
            f"0x06/0x01 add-item frame must be at least {ADD_ONE_HEADER_SIZE} bytes, got {len(data)}"
        )
    if data[0] != INVENTORY_FAMILY:
        raise InventoryCodecError(f"family must be 0x{INVENTORY_FAMILY:02x}, got 0x{data[0]:02x}")
    if data[1] != CMD_ADD_ONE_ITEM:
        raise InventoryCodecError(
            f"command must be 0x{CMD_ADD_ONE_ITEM:02x}, got 0x{data[1]:02x}"
        )
    return WireItem.decode(data[2:])


def encode_all_items_snapshot(items: Iterable[WireItem]) -> bytes:
    """Encode S2C ``0x06/0x02`` batch item load (``4 + pb_len`` bytes).

    Wraps each encoded ``WireItem`` as a length-delimited ``bytes itemData = 1``
    entry of protobuf2 ``command.userdata.AllItemData``. Rejects duplicate
    ``instance_id`` or duplicate ``(bag_type, slot)`` coordinates in one batch.
    """
    pb = bytearray()
    seen_ids: set[int] = set()
    seen_coords: set[tuple[int, int]] = set()
    for item in items:
        if not isinstance(item, WireItem):
            raise InventoryCodecError(f"items must contain WireItem, got {type(item).__name__}")
        if item.instance_id in seen_ids:
            raise InventoryCodecError(f"duplicate instance_id {item.instance_id} in snapshot")
        coord = (item.bag_type, item.slot)
        if coord in seen_coords:
            raise InventoryCodecError(f"duplicate wire coordinate {coord} in snapshot")
        seen_ids.add(item.instance_id)
        seen_coords.add(coord)
        blob = item.encode()
        # AllItemData field 1: repeated bytes itemData (tag 0x0a, wire type 2)
        pb.append(0x0A)
        pb += _encode_varint(len(blob))
        pb += blob
    if len(pb) > MAX_U16:
        raise InventoryCodecError(
            f"AllItemData payload is {len(pb)} bytes, exceeding u16 length prefix ({MAX_U16})"
        )
    return _ALL_ITEMS_HEADER_STRUCT.pack(INVENTORY_FAMILY, CMD_ALL_ITEMS_SNAPSHOT, len(pb)) + bytes(
        pb
    )


def decode_all_items_snapshot(payload: bytes) -> tuple[WireItem, ...]:
    """Strictly decode S2C ``0x06/0x02`` batch item load."""
    data = _as_bytes(payload)
    if len(data) < ALL_ITEMS_HEADER_SIZE:
        raise InventoryCodecError(
            f"0x06/0x02 snapshot frame must be at least {ALL_ITEMS_HEADER_SIZE} bytes, got {len(data)}"
        )
    family, cmd, pb_len = _ALL_ITEMS_HEADER_STRUCT.unpack_from(data, 0)
    if family != INVENTORY_FAMILY:
        raise InventoryCodecError(f"family must be 0x{INVENTORY_FAMILY:02x}, got 0x{family:02x}")
    if cmd != CMD_ALL_ITEMS_SNAPSHOT:
        raise InventoryCodecError(
            f"command must be 0x{CMD_ALL_ITEMS_SNAPSHOT:02x}, got 0x{cmd:02x}"
        )
    expected = ALL_ITEMS_HEADER_SIZE + pb_len
    if len(data) != expected:
        raise InventoryCodecError(
            f"0x06/0x02 header declares {pb_len} protobuf bytes (total {expected}), got {len(data)}"
        )
    pb = data[ALL_ITEMS_HEADER_SIZE:expected]
    pos = 0
    end = len(pb)
    items: list[WireItem] = []
    while pos < end:
        tag, pos = _decode_varint(pb, pos, max_bits=32)
        if tag != 0x0A:
            raise InventoryCodecError(
                f"unexpected AllItemData protobuf tag 0x{tag:x} (expected 0x0a for bytes itemData=1)"
            )
        elem_len, pos = _decode_varint(pb, pos, max_bits=32)
        if pos + elem_len > end:
            raise InventoryCodecError(
                f"truncated AllItemData.itemData element at offset {pos}: need {elem_len} bytes"
            )
        items.append(WireItem.decode(pb[pos : pos + elem_len]))
        pos += elem_len
    return tuple(items)


def wire_item_from_storage(
    item: StorageInventoryItemLike,
    *,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    viewed: bool = False,
    overdue: bool = False,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
) -> WireItem:
    """Adapt a storage ``InventoryItem`` into a verified Main-bag ``WireItem``.

    Explicitly enforces the storage-to-wire boundary:
    - Storage ``bag_id`` must be ``1`` (mapped to wire ``PackageID.MAIN = 1``).
    - Storage ``slot`` must fit inside the unlocked wire Main bag
      ``0 <= slot < main_capacity <= 25``.
    - Storage ``item_id`` must fit in wire ``u16`` (``1..65535``) and, if
      ``allowed_item_ids`` is provided, must belong to that known ``ItemBase``
      set (otherwise ``0x1005e6c0`` fails the ``tableItemBase`` lookup and
      silently drops the item).
    - ``expires_at == 0`` omits ``overdueTimeInSec`` (permanent item);
      ``expires_at > 0`` encodes ``overdueTimeInSec = expires_at`` (absolute
      Unix epoch seconds).
    """
    _check_int(main_capacity, "main_capacity", 1, MAIN_BAG_GRID_SLOTS)
    if not isinstance(viewed, bool):
        raise InventoryCodecError(f"viewed must be bool, got {type(viewed).__name__}")
    if not isinstance(overdue, bool):
        raise InventoryCodecError(f"overdue must be bool, got {type(overdue).__name__}")

    bag_id = _check_int(item.bag_id, "item.bag_id", 1, MAX_U8)
    if bag_id != 1:
        raise InventoryCodecError(
            f"only storage bag_id=1 -> wire ePackageID_Main(1) is closed, got bag_id={bag_id}"
        )
    slot = _check_int(item.slot, "item.slot", 0, MAX_U16)
    if slot >= main_capacity:
        raise InventoryCodecError(
            f"storage slot {slot} is outside unlocked wire ePackageID_Main capacity {main_capacity}"
        )
    item_id = _check_int(item.item_id, "item.item_id", 1, MAX_U16)
    if allowed_item_ids is not None and item_id not in allowed_item_ids:
        raise InventoryCodecError(
            f"item_id {item_id} is not in allowed ItemBase.tbl32 allowlist"
        )
    expires_at = _check_int(item.expires_at, "item.expires_at", 0, MAX_U32)
    if not isinstance(item.bound, bool):
        raise InventoryCodecError(f"item.bound must be bool, got {type(item.bound).__name__}")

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
        bag_type=PackageID.MAIN,
        slot=slot,
        attribute=attr,
    )


def build_login_snapshot_frames(
    items: Sequence[StorageInventoryItemLike],
    *,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
    use_all_bag_sizes_frame: bool = False,
) -> tuple[bytes, ...]:
    """Build the minimal S2C sequence for login / relogin backpack initialization.

    Order:
    1. ``0x06/0x02`` (``AllItemData`` snapshot, ``viewed=True`` so existing
       relogin items do not inflate the HUD "NEW" badge) — emitted whenever
       ``items`` is non-empty.
    2. ``0x06/0x23`` (``bag_type=1, capacity=main_capacity``) — or ``0x06/0x1f``
       when ``use_all_bag_sizes_frame=True`` — so ``PackageManager+0x28[1]`` is
       explicitly synced and ``0x10039ff0`` emits ``ege_Package_Clear`` +
       ``ege_Package_Create`` pulling every item from ``PackageManager+0x08``.
    """
    _check_int(main_capacity, "main_capacity", 1, MAIN_BAG_GRID_SLOTS)
    wire_items = tuple(
        wire_item_from_storage(
            item,
            main_capacity=main_capacity,
            viewed=True,
            overdue=False,
            allowed_item_ids=allowed_item_ids,
        )
        for item in items
    )
    frames: list[bytes] = []
    if wire_items:
        frames.append(encode_all_items_snapshot(wire_items))
    if use_all_bag_sizes_frame:
        frames.append(encode_package_sizes(main_capacity=main_capacity))
    else:
        frames.append(encode_package_capacity(PackageID.MAIN, main_capacity))
    return tuple(frames)


def build_purchase_grant_frames(
    granted_items: Sequence[StorageInventoryItemLike],
    *,
    main_capacity: int = DEFAULT_MAIN_BAG_CAPACITY,
    allowed_item_ids: frozenset[int] | set[int] | Mapping[int, object] | None = None,
    prefer_snapshot: bool = True,
    include_capacity_sync: bool = False,
) -> tuple[bytes, ...]:
    """Build the minimal S2C frame(s) to display newly bought item(s) in Main bag.

    - ``prefer_snapshot=True`` (default, recommended): emits a single ``0x06/0x02``
      (``AllItemData``) frame containing the newly granted item(s) with
      ``viewed=False``. This upserts every item into ``PackageManager+0x08``,
      raises ``ege_Package_UpdateOneItem`` (``0x52b``) for live open backpacks,
      raises ``ege_Package_AddNewItem`` (``0x52c``) for the HUD new-item badge,
      and bypasses the ``0x100aa720`` live-obtain side-effect hook (``al=0``).
    - ``prefer_snapshot=False``: emits one ``0x06/0x01`` frame per granted item
      (same ``PackageManager`` / ``0x52b`` / ``0x52c`` path, plus ``al=1`` hook).
    - ``include_capacity_sync=True``: appends ``0x06/0x23(MAIN, main_capacity)``
      in case login did not previously initialize ``PackageManager+0x28[1]``.
    """
    _check_int(main_capacity, "main_capacity", 1, MAIN_BAG_GRID_SLOTS)
    if not granted_items:
        raise InventoryCodecError("granted_items must contain at least one item")
    wire_items = tuple(
        wire_item_from_storage(
            item,
            main_capacity=main_capacity,
            viewed=False,
            overdue=False,
            allowed_item_ids=allowed_item_ids,
        )
        for item in granted_items
    )
    frames: list[bytes] = []
    if prefer_snapshot:
        frames.append(encode_all_items_snapshot(wire_items))
    else:
        seen_ids: set[int] = set()
        seen_coords: set[tuple[int, int]] = set()
        for witem in wire_items:
            if witem.instance_id in seen_ids:
                raise InventoryCodecError(f"duplicate instance_id {witem.instance_id} in grant")
            coord = (witem.bag_type, witem.slot)
            if coord in seen_coords:
                raise InventoryCodecError(f"duplicate wire coordinate {coord} in grant")
            seen_ids.add(witem.instance_id)
            seen_coords.add(coord)
            frames.append(encode_add_item(witem))
    if include_capacity_sync:
        frames.append(encode_package_capacity(PackageID.MAIN, main_capacity))
    return tuple(frames)
