"""Pure-data ground weapon spawn & E-key pickup wire codec for MyHero (疯狂勇士).

Pure-stdlib module (zero file, network, database, or gateway I/O). Implements
ONLY wire structures, constants, state gates, and ordered loadout transition
plans statically proven against legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and verified by
``tools/recover_myhero_world_pickup_protocol.py``.

Scope & Non-Duplication
-----------------------
Covers the minimal vanilla protocol loop for:
  ground weapon spawn -> client E-key pickup request -> ground item remove ->
  profession / weapon / learned skill switch (reusing ``server/myhero_loadout_codec.py``).

Inventory/shop packets (``06/xx``), remote character spawns (``04/01``/``0e/29``),
NPC spawns/moves (``04/05``/``04/07``), character moves (``04/09``), combat hits
(``08/xx``), and Q/V switching (``C2S 08/1c``) are intentionally NOT mixed into
this module. Unproven wire bytes retain anonymous ``unknown_*`` names.

Proven wire packets implemented here
------------------------------------
1. **S2C ``04/18``** (19B, :class:`AddNonCharacterCommand`):
   ``GamePro_Main::fam04`` (default ``0x100b71ae``) -> ``GameProcedure::fam04``
   (``0x100822e7``) -> ``SODM+0x30`` (``0x101e32f0``, ``HandleAddNonCharacter``).
   Creates a ``stNonCharacterBaseData`` record with ``kind = 3`` (``0x101df9f1``),
   spawned into ``SODM::Tick`` (``0x101e3780``) as ``WuQi`` (``0x108860cc`` /
   ``ItemObject`` ``0x1088d3ec``) when within view distance (``40.0 m``,
   ``0x101e41b0 -> 0x101e433c``).
   - ``[0..1]``   ``u8,u8``  ``04 18``
   - ``[2]``      ``u8``     ``unknown_flag_02`` -> ``+0x60/+0x62/+0x10``; if ``== 1``,
                             sets ``+0x15 = 1`` (hidden via ``SetVisible(0)`` at
                             ``0x101e5c0a``) & uses ``+0x6c`` quaternion in ``WuQi::Init``.
                             Must be ``0`` for a plain visible ground weapon drop.
   - ``[3..6]``   ``u32_le`` ``obj_id`` (keyed ``(3, obj_id)``; ``!= 0`` required else
                             logs ``"HandleAddNonCharacter 服务器发来的未知Item!!!"``)
   - ``[7..8]``   ``u16_le`` ``item_base_id`` -> ``+0x30`` (``!= 0`` required; looked up
                             in ``ItemBase.tbl32``; ``10..20`` triggers ``[weopen]``
                             physics at ``0x10271ce5..0x10271cef``)
   - ``[9..12]``  ``f32_le`` ``x`` -> ``+0x64``
   - ``[13..16]`` ``f32_le`` ``z`` -> ``+0x68`` (ground Y resolved client-side by ``0x146b``)
   - ``[17]``     ``u8``     ``unknown_u8_11`` -> ``+0x61`` (uninterpreted in pickup chain)
   - ``[18]``     ``u8``     ``camp_type`` -> ``+0x63`` (``WuQi::Init`` ``0x1025af79``)

2. **C2S ``04/10``** (7B, :class:`CarryPickupRequestCommand`):
   Triggered ONLY by key ``'E'`` (``0x45``, ``0x101db219``) or ``'X'`` (``0x58``,
   ``0x101db24f``) via ``0x1025e8e0`` -> ``InputMgr+0x110`` -> ``MainPlayer::0x10296db0``
   -> ``0x102970b4`` -> ``0x102991a0`` -> ``0x10299260`` -> ``0x1029fcf0``.
   No proximity auto-pickup path exists in ``EngineCore.dll``.
   - ``[0..1]`` ``u8,u8``  ``04 10``
   - ``[2..5]`` ``u32_le`` ``obj_id`` (``obj->vtable+0x50``, ``0x1028fae0``)
   - ``[6]``    ``u8``     ``obj_kind`` (``obj->vtable+0x40``, ``0x1028fb00``; ``3`` for ground weapon)
   - **Important client lock gate**: ``0x102991ae`` checks ``MainPlayer+0x5f4 != 0``, and
     ``0x102991ce`` immediately sets ``MainPlayer+0x5f4 = 0`` before sending ``C2S 04/10``.

3. **S2C ``04/19``** (7B, :class:`RemoveNonCharacterCommand`):
   ``GamePro_Main::fam04`` (default ``0x100b71ae``) -> ``GameProcedure::fam04``
   (``0x100822ca``) -> ``SODM+0x3c`` (``0x101e5950`` -> ``0x101e3510``, hardcoded ``push 3``).
   - ``[0..1]`` ``u8,u8``  ``04 19``
   - ``[2..5]`` ``u32_le`` ``obj_id``
   - ``[6]``    ``u8``     ``delete_record_flag`` (must be non-zero e.g. ``1`` at
                           ``0x101e36ec`` to clear ``+0x11 = 0`` and erase from
                           ``SODM+0x40``, preventing ``SODM::Tick`` respawn)

4. **S2C ``04/2e``** (7B, :class:`PickupCarryReleaseAckCommand`, live-verification candidate):
   ``GamePro_Main::fam04`` -> ``GameProcedure::fam04`` (``0x10082346``).
   - ``[0..1]`` ``u8,u8``  ``04 2e``
   - ``[2..5]`` ``u32_le`` ``obj_id``
   - ``[6]``    ``u8``     ``obj_kind``
   - If ``(obj_kind, obj_id)`` exists in ``SceneObjectManager``, calls ``obj->+0x34(1)``;
     then unconditionally calls ``MainPlayer->+0x4f4(1)`` (``MainPlayer+0x5f4 = 1``,
     unlocking further ``E``-key requests) and ``MainPlayer->+0x148(0x1f)``.
   - **Earliest unknown point**: Neither ``04/19``, ``07/0c``, ``04/24``, ``08/03``, nor
     ``08/04`` resets ``MainPlayer+0x5f4``. Whether vanilla servers send ``04/2e`` (or
     another reset exists at runtime) requires live client observation.

5. **S2C ``04/31``** (10B, :class:`AttachBuildingWeaponCommand`, optional sibling):
   ``GamePro_Main::fam04`` (``0x100b640e``) -> ``SODM+0xbc`` (``0x101e8490``).
   Attaches a ``kind=3`` weapon ``[2..5]`` spawned with ``unknown_flag_02=1`` onto
   a ``kind=2`` profession building ``[6..9]`` (``ProfessionBuilding+0x180``
   ``0x10257010``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import struct
from typing import ClassVar, Final, Mapping, Sequence, Tuple

try:
    from server.myhero_loadout_codec import (
        EQUIP_POS_LEFT_SHIELD, EQUIP_POS_RIGHT_WEAPON, LoadoutPreset,
        PROFESSION_WARRIOR, PROFESSION_WORKER, SkillListEntry,
        WARRIOR_L1_PRESET, WORKER_L1_PRESET, encode_actor_equip_sync,
        encode_profession_sync, encode_skill_list_sync, encode_skill_remove,
    )
except ModuleNotFoundError:
    # The one-click launcher runs myhero_gateway.py by absolute file path.
    from myhero_loadout_codec import (
        EQUIP_POS_LEFT_SHIELD, EQUIP_POS_RIGHT_WEAPON, LoadoutPreset,
        PROFESSION_WARRIOR, PROFESSION_WORKER, SkillListEntry,
        WARRIOR_L1_PRESET, WORKER_L1_PRESET, encode_actor_equip_sync,
        encode_profession_sync, encode_skill_list_sync, encode_skill_remove,
    )

# ---------------------------------------------------------------------------
# Protocol families, commands, and exact wire sizes
# ---------------------------------------------------------------------------

FAMILY_SCENE: Final[int] = 0x04
FAMILY_COMBAT: Final[int] = 0x08

#: S2C 04/18 (19B): HandleAddNonCharacter (kind=3 ground item / WuQi).
CMD_S2C_ADD_NON_CHARACTER: Final[int] = 0x18
#: S2C 04/19 (7B): RemoveSceneObject(kind=3).
CMD_S2C_REMOVE_NON_CHARACTER: Final[int] = 0x19
#: S2C 04/2e (7B): unlocks MainPlayer+0x5f4 = 1 via +0x4f4(1) and calls +0x148(0x1f).
CMD_S2C_CARRY_RELEASE: Final[int] = 0x2E
#: S2C 04/31 (10B): attach building-spawned weapon (kind=3) onto building NPC (kind=2).
CMD_S2C_ATTACH_BUILDING_WEAPON: Final[int] = 0x31

#: C2S 04/10 (7B): E/X-key carry/pickup request for target (obj_id, obj_kind=3).
CMD_C2S_CARRY_PICKUP_REQUEST: Final[int] = 0x10

#: C2S 08/1c (2B): separate Q/V key chain (0x101db18f -> 0x102602b0 -> 0x101de810).
SEPARATE_Q_SWITCH_FAMILY: Final[int] = FAMILY_COMBAT
SEPARATE_Q_SWITCH_COMMAND: Final[int] = 0x1C
SEPARATE_Q_SWITCH_LEN: Final[int] = 2

LEN_S2C_ADD_NON_CHARACTER: Final[int] = 19
LEN_S2C_REMOVE_NON_CHARACTER: Final[int] = 7
LEN_S2C_CARRY_RELEASE: Final[int] = 7
LEN_S2C_ATTACH_BUILDING_WEAPON: Final[int] = 10
LEN_C2S_CARRY_PICKUP_REQUEST: Final[int] = 7

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# Proven SceneObject kinds, WuQi types, key codes & static gates
# ---------------------------------------------------------------------------

OBJECT_KIND_CHARACTER: Final[int] = 1
OBJECT_KIND_NPC: Final[int] = 2
#: Proven at stNonCharacterBaseData ctor (0x101df9f1: mov byte ptr [ecx+0xc], 3).
OBJECT_KIND_NON_CHARACTER: Final[int] = 3

#: SceneObjectManager::0x1026f260 maps kind=3 -> (Type=1, SubType=14) "wuqi".
WUQI_SCENE_TYPE: Final[int] = 1
WUQI_SCENE_SUBTYPE: Final[int] = 14

#: GenerateItemObject (0x10271ce5..0x10271cef) checks 0xa <= item_base_id <= 0x14 for [weopen].
WUQI_ITEM_BASE_ID_MIN: Final[int] = 10
WUQI_ITEM_BASE_ID_MAX: Final[int] = 20

#: Plain visible ground drop flag for S2C 04/18[2] (1 hides via +0x15=1 at 0x101e34a8).
ADD_NON_CHAR_FLAG_VISIBLE_GROUND: Final[int] = 0
ADD_NON_CHAR_FLAG_HIDDEN_BUILDING_SPAWN: Final[int] = 1

#: Maximum E-key distance check in MainPlayer::0x10296db0 (0x10856900 f64 = 20.0).
DEFAULT_GROUND_PICKUP_MAX_DISTANCE: Final[float] = 20.0

VK_PICKUP_E: Final[int] = 0x45
VK_PICKUP_X: Final[int] = 0x58
VK_SEPARATE_Q: Final[int] = 0x51
VK_SEPARATE_V: Final[int] = 0x56


class WorldPickupCodecError(ValueError):
    """Raised when a ground-pickup wire frame or field violates a proven constraint."""


# ---------------------------------------------------------------------------
# Strict primitive validators
# ---------------------------------------------------------------------------

def _as_bytes(data: object, label: str = "frame") -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise WorldPickupCodecError(f"{label} must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def _check_u8(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldPickupCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U8:
        raise WorldPickupCodecError(f"{name} out of u8 range (0..255): {value}")
    return value


def _check_u16(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldPickupCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U16:
        raise WorldPickupCodecError(f"{name} out of u16 range (0..65535): {value}")
    return value


def _check_u32(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorldPickupCodecError(
            f"{name} must be an int (bool disallowed), got {type(value).__name__}"
        )
    if not 0 <= value <= MAX_U32:
        raise WorldPickupCodecError(f"{name} out of u32 range (0..4294967295): {value}")
    return value


def _check_f32(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WorldPickupCodecError(
            f"{name} must be a real number (bool disallowed), got {type(value).__name__}"
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise WorldPickupCodecError(f"{name} must be finite, got {value!r}")
    try:
        packed = struct.pack("<f", fval)
    except OverflowError as exc:
        raise WorldPickupCodecError(
            f"{name} overflows IEEE-754 float32: {value!r}"
        ) from exc
    roundtripped = struct.unpack("<f", packed)[0]
    if not math.isfinite(roundtripped):
        raise WorldPickupCodecError(f"{name} overflows IEEE-754 float32: {value!r}")
    return roundtripped


def _check_header_and_min_len(
    frame: object,
    family: int,
    command: int,
    min_len: int,
    label: str,
) -> bytes:
    raw = _as_bytes(frame, label=label)
    if len(raw) < min_len:
        raise WorldPickupCodecError(
            f"{label} ({family:02x}/{command:02x}) requires at least {min_len}B, got {len(raw)}B"
        )
    if raw[0] != family or raw[1] != command:
        raise WorldPickupCodecError(
            f"{label} header mismatch: expected {family:02x}/{command:02x}, "
            f"got {raw[0]:02x}/{raw[1]:02x}"
        )
    return raw


def _split_exact_or_trailing(
    raw: bytes,
    expected_len: int,
    label: str,
    *,
    allow_longer: bool,
) -> Tuple[bytes, bytes]:
    if len(raw) < expected_len:
        raise WorldPickupCodecError(f"{label} requires {expected_len}B, got {len(raw)}B")
    if len(raw) > expected_len and not allow_longer:
        raise WorldPickupCodecError(f"{label} requires exact {expected_len}B, got {len(raw)}B")
    return raw[:expected_len], raw[expected_len:]


# ---------------------------------------------------------------------------
# Local TBL32 weapon -> profession correspondence (strictly verified in v3)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GroundWeaponTransitionSpec:
    """Verified TBL32 correspondence from ground ``ItemBase`` to ``LoadoutPreset``."""

    item_base_id: int
    name: str
    item_type: int
    item_subtype: int
    objfile: str
    osmfile: str
    equip_base_id: int
    equip_pos: int
    profession_id: int
    profession_level: int
    profession_name: str
    profession_pendant: str
    loadout_preset: LoadoutPreset


#: ItemBase id=11 (长刀) -> EquipBase ID=11 (equipPos=129) -> ProfessionLevel (3,1) 战士.
LONGSWORD_WARRIOR_SPEC: Final[GroundWeaponTransitionSpec] = GroundWeaponTransitionSpec(
    item_base_id=11,
    name="长刀",
    item_type=2,
    item_subtype=1,
    objfile="Wepon_changdao_Z_01.jbo",
    osmfile="Wepon_changdao_Z_01.osm",
    equip_base_id=11,
    equip_pos=EQUIP_POS_RIGHT_WEAPON,
    profession_id=PROFESSION_WARRIOR,
    profession_level=1,
    profession_name="战士",
    profession_pendant="",
    loadout_preset=WARRIOR_L1_PRESET,
)

#: ItemBase id=10 (斧头) -> EquipBase ID=10 (equipPos=129) -> ProfessionLevel (2,1) 工人.
AXE_WORKER_SPEC: Final[GroundWeaponTransitionSpec] = GroundWeaponTransitionSpec(
    item_base_id=10,
    name="斧头",
    item_type=2,
    item_subtype=1,
    objfile="Wepon_futou_Z_01.jbo",
    osmfile="Wepon_futou_Z_01.osm",
    equip_base_id=10,
    equip_pos=EQUIP_POS_RIGHT_WEAPON,
    profession_id=PROFESSION_WORKER,
    profession_level=1,
    profession_name="工人",
    profession_pendant="Jbo_worker_01.jbo",
    loadout_preset=WORKER_L1_PRESET,
)

LOCAL_WEAPON_TRANSITIONS: Final[Mapping[int, GroundWeaponTransitionSpec]] = {
    AXE_WORKER_SPEC.item_base_id: AXE_WORKER_SPEC,
    LONGSWORD_WARRIOR_SPEC.item_base_id: LONGSWORD_WARRIOR_SPEC,
}


# ---------------------------------------------------------------------------
# S2C 04/18 (19B) — AddNonCharacterCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AddNonCharacterCommand:
    """S2C ``04/18`` (19B): spawn a ground ``kind=3`` non-character object (``WuQi``).

    Dispatched via ``GamePro_Main::fam04`` default ``0x100b71ae`` ->
    ``GameProcedure::fam04`` ``0x100822e7`` -> ``SODM+0x30`` ``0x101e32f0``.

    Wire layout (exact 19B, little-endian ``<BBBIHffBB``)::

        [0]      u8   family          = 0x04
        [1]      u8   command         = 0x18
        [2]      u8   unknown_flag_02 (-> +0x60/+0x62/+0x10; 1 sets +0x15=1 hidden)
        [3..6]   u32  obj_id          (!= 0 required by 0x101e3387)
        [7..8]   u16  item_base_id    (!= 0 required by 0x101e3390 -> tableItemBase)
        [9..12]  f32  x               (-> stNonCharacter+0x64)
        [13..16] f32  z               (-> stNonCharacter+0x68)
        [17]     u8   unknown_u8_11   (-> stNonCharacter+0x61)
        [18]     u8   camp_type       (-> stNonCharacter+0x63 -> WuQi::SetCampType)
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_ADD_NON_CHARACTER
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_ADD_NON_CHARACTER
    OBJECT_KIND: ClassVar[int] = OBJECT_KIND_NON_CHARACTER

    obj_id: int
    item_base_id: int
    x: float
    z: float
    unknown_flag_02: int = ADD_NON_CHAR_FLAG_VISIBLE_GROUND
    unknown_u8_11: int = 0
    camp_type: int = 0
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("obj_id", self.obj_id)
        _check_u16("item_base_id", self.item_base_id)
        _check_f32("x", self.x)
        _check_f32("z", self.z)
        _check_u8("unknown_flag_02", self.unknown_flag_02)
        _check_u8("unknown_u8_11", self.unknown_u8_11)
        _check_u8("camp_type", self.camp_type)
        if not isinstance(self.trailing, bytes):
            raise WorldPickupCodecError(
                f"trailing must be bytes, got {type(self.trailing).__name__}"
            )
        if not isinstance(self.raw, bytes):
            raise WorldPickupCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self, *, allow_zero_ids: bool = False) -> bytes:
        if not allow_zero_ids:
            if self.obj_id == 0:
                raise WorldPickupCodecError(
                    "obj_id == 0 is logged/rejected as unknown item at 0x101e3387"
                )
            if self.item_base_id == 0:
                raise WorldPickupCodecError(
                    "item_base_id == 0 is logged/rejected as unknown item at 0x101e3390"
                )
        return struct.pack(
            "<BBBIHffBB",
            self.FAMILY,
            self.COMMAND,
            self.unknown_flag_02,
            self.obj_id,
            self.item_base_id,
            self.x,
            self.z,
            self.unknown_u8_11,
            self.camp_type,
        )

    @classmethod
    def decode(
        cls,
        frame: bytes,
        *,
        allow_longer: bool = False,
        allow_zero_ids: bool = False,
    ) -> "AddNonCharacterCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        (
            unknown_flag_02,
            obj_id,
            item_base_id,
            x,
            z,
            unknown_u8_11,
            camp_type,
        ) = struct.unpack_from("<BIHffBB", body, 2)
        if not allow_zero_ids and (obj_id == 0 or item_base_id == 0):
            raise WorldPickupCodecError(
                f"S2C 04/18 requires obj_id != 0 and item_base_id != 0 "
                f"(got obj_id={obj_id}, item_base_id={item_base_id})"
            )
        if not math.isfinite(x) or not math.isfinite(z):
            raise WorldPickupCodecError(f"S2C 04/18 coordinates must be finite: ({x!r}, {z!r})")
        return cls(
            obj_id=obj_id,
            item_base_id=item_base_id,
            x=x,
            z=z,
            unknown_flag_02=unknown_flag_02,
            unknown_u8_11=unknown_u8_11,
            camp_type=camp_type,
            trailing=trailing,
            raw=raw,
        )


# ---------------------------------------------------------------------------
# S2C 04/19 (7B) — RemoveNonCharacterCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RemoveNonCharacterCommand:
    """S2C ``04/19`` (7B): remove a ``kind=3`` ground object via ``SODM+0x3c``.

    Dispatched via ``GamePro_Main::fam04`` default ``0x100b71ae`` ->
    ``GameProcedure::fam04`` ``0x100822ca`` -> ``SODM+0x3c`` ``0x101e5950`` ->
    ``0x101e3510(kind=3, obj_id, delete_record_flag)``.

    Wire layout (exact 7B, ``<BBIB``)::

        [0]    u8   family              = 0x04
        [1]    u8   command             = 0x19
        [2..5] u32  obj_id              (0x100822da)
        [6]    u8   delete_record_flag  (0x100822ca; != 0 clears +0x11 and erases SODM+0x40)
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_REMOVE_NON_CHARACTER
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_REMOVE_NON_CHARACTER
    OBJECT_KIND: ClassVar[int] = OBJECT_KIND_NON_CHARACTER

    obj_id: int
    delete_record_flag: int = 1
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("obj_id", self.obj_id)
        _check_u8("delete_record_flag", self.delete_record_flag)
        if not isinstance(self.trailing, bytes):
            raise WorldPickupCodecError(
                f"trailing must be bytes, got {type(self.trailing).__name__}"
            )
        if not isinstance(self.raw, bytes):
            raise WorldPickupCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self, *, allow_zero_delete_flag: bool = False) -> bytes:
        if not allow_zero_delete_flag and self.delete_record_flag == 0:
            raise WorldPickupCodecError(
                "delete_record_flag == 0 leaves stNonCharacter+0x11=1 and allows SODM::Tick respawn"
            )
        return struct.pack(
            "<BBIB", self.FAMILY, self.COMMAND, self.obj_id, self.delete_record_flag
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "RemoveNonCharacterCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        obj_id, delete_record_flag = struct.unpack_from("<IB", body, 2)
        return cls(
            obj_id=obj_id,
            delete_record_flag=delete_record_flag,
            trailing=trailing,
            raw=raw,
        )


# ---------------------------------------------------------------------------
# S2C 04/2e (7B) — PickupCarryReleaseAckCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PickupCarryReleaseAckCommand:
    """S2C ``04/2e`` (7B): re-enable ``MainPlayer+0x5f4`` E-key gate & trigger effect ``0x1f``.

    Dispatched via ``GameProcedure::fam04`` (``0x10082346..0x1008239c``):
      - Looks up ``(obj_kind, obj_id)`` via ``SceneObjectManager+0x08``; if still alive,
        calls ``obj->+0x34(1)`` (``SetVisible(1)`` on ``WuQi``).
      - Unconditionally retrieves ``MainPlayer`` and invokes ``vtable+0x4f4(1)``
        (setting ``MainPlayer+0x5f4 = 1`` so subsequent ``E`` presses can call
        ``0x102991a0``) and ``vtable+0x148(0x1f)``.
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_CARRY_RELEASE
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_CARRY_RELEASE

    obj_id: int
    obj_kind: int = OBJECT_KIND_NON_CHARACTER
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("obj_id", self.obj_id)
        _check_u8("obj_kind", self.obj_kind)
        if not isinstance(self.trailing, bytes):
            raise WorldPickupCodecError(
                f"trailing must be bytes, got {type(self.trailing).__name__}"
            )
        if not isinstance(self.raw, bytes):
            raise WorldPickupCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        return struct.pack("<BBIB", self.FAMILY, self.COMMAND, self.obj_id, self.obj_kind)

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "PickupCarryReleaseAckCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        obj_id, obj_kind = struct.unpack_from("<IB", body, 2)
        return cls(obj_id=obj_id, obj_kind=obj_kind, trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# S2C 04/31 (10B) — AttachBuildingWeaponCommand (optional sibling structure)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AttachBuildingWeaponCommand:
    """S2C ``04/31`` (10B): attach a building-produced ``kind=3`` weapon to ``kind=2`` NPC.

    Dispatched via ``GamePro_Main::fam04`` (``0x100b640e``) -> ``SODM+0xbc``
    (``0x101e8490``). Reads ``weapon_obj_id`` (`[2..5]`, ``kind=3``) and
    ``building_npc_id`` (`[6..9]`, ``kind=2``).
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_ATTACH_BUILDING_WEAPON
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_ATTACH_BUILDING_WEAPON

    weapon_obj_id: int
    building_npc_id: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("weapon_obj_id", self.weapon_obj_id)
        _check_u32("building_npc_id", self.building_npc_id)
        if not isinstance(self.trailing, bytes):
            raise WorldPickupCodecError(
                f"trailing must be bytes, got {type(self.trailing).__name__}"
            )
        if not isinstance(self.raw, bytes):
            raise WorldPickupCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        return struct.pack(
            "<BBII", self.FAMILY, self.COMMAND, self.weapon_obj_id, self.building_npc_id
        )

    @classmethod
    def decode(
        cls, frame: bytes, *, allow_longer: bool = False
    ) -> "AttachBuildingWeaponCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        weapon_obj_id, building_npc_id = struct.unpack_from("<II", body, 2)
        return cls(
            weapon_obj_id=weapon_obj_id,
            building_npc_id=building_npc_id,
            trailing=trailing,
            raw=raw,
        )


# ---------------------------------------------------------------------------
# C2S 04/10 (7B) — CarryPickupRequestCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CarryPickupRequestCommand:
    """C2S ``04/10`` (7B): E/X-key pickup / carry request sent by ``0x102991a0``.

    Wire layout (exact 7B, ``<BBIB``)::

        [0]    u8   family    = 0x04  (0x10029530)
        [1]    u8   command   = 0x10  (0x1029fcf7)
        [2..5] u32  obj_id    (target vtable+0x50, 0x1028fae0)
        [6]    u8   obj_kind  (target vtable+0x40, 0x1028fb00; 3 for ground weapon)
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_C2S_CARRY_PICKUP_REQUEST
    EXACT_LENGTH: ClassVar[int] = LEN_C2S_CARRY_PICKUP_REQUEST

    obj_id: int
    obj_kind: int = OBJECT_KIND_NON_CHARACTER
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("obj_id", self.obj_id)
        _check_u8("obj_kind", self.obj_kind)
        if not isinstance(self.trailing, bytes):
            raise WorldPickupCodecError(
                f"trailing must be bytes, got {type(self.trailing).__name__}"
            )
        if not isinstance(self.raw, bytes):
            raise WorldPickupCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        return struct.pack("<BBIB", self.FAMILY, self.COMMAND, self.obj_id, self.obj_kind)

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "CarryPickupRequestCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        obj_id, obj_kind = struct.unpack_from("<IB", body, 2)
        return cls(obj_id=obj_id, obj_kind=obj_kind, trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# Convenience encoder/decoder functions
# ---------------------------------------------------------------------------

def encode_add_non_character(
    obj_id: int,
    item_base_id: int,
    x: float,
    z: float,
    *,
    unknown_flag_02: int = ADD_NON_CHAR_FLAG_VISIBLE_GROUND,
    unknown_u8_11: int = 0,
    camp_type: int = 0,
    allow_zero_ids: bool = False,
) -> bytes:
    """Encode S2C ``04/18`` (19B)."""
    return AddNonCharacterCommand(
        obj_id=obj_id,
        item_base_id=item_base_id,
        x=x,
        z=z,
        unknown_flag_02=unknown_flag_02,
        unknown_u8_11=unknown_u8_11,
        camp_type=camp_type,
    ).encode(allow_zero_ids=allow_zero_ids)


def make_visible_ground_weapon_spawn(
    obj_id: int,
    item_base_id: int,
    x: float,
    z: float,
    *,
    camp_type: int = 0,
) -> bytes:
    """Encode a plain visible ground weapon drop (`S2C 04/18`, ``unknown_flag_02=0``)."""
    return encode_add_non_character(
        obj_id=obj_id,
        item_base_id=item_base_id,
        x=x,
        z=z,
        unknown_flag_02=ADD_NON_CHAR_FLAG_VISIBLE_GROUND,
        unknown_u8_11=0,
        camp_type=camp_type,
    )


def decode_add_non_character(
    frame: bytes,
    *,
    allow_longer: bool = False,
    allow_zero_ids: bool = False,
) -> AddNonCharacterCommand:
    """Decode S2C ``04/18`` (19B)."""
    return AddNonCharacterCommand.decode(
        frame, allow_longer=allow_longer, allow_zero_ids=allow_zero_ids
    )


def encode_remove_non_character(
    obj_id: int,
    *,
    delete_record_flag: int = 1,
    allow_zero_delete_flag: bool = False,
) -> bytes:
    """Encode S2C ``04/19`` (7B)."""
    return RemoveNonCharacterCommand(
        obj_id=obj_id, delete_record_flag=delete_record_flag
    ).encode(allow_zero_delete_flag=allow_zero_delete_flag)


def decode_remove_non_character(
    frame: bytes, *, allow_longer: bool = False
) -> RemoveNonCharacterCommand:
    """Decode S2C ``04/19`` (7B)."""
    return RemoveNonCharacterCommand.decode(frame, allow_longer=allow_longer)


def encode_pickup_carry_release(
    obj_id: int, obj_kind: int = OBJECT_KIND_NON_CHARACTER
) -> bytes:
    """Encode S2C ``04/2e`` (7B)."""
    return PickupCarryReleaseAckCommand(obj_id=obj_id, obj_kind=obj_kind).encode()


def decode_pickup_carry_release(
    frame: bytes, *, allow_longer: bool = False
) -> PickupCarryReleaseAckCommand:
    """Decode S2C ``04/2e`` (7B)."""
    return PickupCarryReleaseAckCommand.decode(frame, allow_longer=allow_longer)


def encode_attach_building_weapon(weapon_obj_id: int, building_npc_id: int) -> bytes:
    """Encode S2C ``04/31`` (10B)."""
    return AttachBuildingWeaponCommand(
        weapon_obj_id=weapon_obj_id, building_npc_id=building_npc_id
    ).encode()


def decode_attach_building_weapon(
    frame: bytes, *, allow_longer: bool = False
) -> AttachBuildingWeaponCommand:
    """Decode S2C ``04/31`` (10B)."""
    return AttachBuildingWeaponCommand.decode(frame, allow_longer=allow_longer)


def encode_carry_pickup_request(
    obj_id: int, obj_kind: int = OBJECT_KIND_NON_CHARACTER
) -> bytes:
    """Encode C2S ``04/10`` (7B)."""
    return CarryPickupRequestCommand(obj_id=obj_id, obj_kind=obj_kind).encode()


def decode_carry_pickup_request(
    frame: bytes, *, allow_longer: bool = False
) -> CarryPickupRequestCommand:
    """Decode C2S ``04/10`` (7B)."""
    return CarryPickupRequestCommand.decode(frame, allow_longer=allow_longer)


# ---------------------------------------------------------------------------
# Ordered pickup -> profession/weapon/skill switch composition
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PickupTransitionStep:
    """One ordered S2C wire frame emitted upon accepting a ground weapon pickup."""

    stage: str
    frame: bytes


@dataclass(frozen=True)
class PickupTransitionPlan:
    """Complete ordered S2C switch bundle for a ground weapon pickup."""

    char_id: int
    weapon_obj_id: int
    spec: GroundWeaponTransitionSpec
    steps: Tuple[PickupTransitionStep, ...]

    @property
    def frames(self) -> Tuple[bytes, ...]:
        return tuple(step.frame for step in self.steps)


def resolve_ground_weapon_spec(item_base_id: int) -> GroundWeaponTransitionSpec:
    """Look up a proven local weapon->profession transition spec (10 斧头 or 11 长刀)."""
    _check_u16("item_base_id", item_base_id)
    if item_base_id not in LOCAL_WEAPON_TRANSITIONS:
        try:
            from server.myhero_profession_weapons import WEAPON_TRANSITIONS
        except ModuleNotFoundError:
            from myhero_profession_weapons import WEAPON_TRANSITIONS
        if item_base_id in WEAPON_TRANSITIONS:
            return WEAPON_TRANSITIONS[item_base_id]
    if item_base_id not in LOCAL_WEAPON_TRANSITIONS:
        supported = sorted(LOCAL_WEAPON_TRANSITIONS.keys())
        raise WorldPickupCodecError(
            f"Unsupported local ground weapon item_base_id={item_base_id}; "
            f"proven local mappings: {supported}"
        )
    return LOCAL_WEAPON_TRANSITIONS[item_base_id]


def build_weapon_pickup_transition_plan(
    char_id: int,
    weapon_obj_id: int,
    item_base_id: int,
    *,
    prev_skill_ids: Sequence[int] = (),
    is_main_player: bool = True,
    include_shield: bool = False,
    include_pickup_unlock: bool = True,
    use_carry_attach: bool = False,
    camp: int = 1,
) -> PickupTransitionPlan:
    """Compose the ordered S2C sequence when ``char_id`` picks up ground weapon ``weapon_obj_id``.

    Reuses ``server/myhero_loadout_codec.py`` encoders directly without
    duplicating ``07/0c``, ``04/24``, ``08/03``, or ``08/04`` implementations.

    Order:
      1. ``S2C 04/19`` (``obj_id=weapon_obj_id, delete_record_flag=1``) removes ground ``WuQi``.
      2. When ``use_carry_attach=True`` (native animation path): ``S2C 04/1f`` (``CarryAttach``)
         invokes ``Character::OnCarry`` -> ``EvCarry(6)`` (``pick`` animation) AND cleanly
         restores ``MainPlayer+0x5f4=1`` without triggering ``04/2e``'s fail VFX
         (``31|NPC_baoxiang_wufashiqu.effect``). Legacy callers with ``use_carry_attach=False``
         keep ``S2C 04/2e`` when ``is_main_player=True and include_pickup_unlock=True``.
      3. ``S2C 07/0c`` updates ``stCharacterData+0x80/+0x81`` (profession & level + change VFX 18).
      4. ``S2C 04/24`` equips ``RightWeaponObj`` (``equip_pos=129``) and optional shield (``130``).
      5. For ``is_main_player=True``: ``S2C 08/04`` removes stale ``prev_skill_ids`` not in target
         preset (since ``08/03`` is purely additive), then ``S2C 08/03`` adds target preset skills.
    """
    _check_u32("char_id", char_id)
    _check_u32("weapon_obj_id", weapon_obj_id)
    if weapon_obj_id == 0:
        raise WorldPickupCodecError("weapon_obj_id must be != 0 for ground weapon removal")

    spec = resolve_ground_weapon_spec(item_base_id)
    preset = spec.loadout_preset
    steps: list[PickupTransitionStep] = [
        PickupTransitionStep(
            stage="remove_ground_weapon (S2C 04/19)",
            frame=encode_remove_non_character(weapon_obj_id, delete_record_flag=1),
        )
    ]

    if use_carry_attach:
        steps.append(
            PickupTransitionStep(
                stage="play_pick_animation_and_unlock_gate (S2C 04/1f CarryAttach)",
                frame=struct.pack(
                    "<BBIIBHB",
                    FAMILY_SCENE,
                    0x1F,
                    char_id,
                    weapon_obj_id,
                    OBJECT_KIND_NON_CHARACTER,
                    spec.item_base_id,
                    int(camp) & 0xFF,
                ),
            )
        )
    elif is_main_player and include_pickup_unlock:
        steps.append(
            PickupTransitionStep(
                stage="unlock_carry_gate_candidate (S2C 04/2e)",
                frame=encode_pickup_carry_release(
                    weapon_obj_id, OBJECT_KIND_NON_CHARACTER
                ),
            )
        )

    steps.append(
        PickupTransitionStep(
            stage="sync_profession (S2C 07/0c via loadout codec)",
            frame=encode_profession_sync(char_id, spec.profession_id, spec.profession_level),
        )
    )

    equip_slots: list[Tuple[int, int]] = [(spec.equip_pos, spec.equip_base_id)]
    if include_shield and preset.shield_item_id > 0:
        equip_slots.append((EQUIP_POS_LEFT_SHIELD, preset.shield_item_id))
    steps.append(
        PickupTransitionStep(
            stage="sync_equip (S2C 04/24 via loadout codec)",
            frame=encode_actor_equip_sync(char_id, equip_slots),
        )
    )

    if is_main_player:
        target_skills = set(preset.skill_ids)
        seen_prev: set[int] = set()
        for raw_sid in prev_skill_ids:
            sid = _check_u16("prev_skill_id", raw_sid)
            if sid in target_skills or sid in seen_prev:
                continue
            seen_prev.add(sid)
            steps.append(
                PickupTransitionStep(
                    stage=f"remove_prev_skill_{sid} (S2C 08/04 via loadout codec)",
                    frame=encode_skill_remove(sid),
                )
            )
        if preset.skill_ids:
            steps.append(
                PickupTransitionStep(
                    stage="add_target_skills (S2C 08/03 via loadout codec)",
                    frame=encode_skill_list_sync(
                        tuple(
                            SkillListEntry(sid, preset.skill_level)
                            for sid in preset.skill_ids
                        )
                    ),
                )
            )

    return PickupTransitionPlan(
        char_id=char_id,
        weapon_obj_id=weapon_obj_id,
        spec=spec,
        steps=tuple(steps),
    )


__all__ = [
    "ADD_NON_CHAR_FLAG_HIDDEN_BUILDING_SPAWN",
    "ADD_NON_CHAR_FLAG_VISIBLE_GROUND",
    "AXE_WORKER_SPEC",
    "AddNonCharacterCommand",
    "AttachBuildingWeaponCommand",
    "CMD_C2S_CARRY_PICKUP_REQUEST",
    "CMD_S2C_ADD_NON_CHARACTER",
    "CMD_S2C_ATTACH_BUILDING_WEAPON",
    "CMD_S2C_CARRY_RELEASE",
    "CMD_S2C_REMOVE_NON_CHARACTER",
    "CarryPickupRequestCommand",
    "DEFAULT_GROUND_PICKUP_MAX_DISTANCE",
    "FAMILY_COMBAT",
    "FAMILY_SCENE",
    "GroundWeaponTransitionSpec",
    "LEN_C2S_CARRY_PICKUP_REQUEST",
    "LEN_S2C_ADD_NON_CHARACTER",
    "LEN_S2C_ATTACH_BUILDING_WEAPON",
    "LEN_S2C_CARRY_RELEASE",
    "LEN_S2C_REMOVE_NON_CHARACTER",
    "LOCAL_WEAPON_TRANSITIONS",
    "LONGSWORD_WARRIOR_SPEC",
    "OBJECT_KIND_CHARACTER",
    "OBJECT_KIND_NON_CHARACTER",
    "OBJECT_KIND_NPC",
    "PickupCarryReleaseAckCommand",
    "PickupTransitionPlan",
    "PickupTransitionStep",
    "RemoveNonCharacterCommand",
    "SEPARATE_Q_SWITCH_COMMAND",
    "SEPARATE_Q_SWITCH_FAMILY",
    "SEPARATE_Q_SWITCH_LEN",
    "VK_PICKUP_E",
    "VK_PICKUP_X",
    "VK_SEPARATE_Q",
    "VK_SEPARATE_V",
    "WUQI_ITEM_BASE_ID_MAX",
    "WUQI_ITEM_BASE_ID_MIN",
    "WUQI_SCENE_SUBTYPE",
    "WUQI_SCENE_TYPE",
    "WorldPickupCodecError",
    "build_weapon_pickup_transition_plan",
    "decode_add_non_character",
    "decode_attach_building_weapon",
    "decode_carry_pickup_request",
    "decode_pickup_carry_release",
    "decode_remove_non_character",
    "encode_add_non_character",
    "encode_attach_building_weapon",
    "encode_carry_pickup_request",
    "encode_pickup_carry_release",
    "encode_remove_non_character",
    "make_visible_ground_weapon_spawn",
    "resolve_ground_weapon_spec",
]
