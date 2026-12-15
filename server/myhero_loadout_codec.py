"""Pure-data battle loadout (profession, weapon/equip, skill list) codec for MyHero (疯狂勇士).

Pure-stdlib module (zero file, network, or database I/O). Implements ONLY wire
structures, constants, and initialization sequencing statically proven against
the unified legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) and re-verified by
``tools/recover_myhero_loadout_protocol.py``.

Scope
-----
Minimal closed-loop profession, default weapon/equipment, and battle skill
initialization so both ``MainPlayer`` and a remote ``Character`` (e.g.
``LocalBot``) hold a valid vanilla weapon, resolve their profession skills from
``ProfessionLevel.tbl32`` / ``SkillBase.tbl32``, and can use original attack
animations (normal & charge) without guessing ``07/01`` bytes or modifying DB
inventory rows. Attack hit/damage/HP/death packets live in
``server/myhero_combat_codec.py``.

Proven wire protocols implemented here
--------------------------------------
1. **S2C ``07/0c``** (8B, :class:`ProfessionSyncCommand`):
   ``GamePro_Main::fam07`` (``0x100b5c8e``) -> ``SODM+0x7c`` (``0x101e64f0``).
   - ``[0..1]``: ``07 0c``
   - ``[2..5]``: ``u32_le char_id``
   - ``[6]``:    ``u8 profession_id``   -> ``stCharacterData+0x80`` (``0x101e654a``)
   - ``[7]``:    ``u8 profession_level`` -> ``stCharacterData+0x81`` (``0x101e6559``)
   - **Dispatch gate**: ONLY handled in ``GamePro_Main`` (6), NOT in
     ``GamePro_PrepareRoom`` (5) or base ``GameProcedure``. Therefore MUST be
     sent AFTER ``S2C 04/14`` (``IntoScene`` to battle map) and AFTER the
     actor's ``stCharacterData`` exists (from ``07/01``/``0e/2a``/``0e/29``;
     note ``0e/2a``/``0e/29`` zero ``+0x80`` and ``+0x81`` at ``0x101e10f7`` /
     ``0x101e1101``).
   - When the live ``Character`` already exists, immediately invokes
     ``Character::vtable+0x304`` (on ``MainPlayer``, ``0x1029f3f0`` ->
     ``Character::0x10222170``, ``MainPlayer::UserSelectSkill`` ``0x10296540``,
     charge selector ``0x102968b0``) and ``Character::vtable+0x294``
     (``0x10227420``, reloads ``RightWeaponObj``, ``LeftShieldObj``, and
     ``hipboneObj`` pendant).

2. **S2C ``04/24``** (``7 + 3 * count`` B, :class:`ActorEquipSyncCommand`):
   ``GamePro_Main::fam04`` (``0x100b63f8``) and ``GamePro_PrepareRoom::fam04``
   (``0x100b07d5``) -> ``SODM+0x84`` (``0x101e6770``).
   - ``[0..1]``: ``04 24``
   - ``[2..5]``: ``u32_le char_id``
   - ``[6]``:    ``u8 count``
   - ``[7 + 3*i]``:          ``u8 equip_pos`` (switch ``0x101e6abc``: ``0..8``,
     ``129 (0x81)`` = ``RightWeaponObj`` at ``stCharacterData+0xee``,
     ``130 (0x82)`` = ``LeftShieldObj`` at ``stCharacterData+0xf0``)
   - ``[8 + 3*i .. 9 + 3*i]``: ``u16_le item_base_id`` (looked up in
     ``ItemBase.tbl32`` & ``EquipBase.tbl32``)
   - **Snapshot semantics**: ``0x101e67b0..0x101e69b6`` zeroes all 11 local
     equip slots first and overwrites the entire 22B block
     ``stCharacterData+0xec..+0x100``.
   - **Why required for non-Villager weapons**: ``Character::vtable+0x294``
     (``0x102274d0..0x102279b9``) attaches ``ItemBase[stCharacterData+0xee].objfile``
     to ``RightWeaponObj``. When ``stCharacterData+0xee == 0``, ONLY Villager
     (``profession_id == 1`` in ``GameProcType == 6``) gets a hardcoded fallback
     (``Wepon_shuzhi_Z_01.jbo`` at ``0x102278b2``); all other professions clear
     ``RightWeaponObj`` and ``LeftShieldObj`` to ``""``.
   - **Lazy remote bot compatibility**: ``Character`` ctor (``0x1021a267 ->
     0x102a5ea0 -> vtable+0x28c 0x10227110``) calls ``ResetModel`` +
     ``vtable+0x294`` + ``vtable+0x298``, so populating ``stCharacterData``
     before ``SODM::Tick`` creates the remote bot automatically spawns the bot
     holding its weapon.

3. **S2C ``08/03``** (``4 + 7 * count`` B, :class:`SkillListSyncCommand`):
   ``GamePro_Main::fam08`` (``0x100b74c9``) -> ``SkillManager+0x40``
   (``0x100db4d0``).
   - ``[0..1]``: ``08 03``
   - ``[2..3]``: ``u16_le count``
   - ``[4 + 7*i .. 5 + 7*i]``: ``u16_le skill_id``
   - ``[6 + 7*i]``:            ``u8 skill_level``
   - ``[7 + 7*i .. 10 + 7*i]``: ``u32_le u32_at_03`` (unread by ``0x100b74c9``,
     preserved verbatim; default ``0``)
   - Inserts ``(skill_id, skill_level)`` into ``SkillManager+0x0c``. Required by
     ``SkillManager::0x100db800`` (called from ``MainPlayerReadytoUseSkill``
     ``0x100d9690`` at ``0x100d96c1``), which rejects skills absent from
     ``SkillManager+0x0c`` with ``SetSkillLastError: 没学`` (``0x100dfc12``).
   - **Dispatch gate**: ONLY handled in ``GamePro_Main`` (6).

4. **S2C ``08/04``** (4B, :class:`SkillRemoveCommand`):
   ``GamePro_Main::fam08`` (``0x100b7513``) -> ``SkillManager+0x44``
   (``0x100db590``). Removes ``u16_le skill_id`` from ``SkillManager``.

Recommended default battle preset (statically verified against v3 assets)
-------------------------------------------------------------------------
``WARRIOR_L1_PRESET`` (战士, ``profession_id=3``, ``profession_level=1``):
- ``ProfessionLevel.tbl32``: ``skillCommonNoLock=3``, ``skillLockUser=3``,
  ``skillRepairBuilding=0``, ``skillChargeNoLock=4``,
  ``skillChargeLockBuilding=4``, ``ProfessionPendant=""``.
- ``EquipBase.tbl32`` / ``ItemBase.tbl32``:
  - Right weapon (``equip_pos=129``): ``item_id=11`` (长刀,
    ``Wepon_changdao_Z_01.jbo``, verified in v3 ``Resource.data``).
  - Optional left shield (``equip_pos=130``): ``item_id=20`` (盾,
    ``Wepon_dunpai_Z_01.jbo``, verified in v3 ``Resource.data``).
- ``SkillBase.tbl32``:
  - ``skill_id=3`` (战士普通攻击, ``baseLevel=1``, ``coldTimeInMsc=377``)
  - ``skill_id=4`` (回旋斩, ``baseLevel=1``, ``coldTimeInMsc=800``)

Proven battle integration send order (inside ``GamePro_Main``)
--------------------------------------------------------------
After ``S2C 04/14`` (battle map) -> ``S2C 0e/29`` (bot ``stCharacterData``) ->
``S2C 04/01`` (main) -> ``S2C 04/01`` (bot):
1. ``S2C 07/0c`` (main_char_id, 3, 1)
2. ``S2C 04/24`` (main_char_id, [(129, 11)] or [(129, 11), (130, 20)])
3. ``S2C 07/0c`` (bot_id, 3, 1)
4. ``S2C 04/24`` (bot_id, [(129, 11)] or [(129, 11), (130, 20)])
5. ``S2C 08/03`` ([(3, 1), (4, 1)])
6. ``S2C 02/0d`` (``load_data_type=1``) -> client replies ``C2S 04/1a``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import ClassVar, Final, Mapping, Sequence, Tuple

# ---------------------------------------------------------------------------
# Protocol families, commands, and exact wire sizes
# ---------------------------------------------------------------------------

FAMILY_SCENE: Final[int] = 0x04
FAMILY_USER_DATA: Final[int] = 0x07
FAMILY_COMBAT: Final[int] = 0x08

#: S2C 04/24 (7 + 3*N B): character equipped appearance & weapon snapshot.
CMD_S2C_EQUIP_SYNC: Final[int] = 0x24
#: S2C 07/0c (8B): character battle profession ID & profession level.
CMD_S2C_PROFESSION_SYNC: Final[int] = 0x0C
#: S2C 08/03 (4 + 7*N B): learned battle skill list for MainPlayer SkillManager.
CMD_S2C_SKILL_LIST: Final[int] = 0x03
#: S2C 08/04 (4B): remove one learned skill from SkillManager.
CMD_S2C_SKILL_REMOVE: Final[int] = 0x04

LEN_S2C_PROFESSION_SYNC: Final[int] = 8
LEN_S2C_EQUIP_SYNC_HEADER: Final[int] = 7
LEN_S2C_EQUIP_SYNC_ENTRY: Final[int] = 3
LEN_S2C_SKILL_LIST_HEADER: Final[int] = 4
LEN_S2C_SKILL_LIST_ENTRY: Final[int] = 7
LEN_S2C_SKILL_REMOVE: Final[int] = 4

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# Proven equipPos constants (SODM::04/24 switch 0x101e6abc / 0x101e6a8c)
# ---------------------------------------------------------------------------

EQUIP_POS_SLOT_0: Final[int] = 0
EQUIP_POS_SLOT_1: Final[int] = 1
EQUIP_POS_SLOT_2: Final[int] = 2
EQUIP_POS_SLOT_3: Final[int] = 3
EQUIP_POS_SLOT_4: Final[int] = 4
EQUIP_POS_SLOT_5: Final[int] = 5
EQUIP_POS_SLOT_6: Final[int] = 6
EQUIP_POS_SLOT_7: Final[int] = 7
EQUIP_POS_SLOT_8: Final[int] = 8
#: Main-hand weapon slot (``RightWeaponObj``, ``stCharacterData+0xee``).
EQUIP_POS_RIGHT_WEAPON: Final[int] = 129  # 0x81
#: Off-hand shield/weapon slot (``LeftShieldObj``, ``stCharacterData+0xf0``).
EQUIP_POS_LEFT_SHIELD: Final[int] = 130   # 0x82

#: Exact ``equip_pos`` -> ``stCharacterData`` u16 byte offset mapping proven at
#: ``0x101e682f..0x101e69b6``.
EQUIP_POS_TO_SOD_OFFSET: Final[Mapping[int, int]] = {
    0: 0xEC,
    129: 0xEE,  # RightWeaponObj
    130: 0xF0,  # LeftShieldObj
    1: 0xF2,
    2: 0xF4,
    3: 0xF6,
    4: 0xF8,
    5: 0xFA,
    6: 0xFC,
    7: 0xFE,
    8: 0x100,
}

VALID_EQUIP_POSITIONS: Final[frozenset[int]] = frozenset(EQUIP_POS_TO_SOD_OFFSET.keys())

# ---------------------------------------------------------------------------
# Proven ProfessionIDs (ProfessionLevel.tbl32) & verified base presets
# ---------------------------------------------------------------------------

PROFESSION_VILLAGER: Final[int] = 1   # 村民 (L1)
PROFESSION_WORKER: Final[int] = 2     # 工人 (L1) / 投弹手 (L2)
PROFESSION_WARRIOR: Final[int] = 3    # 战士 (L1) / 骑士 (L2)
PROFESSION_ARCHER: Final[int] = 4     # 弓箭手 (L1) / 火枪手 (L2)
PROFESSION_MAGE: Final[int] = 5       # 火法 (L1) / 冰法 (L2)
PROFESSION_PRIEST: Final[int] = 6     # 牧师 (L1) / 祭祀 (L2)
PROFESSION_ZOMBIE: Final[int] = 51    # 僵尸 (L1..L5, special-cased at 0x101e6569)
PROFESSION_TRANSFORM: Final[int] = 101  # 变身药水 (L1)


@dataclass(frozen=True)
class LoadoutPreset:
    """Verified vanilla profession + weapon + skill bundle from local TBL32 tables."""

    name: str
    profession_id: int
    profession_level: int
    weapon_item_id: int
    weapon_jbo: str
    shield_item_id: int
    shield_jbo: str
    skill_ids: Tuple[int, ...]
    skill_level: int = 1


#: Primary recommended base battle loadout (战士 L1 + 长刀 ID=11 + optional 盾 ID=20).
WARRIOR_L1_PRESET: Final[LoadoutPreset] = LoadoutPreset(
    name="warrior_l1",
    profession_id=PROFESSION_WARRIOR,
    profession_level=1,
    weapon_item_id=11,
    weapon_jbo="Wepon_changdao_Z_01.jbo",
    shield_item_id=20,
    shield_jbo="Wepon_dunpai_Z_01.jbo",
    skill_ids=(3, 4),
    skill_level=1,
)

#: Verified alternative melee loadout (工人 L1 + 斧头 ID=10).
WORKER_L1_PRESET: Final[LoadoutPreset] = LoadoutPreset(
    name="worker_l1",
    profession_id=PROFESSION_WORKER,
    profession_level=1,
    weapon_item_id=10,
    weapon_jbo="Wepon_futou_Z_01.jbo",
    shield_item_id=0,
    shield_jbo="",
    skill_ids=(13, 14, 15),
    skill_level=1,
)

#: Verified Villager fallback loadout (村民 L1; client hardcodes Wepon_shuzhi_Z_01.jbo
#: at 0x102278b2 when GameProcType==6, profession_id==1, and stCharacterData+0xee==0).
VILLAGER_L1_PRESET: Final[LoadoutPreset] = LoadoutPreset(
    name="villager_l1",
    profession_id=PROFESSION_VILLAGER,
    profession_level=1,
    weapon_item_id=0,
    weapon_jbo="Wepon_shuzhi_Z_01.jbo",
    shield_item_id=0,
    shield_jbo="",
    skill_ids=(2,),
    skill_level=1,
)

VERIFIED_BASE_PRESETS: Final[Mapping[str, LoadoutPreset]] = {
    WARRIOR_L1_PRESET.name: WARRIOR_L1_PRESET,
    WORKER_L1_PRESET.name: WORKER_L1_PRESET,
    VILLAGER_L1_PRESET.name: VILLAGER_L1_PRESET,
}

#: Recommended integration order inside ``GamePro_Main`` (after ``04/14`` and ``0e/29``).
LOADOUT_INIT_ORDER: Final[Tuple[str, ...]] = (
    "S2C 04/14 (IntoScene -> battle map_id, enters GamePro_Main == 6)",
    "S2C 0e/29 (AddBattlePlayer for remote bot -> creates SODM stCharacterData)",
    "S2C 04/01 (ScenePlayerPos for MainPlayer -> synchronously spawns MainPlayer)",
    "S2C 04/01 (ScenePlayerPos for remote bot -> queues remote Character for SODM::Tick)",
    "S2C 07/0c (ProfessionSync for MainPlayer -> writes +0x80/+0x81, triggers +0x304/+0x294)",
    "S2C 04/24 (ActorEquipSync for MainPlayer -> writes +0xee/+0xf0, attaches RightWeaponObj)",
    "S2C 07/0c (ProfessionSync for remote bot -> writes +0x80/+0x81 before SODM::Tick spawn)",
    "S2C 04/24 (ActorEquipSync for remote bot -> writes +0xee/+0xf0 before SODM::Tick spawn)",
    "S2C 08/03 (SkillListSync for MainPlayer -> populates SkillManager+0x0c for 0x100db800)",
    "S2C 02/0d (load_data_type=1 -> clears blackout, triggers C2S 04/1a)",
)


class LoadoutCodecError(ValueError):
    """Raised when a loadout wire frame or field violates a proven constraint."""


# ---------------------------------------------------------------------------
# Strict primitive validators
# ---------------------------------------------------------------------------

def _as_bytes(data: object, label: str = "frame") -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise LoadoutCodecError(f"{label} must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def _check_u8(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LoadoutCodecError(f"{name} must be an int (bool disallowed), got {type(value).__name__}")
    if not 0 <= value <= MAX_U8:
        raise LoadoutCodecError(f"{name} out of u8 range (0..255): {value}")
    return value


def _check_u16(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LoadoutCodecError(f"{name} must be an int (bool disallowed), got {type(value).__name__}")
    if not 0 <= value <= MAX_U16:
        raise LoadoutCodecError(f"{name} out of u16 range (0..65535): {value}")
    return value


def _check_u32(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LoadoutCodecError(f"{name} must be an int (bool disallowed), got {type(value).__name__}")
    if not 0 <= value <= MAX_U32:
        raise LoadoutCodecError(f"{name} out of u32 range (0..4294967295): {value}")
    return value


def _check_header_and_min_len(
    frame: object,
    family: int,
    command: int,
    min_len: int,
    label: str,
) -> bytes:
    raw = _as_bytes(frame, label=label)
    if len(raw) < min_len:
        raise LoadoutCodecError(
            f"{label} ({family:02x}/{command:02x}) requires at least {min_len}B, got {len(raw)}B"
        )
    if raw[0] != family or raw[1] != command:
        raise LoadoutCodecError(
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
        raise LoadoutCodecError(f"{label} requires {expected_len}B, got {len(raw)}B")
    if len(raw) > expected_len and not allow_longer:
        raise LoadoutCodecError(f"{label} requires exact {expected_len}B, got {len(raw)}B")
    return raw[:expected_len], raw[expected_len:]


# ---------------------------------------------------------------------------
# S2C 07/0c (8B) — ProfessionSyncCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProfessionSyncCommand:
    """S2C ``07/0c`` (8B): set an actor's battle profession ID and level.

    Dispatched exclusively by ``GamePro_Main::fam07`` (``0x100b5c8e``) ->
    ``SODM+0x7c`` (``0x101e64f0``).

    Wire layout (exact 8 bytes, little-endian)::

        [0]    u8   family           = 0x07
        [1]    u8   command          = 0x0c
        [2..5] u32  char_id          (0x101e64fe)
        [6]    u8   profession_id    -> stCharacterData+0x80 (0x101e6547..0x101e654a)
        [7]    u8   profession_level -> stCharacterData+0x81 (0x101e6556..0x101e6559)
    """

    FAMILY: ClassVar[int] = FAMILY_USER_DATA
    COMMAND: ClassVar[int] = CMD_S2C_PROFESSION_SYNC
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_PROFESSION_SYNC

    char_id: int
    profession_id: int
    profession_level: int = 1
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("char_id", self.char_id)
        _check_u8("profession_id", self.profession_id)
        _check_u8("profession_level", self.profession_level)
        if not isinstance(self.trailing, bytes):
            raise LoadoutCodecError(f"trailing must be bytes, got {type(self.trailing).__name__}")
        if not isinstance(self.raw, bytes):
            raise LoadoutCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIBB",
            self.FAMILY,
            self.COMMAND,
            self.char_id,
            self.profession_id,
            self.profession_level,
        )

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "ProfessionSyncCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        char_id, profession_id, profession_level = struct.unpack_from("<IBB", body, 2)
        return cls(
            char_id=char_id,
            profession_id=profession_id,
            profession_level=profession_level,
            trailing=trailing,
            raw=raw,
        )


# ---------------------------------------------------------------------------
# S2C 04/24 (7 + 3*N B) — ActorEquipSyncCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EquipSlotItem:
    """One 3-byte ``(equip_pos, item_base_id)`` slot entry in ``S2C 04/24``.

    Wire layout (``0x101e6819..0x101e68d9``)::

        [0]    u8   equip_pos     (0..8, 129=RightWeaponObj, 130=LeftShieldObj)
        [1..2] u16  item_base_id  (ItemBase.tbl32 / EquipBase.tbl32 ID)
    """

    LENGTH: ClassVar[int] = LEN_S2C_EQUIP_SYNC_ENTRY

    equip_pos: int
    item_base_id: int

    def __post_init__(self) -> None:
        _check_u8("equip_pos", self.equip_pos)
        _check_u16("item_base_id", self.item_base_id)

    def encode(self, *, allow_unknown_equip_pos: bool = False) -> bytes:
        if not allow_unknown_equip_pos and self.equip_pos not in VALID_EQUIP_POSITIONS:
            raise LoadoutCodecError(
                f"equip_pos {self.equip_pos} is not handled by SODM::04/24 switch "
                f"(valid: {sorted(VALID_EQUIP_POSITIONS)})"
            )
        return struct.pack("<BH", self.equip_pos, self.item_base_id)

    @classmethod
    def decode(
        cls,
        payload: bytes,
        offset: int = 0,
        *,
        allow_unknown_equip_pos: bool = False,
    ) -> "EquipSlotItem":
        raw = _as_bytes(payload, label=cls.__name__)
        if len(raw) < offset + cls.LENGTH:
            raise LoadoutCodecError(
                f"{cls.__name__} at offset {offset} requires {cls.LENGTH}B, "
                f"got {len(raw) - offset}B"
            )
        equip_pos, item_base_id = struct.unpack_from("<BH", raw, offset)
        if not allow_unknown_equip_pos and equip_pos not in VALID_EQUIP_POSITIONS:
            raise LoadoutCodecError(
                f"equip_pos {equip_pos} is not handled by SODM::04/24 switch "
                f"(valid: {sorted(VALID_EQUIP_POSITIONS)})"
            )
        return cls(equip_pos=equip_pos, item_base_id=item_base_id)


@dataclass(frozen=True)
class ActorEquipSyncCommand:
    """S2C ``04/24`` (``7 + 3*N`` B): full equipped appearance & weapon snapshot.

    Dispatched by ``GamePro_Main::fam04`` (``0x100b63f8``) and
    ``GamePro_PrepareRoom::fam04`` (``0x100b07d5``) -> ``SODM+0x84``
    (``0x101e6770``).

    Wire layout::

        [0]          u8   family    = 0x04
        [1]          u8   command   = 0x24
        [2..5]       u32  char_id   (0x101e677e)
        [6]          u8   count     (0x101e6809)
        [7..7+3*N-1] N * EquipSlotItem (<BH>)
    """

    FAMILY: ClassVar[int] = FAMILY_SCENE
    COMMAND: ClassVar[int] = CMD_S2C_EQUIP_SYNC
    HEADER_LENGTH: ClassVar[int] = LEN_S2C_EQUIP_SYNC_HEADER
    ENTRY_LENGTH: ClassVar[int] = LEN_S2C_EQUIP_SYNC_ENTRY

    char_id: int
    items: Tuple[EquipSlotItem, ...] = ()
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u32("char_id", self.char_id)
        if not isinstance(self.items, tuple):
            object.__setattr__(self, "items", tuple(self.items))
        if len(self.items) > MAX_U8:
            raise LoadoutCodecError(
                f"ActorEquipSyncCommand count {len(self.items)} exceeds u8 max {MAX_U8}"
            )
        for idx, item in enumerate(self.items):
            if not isinstance(item, EquipSlotItem):
                raise LoadoutCodecError(
                    f"items[{idx}] must be EquipSlotItem, got {type(item).__name__}"
                )
        if not isinstance(self.trailing, bytes):
            raise LoadoutCodecError(f"trailing must be bytes, got {type(self.trailing).__name__}")
        if not isinstance(self.raw, bytes):
            raise LoadoutCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(
        self,
        *,
        allow_unknown_equip_pos: bool = False,
        allow_duplicate_equip_pos: bool = False,
    ) -> bytes:
        seen: set[int] = set()
        chunks = [
            struct.pack("<BBIB", self.FAMILY, self.COMMAND, self.char_id, len(self.items))
        ]
        for item in self.items:
            if not allow_duplicate_equip_pos and item.equip_pos in seen:
                raise LoadoutCodecError(
                    f"duplicate equip_pos {item.equip_pos} in ActorEquipSyncCommand"
                )
            seen.add(item.equip_pos)
            chunks.append(item.encode(allow_unknown_equip_pos=allow_unknown_equip_pos))
        return b"".join(chunks)

    @classmethod
    def decode(
        cls,
        frame: bytes,
        *,
        allow_longer: bool = False,
        allow_unknown_equip_pos: bool = False,
        allow_duplicate_equip_pos: bool = False,
    ) -> "ActorEquipSyncCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.HEADER_LENGTH, cls.__name__
        )
        char_id, count = struct.unpack_from("<IB", raw, 2)
        expected_len = cls.HEADER_LENGTH + count * cls.ENTRY_LENGTH
        body, trailing = _split_exact_or_trailing(
            raw, expected_len, cls.__name__, allow_longer=allow_longer
        )
        items = []
        seen: set[int] = set()
        for idx in range(count):
            entry = EquipSlotItem.decode(
                body,
                cls.HEADER_LENGTH + idx * cls.ENTRY_LENGTH,
                allow_unknown_equip_pos=allow_unknown_equip_pos,
            )
            if not allow_duplicate_equip_pos and entry.equip_pos in seen:
                raise LoadoutCodecError(
                    f"duplicate equip_pos {entry.equip_pos} in ActorEquipSyncCommand"
                )
            seen.add(entry.equip_pos)
            items.append(entry)
        return cls(char_id=char_id, items=tuple(items), trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# S2C 08/03 (4 + 7*N B) — SkillListSyncCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SkillListEntry:
    """One 7-byte skill record in ``S2C 08/03`` (stride 7 at ``0x100b74e9..0x100b74f0``).

    Wire layout::

        [0..1] u16  skill_id     (0x100b74fa -> SkillManager+0x40 arg1)
        [2]    u8   skill_level  (0x100b74f2 -> SkillManager+0x40 arg2; 1 required by 0x100db84a)
        [3..6] u32  u32_at_03    (unread by 0x100b74c9; preserved verbatim, default 0)
    """

    LENGTH: ClassVar[int] = LEN_S2C_SKILL_LIST_ENTRY

    skill_id: int
    skill_level: int = 1
    u32_at_03: int = 0

    def __post_init__(self) -> None:
        _check_u16("skill_id", self.skill_id)
        _check_u8("skill_level", self.skill_level)
        _check_u32("u32_at_03", self.u32_at_03)

    def encode(self) -> bytes:
        return struct.pack("<HBI", self.skill_id, self.skill_level, self.u32_at_03)

    @classmethod
    def decode(cls, payload: bytes, offset: int = 0) -> "SkillListEntry":
        raw = _as_bytes(payload, label=cls.__name__)
        if len(raw) < offset + cls.LENGTH:
            raise LoadoutCodecError(
                f"{cls.__name__} at offset {offset} requires {cls.LENGTH}B, "
                f"got {len(raw) - offset}B"
            )
        skill_id, skill_level, u32_at_03 = struct.unpack_from("<HBI", raw, offset)
        return cls(skill_id=skill_id, skill_level=skill_level, u32_at_03=u32_at_03)


@dataclass(frozen=True)
class SkillListSyncCommand:
    """S2C ``08/03`` (``4 + 7*N`` B): populate ``SkillManager+0x0c`` learned skills.

    Dispatched exclusively by ``GamePro_Main::fam08`` (``0x100b74c9``) ->
    ``SkillManager+0x40`` (``0x100db4d0``).

    Wire layout::

        [0]          u8   family  = 0x08
        [1]          u8   command = 0x03
        [2..3]       u16  count   (0x100b74cd)
        [4..4+7*N-1] N * SkillListEntry (<HBI>)
    """

    FAMILY: ClassVar[int] = FAMILY_COMBAT
    COMMAND: ClassVar[int] = CMD_S2C_SKILL_LIST
    HEADER_LENGTH: ClassVar[int] = LEN_S2C_SKILL_LIST_HEADER
    ENTRY_LENGTH: ClassVar[int] = LEN_S2C_SKILL_LIST_ENTRY

    skills: Tuple[SkillListEntry, ...] = ()
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.skills, tuple):
            object.__setattr__(self, "skills", tuple(self.skills))
        if len(self.skills) > MAX_U16:
            raise LoadoutCodecError(
                f"SkillListSyncCommand count {len(self.skills)} exceeds u16 max {MAX_U16}"
            )
        for idx, entry in enumerate(self.skills):
            if not isinstance(entry, SkillListEntry):
                raise LoadoutCodecError(
                    f"skills[{idx}] must be SkillListEntry, got {type(entry).__name__}"
                )
        if not isinstance(self.trailing, bytes):
            raise LoadoutCodecError(f"trailing must be bytes, got {type(self.trailing).__name__}")
        if not isinstance(self.raw, bytes):
            raise LoadoutCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        header = struct.pack("<BBH", self.FAMILY, self.COMMAND, len(self.skills))
        return header + b"".join(entry.encode() for entry in self.skills)

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "SkillListSyncCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.HEADER_LENGTH, cls.__name__
        )
        (count,) = struct.unpack_from("<H", raw, 2)
        expected_len = cls.HEADER_LENGTH + count * cls.ENTRY_LENGTH
        body, trailing = _split_exact_or_trailing(
            raw, expected_len, cls.__name__, allow_longer=allow_longer
        )
        skills = tuple(
            SkillListEntry.decode(body, cls.HEADER_LENGTH + idx * cls.ENTRY_LENGTH)
            for idx in range(count)
        )
        return cls(skills=skills, trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# S2C 08/04 (4B) — SkillRemoveCommand
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SkillRemoveCommand:
    """S2C ``08/04`` (4B): remove one learned skill from ``SkillManager``.

    Dispatched by ``GamePro_Main::fam08`` (``0x100b7513``) ->
    ``SkillManager+0x44`` (``0x100db590``).

    Wire layout::

        [0]    u8   family   = 0x08
        [1]    u8   command  = 0x04
        [2..3] u16  skill_id (0x100b7519)
    """

    FAMILY: ClassVar[int] = FAMILY_COMBAT
    COMMAND: ClassVar[int] = CMD_S2C_SKILL_REMOVE
    EXACT_LENGTH: ClassVar[int] = LEN_S2C_SKILL_REMOVE

    skill_id: int
    trailing: bytes = field(default=b"", repr=False)
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_u16("skill_id", self.skill_id)
        if not isinstance(self.trailing, bytes):
            raise LoadoutCodecError(f"trailing must be bytes, got {type(self.trailing).__name__}")
        if not isinstance(self.raw, bytes):
            raise LoadoutCodecError(f"raw must be bytes, got {type(self.raw).__name__}")

    def encode(self) -> bytes:
        return struct.pack("<BBH", self.FAMILY, self.COMMAND, self.skill_id)

    @classmethod
    def decode(cls, frame: bytes, *, allow_longer: bool = False) -> "SkillRemoveCommand":
        raw = _check_header_and_min_len(
            frame, cls.FAMILY, cls.COMMAND, cls.EXACT_LENGTH, cls.__name__
        )
        body, trailing = _split_exact_or_trailing(
            raw, cls.EXACT_LENGTH, cls.__name__, allow_longer=allow_longer
        )
        (skill_id,) = struct.unpack_from("<H", body, 2)
        return cls(skill_id=skill_id, trailing=trailing, raw=raw)


# ---------------------------------------------------------------------------
# Convenience function APIs
# ---------------------------------------------------------------------------

def encode_profession_sync(
    char_id: int,
    profession_id: int,
    profession_level: int = 1,
) -> bytes:
    """Encode S2C ``07/0c`` (8B)."""
    return ProfessionSyncCommand(
        char_id=char_id,
        profession_id=profession_id,
        profession_level=profession_level,
    ).encode()


def decode_profession_sync(
    frame: bytes, *, allow_longer: bool = False
) -> ProfessionSyncCommand:
    return ProfessionSyncCommand.decode(frame, allow_longer=allow_longer)


def encode_actor_equip_sync(
    char_id: int,
    items: Sequence[EquipSlotItem | Tuple[int, int]],
    *,
    allow_unknown_equip_pos: bool = False,
    allow_duplicate_equip_pos: bool = False,
) -> bytes:
    """Encode S2C ``04/24`` (``7 + 3*N`` B)."""
    normalized = tuple(
        item if isinstance(item, EquipSlotItem) else EquipSlotItem(item[0], item[1])
        for item in items
    )
    return ActorEquipSyncCommand(char_id=char_id, items=normalized).encode(
        allow_unknown_equip_pos=allow_unknown_equip_pos,
        allow_duplicate_equip_pos=allow_duplicate_equip_pos,
    )


def decode_actor_equip_sync(
    frame: bytes,
    *,
    allow_longer: bool = False,
    allow_unknown_equip_pos: bool = False,
    allow_duplicate_equip_pos: bool = False,
) -> ActorEquipSyncCommand:
    return ActorEquipSyncCommand.decode(
        frame,
        allow_longer=allow_longer,
        allow_unknown_equip_pos=allow_unknown_equip_pos,
        allow_duplicate_equip_pos=allow_duplicate_equip_pos,
    )


def encode_skill_list_sync(
    skills: Sequence[SkillListEntry | Tuple[int, int] | Tuple[int, int, int]],
) -> bytes:
    """Encode S2C ``08/03`` (``4 + 7*N`` B)."""
    normalized = []
    for entry in skills:
        if isinstance(entry, SkillListEntry):
            normalized.append(entry)
        elif isinstance(entry, tuple) and len(entry) == 2:
            normalized.append(SkillListEntry(entry[0], entry[1]))
        elif isinstance(entry, tuple) and len(entry) == 3:
            normalized.append(SkillListEntry(entry[0], entry[1], entry[2]))
        else:
            raise LoadoutCodecError(
                f"skill entry must be SkillListEntry or (id, level[, u32_at_03]), got {entry!r}"
            )
    return SkillListSyncCommand(skills=tuple(normalized)).encode()


def decode_skill_list_sync(
    frame: bytes, *, allow_longer: bool = False
) -> SkillListSyncCommand:
    return SkillListSyncCommand.decode(frame, allow_longer=allow_longer)


def encode_skill_remove(skill_id: int) -> bytes:
    """Encode S2C ``08/04`` (4B)."""
    return SkillRemoveCommand(skill_id=skill_id).encode()


def decode_skill_remove(frame: bytes, *, allow_longer: bool = False) -> SkillRemoveCommand:
    return SkillRemoveCommand.decode(frame, allow_longer=allow_longer)


def build_actor_loadout_frames(
    char_id: int,
    preset: LoadoutPreset = WARRIOR_L1_PRESET,
    *,
    is_main_player: bool = False,
    include_shield: bool = False,
) -> list[bytes]:
    """Build the ordered minimal S2C loadout frames for one actor inside ``GamePro_Main``.

    Order:
      1. ``S2C 07/0c`` (profession ID + level -> ``stCharacterData+0x80/+0x81``)
      2. ``S2C 04/24`` (weapon / optional shield -> ``stCharacterData+0xee/+0xf0``),
         always emitted when ``weapon_item_id > 0`` or ``include_shield and shield_item_id > 0``
      3. ``S2C 08/03`` (learned skill list -> ``SkillManager+0x0c``), emitted only
         when ``is_main_player=True`` and ``preset.skill_ids`` is non-empty.
    """
    _check_u32("char_id", char_id)
    if not isinstance(preset, LoadoutPreset):
        raise LoadoutCodecError(f"preset must be a LoadoutPreset, got {type(preset).__name__}")

    frames: list[bytes] = [
        encode_profession_sync(char_id, preset.profession_id, preset.profession_level)
    ]

    equip_entries: list[EquipSlotItem] = []
    if preset.weapon_item_id > 0:
        equip_entries.append(EquipSlotItem(EQUIP_POS_RIGHT_WEAPON, preset.weapon_item_id))
    if include_shield and preset.shield_item_id > 0:
        equip_entries.append(EquipSlotItem(EQUIP_POS_LEFT_SHIELD, preset.shield_item_id))
    if equip_entries:
        frames.append(encode_actor_equip_sync(char_id, equip_entries))

    if is_main_player and preset.skill_ids:
        frames.append(
            encode_skill_list_sync(
                tuple(SkillListEntry(sid, preset.skill_level) for sid in preset.skill_ids)
            )
        )

    return frames
