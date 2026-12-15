"""Pure-stdlib wire codec for MyHero (2013) G4 building, tower, repair & team-resource protocol.

All wire offsets, field widths, switch targets, and consumer gates below are
statically verified against legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
ImageBase ``0x10000000``) and v3 ``Resource.data`` / ``Data.index.txt`` by
``tools/recover_myhero_build_protocol.py``.

No socket, file, database, or gateway I/O is performed here. Existing opcodes
already owned by sibling codecs are NOT duplicated:
  - ``04/05`` / ``04/06`` / ``09/00``: ``server/myhero_scene_npc_codec.py``
  - ``04/31`` (AttachBuildingWeapon): ``server/myhero_world_pickup_codec.py``
  - ``08/01`` / ``08/02`` (Skill cast/result): ``server/myhero_combat_codec.py``

Proven client-side G4 closed-loop constraints
---------------------------------------------
1. **Team Wood & Stone pool (``GamePro_Main`` family ``0x0E`` @ ``0x100b8110``)**:
   - ``S2C 0e/0c`` (6B, ``0x100b8292``): ``u32 team_wood`` -> ``0x1007b360``
     (fires ``ege_Main_Wood`` 0x0500 / ``ege_Main_WoodChange`` 0x0501; queried by
     ``Build::UpdateBuildState`` via event ``0x0504``).
   - ``S2C 0e/0d`` (6B, ``0x100b82a5``): ``u32 team_stone`` -> ``0x1007b500``
     (fires ``ege_Main_Stone`` 0x04fd / ``ege_Main_StoneChange`` 0x04fe; queried
     by ``Build::UpdateBuildState`` via event ``0x04ff``).
   - ``S2C 0e/0b`` (19B, ``0x100b81dc``): initializes both ``team_wood`` (@3)
     and ``team_stone`` (@7) plus ``SODM+0xe8`` (``0x101e8f50``, reads u32 @11
     and u32 @15).
2. **Building resource requirements, progress & repair gate (``GamePro_Main``
   family ``0x04`` @ ``0x100b6110`` -> ``SODM`` vtable ``0x1087e664``)**:
   - ``S2C 04/33`` & ``04/34`` (10B, ``SODM+0x48/+0x50`` @ ``0x101e5cc0``):
     sets required wood (``Build+0x198``) and required stone (``Build+0x1a0``).
   - ``S2C 04/2f`` (10B, ``SODM+0x4c`` @ ``0x101e5e60``):
     sets build/upgrade progress ``current_progress`` (``Build+0x1a4``) and
     ``max_progress`` (``Build+0x1a8``). Non-zero ``max_progress`` forces
     ``Build+0x1ac = 3``.
   - ``S2C 04/40`` (6B, ``SODM+0x44`` @ ``0x101e5db0``):
     enables HP-repair mode (``Build+0x1b0 = 1``), making ``Build::+0x178``
     drive the progress bar from ``HP / MaxHP``.
   - **Worker Skill 15 (``筑城之术``) native gate**:
     ``ProfessionLevel.tbl32`` row ``(id=2, level=1)`` sets
     ``skillRepairBuilding = 15``. In the skill selector (``0x10296735``),
     when locking an ally NPC (``kind=2``, matching camp), the client calls
     ``Build::+0xac`` (``0x10291230``), which returns ``true`` **only when
     ``2 <= Build+0x1ac <= 3``**. Otherwise the client falls back to skill 13.
3. **Carrying resource hit on ally building (``OnResHitAllyBuilding`` @
   ``0x100a10d0..0x100a11f8``)**:
   - Resource sub-kind 1 -> ``C2S 04/13`` (20B)
   - Resource sub-kind 2 -> ``C2S 04/3e`` (19B)
4. **Building/Tower camp & numeric attributes (``GamePro_Main`` family ``0x09``
   @ ``0x100b8b90``)**:
   - ``S2C 09/04`` (7B, ``SODM+0x58`` @ ``0x101e6030``): sets ``npc+0x60`` camp,
     calls ``Build::+0xb4(camp)`` (re-applies R/B/M team material) and when
     ``camp != 0`` calls ``Build::+0x20c`` (fires event ``0x2cc5``).
   - ``S2C 09/01`` (8B, ``SODM+0x74`` @ ``0x101e6c10``): sets ``u16`` at
     ``npc+0x7c`` via ``SceneObject::+0x80``.
   - ``S2C 09/02`` (10B, ``SODM+0x6c`` @ ``0x101e6cd0``): sets ``f32`` at
     ``npc+0x6c`` via ``SceneObject::+0x7c``.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import struct

FAMILY_SCENE = 0x04
FAMILY_SCENE_OBJECT_ATTR = 0x09
FAMILY_HALL_ROOM = 0x0E

# C2S opcodes (OnResHitAllyBuilding @ 0x100a10d0)
CMD_C2S_RES_HIT_ALLY_BUILDING = 0x13        # 20B (sub-kind 1)
CMD_C2S_RES_HIT_ALLY_BUILDING_ALT = 0x3E    # 19B (sub-kind 2)

# S2C family 0x04 building state opcodes (GamePro_Main @ 0x100b6110)
CMD_S2C_BUILDING_PROGRESS = 0x2F            # 10B -> SODM+0x4c (0x101e5e60)
CMD_S2C_BUILDING_REQ_RESOURCE = 0x33        # 10B -> SODM+0x48 (0x101e5cc0)
CMD_S2C_BUILDING_REQ_RESOURCE_ALT = 0x34    # 10B -> SODM+0x50 (0x101e5cc0, identical handler)
CMD_S2C_BUILDING_HP_REPAIR_MODE = 0x40      #  6B -> SODM+0x44 (0x101e5db0)

# S2C family 0x09 NPC/building attribute opcodes (GamePro_Main @ 0x100b8b90)
CMD_S2C_NPC_U16_ATTR = 0x01                 #  8B -> SODM+0x74 (0x101e6c10)
CMD_S2C_NPC_FLOAT_ATTR = 0x02               # 10B -> SODM+0x6c (0x101e6cd0)
CMD_S2C_NPC_CAMP = 0x04                     #  7B -> SODM+0x58 (0x101e6030)

# S2C family 0x0E team battle resource opcodes (GamePro_Main @ 0x100b8110)
CMD_S2C_TEAM_RESOURCE_INIT = 0x0B           # 19B -> 0x100b81dc
CMD_S2C_TEAM_WOOD = 0x0C                    #  6B -> 0x100b8292 -> 0x1007b360
CMD_S2C_TEAM_STONE = 0x0D                   #  6B -> 0x100b82a5 -> 0x1007b500

# Skill / table constants proven from ProfessionLevel.tbl32, SkillBase.tbl32, SkillTarget.tbl32
WORKER_PROFESSION_ID = 2
WORKER_BASE_LEVEL = 1
SKILL_REPAIR_BUILDING_ID = 15               # 筑城之术 (coldTimeInMsc=350, attackRadius=3.0, target=10)
SKILL_REPAIR_BUILDING_TARGET_ID = 10        # SkillTarget.baseID=10 (targetRelation=1 ally)
BUILD_STATE_REPAIR_ELIGIBLE = (2, 3)        # Build::+0xac (0x10291230): 2 <= Build+0x1ac <= 3

# Profession building Lv1 -> Lv2 NpcBase.ID pairs (from NpcBase.tbl32 SubType=3)
PROFESSION_BUILDING_UPGRADE_PAIRS: dict[int, int] = {
    11000: 11001,  # 工人建筑 -> 投弹手建筑
    11002: 11003,  # 火法建筑 -> 冰法建筑
    11004: 11005,  # 牧师建筑 -> 祭祀建筑
    11006: 11007,  # 弓箭手建筑 -> 火枪手建筑
    11008: 11009,  # 战士建筑 -> 骑士建筑
}

# Unbuilt / transparent placeholder -> completed NpcBase.ID pairs (from NpcBase.tbl32)
UNBUILT_TO_BUILT_NPC_PAIRS: dict[int, int] = {
    17001: 17000,  # 透明小弹簧垫 -> 小弹簧垫
    17003: 17002,  # 透明梯子 -> 梯子
    17004: 17005,  # 大弹簧垫(未建) -> 大弹簧垫(完成)
    17009: 17007,  # 透明城堡左大门 -> 城堡左大门
    17010: 17008,  # 透明城堡右大门 -> 城堡右大门
    17013: 17012,  # 透明井盖 -> 井盖
    18002: 18000,  # 伸缩桥(未建) -> 伸缩桥
}

# Tower NpcBase IDs (from NpcBase.tbl32)
TOWER_NPC_IDS: dict[int, str] = {
    12000: "塔哨",
    12001: "碉堡",
    12002: "无阵营塔哨",
}

# SceneBuildBase.tbl32 rows (present in archive; no EngineCore.dll literal reference proven)
SCENE_BUILD_BASE_ARCHIVE_ROWS: dict[int, dict[str, object]] = {
    1: {"name": "战士建筑", "type": 2, "subtype": 1, "base_level": 1, "osm": "cj_mx_use_zhanshi.osm"},
    2: {"name": "塔哨", "type": 2, "subtype": 2, "base_level": 1, "osm": "cj_mx_use_tashao.osm"},
    3: {"name": "小弹簧垫", "type": 2, "subtype": 2, "base_level": 1, "osm": "cj_mx_use_xiaotanhuang1.osm"},
}


class BuildCodecError(ValueError):
    """Raised when a G4 building/resource packet cannot be encoded or decoded."""


def _check_u8(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= 0xFF):
        raise BuildCodecError(f"{name} must be u8, got {value!r}")
    return value


def _check_u16(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= 0xFFFF):
        raise BuildCodecError(f"{name} must be u16, got {value!r}")
    return value


def _check_u32(name: str, value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= 0xFFFFFFFF):
        raise BuildCodecError(f"{name} must be u32, got {value!r}")
    return value


def _check_f32(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise BuildCodecError(f"{name} must be finite float, got {value!r}")
    if abs(value) > 3.4028234663852886e38:
        raise BuildCodecError(f"{name} exceeds float32 range")
    return float(value)


def _check_exact_header(payload: bytes, family: int, command: int, expected_len: int) -> None:
    if len(payload) != expected_len:
        raise BuildCodecError(
            f"packet {family:02x}/{command:02x} expects {expected_len} bytes, got {len(payload)}"
        )
    if payload[0] != family or payload[1] != command:
        raise BuildCodecError(
            f"expected header {family:02x}/{command:02x}, got {payload[0]:02x}/{payload[1]:02x}"
        )


@dataclass(frozen=True)
class TeamWoodSyncCommand:
    """S2C 0e/0c (6B): update team wood total (GamePro_Main @ 0x100b8292)."""

    wood: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_HALL_ROOM, CMD_S2C_TEAM_WOOD, _check_u32("wood", self.wood))

    @classmethod
    def decode(cls, payload: bytes) -> "TeamWoodSyncCommand":
        _check_exact_header(payload, FAMILY_HALL_ROOM, CMD_S2C_TEAM_WOOD, 6)
        (wood,) = struct.unpack_from("<I", payload, 2)
        return cls(wood=wood)


@dataclass(frozen=True)
class TeamStoneSyncCommand:
    """S2C 0e/0d (6B): update team stone/ore total (GamePro_Main @ 0x100b82a5)."""

    stone: int

    def encode(self) -> bytes:
        return struct.pack("<BBI", FAMILY_HALL_ROOM, CMD_S2C_TEAM_STONE, _check_u32("stone", self.stone))

    @classmethod
    def decode(cls, payload: bytes) -> "TeamStoneSyncCommand":
        _check_exact_header(payload, FAMILY_HALL_ROOM, CMD_S2C_TEAM_STONE, 6)
        (stone,) = struct.unpack_from("<I", payload, 2)
        return cls(stone=stone)


@dataclass(frozen=True)
class TeamBattleResourceInitCommand:
    """S2C 0e/0b (19B): initialize team wood/stone + SODM+0xe8 (GamePro_Main @ 0x100b81dc)."""

    flag_or_camp: int
    wood: int
    stone: int
    sodm_arg_b: int = 0
    sodm_arg_f: int = 0

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBIIII",
            FAMILY_HALL_ROOM,
            CMD_S2C_TEAM_RESOURCE_INIT,
            _check_u8("flag_or_camp", self.flag_or_camp),
            _check_u32("wood", self.wood),
            _check_u32("stone", self.stone),
            _check_u32("sodm_arg_b", self.sodm_arg_b),
            _check_u32("sodm_arg_f", self.sodm_arg_f),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "TeamBattleResourceInitCommand":
        _check_exact_header(payload, FAMILY_HALL_ROOM, CMD_S2C_TEAM_RESOURCE_INIT, 19)
        flag_or_camp, wood, stone, arg_b, arg_f = struct.unpack_from("<BIIII", payload, 2)
        return cls(flag_or_camp=flag_or_camp, wood=wood, stone=stone, sodm_arg_b=arg_b, sodm_arg_f=arg_f)


@dataclass(frozen=True)
class BuildingResourceRequirementCommand:
    """S2C 04/33 or 04/34 (10B): set building required wood/stone (SODM @ 0x101e5cc0)."""

    npc_id: int
    required_wood: int
    required_stone: int
    command: int = CMD_S2C_BUILDING_REQ_RESOURCE

    def encode(self) -> bytes:
        if self.command not in (CMD_S2C_BUILDING_REQ_RESOURCE, CMD_S2C_BUILDING_REQ_RESOURCE_ALT):
            raise BuildCodecError(f"command must be 0x33 or 0x34, got 0x{self.command:02x}")
        return struct.pack(
            "<BBIHH",
            FAMILY_SCENE,
            self.command,
            _check_u32("npc_id", self.npc_id),
            _check_u16("required_wood", self.required_wood),
            _check_u16("required_stone", self.required_stone),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BuildingResourceRequirementCommand":
        if len(payload) != 10:
            raise BuildCodecError(f"04/33|34 expects 10 bytes, got {len(payload)}")
        if payload[0] != FAMILY_SCENE or payload[1] not in (
            CMD_S2C_BUILDING_REQ_RESOURCE,
            CMD_S2C_BUILDING_REQ_RESOURCE_ALT,
        ):
            raise BuildCodecError(f"unexpected header {payload[0]:02x}/{payload[1]:02x}")
        npc_id, req_wood, req_stone = struct.unpack_from("<IHH", payload, 2)
        return cls(npc_id=npc_id, required_wood=req_wood, required_stone=req_stone, command=payload[1])


@dataclass(frozen=True)
class BuildingProgressCommand:
    """S2C 04/2f (10B): update building construction/upgrade progress (SODM+0x4c @ 0x101e5e60)."""

    npc_id: int
    current_progress: int
    max_progress: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIHH",
            FAMILY_SCENE,
            CMD_S2C_BUILDING_PROGRESS,
            _check_u32("npc_id", self.npc_id),
            _check_u16("current_progress", self.current_progress),
            _check_u16("max_progress", self.max_progress),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BuildingProgressCommand":
        _check_exact_header(payload, FAMILY_SCENE, CMD_S2C_BUILDING_PROGRESS, 10)
        npc_id, cur, max_p = struct.unpack_from("<IHH", payload, 2)
        return cls(npc_id=npc_id, current_progress=cur, max_progress=max_p)


@dataclass(frozen=True)
class BuildingHpRepairModeCommand:
    """S2C 04/40 (6B): enable HP-repair/build mode on building (SODM+0x44 @ 0x101e5db0)."""

    npc_id: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBI",
            FAMILY_SCENE,
            CMD_S2C_BUILDING_HP_REPAIR_MODE,
            _check_u32("npc_id", self.npc_id),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "BuildingHpRepairModeCommand":
        _check_exact_header(payload, FAMILY_SCENE, CMD_S2C_BUILDING_HP_REPAIR_MODE, 6)
        (npc_id,) = struct.unpack_from("<I", payload, 2)
        return cls(npc_id=npc_id)


@dataclass(frozen=True)
class NpcCampSyncCommand:
    """S2C 09/04 (7B): update NPC/tower/building camp & material (SODM+0x58 @ 0x101e6030)."""

    npc_id: int
    camp: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIB",
            FAMILY_SCENE_OBJECT_ATTR,
            CMD_S2C_NPC_CAMP,
            _check_u32("npc_id", self.npc_id),
            _check_u8("camp", self.camp),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "NpcCampSyncCommand":
        _check_exact_header(payload, FAMILY_SCENE_OBJECT_ATTR, CMD_S2C_NPC_CAMP, 7)
        npc_id, camp = struct.unpack_from("<IB", payload, 2)
        return cls(npc_id=npc_id, camp=camp)


@dataclass(frozen=True)
class NpcU16AttrSyncCommand:
    """S2C 09/01 (8B): update NPC u16 attribute at npc_data+0x7c (SODM+0x74 @ 0x101e6c10)."""

    npc_id: int
    value: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIH",
            FAMILY_SCENE_OBJECT_ATTR,
            CMD_S2C_NPC_U16_ATTR,
            _check_u32("npc_id", self.npc_id),
            _check_u16("value", self.value),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "NpcU16AttrSyncCommand":
        _check_exact_header(payload, FAMILY_SCENE_OBJECT_ATTR, CMD_S2C_NPC_U16_ATTR, 8)
        npc_id, value = struct.unpack_from("<IH", payload, 2)
        return cls(npc_id=npc_id, value=value)


@dataclass(frozen=True)
class NpcFloatAttrSyncCommand:
    """S2C 09/02 (10B): update NPC float attribute at npc_data+0x6c (SODM+0x6c @ 0x101e6cd0)."""

    npc_id: int
    value: float

    def encode(self) -> bytes:
        return struct.pack(
            "<BBIf",
            FAMILY_SCENE_OBJECT_ATTR,
            CMD_S2C_NPC_FLOAT_ATTR,
            _check_u32("npc_id", self.npc_id),
            _check_f32("value", self.value),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "NpcFloatAttrSyncCommand":
        _check_exact_header(payload, FAMILY_SCENE_OBJECT_ATTR, CMD_S2C_NPC_FLOAT_ATTR, 10)
        npc_id, value = struct.unpack_from("<If", payload, 2)
        if not math.isfinite(value):
            raise BuildCodecError(f"non-finite float in 09/02: {value!r}")
        return cls(npc_id=npc_id, value=value)


@dataclass(frozen=True)
class ResourceHitAllyBuildingRequest:
    """C2S 04/13 (20B): carried resource (sub-kind 1) hits ally building (@ 0x100a119c)."""

    resource_kind: int
    resource_obj_id: int
    pos_x: float
    pos_z: float
    building_kind: int
    building_npc_id: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBIffBI",
            FAMILY_SCENE,
            CMD_C2S_RES_HIT_ALLY_BUILDING,
            _check_u8("resource_kind", self.resource_kind),
            _check_u32("resource_obj_id", self.resource_obj_id),
            _check_f32("pos_x", self.pos_x),
            _check_f32("pos_z", self.pos_z),
            _check_u8("building_kind", self.building_kind),
            _check_u32("building_npc_id", self.building_npc_id),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ResourceHitAllyBuildingRequest":
        _check_exact_header(payload, FAMILY_SCENE, CMD_C2S_RES_HIT_ALLY_BUILDING, 20)
        rk, rid, px, pz, bk, bid = struct.unpack_from("<BIffBI", payload, 2)
        if not (math.isfinite(px) and math.isfinite(pz)):
            raise BuildCodecError("non-finite coordinates in C2S 04/13")
        return cls(
            resource_kind=rk,
            resource_obj_id=rid,
            pos_x=px,
            pos_z=pz,
            building_kind=bk,
            building_npc_id=bid,
        )


@dataclass(frozen=True)
class ResourceHitAllyBuildingAltRequest:
    """C2S 04/3e (19B): carried resource (sub-kind 2) hits ally building (@ 0x100a1160)."""

    resource_kind: int
    resource_obj_id: int
    pos_x: float
    pos_z: float
    building_npc_id: int

    def encode(self) -> bytes:
        return struct.pack(
            "<BBBIffI",
            FAMILY_SCENE,
            CMD_C2S_RES_HIT_ALLY_BUILDING_ALT,
            _check_u8("resource_kind", self.resource_kind),
            _check_u32("resource_obj_id", self.resource_obj_id),
            _check_f32("pos_x", self.pos_x),
            _check_f32("pos_z", self.pos_z),
            _check_u32("building_npc_id", self.building_npc_id),
        )

    @classmethod
    def decode(cls, payload: bytes) -> "ResourceHitAllyBuildingAltRequest":
        _check_exact_header(payload, FAMILY_SCENE, CMD_C2S_RES_HIT_ALLY_BUILDING_ALT, 19)
        rk, rid, px, pz, bid = struct.unpack_from("<BIffI", payload, 2)
        if not (math.isfinite(px) and math.isfinite(pz)):
            raise BuildCodecError("non-finite coordinates in C2S 04/3e")
        return cls(
            resource_kind=rk,
            resource_obj_id=rid,
            pos_x=px,
            pos_z=pz,
            building_npc_id=bid,
        )


def compute_native_build_state(
    *,
    is_lv1_worker: bool,
    team_wood: int,
    team_stone: int,
    required_wood: int,
    required_stone: int,
    max_progress: int,
    hp_repair_mode: bool,
    current_hp: int = 0,
    max_hp: int = 0,
    actor_valid: bool = True,
    same_camp: bool = True,
) -> int:
    """Mirror of ``Build::UpdateBuildState`` (``0x10291290..0x10291506``).

    Returns the integer written to ``Build+0x1ac`` (via ``Build::+0x150``):
      - ``0``: non-worker HP-repair active
      - ``1``: Lv1 worker, insufficient wood or stone
      - ``2``: Lv1 worker, resources met, ready to build/upgrade with skill 15
      - ``3``: actively building/upgrading (``max_progress > 0`` or Lv1 worker HP-repair ``hp < max_hp``)
      - ``4``: non-worker resources met
      - ``5``: non-worker insufficient resources
    """
    if max_progress > 0:
        return 3
    if not actor_valid or not same_camp:
        return 0
    if not (required_wood or required_stone or hp_repair_mode):
        return 0
    if is_lv1_worker:
        if team_wood < required_wood or team_stone < required_stone:
            return 1
        if hp_repair_mode:
            return 3 if current_hp < max_hp else 0
        return 2
    if team_wood < required_wood or team_stone < required_stone:
        return 5
    return 0 if hp_repair_mode else 4


def is_skill15_selectable_in_client(build_state: int) -> bool:
    """Exact mirror of ``Build::+0xac`` (``0x10291230``): ``2 <= Build+0x1ac <= 3``."""
    return build_state in BUILD_STATE_REPAIR_ELIGIBLE
