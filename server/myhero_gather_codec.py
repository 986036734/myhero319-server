"""Wire codec for the vanilla gather loop (worker chops a scene resource node).

Pure-stdlib module: no file, network, database, or gateway I/O. Every packet
layout, object kind, table row and constant here is either re-verified against
the shipped legacy ``EngineCore.dll``
(SHA256 ``38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00``,
image base ``0x10000000``) by ``tools/recover_myhero_gather_protocol.py`` or
read out of the v3 ``Resource.data`` + ``Data.index.txt`` pair, and anything
that is *not* provable is kept as an explicitly named local policy constant.

Proven chain (addresses are VA anchors in that DLL)
---------------------------------------------------
1. **Input consumer.** ``E``/``X`` (``0x101db219``/``0x101db24f``) leads to
   ``SceneObject::0x1028e660``, the carry-eligibility test. It switches on the
   object kind (``0x1028e6ea``; ``2`` -> NPC branch, ``3`` -> ground item) and
   the NPC branch switches on ``NpcBase.SubType - 1`` (``0x1028e7a0``,
   ``0x1028e7a9``). Reading that table proves subtype ``5`` (树木), ``6``
   (矿堆), ``19`` (石块) and ``21`` (树桩) are *rejected*; only subtypes
   ``1``, ``4``, ``15``, ``16``, ``17``, ``22``, ``24``, ``25`` are carried.
   The E-key carry path therefore cannot be the gather input, and
   ``C2S 04/10`` is not used for harvests.
2. **Skill consumer.** ``工人`` (profession ``2``) owns the only two
   ``SkillBase`` rows whose ``target`` column is ``1``: ``13`` 斧劈 and ``14``
   猛砍 (``attackRadius`` ``3.0``, ``coldTimeInMsc`` ``540``). ``target`` is the
   u32 at row offset ``0x23`` -- proven by ``0x100de576`` ``mov ecx,[esi+0x23]``
   feeding the ``tableSkillTarget`` literal at ``0x10864114`` (``0x100de583``).
   ``SkillTarget.tbl32`` row ``baseID = 1`` expands ``targetPos``/``targetType``/
   ``targetRelation`` into ``1 << atoi(token)`` bitmasks (``0x100de6fe``), and
   its ``targetType`` set includes ``5``, which the ordinary attack row
   ``baseID = 2`` does not -- i.e. worker chop targets one extra object class
   that plain attacks cannot reach.
3. **Request wire.** Pressing the skill builds ``C2S 08/01`` at ``0x100da700``
   (``14 + 5*N`` bytes): family/command header ``0x100da875``, caster 2D
   ``origin_x``/``origin_z``, ``target_count``, then per target ``u32 id`` and
   ``u8 kind`` copied from the target record at ``+4``/``+8``
   (``0x100dabac``). ``kind`` is the same scene-object key kind used by
   ``04/10``, ``04/18``, ``04/19`` and ``09/00``: ``1`` character, ``2`` NPC,
   ``3`` non-character.
4. **Node state wire.** ``09/00`` (10 B, ``0x101e6b40``) keys the record map
   with kind ``2`` (``0x101e6b49``), reads ``u32 id`` at ``+2`` and ``u32``
   value at ``+6`` (``0x101e6b7a``), forwards it to ``SceneObject+0x68``
   (``0x101e6be2``) and, when the raw value is zero, takes the object's
   ``+0x210`` death path (``0x101e6bea``/``0x101e6bf8``). ``07/02`` is the
   *character* HP channel and is deliberately not used here.
5. **Node create/remove wire.** ``04/05`` (34 B, kind ``2``) and ``04/06``
   (7 B, kind ``2``) are the proven scene-NPC create/remove pair; both are
   reused from ``server/myhero_scene_npc_codec.py`` instead of being re-encoded.
6. **Produce wire.** ``06/01`` add-one-item from
   ``server/myhero_inventory_codec.py`` is the proven bag-grant frame.

Why ``07/08`` is not the node channel
-------------------------------------
In ``GamePro_Main::fam07`` (``0x100b5bf0``) ``0x08`` falls through to the
common tail ``0x100b6052``, which forwards every frame to the base dispatcher
``0x100811b0``. There ``07/08`` resolves to ``0x100812f0`` ->
``SceneObjectManager+0x70`` (``0x101e63f0``), which keys the map with kind
``1`` and stores ``f32 [frame+6]`` at ``record+0x60``. So ``07/08`` has a
handler (an earlier "no handler" note is wrong) but it addresses *characters*,
not NPCs, and it is not an HP field.

Deliberately out of scope
-------------------------
Carrying/attaching leftover weapons (``04/31``), building placement
(``SkillBase 15`` 筑城之术, ``SceneBuildBase``), node respawn timers and every
quantity (node HP, damage per hit, produce count) are **not** in the original
tables this module can prove; they live in
``server/myhero_gather_service.GatherPolicy`` as ``local_policy`` values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Final, Mapping, Tuple

try:
    from server.myhero_combat_codec import (
        ACTOR_KIND_NPC,
        CombatCodecError,
        SkillReleaseRequest,
        SkillReleaseTarget,
    )
    from server.myhero_inventory_codec import ItemAttribute, PackageID, WireItem, encode_add_item
    from server.myhero_scene_npc_codec import (
        ADD_SCENE_NPC_LENGTH,
        NPC_BASE_CATALOG,
        REMOVE_SCENE_NPC_LENGTH,
        SceneNpcCodecError,
        decode_add_scene_npc,
        decode_remove_scene_npc,
        encode_add_scene_npc,
        encode_remove_scene_npc,
        NpcHpUpdate,
    )
except ModuleNotFoundError:
    from myhero_combat_codec import (
        ACTOR_KIND_NPC,
        CombatCodecError,
        SkillReleaseRequest,
        SkillReleaseTarget,
    )
    from myhero_inventory_codec import ItemAttribute, PackageID, WireItem, encode_add_item
    from myhero_scene_npc_codec import (
        ADD_SCENE_NPC_LENGTH,
        NPC_BASE_CATALOG,
        REMOVE_SCENE_NPC_LENGTH,
        SceneNpcCodecError,
        decode_add_scene_npc,
        decode_remove_scene_npc,
        encode_add_scene_npc,
        encode_remove_scene_npc,
        NpcHpUpdate,
    )

__all__ = [
    "AXE_ITEM_BASE_ID",
    "GATHER_ATTACK_RADIUS",
    "GATHER_COOLDOWN_MS",
    "GATHER_NODE_BASES",
    "GATHER_SKILL_IDS",
    "GATHER_SKILL_MAX_TARGETS",
    "GATHER_TARGET_COLUMN_OFFSET",
    "GATHER_TARGET_TYPE_SCENE_OBJECT",
    "GatherRequest",
    "GatherTarget",
    "GatherNodeSpec",
    "GatherWireError",
    "INTEGRATION_PARAMETERS",
    "ITEM_MUSHROOM_WOOD",
    "ITEM_ORE",
    "ITEM_PALM_WOOD",
    "ITEM_WOOD",
    "NPC_HP_COMMAND",
    "NPC_HP_FAMILY",
    "NPC_HP_LENGTH",
    "OBJECT_KIND_NPC",
    "PROFESSION_WORKER",
    "SUBTYPE_ORE",
    "SUBTYPE_STUMP",
    "SUBTYPE_TREE",
    "WORKER_BUILD_SKILL_ID",
    "decode_gather_request",
    "encode_gather_node_remove",
    "encode_gather_node_spawn",
    "encode_gather_node_hp",
    "encode_gather_produce_grant",
    "encode_gather_stump_spawn",
    "gather_node_bases",
    "is_gather_node_base",
    "node_spec",
    "produce_item_for",
    "stump_base_for",
]

# ---------------------------------------------------------------------------
# Proven protocol constants
# ---------------------------------------------------------------------------

#: Family 0x09 command 0x00: NPC HP / node HP. ``0x101e6b40``, 10 bytes.
NPC_HP_FAMILY: Final[int] = 0x09
NPC_HP_COMMAND: Final[int] = 0x00
NPC_HP_LENGTH: Final[int] = 10

#: Scene-object key kind for NPCs (``push 2`` at ``0x101e6b49``/``0x101e2b9b``).
OBJECT_KIND_NPC: Final[int] = ACTOR_KIND_NPC

#: ``SkillBase.target`` value that only the worker chop skills use.
GATHER_TARGET_TYPE_SCENE_OBJECT: Final[int] = 1

#: Byte offset of the ``target`` column in a packed ``SkillBase`` row
#: (``ID`` u32, ``baseLevel`` u8, ``maxLevel`` u8, ``name`` u32,
#: ``SkillName`` u32, ``useType`` u8, ``coldType`` u8, ``coldTimeInMsc`` u32,
#: ``FreezeTimeInMsc`` u32, ``maxChargeTimeInMsc`` u16, ``hurtType`` u8,
#: ``throwDistance`` u16, ``attackRadius`` f32, ``attackRange`` u16 -> 0x23).
GATHER_TARGET_COLUMN_OFFSET: Final[int] = 0x23

PROFESSION_WORKER: Final[int] = 2
AXE_ITEM_BASE_ID: Final[int] = 10

#: ``SkillBase`` rows 13 (斧劈) and 14 (猛砍): the only ``target == 1`` rows.
GATHER_SKILL_IDS: Final[Tuple[int, int]] = (13, 14)
#: ``SkillBase`` row 15 (筑城之术, ``target == 10``): building placement, out of scope.
WORKER_BUILD_SKILL_ID: Final[int] = 15
#: ``SkillBase.maxTargetNum`` of both gather skills.
GATHER_SKILL_MAX_TARGETS: Final[int] = 1
#: ``SkillBase.attackRadius`` of both gather skills (metres, table value).
GATHER_ATTACK_RADIUS: Final[float] = 3.0
#: ``SkillBase.coldTimeInMsc`` / ``GlobalCDTime`` of both gather skills.
GATHER_COOLDOWN_MS: Final[int] = 540

SUBTYPE_TREE: Final[int] = 5
SUBTYPE_ORE: Final[int] = 6
SUBTYPE_STUMP: Final[int] = 21

#: ``ItemBase`` rows whose name/``subTypeDesc``/``objfile`` mirror the node objfile.
ITEM_WOOD: Final[int] = 7           # 木材, subType 1, objfile mucai.jbo
ITEM_ORE: Final[int] = 8            # 矿石, subType 2, objfile kuangshi.jbo
ITEM_MUSHROOM_WOOD: Final[int] = 2  # 蘑菇木材, objfile mucai_mogu.jbo
ITEM_PALM_WOOD: Final[int] = 501    # 椰子木材, objfile mucai_yezi.jbo

MAX_U8: Final[int] = 0xFF
MAX_U16: Final[int] = 0xFFFF
MAX_U32: Final[int] = 0xFFFFFFFF


class GatherWireError(ValueError):
    """Raised when a gather frame, node base id, or table row is invalid."""


# ---------------------------------------------------------------------------
# Verified NpcBase resource nodes (v3 record 4371, 93 rows)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GatherNodeSpec:
    """One harvestable ``NpcBase`` row plus its post-harvest stump, if any.

    ``produce_item_id`` is *naming-correlated*, not table-linked: the node's
    ``objfile`` (``shumuA``/``yezishuA``/``mogushuA``/``kuangdui*``) and the
    item's ``objfile`` (``mucai``/``mucai_yezi``/``mucai_mogu``/``kuangshi``)
    match, and the item ``subTypeDesc`` is 木材/矿石. No column joins the two
    tables, so the mapping stays labelled instead of claimed.
    """

    base_id: int
    name: str
    subtype: int
    can_be_attack: bool
    objfile: str
    produce_item_id: int
    stump_base_id: int | None
    produce_evidence: str = "naming_correlated"

    def to_dict(self) -> dict:
        return {
            "base_id": self.base_id,
            "name": self.name,
            "subtype": self.subtype,
            "can_be_attack": self.can_be_attack,
            "objfile": self.objfile,
            "produce_item_id": self.produce_item_id,
            "stump_base_id": self.stump_base_id,
            "produce_evidence": self.produce_evidence,
        }


GATHER_NODE_SPECS: Final[Mapping[int, GatherNodeSpec]] = {
    20000: GatherNodeSpec(20000, "树木", SUBTYPE_TREE, True, "shumuA.jbo", ITEM_WOOD, 20001),
    20002: GatherNodeSpec(20002, "矿堆1", SUBTYPE_ORE, True, "kuangduiA.jbo", ITEM_ORE, None),
    20003: GatherNodeSpec(20003, "矿堆2", SUBTYPE_ORE, True, "kuangduiB.jbo", ITEM_ORE, None),
    20004: GatherNodeSpec(20004, "矿堆3", SUBTYPE_ORE, True, "kuangduiC.jbo", ITEM_ORE, None),
    20005: GatherNodeSpec(20005, "矿堆4", SUBTYPE_ORE, False, "kuangduiD.jbo", ITEM_ORE, None),
    20006: GatherNodeSpec(20006, "椰子树", SUBTYPE_TREE, True, "yezishuA.jbo", ITEM_PALM_WOOD, 20007),
    20008: GatherNodeSpec(20008, "蘑菇树", SUBTYPE_TREE, True, "mogushuA.jbo", ITEM_MUSHROOM_WOOD, 20009),
}

#: ``NpcBase`` base ids that exist only as the *harvested* state of a node.
STUMP_BASE_IDS: Final[frozenset[int]] = frozenset({20001, 20007, 20009})


def gather_node_bases() -> Tuple[int, ...]:
    """Return the verified gather node base ids, ascending."""
    return tuple(sorted(GATHER_NODE_SPECS))


def is_gather_node_base(base_id: object) -> bool:
    """True when ``base_id`` is a verified harvestable ``NpcBase`` row."""
    return isinstance(base_id, int) and not isinstance(base_id, bool) and base_id in GATHER_NODE_SPECS


def node_spec(base_id: object) -> GatherNodeSpec:
    """Return the verified spec for ``base_id`` or raise :class:`GatherWireError`."""
    if not isinstance(base_id, int) or isinstance(base_id, bool):
        raise GatherWireError(f"base_id must be an int, got {type(base_id).__name__}")
    spec = GATHER_NODE_SPECS.get(base_id)
    if spec is None:
        if base_id in STUMP_BASE_IDS:
            raise GatherWireError(
                f"NpcBase {base_id} is the harvested stump state, not a harvestable node"
            )
        raise GatherWireError(
            f"NpcBase {base_id} is not a verified gather node "
            f"(expected one of {gather_node_bases()})"
        )
    return spec


def produce_item_for(base_id: object) -> int:
    """Item base id a node yields on depletion (naming-correlated mapping)."""
    return node_spec(base_id).produce_item_id


def stump_base_for(base_id: object) -> int | None:
    """Stump ``NpcBase`` id spawned after depletion, or ``None`` for ore heaps."""
    return node_spec(base_id).stump_base_id


# ---------------------------------------------------------------------------
# C2S 08/01: the gather request
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GatherTarget:
    """One ``C2S 08/01`` target entry: u32 scene-object id then u8 kind."""

    node_id: int
    kind: int = OBJECT_KIND_NPC

    LENGTH: ClassVar[int] = SkillReleaseTarget.LENGTH

    def __post_init__(self) -> None:
        _check_int("node_id", self.node_id, 1, MAX_U32)
        _check_int("kind", self.kind, 0, MAX_U8)

    def to_wire(self) -> SkillReleaseTarget:
        return SkillReleaseTarget(target_id=self.node_id, actor_kind=self.kind)


@dataclass(frozen=True)
class GatherRequest:
    """Decoded ``C2S 08/01`` frame interpreted as a possible harvest.

    The wire layout is the combat codec's proven skill-release frame; this
    class only narrows the meaning: ``origin_x``/``origin_z`` is the caster's
    2D position (the frame carries no Y), and every target carries the scene
    object id plus its kind.
    """

    skill_id: int
    skill_level: int
    origin_x: float
    origin_z: float
    targets: Tuple[GatherTarget, ...] = field(default_factory=tuple)
    raw: bytes = field(default=b"", repr=False, compare=False)

    @property
    def node_targets(self) -> Tuple[GatherTarget, ...]:
        """Targets whose kind is the NPC key kind (``2``)."""
        return tuple(t for t in self.targets if t.kind == OBJECT_KIND_NPC)

    @property
    def is_gather_skill(self) -> bool:
        return self.skill_id in GATHER_SKILL_IDS

    def to_wire(self) -> SkillReleaseRequest:
        return SkillReleaseRequest(
            skill_id=self.skill_id,
            skill_level=self.skill_level,
            origin_x=self.origin_x,
            origin_z=self.origin_z,
            targets=tuple(t.to_wire() for t in self.targets),
        )

    def encode(self) -> bytes:
        return self.to_wire().encode()


def decode_gather_request(frame: object, *, allow_longer: bool = False) -> GatherRequest:
    """Decode a ``C2S 08/01`` frame; rejects non-skill-release headers."""
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        raise GatherWireError(f"frame must be bytes-like, got {type(frame).__name__}")
    raw = bytes(frame)
    try:
        release = SkillReleaseRequest.decode(raw)
    except CombatCodecError as exc:
        raise GatherWireError(str(exc)) from exc
    if allow_longer and len(raw) > release.length:
        raw = raw[: release.length]
    targets = tuple(
        GatherTarget(node_id=t.target_id, kind=t.actor_kind) for t in release.targets
    )
    return GatherRequest(
        skill_id=release.skill_id,
        skill_level=release.skill_level,
        origin_x=release.origin_x,
        origin_z=release.origin_z,
        targets=targets,
        raw=raw,
    )


# ---------------------------------------------------------------------------
# S2C node frames (thin, validated wrappers over the proven codecs)
# ---------------------------------------------------------------------------

def encode_gather_node_spawn(
    node_id: int,
    base_id: int,
    x: float,
    z: float,
    *,
    camp_type: int = 0,
    unknown_byte_02: int = 0,
    unknown_f32_12: float = 0.0,
    unknown_u32_16: int = 0,
    unknown_u32_1a: int = 0,
    unknown_u32_1e: int = 0,
) -> bytes:
    """``04/05`` spawn of one harvestable node (34 B, kind ``2``)."""
    _check_int("node_id", node_id, 1, MAX_U32)
    spec = node_spec(base_id)
    frame = _add_scene_npc(
        node_id,
        spec.base_id,
        camp_type,
        x,
        z,
        unknown_byte_02=unknown_byte_02,
        unknown_f32_12=unknown_f32_12,
        unknown_u32_16=unknown_u32_16,
        unknown_u32_1a=unknown_u32_1a,
        unknown_u32_1e=unknown_u32_1e,
    )
    if len(frame) != ADD_SCENE_NPC_LENGTH:
        raise GatherWireError(f"04/05 must be {ADD_SCENE_NPC_LENGTH}B, got {len(frame)}B")
    return frame


def encode_gather_stump_spawn(
    node_id: int,
    base_id: int,
    x: float,
    z: float,
    *,
    camp_type: int = 0,
) -> bytes:
    """``04/05`` spawn of the stump that replaces a felled tree.

    ``base_id`` is the *source* node (20000/20006/20008); the stump row itself
    (20001/20007/20009) is scenery and is never gatherable.
    """
    stump = stump_base_for(base_id)
    if stump is None:
        raise GatherWireError(f"NpcBase {base_id} has no stump row; only trees swap")
    if stump not in NPC_BASE_CATALOG:
        raise GatherWireError(f"stump NpcBase {stump} is missing from the codec catalog")
    _check_int("node_id", node_id, 1, MAX_U32)
    frame = _add_scene_npc(node_id, stump, camp_type, x, z)
    if len(frame) != ADD_SCENE_NPC_LENGTH:
        raise GatherWireError(f"04/05 must be {ADD_SCENE_NPC_LENGTH}B, got {len(frame)}B")
    return frame


def encode_gather_node_hp(node_id: int, hp: int) -> bytes:
    """``09/00`` node HP (10 B). ``hp == 0`` drives the client death path."""
    _check_int("node_id", node_id, 1, MAX_U32)
    _check_int("hp", hp, 0, MAX_U32)
    try:
        frame = NpcHpUpdate(node_id, hp).encode()
    except SceneNpcCodecError as exc:
        raise GatherWireError(str(exc)) from exc
    if len(frame) != NPC_HP_LENGTH or frame[0] != NPC_HP_FAMILY or frame[1] != NPC_HP_COMMAND:
        raise GatherWireError(f"09/00 must be {NPC_HP_LENGTH}B family 09 command 00")
    return frame


def encode_gather_node_remove(node_id: int, *, flag_06: int = 0) -> bytes:
    """``04/06`` remove of one node (7 B, kind ``2``)."""
    _check_int("node_id", node_id, 1, MAX_U32)
    _check_int("flag_06", flag_06, 0, MAX_U8)
    try:
        frame = encode_remove_scene_npc(node_id, flag_06)
    except SceneNpcCodecError as exc:
        raise GatherWireError(str(exc)) from exc
    if len(frame) != REMOVE_SCENE_NPC_LENGTH:
        raise GatherWireError(f"04/06 must be {REMOVE_SCENE_NPC_LENGTH}B, got {len(frame)}B")
    return frame


def encode_gather_produce_grant(
    item_base_id: int,
    *,
    instance_id: int,
    slot: int = 0,
    bag_type: int = PackageID.MAIN,
    count: int = 1,
) -> bytes:
    """``06/01`` add-one-item: the single produce of one depleted node."""
    _check_int("item_base_id", item_base_id, 1, MAX_U32)
    _check_int("instance_id", instance_id, 1, MAX_U32)
    _check_int("slot", slot, 0, MAX_U8)
    _check_int("bag_type", bag_type, 0, MAX_U8)
    _check_int("count", count, 1, MAX_U8)
    item = WireItem(
        instance_id=instance_id,
        item_base_id=item_base_id,
        bag_type=bag_type,
        slot=slot,
        attribute=ItemAttribute(num=count),
    )
    try:
        return encode_add_item(item)
    except (TypeError, ValueError) as exc:
        raise GatherWireError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Integration contract (what root must feed in, and where it comes from)
# ---------------------------------------------------------------------------

INTEGRATION_PARAMETERS: Final[Mapping[str, Mapping[str, str]]] = {
    "main_loadout": {
        "profession_id": "battle_service self.main_loadout.profession_id; gather requires 2 (工人)",
        "weapon_item_id": "self.main_loadout.weapon_item_id; gather requires 10 (斧头)",
        "skill_ids": "self.main_loadout.skill_ids; gather requires 13/14 to be present",
    },
    "actor_position": {
        "x": "MainPlayer stCharacterData x; the request's origin_x is used when the actor is unknown",
        "z": "MainPlayer stCharacterData z; the request's origin_z is used when the actor is unknown",
    },
    "npc_state": {
        "node_id": "S2C 04/05 spawn instance id (kind 2 key)",
        "base_id": "NpcBase row id; only 20000/20002..20006/20008 are harvestable",
        "x/z": "spawn floats from the same 04/05 frame (no Y on the wire)",
        "hp/max_hp": "server-side state; 09/00 is the only proven mutation channel",
        "state": "alive | depleted(stump) | despawned",
    },
    "policy": {
        "node_max_hp": "local_policy: no table column carries scene-object HP",
        "damage_per_hit": "local_policy: SkillBase.AttackPoint is a send delay, not damage",
        "produce_count": "local_policy: no table column links a node to an amount",
        "distance_limit": "table-derived reach (SkillBase.attackRadius 3.0) used as a policy limit",
        "cooldown": "table-derived (SkillBase.coldTimeInMsc 540) enforced server-side",
        "respawn": "local_policy: no table column carries a scene-object respawn timer",
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _add_scene_npc(
    node_id: int,
    base_id: int,
    camp_type: int,
    x: float,
    z: float,
    **kwargs: object,
) -> bytes:
    try:
        return encode_add_scene_npc(node_id, base_id, camp_type, x, z, **kwargs)
    except SceneNpcCodecError as exc:
        raise GatherWireError(str(exc)) from exc


def _check_int(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GatherWireError(f"{name} must be an int (bool disallowed), got {type(value).__name__}")
    if not low <= value <= high:
        raise GatherWireError(f"{name} out of range [{low}, {high}]: {value}")
    return value


def _self_check() -> dict:
    """Round-trip every modelled frame once; used by ``__main__`` and tests."""
    checks: list[str] = []
    failures: list[str] = []

    def ok(label: str, condition: bool) -> None:
        (checks if condition else failures).append(label)

    ok("NpcBase rows agree with the codec catalog", all(
        spec.base_id in NPC_BASE_CATALOG
        and NPC_BASE_CATALOG[spec.base_id].subtype == spec.subtype
        and NPC_BASE_CATALOG[spec.base_id].objfile == spec.objfile
        for spec in GATHER_NODE_SPECS.values()
    ))
    ok("NPC key kind is 2", OBJECT_KIND_NPC == 2)

    spawn = encode_gather_node_spawn(0x70000001, 20000, -12.5, 33.25)
    parsed = decode_add_scene_npc(spawn)
    ok("04/05 round-trip", parsed.npc_id == 0x70000001 and parsed.base_id == 20000
       and parsed.x == -12.5 and parsed.z == 33.25)

    hp = encode_gather_node_hp(0x70000001, 0)
    ok("09/00 zero encodes death", hp.hex() == "09000100007000000000" and len(hp) == 10)

    remove = encode_gather_node_remove(0x70000001)
    ok("04/06 round-trip", decode_remove_scene_npc(remove).npc_id == 0x70000001)

    stump = encode_gather_stump_spawn(0x70000002, 20000, 1.0, 2.0)
    ok("stump spawn uses NpcBase 20001", decode_add_scene_npc(stump).base_id == 20001)

    grant = encode_gather_produce_grant(ITEM_WOOD, instance_id=0x0BADF00D)
    ok("06/01 is add-one-item", grant[:2] == b"\x06\x01" and len(grant) == 14)

    request = GatherRequest(
        skill_id=13, skill_level=1, origin_x=1.5, origin_z=-2.5,
        targets=(GatherTarget(0x70000001, OBJECT_KIND_NPC),),
    )
    ok("C2S 08/01 round-trip", decode_gather_request(request.encode()) == request)
    ok("C2S 08/01 length is 14 + 5*N", len(request.encode()) == 19)

    return {
        "checks": len(checks) + len(failures),
        "passed": len(checks),
        "failed": failures,
        "items": checks,
    }


if __name__ == "__main__":  # pragma: no cover - manual probe
    import json

    print(json.dumps(_self_check(), ensure_ascii=False, indent=2))
