"""Pure in-memory gather service: one worker harvests one resource node.

No sockets, files, clock, database, or gateway objects are touched here. The
caller owns the connection; this module only validates an already-decoded
``C2S 08/01`` skill release, mutates its own node table, and returns the exact
S2C frames to send. ``server/myhero_gateway.py`` / ``battle_service`` are
deliberately not imported or modified; see :data:`INTEGRATION_PARAMETERS` for
the three inputs root has to hand over.

Single closed loop
------------------
``C2S 08/01`` (worker presses 13 斧劈 / 14 猛砍 on a node)
  -> validate kind ``2``, node existence, gatherability, alive state, reach,
     profession, learned skill, cooldown
  -> ``09/00`` node HP (the only proven scene-object HP channel)
  -> when HP reaches zero: ``09/00`` 0 (client death path), ``04/06`` remove the
     node, ``04/05`` spawn its stump (trees only), ``06/01`` add the produce item
  -> no further produce from the same node until ``tick()`` respawns it.

Proven vs local
---------------
``GatherPolicy`` marks every quantity: node HP, damage per hit, produce count,
respawn timer and the distance/cooldown enforcement are **local policy**; the
reach (``3.0``) and cooldown (``540 ms``) are copied from the ``SkillBase`` rows
of the same skills and still enforced here, so they are table-derived rather
than proven server behaviour. Nothing in the original tables carries node HP,
damage or a respawn timer.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import math
from typing import Final, Sequence, Tuple

try:
    from server.myhero_gather_codec import (
        AXE_ITEM_BASE_ID,
        GATHER_ATTACK_RADIUS,
        GATHER_COOLDOWN_MS,
        GATHER_SKILL_IDS,
        GATHER_SKILL_MAX_TARGETS,
        INTEGRATION_PARAMETERS,
        OBJECT_KIND_NPC,
        PROFESSION_WORKER,
        GatherNodeSpec,
        GatherRequest,
        GatherWireError,
        decode_gather_request,
        encode_gather_node_hp,
        encode_gather_node_remove,
        encode_gather_node_spawn,
        encode_gather_produce_grant,
        encode_gather_stump_spawn,
        is_gather_node_base,
        node_spec,
        stump_base_for,
    )
    from server.myhero_inventory_codec import MAIN_BAG_GRID_SLOTS
except ModuleNotFoundError:
    from myhero_gather_codec import (
        AXE_ITEM_BASE_ID,
        GATHER_ATTACK_RADIUS,
        GATHER_COOLDOWN_MS,
        GATHER_SKILL_IDS,
        GATHER_SKILL_MAX_TARGETS,
        INTEGRATION_PARAMETERS,
        OBJECT_KIND_NPC,
        PROFESSION_WORKER,
        GatherNodeSpec,
        GatherRequest,
        GatherWireError,
        decode_gather_request,
        encode_gather_node_hp,
        encode_gather_node_remove,
        encode_gather_node_spawn,
        encode_gather_produce_grant,
        encode_gather_stump_spawn,
        is_gather_node_base,
        node_spec,
        stump_base_for,
    )
    from myhero_inventory_codec import MAIN_BAG_GRID_SLOTS

__all__ = [
    "GatherActor",
    "GatherNode",
    "GatherOutcome",
    "GatherPolicy",
    "GatherService",
    "GatherServiceError",
    "INTEGRATION_PARAMETERS",
    "NODE_ALIVE",
    "NODE_DEPLETED",
    "ProduceAward",
    "REASON_CODES",
]

NODE_ALIVE: Final[str] = "alive"
NODE_DEPLETED: Final[str] = "depleted"

#: Every ``GatherOutcome.reason_code`` this service can emit.
REASON_CODES: Final[Mapping[str, str]] = {
    "ok": "hit accepted; frames carry the resulting node state",
    "malformed_frame": "frame is not a decodable C2S 08/01 skill release",
    "actor_missing": "no GatherActor attached, so profession/position cannot be checked",
    "actor_dead": "actor is flagged dead",
    "actor_busy": "actor is flagged busy (channel/cast in progress)",
    "profession_not_worker": "profession_id is not 2 (工人)",
    "weapon_not_axe": "weapon_item_id is not 10 (斧头)",
    "skill_not_gather": "skill_id is not 13/14",
    "skill_not_learned": "the actor's skill_ids do not contain the released skill",
    "target_count": "the frame must carry exactly one target",
    "target_not_npc": "the single target is not scene-object kind 2",
    "unknown_node": "no node with that instance id is registered",
    "node_not_gatherable": "NpcBase row is not a harvestable node (stump/scenery)",
    "node_depleted": "node is already depleted; it yields nothing until respawn",
    "out_of_range": "actor is farther from the node than the policy reach",
    "cooldown": "the skill global cooldown has not elapsed yet",
}

_GATHER_DAMAGE: Final[Mapping[int, str]] = {13: "damage_skill_13", 14: "damage_skill_14"}


class GatherServiceError(ValueError):
    """Raised for service misuse (duplicate node id, bad policy, bad clock)."""


@dataclass(frozen=True)
class GatherPolicy:
    """Local quantities plus two table-derived timings.

    ``reach`` and ``cooldown_s`` come from ``SkillBase`` (``attackRadius``
    ``3.0``, ``coldTimeInMsc``/``GlobalCDTime`` ``540``); the client does not
    enforce them server-side, so they are re-applied here as policy. Everything
    else has no table column at all and is explicitly ``local_policy``.
    """

    #: local_policy: no ``NpcBase``/``SceneObjectBase`` column carries node HP.
    node_max_hp: int = 240
    #: local_policy: ``SkillBase.AttackPoint`` is a send delay, not damage.
    damage_skill_13: int = 120
    damage_skill_14: int = 120
    #: table-derived reach: ``SkillBase.attackRadius`` = 3.0 (metres).
    reach: float = GATHER_ATTACK_RADIUS
    #: table-derived: ``SkillBase.coldTimeInMsc`` = 540 ms.
    cooldown_s: float = GATHER_COOLDOWN_MS / 1000.0
    #: local_policy: no respawn column exists for scene objects.
    respawn_s: float = 45.0
    #: local_policy: no column links a node to an amount.
    produce_count: int = 1
    #: local_policy: trees swap to their NpcBase stump row, ore heaps do not.
    spawn_stump: bool = True

    def __post_init__(self) -> None:
        for name in ("node_max_hp", "damage_skill_13", "damage_skill_14", "produce_count"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise GatherServiceError(f"policy.{name} must be a positive int, got {value!r}")
        if self.damage_skill_13 > self.node_max_hp or self.damage_skill_14 > self.node_max_hp:
            raise GatherServiceError("a single hit must not exceed node_max_hp")
        for name in ("reach", "cooldown_s", "respawn_s"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise GatherServiceError(f"policy.{name} must be a number, got {value!r}")
            if not math.isfinite(float(value)) or float(value) < 0:
                raise GatherServiceError(f"policy.{name} must be finite and >= 0, got {value!r}")
        if self.reach <= 0:
            raise GatherServiceError("policy.reach must be > 0")
        if self.produce_count > MAIN_BAG_GRID_SLOTS:
            raise GatherServiceError("policy.produce_count exceeds the main bag grid")

    def damage_for(self, skill_id: int) -> int:
        """Damage one accepted hit deals (local policy, per skill row)."""
        if skill_id not in GATHER_SKILL_IDS:
            raise GatherServiceError(f"skill {skill_id} is not a gather skill")
        return int(getattr(self, _GATHER_DAMAGE[skill_id]))

    def to_dict(self) -> dict:
        return {
            "node_max_hp": {"value": self.node_max_hp, "source": "local_policy"},
            "damage_skill_13": {"value": self.damage_skill_13, "source": "local_policy"},
            "damage_skill_14": {"value": self.damage_skill_14, "source": "local_policy"},
            "reach": {"value": self.reach, "source": "table_derived(SkillBase.attackRadius)"},
            "cooldown_s": {"value": self.cooldown_s, "source": "table_derived(SkillBase.coldTimeInMsc)"},
            "respawn_s": {"value": self.respawn_s, "source": "local_policy"},
            "produce_count": {"value": self.produce_count, "source": "local_policy"},
            "spawn_stump": {"value": self.spawn_stump, "source": "table_derived(NpcBase stump rows)"},
        }


#: Default policy instance used when the caller passes nothing.
DEFAULT_POLICY: Final[GatherPolicy] = GatherPolicy()


@dataclass(frozen=True)
class GatherActor:
    """The three inputs root has to provide for every request.

    ``main_loadout`` -> ``profession_id``/``weapon_item_id``/``skill_ids``;
    character position -> ``x``/``z``; runtime flags -> ``alive``/``busy``.
    """

    actor_id: int
    profession_id: int
    weapon_item_id: int
    skill_ids: Tuple[int, ...]
    x: float
    z: float
    alive: bool = True
    busy: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.actor_id, bool) or not isinstance(self.actor_id, int) or self.actor_id < 1:
            raise GatherServiceError(f"actor_id must be a positive int, got {self.actor_id!r}")
        for name in ("profession_id", "weapon_item_id"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise GatherServiceError(f"{name} must be a non-negative int, got {value!r}")
        for name in ("x", "z"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                raise GatherServiceError(f"{name} must be a finite number, got {value!r}")
        skills = tuple(self.skill_ids)
        for skill_id in skills:
            if isinstance(skill_id, bool) or not isinstance(skill_id, int) or skill_id < 1:
                raise GatherServiceError(f"skill_ids must hold positive ints, got {skill_id!r}")
        object.__setattr__(self, "skill_ids", skills)
        for name in ("alive", "busy"):
            if not isinstance(getattr(self, name), bool):
                raise GatherServiceError(f"{name} must be a bool")

    @property
    def is_worker_with_axe(self) -> bool:
        return self.profession_id == PROFESSION_WORKER and self.weapon_item_id == AXE_ITEM_BASE_ID

    def moved_to(self, x: float, z: float) -> "GatherActor":
        return GatherActor(
            actor_id=self.actor_id,
            profession_id=self.profession_id,
            weapon_item_id=self.weapon_item_id,
            skill_ids=self.skill_ids,
            x=float(x),
            z=float(z),
            alive=self.alive,
            busy=self.busy,
        )

    def to_dict(self) -> dict:
        return {
            "actor_id": self.actor_id,
            "profession_id": self.profession_id,
            "weapon_item_id": self.weapon_item_id,
            "skill_ids": list(self.skill_ids),
            "x": float(self.x),
            "z": float(self.z),
            "alive": self.alive,
            "busy": self.busy,
        }

    @classmethod
    def from_loadout(
        cls,
        actor_id: int,
        loadout: object,
        x: float,
        z: float,
        *,
        alive: bool = True,
        busy: bool = False,
    ) -> "GatherActor":
        """Build an actor from root's ``self.main_loadout``.

        ``loadout`` may be a mapping or any object exposing
        ``profession_id``/``weapon_item_id``/``skill_ids`` (the three fields
        ``battle_service`` already keeps). Missing fields raise
        :class:`GatherServiceError` instead of silently defaulting, so an
        unwired main_loadout cannot look like a working gatherer.
        """
        def field(name: str) -> object:
            if isinstance(loadout, Mapping):
                if name not in loadout:
                    raise GatherServiceError(f"main_loadout has no {name!r}")
                return loadout[name]
            if not hasattr(loadout, name):
                raise GatherServiceError(f"main_loadout has no attribute {name!r}")
            return getattr(loadout, name)

        skills = field("skill_ids")
        if isinstance(skills, (int, str)) or not isinstance(skills, Iterable):
            raise GatherServiceError("main_loadout.skill_ids must be an iterable of ints")
        return cls(
            actor_id=actor_id,
            profession_id=field("profession_id"),
            weapon_item_id=field("weapon_item_id"),
            skill_ids=tuple(skills),
            x=x,
            z=z,
            alive=alive,
            busy=busy,
        )


@dataclass
class GatherNode:
    """Server-side state of one scene resource node (kind ``2`` instance)."""

    node_id: int
    base_id: int
    x: float
    z: float
    max_hp: int
    hp: int
    state: str = NODE_ALIVE
    stump_base_id: int | None = None
    stump_node_id: int | None = None
    depleted_at: float | None = None
    hits: int = 0
    produced: int = 0

    @property
    def spec(self) -> GatherNodeSpec:
        return node_spec(self.base_id)

    @property
    def is_depleted(self) -> bool:
        return self.state == NODE_DEPLETED

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "base_id": self.base_id,
            "name": self.spec.name,
            "x": float(self.x),
            "z": float(self.z),
            "hp": self.hp,
            "max_hp": self.max_hp,
            "state": self.state,
            "stump_base_id": self.stump_base_id,
            "stump_node_id": self.stump_node_id,
            "depleted_at": self.depleted_at,
            "hits": self.hits,
            "produced": self.produced,
        }


@dataclass(frozen=True)
class ProduceAward:
    """One ``06/01`` grant the caller has to apply to the real inventory."""

    item_base_id: int
    count: int
    instance_id: int
    slot: int

    def to_dict(self) -> dict:
        return {
            "item_base_id": self.item_base_id,
            "count": self.count,
            "instance_id": self.instance_id,
            "slot": self.slot,
        }


@dataclass(frozen=True)
class GatherOutcome:
    """Result of one ``C2S 08/01`` gather attempt (frames are already encoded)."""

    accepted: bool
    reason_code: str
    frames: Tuple[bytes, ...] = ()
    skill_id: int | None = None
    node_id: int | None = None
    node_base_id: int | None = None
    hp_before: int | None = None
    hp_after: int | None = None
    depleted: bool = False
    produce: Tuple[ProduceAward, ...] = ()
    next_allowed_at: float | None = None
    detail: str = ""
    client_origin_distance: float | None = None

    @property
    def reason(self) -> str:
        return REASON_CODES.get(self.reason_code, self.reason_code)

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "skill_id": self.skill_id,
            "node_id": self.node_id,
            "node_base_id": self.node_base_id,
            "hp_before": self.hp_before,
            "hp_after": self.hp_after,
            "depleted": self.depleted,
            "produce": [a.to_dict() for a in self.produce],
            "frames_hex": [f.hex() for f in self.frames],
            "next_allowed_at": self.next_allowed_at,
            "client_origin_distance": self.client_origin_distance,
            "detail": self.detail,
        }


class GatherService:
    """Deterministic in-memory gather loop for one scene.

    Typical use::

        service = GatherService()
        service.add_node(0x70000001, 20000, -12.0, 4.0)
        service.attach_actor(GatherActor(1, 2, 10, (13, 14, 15), 0.0, 1.0))
        outcome = service.handle_frame(client_request, now_s=100.0)
        for frame in outcome.frames:
            connection.send(frame)

    The service never mutates an inventory: ``outcome.produce`` is a request
    the caller applies. A rejected request returns no frames and no produce, so
    a failed gather can never deduct anything.
    """

    def __init__(
        self,
        policy: GatherPolicy | None = None,
        *,
        instance_id_base: int = 0x7F000000,
        slot_base: int = 0,
    ) -> None:
        self.policy = policy or DEFAULT_POLICY
        if isinstance(instance_id_base, bool) or not isinstance(instance_id_base, int) or instance_id_base < 1:
            raise GatherServiceError("instance_id_base must be a positive int")
        if isinstance(slot_base, bool) or not isinstance(slot_base, int) or not 0 <= slot_base < MAIN_BAG_GRID_SLOTS:
            raise GatherServiceError("slot_base must be a valid main bag slot")
        self._nodes: dict[int, GatherNode] = {}
        self._actor: GatherActor | None = None
        self._next_instance_id = instance_id_base
        self._next_slot = slot_base
        self._cooldown_until = 0.0
        self._clock = 0.0

    # -- state ------------------------------------------------------------

    @property
    def clock(self) -> float:
        return self._clock

    @property
    def actor(self) -> GatherActor | None:
        return self._actor

    def advance(self, seconds: float) -> float:
        """Move the internal clock forward (used when ``now_s`` is omitted)."""
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or seconds < 0:
            raise GatherServiceError(f"seconds must be a non-negative number, got {seconds!r}")
        self._clock += float(seconds)
        return self._clock

    def add_node(
        self,
        node_id: int,
        base_id: int,
        x: float,
        z: float,
        *,
        hp: int | None = None,
    ) -> GatherNode:
        """Register one harvestable node; ``hp`` defaults to the policy maximum."""
        if isinstance(node_id, bool) or not isinstance(node_id, int) or not 1 <= node_id <= 0xFFFFFFFF:
            raise GatherServiceError(f"node_id must be a positive u32, got {node_id!r}")
        if node_id in self._nodes:
            raise GatherServiceError(f"node {node_id} is already registered")
        if not is_gather_node_base(base_id):
            raise GatherServiceError(
                f"NpcBase {base_id} is not a harvestable node (verified: 20000, 20002..20006, 20008)"
            )
        for name, value in (("x", x), ("z", z)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                raise GatherServiceError(f"{name} must be a finite number, got {value!r}")
        max_hp = self.policy.node_max_hp
        if hp is None:
            hp = max_hp
        if isinstance(hp, bool) or not isinstance(hp, int) or not 1 <= hp <= 0xFFFFFFFF:
            raise GatherServiceError(f"hp must be a positive u32, got {hp!r}")
        node = GatherNode(
            node_id=node_id,
            base_id=base_id,
            x=float(x),
            z=float(z),
            max_hp=hp,
            hp=hp,
            stump_base_id=stump_base_for(base_id),
        )
        self._nodes[node_id] = node
        return node

    def remove_node(self, node_id: int) -> bool:
        """Forget a node (returns False when it was not registered)."""
        return self._nodes.pop(node_id, None) is not None

    def node(self, node_id: int) -> GatherNode | None:
        return self._nodes.get(node_id)

    def nodes(self) -> Tuple[GatherNode, ...]:
        return tuple(self._nodes[k] for k in sorted(self._nodes))

    def attach_actor(self, actor: GatherActor | Sequence[object]) -> None:
        if not isinstance(actor, GatherActor):
            actor = GatherActor(*actor)  # type: ignore[arg-type]
        self._actor = actor

    def detach_actor(self) -> None:
        self._actor = None

    # -- frames -----------------------------------------------------------

    def spawn_frames(self, *, initial_hp: bool = True) -> Tuple[bytes, ...]:
        """``04/05`` for every live node, optionally followed by its ``09/00``."""
        frames: list[bytes] = []
        for node in self.nodes():
            frames.append(encode_gather_node_spawn(node.node_id, node.base_id, node.x, node.z))
            if initial_hp:
                frames.append(encode_gather_node_hp(node.node_id, node.hp))
        return tuple(frames)

    # -- the loop ---------------------------------------------------------

    def handle_frame(
        self,
        frame: object,
        *,
        now_s: float | None = None,
        actor: GatherActor | None = None,
    ) -> GatherOutcome:
        """Decode a raw ``C2S 08/01`` frame and run one gather attempt."""
        try:
            request = decode_gather_request(frame)
        except GatherWireError as exc:
            return GatherOutcome(
                accepted=False, reason_code="malformed_frame", detail=str(exc)
            )
        return self.handle_request(request, now_s=now_s, actor=actor)

    def handle_request(
        self,
        request: GatherRequest,
        *,
        now_s: float | None = None,
        actor: GatherActor | None = None,
    ) -> GatherOutcome:
        """Validate one skill release and, when accepted, mutate the node."""
        if not isinstance(request, GatherRequest):
            raise GatherServiceError("request must be a GatherRequest")
        now = self._resolve_now(now_s)
        current = actor if actor is not None else self._actor
        base = dict(skill_id=request.skill_id)

        if current is None:
            return GatherOutcome(accepted=False, reason_code="actor_missing", **base)
        if not current.alive:
            return GatherOutcome(accepted=False, reason_code="actor_dead", **base)
        if current.busy:
            return GatherOutcome(accepted=False, reason_code="actor_busy", **base)
        if current.profession_id != PROFESSION_WORKER:
            return GatherOutcome(
                accepted=False,
                reason_code="profession_not_worker",
                detail=f"profession_id={current.profession_id}, gather requires 2",
                **base,
            )
        if current.weapon_item_id != AXE_ITEM_BASE_ID:
            return GatherOutcome(
                accepted=False,
                reason_code="weapon_not_axe",
                detail=f"weapon_item_id={current.weapon_item_id}, gather requires 10",
                **base,
            )
        if request.skill_id not in GATHER_SKILL_IDS:
            return GatherOutcome(
                accepted=False,
                reason_code="skill_not_gather",
                detail=f"skill_id={request.skill_id}, gather skills are {GATHER_SKILL_IDS}",
                **base,
            )
        if request.skill_id not in current.skill_ids:
            return GatherOutcome(
                accepted=False,
                reason_code="skill_not_learned",
                detail=f"actor knows {list(current.skill_ids)}",
                **base,
            )
        if len(request.targets) != GATHER_SKILL_MAX_TARGETS:
            return GatherOutcome(
                accepted=False,
                reason_code="target_count",
                detail=f"{len(request.targets)} targets, gather skills cap at {GATHER_SKILL_MAX_TARGETS}",
                **base,
            )
        target = request.targets[0]
        if target.kind != OBJECT_KIND_NPC:
            return GatherOutcome(
                accepted=False,
                reason_code="target_not_npc",
                detail=f"kind={target.kind}, scene nodes are kind {OBJECT_KIND_NPC}",
                node_id=target.node_id,
                **base,
            )
        node = self._nodes.get(target.node_id)
        if node is None:
            return GatherOutcome(
                accepted=False,
                reason_code="unknown_node",
                detail=f"no node {target.node_id} in this scene",
                node_id=target.node_id,
                **base,
            )
        if node.is_depleted or node.hp <= 0:
            return GatherOutcome(
                accepted=False,
                reason_code="node_depleted",
                detail=f"node {node.node_id} yields nothing until it respawns",
                node_id=node.node_id,
                node_base_id=node.base_id,
                hp_before=node.hp,
                **base,
            )
        distance = math.hypot(current.x - node.x, current.z - node.z)
        client_distance = math.hypot(request.origin_x - node.x, request.origin_z - node.z)
        if distance > self.policy.reach:
            return GatherOutcome(
                accepted=False,
                reason_code="out_of_range",
                detail=f"distance {distance:.3f} > reach {self.policy.reach}",
                node_id=node.node_id,
                node_base_id=node.base_id,
                client_origin_distance=client_distance,
                **base,
            )
        if now < self._cooldown_until:
            return GatherOutcome(
                accepted=False,
                reason_code="cooldown",
                detail=f"now {now:.3f} < next {self._cooldown_until:.3f}",
                node_id=node.node_id,
                node_base_id=node.base_id,
                next_allowed_at=self._cooldown_until,
                client_origin_distance=client_distance,
                **base,
            )

        return self._apply_hit(node, current, request, now, client_distance)

    # -- internals --------------------------------------------------------

    def _apply_hit(
        self,
        node: GatherNode,
        actor: GatherActor,
        request: GatherRequest,
        now: float,
        client_distance: float,
    ) -> GatherOutcome:
        hp_before = node.hp
        damage = self.policy.damage_for(request.skill_id)
        node.hp = max(0, node.hp - damage)
        node.hits += 1
        self._cooldown_until = now + self.policy.cooldown_s

        frames: list[bytes] = [encode_gather_node_hp(node.node_id, node.hp)]
        produce: list[ProduceAward] = []
        depleted = node.hp == 0
        stump_id: int | None = None
        if depleted:
            node.state = NODE_DEPLETED
            node.depleted_at = now
            frames.append(encode_gather_node_remove(node.node_id))
            if self.policy.spawn_stump and node.stump_base_id is not None:
                stump_id = self._allocate_id()
                node.stump_node_id = stump_id
                frames.append(
                    encode_gather_stump_spawn(stump_id, node.base_id, node.x, node.z)
                )
            award = ProduceAward(
                item_base_id=node.spec.produce_item_id,
                count=self.policy.produce_count,
                instance_id=self._allocate_id(),
                slot=self._next_produce_slot(),
            )
            frames.append(
                encode_gather_produce_grant(
                    award.item_base_id,
                    instance_id=award.instance_id,
                    slot=award.slot,
                    count=award.count,
                )
            )
            produce.append(award)
            node.produced += 1

        return GatherOutcome(
            accepted=True,
            reason_code="ok",
            frames=tuple(frames),
            skill_id=request.skill_id,
            node_id=node.node_id,
            node_base_id=node.base_id,
            hp_before=hp_before,
            hp_after=node.hp,
            depleted=depleted,
            produce=tuple(produce),
            next_allowed_at=self._cooldown_until,
            client_origin_distance=client_distance,
        )

    def tick(self, now_s: float) -> Tuple[bytes, ...]:
        """Respawn depleted nodes whose local timer elapsed; returns the frames."""
        now = self._check_now(now_s)
        self._clock = now
        frames: list[bytes] = []
        for node in self.nodes():
            if not node.is_depleted or node.depleted_at is None:
                continue
            if now - node.depleted_at < self.policy.respawn_s:
                continue
            if node.stump_node_id is not None:
                frames.append(encode_gather_node_remove(node.stump_node_id))
                node.stump_node_id = None
            node.hp = node.max_hp
            node.state = NODE_ALIVE
            node.depleted_at = None
            frames.append(encode_gather_node_spawn(node.node_id, node.base_id, node.x, node.z))
            frames.append(encode_gather_node_hp(node.node_id, node.hp))
        return tuple(frames)

    def _allocate_id(self) -> int:
        value = self._next_instance_id
        self._next_instance_id += 1
        return value

    def _next_produce_slot(self) -> int:
        slot = self._next_slot % MAIN_BAG_GRID_SLOTS
        self._next_slot = (self._next_slot + 1) % MAIN_BAG_GRID_SLOTS
        return slot

    def _resolve_now(self, now_s: float | None) -> float:
        if now_s is None:
            return self._clock
        return self._check_now(now_s)

    def _check_now(self, now_s: float) -> float:
        if isinstance(now_s, bool) or not isinstance(now_s, (int, float)):
            raise GatherServiceError(f"now_s must be a number, got {now_s!r}")
        value = float(now_s)
        if not math.isfinite(value) or value < 0:
            raise GatherServiceError(f"now_s must be finite and >= 0, got {now_s!r}")
        return value

    # -- inspection -------------------------------------------------------

    def snapshot(self) -> dict:
        return {
            "clock": self._clock,
            "cooldown_until": self._cooldown_until,
            "policy": self.policy.to_dict(),
            "actor": None if self._actor is None else self._actor.to_dict(),
            "nodes": [n.to_dict() for n in self.nodes()],
        }


#: Accepted tuple shape for :meth:`GatherService.attach_actor` besides a
#: :class:`GatherActor` instance (actor_id, profession, weapon, skills, x, z).
GatherSequenceLike = Sequence[object]
