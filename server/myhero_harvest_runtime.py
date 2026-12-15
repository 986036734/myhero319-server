"""Session-local harvest/carry compatibility policy; never touches account bags.

Packet consumers are recovered; yield mappings, damage and refresh are local
rules. The older GatherService prototype's 06/01 grants are deliberately unused.
"""
from dataclasses import dataclass, replace
import math

try:
    from server.myhero_combat_codec import build_attack_result
    from server.myhero_scene_npc_codec import get_npc_base, NpcHpUpdate, encode_remove_scene_npc
    from server.myhero_world_resource_codec import (
        CarryPutDownCommand, build_ground_resource_spawn, encode_carry_attach,
        encode_carry_clear, encode_carry_throw)
    from server.myhero_world_pickup_codec import encode_remove_non_character
except ModuleNotFoundError:
    from myhero_combat_codec import build_attack_result
    from myhero_scene_npc_codec import get_npc_base, NpcHpUpdate, encode_remove_scene_npc
    from myhero_world_resource_codec import (
        CarryPutDownCommand, build_ground_resource_spawn, encode_carry_attach,
        encode_carry_clear, encode_carry_throw)
    from myhero_world_pickup_codec import encode_remove_non_character


# Explicit compatibility choices, based on model names, not an original yield table.
NODE_YIELDS = {20000: 7, 20002: 8, 20003: 8, 20004: 8, 20006: 501, 20008: 2}
STUMPS = {20000: 20001, 20006: 20007, 20008: 20009}
# 14 (worker charged chop) emits charge levels 1..4 in live client captures.
SKILL_LEVELS = {13: (1,), 14: (1, 2, 3, 4)}
ORE_CHARGE_PROGRESS = {1: 2, 2: 3, 3: 4, 4: 5}
HIT_DAMAGE = 50
# The original catalog supplies A/B/C/empty-D models and D.canBeAttack=0.
# Stage order follows those resources plus the user's native-game memory.
# Exact original timing is unknown: five normal hits / two level-4 charged
# hits per ore is a provisional compatibility value from that memory.
ORE_STAGE_NEXT = {20002: 20003, 20003: 20004, 20004: 20005}
ORE_YIELD_PROGRESS = 10
ORE_NORMAL_PROGRESS = 2
ORE_FULL_CHARGE_PROGRESS = 5
REFRESH_MS = 45000
COOLDOWN_MS = 540
MAX_GROUND_RESOURCES = 256


@dataclass
class HarvestNode:
    npc: object
    hp: int
    original_npc: object | None = None
    progress: int = 0
    refresh_at: int | None = None


@dataclass(frozen=True)
class GroundResource:
    obj_id: int
    item_id: int
    position: tuple[float, float, float]


class HarvestRuntime:
    def __init__(self, layout, reserved_ids):
        self.nodes = {}
        for npc in layout.objects:
            row = get_npc_base(npc.base_id)
            if npc.base_id in NODE_YIELDS and row.can_be_attack == 1 and npc.initial_hp is not None:
                self.nodes[npc.instance_id] = HarvestNode(npc, npc.initial_hp, npc)
        self.ground = {}
        self._motion_origins = {}
        self._carried_by: dict[int, GroundResource] = {}
        self._reserved = set(reserved_ids) | {n.instance_id for n in layout.objects}
        self._next_id = 0x51000000
        self._next_node_id = 0x52000000
        self._ready_at_by: dict[int, int] = {}

    def register_live_npc(self, npc) -> bool:
        """Dynamically register a live-placed tree/ore WorldNpc (Map Editor Plugin)."""
        self._reserved.add(npc.instance_id)
        row = get_npc_base(npc.base_id)
        if npc.base_id in NODE_YIELDS and row.can_be_attack == 1:
            hp = npc.initial_hp if (npc.initial_hp is not None and npc.initial_hp > 0) else 100
            self.nodes[npc.instance_id] = HarvestNode(npc, hp, npc)
            return True
        return False

    def unregister_live_npc(self, instance_id: int) -> None:
        self.nodes.pop(int(instance_id), None)

    @property
    def carried(self):
        return next(iter(self._carried_by.values()), None)

    @carried.setter
    def carried(self, value):
        self._carried_by.clear()
        if value is not None:
            self._carried_by[0] = value

    def carried_for(self, char_id: int):
        if char_id in self._carried_by:
            return self._carried_by[char_id]
        if 0 in self._carried_by and len(self._carried_by) == 1:
            return self._carried_by[0]
        return None

    def set_carried(self, char_id: int, value):
        self._carried_by.pop(0, None)
        if value is None:
            self._carried_by.pop(char_id, None)
        else:
            self._carried_by[char_id] = value

    @property
    def _ready_at(self) -> int:
        return max(self._ready_at_by.values(), default=0)

    @_ready_at.setter
    def _ready_at(self, value: int) -> None:
        self._ready_at_by.clear()
        if value:
            self._ready_at_by[0] = value

    @staticmethod
    def _position(position):
        if len(position) != 3 or any(type(n) not in (int, float) or not math.isfinite(n) for n in position):
            raise ValueError('resource actor position must be finite')

    def strike(self, char_id, loadout, request, position, now, reachable):
        self._position(position)
        if (loadout.profession_id != 2 or loadout.weapon_item_id != 10
                or request.skill_id not in loadout.skill_ids
                or request.skill_level not in SKILL_LEVELS.get(request.skill_id, ())):
            raise ValueError('harvest requires an equipped worker axe and supported skill')
        if (not math.isfinite(request.origin_x) or not math.isfinite(request.origin_z)
                or math.hypot(request.origin_x-position[0], request.origin_z-position[2]) > 5.0):
            raise ValueError('harvest origin does not match the actor')
        if len(request.targets) > 1:
            raise ValueError('worker harvest supports at most one selected target')
        ready_at = self._ready_at_by.get(char_id, self._ready_at_by.get(0, 0))
        if now < ready_at:
            return []
        target = request.targets[0] if request.targets else None
        node = self.nodes.get(target.target_id) if target is not None and target.actor_kind == 2 else None
        # Trees and ore deposits sit on raw ground Y (without actor clearance) and
        # have solid trunks/rocks whose centers fail walk_step. Check horizontal +
        # generous vertical proximity directly so every tree and ore node is choppable.
        hit = (node is not None and node.hp > 0 and self.carried_for(char_id) is None
               and len(self.ground) < MAX_GROUND_RESOURCES
               and math.hypot(position[0]-node.npc.position[0], position[2]-node.npc.position[2]) <= 5.0
               and abs(position[1]-node.npc.position[1]) <= 5.0)
        # Empty targets and out-of-range attacks still finish the native swing.
        # For ore piles (20002/20003/20004), Resource.data's cj_use_kuangdui_{A,B,C}_mesh.skeleton
        # has a zeroed final keyframe (Bone 3 q=(0,0,0,0)) from LZMA 4B tail truncation:
        # invoking Mineral::OnHit (0x1025a540) via 08/02 defender_id plays 'onhit' and collapses
        # the ore mesh to zero volume on the first hit. Omit defender_ids for ore piles so the
        # player swing still plays cleanly, while myhero_battle_service emits S2C 04/2a Effect 1
        # (NPC_ziyuan_caikuang, the exact vtable+0x148(1) mining VFX/SFX) on every hit.
        mining = hit and (node.npc.base_id in ORE_STAGE_NEXT)
        attack_defenders = (target.target_id,) if (hit and not mining) else ()
        frames = [build_attack_result(char_id, request.skill_id,
            attack_defenders, defender_kind=2,
            skill_level=request.skill_level, origin=(position[0], position[2])).encode()]
        if not hit:
            self._ready_at_by[char_id] = now + COOLDOWN_MS
            return frames
        progress = node.progress
        next_npc = node.npc
        if mining:
            progress += (ORE_CHARGE_PROGRESS.get(request.skill_level, ORE_NORMAL_PROGRESS)
                         if request.skill_id == 14 else ORE_NORMAL_PROGRESS)
            yield_ready = progress >= ORE_YIELD_PROGRESS
            hp = ((node.npc.initial_hp*(ORE_YIELD_PROGRESS-progress)+ORE_YIELD_PROGRESS-1)
                  // ORE_YIELD_PROGRESS) if not yield_ready else 0
            if not yield_ready:
                frames.append(NpcHpUpdate(node.npc.instance_id, hp).encode())
        else:
            hp = max(0, node.hp-HIT_DAMAGE)
            yield_ready = hp == 0
            frames.append(NpcHpUpdate(node.npc.instance_id, hp).encode())
        resource = None
        next_node_id = None
        if yield_ready:
            candidate = self._next_id
            while candidate in self._reserved:
                candidate += 1
            if candidate > 0xffffffff:
                raise ValueError('world resource object IDs exhausted')
            resource = GroundResource(candidate, NODE_YIELDS[node.npc.base_id], node.npc.position)
            if not mining:
                # Native S2C 04/30 (0x100b6334 -> Tree::vtable+0x138 'die' animation) before removal
                import struct as _struct
                frames.append(_struct.pack('<BBI', 0x04, 0x30, int(node.npc.instance_id) & 0xFFFFFFFF))
            frames.append(encode_remove_scene_npc(node.npc.instance_id))
            if mining:
                next_node_id = self._next_node_id
                while next_node_id in self._reserved:
                    next_node_id += 1
                if next_node_id > 0xffffffff:
                    raise ValueError('world mineral node IDs exhausted')
                # Native removal and creation are deferred across its object
                # update queue. A fresh ID keeps retirement of the old actor
                # from removing the replacement created in the same batch.
                next_npc = replace(node.npc, instance_id=next_node_id,
                                   base_id=ORE_STAGE_NEXT[node.npc.base_id])
                hp = next_npc.initial_hp if next_npc.base_id in ORE_STAGE_NEXT else 0
                # 09/00 with zero calls the native death callback. Empty-D is
                # non-attackable by catalog; retain its visible depleted model.
                frames.extend([next_npc.spawn_frame(),
                               NpcHpUpdate(next_npc.instance_id, next_npc.initial_hp).encode()])
                progress = 0
            else:
                stump = STUMPS.get(node.npc.base_id)
                if stump is not None:
                    frames.append(replace(node.npc, base_id=stump).spawn_frame())
            frames.append(build_ground_resource_spawn(resource.obj_id, resource.item_id,
                                                      resource.position[0], resource.position[2]))
        # Every encoding/range check completed before committing simulation state.
        previous_node_id = node.npc.instance_id
        node.hp = hp
        node.npc = next_npc
        node.progress = progress
        if next_node_id is not None:
            del self.nodes[previous_node_id]
            self.nodes[next_node_id] = node
            self._reserved.add(next_node_id)
            self._next_node_id = next_node_id+1
        self._ready_at_by[char_id] = now + COOLDOWN_MS
        if resource is not None:
            node.refresh_at = now + REFRESH_MS if hp == 0 else None
            self.ground[resource.obj_id] = resource
            self._motion_origins[resource.obj_id] = resource.position
            self._reserved.add(resource.obj_id)
            self._next_id = resource.obj_id + 1
        return frames

    def pickup(self, char_id, obj_id, position, reachable):
        self._position(position)
        carried = self.carried_for(char_id)
        if carried is not None:
            if carried.obj_id == obj_id:
                return []
            raise ValueError('already carrying a material')
        resource = self.ground.get(obj_id)
        if (resource is None
                or math.hypot(position[0]-resource.position[0], position[2]-resource.position[2]) > 5.0
                or abs(position[1]-resource.position[1]) > 4.5):
            raise ValueError('material is absent or outside pickup reach')
        frames = [encode_remove_non_character(obj_id),
                  encode_carry_attach(char_id, obj_id, resource.item_id)]
        # 041f already unlocks MainPlayer+0x5f4. 042e would also play effect
        # 0x1f (the native unable-to-pick-up prompt), so it is failure-only.
        self.set_carried(char_id, resource)
        del self.ground[obj_id]
        self._motion_origins.pop(obj_id, None)
        return frames

    def put_down(self, char_id, position, direction=None, throw_origin=None):
        self._position(position)
        carried = self.carried_for(char_id)
        if carried is None:
            return []
        resource = GroundResource(carried.obj_id, carried.item_id, tuple(position))
        # Ordinary E needs 043f to release MainPlayer's pending-action latch.
        # Forced cleanup (death) keeps the animation-free 0420 path.
        release = (encode_carry_throw(char_id,direction,throw_origin) if throw_origin is not None else
                   encode_carry_clear(char_id) if direction is None else
                   CarryPutDownCommand(char_id, *direction).encode())
        frames = [release,
                  build_ground_resource_spawn(resource.obj_id, resource.item_id, position[0], position[2])]
        self.ground[resource.obj_id] = resource
        self._motion_origins[resource.obj_id] = resource.position
        self.set_carried(char_id, None)
        return frames

    def observe_motion(self, request, ground):
        resource = self.ground.get(request.obj_id)
        if resource is None:
            return None  # Never move carried resources, weapons, NPCs or actors.
        anchor = self._motion_origins.get(resource.obj_id, resource.position)
        # Bounded local compatibility policy for client-simulated rolling.
        # The native client reports only X/Z; derive Y from the server map.
        if math.hypot(request.x-anchor[0], request.z-anchor[2]) > 64:
            raise ValueError('resource physics moved beyond the local 64m bound')
        height = ground.height_at(request.x, request.z, resource.position[1], vertical_window=16.)
        if height is None:
            height = ground.height_at(request.x, request.z, resource.position[1], vertical_window=40.)
        if height is None:
            # Thrown wood/ore rolling against rock walls or stair edges can land
            # fractionally off a collision triangle; probe a tight 1.5m ring first.
            for ox, oz in ((0.8, 0.0), (-0.8, 0.0), (0.0, 0.8), (0.0, -0.8),
                           (1.5, 0.0), (-1.5, 0.0), (0.0, 1.5), (0.0, -1.5)):
                height = ground.height_at(request.x + ox, request.z + oz, resource.position[1], vertical_window=40.)
                if height is not None:
                    break
        if height is None:
            raise ValueError('resource physics has no supported map floor')
        resource = GroundResource(resource.obj_id, resource.item_id, (request.x, height, request.z))
        self.ground[resource.obj_id] = resource
        return resource.position

    def poll(self, now):
        frames = []
        for node in tuple(self.nodes.values()):
            if node.refresh_at is not None and now >= node.refresh_at:
                original = node.original_npc or node.npc
                current = [encode_remove_scene_npc(node.npc.instance_id),
                           original.spawn_frame(), NpcHpUpdate(original.instance_id, original.initial_hp).encode()]
                frames.extend(current)
                if node.npc.instance_id != original.instance_id:
                    del self.nodes[node.npc.instance_id]
                    self.nodes[original.instance_id] = node
                node.npc = original
                node.hp = original.initial_hp
                node.progress = 0
                node.refresh_at = None
        return frames

    def close(self):
        self.nodes.clear()
        self.ground.clear()
        self._motion_origins.clear()
        self._carried_by.clear()
        self._ready_at_by.clear()
