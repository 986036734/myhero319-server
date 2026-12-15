"""Session-only construction on existing map objects; no account/store writes.

Local compatibility policy: one wood + one ore per upgrade, three worker hits.
Coordinates and original NPC definitions are retained. Official costs/progress
were not recovered; these numbers are deliberately not called original rules.
"""
from dataclasses import dataclass,replace
import math

try:
    from server import myhero_build_codec as wire
    from server.myhero_portal_paths import PORTAL_PATHS
    from server.myhero_scene_npc_codec import NpcHpUpdate,encode_remove_scene_npc
    from server.myhero_combat_codec import build_attack_result
    from server.myhero_world_pickup_codec import encode_remove_non_character
    from server.myhero_world_resource_codec import encode_carry_clear,WORLD_RESOURCES
    from server.myhero_profession_skill_codec import get_skill_level
except ModuleNotFoundError:
    import myhero_build_codec as wire
    from myhero_portal_paths import PORTAL_PATHS
    from myhero_scene_npc_codec import NpcHpUpdate,encode_remove_scene_npc
    from myhero_combat_codec import build_attack_result
    from myhero_world_pickup_codec import encode_remove_non_character
    from myhero_world_resource_codec import encode_carry_clear,WORLD_RESOURCES
    from myhero_profession_skill_codec import get_skill_level

UPGRADES={**wire.PROFESSION_BUILDING_UPGRADE_PAIRS,**wire.UNBUILT_TO_BUILT_NPC_PAIRS,12000:12001}
PROGRESS_MAX=3
WATCHTOWER_BASE_IDS=(12000,12001,12002)
# Native Tower::Tick (0x1025a200) & Tower::vtable+0x17c (0x102596f0) two-stage capture timings:
# Total 15s capture: 12s color fill on OccupyMesh + 3s BuildMat flip & "capture" rise animation.
# Awards +1 score every 1s continuously while capturing (no burst bonus on completion).
WATCHTOWER_COLOR_FILL_MS=12000
WATCHTOWER_BUILD_RISE_MS=3000
WATCHTOWER_NEUTRALIZE_RISE_MS=3000
WATCHTOWER_NEUTRALIZE_COLOR_MS=4500
WATCHTOWER_CAPTURE_DURATION_MS=WATCHTOWER_COLOR_FILL_MS+WATCHTOWER_BUILD_RISE_MS
WATCHTOWER_COLOR_FILL_RATE=1000.0/WATCHTOWER_COLOR_FILL_MS
WATCHTOWER_BUILD_RISE_RATE=1000.0/WATCHTOWER_BUILD_RISE_MS
WATCHTOWER_NEUTRALIZE_RISE_RATE=1000.0/WATCHTOWER_NEUTRALIZE_RISE_MS
WATCHTOWER_NEUTRALIZE_COLOR_RATE=1000.0/WATCHTOWER_NEUTRALIZE_COLOR_MS
WATCHTOWER_DECAY_RATE=0.25
WATCHTOWER_CAPTURE_RADIUS=9.0
WATCHTOWER_CAPTURE_TICK_SCORE=1
WATCHTOWER_CAPTURE_BONUS_SCORE=0
WATCHTOWER_SCORE_INTERVAL_MS=1000
WATCHTOWER_SYNC_INTERVAL_MS=500
WATCHTOWER_HEAL_RADIUS=8.0
WATCHTOWER_HEAL_PER_SEC=10
WATCHTOWER_HEAL_INTERVAL_MS=1000
WATCHTOWER_DOOR_RADIUS=1.6
WATCHTOWER_DOOR_HEAL_HP=20
WATCHTOWER_DOOR_TELEPORT_COOLDOWN_MS=1200
# Native local offsets recovered from cj_use_tashao.osm (0350.txt) & cj_use_tashao_null.osm
# tashapoint: PointType="Place" landing spot on the watchtower roof (+1.44m client capsule offset)
WATCHTOWER_TOP_LOCAL_OFFSETS={
    12000: (0.045888513, 7.9245605, -0.10942646),
    12002: (-0.062733412, 8.0180054, -0.39363098),
}
# cj_use_tashao_function / cj_use_diaobao_function Trigger ID="1" local door trigger positions
WATCHTOWER_DOOR_LOCAL_OFFSETS={
    12000: (0.04064703, 0.97169054, 0.83074725),
    12001: (0.0, 0.0, 0.38861847),
    12002: (0.0011254549, 0.0, 0.29292998),
}
WATCHTOWER_CAPSULE_OFFSET_Y=1.44
PORTAL_TELEPORT_COOLDOWN_MS=3000


@dataclass
class Construction:
    npc: object
    target_base: int|None
    progress: int=0
    resources_reserved: bool=False
    capturing_camp: int=0
    capture_progress: float=0.0      # Normalized [0.0, 1.0] for native Tower::Tick (0x1025a200)
    capture_rate: float=0.0          # Normalized d(progress)/dt per second for Tower::Tick
    capture_last_ms: int=0
    capture_sync_ms: int=0
    capture_score_ms: int=0
    capture_state: int=0             # Native Tower stage: 0=neutral, 1=color fill, 2=capture rise, 3=captured

    @property
    def capture_progress_ms(self) -> int:
        if self.capture_state == 1:
            return int(round(self.capture_progress * WATCHTOWER_COLOR_FILL_MS))
        if self.capture_state == 2:
            return WATCHTOWER_COLOR_FILL_MS + int(round(self.capture_progress * WATCHTOWER_BUILD_RISE_MS))
        if self.capture_state == 3:
            return WATCHTOWER_CAPTURE_DURATION_MS
        return 0

    @capture_progress_ms.setter
    def capture_progress_ms(self, value: int) -> None:
        v = max(0, int(value))
        if v == 0:
            self.capture_progress = 0.0
        elif v < WATCHTOWER_COLOR_FILL_MS:
            self.capture_progress = min(1.0, v / float(WATCHTOWER_COLOR_FILL_MS))
        else:
            self.capture_progress = min(1.0, (v - WATCHTOWER_COLOR_FILL_MS) / float(WATCHTOWER_BUILD_RISE_MS))


def encode_npc_camp_update(npc_id: int, camp: int) -> bytes:
    """Encode native 7B S2C ``09/04`` (``SODM+0x58`` -> ``Build+0xb4 & +0x20c`` camp & material switch)."""
    import struct
    return struct.pack('<BBIB', 0x09, 0x04, int(npc_id) & 0xFFFFFFFF, int(camp) & 0xFF)


def encode_telescopic_bridge_state(bridge_id: int, opened: bool) -> bytes:
    """Encode native 6B S2C ``04/62`` (open @ ``0x100b6fa4`` -> ``TelescopicBridge+0x534(0)``)
    or ``04/63`` (close @ ``0x100b6ff2`` -> ``TelescopicBridge+0x534(1)``)."""
    import struct
    return struct.pack('<BBI', 0x04, 0x62 if opened else 0x63, int(bridge_id) & 0xFFFFFFFF)


def encode_watchtower_occupy(npc_id: int, camp: int, stage: int, progress: float, rate: float) -> bytes:
    """Encode native 16B S2C ``04/32`` (``SODM+0xdc`` @ ``0x101e8580`` -> ``Tower::vtable+0x17c`` @ ``0x102596f0``).

    Wire layout ``<BBIBBff``:
      +2 u32 npc_id
      +6 u8  camp (0=neutral, 1=blue, 2=red)
      +7 u8  stage (0=reset, 1=OccupyMesh color fill, 2=BuildMat+capture rise, 3=captured)
      +8 f32 progress in [0.0, 1.0]
      +12 f32 rate (d(progress)/dt per second; >0 fill, 0 pause/contested, <0 drain)
    """
    import struct
    clamped = max(0.0, min(1.0, float(progress)))
    return struct.pack(
        '<BBIBBff',
        0x04,
        0x32,
        int(npc_id) & 0xFFFFFFFF,
        int(camp) & 0xFF,
        int(stage) & 0xFF,
        clamped,
        float(rate),
    )


def _node_yaw(npc) -> float:
    y = getattr(npc, 'yaw', 0.0)
    return float(y) if isinstance(y, (int, float)) and math.isfinite(y) else 0.0


def _rotate_local_xz(lx: float, lz: float, yaw: float) -> tuple[float, float]:
    c, s = math.cos(yaw), math.sin(yaw)
    return (lx * c + lz * s, -lx * s + lz * c)


def watchtower_top_position(node: Construction) -> tuple[float, float, float] | None:
    """Return world ``(x, y, z)`` of the watchtower roof landing spot (``tashapoint``)."""
    local = WATCHTOWER_TOP_LOCAL_OFFSETS.get(node.npc.base_id)
    if local is None:
        return None
    bx, by, bz = node.npc.position
    dx, dz = _rotate_local_xz(local[0], local[2], _node_yaw(node.npc))
    return (bx + dx, by + local[1] + WATCHTOWER_CAPSULE_OFFSET_Y, bz + dz)


def watchtower_door_position(node: Construction) -> tuple[float, float, float]:
    """Return world ``(x, y, z)`` of the watchtower ground door trigger (``cj_use_tashao_function``)."""
    bx, by, bz = node.npc.position
    local = WATCHTOWER_DOOR_LOCAL_OFFSETS.get(node.npc.base_id, (0.0, 0.0, 0.8))
    dx, dz = _rotate_local_xz(local[0], local[2], _node_yaw(node.npc))
    return (bx + dx, by + local[1], bz + dz)


class ConstructionRuntime:
    def __init__(self,layout,camp,reserved_ids):
        if camp not in (1,2):raise ValueError('construction needs an active player camp')
        self.camp=camp
        mechanism_bases=(12000,12001,12002,17000,17004,17005,17006,17007,17008,17009,17010,17011,17012,17013,17014,17018,18000,18002,18004)
        self.nodes={}
        for n in layout.objects:
            if n.base_id in UPGRADES or n.base_id in mechanism_bases or n.kind in ('profession_building','watchtower'):
                init_stage = 3 if (n.base_id in WATCHTOWER_BASE_IDS and n.camp in (1, 2)) else 0
                init_prog = 1.0 if init_stage == 3 else 0.0
                self.nodes[n.instance_id] = Construction(
                    n, UPGRADES.get(n.base_id),
                    capture_progress=init_prog,
                    capture_state=init_stage,
                )
        self._camp_resources: dict[int, list[int]] = {1: [0, 0], 2: [0, 0]}
        self._ready_at_by: dict[int, int] = {}
        self._watchtower_heal_at: dict[int, int] = {}
        self._watchtower_door_cooldown_at: dict[int, int] = {}
        self._portal_cooldown_at: dict[int, int] = {}
        self._reserved=set(reserved_ids)|{n.instance_id for n in layout.objects}
        self._next_id=0x53000000

    def register_live_npc(self, npc) -> list[bytes]:
        """Dynamically register a live-placed building/watchtower/mechanism WorldNpc (Map Editor Plugin)."""
        self._reserved.add(npc.instance_id)
        mechanism_bases = (12000,12001,12002,17000,17004,17005,17006,17007,17008,17009,17010,17011,17012,17013,17014,17018,18000,18002,18004)
        if npc.base_id in UPGRADES or npc.base_id in mechanism_bases or npc.kind in ('profession_building', 'watchtower'):
            init_stage = 3 if (npc.base_id in WATCHTOWER_BASE_IDS and npc.camp in (1, 2)) else 0
            init_prog = 1.0 if init_stage == 3 else 0.0
            node = Construction(
                npc, UPGRADES.get(npc.base_id),
                capture_progress=init_prog,
                capture_state=init_stage,
            )
            self.nodes[npc.instance_id] = node
            cost = int(node.target_base is not None and not node.resources_reserved)
            return [wire.BuildingResourceRequirementCommand(npc.instance_id, cost, cost).encode()]
        return []

    def unregister_live_npc(self, instance_id: int) -> None:
        self.nodes.pop(int(instance_id), None)

    @property
    def wood(self) -> int:
        return self._camp_resources[self.camp][0]

    @wood.setter
    def wood(self, value: int) -> None:
        self._camp_resources[self.camp][0] = int(value)

    @property
    def stone(self) -> int:
        return self._camp_resources[self.camp][1]

    @stone.setter
    def stone(self, value: int) -> None:
        self._camp_resources[self.camp][1] = int(value)

    @property
    def ready_at(self) -> int:
        return max(self._ready_at_by.values(), default=0)

    @ready_at.setter
    def ready_at(self, value: int) -> None:
        self._ready_at_by.clear()
        if value:
            self._ready_at_by[0] = int(value)

    def resources_for(self, camp: int | None = None) -> tuple[int, int]:
        eff = self.camp if camp is None else camp
        pair = self._camp_resources.setdefault(eff, [0, 0])
        return (pair[0], pair[1])

    def set_resources_for(self, camp: int, wood: int, stone: int) -> None:
        self._camp_resources[camp] = [int(wood), int(stone)]

    def initial_frames(self, camp: int | None = None):
        wood, stone = self.resources_for(camp)
        frames=[wire.TeamWoodSyncCommand(wood).encode(),wire.TeamStoneSyncCommand(stone).encode()]
        for node in self.nodes.values():
            cost=int(node.target_base is not None and not node.resources_reserved)
            frames.append(wire.BuildingResourceRequirementCommand(node.npc.instance_id,cost,cost).encode())
            if node.progress > 0 and node.target_base is not None:
                frames.append(wire.BuildingProgressCommand(node.npc.instance_id,node.progress,PROGRESS_MAX).encode())
        return frames

    def _friendly(self,npc_id, camp: int | None = None):
        eff = self.camp if camp is None else camp
        node=self.nodes.get(npc_id)
        if node is None or node.npc.camp!=eff:
            raise ValueError('building is absent or belongs to another camp')
        return node

    @staticmethod
    def _near_building(pos, bld_pos, radius):
        return (
            math.hypot(pos[0] - bld_pos[0], pos[2] - bld_pos[2]) <= radius
            and abs(pos[1] - bld_pos[1]) <= 5.5
        )

    def deposit(self,npc_id,harvest,char_id,position,reachable,resource_id=None,actor_camp: int | None = None):
        eff_camp = self.camp if actor_camp is None else actor_camp
        node=self._friendly(npc_id, camp=eff_camp)
        carried=harvest.carried_for(char_id) if hasattr(harvest, 'carried_for') else harvest.carried
        resource=carried if resource_id is None else (
            carried if carried is not None and carried.obj_id==resource_id else harvest.ground.get(resource_id))
        if resource is None:raise ValueError('material is absent or already deposited')
        spec=WORLD_RESOURCES.get(resource.item_id)
        if spec is None:raise ValueError('only server-issued materials can be deposited')
        # Large profession buildings have wide footprints and raw ground Y without
        # actor clearance; check horizontal + vertical proximity directly so every
        # friendly building reliably accepts carried and thrown materials.
        if resource is carried:
            if not self._near_building(position,node.npc.position,7.5):
                raise ValueError('building is outside deposit reach')
        elif (not self._near_building(resource.position,node.npc.position,8.5)
              or math.dist(position,node.npc.position)>35):
            raise ValueError('thrown material is outside building reach')
        cur_wood, cur_stone = self.resources_for(eff_camp)
        wood=cur_wood+int(spec.item_subtype==1)
        stone=cur_stone+int(spec.item_subtype==2)
        frames=[encode_carry_clear(char_id) if resource is carried else encode_remove_non_character(resource.obj_id),
                wire.TeamWoodSyncCommand(wood).encode(),wire.TeamStoneSyncCommand(stone).encode()]
        # Encode every response before consuming anything. A repeated collision
        # then sees no material and cannot award resources twice.
        if resource is carried:
            if hasattr(harvest, 'set_carried'):
                harvest.set_carried(char_id, None)
            else:
                harvest.carried=None
        else:del harvest.ground[resource.obj_id]
        harvest._motion_origins.pop(resource.obj_id,None)
        self.set_resources_for(eff_camp, wood, stone)
        return frames

    def _resolve_portal_transition(self, node, map_id: int = 1, ground=None):
        """Use only scene-local shape names. Nearest entry and portal pairing are local policy."""
        if node.npc.base_id not in (17011, 17013, 17014):
            return None
        pos = node.npc.position
        paths = PORTAL_PATHS.get(map_id, ())
        name, exit_pos = None, None
        if paths:
            name, _, exit_pos = min(paths, key=lambda path: math.dist(pos, path[1]))
        partners = [n for n in self.nodes.values()
                    if n is not node and n.npc.base_id in (17011, 17013, 17014)
                    and (n.npc.base_id == 17014) == (node.npc.base_id == 17014)]
        if partners:
            # Keep custom destination pairs. Step outside the 2.4 m trigger
            # radius even for portals on the Z axis.
            partner = max(partners, key=lambda n: math.dist(pos, n.npc.position))
            x, y, z = partner.npc.position
            dx, dz = pos[0] - x, pos[2] - z
            length = math.hypot(dx, dz)
            if length < 1e-5:
                return None
            exit_pos = (x + 3.8 * dx / length, y, z + 3.8 * dz / length)
        if exit_pos is None:
            return None
        if ground is not None:
            x, y, z = exit_pos
            floor = ground.height_at(x, z, y, vertical_window=15.0)
            if floor is None:
                return None
            exit_pos = (x, float(floor), z)
        return name, 0, exit_pos

    def _use_portal(self, node, session, map_id, now_ms):
        cid = session.character.char_id
        if now_ms < self._portal_cooldown_at.get(cid, 0):
            return []
        route = self._resolve_portal_transition(node, map_id, session.ground)
        if route is None:
            return []
        name, direction, exit_pos = route
        frames = session.trigger_secret_passage(name, dir_flag=direction, exit_pos=exit_pos)
        if frames:
            self._portal_cooldown_at[cid] = now_ms + PORTAL_TELEPORT_COOLDOWN_MS
        return frames

    @staticmethod
    def _near_watchtower(pos, bld_pos, radius, *, max_dy: float = 10.5) -> bool:
        return (
            math.hypot(pos[0] - bld_pos[0], pos[2] - bld_pos[2]) <= radius
            and abs(pos[1] - bld_pos[1]) <= max_dy
        )

    @staticmethod
    def _award_watchtower_score(sessions, points: int) -> list[bytes]:
        if not sessions or points <= 0:
            return []
        try:
            from server.myhero_settlement_codec import PlayerBattleScoreCommand
            from server.myhero_battle_vfx_codec import encode_battle_player_stats
        except ModuleNotFoundError:
            from myhero_settlement_codec import PlayerBattleScoreCommand
            from myhero_battle_vfx_codec import encode_battle_player_stats
        frames: list[bytes] = []
        seen: set[int] = set()
        for sess in sessions:
            if sess is None or not hasattr(sess, 'character'):
                continue
            cid = sess.character.char_id
            if cid in seen:
                continue
            seen.add(cid)
            sw = getattr(sess, 'shared_world', None)
            if sw is not None:
                st = sw.ensure_player_stats(cid)
            else:
                st = getattr(sess, '_local_stats', None)
                if st is None:
                    st = {'kills': 0, 'deaths': 0, 'assists': 0, 'harvest': 0, 'build': 0, 'score': 0}
                    sess._local_stats = st
            st['score'] = int(st.get('score', 0)) + int(points)
            frames.append(PlayerBattleScoreCommand(cid, st['score']).encode())
            frames.append(
                encode_battle_player_stats(
                    cid,
                    kills=int(st.get('kills', 0)),
                    deaths=int(st.get('deaths', 0)),
                    assists=int(st.get('assists', 0)),
                    harvest_or_heal=int(st.get('harvest', 0)),
                    score=st['score'],
                )
            )
        return frames

    def _trigger_watchtower_door(
        self,
        node: Construction,
        sess,
        now_ms: int,
        *,
        gameplay: bool = True,
        always_ack: bool = False,
        explicit_trigger: bool = False,
    ) -> list[bytes]:
        """Teleport a friendly player entering the watchtower door up onto ``tashapoint`` and heal a small amount of HP."""
        import struct
        npc_id = node.npc.instance_id
        if sess is None:
            return [struct.pack('<BBI', 0x04, 0x65, npc_id)] if always_ack else []
        cid = sess.character.char_id
        cur_pos = sess.main_position_at(now_ms) if hasattr(sess, 'main_position_at') else getattr(sess, 'main_position', None)
        base_y = node.npc.position[1]
        # Never re-teleport a player who is already standing on top of the watchtower roof (+7.92m).
        if cur_pos is not None and cur_pos[1] >= base_y + 4.0:
            return [struct.pack('<BBI', 0x04, 0x65, npc_id)] if always_ack else []
        cooldown_until = self._watchtower_door_cooldown_at.get(cid, 0)
        if explicit_trigger:
            # Explicit native client C2S 04/1d / 04/2b door trigger uses a tight 800ms debounce so
            # walking back into the door right after jumping off never gets silently swallowed.
            last_fire = cooldown_until - WATCHTOWER_DOOR_TELEPORT_COOLDOWN_MS
            if cooldown_until > 0 and (now_ms - last_fire) < 800:
                return [struct.pack('<BBI', 0x04, 0x65, npc_id)] if always_ack else []
        elif now_ms < cooldown_until:
            return [struct.pack('<BBI', 0x04, 0x65, npc_id)] if always_ack else []
        self._watchtower_door_cooldown_at[cid] = now_ms + WATCHTOWER_DOOR_TELEPORT_COOLDOWN_MS
        try:
            from server.myhero_combat_codec import CharacterHpSyncFrame
            from server.myhero_respawn_codec import AddBuffFrame, FreshUserPosFrame
        except ModuleNotFoundError:
            from myhero_combat_codec import CharacterHpSyncFrame
            from myhero_respawn_codec import AddBuffFrame, FreshUserPosFrame
        frames: list[bytes] = []
        top_pos = watchtower_top_position(node)
        if top_pos is not None:
            sess.main_position = top_pos
            sess.main_motion = None
            # S2C 04/21 (FreshUserPosFrame) triggers MainPlayer::SetPosition2D -> PhysX raycast from Y=+100
            # straight down (0x10751610) onto cj_use_tashao_collision.mesh roof platform (+7.92m).
            frames.append(FreshUserPosFrame(cid, top_pos[0], top_pos[2]).encode())
        if getattr(sess, 'main_hp', 0) > 0 and sess.main_hp < getattr(sess, 'main_max_hp', sess.main_hp):
            sess.main_hp = min(sess.main_max_hp, sess.main_hp + WATCHTOWER_DOOR_HEAL_HP)
            frames.append(CharacterHpSyncFrame(cid, sess.main_max_hp, sess.main_hp).encode())
            if gameplay:
                frames.append(AddBuffFrame(cid, 3071, cid).encode())
        frames.append(struct.pack('<BBI', 0x04, 0x65, npc_id))
        return frames

    def _emit_watchtower_captured(self, node: Construction, new_camp: int, *, capturing_sessions=(), gameplay: bool = True) -> list[bytes]:
        import struct
        try:
            from server.myhero_outer_loop_codec import ChatSystemMessage
            from server.myhero_battle_vfx_codec import (
                EFFECT_BLUE_TOWER_DONE,
                EFFECT_RED_TOWER_DONE,
                EFFECT_TOWER_CAPTURE,
                encode_object_effect,
            )
        except ModuleNotFoundError:
            from myhero_outer_loop_codec import ChatSystemMessage
            from myhero_battle_vfx_codec import (
                EFFECT_BLUE_TOWER_DONE,
                EFFECT_RED_TOWER_DONE,
                EFFECT_TOWER_CAPTURE,
                encode_object_effect,
            )
        npc_id = node.npc.instance_id
        node.npc = replace(node.npc, camp=new_camp)
        node.capturing_camp = 0
        node.capture_progress = 1.0
        node.capture_rate = 0.0
        node.capture_state = 3
        frames = [
            encode_watchtower_occupy(npc_id, new_camp, 3, 1.0, 0.0),
            encode_npc_camp_update(npc_id, new_camp),
            struct.pack('<BBI', 0x04, 0x65, npc_id),
            ChatSystemMessage('哨塔已占领！').encode(),
        ]
        if gameplay:
            frames.append(encode_object_effect(2, npc_id, EFFECT_TOWER_CAPTURE))
            frames.append(
                encode_object_effect(
                    2, npc_id, EFFECT_RED_TOWER_DONE if new_camp == 2 else EFFECT_BLUE_TOWER_DONE
                )
            )
        frames.extend(self._award_watchtower_score(capturing_sessions, WATCHTOWER_CAPTURE_BONUS_SCORE))
        return frames

    def _advance_watchtower_capture(
        self,
        node: Construction,
        att_camp: int,
        capturing_sessions,
        now_ms: int,
        *,
        gameplay: bool = True,
        force_emit: bool = False,
    ) -> list[bytes]:
        """Advance native two-stage watchtower capture for ``att_camp`` (uncontested)."""
        npc_id = node.npc.instance_id
        frames: list[bytes] = []
        speed_mult = min(2.0, 1.0 + 0.35 * max(0, len(capturing_sessions) - 1))
        prev_state = node.capture_state
        prev_camp = node.capturing_camp or node.npc.camp
        prev_rate = node.capture_rate

        # Compute elapsed dt cleanly; first touch initializes timestamp without jumping progress.
        if node.capture_last_ms == 0 or (
            node.capture_state == 0 and node.npc.camp == 0 and node.capturing_camp == 0
        ):
            dt_ms = 0
            node.capture_last_ms = now_ms
            node.capture_score_ms = now_ms
        elif node.capture_state == 3 and node.npc.camp not in (0, att_camp):
            # First moment an enemy begins tearing down a captured enemy tower
            dt_ms = 0
            node.capture_last_ms = now_ms
            node.capture_score_ms = now_ms
        else:
            dt_ms = max(0, min(1000, now_ms - node.capture_last_ms))
            node.capture_last_ms = now_ms

        dt_sec = dt_ms / 1000.0
        state_transitioned = False

        # Phase A: Enemy-owned watchtower (camp != 0 and camp != att_camp) -> tear down stage 2 (1.0 -> 0.0)
        if node.npc.camp in (1, 2) and node.npc.camp != att_camp:
            old_camp = node.npc.camp
            teardown_rate = -WATCHTOWER_NEUTRALIZE_RISE_RATE * speed_mult
            if node.capture_state != 2 or node.capturing_camp != old_camp:
                node.capture_state = 2
                node.capturing_camp = old_camp
                node.capture_progress = 1.0
                node.capture_rate = teardown_rate
                state_transitioned = True
            else:
                node.capture_rate = teardown_rate
                node.capture_progress = max(0.0, node.capture_progress + teardown_rate * dt_sec)
            if node.capture_progress <= 0.0:
                # Neutralize camp -> BuildMat reverts to neutral & CollionForCamp closes old team's door!
                node.npc = replace(node.npc, camp=0)
                node.capture_state = 1
                node.capturing_camp = old_camp
                node.capture_progress = 1.0
                node.capture_rate = -WATCHTOWER_NEUTRALIZE_COLOR_RATE * speed_mult
                frames.append(encode_npc_camp_update(npc_id, 0))
                frames.append(encode_watchtower_occupy(npc_id, old_camp, 1, 1.0, node.capture_rate))
                node.capture_sync_ms = now_ms
                state_transitioned = True
        # Phase B: Neutral watchtower with opposing team's stage 1 color -> drain old color (progress -> 0.0)
        elif node.npc.camp == 0 and node.capture_state == 1 and node.capturing_camp not in (0, att_camp) and node.capture_progress > 0.0:
            drain_rate = -WATCHTOWER_NEUTRALIZE_COLOR_RATE * speed_mult
            node.capture_rate = drain_rate
            node.capture_progress = max(0.0, node.capture_progress + drain_rate * dt_sec)
            if node.capture_progress <= 0.0:
                node.capturing_camp = att_camp
                node.capture_state = 1
                node.capture_progress = 0.0
                node.capture_rate = WATCHTOWER_COLOR_FILL_RATE * speed_mult
                frames.append(encode_watchtower_occupy(npc_id, att_camp, 1, 0.0, node.capture_rate))
                node.capture_sync_ms = now_ms
                state_transitioned = True
        # Phase C: Neutral watchtower -> Stage 1 gradual team color fill (OccupyMesh 0.0 -> 1.0)
        elif node.npc.camp == 0 and node.capture_state in (0, 1):
            fill_rate = WATCHTOWER_COLOR_FILL_RATE * speed_mult
            if node.capture_state != 1 or node.capturing_camp != att_camp:
                node.capture_state = 1
                node.capturing_camp = att_camp
                node.capture_progress = 0.0
                node.capture_rate = fill_rate
                state_transitioned = True
            else:
                node.capture_rate = fill_rate
                node.capture_progress = min(1.0, node.capture_progress + fill_rate * dt_sec)
            if node.capture_progress >= 1.0:
                # Transition Stage 1 -> Stage 2: BuildMat flips to team color & "capture" anim begins!
                rise_rate = WATCHTOWER_BUILD_RISE_RATE * speed_mult
                node.capture_state = 2
                node.capturing_camp = att_camp
                node.capture_progress = 0.0
                node.capture_rate = rise_rate
                frames.append(encode_watchtower_occupy(npc_id, att_camp, 2, 0.0, rise_rate))
                node.capture_sync_ms = now_ms
                state_transitioned = True
        # Phase D: Stage 2 rising ("capture" anim 0.0 -> 1.0) -> Stage 3 fully captured team watchtower!
        elif node.npc.camp == 0 and node.capture_state == 2:
            if node.capturing_camp != att_camp:
                # Opposing team interrupted during neutral tower rise -> reverse rise first
                rev_rate = -WATCHTOWER_NEUTRALIZE_RISE_RATE * speed_mult
                node.capture_rate = rev_rate
                node.capture_progress = max(0.0, node.capture_progress + rev_rate * dt_sec)
                if node.capture_progress <= 0.0:
                    old_camp = node.capturing_camp
                    node.capture_state = 1
                    node.capture_progress = 1.0
                    node.capture_rate = -WATCHTOWER_NEUTRALIZE_COLOR_RATE * speed_mult
                    frames.append(encode_watchtower_occupy(npc_id, old_camp, 1, 1.0, node.capture_rate))
                    node.capture_sync_ms = now_ms
                    state_transitioned = True
            else:
                rise_rate = WATCHTOWER_BUILD_RISE_RATE * speed_mult
                node.capture_rate = rise_rate
                node.capture_progress = min(1.0, node.capture_progress + rise_rate * dt_sec)
                if node.capture_progress >= 1.0:
                    if capturing_sessions and now_ms - node.capture_score_ms >= WATCHTOWER_SCORE_INTERVAL_MS:
                        node.capture_score_ms = now_ms
                        frames.extend(self._award_watchtower_score(capturing_sessions, WATCHTOWER_CAPTURE_TICK_SCORE))
                    frames.extend(
                        self._emit_watchtower_captured(
                            node, att_camp, capturing_sessions=capturing_sessions, gameplay=gameplay
                        )
                    )
                    node.capture_sync_ms = now_ms
                    return frames

        # Periodic capture score tick (+1 every 1.0s while actively standing near watchtower)
        if capturing_sessions and now_ms - node.capture_score_ms >= WATCHTOWER_SCORE_INTERVAL_MS:
            node.capture_score_ms = now_ms
            frames.extend(self._award_watchtower_score(capturing_sessions, WATCHTOWER_CAPTURE_TICK_SCORE))

        # Emit S2C 04/32 on state/camp/rate change or periodic resync
        cur_camp = node.capturing_camp or node.npc.camp
        rate_changed = abs(node.capture_rate - prev_rate) > 1e-3
        if not state_transitioned and (
            force_emit
            or node.capture_state != prev_state
            or cur_camp != prev_camp
            or rate_changed
            or now_ms - node.capture_sync_ms >= WATCHTOWER_SYNC_INTERVAL_MS
        ):
            frames.append(
                encode_watchtower_occupy(
                    npc_id, cur_camp, node.capture_state, node.capture_progress, node.capture_rate
                )
            )
            node.capture_sync_ms = now_ms
        elif state_transitioned and not any(f[:2] == b'\x04\x32' for f in frames):
            frames.append(
                encode_watchtower_occupy(
                    npc_id, cur_camp, node.capture_state, node.capture_progress, node.capture_rate
                )
            )
            node.capture_sync_ms = now_ms
        return frames

    def capture_watchtower(self, npc_id, char_id, position, actor_camp: int | None = None, *, now_ms: int | None = None, map_id: int = 1, gameplay: bool = True, session=None, trigger_cmd: int = 0x1d):
        """Interact with watchtowers (12000..12002), castle gates (17007..17010),
        retractable bridges (18000/18002), or secret passages/wells (17011..17014).

        Watchtowers use the native two-stage ``S2C 04/32`` capture flow (Stage 1 OccupyMesh
        gradual color fill -> Stage 2 BuildMat flip & capture rise -> Stage 3 captured) and
        teleport friendly players who enter the watchtower door up onto ``tashapoint`` with a
        small HP heal. NeutralTower (12002) opens its door to both camps on C2S 04/2b.
        """
        import struct
        import time as _time
        eff_camp = self.camp if actor_camp is None else actor_camp
        ts = int(_time.monotonic() * 1000) if now_ms is None else int(now_ms)
        try:
            from server.myhero_outer_loop_codec import ChatSystemMessage
            from server.myhero_map_mechanisms import (
                BRIDGE_TOGGLE_PAIRS,
                CASTLE_GATE_TOGGLE_PAIRS,
                PASSAGE_NPC_IDS,
            )
        except ModuleNotFoundError:
            from myhero_outer_loop_codec import ChatSystemMessage
            from myhero_map_mechanisms import (
                BRIDGE_TOGGLE_PAIRS,
                CASTLE_GATE_TOGGLE_PAIRS,
                PASSAGE_NPC_IDS,
            )
        node = self.nodes.get(npc_id)
        if node is None:
            return []
        base_id = node.npc.base_id
        if base_id in WATCHTOWER_BASE_IDS:
            if not self._near_watchtower(position, node.npc.position, WATCHTOWER_CAPTURE_RADIUS):
                raise ValueError('watchtower is outside interaction reach')
            if (node.npc.camp == eff_camp and node.capture_state in (0, 3)) or (
                base_id == 12002 and node.npc.camp == 0 and trigger_cmd == 0x2b
            ):
                # Friendly captured watchtower (or camp-free NeutralTower 12002) door trigger -> teleport to tower top + small HP heal!
                return self._trigger_watchtower_door(
                    node, session, ts, gameplay=gameplay, always_ack=True, explicit_trigger=True
                )
            cap_sessions = (session,) if session is not None else ()
            frames = self._advance_watchtower_capture(
                node, eff_camp, cap_sessions, ts, gameplay=gameplay, force_emit=True
            )
            if not any(f[:2] == b'\x04\x65' for f in frames):
                frames.append(struct.pack('<BBI', 0x04, 0x65, npc_id))
            return frames
        if base_id in CASTLE_GATE_TOGGLE_PAIRS or base_id in BRIDGE_TOGGLE_PAIRS:
            if node.npc.camp not in (0, eff_camp):
                raise ValueError('mechanism belongs to opposing camp')
            if not self._near_building(position, node.npc.position, 9.5):
                raise ValueError('gate or bridge is outside interaction reach')
            if base_id in CASTLE_GATE_TOGGLE_PAIRS:
                next_base = CASTLE_GATE_TOGGLE_PAIRS[base_id]
                label = '城堡大门已开启！' if next_base in (17009, 17010) else '城堡大门已关闭！'
            else:
                next_base = BRIDGE_TOGGLE_PAIRS[base_id]
                label = '伸缩桥已展开！' if next_base == 18000 else '伸缩桥已收起！'
            old_id = node.npc.instance_id
            new_id = self._next_id
            while new_id in self._reserved:
                new_id += 1
            self._reserved.add(new_id)
            self._next_id = new_id + 1
            replacement = replace(node.npc, instance_id=new_id, base_id=next_base)
            frames = [
                encode_remove_scene_npc(old_id),
                replacement.spawn_frame(),
                NpcHpUpdate(new_id, replacement.initial_hp or 100).encode(),
                ChatSystemMessage(label).encode(),
            ]
            if base_id in BRIDGE_TOGGLE_PAIRS:
                frames.append(encode_telescopic_bridge_state(new_id, next_base == 18000))
            del self.nodes[old_id]
            node.npc = replacement
            node.target_base = UPGRADES.get(next_base)
            self.nodes[new_id] = node
            return frames
        if base_id in PASSAGE_NPC_IDS:
            # Native client sends C2S 04/2b every frame while overlapping a portal;
            # silently ignore duplicate frames during the 3s post-teleport cooldown.
            if ts < self._portal_cooldown_at.get(char_id, 0):
                return []
            if not self._near_building(position, node.npc.position, 9.5):
                raise ValueError('secret passage is outside interaction reach')
            if session is None:
                return []
            frames = self._use_portal(node, session, map_id, ts)
            if frames:
                frames.append(ChatSystemMessage('\u5df2\u8fdb\u5165\u5bc6\u9053\u4f20\u9001\uff01').encode())
            return frames
        return []

    def poll_watchtowers(self, sessions, now_ms: int, *, gameplay: bool = True, map_id: int = 1) -> list[bytes]:
        """Tick native two-stage watchtower capture (color fill + score + rise + camp flip),
        friendly watchtower door teleport to tower top + small HP heal, friendly aura healing,
        and proximity portal teleportation for all living sessions in the match."""
        frames: list[bytes] = []
        living = [
            (sess, sess.main_position_at(now_ms))
            for sess in sessions
            if getattr(sess, 'active', False) and not getattr(sess, 'closed', True) and getattr(sess, 'main_hp', 0) > 0
        ]
        if not living:
            return frames
        try:
            from server.myhero_combat_codec import CharacterHpSyncFrame
            from server.myhero_respawn_codec import AddBuffFrame, FreshUserPosFrame
        except ModuleNotFoundError:
            from myhero_combat_codec import CharacterHpSyncFrame
            from myhero_respawn_codec import AddBuffFrame, FreshUserPosFrame

        # 1) Watchtower native capture + score + friendly door-to-top teleport + healing
        for npc_id, node in tuple(self.nodes.items()):
            if node.npc.base_id not in WATCHTOWER_BASE_IDS:
                continue
            near_by_camp: dict[int, list] = {1: [], 2: []}
            door_pos = watchtower_door_position(node)
            base_y = node.npc.position[1]
            for sess, pos in living:
                if self._near_watchtower(pos, node.npc.position, WATCHTOWER_CAPTURE_RADIUS):
                    if sess.camp in (1, 2):
                        near_by_camp[sess.camp].append(sess)
                    door_allowed = (node.npc.camp == sess.camp and node.capture_state in (0, 3)) or (
                        node.npc.base_id == 12002 and node.npc.camp == 0
                    )
                    if door_allowed:
                        # Ground-level watchtower door proximity fallback (tight grounded check so jumping off
                        # the tower roof in mid-air never triggers a spurious re-teleport or door cooldown).
                        if (
                            abs(pos[1] - base_y) <= 1.25
                            and math.hypot(pos[0] - door_pos[0], pos[2] - door_pos[2]) <= min(1.25, WATCHTOWER_DOOR_RADIUS)
                        ):
                            frames.extend(
                                self._trigger_watchtower_door(
                                    node, sess, now_ms, gameplay=gameplay, always_ack=False, explicit_trigger=False
                                )
                            )
                    if node.npc.camp == sess.camp and node.capture_state in (0, 3):
                        # Friendly watchtower healing aura within WATCHTOWER_HEAL_RADIUS (8.0m, ground or top)
                        if (
                            self._near_watchtower(pos, node.npc.position, WATCHTOWER_HEAL_RADIUS)
                            and sess.main_hp < sess.main_max_hp
                        ):
                            cid = sess.character.char_id
                            if now_ms >= self._watchtower_heal_at.get(cid, 0):
                                self._watchtower_heal_at[cid] = now_ms + WATCHTOWER_HEAL_INTERVAL_MS
                                sess.main_hp = min(sess.main_max_hp, sess.main_hp + WATCHTOWER_HEAL_PER_SEC)
                                frames.append(CharacterHpSyncFrame(cid, sess.main_max_hp, sess.main_hp).encode())
                                if gameplay:
                                    frames.append(AddBuffFrame(cid, 3071, cid).encode())

            near_camps = {c for c, sl in near_by_camp.items() if sl}
            attacking_camps = {c for c in near_camps if c != node.npc.camp}
            defending = node.npc.camp in near_camps

            if len(attacking_camps) == 1 and not defending:
                att_camp = next(iter(attacking_camps))
                frames.extend(
                    self._advance_watchtower_capture(
                        node, att_camp, near_by_camp[att_camp], now_ms, gameplay=gameplay
                    )
                )
            elif attacking_camps and (defending or len(attacking_camps) > 1):
                # Contested: hold progress in place with rate = 0.0 (NEVER flip stage to 2!)
                node.capture_last_ms = now_ms
                if node.capture_state in (1, 2) and abs(node.capture_rate) > 1e-4:
                    node.capture_rate = 0.0
                    eff_camp = node.capturing_camp or node.npc.camp
                    frames.append(
                        encode_watchtower_occupy(npc_id, eff_camp, node.capture_state, node.capture_progress, 0.0)
                    )
                    node.capture_sync_ms = now_ms
            elif node.npc.camp == 0 and node.capture_state == 2 and node.capturing_camp in (1, 2) and not attacking_camps:
                # Stage 2 rise (already 100% colored) completes smoothly into Stage 3 when uncontested
                dt_ms = max(0, min(1000, now_ms - node.capture_last_ms))
                node.capture_last_ms = now_ms
                node.capture_rate = WATCHTOWER_BUILD_RISE_RATE
                node.capture_progress = min(1.0, node.capture_progress + WATCHTOWER_BUILD_RISE_RATE * (dt_ms / 1000.0))
                if node.capture_progress >= 1.0:
                    frames.extend(
                        self._emit_watchtower_captured(
                            node, node.capturing_camp, capturing_sessions=near_by_camp[node.capturing_camp], gameplay=gameplay
                        )
                    )
                    node.capture_sync_ms = now_ms
            elif node.npc.camp in (1, 2) and node.capture_state == 2 and not attacking_camps:
                # Interrupted enemy teardown on an owned watchtower -> restore back to Stage 3 cleanly
                dt_ms = max(0, min(1000, now_ms - node.capture_last_ms))
                node.capture_last_ms = now_ms
                node.capture_rate = WATCHTOWER_BUILD_RISE_RATE
                node.capture_progress = min(1.0, node.capture_progress + WATCHTOWER_BUILD_RISE_RATE * (dt_ms / 1000.0))
                if node.capture_progress >= 1.0:
                    node.capture_state = 3
                    node.capturing_camp = 0
                    node.capture_progress = 1.0
                    node.capture_rate = 0.0
                    frames.append(encode_watchtower_occupy(npc_id, node.npc.camp, 3, 1.0, 0.0))
                    node.capture_sync_ms = now_ms
                elif now_ms - node.capture_sync_ms >= WATCHTOWER_SYNC_INTERVAL_MS:
                    frames.append(encode_watchtower_occupy(npc_id, node.npc.camp, 2, node.capture_progress, node.capture_rate))
                    node.capture_sync_ms = now_ms
            elif node.npc.camp == 0 and node.capture_state == 1 and node.capture_progress > 0.0 and not near_camps:
                # Abandoned mid-color-fill: smoothly drain OccupyMesh back to neutral (stage 0)
                if now_ms - node.capture_last_ms >= 500:
                    dt_ms = max(0, min(1000, now_ms - node.capture_last_ms))
                    node.capture_last_ms = now_ms
                    old_camp = node.capturing_camp or node.npc.camp
                    prev_rate = node.capture_rate
                    node.capture_rate = -WATCHTOWER_DECAY_RATE
                    node.capture_progress = max(0.0, node.capture_progress - WATCHTOWER_DECAY_RATE * (dt_ms / 1000.0))
                    if node.capture_progress <= 0.0:
                        node.capturing_camp = 0
                        node.capture_progress = 0.0
                        node.capture_rate = 0.0
                        node.capture_state = 0
                        frames.append(encode_watchtower_occupy(npc_id, 0, 0, 0.0, 0.0))
                        node.capture_sync_ms = now_ms
                    elif abs(prev_rate - node.capture_rate) > 1e-3 or now_ms - node.capture_sync_ms >= WATCHTOWER_SYNC_INTERVAL_MS:
                        frames.append(encode_watchtower_occupy(npc_id, old_camp, 1, node.capture_progress, node.capture_rate))
                        node.capture_sync_ms = now_ms

        # 2) Proximity portal/secret-passage teleportation (NpcBase 17014 neutral portals / 17011 open wells)
        for npc_id, node in tuple(self.nodes.items()):
            if node.npc.base_id not in (17011, 17013, 17014):
                continue
            for sess, pos in living:
                cid = sess.character.char_id
                if now_ms < self._portal_cooldown_at.get(cid, 0):
                    continue
                if math.hypot(pos[0] - node.npc.position[0], pos[2] - node.npc.position[2]) <= 2.4 and abs(pos[1] - node.npc.position[1]) <= 3.5:
                    frames.extend(self._use_portal(node, sess, map_id, now_ms))
        return frames

    def strike(self,char_id,loadout,request,position,now,reachable,carrying=False,actor_camp: int | None = None):
        eff_camp = self.camp if actor_camp is None else actor_camp
        if (loadout.profession_id!=2 or loadout.profession_level!=1 or loadout.weapon_item_id!=10
                or request.skill_id!=15 or request.skill_level!=1 or carrying):
            raise ValueError('construction requires a free-handed level-one worker')
        if (not all(math.isfinite(v) for v in (request.origin_x,request.origin_z))
                or math.hypot(request.origin_x-position[0],request.origin_z-position[2])>5.0
                or len(request.targets)!=1 or request.targets[0].actor_kind!=2):
            raise ValueError('invalid construction origin or target')
        node=self._friendly(request.targets[0].target_id, camp=eff_camp)
        skill=get_skill_level(15,request.skill_level)
        if node.target_base is None:raise ValueError('building has no remaining upgrade')
        if not self._near_building(position,node.npc.position,max(7.5, skill.attack_radius)):
            raise ValueError('building is outside worker reach')
        ready_at = self._ready_at_by.get(char_id, self._ready_at_by.get(0, 0))
        if now<ready_at:return []
        cur_wood, cur_stone = self.resources_for(eff_camp)
        if not node.resources_reserved and (cur_wood<1 or cur_stone<1):
            raise ValueError('team needs one wood and one ore for this local upgrade')
        progress=node.progress+1
        wood=cur_wood-int(not node.resources_reserved)
        stone=cur_stone-int(not node.resources_reserved)
        frames=[build_attack_result(char_id,15,(node.npc.instance_id,),defender_kind=2,
                    origin=(position[0],position[2])).encode(),
                wire.TeamWoodSyncCommand(wood).encode(),wire.TeamStoneSyncCommand(stone).encode(),
                wire.BuildingResourceRequirementCommand(node.npc.instance_id,0,0).encode(),
                wire.BuildingProgressCommand(node.npc.instance_id,progress,PROGRESS_MAX).encode()]
        replacement=None
        if progress==PROGRESS_MAX:
            new_id=self._next_id
            while new_id in self._reserved:new_id+=1
            if new_id>0xffffffff:raise ValueError('building object IDs exhausted')
            replacement=replace(node.npc,instance_id=new_id,base_id=node.target_base)
            frames.extend([encode_remove_scene_npc(node.npc.instance_id),replacement.spawn_frame(),
                           NpcHpUpdate(new_id,replacement.initial_hp or 100).encode(),
                           wire.BuildingResourceRequirementCommand(new_id,0,0).encode(),
                           wire.BuildingProgressCommand(new_id,0,0).encode()])
        self.set_resources_for(eff_camp, wood, stone)
        self._ready_at_by[char_id]=now+skill.cold_time_ms
        node.progress=progress
        node.resources_reserved=True
        if replacement is not None:
            del self.nodes[node.npc.instance_id]
            node.npc=replacement
            node.target_base=None
            self.nodes[replacement.instance_id]=node
            self._reserved.add(replacement.instance_id)
            self._next_id=replacement.instance_id+1
        return frames

    def close(self):
        self.nodes.clear()
        self._camp_resources = {1: [0, 0], 2: [0, 0]}
        self._ready_at_by.clear()
