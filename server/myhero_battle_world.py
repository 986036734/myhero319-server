"""Validated opt-in map NPC initialization; layout never edits account data.

Placement and wire values must be supplied explicitly. The codec establishes
the packet shape; a disabled draft or incomplete spawn profile cannot silently
become the live map. Original placement is not inferred from model availability.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path

try:
    from server.myhero_scene_npc_codec import encode_add_scene_npc, require_npc_base, NpcHpUpdate
except ModuleNotFoundError:
    from myhero_scene_npc_codec import encode_add_scene_npc, require_npc_base, NpcHpUpdate

WIRE_FIELDS = ('unknown_byte_02', 'unknown_f32_12', 'unknown_u32_16',
               'unknown_u32_1a', 'unknown_u32_1e')


# Native harvestable trees (20000/20006/20008 + stumps 20001/20007/20009) and ore
# deposits (20002..20005) are neutral / camp-free so workers of ANY team can harvest & carry them.
CAMP_FREE_RESOURCE_BASE_IDS = frozenset({20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009})


@dataclass(frozen=True)
class WorldNpc:
    instance_id: int
    base_id: int
    camp: int
    position: tuple[float, float, float]
    wire_values: tuple
    kind: str
    initial_hp: int | None = None

    yaw: float | None = None

    def __post_init__(self):
        if self.yaw is not None and (type(self.yaw) not in (int, float) or not math.isfinite(self.yaw)):
            raise ValueError("layout yaw must be finite")

    def spawn_frame(self):
        wire_camp = 0 if self.base_id in CAMP_FREE_RESOURCE_BASE_IDS else self.camp
        kwargs = dict(zip(WIRE_FIELDS, self.wire_values))
        if (
            self.initial_hp is not None
            and self.initial_hp > 0
            and kwargs.get('unknown_u32_1a', 0) == 0
            and kwargs.get('unknown_u32_1e', 0) == 0
        ):
            # S2C 04/05 offsets +0x1a (hp) and +0x1e (max_hp) at EngineCore.dll 0x101e3028/0x101e3034;
            # setting real max_hp prevents SceneObject::SetHp (0x1028ddea) from taking the hp>=0 full-HP branch.
            kwargs['unknown_u32_1a'] = int(self.initial_hp)
            kwargs['unknown_u32_1e'] = int(self.initial_hp)
        return encode_add_scene_npc(self.instance_id, self.base_id, wire_camp,
            self.position[0], self.position[2], require_known_base=True,
            **kwargs)


@dataclass(frozen=True)
class BattleWorldLayout:
    map_id: int
    objects: tuple[WorldNpc, ...]
    policy: str
    source_sha256: str

    @classmethod
    def load(cls, path, collision_path):
        raw=Path(path).read_bytes()
        if len(raw)>1024*1024:raise ValueError('world layout is too large')
        data=json.loads(raw)
        if (data.get('schema_version')!=1 or data.get('enabled') is not True
                or type(data.get('map_id')) is not int or data['map_id'] not in (1,501)
                or data.get('scene')!='miwusenlin.osm'
                or data.get('requires_npc_protocol_verification') is not False):
            raise ValueError('world layout is disabled or does not match the supported map')
        if data.get('collision_sha256')!=hashlib.sha256(Path(collision_path).read_bytes()).hexdigest():
            raise ValueError('world collision identity does not match')
        if not isinstance(data.get('policy'),str) or not data['policy']:
            raise ValueError('world placement policy must be explicit')
        values=data.get('objects')
        allow_empty=data['policy'].startswith('EMPTY_')
        if not isinstance(values,list) or not ((0 if allow_empty else 1)<=len(values)<=256):
            raise ValueError('world must contain 1..256 NPC objects')
        defaults=data.get('spawn_wire_fields',{})
        if not isinstance(defaults,dict):raise ValueError('spawn fields must be an object')
        objects=[]; ids=set()
        for value in values:
            if not isinstance(value,dict):raise ValueError('world object must be an object')
            override=value.get('spawn_wire_fields',{})
            if not isinstance(override,dict):raise ValueError('spawn fields must be an object')
            fields=dict(defaults,**override)
            if set(fields)!=set(WIRE_FIELDS):
                raise ValueError('every unlabelled spawn field must be supplied explicitly')
            # Layout orientation is local metadata. The wire scalar at +0x12
            # reaches the movement-speed setter (EngineCore 0x1028e180).
            yaw = value.get('yaw')
            position=value.get('position')
            if (not isinstance(position,list) or len(position)!=3 or
                    any(type(v) not in (int,float) or not math.isfinite(v) or abs(v)>32768
                        for v in position)):
                raise ValueError('world position must contain three bounded finite coordinates')
            camp=value.get('camp')
            if type(camp) is not int or camp not in (0,1,2):
                raise ValueError('world camp must be none, blue or red')
            hp=value.get('initial_hp')
            if hp is not None and (type(hp) is not int or not 1<=hp<=0xffffffff):
                raise ValueError('initial NPC HP must be a positive u32')
            npc=WorldNpc(value['instance_id'],value['base_npc_id'],camp,tuple(position),
                         tuple(fields[k] for k in WIRE_FIELDS),str(value.get('kind','npc')),hp,yaw)
            require_npc_base(npc.base_id)
            npc.spawn_frame()  # Validate integer widths and all finite wire values before startup.
            if npc.instance_id in ids:raise ValueError('world NPC instance ids must be unique')
            ids.add(npc.instance_id); objects.append(npc)
        return cls(data['map_id'],tuple(objects),data['policy'],hashlib.sha256(raw).hexdigest())

    def spawn_frames(self, *, map_id, actor_ids):
        if map_id!=self.map_id:raise ValueError('world layout belongs to another battle map')
        if set(actor_ids)&{n.instance_id for n in self.objects}:
            raise ValueError('world instance ids overlap player ids')
        frames=[]
        for npc in self.objects:
            frames.append(npc.spawn_frame())
            if npc.initial_hp is not None:
                frames.append(NpcHpUpdate(npc.instance_id,npc.initial_hp).encode())
        return frames
