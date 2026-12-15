"""Map-specific water state; native speed updates, never respawn packets.

Geometry comes from the original scene. The slowdown factor is explicit local
compatibility policy, with separate native acceptance required for each map.
"""
from dataclasses import dataclass
import json
from pathlib import Path

try:
    from server.myhero_terrain_codec import WaterSurface, WadingPolicy, WadingTracker, plan_wading_transition
except ModuleNotFoundError:
    from myhero_terrain_codec import WaterSurface, WadingPolicy, WadingTracker, plan_wading_transition


@dataclass(frozen=True)
class MapEnvironment:
    map_ids: tuple[int, ...]
    scene: str
    surfaces: tuple[WaterSurface, ...]
    policy: WadingPolicy

    @classmethod
    def load(cls, path, *, allow_candidate: bool = False):
        raw=Path(path).read_bytes()
        if len(raw)>8*1024*1024:raise ValueError('environment file exceeds 8 MiB')
        data=json.loads(raw.decode('utf-8-sig'))
        if data.get('schema_version')!=1:
            raise ValueError('environment must be explicitly enabled')
        if not allow_candidate and data.get('enabled') is not True:
            raise ValueError('environment must be explicitly enabled')
        ids=data.get('map_ids')
        if (not isinstance(ids,list) or not ids
                or any(type(i) is not int or not 1<=i<=65535 for i in ids)
                or len(set(ids))!=len(ids)):
            raise ValueError('environment requires distinct nonzero map IDs')
        scene=data.get('scene')
        if not isinstance(scene,str) or not scene.lower().endswith('.osm'):
            raise ValueError('environment requires a scene filename')
        policy=data.get('speed_policy')
        if not isinstance(policy,dict) or policy.get('kind')!='local_compatibility':
            raise ValueError('environment speed policy must be explicit')
        settings=WadingPolicy(**{k:v for k,v in policy.items() if k!='kind'})
        water=data.get('water_surfaces')
        if not isinstance(water,list) or not 1<=len(water)<=64:
            raise ValueError('environment requires 1..64 reviewed water surfaces')
        surfaces=[]
        for item in water:
            triangles=item['world_triangles']
            if not 1<=len(triangles)<=20000:raise ValueError('water triangle count exceeds bounds')
            surfaces.append(WaterSurface.from_triangles(triangles))
        return cls(tuple(ids),scene,tuple(surfaces),settings)

    def actor(self, map_id, char_id, base_speed, *, clearance):
        if map_id not in self.map_ids:raise ValueError('environment does not match the battle map')
        return WaterActorState(char_id,base_speed,
            tuple(WadingTracker(s,clearance=clearance,policy=self.policy) for s in self.surfaces),self.policy)


class WaterActorState:
    def __init__(self, char_id, base_speed, trackers, policy):
        # Validate the ID and base speed before a session is accepted.
        plan_wading_transition(char_id,entering=False,base_speed=base_speed,policy=policy)
        self.char_id,self.base_speed,self.trackers,self.policy=char_id,base_speed,trackers,policy
        self.inside=False

    @property
    def speed(self):
        return self.policy.effective_speed(self.base_speed) if self.inside else self.base_speed

    def observe(self, position):
        # Evaluate every surface, including when another surface is already wet.
        states=[tracker.observe(position).inside for tracker in self.trackers]
        inside=any(states)
        if inside==self.inside:return ()
        self.inside=inside
        return plan_wading_transition(self.char_id,entering=inside,
            base_speed=self.base_speed,policy=self.policy)

    def reset(self):
        frames=plan_wading_transition(self.char_id,entering=False,
            base_speed=self.base_speed,policy=self.policy) if self.inside else ()
        self.trackers=tuple(WadingTracker(t.surface,clearance=t.clearance,policy=t.policy)
                            for t in self.trackers)
        self.inside=False
        return frames
