"""Session-local profession weapon stock on existing native building locators."""
from dataclasses import dataclass
import math
try:
    from server.myhero_profession_weapons import NPC_WEAPON_ITEMS
    from server.myhero_world_pickup_codec import encode_add_non_character,encode_attach_building_weapon,encode_remove_non_character
except ModuleNotFoundError:
    from myhero_profession_weapons import NPC_WEAPON_ITEMS
    from myhero_world_pickup_codec import encode_add_non_character,encode_attach_building_weapon,encode_remove_non_character

REFRESH_MS=15000  # Local supply interval; not recovered original production speed.

# Exact native local (x, z) Produce helper offsets extracted from each profession
# building's original .osm sub-scene (native_building_produce_points.json):
NATIVE_BUILDING_PRODUCE_OFFSETS: dict[int, tuple[float, float]] = {
    11000: (0.159, 5.263),   # cj_use_caijizhe.osm
    11001: (0.159, 5.263),   # cj_use_baopozhuanjia.osm
    11002: (-0.033, 5.487),  # cj_use_dayuansushi.osm
    11003: (0.082, 4.756),   # cj_use_yuansushengzhe.osm
    11004: (0.003, 4.500),   # cj_use_jisi.osm
    11005: (0.000, 4.492),   # cj_use_heianjisi.osm
    11006: (0.000, 4.318),   # cj_use_lieshazhe.osm
    11007: (0.882, 5.708),   # cj_use_shensheshou.osm
    11008: (0.001, 5.661),   # cj_use_shouweizhe.osm
    11009: (-0.092, 4.364),  # cj_use_anyingshouwei.osm
}


@dataclass(frozen=True)
class Stock:
    obj_id:int
    npc_id:int
    item_id:int
    camp:int


class FactoryRuntime:
    def __init__(self,session):
        self.session=session
        self.stock={}
        self.due={}
        self.next_id=0x54000000

    def is_factory_weapon(self, obj_id):
        return any(v.obj_id == obj_id for v in self.stock.values())

    def validate_pickup(self,obj_id, actor_camp: int | None = None):
        # Native rule: profession weapons produced by either team's buildings can
        # be picked up by players of any camp (cross-camp pickup allowed).
        _ = (obj_id, actor_camp)

    def existing_spawn_frames(self) -> list[bytes]:
        frames: list[bytes] = []
        for npc_id, stock in self.stock.items():
            weapon = self.session.ground_weapons.get(stock.obj_id)
            if weapon is not None:
                frames.append(weapon[2])
                frames.append(encode_attach_building_weapon(stock.obj_id, npc_id))
        return frames

    def picked_up(self,obj_id,now):
        for npc_id,item in tuple(self.stock.items()):
            if item.obj_id==obj_id:
                del self.stock[npc_id]
                self.due[npc_id]=now+REFRESH_MS
                return True
        return False

    def _front_position(self, npc):
        """Place factory weapon at the building's native .osm Produce point on walkable ground."""
        x, y, z = npc.position
        ground = self.session.ground
        # Orient building local +Z toward the open center lane (z=0): z < 0 -> +Z, z >= 0 -> -Z.
        sign_z = 1.0 if z < 0 else -1.0
        px, pz = NATIVE_BUILDING_PRODUCE_OFFSETS.get(npc.base_id, (0.0, 4.5))
        dz_lane = 3.5 * sign_z
        dx_lane = 3.5 if x < 0 else -3.5
        ref_y = y + getattr(ground, 'offset', 0.0)
        if npc.yaw is None:
            produce = (px * sign_z, pz * sign_z)
        else:
            c, s = math.cos(npc.yaw), math.sin(npc.yaw)
            produce = (px * c + pz * s, -px * s + pz * c)
        candidates = (
            produce,
            (0.0, dz_lane),
            (dx_lane, 0.0),
            (dx_lane * 0.7, dz_lane * 0.7),
            (dx_lane * 1.4, 0.0),
            (0.0, -dz_lane),
            (-dx_lane, 0.0),
        )
        for ox, oz in candidates:
            fx, fz = x + ox, z + oz
            hy = ground.height_at(fx, fz, ref_y, vertical_window=4.0)
            if hy is not None:
                return (fx, hy, fz)
        return (x, ref_y, z)

    def sync(self,now):
        nodes=self.session.construction.nodes
        frames=[]
        removed=[]
        for npc_id,stock in self.stock.items():
            if npc_id not in nodes:
                frames.append(encode_remove_non_character(stock.obj_id));removed.append((npc_id,stock.obj_id))
        additions=[]
        next_id=self.next_id
        used=set(self.session.ground_weapons)|set(nodes)|{self.session.character.char_id,self.session.bot_id}
        for npc_id,node in nodes.items():
            item_id=NPC_WEAPON_ITEMS.get(node.npc.base_id)
            if item_id is None or npc_id in self.stock or now<self.due.get(npc_id,0):continue
            while next_id in used:next_id+=1
            if next_id>0xffffffff:raise ValueError('factory weapon IDs exhausted')
            npc=node.npc
            spawn_pos=self._front_position(npc)
            spawn=encode_add_non_character(next_id,item_id,spawn_pos[0],spawn_pos[2],
                unknown_flag_02=1,camp_type=0)
            attach=encode_attach_building_weapon(next_id,npc_id)
            frames.extend((spawn,attach))
            additions.append((Stock(next_id,npc_id,item_id,npc.camp),(item_id,spawn_pos,spawn)))
            used.add(next_id);next_id+=1
        # All wire construction precedes state changes.
        for npc_id,obj_id in removed:
            del self.stock[npc_id];self.session.ground_weapons.pop(obj_id,None)
        for item,weapon in additions:
            self.stock[item.npc_id]=item
            self.session.ground_weapons[item.obj_id]=weapon
            self.due.pop(item.npc_id,None)
        self.due={k:v for k,v in self.due.items() if k in nodes}
        self.next_id=next_id
        return frames

    def close(self):
        self.stock.clear();self.due.clear()
