"""Derive provisional multiplayer starts from the verified local 3.19 world meshes."""
import json
import math
from pathlib import Path
import xml.etree.ElementTree as ET

import numpy as np

from server.myhero_319_rooms import Catalog319, choices
from server.myhero_ground import BattleGround
from tools.preview_myhero_square_scene import mesh, rotation, vector

ROOT = Path(__file__).resolve().parents[1]
MAPS = ROOT / 'artifacts/myhero_319_baseline/resource/Map'
OUTPUT = ROOT / 'artifacts/runtime_319/scene_starts.json'

# Local search hints only, not recovered operator coordinates. XYZ near the two
# thrones, the previous trial area, or the initial pathline point for races.
HINTS = {
    'huangjincheng': (60, 11, -33), 'miwusenlin': (40, 12, 0),
    'longqundao': (45, 27, 32), 'longbandao': (45, 27, 32),
    'jixiedao': (17, 34, -17), 'jumozhicheng': (78, 34, -50),
    'jurenchufang': (112, 53, -55), 'yingzhigu': (140, 15, -45),
    'zhimengdao': (12, 61, 0), 'jingjichang': (10, 3, 0),
    'bingxuejingjichang': (10, 4, 0), 'dangaoshengyan': (10, -7, 0),
    'jiangshisenlin': (10, 10, 0), 'paoku': (-112, 15, 70), 'rainbow': (-13, -3, 63),
}


def ground_for(name):
    source = next(MAPS.rglob(name+'.osm'))
    triangles = []
    for ent in ET.parse(source).findall('./entities/entity'):
        if not any(p.get('Type') == 'SceneCollision' for p in ent.findall('./properties/property')):
            continue
        path = (source.parent / ent.get('filename')).resolve(strict=True)
        if source.parent.resolve() not in path.parents:
            raise ValueError('unexpected scene path')
        for section in mesh(path.read_bytes()):
            if section['operation'] != 4:
                raise ValueError('unexpected mesh topology')
            scaled = np.asarray(section['geometry']['position']) * vector(ent.find('scale'), (1,1,1))
            world = scaled @ rotation(ent.find('rotation')).T + vector(ent.find('position'), (0,0,0))
            triangles.extend(world[section['indices'].reshape(-1,3)].tolist())
    return BattleGround(triangles, actor_height_offset=1.44)


def starts(name, count, race):
    ground = ground_for(name)
    x,y,z = HINTS[name]
    points = []
    offsets = sorted(((dx,dz) for dx in range(-22,23) for dz in range(-22,23)),
                     key=lambda v: v[0]**2+v[1]**2)
    for i in range(count):
        anchor = x if race or i % 2 else -x
        for dx,dz in offsets:
            px,pz = anchor+dx,z+dz
            if any(math.hypot(px-qx,pz-qz)<2 for qx,_,qz in points):
                continue
            h = ground.height_at(px,pz,y,vertical_window=5)
            if h is None:
                continue
            point = (px,h,pz)
            if all(ground.walk_step(point,px+a,pz+b) is not None
                   for a,b in ((.55,0),(-.55,0),(0,.55),(0,-.55))):
                points.append(point)
                break
        else:
            raise ValueError(f'{name} has only {len(points)} supported starts')
    return points


def build():
    catalog = Catalog319()
    sizes = {}
    for mode in catalog.modes.values():
        if not mode['CreateRoomIndex']:
            continue
        for mid in choices(mode['MapIDList']):
            row = catalog.maps[mid]
            if row['RandMap']:
                continue
            name = Path(row['strFileName']).stem
            sizes[name] = max(sizes.get(name,0), *choices(row['userNumMaxLimitList']))
    return {key:starts(key,size,key in ('paoku','rainbow')) for key,size in sorted(sizes.items())}


if __name__ == '__main__':
    result = build()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(result,indent=2),encoding='ascii')
    print(len(result), 'scenes,', sum(map(len,result.values())), 'supported starts')
