"""Prepare a terrain-supported test layout; NEVER claim original NPC placements.

The current local corpus supplies definitions and geometry, but no original
battle placement table. This candidate is explicit compatibility policy and is
not automatically loaded by the gateway. It leaves live client/save data alone.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from server.myhero_ground import BattleGround


def prepare(inventory_path, collision_path):
    inventory=json.loads(inventory_path.read_text(encoding='utf-8'))
    definitions={n['ID']:n for n in inventory['npc_definitions']}
    raw=collision_path.read_bytes()
    collision=json.loads(raw)
    probe=BattleGround(collision['triangles'],actor_height_offset=0,max_step=40,max_drop=40)
    nearby=BattleGround(collision['triangles'],actor_height_offset=0,max_step=.65,max_drop=.65)
    cache={}

    def stable_floor(x,z):
        if (x,z) in cache:return cache[x,z]
        y=probe.height_at(x,z,12)
        if y is None or not 5<y<30:
            cache[x,z]=None;return None
        for dx,dz in ((-2,0),(2,0),(0,-2),(0,2),(-1.5,-1.5),(-1.5,1.5),(1.5,-1.5),(1.5,1.5)):
            other=nearby.height_at(x+dx,z+dz,y)
            if other is None or abs(other-y)>.5:
                cache[x,z]=None;return None
        cache[x,z]=y;return y

    objects=[]
    def add_pair(base_id,kind,preferred):
        definition=definitions[base_id]
        if any(not d['present'] for d in definition['dependencies']):
            raise ValueError(f'Cannot stage NPC {base_id}: model missing')
        choices=[]
        for x in range(-117,-29,3):
            for z in range(-39,43,3):
                left,right=stable_floor(x,z),stable_floor(-x,z)
                if left is None or right is None:continue
                if any(math.hypot(px-o['position'][0],z-o['position'][2])<8
                       for px in (x,-x) for o in objects):continue
                score=math.hypot(x-preferred[0],z-preferred[1])
                choices.append((score,x,z,left,right))
        if not choices:raise ValueError(f'No supported paired position for {kind}:{base_id}')
        _,x,z,left,right=min(choices)
        for camp,px,y in ((1,x,left),(2,-x,right)):
            objects.append(dict(instance_id=0x60000000+len(objects)+1,base_npc_id=base_id,
                name=definition['name'],kind=kind,camp=camp,
                position=[px,y,z],yaw=0. if camp==1 else math.pi,
                current_hp=100,max_hp=100,
                attackable=bool(definition['canBeAttack']),
                coordinate_provenance='local_test_layout_on_verified_collision_floor',
                original_placement_proven=False))

    # Local test arrangement, not the unobserved official server's layout/counts.
    for index,base_id in enumerate(range(11000,11010)):
        add_pair(base_id,'profession_building',(-57-12*(index%5),-6+18*(index//5)))
    for preferred in ((-48,-18),(-48,27)):
        add_pair(12000,'watchtower',preferred)
    for preferred in ((-42,9),(-72,30),(-99,27),(-102,-30)):
        add_pair(20002,'ore_deposit',preferred)
    for preferred in ((-45,36),(-78,39),(-111,6),(-87,-27)):
        add_pair(20000,'harvestable_tree',preferred)
    return dict(schema_version=1,map_id=501,scene='miwusenlin.osm',
        policy='CANDIDATE_LOCAL_TEST_LAYOUT_NOT_ORIGINAL_SERVER_PLACEMENT',
        enabled=False,requires_npc_protocol_verification=True,
        inventory=str(inventory_path),collision_sha256=hashlib.sha256(raw).hexdigest(),
        placement_checks=dict(terrain_footprint_radius=2,terrain_height_delta_max=.5,minimum_spacing=8),
        hp_policy='Local test HP=100; not recovered official NPC stats.',objects=objects,
        pending_features=['Native NPC protocol integration and rendering acceptance',
            'Original placement coordinates/counts not available from the scanned local corpus',
            'NPC capture/harvesting/profession interaction handlers',
            'Map-specific gates/prison/princess/springs need individual lifecycle and mode rules',
            'Water rendering and slow-state integration are independent pending work'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inventory',type=Path,default=ROOT/'artifacts/reports/myhero_battle_map_inventory_20261130_v2.json')
    p.add_argument('--collision',type=Path,default=ROOT/'artifacts/runtime/myhero_battle_map1_collision.json')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.exists():p.error('Refusing to overwrite an existing candidate')
    data=prepare(a.inventory,a.collision)
    with a.output.open('x',encoding='utf-8') as f:json.dump(data,f,indent=2,ensure_ascii=True);f.write('\n')
    from collections import Counter
    print(json.dumps(dict(objects=len(data['objects']),types=dict(Counter(o['kind'] for o in data['objects'])),policy=data['policy'],enabled=False)))


if __name__=='__main__':main()
