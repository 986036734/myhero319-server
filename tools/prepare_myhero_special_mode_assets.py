"""Export pinned SceneCollision meshes and explicit local solo-mode profiles."""
from pathlib import Path
import hashlib,json,sys,xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive
from tools.recover_myhero_gather_protocol import V3_DIR,_table
from tools.preview_myhero_square_scene import mesh,vector,rotation
from server.myhero_ground import BattleGround,NATIVE_PLAYER_GROUND_CLEARANCE
from server.myhero_item_equip_message_catalog import ITEM_BASE_CATALOG

def main():
    for name,sha in (('Resource.data','9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e'),
                     ('Data.index.txt','18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6')):
        with (V3_DIR/name).open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==sha
    out=ROOT/'artifacts/runtime/myhero_special_modes_v1';out.mkdir(exist_ok=True)
    archive=PairedArchive(V3_DIR/'Resource.data',V3_DIR/'Data.index.txt');profiles={};evidence=[]
    try:
        for map_id,scene in ((301,'rest_cake.osm'),(401,'jiangshisenlin.osm')):
            rec,_,raw=archive.read_by_name(scene);root=ET.fromstring(raw.decode('utf-8-sig'))
            triangles=[];sources=[]
            for entity in root.findall('./entities/entity'):
                if not any(p.get('Type')=='SceneCollision' for p in entity.findall('./properties/property')):continue
                name=entity.get('filename');mr,_,mb=archive.read_by_name(name)
                sources.append(dict(mesh=name,record_id=mr.record_id,sha256=hashlib.sha256(mb).hexdigest()))
                for sm in mesh(mb):
                    positions=sm['geometry']['position']
                    world=(positions*vector(entity.find('scale'),(1,1,1)))@rotation(entity.find('rotation')).T+vector(entity.find('position'),(0,0,0))
                    indices=sm['indices'];assert sm['operation']==4 and len(indices)%3==0
                    assert len(world)==sm['geometry']['declared_vertices'] and int(indices.max())<len(world)
                    triangles.extend(world[indices.reshape(-1,3)].tolist())
            ground=BattleGround(triangles,actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
            def position(x,z):
                y=ground.height_at(x,z,12 if map_id==401 else 6,vertical_window=60)
                if y is None:raise ValueError(f'no ground for {map_id}: {x},{z}')
                return [x,y,z]
            preferred=[(-40,0),(-34,0)] if map_id==401 else [(-3,0),(-5,0)]
            spawns=[position(x,z) for x,z in preferred]
            data=dict(schema_version=1,map_id=map_id,scene=scene,scene_record_id=rec.record_id,
                source_meshes=sources,coordinate_space='world',triangles=triangles)
            collision=out/f'map_{map_id}_collision.json';collision.write_text(json.dumps(data,separators=(',',':')),encoding='utf-8')
            profiles[str(map_id)]=dict(scene=scene,collision_file=str(collision),
                collision_sha256=hashlib.sha256(collision.read_bytes()).hexdigest(),main_spawn=spawns[0],bot_spawn=spawns[1],
                policy='LOCAL_SOLO_COMPATIBILITY_SPAWNS_ON_ORIGINAL_SCENE_COLLISION_NOT_ORIGINAL_SERVER_LAYOUT')
            if map_id==301:
                profiles[str(map_id)]['cake_position']=position(0,0)
            evidence.append(dict(map_id=map_id,scene=scene,triangles=len(triangles),floor_triangles=len(ground.floor),spawns=spawns,sources=sources))
        zombie_weapon=dict(item_id=22,jbo=ITEM_BASE_CATALOG[22].zombie_obj_file)
    finally:archive.close()
    profile=dict(schema_version=1,enabled=True,maps=profiles,zombie_weapon=zombie_weapon,
        local_policy=dict(zombie_ready_seconds=10,zombie_round_seconds=240,zombie_between_rounds_seconds=3,
            princess_throne_hold_seconds=15,princess_drop_reset_seconds=30,cake_initial_cream=10,cake_cycle_seconds=10,cake_exp_per_cream=20))
    path=out/'profiles.json';path.write_text(json.dumps(profile,indent=2),encoding='utf-8')
    (ROOT/'artifacts/reports/myhero_special_mode_assets_20261201.json').write_text(json.dumps(dict(profiles=str(path),collision_evidence=evidence),indent=2),encoding='utf-8')
    print('SPECIAL_MODE_ASSETS_OK',json.dumps(evidence))

if __name__=='__main__':main()
