"""Export original water geometry per scene; do not enable untested maps.

This is an input catalog for the compatibility server, not a claim that a map
or mode is playable. Original pack, index, configs and saves stay unchanged.
"""
from __future__ import annotations
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive
from tools.preview_myhero_square_scene import mesh,vector,rotation
from server.myhero_terrain_codec import WaterSurface


def digest(data):return hashlib.sha256(data).hexdigest()


def export(output, inventory, client, enable_scene=None):
    if output.exists():raise FileExistsError('refusing to replace an existing catalog')
    source=json.loads(inventory.read_text(encoding='utf-8-sig'))
    for name,key in [('Resource.data','resource_sha256'),('Data.index.txt','data_index_sha256')]:
        if digest((client/name).read_bytes())!=source[key]:raise ValueError('resource pair differs from inventory')
    rows=next(t['rows'] for t in source['tables'] if t['code']=='GameMap')
    groups=defaultdict(list)
    for row in rows:groups[row['strFileName']].append(row['ID'])
    if enable_scene is not None and enable_scene not in groups:raise ValueError('unknown scene')
    archive=PairedArchive(client/'Resource.data',client/'Data.index.txt')
    profiles=[]
    try:
        for name,ids in groups.items():
            item=dict(schema_version=1,map_ids=ids,scene=name,enabled=False,
                geometry_provenance='original_scene_entity_mesh_world_transform',
                source_resource_sha256=source['resource_sha256'],
                source_index_sha256=source['data_index_sha256'],
                speed_policy=dict(kind='local_compatibility',speed_multiplier=.6,
                                  enter_depth_m=.05,exit_depth_m=.01),
                water_surfaces=[],other_terrain=[],issues=[],native_accepted=False)
            hit=archive.read_by_name(name)
            if not hit:
                item['issues'].append('scene document absent');profiles.append(item);continue
            try:tree=ET.fromstring(hit[2].decode('utf-8-sig'))
            except (UnicodeError,ET.ParseError) as error:
                item['issues'].append('XML parse: '+str(error));profiles.append(item);continue
            item['scene_record_id']=hit[0].record_id
            item['scene_sha256']=digest(hit[2])
            for entity in tree.findall('entities/entity'):
                types={p.get('Type','').lower() for p in entity.findall('properties/property')}
                if not types & {'water','rockmagma'}:continue
                field=dict(entity=entity.get('name'),mesh=entity.get('filename'),
                           properties=[p.attrib for p in entity.findall('properties/property')])
                if 'water' not in types:
                    item['other_terrain'].append(field);continue
                mesh_hit=archive.read_by_name(field['mesh'])
                if not mesh_hit:
                    item['issues'].append('missing water mesh: '+str(field['mesh']));continue
                try:
                    scale=vector(entity.find('scale'),(1,1,1))
                    rot=rotation(entity.find('rotation'))
                    pos=vector(entity.find('position'),(0,0,0))
                    triangles=[]
                    materials=[]
                    for sub in mesh(mesh_hit[2]):
                        geo=sub.get('geometry')
                        if not geo or 'position' not in geo:raise ValueError('position geometry unsupported')
                        if sub['operation']!=4:raise ValueError('non triangle-list operation unsupported')
                        vertices=(geo['position']*scale)@rot.T+pos
                        indices=sub['indices']
                        if len(indices)%3 or any(int(i)<0 or int(i)>=len(vertices) for i in indices):
                            raise ValueError('invalid or unsupported indices')
                        triangles.extend([[vertices[int(i)].tolist() for i in indices[n:n+3]]
                                          for n in range(0,len(indices),3)])
                        materials.append(sub['material'])
                    surface=WaterSurface.from_triangles(triangles)
                    field.update(record_id=mesh_hit[0].record_id,mesh_sha256=digest(mesh_hit[2]),
                        materials=materials,plane_y=surface.plane_y,
                        world_triangles=triangles)
                    item['water_surfaces'].append(field)
                except (ValueError,IndexError,KeyError,ZeroDivisionError) as error:
                    item['issues'].append(str(field['mesh'])+': '+str(error))
            if name==enable_scene:
                if item['issues'] or not item['water_surfaces']:
                    raise ValueError('requested scene has no reviewed water geometry')
                item['enabled']=True
            profiles.append(item)
    finally:archive.close()
    output.mkdir(parents=True)
    catalog=dict(schema_version=1,kind='map_environment_geometry_catalog',
        source_inventory=str(inventory),source_inventory_sha256=digest(inventory.read_bytes()),
        map_rows=len(rows),distinct_scenes=len(profiles),profiles=[],
        limits=['Geometry is derived from the current experimental paired archive.',
                'Water speed multiplier is local policy, not an original-server constant.',
                'No scene or gameplay acceptance follows from exporting this catalog.',
                'Magma damage, moving water, triggers and hidden volume semantics require separate rules.'])
    for item in profiles:
        target=output/(Path(item['scene']).stem+'.json')
        if target.parent!=output:raise ValueError('scene filename escapes output directory')
        target.write_text(json.dumps(item,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
        catalog['profiles'].append(dict(scene=item['scene'],map_ids=item['map_ids'],path=str(target),
            water_surfaces=len(item['water_surfaces']),enabled=item['enabled'],issues=item['issues']))
    (output/'catalog.json').write_text(json.dumps(catalog,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
    return catalog


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--inventory',type=Path,default=ROOT/'artifacts/reports/myhero_battle_map_inventory_20261130_v2.json')
    p.add_argument('--client-dir',type=Path,default=ROOT/'artifacts/myhero_original_baseline_v3')
    p.add_argument('--enable-scene')
    a=p.parse_args();result=export(a.output,a.inventory,a.client_dir,a.enable_scene)
    print(json.dumps(dict(map_rows=result['map_rows'],scenes=result['distinct_scenes'],
        water_surfaces=sum(s['water_surfaces'] for s in result['profiles']),
        with_issues=sum(bool(s['issues']) for s in result['profiles']))))


if __name__=='__main__':main()
